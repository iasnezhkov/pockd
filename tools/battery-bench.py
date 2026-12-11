#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import hmac
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
from hashlib import sha256

HARNESS_VERSION = "0.4.0"
SCHEMA = "pockd-battery-bench/1"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_NO_DEVICE = 3
EXIT_SCREEN_ON = 4
EXIT_DAEMON = 5
EXIT_INVALID_PHASE = 6

WAKE_LOCK_TAG = "Linux:AgentWakeLock"
TOKEN_PATH = "/data/local/tmp/pockd.token"
DEFAULT_PORT = 47351
SERVER_LABEL = b"pockd-server-v1:"
CLIENT_LABEL = b"pockd-client-v1:"

FRAME_DATA = 0x01
FRAME_RESIZE = 0x02
FRAME_HEARTBEAT = 0x03
FRAME_EXIT = 0x04
FRAME_ERROR = 0x05
MAX_FRAME_PAYLOAD = 1048576

PHASE_NAMES = ("baseline", "idle", "active")
MIN_DURATION_MIN = 5
THERMAL_TYPE_RE = re.compile(r"(?i)(cpu|soc|skin|battery|ap|_therm)")
THERMAL_EXCLUDE_RE = re.compile(r"(?i)^tsens_tz_sensor\d+$")
NOISY_SLOPE_TOLERANCE = 0.15
ASLEEP_STATES = ("Asleep", "Dozing")

WORKLOAD_BURST = (
    "( date -u +%s; sha256sum /usr/bin/* 2>/dev/null | head -c 4096 | wc -c;"
    " curl -s -o /dev/null -w '%{http_code}' https://api.github.com/zen;"
    " python3 -c 'import json,os;print(len(json.dumps({\"k\":[os.urandom(8).hex()"
    " for _ in range(2000)]})))' ) >/dev/null\n"
)

PHASE_PLAN = {
    "baseline": {
        "commands": ("STOP",),
        "state": "stopped",
        "keep_awake": False,
        "wake_lock": False,
    },
    "idle": {
        "commands": ("START", "KEEP_AWAKE off"),
        "state": "running",
        "keep_awake": False,
        "wake_lock": False,
    },
    "active": {
        "commands": ("KEEP_AWAKE on",),
        "state": "running",
        "keep_awake": True,
        "wake_lock": True,
    },
}

SLEEP_HINT = (
    "This harness never wakes or sleeps the display itself. Put the device to sleep before the "
    "run (power button, or send KEYCODE_SLEEP from your own shell) and leave it asleep: every "
    "sample asserts mWakefulness is Asleep or Dozing, because a lit OLED is worth hundreds of "
    "mA and makes every number meaningless."
)

READ_ONLY_NOTE = (
    "Measurement is read-only: the harness issues no activity, key, display or configuration "
    "commands, only reads from /sys, /proc and dumpsys."
)

CAVEATS = [
    "Other apps dominate: nothing isolates pockd. Treat baseline as the only control and "
    "report idle_overhead = idle - baseline, never idle alone.",
    "charge_counter is a model, not a coulomb counter, on some fuel gauges. It can step in "
    "coarse increments and recalibrate mid-run, so windows shorter than 5 minutes are noise.",
    "current_now sign and units vary by vendor. Only median(abs()) is reported and it is "
    "strictly secondary to the charge_counter delta.",
    "Thermal throttling changes the workload, so the active phase is not reproducible across "
    "starting temperatures. Compare runs only at similar thermal baselines.",
    "Modem and Wi-Fi state swamp the wake lock itself. Signal strength and the active "
    "transport are recorded once per phase so a weak-signal run is identifiable afterwards.",
    "dumpsys batterystats --reset is destructive to anything else collecting stats and is run "
    "exactly once, at the start of the run.",
    "Charger attachment invalidates everything and is a hard abort, not a warning.",
    SLEEP_HINT,
]

SAMPLE_SCRIPT = (
    "for f in charge_counter current_now capacity temp voltage_now charge_full; do "
    "v=$(cat /sys/class/power_supply/battery/$f 2>/dev/null); echo \"ps_$f=$v\"; done; "
    "echo \"uptime=$(cut -d' ' -f1 /proc/uptime)\"; "
    "echo \"boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)\"; "
    "echo ---dumpsys-battery---; dumpsys battery; "
    "echo ---dumpsys-power---; dumpsys power | grep -E 'mWakefulness=|PARTIAL_WAKE_LOCK'; "
    "echo ---thermal---; "
    "for z in /sys/class/thermal/thermal_zone*; do "
    "echo \"$z $(cat $z/type 2>/dev/null) $(cat $z/temp 2>/dev/null)\"; done"
)

RADIO_SCRIPT = (
    "dumpsys telephony.registry | grep -m1 mSignalStrength; "
    "dumpsys connectivity | grep -m1 'Active default network'"
)


class BenchError(Exception):
    def __init__(self, message, code=EXIT_OK):
        super().__init__(message)
        self.code = code


def _to_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_float(value):
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_dumpsys_battery(text):
    out = {
        "level": None,
        "scale": None,
        "temperature_c": None,
        "voltage_mv": None,
        "charge_counter_uah": None,
        "powered": False,
        "sources": [],
    }
    for raw in text.splitlines():
        line = raw.strip()
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if key == "level":
            out["level"] = _to_int(value)
        elif key == "scale":
            out["scale"] = _to_int(value)
        elif key == "temperature":
            raw_temp = _to_int(value)
            if raw_temp is not None:
                out["temperature_c"] = raw_temp / 10.0
        elif key == "voltage":
            out["voltage_mv"] = _to_int(value)
        elif key.lower() == "charge counter":
            out["charge_counter_uah"] = _to_int(value)
        elif key.endswith("powered"):
            if value.lower() == "true":
                out["powered"] = True
                out["sources"].append(key.split()[0])
    return out


def parse_wakefulness(text):
    match = re.search(r"mWakefulness=(\w+)", text)
    if match:
        return match.group(1)
    return None


def detects_agent_wake_lock(text):
    return f"'{WAKE_LOCK_TAG}'" in text or f'"{WAKE_LOCK_TAG}"' in text


def parse_duration_seconds(text):
    total = 0.0
    found = False
    for value, unit in re.findall(r"([0-9]+(?:\.[0-9]+)?)\s*(ms|d|h|m|s)", text):
        amount = float(value)
        found = True
        if unit == "d":
            total += amount * 86400.0
        elif unit == "h":
            total += amount * 3600.0
        elif unit == "m":
            total += amount * 60.0
        elif unit == "s":
            total += amount
        else:
            total += amount / 1000.0
    if not found:
        return None
    return total


def parse_batterystats_wakelock_seconds(text, tag=WAKE_LOCK_TAG):
    pattern = re.compile(
        r"Wake lock\s+\S+\s+" + re.escape(tag) + r":\s*([0-9hmsd.\s]+?)\s*partial",
    )
    match = pattern.search(text)
    if not match:
        return None
    return parse_duration_seconds(match.group(1))


def parse_thermal_zones(text):
    zones = {}
    for raw in text.splitlines():
        parts = raw.strip().split()
        if len(parts) < 3:
            continue
        zone_type = parts[1]
        milli = _to_int(parts[2])
        if milli is None:
            continue
        if THERMAL_EXCLUDE_RE.match(zone_type):
            continue
        if not THERMAL_TYPE_RE.search(zone_type):
            continue
        zones[zone_type] = round(milli / 1000.0, 1)
    return zones


def charge_metrics(start_uah, end_uah, window_seconds):
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    delta_uah = end_uah - start_uah
    mah = delta_uah / 1000.0
    return {
        "delta_uah": delta_uah,
        "mah": round(mah, 3),
        "ma_avg": round(mah / (window_seconds / 3600.0), 3),
    }


def least_squares_slope(samples):
    points = [
        (s["uptime"], s["charge_counter_uah"])
        for s in samples
        if s.get("uptime") is not None and s.get("charge_counter_uah") is not None
    ]
    if len(points) < 2:
        return None
    count = float(len(points))
    mean_x = sum(p[0] for p in points) / count
    mean_y = sum(p[1] for p in points) / count
    numerator = sum((p[0] - mean_x) * (p[1] - mean_y) for p in points)
    denominator = sum((p[0] - mean_x) ** 2 for p in points)
    if denominator == 0:
        return None
    return round(numerator / denominator * 3600.0 / 1000.0, 3)


def flag_noisy(ma_avg, ma_slope, tolerance=NOISY_SLOPE_TOLERANCE):
    if ma_avg is None or ma_slope is None:
        return False
    scale = max(abs(ma_avg), abs(ma_slope))
    if scale < 1.0:
        return False
    return abs(ma_avg - ma_slope) / scale > tolerance


def frame(frame_type, payload=b""):
    if len(payload) > MAX_FRAME_PAYLOAD:
        raise ValueError(f"frame payload {len(payload)} exceeds {MAX_FRAME_PAYLOAD}")
    return struct.pack(">BI", frame_type, len(payload)) + payload


class FrameCodec:
    def __init__(self):
        self.buffer = bytearray()

    def feed(self, chunk):
        self.buffer.extend(chunk)
        frames = []
        while True:
            if len(self.buffer) < 5:
                return frames
            frame_type = self.buffer[0]
            length = struct.unpack(">I", bytes(self.buffer[1:5]))[0]
            if length > MAX_FRAME_PAYLOAD:
                raise ValueError(f"frame payload {length} exceeds {MAX_FRAME_PAYLOAD}")
            if len(self.buffer) < 5 + length:
                return frames
            payload = bytes(self.buffer[5:5 + length])
            del self.buffer[:5 + length]
            frames.append((frame_type, payload))


def server_proof(token_hex, client_nonce_hex, server_nonce_hex):
    message = SERVER_LABEL + client_nonce_hex.encode() + b":" + server_nonce_hex.encode()
    return hmac.new(token_hex.encode(), message, sha256).hexdigest()


def client_proof(token_hex, client_nonce_hex, server_nonce_hex):
    message = CLIENT_LABEL + client_nonce_hex.encode() + b":" + server_nonce_hex.encode()
    return hmac.new(token_hex.encode(), message, sha256).hexdigest()


def verify_server_proof(token_hex, client_nonce_hex, server_nonce_hex, offered_proof):
    expected = server_proof(token_hex, client_nonce_hex, server_nonce_hex)
    return hmac.compare_digest(expected, offered_proof.strip().lower())


def perform_handshake(send, read_line, token_hex, client_nonce=None):
    if not re.fullmatch(r"[0-9a-f]{64}", token_hex or ""):
        raise BenchError("the bearer token must be 64 lower case hex characters", EXIT_DAEMON)
    nonce = client_nonce or secrets.token_hex(32)
    send(f"AUTH_CHALLENGE {nonce}\n".encode())
    parts = read_line().split()
    if len(parts) != 3 or parts[0] != "AUTH_CHALLENGE":
        raise BenchError("the daemon did not answer the mutual challenge", EXIT_DAEMON)
    server_nonce, offered = parts[1], parts[2]
    if not verify_server_proof(token_hex, nonce, server_nonce, offered):
        raise BenchError("the daemon failed to prove it holds the bearer token", EXIT_DAEMON)
    send(f"AUTH_PROOF {client_proof(token_hex, nonce, server_nonce)}\n".encode())
    if not read_line().startswith("OK"):
        raise BenchError("the daemon rejected the client proof", EXIT_DAEMON)
    return nonce, server_nonce


def redact(text, token_hex):
    if not token_hex:
        return text
    return str(text).replace(token_hex, "<redacted>").replace(token_hex.upper(), "<redacted>")


def parse_sections(text):
    sections = {"kv": [], "battery": [], "power": [], "thermal": []}
    current = "kv"
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "---dumpsys-battery---":
            current = "battery"
            continue
        if stripped == "---dumpsys-power---":
            current = "power"
            continue
        if stripped == "---thermal---":
            current = "thermal"
            continue
        sections[current].append(line)
    return {name: "\n".join(lines) for name, lines in sections.items()}


def parse_sample(text):
    sections = parse_sections(text)
    sample = {
        "charge_counter_uah": None,
        "current_now_ua": None,
        "capacity_pct": None,
        "battery_temp_c": None,
        "voltage_uv": None,
        "charge_full_uah": None,
        "uptime": None,
        "boot_id": None,
    }
    for raw in sections["kv"].splitlines():
        key, _, value = raw.strip().partition("=")
        if key == "ps_charge_counter":
            sample["charge_counter_uah"] = _to_int(value)
        elif key == "ps_current_now":
            sample["current_now_ua"] = _to_int(value)
        elif key == "ps_capacity":
            sample["capacity_pct"] = _to_int(value)
        elif key == "ps_temp":
            raw_temp = _to_int(value)
            if raw_temp is not None:
                sample["battery_temp_c"] = raw_temp / 10.0
        elif key == "ps_voltage_now":
            sample["voltage_uv"] = _to_int(value)
        elif key == "ps_charge_full":
            sample["charge_full_uah"] = _to_int(value)
        elif key == "uptime":
            sample["uptime"] = _to_float(value)
        elif key == "boot_id":
            sample["boot_id"] = value.strip() or None
    battery = parse_dumpsys_battery(sections["battery"])
    sample["battery"] = battery
    sample["wakefulness"] = parse_wakefulness(sections["power"])
    sample["agent_wake_lock"] = detects_agent_wake_lock(sections["power"])
    sample["thermal_c"] = parse_thermal_zones(sections["thermal"])
    if sample["charge_counter_uah"] is None:
        sample["charge_counter_uah"] = battery.get("charge_counter_uah")
    if sample["capacity_pct"] is None:
        sample["capacity_pct"] = battery.get("level")
    return sample


def summarize_phase(name, samples, boot_id, settings):
    notes = []
    valid = True
    exit_code = EXIT_OK
    usable = [
        s for s in samples
        if s.get("charge_counter_uah") is not None and s.get("uptime") is not None
    ]
    window = 0.0
    if len(usable) >= 2:
        window = float(usable[-1]["uptime"]) - float(usable[0]["uptime"])

    for sample in samples:
        if sample.get("boot_id") and boot_id and sample["boot_id"] != boot_id:
            notes.append("boot_id changed mid-window; the device rebooted")
            valid = False
            exit_code = EXIT_INVALID_PHASE
            break

    for sample in samples:
        battery = sample.get("battery") or {}
        if battery.get("level") is None:
            notes.append("the battery section could not be read; the charger check is unusable")
            valid = False
            exit_code = EXIT_INVALID_PHASE
            break
        if battery.get("powered"):
            notes.append("a charger was attached mid-window")
            valid = False
            exit_code = EXIT_INVALID_PHASE
            break

    capacities = [s["capacity_pct"] for s in samples if s.get("capacity_pct") is not None]
    if len(capacities) >= 2 and capacities[-1] > capacities[0]:
        notes.append("battery level rose mid-window")
        valid = False
        exit_code = EXIT_INVALID_PHASE

    for sample in samples:
        state = sample.get("wakefulness")
        if state is None:
            notes.append("wakefulness could not be read; the sample is unusable")
            valid = False
            exit_code = EXIT_INVALID_PHASE
            break
        if state not in ASLEEP_STATES:
            notes.append(f"screen wakefulness was {state}")
            if not settings.get("allow_screen_on"):
                valid = False
                if exit_code == EXIT_OK:
                    exit_code = EXIT_SCREEN_ON
            break

    metrics = {"delta_uah": None, "mah": None, "ma_avg": None}
    if len(usable) >= 2 and window > 0:
        metrics = charge_metrics(
            usable[0]["charge_counter_uah"], usable[-1]["charge_counter_uah"], window,
        )
    slope = least_squares_slope(usable)
    if flag_noisy(metrics["ma_avg"], slope):
        notes.append("noisy: the endpoint delta and the least-squares slope disagree by over 15%")

    currents = sorted(
        abs(s["current_now_ua"]) for s in samples if s.get("current_now_ua") is not None
    )
    current_median = None
    if currents:
        middle = len(currents) // 2
        if len(currents) % 2 == 1:
            current_median = round(currents[middle] / 1000.0, 2)
        else:
            current_median = round((currents[middle - 1] + currents[middle]) / 2000.0, 2)

    voltages = [s["voltage_uv"] for s in samples if s.get("voltage_uv") is not None]
    temps = [s["battery_temp_c"] for s in samples if s.get("battery_temp_c") is not None]
    wakefulness = {}
    for sample in samples:
        state = sample.get("wakefulness") or "unknown"
        wakefulness[state] = wakefulness.get(state, 0) + 1

    thermal = {}
    for sample in samples:
        for zone, value in (sample.get("thermal_c") or {}).items():
            entry = thermal.setdefault(zone, {"max": value, "min": value})
            entry["max"] = max(entry["max"], value)
            entry["min"] = min(entry["min"], value)

    return {
        "name": name,
        "valid": valid,
        "exit_code": exit_code,
        "notes": notes,
        "window_sec": round(window, 1),
        "samples_used": len(usable),
        "delta_uah": metrics["delta_uah"],
        "mah": metrics["mah"],
        "ma_avg": metrics["ma_avg"],
        "ma_slope": slope,
        "pct_start": capacities[0] if capacities else None,
        "pct_end": capacities[-1] if capacities else None,
        "current_now_ma_median": current_median,
        "voltage_mv_avg": round(sum(voltages) / len(voltages) / 1000.0, 1) if voltages else None,
        "battery_temp_c": {
            "start": temps[0] if temps else None,
            "end": temps[-1] if temps else None,
            "max": max(temps) if temps else None,
        },
        "thermal_c": thermal,
        "wakefulness": wakefulness,
        "wakelock_partial_sec": None,
        "radio": None,
        "samples": samples,
    }


def projected_hours_to_empty(phase, charge_full_uah):
    ma = phase.get("ma_avg")
    if not ma or not charge_full_uah:
        return None
    drain = abs(ma)
    if drain < 0.1:
        return None
    return round((charge_full_uah / 1000.0) / drain, 2)


def build_report(device, config, phases, label, started_at):
    summary = {"projected_hours_to_empty": {}}
    by_name = {phase["name"]: phase for phase in phases}
    charge_full = device.get("charge_full_uah")
    for phase in phases:
        summary["projected_hours_to_empty"][phase["name"]] = projected_hours_to_empty(
            phase, charge_full,
        )
    baseline = by_name.get("baseline", {}).get("ma_avg")
    for name, key in (("idle", "idle_overhead_ma"), ("active", "active_overhead_ma")):
        value = by_name.get(name, {}).get("ma_avg")
        if baseline is not None and value is not None:
            summary[key] = round(abs(value) - abs(baseline), 2)
        else:
            summary[key] = None
    return {
        "schema": SCHEMA,
        "harness_version": HARNESS_VERSION,
        "label": label,
        "started_at": started_at,
        "device": device,
        "config": config,
        "phases": phases,
        "summary": summary,
        "caveats": CAVEATS,
    }


def _zone_max(thermal, needle):
    best = None
    for zone, entry in (thermal or {}).items():
        if needle.lower() in zone.lower():
            value = entry.get("max")
            if value is not None and (best is None or value > best):
                best = value
    return best


def _cell(value):
    if value is None:
        return "n/a"
    return str(value)


def render_markdown(report):
    lines = []
    label = report.get("label") or "unlabelled"
    device = report.get("device", {})
    config = report.get("config", {})
    summary = report.get("summary", {})
    lines.append(f"# pockd battery bench — {label}")
    lines.append("")
    lines.append(f"- harness: `{report['harness_version']}` (`{report['schema']}`)")
    lines.append(f"- started: `{report['started_at']}`")
    lines.append(
        "- device: `{model}` · Android `{android}` · kernel `{kernel}` · daemon `{daemon}`".format(
            model=device.get("model") or "?",
            android=device.get("android") or "?",
            kernel=device.get("kernel") or "?",
            daemon=device.get("daemon_version") or "?",
        ),
    )
    lines.append(
        "- config: duration `{d}` min · settle `{s}` min · sample `{p}` s · workload `{w}`".format(
            d=config.get("duration_min"),
            s=config.get("settle_min"),
            p=config.get("sample_sec"),
            w=config.get("workload"),
        ),
    )
    lines.append("")
    lines.append("## Phases")
    lines.append("")
    lines.append(
        "| phase | valid | mA | mAh | %/h | h to empty | skin max | cpu max | battery max | "
        "partial wake lock s |",
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for phase in report.get("phases", []):
        hours = (phase.get("window_sec") or 0) / 3600.0
        pct_per_hour = None
        start = phase.get("pct_start")
        end = phase.get("pct_end")
        if hours > 0 and start is not None and end is not None:
            pct_per_hour = round((end - start) / hours, 2)
        thermal = phase.get("thermal_c") or {}
        lines.append(
            "| `{name}` | {valid} | {ma} | {mah} | {pct} | {empty} | {skin} | {cpu} | {batt} | "
            "{lock} |".format(
                name=phase.get("name"),
                valid="yes" if phase.get("valid") else "**no**",
                ma=_cell(phase.get("ma_avg")),
                mah=_cell(phase.get("mah")),
                pct=_cell(pct_per_hour),
                empty=_cell(
                    summary.get("projected_hours_to_empty", {}).get(phase.get("name")),
                ),
                skin=_cell(_zone_max(thermal, "skin")),
                cpu=_cell(_zone_max(thermal, "cpu")),
                batt=_cell((phase.get("battery_temp_c") or {}).get("max")),
                lock=_cell(phase.get("wakelock_partial_sec")),
            ),
        )
    lines.append("")
    lines.append("## Overhead")
    lines.append("")
    lines.append(f"- idle overhead: `{_cell(summary.get('idle_overhead_ma'))}` mA")
    lines.append(f"- active overhead: `{_cell(summary.get('active_overhead_ma'))}` mA")
    lines.append("")
    notes = [
        (phase["name"], note)
        for phase in report.get("phases", [])
        for note in phase.get("notes", [])
    ]
    if notes:
        lines.append("## Notes")
        lines.append("")
        for name, note in notes:
            lines.append(f"- `{name}`: {note}")
        lines.append("")
    lines.append("## Caveats")
    lines.append("")
    for caveat in report.get("caveats", []):
        lines.append(f"- {caveat}")
    lines.append("")
    return "\n".join(lines)


class Adb:
    def __init__(self, serial=None, dry_run=False, root_method="auto"):
        self.serial = serial
        self.dry_run = dry_run
        self.root_method = root_method

    def base(self):
        command = ["adb"]
        if self.serial:
            command += ["-s", self.serial]
        return command

    def run(self, args, timeout=60):
        command = self.base() + args
        if self.dry_run:
            print("+ " + " ".join(command))
            return ""
        try:
            done = subprocess.run(
                command, capture_output=True, text=True, timeout=timeout, check=False,
            )
        except FileNotFoundError as problem:
            raise BenchError("adb is not on PATH", EXIT_NO_DEVICE) from problem
        except subprocess.TimeoutExpired as problem:
            raise BenchError(f"adb timed out: {args[0]}", EXIT_NO_DEVICE) from problem
        if done.returncode != 0:
            raise BenchError(
                f"adb failed ({done.returncode}): {done.stderr.strip() or args[0]}",
                EXIT_NO_DEVICE,
            )
        return done.stdout

    def shell(self, script, timeout=60):
        return self.run(["shell", script], timeout=timeout)

    def forward(self, remote_port):
        return self.run(["forward", "tcp:0", f"tcp:{remote_port}"]).strip()

    def remove_forward(self, local_port):
        try:
            self.run(["forward", "--remove", f"tcp:{local_port}"])
        except BenchError:
            pass

    def devices(self):
        if self.dry_run:
            return []
        found = []
        for line in self.run(["devices"]).splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                found.append(parts[0])
        return found

    def read_token(self):
        probes = {
            "adb-root": (f"cat {TOKEN_PATH}",),
            "su": (f"su -c 'cat {TOKEN_PATH}'", f"su 0 sh -c 'cat {TOKEN_PATH}'"),
        }.get(
            self.root_method,
            (
                f"cat {TOKEN_PATH}",
                f"su -c 'cat {TOKEN_PATH}'",
                f"su 0 sh -c 'cat {TOKEN_PATH}'",
            ),
        )
        for probe in probes:
            try:
                candidate = self.shell(probe).strip()
            except BenchError:
                continue
            if re.fullmatch(r"[0-9a-f]{64}", candidate):
                return candidate
        raise BenchError(
            "cannot read the bearer token as root; pass --no-drive or --root-method",
            EXIT_DAEMON,
        )


class ControlSession:
    def __init__(self, host, port, token_hex, timeout=8.0):
        self.token_hex = token_hex
        self.socket = socket.create_connection((host, port), timeout=timeout)
        self.buffer = bytearray()
        try:
            perform_handshake(self.socket.sendall, self.read_line, token_hex)
        except BaseException:
            self.close()
            raise

    def read_line(self):
        while b"\n" not in self.buffer:
            chunk = self.socket.recv(65536)
            if not chunk:
                raise BenchError("the daemon closed the control socket", EXIT_DAEMON)
            self.buffer.extend(chunk)
        index = self.buffer.index(b"\n")
        line = bytes(self.buffer[:index]).decode("utf-8", "replace").strip()
        del self.buffer[:index + 1]
        return line

    def command(self, text):
        self.socket.sendall((text + "\n").encode())
        return self.read_line()

    def close(self):
        try:
            self.socket.close()
        except OSError:
            pass


def daemon_status(host, port, token_hex):
    session = ControlSession(host, port, token_hex)
    try:
        reply = session.command("STATUS")
    finally:
        session.close()
    if not reply.startswith("OK "):
        raise BenchError(f"STATUS was refused: {reply}", EXIT_DAEMON)
    try:
        return json.loads(reply[3:])
    except ValueError as problem:
        raise BenchError("STATUS did not return JSON", EXIT_DAEMON) from problem


def send_commands(host, port, token_hex, commands):
    session = ControlSession(host, port, token_hex)
    try:
        for text in commands:
            reply = session.command(text)
            if not reply.startswith("OK"):
                raise BenchError(f"{text.split()[0]} was refused: {reply}", EXIT_DAEMON)
    finally:
        session.close()


class PtyWorkload:
    def __init__(self, host, port, token_hex, period, burst=WORKLOAD_BURST):
        self.host = host
        self.port = port
        self.token_hex = token_hex
        self.period = period
        self.burst = burst.encode()
        self.stop_event = threading.Event()
        self.thread = None
        self.bursts = 0
        self.error = None

    def start(self):
        self.thread = threading.Thread(target=self._run, name="pockd-bench-workload")
        self.thread.daemon = True
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=10)

    def _run(self):
        session = None
        try:
            session = ControlSession(self.host, self.port, self.token_hex)
            if not session.command("ATTACH bench 80 24").startswith("OK"):
                raise BenchError("ATTACH was refused", EXIT_DAEMON)
            codec = FrameCodec()
            codec.feed(bytes(session.buffer))
            session.buffer.clear()
            session.socket.settimeout(1.0)
            next_burst = time.monotonic()
            while not self.stop_event.is_set():
                now = time.monotonic()
                if now >= next_burst:
                    session.socket.sendall(frame(FRAME_DATA, self.burst))
                    self.bursts += 1
                    next_burst = now + self.period
                try:
                    chunk = session.socket.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                for frame_type, _payload in codec.feed(chunk):
                    if frame_type == FRAME_HEARTBEAT:
                        session.socket.sendall(frame(FRAME_HEARTBEAT))
                    elif frame_type in (FRAME_EXIT, FRAME_ERROR):
                        return
        except (BenchError, OSError, ValueError) as problem:
            self.error = redact(problem, self.token_hex)
        finally:
            if session is not None:
                session.close()


def build_parser():
    parser = argparse.ArgumentParser(
        prog="tools/battery-bench.py",
        description=(
            "Repeatable 3-phase battery, thermal and wake-lock benchmark for pockd on a rooted "
            "Android device. " + READ_ONLY_NOTE
        ),
    )
    parser.add_argument("-s", "--serial", help="adb serial (default: the only connected device)")
    parser.add_argument(
        "--phases",
        default=",".join(PHASE_NAMES),
        help="comma separated subset of baseline,idle,active (default all three, in order)",
    )
    parser.add_argument(
        "--duration", type=int, default=20, help="measurement window per phase in minutes",
    )
    parser.add_argument(
        "--settle", type=int, default=2, help="discarded window after each transition in minutes",
    )
    parser.add_argument("--sample", type=int, default=30, help="sampling period in seconds")
    parser.add_argument("--out", default="./bench-out", help="report directory")
    parser.add_argument("--label", default="", help="free-form run label recorded in the report")
    parser.add_argument(
        "--root-method",
        choices=("auto", "adb-root", "su"),
        default="auto",
        help="root used for charge_counter and the token read",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="daemon loopback port")
    parser.add_argument(
        "--no-drive",
        action="store_true",
        help="never issue START/STOP/KEEP_AWAKE; prompt the operator instead",
    )
    parser.add_argument(
        "--workload",
        choices=("pty", "external", "none"),
        default="pty",
        help="phase-3 workload driver",
    )
    parser.add_argument(
        "--workload-period", type=int, default=60, help="seconds between workload bursts",
    )
    parser.add_argument(
        "--allow-screen-on",
        action="store_true",
        help="do not abort when mWakefulness is neither Asleep nor Dozing",
    )
    parser.add_argument("--format", choices=("md", "json", "both"), default="both")
    parser.add_argument(
        "--dry-run", action="store_true", help="print the plan and every command, touch nothing",
    )
    return parser


def validate_options(options):
    if options.duration < MIN_DURATION_MIN:
        raise BenchError(
            f"--duration must be at least {MIN_DURATION_MIN} minutes, a shorter window is noise",
            EXIT_USAGE,
        )
    if options.settle < 0:
        raise BenchError("--settle cannot be negative", EXIT_USAGE)
    if options.sample < 5:
        raise BenchError("--sample must be at least 5 seconds", EXIT_USAGE)
    if options.workload_period < 5:
        raise BenchError("--workload-period must be at least 5 seconds", EXIT_USAGE)
    if options.port < 1 or options.port > 65535:
        raise BenchError("--port must be an integer 1..65535", EXIT_USAGE)
    requested = [name.strip() for name in options.phases.split(",") if name.strip()]
    if not requested:
        raise BenchError("--phases needs at least one of baseline,idle,active", EXIT_USAGE)
    for name in requested:
        if name not in PHASE_NAMES:
            raise BenchError(f"unknown phase '{name}'", EXIT_USAGE)
    if options.label and not re.fullmatch(r"[A-Za-z0-9 ._-]{1,64}", options.label):
        raise BenchError(
            "--label may only hold 1..64 letters, digits, space, dot, dash or underscore",
            EXIT_USAGE,
        )
    return [name for name in PHASE_NAMES if name in requested]


def describe_device(adb):
    return {
        "model": adb.shell("getprop ro.product.model").strip(),
        "android": adb.shell("getprop ro.build.version.release").strip(),
        "kernel": adb.shell("uname -r").strip(),
        "boot_id": adb.shell("cat /proc/sys/kernel/random/boot_id").strip() or None,
        "charge_full_uah": _to_int(
            adb.shell("cat /sys/class/power_supply/battery/charge_full 2>/dev/null"),
        ),
        "daemon_version": None,
    }


def collect_sample(adb):
    return parse_sample(adb.shell(SAMPLE_SCRIPT))


def assert_precondition(name, status, sample, allow_screen_on):
    plan = PHASE_PLAN[name]
    if status is not None:
        if status.get("state") != plan["state"]:
            raise BenchError(
                f"phase {name} needs state {plan['state']}, the daemon reports "
                f"{status.get('state')}",
                EXIT_INVALID_PHASE,
            )
        if bool(status.get("keep_awake")) != plan["keep_awake"]:
            raise BenchError(
                f"phase {name} needs keep_awake {plan['keep_awake']}", EXIT_INVALID_PHASE,
            )
        if name == "idle" and int(status.get("sessions") or 0) < 1:
            raise BenchError("phase idle needs at least one tmux session", EXIT_INVALID_PHASE)
    if sample.get("agent_wake_lock") != plan["wake_lock"]:
        raise BenchError(
            f"phase {name} needs the {WAKE_LOCK_TAG} wake lock to be "
            f"{'held' if plan['wake_lock'] else 'absent'}",
            EXIT_INVALID_PHASE,
        )
    state = sample.get("wakefulness")
    if state is not None and state not in ASLEEP_STATES and not allow_screen_on:
        raise BenchError(f"the screen is {state} before phase {name}. {SLEEP_HINT}", EXIT_SCREEN_ON)


def report_stem(started_at, label):
    stem = started_at.replace(":", "").replace("-", "")
    if label:
        stem += "-" + re.sub(r"[^A-Za-z0-9._-]", "_", label)
    return stem


def write_report(report, out_dir, fmt, started_at, label):
    os.makedirs(out_dir, exist_ok=True)
    stem = report_stem(started_at, label)
    written = []
    if fmt in ("json", "both"):
        path = os.path.join(out_dir, stem + ".json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, sort_keys=True)
        written.append(path)
    if fmt in ("md", "both"):
        path = os.path.join(out_dir, stem + ".md")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(render_markdown(report))
        written.append(path)
    return written


def main(argv=None):
    parser = build_parser()
    options = parser.parse_args(argv)
    token_hex = None
    try:
        ordered = validate_options(options)
    except BenchError as problem:
        sys.stderr.write(f"battery-bench: {problem}\n")
        return problem.code

    adb = Adb(options.serial, options.dry_run, options.root_method)
    config = {
        "duration_min": options.duration,
        "settle_min": options.settle,
        "sample_sec": options.sample,
        "workload": options.workload,
        "workload_period_sec": options.workload_period,
        "phases": ordered,
        "drive": not options.no_drive,
        "allow_screen_on": options.allow_screen_on,
        "port": options.port,
    }

    if options.dry_run:
        print(f"battery-bench {HARNESS_VERSION} plan")
        print(json.dumps(config, indent=2, sort_keys=True))
        adb.shell(SAMPLE_SCRIPT)
        adb.shell(RADIO_SCRIPT)
        for name in ordered:
            print(
                f"phase {name}: drive {list(PHASE_PLAN[name]['commands'])}, "
                f"settle {options.settle} min, measure {options.duration} min",
            )
        print(READ_ONLY_NOTE)
        print(SLEEP_HINT)
        return EXIT_OK

    local_port = None
    workload = None
    restore = None
    try:
        connected = adb.devices()
        if not connected:
            raise BenchError("no adb device is connected", EXIT_NO_DEVICE)
        if options.serial is None and len(connected) > 1:
            raise BenchError("more than one device is connected; pass --serial", EXIT_NO_DEVICE)
        if options.serial is None:
            adb.serial = connected[0]

        device = describe_device(adb)
        preflight = collect_sample(adb)
        if preflight["battery"]["powered"]:
            raise BenchError(
                "a charger is attached; unplug the device before measuring", EXIT_INVALID_PHASE,
            )
        state = preflight.get("wakefulness")
        if state is not None and state not in ASLEEP_STATES and not options.allow_screen_on:
            raise BenchError(f"the screen is {state}. {SLEEP_HINT}", EXIT_SCREEN_ON)

        status = None
        if not options.no_drive:
            token_hex = adb.read_token()
            local_port = _to_int(adb.forward(options.port))
            if not local_port:
                raise BenchError("adb forward failed", EXIT_NO_DEVICE)
            status = daemon_status("127.0.0.1", local_port, token_hex)
            device["daemon_version"] = status.get("version")
            restore = (status.get("state"), bool(status.get("keep_awake")))

        adb.shell("dumpsys batterystats --reset", timeout=120)
        started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        phases = []
        worst = EXIT_OK

        for name in ordered:
            plan = PHASE_PLAN[name]
            if options.no_drive:
                sys.stderr.write(
                    f"battery-bench: put the device in the {name} state "
                    f"({', '.join(plan['commands'])}) and press enter\n",
                )
                sys.stdin.readline()
            else:
                send_commands("127.0.0.1", local_port, token_hex, plan["commands"])
            if name == "active" and options.workload == "pty" and not options.no_drive:
                workload = PtyWorkload(
                    "127.0.0.1", local_port, token_hex, options.workload_period,
                )
                workload.start()

            sys.stderr.write(f"battery-bench: phase {name} settling\n")
            time.sleep(options.settle * 60)
            phase_status = None
            if not options.no_drive:
                phase_status = daemon_status("127.0.0.1", local_port, token_hex)
            assert_precondition(
                name, phase_status, collect_sample(adb), options.allow_screen_on,
            )

            samples = []
            deadline = time.monotonic() + options.duration * 60
            while True:
                samples.append(collect_sample(adb))
                if time.monotonic() >= deadline:
                    break
                time.sleep(options.sample)

            phase = summarize_phase(name, samples, device.get("boot_id"), config)
            phase["radio"] = adb.shell(RADIO_SCRIPT).strip() or None
            phase["wakelock_partial_sec"] = parse_batterystats_wakelock_seconds(
                adb.shell("dumpsys batterystats", timeout=180),
            )
            if workload is not None and name == "active":
                phase["workload_bursts"] = workload.bursts
                if workload.error is not None:
                    phase["notes"].append(f"workload driver error: {workload.error}")
                workload.stop()
                workload = None
            phases.append(phase)
            if phase["exit_code"] != EXIT_OK:
                worst = phase["exit_code"]
                break

        report = build_report(device, config, phases, options.label, started_at)
        for path in write_report(report, options.out, options.format, started_at, options.label):
            sys.stderr.write(f"battery-bench: wrote {path}\n")
        return worst
    except BenchError as problem:
        sys.stderr.write(f"battery-bench: {redact(problem, token_hex)}\n")
        return problem.code if problem.code != EXIT_OK else EXIT_NO_DEVICE
    finally:
        if workload is not None:
            workload.stop()
        if restore is not None and local_port is not None and token_hex is not None:
            wanted_state, wanted_keep = restore
            commands = []
            if wanted_state == "running":
                commands.append("START")
            else:
                commands.append("STOP")
            commands.append("KEEP_AWAKE on" if wanted_keep else "KEEP_AWAKE off")
            try:
                send_commands("127.0.0.1", local_port, token_hex, commands)
            except (BenchError, OSError):
                sys.stderr.write("battery-bench: could not restore the container state\n")
        if local_port is not None:
            adb.remove_forward(local_port)


if __name__ == "__main__":
    raise SystemExit(main())
