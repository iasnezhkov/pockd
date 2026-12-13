#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.dirname(TESTS_DIR)
HARNESS = os.path.join(TOOLS_DIR, "battery-bench.py")

TOKEN = ("00112233445566778899aabbccddeeff" * 2)

DUMPSYS_BATTERY = """Current Battery Service state:
  AC powered: false
  USB powered: false
  Wireless powered: false
  Dock powered: false
  Max charging current: 0
  status: 3
  health: 2
  present: true
  level: 78
  scale: 100
  voltage: 3912
  temperature: 291
  technology: Li-ion
  Charge counter: 3015400
"""

DUMPSYS_BATTERY_PLUGGED = DUMPSYS_BATTERY.replace("AC powered: false", "AC powered: true")

DUMPSYS_POWER_HOLDING = """Power Manager State:
  mWakefulness=Asleep
  mWakefulnessChanging=false
Wake Locks: size=1
  PARTIAL_WAKE_LOCK              'Linux:AgentWakeLock' ON_AFTER_RELEASE (uid=10234, pid=5512)
"""

DUMPSYS_POWER_IDLE = """Power Manager State:
  mWakefulness=Dozing
Wake Locks: size=0
"""

DUMPSYS_POWER_AWAKE = """Power Manager State:
  mWakefulness=Awake
Wake Locks: size=0
"""

THERMAL_DUMP = """/sys/class/thermal/thermal_zone0 cpu-0-0 41200
/sys/class/thermal/thermal_zone1 skin-therm 33000
/sys/class/thermal/thermal_zone2 tsens_tz_sensor0 45000
/sys/class/thermal/thermal_zone3 battery 30100
/sys/class/thermal/thermal_zone4 wifi 29000
"""

BATTERYSTATS = """Statistics since last charge:
  Wake lock dev.nonbiri.pockd Linux:AgentWakeLock: 1h 2m 3s partial (12 times)
  Wake lock com.other.app SomethingElse: 5s partial (1 times)
"""


def load_harness():
    spec = importlib.util.spec_from_file_location("pockd_battery_bench", HARNESS)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


bench = load_harness()


def sample_text(power=DUMPSYS_POWER_IDLE, battery=DUMPSYS_BATTERY, uptime=1000.0,
                boot_id="b0", charge_counter=3015400, current_now=-71400):
    return "\n".join(
        [
            f"ps_charge_counter={charge_counter}",
            f"ps_current_now={current_now}",
            "ps_capacity=78",
            "ps_temp=291",
            "ps_voltage_now=3912000",
            "ps_charge_full=4850000",
            f"uptime={uptime}",
            f"boot_id={boot_id}",
            "---dumpsys-battery---",
            battery,
            "---dumpsys-power---",
            power,
            "---thermal---",
            THERMAL_DUMP,
        ],
    )


class ParserTests(unittest.TestCase):
    def test_parses_dumpsys_battery(self):
        parsed = bench.parse_dumpsys_battery(DUMPSYS_BATTERY)
        self.assertEqual(78, parsed["level"])
        self.assertEqual(100, parsed["scale"])
        self.assertEqual(29.1, parsed["temperature_c"])
        self.assertEqual(3912, parsed["voltage_mv"])
        self.assertEqual(3015400, parsed["charge_counter_uah"])
        self.assertFalse(parsed["powered"])
        self.assertEqual([], parsed["sources"])

        plugged = bench.parse_dumpsys_battery(DUMPSYS_BATTERY_PLUGGED)
        self.assertTrue(plugged["powered"])
        self.assertEqual(["AC"], plugged["sources"])

    def test_parses_wakefulness(self):
        self.assertEqual("Asleep", bench.parse_wakefulness(DUMPSYS_POWER_HOLDING))
        self.assertEqual("Dozing", bench.parse_wakefulness(DUMPSYS_POWER_IDLE))
        self.assertEqual("Awake", bench.parse_wakefulness(DUMPSYS_POWER_AWAKE))
        self.assertIsNone(bench.parse_wakefulness("Power Manager State:\n  nothing here\n"))

    def test_detects_the_agent_wake_lock(self):
        self.assertTrue(bench.detects_agent_wake_lock(DUMPSYS_POWER_HOLDING))
        self.assertFalse(bench.detects_agent_wake_lock(DUMPSYS_POWER_IDLE))

    def test_parses_batterystats_wakelock_seconds(self):
        self.assertEqual(3723.0, bench.parse_batterystats_wakelock_seconds(BATTERYSTATS))
        self.assertAlmostEqual(
            3723.0,
            bench.parse_batterystats_wakelock_seconds(
                "Wake lock dev.nonbiri.pockd Linux:AgentWakeLock: 1h 2m 3s partial",
            ),
        )
        self.assertIsNone(bench.parse_batterystats_wakelock_seconds("nothing in here"))

    def test_parses_thermal_zones_and_filters_them(self):
        zones = bench.parse_thermal_zones(THERMAL_DUMP)
        self.assertEqual(41.2, zones["cpu-0-0"])
        self.assertEqual(33.0, zones["skin-therm"])
        self.assertEqual(30.1, zones["battery"])
        self.assertNotIn("tsens_tz_sensor0", zones)
        self.assertNotIn("wifi", zones)

    def test_parses_a_whole_sample(self):
        parsed = bench.parse_sample(sample_text(power=DUMPSYS_POWER_HOLDING))
        self.assertEqual(3015400, parsed["charge_counter_uah"])
        self.assertEqual(78, parsed["capacity_pct"])
        self.assertEqual(29.1, parsed["battery_temp_c"])
        self.assertEqual("Asleep", parsed["wakefulness"])
        self.assertTrue(parsed["agent_wake_lock"])
        self.assertEqual("b0", parsed["boot_id"])
        self.assertEqual(4850000, parsed["charge_full_uah"])


class MetricTests(unittest.TestCase):
    def test_computes_mah_and_ma_from_charge_counter(self):
        metrics = bench.charge_metrics(3015400, 3015400 - 23400, 1200)
        self.assertEqual(-23400, metrics["delta_uah"])
        self.assertAlmostEqual(-23.4, metrics["mah"], places=1)
        self.assertAlmostEqual(-70.2, metrics["ma_avg"], places=1)

    def test_rejects_a_window_shorter_than_the_minimum(self):
        buffer = io.StringIO()
        saved = sys.stderr
        sys.stderr = buffer
        try:
            code = bench.main(["--duration", "1", "--dry-run"])
        finally:
            sys.stderr = saved
        self.assertEqual(bench.EXIT_USAGE, code)
        self.assertIn("at least 5 minutes", buffer.getvalue())

    def test_flags_a_noisy_phase_when_endpoint_and_slope_disagree(self):
        samples = [
            bench.parse_sample(sample_text(uptime=0.0, charge_counter=3000000)),
            bench.parse_sample(sample_text(uptime=300.0, charge_counter=2980000)),
            bench.parse_sample(sample_text(uptime=600.0, charge_counter=2960000)),
            bench.parse_sample(sample_text(uptime=900.0, charge_counter=2940000)),
            bench.parse_sample(sample_text(uptime=1200.0, charge_counter=2998000)),
        ]
        phase = bench.summarize_phase("idle", samples, "b0", {"allow_screen_on": False})
        self.assertAlmostEqual(-6.0, phase["ma_avg"], places=1)
        self.assertAlmostEqual(-52.8, phase["ma_slope"], places=1)
        self.assertTrue(any("noisy" in note for note in phase["notes"]))
        self.assertTrue(bench.flag_noisy(-70.0, -40.0))
        self.assertFalse(bench.flag_noisy(-70.0, -69.0))
        self.assertFalse(bench.flag_noisy(None, -40.0))

    def test_invalidates_a_phase_when_a_charger_appears(self):
        samples = [
            bench.parse_sample(sample_text(uptime=0.0, charge_counter=3000000)),
            bench.parse_sample(
                sample_text(
                    uptime=1200.0, charge_counter=2990000, battery=DUMPSYS_BATTERY_PLUGGED,
                ),
            ),
        ]
        phase = bench.summarize_phase("idle", samples, "b0", {"allow_screen_on": False})
        self.assertFalse(phase["valid"])
        self.assertEqual(bench.EXIT_INVALID_PHASE, phase["exit_code"])
        self.assertTrue(any("charger" in note for note in phase["notes"]))

    def test_invalidates_a_phase_on_a_boot_id_change(self):
        samples = [
            bench.parse_sample(sample_text(uptime=0.0, boot_id="b0")),
            bench.parse_sample(sample_text(uptime=1200.0, boot_id="b1")),
        ]
        phase = bench.summarize_phase("idle", samples, "b0", {"allow_screen_on": False})
        self.assertFalse(phase["valid"])
        self.assertEqual(bench.EXIT_INVALID_PHASE, phase["exit_code"])
        self.assertTrue(any("rebooted" in note for note in phase["notes"]))

    def test_invalidates_a_phase_when_the_screen_wakes(self):
        samples = [
            bench.parse_sample(sample_text(uptime=0.0)),
            bench.parse_sample(sample_text(uptime=1200.0, power=DUMPSYS_POWER_AWAKE)),
        ]
        strict = bench.summarize_phase("idle", samples, "b0", {"allow_screen_on": False})
        self.assertFalse(strict["valid"])
        self.assertEqual(bench.EXIT_SCREEN_ON, strict["exit_code"])
        lenient = bench.summarize_phase("idle", samples, "b0", {"allow_screen_on": True})
        self.assertTrue(lenient["valid"])
        self.assertEqual(bench.EXIT_OK, lenient["exit_code"])


    def test_invalidates_a_phase_when_wakefulness_cannot_be_read(self):
        samples = [
            bench.parse_sample(sample_text(uptime=0.0, charge_counter=3000000)),
            bench.parse_sample(
                sample_text(uptime=1200.0, charge_counter=2990000, power=""),
            ),
        ]
        self.assertIsNone(samples[1]["wakefulness"])
        phase = bench.summarize_phase("idle", samples, "b0", {"allow_screen_on": False})
        self.assertFalse(phase["valid"])
        self.assertEqual(bench.EXIT_INVALID_PHASE, phase["exit_code"])
        self.assertTrue(any("wakefulness could not be read" in n for n in phase["notes"]))

    def test_an_unreadable_wakefulness_is_invalid_even_when_the_screen_is_allowed_on(self):
        samples = [
            bench.parse_sample(sample_text(uptime=0.0, charge_counter=3000000, power="")),
            bench.parse_sample(sample_text(uptime=1200.0, charge_counter=2990000, power="")),
        ]
        phase = bench.summarize_phase("idle", samples, "b0", {"allow_screen_on": True})
        self.assertFalse(phase["valid"])
        self.assertEqual(bench.EXIT_INVALID_PHASE, phase["exit_code"])

    def test_invalidates_a_phase_when_the_battery_section_cannot_be_read(self):
        samples = [
            bench.parse_sample(sample_text(uptime=0.0, charge_counter=3000000)),
            bench.parse_sample(
                sample_text(uptime=1200.0, charge_counter=2990000, battery=""),
            ),
        ]
        self.assertIsNone(samples[1]["battery"]["level"])
        self.assertFalse(samples[1]["battery"]["powered"])
        phase = bench.summarize_phase("idle", samples, "b0", {"allow_screen_on": False})
        self.assertFalse(phase["valid"])
        self.assertEqual(bench.EXIT_INVALID_PHASE, phase["exit_code"])
        self.assertTrue(any("battery section could not be read" in n for n in phase["notes"]))


class FrameTests(unittest.TestCase):
    def test_builds_an_attach_data_frame(self):
        self.assertEqual(
            b"\x01\x00\x00\x00\x08echo hi\n", bench.frame(bench.FRAME_DATA, b"echo hi\n"),
        )
        self.assertEqual(b"\x03\x00\x00\x00\x00", bench.frame(bench.FRAME_HEARTBEAT))

    def test_parses_a_frame_stream_with_a_split_header(self):
        stream = bench.frame(bench.FRAME_DATA, b"abc") + bench.frame(bench.FRAME_HEARTBEAT)
        whole = bench.FrameCodec()
        self.assertEqual(
            [(bench.FRAME_DATA, b"abc"), (bench.FRAME_HEARTBEAT, b"")], whole.feed(stream),
        )
        drip = bench.FrameCodec()
        collected = []
        for index in range(len(stream)):
            collected.extend(drip.feed(stream[index:index + 1]))
        self.assertEqual([(bench.FRAME_DATA, b"abc"), (bench.FRAME_HEARTBEAT, b"")], collected)

    def test_rejects_a_frame_longer_than_one_mib(self):
        with self.assertRaises(ValueError):
            bench.frame(bench.FRAME_DATA, b"x" * (bench.MAX_FRAME_PAYLOAD + 1))
        codec = bench.FrameCodec()
        with self.assertRaises(ValueError):
            codec.feed(b"\x01\x00\x10\x00\x01")


class HandshakeTests(unittest.TestCase):
    def test_verifies_the_server_proof_before_sending_the_client_proof(self):
        nonce = "aa" * 32
        server_nonce = "bb" * 32
        good = bench.server_proof(TOKEN, nonce, server_nonce)

        sent = []
        lines = iter([f"AUTH_CHALLENGE {server_nonce} {good}", "OK"])
        bench.perform_handshake(sent.append, lambda: next(lines), TOKEN, client_nonce=nonce)
        self.assertEqual(2, len(sent))
        self.assertEqual(f"AUTH_CHALLENGE {nonce}\n".encode(), sent[0])
        self.assertEqual(
            f"AUTH_PROOF {bench.client_proof(TOKEN, nonce, server_nonce)}\n".encode(), sent[1],
        )

        rejected = []
        bad = "c" * 64
        bad_lines = iter([f"AUTH_CHALLENGE {server_nonce} {bad}", "OK"])
        with self.assertRaises(bench.BenchError) as caught:
            bench.perform_handshake(
                rejected.append, lambda: next(bad_lines), TOKEN, client_nonce=nonce,
            )
        self.assertEqual(bench.EXIT_DAEMON, caught.exception.code)
        self.assertEqual(1, len(rejected))
        self.assertNotIn(b"AUTH_PROOF", rejected[0])

    def test_rejects_a_malformed_token(self):
        with self.assertRaises(bench.BenchError):
            bench.perform_handshake(lambda _data: None, lambda: "OK", "not-a-token")


class ReportTests(unittest.TestCase):
    def _report(self):
        device = {
            "model": "MindOne",
            "android": "15",
            "kernel": "6.1.0",
            "boot_id": "b0",
            "charge_full_uah": 4850000,
            "daemon_version": "0.3.0",
        }
        config = {
            "duration_min": 20,
            "settle_min": 2,
            "sample_sec": 30,
            "workload": "pty",
        }
        phases = []
        for name, counter_end in (
            ("baseline", 3000000 - 23400),
            ("idle", 3000000 - 24800),
            ("active", 3000000 - 44000),
        ):
            samples = [
                bench.parse_sample(sample_text(uptime=0.0, charge_counter=3000000)),
                bench.parse_sample(sample_text(uptime=1200.0, charge_counter=counter_end)),
            ]
            phases.append(
                bench.summarize_phase(name, samples, "b0", {"allow_screen_on": False}),
            )
        return bench.build_report(device, config, phases, "nightly", "2026-12-10T01:02:03Z")

    def test_report_json_matches_the_schema_version(self):
        report = self._report()
        self.assertEqual("pockd-battery-bench/1", report["schema"])
        self.assertEqual(bench.HARNESS_VERSION, report["harness_version"])
        required = {
            "name", "valid", "notes", "window_sec", "delta_uah", "mah", "ma_avg", "ma_slope",
            "pct_start", "pct_end", "current_now_ma_median", "voltage_mv_avg", "battery_temp_c",
            "thermal_c", "wakelock_partial_sec", "wakefulness", "samples",
        }
        for phase in report["phases"]:
            self.assertTrue(required.issubset(phase.keys()), sorted(required - phase.keys()))
        self.assertIn("projected_hours_to_empty", report["summary"])
        self.assertIsNotNone(report["summary"]["idle_overhead_ma"])
        self.assertIsNotNone(report["summary"]["active_overhead_ma"])
        self.assertEqual(len(bench.CAVEATS), len(report["caveats"]))
        encoded = json.dumps(report, sort_keys=True)
        self.assertIn("pockd-battery-bench/1", encoded)

    def test_renders_markdown_with_a_caveats_block(self):
        rendered = bench.render_markdown(self._report())
        self.assertIn("# pockd battery bench — nightly", rendered)
        self.assertIn("## Phases", rendered)
        self.assertIn("## Caveats", rendered)
        self.assertIn("| `baseline` |", rendered)
        self.assertIn("| `active` |", rendered)
        for caveat in bench.CAVEATS:
            self.assertIn(caveat, rendered)

    def test_never_writes_the_token_into_the_report(self):
        report = self._report()
        with tempfile.TemporaryDirectory() as out:
            written = bench.write_report(report, out, "both", "2026-12-10T01:02:03Z", "nightly")
            self.assertEqual(2, len(written))
            for path in written:
                with open(path, encoding="utf-8") as handle:
                    body = handle.read()
                self.assertNotIn(TOKEN, body)
                self.assertNotIn(TOKEN.upper(), body)
        self.assertNotIn(TOKEN, json.dumps(report, sort_keys=True))
        self.assertNotIn(TOKEN, bench.render_markdown(report))
        self.assertEqual(
            "proof <redacted> done", bench.redact(f"proof {TOKEN} done", TOKEN),
        )


class OptionTests(unittest.TestCase):
    def _options(self, argv):
        return bench.build_parser().parse_args(argv)

    def test_orders_and_validates_the_requested_phases(self):
        self.assertEqual(
            ["baseline", "idle", "active"],
            bench.validate_options(self._options(["--phases", "active,baseline,idle"])),
        )
        self.assertEqual(
            ["idle"], bench.validate_options(self._options(["--phases", "idle"])),
        )
        with self.assertRaises(bench.BenchError) as caught:
            bench.validate_options(self._options(["--phases", "screen"]))
        self.assertEqual(bench.EXIT_USAGE, caught.exception.code)
        with self.assertRaises(bench.BenchError):
            bench.validate_options(self._options(["--phases", ""]))
        with self.assertRaises(bench.BenchError):
            bench.validate_options(self._options(["--sample", "1"]))
        with self.assertRaises(bench.BenchError):
            bench.validate_options(self._options(["--port", "0"]))
        with self.assertRaises(bench.BenchError):
            bench.validate_options(self._options(["--label", "rm -rf /; echo"]))

    def test_the_dry_run_never_wakes_the_screen(self):
        buffer = io.StringIO()
        saved_out, saved_err = sys.stdout, sys.stderr
        sys.stdout = buffer
        sys.stderr = io.StringIO()
        try:
            code = bench.main(["--dry-run", "--label", "plan check"])
        finally:
            sys.stdout, sys.stderr = saved_out, saved_err
        printed = buffer.getvalue()
        self.assertEqual(bench.EXIT_OK, code)
        self.assertIn(f"battery-bench {bench.HARNESS_VERSION} plan", printed)
        self.assertIn("dumpsys power", printed)
        self.assertIn(bench.READ_ONLY_NOTE, printed)
        self.assertIn("KEYCODE_SLEEP", printed)

    def test_the_phase_plan_asserts_its_preconditions(self):
        running = {"state": "running", "keep_awake": True, "sessions": 1}
        holding = bench.parse_sample(sample_text(power=DUMPSYS_POWER_HOLDING))
        bench.assert_precondition("active", running, holding, False)
        with self.assertRaises(bench.BenchError) as caught:
            bench.assert_precondition("baseline", {"state": "running"}, holding, False)
        self.assertEqual(bench.EXIT_INVALID_PHASE, caught.exception.code)
        idle_sample = bench.parse_sample(sample_text(power=DUMPSYS_POWER_IDLE))
        with self.assertRaises(bench.BenchError):
            bench.assert_precondition("active", running, idle_sample, False)
        with self.assertRaises(bench.BenchError):
            bench.assert_precondition(
                "idle", {"state": "running", "keep_awake": False, "sessions": 0}, idle_sample,
                False,
            )
        awake = bench.parse_sample(sample_text(power=DUMPSYS_POWER_AWAKE))
        with self.assertRaises(bench.BenchError) as caught:
            bench.assert_precondition("baseline", {"state": "stopped"}, awake, False)
        self.assertEqual(bench.EXIT_SCREEN_ON, caught.exception.code)

    def test_the_harness_source_never_wakes_the_screen(self):
        with open(HARNESS, encoding="utf-8") as handle:
            source = handle.read()
        for forbidden in ("am start", "input keyevent", "svc power", "settings put", "wm size"):
            self.assertNotIn(forbidden, source)
        self.assertIn("KEYCODE_SLEEP", bench.SLEEP_HINT)
        self.assertIn(bench.SLEEP_HINT, bench.CAVEATS)


if __name__ == "__main__":
    unittest.main()
