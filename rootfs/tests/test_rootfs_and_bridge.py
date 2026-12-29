#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import ast
import fcntl
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOTFS_DIR = os.path.dirname(TESTS_DIR)
CONTAINER_DIR = os.path.dirname(ROOTFS_DIR)
DAEMON_DIR = os.path.join(CONTAINER_DIR, "daemon")
HOST_BINARY = os.path.join(DAEMON_DIR, "build", "pockd-host")
BUILD_SCRIPT = os.path.join(DAEMON_DIR, "build-daemon.sh")
BIN_DIR = os.path.join(ROOTFS_DIR, "bin")
OPEN_URL = os.path.join(BIN_DIR, "open-url")
XDG_OPEN = os.path.join(BIN_DIR, "xdg-open")
NOTIFY_ANDROID = os.path.join(BIN_DIR, "notify-android")
ASK_ANDROID = os.path.join(BIN_DIR, "ask-android")
KEEP_AWAKE = os.path.join(BIN_DIR, "keep-awake")
POCKD_KIT = os.path.join(BIN_DIR, "pockd-kit")
RUNTIME_BUILD_RS = os.path.join(DAEMON_DIR, "crates", "pockd-runtime", "build.rs")
BUILD_ROOTFS = os.path.join(ROOTFS_DIR, "build-rootfs.py")
INSTALL_SCRIPT = os.path.join(CONTAINER_DIR, "install.sh")
INSTALL_HANDOFF_SCRIPT = os.path.join(CONTAINER_DIR, "install-handoff.sh")
BUILD_HANDOFF_PYZ = os.path.join(CONTAINER_DIR, "tools", "build-handoff-pyz.py")

TOKEN = ("00112233445566778899aabbccddeeff" * 2)

sys.path.insert(0, BIN_DIR)
import pockd_bridge as bridge


def build_rootfs_module():
    spec = importlib.util.spec_from_file_location("pockd_build_rootfs", BUILD_ROOTFS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def kit_module():
    loader = importlib.machinery.SourceFileLoader("pockd_kit_helper", POCKD_KIT)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def read_text(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


KIT_ID_PATTERN = r"^[a-z][a-z0-9-]{1,18}$"
KIT_CATALOG_IDS = ["agy", "claude-code", "codex", "core-dev-stack", "opencode", "zai-glm"]

FRAME_DATA = 0x01
FRAME_RESIZE = 0x02
FRAME_HEARTBEAT = 0x03
FRAME_EXIT = 0x04
FRAME_ERROR = 0x05

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_TRANSPORT = 3
EXIT_REJECTED = 4
EXIT_TIMEOUT = 5

REQUIRED_PACKAGES = [
    "tmux",
    "git",
    "python3",
    "curl",
    "ca-certificates",
    "openssh-client",
    "ripgrep",
    "jq",
    "nano",
    "sudo",
    "xz-utils",
]

_fixture = None


def encode_frame(frame_type, payload=b""):
    return bytes([frame_type]) + len(payload).to_bytes(4, "big") + payload


def encode_resize(cols, rows):
    return encode_frame(
        FRAME_RESIZE, cols.to_bytes(2, "big") + rows.to_bytes(2, "big")
    )


class ControlClient:
    def __init__(self, port, token=TOKEN, authenticate=True):
        self._socket = socket.create_connection(("127.0.0.1", port), timeout=5)
        self._buffer = b""
        if authenticate:
            self.send_line("AUTH " + token)
            reply = self.read_line(5)
            if reply != "OK":
                raise RuntimeError("authentication failed: %r" % reply)

    def send_line(self, text):
        self._socket.sendall((text + "\n").encode("utf-8"))

    def send_bytes(self, data):
        self._socket.sendall(data)

    def _pump(self, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        self._socket.settimeout(remaining)
        try:
            chunk = self._socket.recv(8192)
        except (socket.timeout, TimeoutError):
            return False
        except OSError:
            return False
        if not chunk:
            return False
        self._buffer += chunk
        return True

    def read_line(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                line = self._buffer[:newline]
                self._buffer = self._buffer[newline + 1 :]
                return line.decode("utf-8", "replace").rstrip("\r")
            if not self._pump(deadline):
                return None

    def read_frame(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if len(self._buffer) >= 5:
                frame_type = self._buffer[0]
                length = int.from_bytes(self._buffer[1:5], "big")
                if len(self._buffer) >= 5 + length:
                    payload = self._buffer[5 : 5 + length]
                    self._buffer = self._buffer[5 + length :]
                    return frame_type, payload
            if not self._pump(deadline):
                return None, None

    def command(self, text, timeout=5):
        self.send_line(text)
        return self.read_line(timeout)

    def subscribe(self):
        reply = self.command("SUBSCRIBE")
        if reply != "OK":
            raise RuntimeError("subscribe failed: %r" % reply)

    def read_event(self, timeout=5, skip_ping=True):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            line = self.read_line(remaining)
            if line is None:
                return None
            try:
                event = json.loads(line)
            except ValueError:
                return None
            if skip_ping and event.get("event") == "ping":
                continue
            return event

    def collect_pty_text(self, marker, timeout=10):
        deadline = time.monotonic() + timeout
        text = ""
        while time.monotonic() < deadline:
            frame_type, payload = self.read_frame(max(0.2, deadline - time.monotonic()))
            if frame_type is None:
                continue
            if frame_type == FRAME_DATA:
                text += payload.decode("utf-8", "replace")
                if marker in text:
                    return text
        return text

    def close(self):
        try:
            self._socket.close()
        except OSError:
            pass


class DaemonFixture:
    def __init__(self):
        self.work_dir = tempfile.mkdtemp(prefix="pockd-rootfs-test-")
        self.token_path = os.path.join(self.work_dir, "token")
        self.bridge_path = os.path.join(self.work_dir, "bridge.sock")
        self.port_path = os.path.join(self.work_dir, "port")
        self.resolv_path = os.path.join(self.work_dir, "resolv.conf")
        self.log_path = os.path.join(self.work_dir, "daemon.log")
        self.process = None
        self.port = 0

    def start(self):
        with open(self.token_path, "w", encoding="utf-8") as handle:
            handle.write(TOKEN + "\n")
        os.chmod(self.token_path, 0o600)

        command = [
            HOST_BINARY,
            "--host-pty",
            "--host-shell",
            "/bin/sh",
            "--tcp",
            "0",
            "--token-file",
            self.token_path,
            "--bridge-socket",
            self.bridge_path,
            "--port-file",
            self.port_path,
            "--resolv-path",
            self.resolv_path,
            "--dns",
            "9.9.9.9",
            "--dns",
            "9.9.9.9",
            "--dns",
            "not-an-address",
            "--distro",
            "debian",
        ]
        self.log_handle = open(self.log_path, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            command, stdout=self.log_handle, stderr=subprocess.STDOUT
        )

        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("daemon exited early:\n" + self.read_log())
            if os.path.exists(self.port_path) and os.path.exists(self.bridge_path):
                with open(self.port_path, "r", encoding="utf-8") as handle:
                    text = handle.read().strip()
                if text.isdigit() and int(text) > 0:
                    self.port = int(text)
                    return
            time.sleep(0.05)
        raise RuntimeError("daemon did not become ready:\n" + self.read_log())

    def read_log(self):
        try:
            with open(self.log_path, "r", encoding="utf-8") as handle:
                return handle.read()
        except OSError:
            return ""

    def cli_environment(self, socket_path=None):
        environment = os.environ.copy()
        environment["POCKD_BRIDGE_SOCK"] = socket_path or self.bridge_path
        return environment

    def run_cli(self, program, arguments, socket_path=None, timeout=20):
        return subprocess.run(
            [program] + arguments,
            env=self.cli_environment(socket_path),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        try:
            self.log_handle.close()
        except (OSError, AttributeError):
            pass
        shutil.rmtree(self.work_dir, ignore_errors=True)


def ensure_host_binary():
    if os.access(HOST_BINARY, os.X_OK):
        return
    build_dir = os.path.dirname(HOST_BINARY)
    os.makedirs(build_dir, exist_ok=True)
    lock_path = os.path.join(build_dir, ".pockd-host-build.lock")
    with open(lock_path, "w", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        if os.access(HOST_BINARY, os.X_OK):
            return
        completed = subprocess.run(
            ["bash", BUILD_SCRIPT, "--fast", "--host-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0 or not os.access(HOST_BINARY, os.X_OK):
            raise RuntimeError(
                "cannot build %s\nstdout:\n%s\nstderr:\n%s"
                % (HOST_BINARY, completed.stdout, completed.stderr)
            )


def setUpModule():
    global _fixture
    ensure_host_binary()
    _fixture = DaemonFixture()
    _fixture.start()


def tearDownModule():
    global _fixture
    if _fixture is not None:
        _fixture.stop()
        _fixture = None


class BridgeTestCase(unittest.TestCase):
    def setUp(self):
        self.fixture = _fixture
        self.subscriber = ControlClient(self.fixture.port)
        self.subscriber.subscribe()

    def tearDown(self):
        self.subscriber.close()

    def assertNoEvent(self, timeout=0.6):
        event = self.subscriber.read_event(timeout=timeout)
        self.assertIsNone(event, "unexpected event %r" % (event,))


class OpenUrlTests(BridgeTestCase):
    def test_valid_url_reaches_the_subscriber(self):
        url = "http://127.0.0.1:8777/board?tab=tasks"
        result = self.fixture.run_cli(OPEN_URL, [url])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertIn("opened " + url, result.stdout)

        event = self.subscriber.read_event()
        self.assertIsNotNone(event, "no open_url event arrived")
        self.assertEqual(event["event"], "open_url")
        self.assertEqual(event["url"], url)
        self.assertIsInstance(event["ts"], int)
        self.assertEqual(sorted(event.keys()), ["event", "ts", "url"])

    def test_https_url_is_accepted(self):
        result = self.fixture.run_cli(OPEN_URL, ["https://nonbiri.dev/pockd", "--quiet"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertEqual(result.stdout, "")
        event = self.subscriber.read_event()
        self.assertEqual(event["url"], "https://nonbiri.dev/pockd")

    def test_maximum_length_url_is_accepted(self):
        url = "http://h/" + "a" * (2048 - len("http://h/"))
        self.assertEqual(len(url), 2048)
        result = self.fixture.run_cli(OPEN_URL, [url, "--quiet"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        event = self.subscriber.read_event()
        self.assertEqual(event["url"], url)

    def test_rejected_schemes(self):
        for url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ftp://example.org/x",
            "intent://scan",
            "data:text/html,hi",
            "//example.org/x",
        ]:
            with self.subTest(url=url):
                result = self.fixture.run_cli(OPEN_URL, [url])
                self.assertEqual(result.returncode, EXIT_USAGE, result.stdout)
                self.assertIn("scheme must be http or https", result.stderr)
        self.assertNoEvent()

    def test_rejected_shapes(self):
        cases = [
            ("http://", "url has no host"),
            ("http:///path", "url has no host"),
            ("http://host/a b", "unsafe character"),
            ("http://host/a\tb", "unsafe character"),
            ("http://host/<script>", "unsafe character"),
            ("http://h/" + "a" * 2048, "exceeds 2048 characters"),
            ("", "url is empty"),
        ]
        for url, expected in cases:
            with self.subTest(url=url[:40]):
                result = self.fixture.run_cli(OPEN_URL, [url])
                self.assertEqual(result.returncode, EXIT_USAGE, result.stdout)
                self.assertIn(expected, result.stderr)
        self.assertNoEvent()

    def test_missing_argument_is_a_usage_error(self):
        result = self.fixture.run_cli(OPEN_URL, [])
        self.assertEqual(result.returncode, EXIT_USAGE)
        self.assertIn("usage", result.stderr.lower())

    def test_unreachable_socket_is_a_transport_error(self):
        missing = os.path.join(self.fixture.work_dir, "absent.sock")
        result = self.fixture.run_cli(
            OPEN_URL, ["http://127.0.0.1/x", "--socket", missing], socket_path=missing
        )
        self.assertEqual(result.returncode, EXIT_TRANSPORT, result.stdout)
        self.assertIn("does not exist", result.stderr)

    def test_xdg_open_forwards_oauth_url_quietly(self):
        oauth_url = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            "?client_id=test&redirect_uri=http%3A%2F%2F127.0.0.1%3A43210%2Fcallback"
            "&response_type=code&scope=openid%20email&code_challenge=abc_123-XYZ"
        )
        result = self.fixture.run_cli(XDG_OPEN, [oauth_url])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertEqual(result.stdout, "")
        event = self.subscriber.read_event()
        self.assertIsNotNone(event)
        self.assertEqual(event["event"], "open_url")
        self.assertEqual(event["url"], oauth_url)

    def test_extract_localhost_callback_port(self):
        loader = importlib.machinery.SourceFileLoader("open_url_mod", OPEN_URL)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)

        claude_url = (
            "https://claude.com/cai/oauth/authorize?code=true&client_id=test"
            "&redirect_uri=http%3A%2F%2Flocalhost%3A40989%2Fcallback"
        )
        google_url = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            "?redirect_uri=http%3A%2F%2F127.0.0.1%3A43210%2Fcallback"
        )
        remote_url = (
            "https://claude.ai/oauth/authorize?redirect_uri=https%3A%2F%2Fclaude.ai%2Foauth%2Fcode%2Fcallback"
        )
        self.assertEqual(module.extract_localhost_callback_port(claude_url), 40989)
        self.assertEqual(module.extract_localhost_callback_port(google_url), 43210)
        self.assertIsNone(module.extract_localhost_callback_port(remote_url))
        self.assertIsNone(module.extract_localhost_callback_port("https://example.com/"))

    def test_watch_port_emits_focus_app_when_port_closes(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            free_port = sock.getsockname()[1]
        result = self.fixture.run_cli(OPEN_URL, ["--watch-port", str(free_port), "--watch-timeout", "3"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        event = self.subscriber.read_event(timeout=5)
        self.assertIsNotNone(event, "no focus_app event arrived")
        self.assertEqual(event["event"], "focus_app")


class NotifyTests(BridgeTestCase):
    def test_full_notification(self):
        result = self.fixture.run_cli(
            NOTIFY_ANDROID,
            [
                "Page is ready",
                "--body",
                "Pocket Workbench built in 42 seconds",
                "--url",
                "http://127.0.0.1:8777/",
                "--tag",
                "pockd.demo.web",
            ],
        )
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        event = self.subscriber.read_event()
        self.assertEqual(event["event"], "notify")
        self.assertEqual(event["title"], "Page is ready")
        self.assertEqual(event["body"], "Pocket Workbench built in 42 seconds")
        self.assertEqual(event["url"], "http://127.0.0.1:8777/")
        self.assertEqual(event["tag"], "pockd.demo.web")
        self.assertEqual(sorted(event.keys()), ["body", "event", "tag", "title", "ts", "url"])

    def test_positional_body_is_joined(self):
        result = self.fixture.run_cli(NOTIFY_ANDROID, ["Title", "two", "word", "body"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        event = self.subscriber.read_event()
        self.assertEqual(event["body"], "two word body")

    def test_minimal_notification_omits_url_and_tag(self):
        result = self.fixture.run_cli(NOTIFY_ANDROID, ["Only a title", "--quiet"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        event = self.subscriber.read_event()
        self.assertEqual(event["body"], "")
        self.assertNotIn("url", event)
        self.assertNotIn("tag", event)

    def test_multiline_body_is_preserved(self):
        result = self.fixture.run_cli(NOTIFY_ANDROID, ["Report", "--body", "first\nsecond"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        event = self.subscriber.read_event()
        self.assertEqual(event["body"], "first\nsecond")

    def test_quotes_are_escaped_on_the_wire(self):
        result = self.fixture.run_cli(NOTIFY_ANDROID, ['Build "done"', "--quiet"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        event = self.subscriber.read_event()
        self.assertEqual(event["title"], 'Build "done"')

    def test_rejected_arguments(self):
        cases = [
            ([""], "title must have at least 1 character"),
            (["t" * 121], "title exceeds 120 characters"),
            (["ok", "--body", "b" * 501], "body exceeds 500 characters"),
            (["ok", "--body", "tab\there"], "body contains a control character"),
            (["ok", "--tag", "bad tag"], "tag allows only letters"),
            (["ok", "--tag", "t" * 65], "tag exceeds 64 characters"),
            (["ok", "--url", "javascript:alert(1)"], "scheme must be http or https"),
            (["ok", "positional", "--body", "option"], "not both"),
        ]
        for arguments, expected in cases:
            with self.subTest(arguments=arguments[:1]):
                result = self.fixture.run_cli(NOTIFY_ANDROID, arguments)
                self.assertEqual(result.returncode, EXIT_USAGE, result.stdout)
                self.assertIn(expected, result.stderr)
        self.assertNoEvent()

    def test_missing_title_is_a_usage_error(self):
        result = self.fixture.run_cli(NOTIFY_ANDROID, [])
        self.assertEqual(result.returncode, EXIT_USAGE)


class AskAndroidTests(BridgeTestCase):
    def test_choices_and_reply_roundtrip(self):
        replier = ControlClient(self.fixture.port)
        self.addCleanup(replier.close)
        proc = subprocess.Popen(
            [
                ASK_ANDROID,
                "Pick theme",
                "--body",
                "OLED or amber?",
                "--choice",
                "OLED Dark",
                "--choice",
                "Warm Amber",
                "--timeout",
                "15",
                "--tag",
                "agent:theme",
            ],
            env=self.fixture.cli_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            event = self.subscriber.read_event(timeout=5)
            self.assertIsNotNone(event)
            self.assertEqual(event["event"], "ask")
            self.assertEqual(event["title"], "Pick theme")
            self.assertEqual(event["body"], "OLED or amber?")
            self.assertEqual(event["choices"], ["OLED Dark", "Warm Amber"])
            self.assertIs(event["allow_text"], True)
            self.assertEqual(event["timeout_sec"], 15)
            self.assertEqual(event["tag"], "agent:theme")
            ask_id = event["id"]

            reply_cmd = "BRIDGE_REPLY " + json.dumps(
                {"id": ask_id, "reply": "OLED Dark"}, separators=(",", ":")
            )
            self.assertEqual(replier.command(reply_cmd), "OK")
            stdout, stderr = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, EXIT_OK, stderr)
            self.assertEqual(stdout, "OLED Dark\n")

            closed = self.subscriber.read_event(timeout=5)
            self.assertIsNotNone(closed)
            self.assertEqual(closed["event"], "ask_closed")
            self.assertEqual(closed["id"], ask_id)
            self.assertEqual(closed["reason"], "answered")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_json_output_and_no_text_flag(self):
        replier = ControlClient(self.fixture.port)
        self.addCleanup(replier.close)
        proc = subprocess.Popen(
            [
                ASK_ANDROID,
                "Confirm deploy",
                "--choice",
                "Allow",
                "--choice",
                "Deny",
                "--no-text",
                "--timeout",
                "15",
                "--json",
            ],
            env=self.fixture.cli_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            event = self.subscriber.read_event(timeout=5)
            self.assertIsNotNone(event)
            self.assertIs(event["allow_text"], False)
            ask_id = event["id"]

            reply_cmd = "BRIDGE_REPLY " + json.dumps(
                {"id": ask_id, "reply": "Allow"}, separators=(",", ":")
            )
            self.assertEqual(replier.command(reply_cmd), "OK")
            stdout, stderr = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, EXIT_OK, stderr)
            parsed = json.loads(stdout)
            self.assertIs(parsed["ok"], True)
            self.assertEqual(parsed["id"], ask_id)
            self.assertEqual(parsed["reply"], "Allow")

            closed = self.subscriber.read_event(timeout=5)
            self.assertEqual(closed["event"], "ask_closed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_the_ask_event_carries_the_calling_tmux_session(self):
        environment = self.fixture.cli_environment()
        environment["POCKD_SESSION"] = "work"
        result = subprocess.run(
            [ASK_ANDROID, "Quick check", "--timeout", "1"],
            env=environment,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, EXIT_TIMEOUT, result.stderr)
        ask_event = self.subscriber.read_event(timeout=5)
        self.assertEqual(ask_event["event"], "ask")
        self.assertEqual(ask_event["session"], "work")
        self.subscriber.read_event(timeout=5)

    def test_timeout_returns_exit_5_and_closes_ask(self):
        result = self.fixture.run_cli(ASK_ANDROID, ["Quick check", "--timeout", "1"], timeout=10)
        self.assertEqual(result.returncode, EXIT_TIMEOUT, result.stderr)
        self.assertIn("timed out", result.stderr)

        ask_event = self.subscriber.read_event(timeout=5)
        self.assertIsNotNone(ask_event)
        self.assertEqual(ask_event["event"], "ask")
        closed_event = self.subscriber.read_event(timeout=5)
        self.assertIsNotNone(closed_event)
        self.assertEqual(closed_event["event"], "ask_closed")
        self.assertEqual(closed_event["id"], ask_event["id"])
        self.assertEqual(closed_event["reason"], "timeout")

    def test_rejected_arguments(self):
        cases = [
            ([""], "title must have at least 1 character"),
            (["t" * 121], "title exceeds 120 characters"),
            (["ok", "--body", "b" * 501], "body exceeds 500 characters"),
            (["ok", "--no-text"], "--no-text requires at least one --choice"),
            (
                ["ok", "--choice", "a", "--choice", "b", "--choice", "c", "--choice", "d"],
                "choices cannot exceed 3 items",
            ),
            (["ok", "--choice", ""], "choice must have at least 1 character"),
            (["ok", "--choice", "c" * 41], "choice exceeds 40 characters"),
            (["ok", "--timeout", "0"], "--timeout must be between 1 and 3600 seconds"),
            (["ok", "--timeout", "3601"], "--timeout must be between 1 and 3600 seconds"),
            (["ok", "--send-tmux=-bad"], "invalid --send-tmux target"),
            (["ok", "--send-tmux", "bad;id"], "invalid --send-tmux target"),
            (["ok", "positional", "--body", "option"], "not both"),
        ]
        for arguments, expected in cases:
            with self.subTest(arguments=arguments[:2]):
                result = self.fixture.run_cli(ASK_ANDROID, arguments)
                self.assertEqual(result.returncode, EXIT_USAGE, result.stdout)
                self.assertIn(expected, result.stderr)
        self.assertNoEvent()


class KeepAwakeTests(BridgeTestCase):
    def tearDown(self):
        self.fixture.run_cli(KEEP_AWAKE, ["off"])
        super().tearDown()

    def test_on_status_off_cycle(self):
        result = self.fixture.run_cli(KEEP_AWAKE, ["on"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertEqual(result.stdout, "on\n")
        event = self.subscriber.read_event()
        self.assertEqual(event["event"], "keep_awake")
        self.assertIs(event["keep_awake"], True)
        self.assertEqual(sorted(event.keys()), ["event", "keep_awake", "ts"])

        result = self.fixture.run_cli(KEEP_AWAKE, ["status"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertEqual(result.stdout, "on\n")
        event = self.subscriber.read_event()
        self.assertIs(event["keep_awake"], True)

        result = self.fixture.run_cli(KEEP_AWAKE, ["off"])
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertEqual(result.stdout, "off\n")
        event = self.subscriber.read_event()
        self.assertIs(event["keep_awake"], False)

    def test_invalid_action_is_rejected(self):
        result = self.fixture.run_cli(KEEP_AWAKE, ["maybe"])
        self.assertEqual(result.returncode, EXIT_USAGE)
        self.assertIn("invalid choice", result.stderr)
        self.assertNoEvent()


class ControlProtocolTests(unittest.TestCase):
    def setUp(self):
        self.fixture = _fixture

    def test_wrong_token_is_rejected(self):
        client = ControlClient(self.fixture.port, token="f" * 64, authenticate=False)
        self.addCleanup(client.close)
        client.send_line("AUTH " + "f" * 64)
        self.assertEqual(client.read_line(5), "ERR unauthorized")

    def test_command_before_auth_is_rejected(self):
        client = ControlClient(self.fixture.port, authenticate=False)
        self.addCleanup(client.close)
        self.assertEqual(client.command("STATUS"), "ERR unauthorized")

    def test_ping_and_status(self):
        client = ControlClient(self.fixture.port)
        self.addCleanup(client.close)
        self.assertEqual(client.command("PING"), "PONG")

        reply = client.command("STATUS")
        self.assertTrue(reply.startswith("OK "), reply)
        status = json.loads(reply[3:])
        for key in ["state", "distro", "rootfs", "keep_awake", "sessions", "pid", "uptime_sec"]:
            self.assertIn(key, status)
        self.assertEqual(status["state"], "host-pty")
        self.assertEqual(status["distro"], "debian")
        self.assertIsInstance(status["sessions"], list)
        self.assertIsInstance(status["pid"], int)
        self.assertIsInstance(status["uptime_sec"], int)

    def test_sync_dns_writes_a_deduplicated_resolv_conf(self):
        client = ControlClient(self.fixture.port)
        self.addCleanup(client.close)
        self.assertEqual(client.command("SYNC_DNS"), "OK")
        with open(self.fixture.resolv_path, "r", encoding="utf-8") as handle:
            content = handle.read()
        self.assertEqual(content, "nameserver 9.9.9.9\noptions timeout:1 attempts:2\n")

    def test_sync_dns_accepts_explicit_servers(self):
        client = ControlClient(self.fixture.port)
        self.addCleanup(client.close)
        self.assertEqual(client.command("SYNC_DNS 103.5.140.7 103.5.140.8"), "OK")
        with open(self.fixture.resolv_path, "r", encoding="utf-8") as handle:
            content = handle.read()
        self.assertEqual(
            content,
            "nameserver 103.5.140.7\nnameserver 103.5.140.8\nnameserver 9.9.9.9\n"
            "options timeout:1 attempts:2\n",
        )
        self.assertNotIn("8.8.8.8", content)
        self.assertTrue(client.command("SYNC_DNS bogus").startswith("ERR "))

    def test_bridge_emit_shares_the_validator(self):
        client = ControlClient(self.fixture.port)
        self.addCleanup(client.close)
        subscriber = ControlClient(self.fixture.port)
        self.addCleanup(subscriber.close)
        subscriber.subscribe()

        self.assertEqual(
            client.command('BRIDGE_EMIT {"cmd":"notify","title":"From the app"}'), "OK"
        )
        event = subscriber.read_event()
        self.assertEqual(event["title"], "From the app")

        reply = client.command('BRIDGE_EMIT {"cmd":"open_url","url":"javascript:alert(1)"}')
        self.assertTrue(reply.startswith("ERR "), reply)
        reply = client.command("BRIDGE_EMIT not-json")
        self.assertTrue(reply.startswith("ERR "), reply)

    def test_unknown_command(self):
        client = ControlClient(self.fixture.port)
        self.addCleanup(client.close)
        self.assertEqual(client.command("TELEPORT"), "ERR unknown command")

    def test_attach_echo_and_resize(self):
        client = ControlClient(self.fixture.port)
        self.addCleanup(client.close)
        self.assertEqual(client.command("ATTACH probe 80 24"), "OK")

        client.send_bytes(encode_frame(FRAME_DATA, b"echo pockd-ready\n"))
        text = client.collect_pty_text("pockd-ready")
        self.assertIn("pockd-ready", text)

        lister = ControlClient(self.fixture.port)
        self.addCleanup(lister.close)
        reply = lister.command("LIST_SESSIONS")
        self.assertTrue(reply.startswith("OK "), reply)
        sessions = json.loads(reply[3:])["sessions"]
        names = [session["name"] for session in sessions]
        self.assertIn("probe", names)

        client.send_bytes(encode_resize(100, 40))
        time.sleep(0.2)
        client.send_bytes(encode_frame(FRAME_DATA, b"stty size\n"))
        text = client.collect_pty_text("40 100")
        self.assertIn("40 100", text)

        client.send_bytes(encode_frame(FRAME_DATA, b"exit 5\n"))
        exit_code = None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and exit_code is None:
            frame_type, payload = client.read_frame(0.5)
            if frame_type == FRAME_EXIT:
                exit_code = int.from_bytes(payload, "big", signed=True)
        self.assertEqual(exit_code, 5)

    def test_attach_rejects_a_bad_session_name(self):
        client = ControlClient(self.fixture.port)
        self.addCleanup(client.close)
        self.assertEqual(client.command("ATTACH ../escape 80 24"), "ERR invalid session name")
        self.assertEqual(client.command("ATTACH only 80"), "ERR expected ATTACH <session> <cols> <rows>")
        self.assertEqual(client.command("ATTACH good 0 24"), "ERR invalid cols")


class SessionEnvironmentTests(unittest.TestCase):
    def read_session(self, value):
        saved = os.environ.get("POCKD_SESSION")
        if value is None:
            os.environ.pop("POCKD_SESSION", None)
        else:
            os.environ["POCKD_SESSION"] = value
        try:
            return bridge.current_session()
        finally:
            if saved is None:
                os.environ.pop("POCKD_SESSION", None)
            else:
                os.environ["POCKD_SESSION"] = saved

    def test_a_valid_session_is_forwarded(self):
        for value in ("work", "main", "kit-core-dev-stack", "agent_1.work", "a"):
            with self.subTest(value=value):
                self.assertEqual(value, self.read_session(value))

    def test_an_unsafe_session_is_dropped(self):
        for value in (
            None,
            "",
            "bad name",
            "-lead",
            ".dot",
            "semi;colon",
            "quote'",
            "new\nline",
            "s" * 33,
            "unicode\u00e9",
            "slash/path",
            "$(id)",
        ):
            with self.subTest(value=value):
                self.assertEqual("", self.read_session(value))

    def test_the_session_limit_matches_the_daemon(self):
        self.assertEqual(32, bridge.MAX_SESSION_NAME_LENGTH)
        self.assertEqual("s" * 32, self.read_session("s" * 32))


class UrlValidationTests(unittest.TestCase):
    def test_accepted_shapes(self):
        for url in [
            "http://127.0.0.1:52341/",
            "http://127.0.0.1:52341/board?tab=1#top",
            "https://nonbiri.dev/pockd",
            "https://[::1]:8080/page",
            "http://localhost",
            "HTTP://127.0.0.1/",
        ]:
            with self.subTest(url=url):
                self.assertIsNone(bridge.validate_url(url))

    def test_rejects_userinfo_and_empty_hosts(self):
        for url, expected in [
            ("http://user@", "userinfo"),
            ("http://user@/path", "userinfo"),
            ("http://user@:8080/", "userinfo"),
            ("http://user:pass@host/x", "userinfo"),
            ("http://user@host:8080/x", "userinfo"),
            ("http://:8080/", "url has no host"),
            ("http://#x", "url has no host"),
            ("http://?q=1", "url has no host"),
            ("http://", "url has no host"),
            ("http:///path", "url has no host"),
            ("https://[]/x", "url has no host"),
        ]:
            with self.subTest(url=url):
                problem = bridge.validate_url(url)
                self.assertIsNotNone(problem, url)
                self.assertIn(expected, problem)

    def test_limits_count_utf8_bytes(self):
        multibyte = "\u00e9"
        self.assertEqual(len(multibyte.encode("utf-8")), 2)
        title = multibyte * 60
        self.assertEqual(len(title), 60)
        self.assertIsNone(bridge.validate_text(title, bridge.MAX_TITLE_LENGTH, "title", False))
        self.assertIn(
            "title exceeds 120 characters",
            bridge.validate_text(title + multibyte, bridge.MAX_TITLE_LENGTH, "title", False),
        )
        body = multibyte * 250
        self.assertIsNone(bridge.validate_text(body, bridge.MAX_BODY_LENGTH, "body", True))
        self.assertIn(
            "body exceeds 500 characters",
            bridge.validate_text(body + multibyte, bridge.MAX_BODY_LENGTH, "body", True),
        )
        self.assertEqual(bridge.byte_length(multibyte), 2)

    def test_tag_limit_counts_utf8_bytes(self):
        self.assertIsNone(bridge.validate_tag("a" * 64))
        self.assertIn("tag exceeds 64 characters", bridge.validate_tag("a" * 65))


class RootfsPlanTests(unittest.TestCase):
    def plan(self, *arguments):
        result = subprocess.run(
            [sys.executable, BUILD_ROOTFS, "--dry-run", "--plan-json", "-"] + list(arguments),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        return json.loads(result.stdout)

    def test_debian_plan(self):
        plan = self.plan("--distro", "debian")
        self.assertEqual(plan["distro"], "debian")
        self.assertEqual(plan["libc"], "glibc")
        self.assertEqual(plan["base_image"], "debian:trixie-slim")
        self.assertEqual(plan["platform"], "linux/arm64")
        self.assertEqual(plan["release"], "Debian 13 trixie")
        for package in REQUIRED_PACKAGES:
            self.assertIn(package, plan["packages"])
        self.assertEqual(plan["user"], {
            "name": "pockd",
            "uid": 6500,
            "gid": 6500,
            "home": "/home/pockd",
            "shell": "/bin/bash",
            "sudo": "NOPASSWD",
        })
        image = plan["image"]
        self.assertNotIn("path", image)
        self.assertEqual(image["filename"], "rootfs.img")
        self.assertNotIn("/Users/", json.dumps(plan["manifest"]))
        self.assertEqual(image["filesystem"], "ext4")
        self.assertTrue(image["sparse_file"])
        self.assertEqual(image["block_size"], 4096)
        self.assertEqual(image["blocks"], image["size_bytes"] // 4096)
        self.assertEqual(image["size_bytes"], image["size_mb"] * 1024 * 1024)
        self.assertEqual(len(image["uuid"]), 36)
        self.assertEqual(len(image["hash_seed"]), 36)

        targets = [entry["target"] for entry in plan["installed_files"]]
        self.assertEqual(
            targets,
            [
                "/usr/local/bin/open-url",
                "/usr/local/bin/xdg-open",
                "/usr/local/bin/notify-android",
                "/usr/local/bin/ask-android",
                "/usr/local/bin/keep-awake",
                "/usr/local/bin/pockd-kit",
                "/usr/local/bin/pockd-handoff",
                "/usr/local/bin/pockd-phone",
                "/usr/local/bin/pockd_bridge.py",
                "/usr/local/bin/pockd_phone.py",
                "/usr/local/bin/pockd_phone_mcp.py",
                "/usr/local/bin/pockd_phone_helpers.py",
                "/usr/local/bin/pockd_handoff.py",
                "/usr/local/bin/pockd_qr.py",
                "/usr/local/bin/pockd_secrets.py",
                "/usr/local/bin/pockd_aesgcm.py",
                "/etc/tmux.conf",
            ],
        )

        names = [step["name"] for step in plan["steps"]]
        self.assertEqual(
            names,
            [
                "prepare-context",
                "build-image",
                "remove-stale-container",
                "create-container",
                "export-rootfs",
                "remove-container",
                "make-ext4-image",
                "collect-image",
            ],
        )
        build = next(step for step in plan["steps"] if step["name"] == "build-image")
        self.assertIn("buildx", build["argv"])
        self.assertIn("linux/arm64", build["argv"])
        self.assertIn("FROM debian:trixie-slim", plan["dockerfile"])
        self.assertIn("node-v22.24.0-linux-arm64.tar.xz", plan["dockerfile"])
        self.assertIn("2c80687029b236cb3db838be270e061391b6cee0bf32ac9aa303a3f15c405152", plan["dockerfile"])
        self.assertIn("node -v | grep -Eq '^v22\\.'", plan["dockerfile"])
        self.assertIn("useradd --uid 6500", plan["dockerfile"])
        self.assertIn("mke2fs", plan["mkimage_script"])
        self.assertIn("e2fsck -fn", plan["mkimage_script"])
        self.assertIn('STAGE="/tmp/pockd-stage"', plan["mkimage_script"])
        self.assertNotIn('STAGE="$WORK/stage"', plan["mkimage_script"])
        self.assertIn("tar -C \"$STAGE\" -xpf", plan["mkimage_script"])
        self.assertIn('chown 6500:6500 "$STAGE/home/pockd/shared"', plan["mkimage_script"])
        self.assertIn("SOURCE_DATE_EPOCH=1767225600", plan["dockerfile"])

    def test_alpine_plan(self):
        plan = self.plan("--distro", "alpine")
        self.assertEqual(plan["distro"], "alpine")
        self.assertEqual(plan["libc"], "musl")
        self.assertEqual(plan["base_image"], "alpine:3.22")
        self.assertIn("tmux", plan["packages"])
        self.assertIn("shadow", plan["packages"])
        self.assertIn("apk add --no-cache", plan["dockerfile"])
        self.assertIn("adduser -u 6500", plan["dockerfile"])

    def test_toolchain_flag_adds_packages(self):
        plain = self.plan("--distro", "debian")
        with_toolchain = self.plan("--distro", "debian", "--with-toolchain")
        self.assertNotIn("build-essential", plain["packages"])
        self.assertIn("build-essential", with_toolchain["packages"])
        self.assertNotEqual(plain["image"]["uuid"], with_toolchain["image"]["uuid"])

    def test_plan_is_deterministic(self):
        first = self.plan("--distro", "debian", "--size-mb", "4096")
        second = self.plan("--distro", "debian", "--size-mb", "4096")
        self.assertEqual(first["image"]["uuid"], second["image"]["uuid"])
        self.assertEqual(first["image"]["hash_seed"], second["image"]["hash_seed"])
        third = self.plan("--distro", "debian", "--size-mb", "8192")
        self.assertNotEqual(first["image"]["uuid"], third["image"]["uuid"])

    def test_accepts_a_valid_user_and_hostname(self):
        plan = self.plan("--user", "agent_1", "--hostname", "pockd-dev")
        self.assertEqual(plan["user"]["name"], "agent_1")
        self.assertEqual(plan["hostname"], "pockd-dev")
        self.assertIn("useradd --uid 6500", plan["dockerfile"])
        self.assertIn("agent_1", plan["dockerfile"])

    def test_prepare_context_refuses_unmarked_nonempty_dir(self):
        module = build_rootfs_module()
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "important.txt"), "w", encoding="utf-8") as fh:
                fh.write("keep\n")
            plan = self.plan("--context", directory)
            with self.assertRaises(RuntimeError):
                module.prepare_context(plan, quiet=True)
            self.assertTrue(os.path.isfile(os.path.join(directory, "important.txt")))

    def test_context_copy_skips_python_caches(self):
        module = build_rootfs_module()
        ignored = module.COPY_IGNORE(
            BIN_DIR, ["pockd_bridge.py", "__pycache__", "stale.pyc"]
        )
        self.assertEqual(sorted(ignored), ["__pycache__", "stale.pyc"])
        expected_bins = sorted(
            os.path.basename(src)
            for src, _, _ in module.INSTALLED_FILES
            if src.startswith("bin/")
        )
        with tempfile.TemporaryDirectory() as directory:
            plan = self.plan("--context", directory)
            module.prepare_context(plan, quiet=True)
            copied_bin = os.path.join(directory, "bin")
            self.assertEqual(sorted(os.listdir(copied_bin)), expected_bins)
            self.assertNotIn("__pycache__", os.listdir(copied_bin))

    def test_ext4_packing_hardening_flags(self):
        plan = self.plan("--distro", "debian")
        pack = plan["mkimage_script"]
        self.assertIn("E2FSPROGS_FAKE_TIME", pack)
        self.assertIn("-m 1", pack)
        self.assertIn("-e remount-ro", pack)
        self.assertIn("^orphan_file", pack)
        self.assertIn("tune2fs -c 0 -i 0", pack)
        self.assertIn('chmod 1777 "$STAGE/dev/shm"', pack)

    def test_bridge_hardening_rejects_bad_ports_and_control_chars(self):
        def run_cli(tool, *args):
            return subprocess.run(
                [os.path.join(BIN_DIR, tool), *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )

        res_port = run_cli("open-url", "--socket", "/nonexistent", "http://127.0.0.1:99999/")
        self.assertEqual(res_port.returncode, EXIT_USAGE)
        res_v6 = run_cli("open-url", "--socket", "/nonexistent", "http://[::1/")
        self.assertEqual(res_v6.returncode, EXIT_USAGE)
        res_wt = run_cli("open-url", "--socket", "/nonexistent", "--watch-port", "8080", "--watch-timeout", "9999")
        self.assertEqual(res_wt.returncode, EXIT_USAGE)
        res_bidi = run_cli("notify-android", "--socket", "/nonexistent", "hi\u202eevil")
        self.assertEqual(res_bidi.returncode, EXIT_USAGE)

    def test_dry_run_creates_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            context = os.path.join(directory, "context")
            output = os.path.join(directory, "rootfs.img")
            result = subprocess.run(
                [
                    sys.executable,
                    BUILD_ROOTFS,
                    "--dry-run",
                    "--context",
                    context,
                    "--output",
                    output,
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(result.returncode, EXIT_OK, result.stderr)
            self.assertIn("steps", result.stdout)
            self.assertFalse(os.path.exists(context))
            self.assertFalse(os.path.exists(output))

    def test_plan_json_file_output(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "nested", "plan.json")
            result = subprocess.run(
                [sys.executable, BUILD_ROOTFS, "--dry-run", "--plan-json", target],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(result.returncode, EXIT_OK, result.stderr)
            with open(target, "r", encoding="utf-8") as handle:
                plan = json.load(handle)
            self.assertEqual(plan["plan_version"], 1)

    def test_invalid_arguments(self):
        for arguments, expected in [
            (["--size-mb", "100"], "--size-mb must be between 512 and 131072"),
            (["--uid", "0"], "--uid and --gid must be between 1 and 65533"),
            (["--hostname", ""], "--hostname must be 1 to 63 characters"),
            (["--hostname=-bad"], "--hostname must be 1 to 63 characters"),
            (["--hostname", "a" * 64], "--hostname must be 1 to 63 characters"),
            (["--hostname", "bad host"], "--hostname must be 1 to 63 characters"),
            (["--hostname", "bad;$(id)"], "--hostname must be 1 to 63 characters"),
            (["--user", ""], "--user must be 1 to 32 characters"),
            (["--user", "Bad"], "--user must be 1 to 32 characters"),
            (["--user", "9lead"], "--user must be 1 to 32 characters"),
            (["--user", "bad user"], "--user must be 1 to 32 characters"),
            (["--user", "x'; rm -rf /"], "--user must be 1 to 32 characters"),
            (["--user", "u" * 33], "--user must be 1 to 32 characters"),
            (["--source-date-epoch", "-1"], "--source-date-epoch must not be negative"),
        ]:
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [sys.executable, BUILD_ROOTFS, "--dry-run"] + arguments,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                self.assertEqual(result.returncode, EXIT_USAGE, result.stdout)
                self.assertIn(expected, result.stderr)


class InstallScriptTests(unittest.TestCase):
    def run_installer(self, *arguments):
        return subprocess.run(
            ["bash", INSTALL_SCRIPT] + list(arguments),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    def test_help_documents_options_and_root_methods(self):
        result = self.run_installer("--help")
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        for token in [
            "--from-release",
            "--version",
            "--repo",
            "--distro",
            "--dry-run",
            "--serial",
            "adb root",
            "su -c",
            "/data/misc/pockd/rootfs.img",
        ]:
            self.assertIn(token, result.stdout)

    def test_dry_run_local_plan(self):
        result = self.run_installer("--dry-run")
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertIn("local build outputs", result.stdout)
        self.assertIn("distro       debian", result.stdout)
        self.assertIn("/data/misc/pockd/rootfs.img", result.stdout)
        self.assertIn("OLED stays off", result.stdout)

    def test_dry_run_release_plan(self):
        result = self.run_installer(
            "--dry-run",
            "--from-release",
            "--version",
            "v1.2.3",
            "--repo",
            "iasnezhkov/pockd",
            "--distro",
            "alpine",
            "--serial",
            "ABC123",
            "--root-method",
            "su",
        )
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertIn(
            "https://api.github.com/repos/iasnezhkov/pockd/releases/tags/v1.2.3",
            result.stdout,
        )
        self.assertIn("distro       alpine", result.stdout)
        self.assertIn("serial       ABC123", result.stdout)
        self.assertIn("root method  su", result.stdout)

    def test_rejects_invalid_arguments(self):
        for arguments in [
            ["--distro", "arch"],
            ["--port", "0"],
            ["--port", "70000"],
            ["--port", "abc"],
            ["--root-method", "bogus"],
            ["--repo", "badrepo"],
            ["--version", "../evil"],
            ["--version", ".."],
            ["--version", "."],
            ["--rootfs-img", "a.img", "--rootfs-dir", "bdir"],
            ["--no-rootfs", "--rootfs-img", "a.img"],
            ["--no-rootfs", "--replace-rootfs"],
            ["--unknown-flag"],
        ]:
            with self.subTest(arguments=arguments):
                result = self.run_installer("--dry-run", *arguments)
                self.assertEqual(result.returncode, EXIT_USAGE, result.stdout)

    def test_never_invokes_am_start(self):
        with open(INSTALL_SCRIPT, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
        for line in lines:
            stripped = line.strip()
            if stripped.startswith(("run_root ", "device ")):
                self.assertNotIn("am start", stripped)

    def test_mock_adb_decompress_gz_and_safety_gates(self):
        import gzip
        import hashlib
        import hmac
        import secrets
        import stat
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = os.path.join(tmp, "bin")
            device_fs = os.path.join(tmp, "device")
            os.makedirs(fake_bin)
            os.makedirs(device_fs)

            raw_rootfs = b"POCKD-EXT4-MOCK" * 128
            gz_path = os.path.join(tmp, "rootfs-debian-arm64.img.gz")
            with gzip.open(gz_path, "wb") as gz:
                gz.write(raw_rootfs)
            daemon_path = os.path.join(tmp, "pockd-arm64")
            with open(daemon_path, "wb") as fh:
                fh.write(b"\x7fELF-MOCK-DAEMON")
            os.chmod(daemon_path, 0o755)

            tcp_trace = {"raw_token_seen": False, "mutual_ok": False}
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            srv_port = srv.getsockname()[1]
            stop_srv = threading.Event()

            def serve_control():
                srv.settimeout(0.2)
                while not stop_srv.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(2)
                        tok_path = os.path.join(device_fs, "token")
                        expected = ""
                        if os.path.isfile(tok_path):
                            with open(tok_path, "r", encoding="utf-8") as tf:
                                expected = tf.read().strip()
                        first = conn.recv(4096).decode("utf-8", "replace")
                        if expected and expected in first:
                            tcp_trace["raw_token_seen"] = True
                        parts = first.strip().split()
                        if len(parts) == 2 and parts[0] == "AUTH_CHALLENGE":
                            client_nonce = parts[1].lower()
                            server_nonce = secrets.token_hex(32)
                            server_proof = hmac.new(
                                expected.encode("ascii"),
                                f"pockd-server-v1:{client_nonce}:{server_nonce}".encode("ascii"),
                                hashlib.sha256,
                            ).hexdigest()
                            conn.sendall(f"CHALLENGE {server_nonce} {server_proof}\n".encode("utf-8"))
                            second = conn.recv(4096).decode("utf-8", "replace")
                            if expected and expected in second:
                                tcp_trace["raw_token_seen"] = True
                            expected_client = hmac.new(
                                expected.encode("ascii"),
                                f"pockd-client-v1:{client_nonce}:{server_nonce}".encode("ascii"),
                                hashlib.sha256,
                            ).hexdigest()
                            if second.startswith(f"AUTH_PROOF {expected_client}\nPING\nSTATUS\n"):
                                tcp_trace["mutual_ok"] = True
                                conn.sendall(b'OK\nPONG\nOK {"state":"running","distro":"debian","pid":42}\n')
                                continue
                        conn.sendall(b"ERR unauthorized\n")

            thread = threading.Thread(target=serve_control, daemon=True)
            thread.start()
            self.addCleanup(lambda: (stop_srv.set(), srv.close()))

            log_path = os.path.join(tmp, "adb.log")
            mock_adb = os.path.join(fake_bin, "adb")
            with open(mock_adb, "w", encoding="utf-8") as fh:
                fh.write(
                    f"""#!/usr/bin/env python3
import hashlib, os, re, shutil, sys

LOG = {log_path!r}
DEV = {device_fs!r}
SRV_PORT = {srv_port}

args = sys.argv[1:]
with open(LOG, "a", encoding="utf-8") as lf:
    lf.write(" ".join(args) + "\\n")

if args[0] == "get-state":
    print("device")
    sys.exit(0)
if args[0] == "forward":
    if args[1] == "--remove":
        sys.exit(0)
    print(SRV_PORT)
    sys.exit(0)
if args[0] == "push":
    src, dst = args[1], args[2]
    local_dst = os.path.join(DEV, os.path.basename(dst))
    shutil.copyfile(src, local_dst)
    sys.exit(0)
if args[0] == "shell":
    cmd = " ".join(args[1:])
    if "getprop ro.product.cpu.abi" in cmd:
        print("arm64-v8a")
        sys.exit(0)
    if cmd.strip() == "id -u":
        print("0")
        sys.exit(0)
    if cmd.strip() == "df -k /data":
        print("Filesystem 1K-blocks Used Available Use% Mounted on")
        print("/dev/block/dm-0 60000000 10000000 50000000 17% /data")
        sys.exit(0)
    if "[ -f /data/misc/pockd/rootfs.img ]" in cmd:
        sys.exit(0 if os.path.isfile(os.path.join(DEV, "rootfs.img")) else 1)
    if "[ -d /data/misc/pockd/root ]" in cmd:
        sys.exit(1)
    if "pidof pockd" in cmd:
        sys.exit(0)
    if "sha256sum" in cmd:
        m = re.search(r"sha256sum '([^']+)'", cmd)
        p = os.path.join(DEV, os.path.basename(m.group(1)))
        with open(p, "rb") as f:
            print(hashlib.sha256(f.read()).hexdigest())
        sys.exit(0)
    if "mv -f '/data/local/tmp/pockd-stage-" in cmd or "mv -f '/data/local/tmp/pockd-state/stage-" in cmd:
        m = re.search(r"mv -f '([^']+)' '([^']+)'", cmd)
        shutil.move(os.path.join(DEV, os.path.basename(m.group(1))), os.path.join(DEV, os.path.basename(m.group(2))))
        sys.exit(0)
    if "umask 077; cat >" in cmd:
        tok = sys.stdin.read().strip()
        with open(os.path.join(DEV, "token"), "w", encoding="utf-8") as f:
            f.write(tok + "\\n")
        sys.exit(0)
    if "stat -c %a /data/local/tmp/pockd.token" in cmd:
        print("600")
        sys.exit(0)
    if "cat /data/local/tmp/pockd.token" in cmd and "am broadcast" not in cmd:
        with open(os.path.join(DEV, "token"), "r", encoding="utf-8") as f:
            print(f.read().strip())
        sys.exit(0)
    if "am broadcast" in cmd:
        print("Broadcast completed: result=0")
        sys.exit(0)
    sys.exit(0)
sys.exit(0)
"""
                )
            os.chmod(mock_adb, stat.S_IRWXU)

            env = os.environ.copy()
            env["PATH"] = fake_bin + os.pathsep + env.get("PATH", "")
            bash_bin = "/bin/bash" if os.path.isfile("/bin/bash") else "bash"
            result = subprocess.run(
                [
                    bash_bin,
                    INSTALL_SCRIPT,
                    "--skip-app",
                    "--daemon",
                    daemon_path,
                    "--rootfs-img",
                    gz_path,
                    "--root-method",
                    "adb-root",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(result.returncode, EXIT_OK, result.stdout + result.stderr)
            self.assertTrue(tcp_trace["mutual_ok"])
            self.assertFalse(tcp_trace["raw_token_seen"])
            with open(os.path.join(device_fs, "rootfs.img"), "rb") as fh:
                self.assertEqual(fh.read(), raw_rootfs)
            with open(os.path.join(device_fs, "token"), "r", encoding="utf-8") as fh:
                tok = fh.read().strip()
            with open(log_path, "r", encoding="utf-8") as fh:
                adb_log = fh.read()
            self.assertNotIn(tok, adb_log)
            self.assertIn("$(cat /data/local/tmp/pockd.token)", adb_log)
            self.assertIn("--include-stopped-packages", adb_log)
            self.assertIn("chmod 0700 /data/local/tmp/pockd-state", adb_log)

    def test_run_root_single_quote_escaping_bash32_compatible(self):
        bash_bin = "/bin/bash" if os.path.isfile("/bin/bash") else "bash"
        snippet = """
set -euo pipefail
ACTIVE_ROOT="su-dash-c"
device() { printf '%s\\n' "$*"; }
eval "$(sed -n '/^run_root() {/,/^}/p' "$1")"
run_root "awk '{print \\$1}' '/data/local/tmp/pockd-state/stage-a'"
"""
        result = subprocess.run(
            [bash_bin, "-c", snippet, "_", INSTALL_SCRIPT],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            "shell su -c 'awk '\\''{print $1}'\\'' '\\''/data/local/tmp/pockd-state/stage-a'\\'''",
        )



class InstallHandoffScriptTests(unittest.TestCase):
    def run_installer(self, *arguments, env=None, input_text=None):
        bash_bin = "/bin/bash" if os.path.isfile("/bin/bash") else "bash"
        return subprocess.run(
            [bash_bin, INSTALL_HANDOFF_SCRIPT] + list(arguments),
            env=env,
            input=input_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )

    def test_help_and_pipe_smoke(self):
        result = self.run_installer("--help")
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        for token in ("--tag", "--dir", "--no-skill", "--dry-run", "install-handoff.sh"):
            self.assertIn(token, result.stdout)
        bash_bin = "/bin/bash" if os.path.isfile("/bin/bash") else "bash"
        piped = subprocess.run(
            [bash_bin, "-s", "--", "--help"],
            input=read_text(INSTALL_HANDOFF_SCRIPT),
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(piped.returncode, EXIT_OK, piped.stderr)
        self.assertIn("install-handoff.sh", piped.stdout)

    def test_dry_run_plan_and_argument_validation(self):
        result = self.run_installer("--dry-run", "--tag", "v0.3.0", "--no-skill")
        self.assertEqual(result.returncode, EXIT_OK, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("releases/download/v0.3.0/pockd-handoff.pyz", result.stdout)
        self.assertIn("releases/download/v0.3.0/SHA256SUMS", result.stdout)
        self.assertIn("skipped (--no-skill)", result.stdout)
        self.assertIn('pockd-handoff pair --label "$(hostname -s)" --open', result.stdout)
        for bad in (
            ["--tag", "../evil"],
            ["--repo", "badrepo"],
            ["--unknown-flag"],
            ["--dir", ""],
        ):
            with self.subTest(bad=bad):
                res = self.run_installer("--dry-run", *bad)
                self.assertEqual(res.returncode, EXIT_USAGE, res.stdout)

    def test_mock_install_verifies_sha256_updates_rc_and_fails_closed_on_mismatch(self):
        import hashlib
        import stat

        with tempfile.TemporaryDirectory() as tmp:
            pyz_src = os.path.join(tmp, "pockd-handoff.pyz")
            built = subprocess.run(
                [sys.executable, BUILD_HANDOFF_PYZ, "--output", pyz_src],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(built.returncode, EXIT_OK, built.stderr)
            with open(pyz_src, "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()

            sums_good = os.path.join(tmp, "SHA256SUMS.good")
            with open(sums_good, "w", encoding="utf-8") as fh:
                fh.write("%s  pockd-handoff.pyz\n" % digest)
            sums_bad = os.path.join(tmp, "SHA256SUMS.bad")
            with open(sums_bad, "w", encoding="utf-8") as fh:
                fh.write("%s  pockd-handoff.pyz\n" % ("0" * 64))

            fake_bin = os.path.join(tmp, "bin")
            fake_home = os.path.join(tmp, "home")
            install_dir = os.path.join(fake_home, ".local", "bin")
            os.makedirs(fake_bin)
            os.makedirs(fake_home)

            mock_curl = os.path.join(fake_bin, "curl")
            with open(mock_curl, "w", encoding="utf-8") as fh:
                fh.write(
                    """#!/usr/bin/env python3
import os, shutil, sys
args = sys.argv[1:]
out = args[args.index("--output") + 1]
url = args[-1]
if url.endswith("/SHA256SUMS"):
    shutil.copyfile(os.environ["MOCK_SUMS"], out)
elif url.endswith("/pockd-handoff.pyz"):
    shutil.copyfile(os.environ["MOCK_PYZ"], out)
else:
    sys.exit(22)
"""
                )
            os.chmod(mock_curl, stat.S_IRWXU)

            env = os.environ.copy()
            env["HOME"] = fake_home
            env["SHELL"] = "/bin/zsh"
            env["PATH"] = fake_bin + os.pathsep + env.get("PATH", "")
            env["MOCK_PYZ"] = pyz_src

            env["MOCK_SUMS"] = sums_bad
            bad_res = self.run_installer("--dir", install_dir, "--no-skill", env=env)
            self.assertNotEqual(bad_res.returncode, EXIT_OK)
            self.assertIn("SHA-256 mismatch", bad_res.stderr)
            self.assertFalse(os.path.exists(os.path.join(install_dir, "pockd-handoff")))

            env["MOCK_SUMS"] = sums_good
            good_res = self.run_installer("--dir", install_dir, env=env)
            self.assertEqual(good_res.returncode, EXIT_OK, good_res.stdout + good_res.stderr)
            installed = os.path.join(install_dir, "pockd-handoff")
            self.assertTrue(os.access(installed, os.X_OK))
            self.assertIn('pockd-handoff pair --label "$(hostname -s)" --open', good_res.stdout)
            zshrc = os.path.join(fake_home, ".zshrc")
            self.assertTrue(os.path.isfile(zshrc))
            first_rc = read_text(zshrc)
            self.assertIn("# >>> pockd-handoff path >>>", first_rc)
            self.assertIn("$HOME/.local/bin", first_rc)
            self.assertTrue(
                os.path.isfile(
                    os.path.join(fake_home, ".claude", "skills", "pockd-handoff", "SKILL.md")
                )
            )

            second_res = self.run_installer("--dir", install_dir, "--no-skill", env=env)
            self.assertEqual(second_res.returncode, EXIT_OK, second_res.stderr)
            self.assertEqual(first_rc, read_text(zshrc))


class KitCatalogTests(unittest.TestCase):
    def setUp(self):
        self.kit = kit_module()

    def test_catalog_integrity(self):
        self.assertIsNone(self.kit.validate_catalog())
        seen = []
        for entry in self.kit.KITS:
            self.assertRegex(entry["id"], KIT_ID_PATTERN)
            self.assertNotIn(entry["id"], seen)
            seen.append(entry["id"])
            self.assertTrue(entry["version"])
            self.assertLessEqual(set(entry["distros"]), {"debian", "alpine"})
            self.assertGreater(entry["min_free_bytes"], 0)
            self.assertGreater(entry["min_free_inodes"], 0)
            self.assertIn(
                entry["method"],
                (
                    self.kit.METHOD_NPM_HOME,
                    self.kit.METHOD_VENDOR_RELEASE,
                    self.kit.METHOD_NATIVE_TARBALL,
                    self.kit.METHOD_DISTRO_PACKAGES,
                ),
            )
            if entry["method"] == self.kit.METHOD_NPM_HOME:
                self.assertTrue(entry["package"])
            if entry["method"] == self.kit.METHOD_VENDOR_RELEASE:
                self.assertIn(entry["vendor"], self.kit.VENDOR_KINDS)
                self.assertEqual(entry["min_node_major"], 0)
                self.assertFalse(entry["requires_sudo"])
            url = entry.get("url")
            if url is not None:
                self.assertTrue(url.startswith("https://"))
                self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")

    def test_catalog_matches_the_app_golden_list(self):
        self.assertEqual(sorted(entry["id"] for entry in self.kit.KITS), KIT_CATALOG_IDS)
        self.assertEqual(self.kit.HELPER_VERSION, 8)
        self.assertEqual(self.kit.CATALOG_VERSION, 4)
        self.assertEqual(self.kit.PROBE_SCHEMA, 1)
        self.assertIsNone(self.kit.catalog_entry("gemini-cli"))

    def test_agy_and_zai_glm_entries_match_spec(self):
        agy = self.kit.catalog_entry("agy")
        self.assertEqual(agy["method"], self.kit.METHOD_VENDOR_RELEASE)
        self.assertEqual(agy["vendor"], "agy")
        self.assertEqual(agy["distros"], ["debian", "alpine"])
        self.assertFalse(agy["requires_sudo"])
        zai = self.kit.catalog_entry("zai-glm")
        self.assertEqual(zai["method"], self.kit.METHOD_NPM_HOME)
        self.assertEqual(zai["package"], "@z_ai/coding-helper")
        self.assertEqual(zai["binary"], "chelper")
        self.assertEqual(zai["version"], "0.2.1")
        self.assertEqual(zai["min_node_major"], 18)
        self.assertFalse(zai["allow_scripts"])

    def test_unknown_id_is_not_in_the_catalog(self):
        self.assertIsNone(self.kit.catalog_entry("claude-code; rm -rf /"))
        self.assertIsNone(self.kit.catalog_entry("nope"))

    def test_helper_declares_a_version_the_daemon_can_parse(self):
        with open(POCKD_KIT, "r", encoding="utf-8") as handle:
            body = handle.read()
        self.assertRegex(body, r"(?m)^HELPER_VERSION\s*=\s*\d+$")
        self.assertGreaterEqual(self.kit.HELPER_VERSION, 1)

    def test_no_shell_execution_anywhere(self):
        with open(POCKD_KIT, "r", encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename=POCKD_KIT)
        banned_attributes = {"system", "popen", "spawnl", "spawnv", "execl", "execv"}
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                self.fail("pockd-kit must never pass shell= to subprocess")
            if isinstance(node, ast.Attribute) and node.attr in banned_attributes:
                value = node.value
                if isinstance(value, ast.Name) and value.id == "os":
                    self.fail("pockd-kit must never call os.%s" % node.attr)

    def test_embedded_helpers_are_wired_in_build_rs(self):
        with open(RUNTIME_BUILD_RS, "r", encoding="utf-8") as handle:
            src = handle.read()
        self.assertIn("pockd-kit", src)
        self.assertIn("build-handoff-pyz.py", src)
        handoff_block = re.search(
            r"const HANDOFF_SOURCES:\s*&\[&str\]\s*=\s*&\[(.*?)\];",
            src,
            re.DOTALL,
        )
        self.assertIsNotNone(handoff_block, "HANDOFF_SOURCES missing from pockd-runtime/build.rs")
        handoff_entries = re.findall(r'"([^"]+)"', handoff_block.group(1))
        self.assertGreaterEqual(len(handoff_entries), 7)
        for rel in handoff_entries:
            self.assertTrue(
                os.path.isfile(os.path.join(CONTAINER_DIR, rel)),
                "missing handoff source listed in build.rs: %s" % rel,
            )

    def test_embedded_bridge_helper_modes_match_rootfs_build(self):
        with open(RUNTIME_BUILD_RS, "r", encoding="utf-8") as handle:
            src = handle.read()
        bridge_block = re.search(
            r"const BRIDGE_HELPERS:\s*&\[\(&str,\s*u32\)\]\s*=\s*&\[(.*?)\];",
            src,
            re.DOTALL,
        )
        self.assertIsNotNone(bridge_block, "BRIDGE_HELPERS missing from pockd-runtime/build.rs")
        entries = re.findall(r'\("([^"]+)",\s*0o([0-7]{3,4})\)', bridge_block.group(1))
        rootfs_mod = build_rootfs_module()
        installed = {
            target: mode for _, target, mode in rootfs_mod.INSTALLED_FILES
        }
        self.assertEqual(len(entries), 10)
        for name, octal_mode in entries:
            self.assertTrue(
                os.path.isfile(os.path.join(BIN_DIR, name)),
                "missing bridge helper in rootfs/bin: %s" % name,
            )
            target = "/usr/local/bin/" + name
            self.assertIn(target, installed)
            self.assertEqual(installed[target], "0%o" % int(octal_mode, 8))

    def test_curl_argv_uses_stall_timeout_for_large_downloads_and_short_for_metadata(self):
        binary_cmd = self.kit.curl_argv("https://example.invalid/bin", "/tmp/bin")
        self.assertIn("--speed-limit", binary_cmd)
        self.assertIn("--speed-time", binary_cmd)
        self.assertIn(str(self.kit.DOWNLOAD_TIMEOUT_SECONDS), binary_cmd)
        self.assertGreaterEqual(self.kit.DOWNLOAD_TIMEOUT_SECONDS, 1800)
        self.assertEqual(binary_cmd[-3:], ["--output", "/tmp/bin", "https://example.invalid/bin"])

        meta_cmd = self.kit.curl_argv("https://example.invalid/m.json", "/tmp/m.json", metadata=True)
        self.assertNotIn("--speed-limit", meta_cmd)
        self.assertIn(str(self.kit.METADATA_TIMEOUT_SECONDS), meta_cmd)
        self.assertEqual(meta_cmd[-3:], ["--output", "/tmp/m.json", "https://example.invalid/m.json"])

    def test_progress_reporter_emits_compact_bridge_json(self):
        sent = []
        original_send = self.kit.send_bridge_notify
        self.kit.send_bridge_notify = lambda title, body, tag: sent.append((title, body, tag))
        self.addCleanup(setattr, self.kit, "send_bridge_notify", original_send)
        self.kit.emit = lambda _line: None
        reporter = self.kit.ProgressReporter("claude-code", "Claude Code", 4)
        reporter.begin_step(2, "download", "Downloading Claude Code", "v2.1.345", 1000, download=True)
        reporter.update_download(500, 1000, 250)
        reporter.finish("2.1.345")
        self.assertGreaterEqual(len(sent), 2)
        for title, body, tag in sent:
            self.assertEqual(title, "Claude Code")
            self.assertEqual(tag, "pockd-kit:progress:claude-code")
            self.assertLessEqual(len(body), 500)
            parsed = json.loads(body)
            self.assertEqual(parsed["v"], 1)
            self.assertEqual(parsed["n"], 4)
        final_doc = json.loads(sent[-1][1])
        self.assertEqual(final_doc["st"], "done")
        self.assertEqual(final_doc["pct"], 100)
        self.assertEqual(final_doc["m"], "v2.1.345")


class KitProbeTests(unittest.TestCase):
    def setUp(self):
        self.kit = kit_module()
        self.home = tempfile.mkdtemp(prefix="pockd-kit-home-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.kit.home_directory = lambda: self.home

    def forbid_spawning(self):
        def explode(*_arguments, **_keywords):
            raise AssertionError("the shallow probe must not spawn a process")

        guard = types.SimpleNamespace(run=explode, Popen=explode)
        self.kit.subprocess = guard
        self.kit.shutil = types.SimpleNamespace(
            which=explode, rmtree=explode, copyfile=explode
        )
        self.addCleanup(self.kit.__dict__.update, {"subprocess": subprocess, "shutil": shutil})

    def write_json(self, path, document):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)

    def place_binary(self, name, directory=None):
        target_dir = directory or os.path.join(self.home, ".local", "bin")
        os.makedirs(target_dir, exist_ok=True)
        path = os.path.join(target_dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nexit 0\n")
        os.chmod(path, 0o755)
        return path

    def test_shallow_probe_spawns_nothing_and_round_trips(self):
        self.forbid_spawning()
        line = self.kit.probe_line(False)
        self.assertNotIn("\n", line)
        document = json.loads(line)
        for key in (
            "schema",
            "helper_version",
            "catalog_version",
            "distro",
            "libc",
            "node_major",
            "npm_prefix",
            "free_bytes",
            "free_inodes",
            "sudo_usable",
            "kits",
        ):
            self.assertIn(key, document)
        self.assertEqual(document["schema"], self.kit.PROBE_SCHEMA)
        self.assertEqual([entry["id"] for entry in document["kits"]], KIT_CATALOG_IDS)

    def test_npm_version_is_read_from_package_json(self):
        self.forbid_spawning()
        self.place_binary("chelper")
        self.write_json(
            os.path.join(
                self.home,
                ".local",
                "lib",
                "node_modules",
                "@z_ai",
                "coding-helper",
                "package.json",
            ),
            {"version": "0.2.1"},
        )
        record = self.kit.probe_kit(self.kit.catalog_entry("zai-glm"), False)
        self.assertTrue(record["installed"])
        self.assertEqual(record["version"], "0.2.1")
        self.assertEqual(record["source"], "package.json")

    def test_claude_symlink_version_takes_precedence_over_receipt(self):
        self.forbid_spawning()
        ver_dir = os.path.join(self.home, ".local", "share", "claude", "versions")
        os.makedirs(ver_dir, exist_ok=True)
        target = os.path.join(ver_dir, "2.1.341")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nexit 0\n")
        os.chmod(target, 0o755)
        bin_dir = os.path.join(self.home, ".local", "bin")
        os.makedirs(bin_dir, exist_ok=True)
        os.symlink(os.path.join("..", "share", "claude", "versions", "2.1.341"), os.path.join(bin_dir, "claude"))
        self.write_json(
            os.path.join(self.home, ".local", "share", "pockd-kit", "claude-code.json"),
            {"id": "claude-code", "version": "2.1.300"},
        )
        record = self.kit.probe_kit(self.kit.catalog_entry("claude-code"), False)
        self.assertTrue(record["installed"])
        self.assertEqual(record["version"], "2.1.341")
        self.assertEqual(record["source"], "symlink")

    def test_receipt_version_is_used_for_native_kits(self):
        self.forbid_spawning()
        self.place_binary("agy")
        self.write_json(
            os.path.join(self.home, ".local", "share", "pockd-kit", "agy.json"),
            {"id": "agy", "version": "1.2.3"},
        )
        record = self.kit.probe_kit(self.kit.catalog_entry("agy"), False)
        self.assertEqual(record["version"], "1.2.3")
        self.assertEqual(record["source"], "receipt")

    def test_installed_without_a_version_never_spawns(self):
        self.forbid_spawning()
        self.place_binary("codex")
        record = self.kit.probe_kit(self.kit.catalog_entry("codex"), False)
        self.assertTrue(record["installed"])
        self.assertIsNone(record["version"])
        self.assertNotIn("source", record)

    def test_a_binary_only_on_path_is_not_reported(self):
        self.forbid_spawning()
        elsewhere = os.path.join(self.home, "somewhere", "bin")
        self.place_binary("codex", elsewhere)
        os.environ["PATH"] = elsewhere + os.pathsep + os.environ.get("PATH", "")
        self.addCleanup(
            os.environ.__setitem__,
            "PATH",
            os.environ["PATH"].split(os.pathsep, 1)[1],
        )
        record = self.kit.probe_kit(self.kit.catalog_entry("codex"), False)
        self.assertFalse(record["installed"])

    def fake_system_bin(self):
        directory = os.path.join(self.home, "fake-usr-bin")
        os.makedirs(directory, exist_ok=True)
        self.kit.SYSTEM_BINARY_DIRECTORIES = [directory]
        self.addCleanup(
            self.kit.__dict__.__setitem__, "SYSTEM_BINARY_DIRECTORIES", ["/usr/bin", "/bin"],
        )
        return directory

    def test_system_candidates_are_only_offered_to_distro_package_kits(self):
        self.kit.SYSTEM_BINARY_DIRECTORIES = ["/usr/bin", "/bin"]
        user_only = self.kit.binary_candidates("cc")
        self.assertNotIn("/usr/bin/cc", user_only)
        self.assertNotIn("/bin/cc", user_only)
        with_system = self.kit.binary_candidates("cc", system=True)
        self.assertIn("/usr/bin/cc", with_system)
        self.assertIn("/bin/cc", with_system)
        self.assertTrue(
            self.kit.system_owned_candidates(self.kit.catalog_entry("core-dev-stack")),
        )
        for kit_id in ("claude-code", "codex", "agy", "opencode", "zai-glm"):
            self.assertFalse(self.kit.system_owned_candidates(self.kit.catalog_entry(kit_id)))

    def test_core_dev_stack_is_reported_installed_from_a_root_owned_usr_bin(self):
        self.forbid_spawning()
        system_bin = self.fake_system_bin()
        self.place_binary("cc", system_bin)
        record = self.kit.probe_kit(self.kit.catalog_entry("core-dev-stack"), False)
        self.assertTrue(record["installed"])
        self.assertEqual(record["path"], os.path.join(system_bin, "cc"))
        self.assertEqual(record["method"], self.kit.METHOD_DISTRO_PACKAGES)

    def test_core_dev_stack_receipt_version_survives_a_system_owned_compiler(self):
        self.forbid_spawning()
        system_bin = self.fake_system_bin()
        self.place_binary("cc", system_bin)
        self.write_json(
            os.path.join(self.home, ".local", "share", "pockd-kit", "core-dev-stack.json"),
            {"id": "core-dev-stack", "version": "1"},
        )
        record = self.kit.probe_kit(self.kit.catalog_entry("core-dev-stack"), False)
        self.assertEqual(record["version"], "1")
        self.assertEqual(record["source"], "receipt")

    def test_an_npm_kit_never_resolves_out_of_usr_bin(self):
        self.forbid_spawning()
        system_bin = self.fake_system_bin()
        self.place_binary("claude", system_bin)
        record = self.kit.probe_kit(self.kit.catalog_entry("claude-code"), False)
        self.assertFalse(record["installed"])

    def test_libc_detection_prefers_the_manifest(self):
        self.kit.read_json_file = lambda path: (
            {"distro": "alpine", "libc": "musl"} if path == "/etc/pockd-rootfs.json" else None
        )
        self.assertEqual(self.kit.detect_distro_and_libc(), ("alpine", "musl"))

    def test_libc_detection_falls_back_to_the_musl_loader(self):
        self.kit.read_json_file = lambda _path: None
        real_exists = os.path.exists
        self.kit.os.path.exists = lambda path: (
            True if path == "/lib/ld-musl-aarch64.so.1" else real_exists(path)
        )
        self.addCleanup(setattr, self.kit.os.path, "exists", real_exists)
        _distro, libc = self.kit.detect_distro_and_libc()
        self.assertEqual(libc, "musl")

    def test_sudo_is_unusable_when_the_root_mount_is_nosuid(self):
        mountinfo = os.path.join(self.home, "mountinfo")
        with open(mountinfo, "w", encoding="utf-8") as handle:
            handle.write("29 1 253:0 / / rw,nosuid,relatime shared:1 - ext4 /dev/root rw\n")
        builtin_open = open

        def fake_open(path, *arguments, **keywords):
            if path == "/proc/self/mountinfo":
                return builtin_open(mountinfo, *arguments, **keywords)
            return builtin_open(path, *arguments, **keywords)

        self.kit.open = fake_open
        self.addCleanup(lambda: self.kit.__dict__.pop("open", None))
        self.assertFalse(self.kit.detect_sudo_usable())


class KitInstallTests(unittest.TestCase):
    def setUp(self):
        self.kit = kit_module()
        self.home = tempfile.mkdtemp(prefix="pockd-kit-install-")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.kit.home_directory = lambda: self.home

    def probe_stub(self, **overrides):
        document = {
            "node_major": 22,
            "sudo_usable": True,
            "free_bytes": 8 * 1024 * 1024 * 1024,
            "free_inodes": 200000,
        }
        document.update(overrides)
        return document

    def test_unknown_kit_is_a_usage_error(self):
        parser = self.kit.build_parser()
        arguments = parser.parse_args(["install", "nope"])
        self.assertEqual(self.kit.command_install(arguments), self.kit.EXIT_USAGE)

    def test_unsupported_distro_is_refused_before_any_download(self):
        entry = self.kit.catalog_entry("claude-code")
        refusal = self.kit.preflight(entry, "plan9", "glibc", self.probe_stub())
        self.assertIsNotNone(refusal)
        self.assertIn("not supported", refusal)

    def test_disabled_kit_is_refused(self):
        entry = dict(self.kit.catalog_entry("agy"), distros=[])
        refusal = self.kit.preflight(entry, "debian", "glibc", self.probe_stub())
        self.assertIn("no verified installer", refusal)

    def test_low_free_bytes_is_refused_with_a_space_message(self):
        entry = self.kit.catalog_entry("claude-code")
        refusal = self.kit.preflight(
            entry, "debian", "glibc", self.probe_stub(free_bytes=entry["min_free_bytes"] - 1)
        )
        self.assertIn("free space", refusal)

    def test_low_free_inodes_is_a_distinct_message(self):
        entry = self.kit.catalog_entry("core-dev-stack")
        refusal = self.kit.preflight(
            entry, "debian", "glibc", self.probe_stub(free_inodes=entry["min_free_inodes"] - 1)
        )
        self.assertIn("inodes", refusal)
        self.assertIn("expand rootfs.img", refusal)

    def test_old_node_is_refused_for_npm_kit_only(self):
        zai = self.kit.catalog_entry("zai-glm")
        refusal = self.kit.preflight(zai, "debian", "glibc", self.probe_stub(node_major=16))
        self.assertIn("Node.js 18", refusal)
        self.assertIsNone(self.kit.preflight(zai, "debian", "glibc", self.probe_stub(node_major=18)))
        for native_id in ("claude-code", "codex", "agy", "opencode"):
            entry = self.kit.catalog_entry(native_id)
            self.assertIsNone(self.kit.preflight(entry, "debian", "glibc", self.probe_stub(node_major=0)))
            self.assertIsNone(
                self.kit.preflight(
                    entry, "alpine", "musl", self.probe_stub(node_major=0, sudo_usable=False)
                )
            )

    def test_sudo_kit_is_refused_in_lockdown(self):
        entry = self.kit.catalog_entry("core-dev-stack")
        refusal = self.kit.preflight(entry, "debian", "glibc", self.probe_stub(sudo_usable=False))
        self.assertIn("sudo", refusal)

    def test_eligible_kit_passes_preflight(self):
        entry = self.kit.catalog_entry("claude-code")
        self.assertIsNone(self.kit.preflight(entry, "debian", "glibc", self.probe_stub()))

    def test_npm_plan_installs_zai_glm_into_home_prefix_without_scripts(self):
        entry = self.kit.catalog_entry("zai-glm")
        steps = self.kit.plan_for(entry, "debian", "glibc", node_major=20)
        self.assertEqual(len(steps), 1)
        argv = steps[0]["argv"]
        self.assertEqual(argv[0], "npm")
        self.assertIn("--ignore-scripts", argv)
        self.assertIn("@z_ai/coding-helper@0.2.1", argv)
        self.assertFalse(steps[0]["sudo"])
        self.assertEqual(steps[0]["env"]["npm_config_prefix"], os.path.join(self.home, ".local"))

    def test_vendor_release_plans_have_no_sudo_on_glibc_or_musl(self):
        for kit_id in ("claude-code", "codex", "agy", "opencode"):
            entry = self.kit.catalog_entry(kit_id)
            for distro, libc in (("debian", "glibc"), ("alpine", "musl")):
                steps = self.kit.plan_for(entry, distro, libc)
                self.assertTrue(steps, kit_id)
                self.assertFalse(any(step["sudo"] for step in steps), kit_id)

    def test_core_stack_plan_is_the_only_sudo_plan(self):
        debian = self.kit.plan_for(self.kit.catalog_entry("core-dev-stack"), "debian", "glibc")
        self.assertTrue(all(step["sudo"] for step in debian))
        self.assertIn("build-essential", debian[1]["argv"])
        alpine = self.kit.plan_for(self.kit.catalog_entry("core-dev-stack"), "alpine", "musl")
        self.assertIn("build-base", alpine[0]["argv"])
        for kit_id in ("claude-code", "codex", "agy", "opencode", "zai-glm"):
            steps = self.kit.plan_for(self.kit.catalog_entry(kit_id), "debian", "glibc")
            self.assertFalse(any(step["sudo"] for step in steps))
            steps_musl = self.kit.plan_for(self.kit.catalog_entry(kit_id), "alpine", "musl")
            self.assertFalse(any(step["sudo"] for step in steps_musl))

    def test_install_without_confirmed_prints_the_plan_and_runs_nothing(self):
        self.kit.detect_distro_and_libc = lambda: ("debian", "glibc")
        self.kit.build_probe = lambda _deep: self.probe_stub()

        def explode(*_arguments, **_keywords):
            raise AssertionError("install must not run a step without --confirmed")

        self.kit.run_step = explode
        parser = self.kit.build_parser()
        arguments = parser.parse_args(["install", "codex"])
        lines = []
        self.kit.emit = lines.append
        self.assertEqual(self.kit.command_install(arguments), self.kit.EXIT_OK)
        text = "\n".join(lines)
        self.assertIn("https://api.github.com/repos/openai/codex/releases/latest", text)
        self.assertIn("sha256sum --check", text)
        self.assertIn("--confirmed", text)

    def test_sudo_double_confirmation_aborts_on_anything_but_yes(self):
        steps = self.kit.plan_for(self.kit.catalog_entry("core-dev-stack"), "debian", "glibc")
        self.kit.emit = lambda _line: None
        self.kit.sys.stdin = io.StringIO("n\n")
        self.assertFalse(self.kit.confirm_sudo(steps))
        self.kit.sys.stdin = io.StringIO("y\n")
        self.assertTrue(self.kit.confirm_sudo(steps))
        self.assertTrue(
            self.kit.confirm_sudo(self.kit.plan_for(self.kit.catalog_entry("codex"), "debian", "glibc"))
        )

    def test_checksum_mismatch_installs_nothing(self):
        payload = os.path.join(self.home, "artifact.tar.gz")
        calls = []

        def fake_run_step(argv, _env, interactive=False):
            calls.append(argv)
            with open(argv[-2] if argv[0] == "curl" else payload, "wb") as handle:
                handle.write(b"not the pinned bytes")
            return True

        self.kit.run_step = fake_run_step
        self.kit.emit = lambda _line: None
        entry = dict(self.kit.catalog_entry("agy"))
        entry["url"] = "https://example.invalid/agy.tar.gz"
        entry["sha256"] = "0" * 64
        self.assertIsNone(self.kit.install_native_tarball(entry, []))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".local", "bin", "agy")))

    def test_pinned_tarball_is_verified_extracted_and_installed(self):
        source = os.path.join(self.home, "source")
        os.makedirs(source, exist_ok=True)
        binary = os.path.join(source, "agy")
        with open(binary, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nexit 0\n")
        archive = os.path.join(self.home, "agy.tar.gz")
        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(binary, arcname="agy-1.0.0/agy")
        digest = self.kit.sha256_file(archive)

        def fake_run_step(argv, _env, interactive=False):
            if argv[0] == "curl":
                shutil.copyfile(archive, argv[-2])
                return True
            if argv[0] == "install":
                os.makedirs(os.path.dirname(argv[-1]), exist_ok=True)
                shutil.copyfile(argv[-2], argv[-1])
                os.chmod(argv[-1], 0o755)
                return True
            return False

        self.kit.run_step = fake_run_step
        self.kit.emit = lambda _line: None
        entry = dict(self.kit.catalog_entry("agy"))
        entry["url"] = "https://example.invalid/agy.tar.gz"
        entry["sha256"] = digest
        self.assertEqual(self.kit.install_native_tarball(entry, []), entry["version"])
        installed = os.path.join(self.home, ".local", "bin", "agy")
        self.assertTrue(os.access(installed, os.X_OK))

    def test_each_download_attempt_uses_a_fresh_empty_directory(self):
        root = self.kit.staging_root("agy")
        first = self.kit.fresh_directory(os.path.join(root, "attempt"))
        with open(os.path.join(first, "stale"), "w", encoding="utf-8") as handle:
            handle.write("old")
        second = self.kit.fresh_directory(os.path.join(root, "attempt"))
        self.assertEqual(os.listdir(second), [])
        self.assertTrue(second.startswith(os.path.join(self.home, ".cache", "pockd", "kits")))

    def test_archive_traversal_members_are_rejected(self):
        for name in ("../escape", "/absolute", "a/../../b", "~/evil"):
            self.assertFalse(self.kit.is_safe_member(name), name)
        for name in ("agy", "agy-1.0.0/agy", "dir/sub/file"):
            self.assertTrue(self.kit.is_safe_member(name), name)

    def test_extraction_refuses_a_traversal_archive(self):
        archive = os.path.join(self.home, "evil.tar.gz")
        victim = os.path.join(self.home, "payload")
        with open(victim, "w", encoding="utf-8") as handle:
            handle.write("payload")
        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(victim, arcname="../escaped")
        target = os.path.join(self.home, "unpacked")
        os.makedirs(target, exist_ok=True)
        self.assertFalse(self.kit.extract_tarball(archive, target))
        self.assertFalse(os.path.exists(os.path.join(self.home, "escaped")))

    def test_path_block_is_idempotent_and_preserves_user_lines(self):
        bashrc = os.path.join(self.home, ".bashrc")
        with open(bashrc, "w", encoding="utf-8") as handle:
            handle.write("# user before\nalias ll='ls -l'\n")
        self.kit.ensure_path_block()
        first = read_text(bashrc)
        self.kit.ensure_path_block()
        second = read_text(bashrc)
        self.assertEqual(first, second)
        self.assertEqual(second.count(self.kit.PATH_BLOCK_BEGIN), 1)
        self.assertEqual(second.count(self.kit.PATH_BLOCK_END), 1)
        self.assertIn("alias ll='ls -l'", second)
        self.assertIn("$HOME/.local/bin", second)
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".profile")))

    def test_path_block_prefers_an_existing_bash_profile(self):
        profile = os.path.join(self.home, ".bash_profile")
        with open(profile, "w", encoding="utf-8") as handle:
            handle.write("# login only\n")
        written = self.kit.ensure_path_block()
        self.assertIn(profile, written)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".profile")))
        self.assertIn("# login only", read_text(profile))

    def test_path_block_replacement_keeps_surrounding_text(self):
        existing = "head\n%s\nPATH=stale\n%s\ntail\n" % (
            self.kit.PATH_BLOCK_BEGIN,
            self.kit.PATH_BLOCK_END,
        )
        block = "%s\n%s%s\n" % (
            self.kit.PATH_BLOCK_BEGIN,
            self.kit.PATH_BLOCK_BODY,
            self.kit.PATH_BLOCK_END,
        )
        merged = self.kit.merge_path_block(existing, block)
        self.assertTrue(merged.startswith("head\n"))
        self.assertTrue(merged.endswith("tail\n"))
        self.assertNotIn("PATH=stale", merged)

    def test_a_failed_path_block_write_never_truncates_the_users_shell_config(self):
        bashrc = os.path.join(self.home, ".bashrc")
        original = "# precious\nalias ll='ls -l'\n"
        with open(bashrc, "w", encoding="utf-8") as handle:
            handle.write(original)
        real_replace = os.replace

        def refuse(source, target):
            if target == bashrc:
                raise OSError(28, "No space left on device")
            return real_replace(source, target)

        self.kit.os.replace = refuse
        self.addCleanup(setattr, self.kit.os, "replace", real_replace)
        written = self.kit.ensure_path_block()
        self.assertNotIn(bashrc, written)
        self.assertEqual(original, read_text(bashrc))
        self.assertFalse(os.path.exists(bashrc + ".pockd-tmp"))

    def test_the_path_block_is_written_through_a_temp_file_and_renamed(self):
        bashrc = os.path.join(self.home, ".bashrc")
        with open(bashrc, "w", encoding="utf-8") as handle:
            handle.write("# user\n")
        seen = []
        real_replace = os.replace

        def record(source, target):
            seen.append((source, target))
            return real_replace(source, target)

        self.kit.os.replace = record
        self.addCleanup(setattr, self.kit.os, "replace", real_replace)
        self.kit.ensure_path_block()
        self.assertIn((bashrc + ".pockd-tmp", bashrc), seen)
        self.assertIn("# user", read_text(bashrc))
        self.assertIn(self.kit.PATH_BLOCK_BEGIN, read_text(bashrc))
        self.assertEqual(0o644, os.stat(bashrc).st_mode & 0o777)

    def test_a_symlinked_temp_target_is_refused_without_following_it(self):
        bashrc = os.path.join(self.home, ".bashrc")
        with open(bashrc, "w", encoding="utf-8") as handle:
            handle.write("# user\n")
        victim = os.path.join(self.home, "victim")
        with open(victim, "w", encoding="utf-8") as handle:
            handle.write("untouched\n")
        os.symlink(victim, bashrc + ".pockd-tmp")
        self.assertFalse(self.kit.replace_file_atomically(bashrc, "new body\n"))
        self.assertEqual("untouched\n", read_text(victim))
        self.assertEqual("# user\n", read_text(bashrc))

    def test_core_dev_stack_fails_when_the_compiler_never_arrives(self):
        entry = self.kit.catalog_entry("core-dev-stack")
        self.kit.SYSTEM_BINARY_DIRECTORIES = [os.path.join(self.home, "empty-bin")]
        self.addCleanup(
            self.kit.__dict__.__setitem__, "SYSTEM_BINARY_DIRECTORIES", ["/usr/bin", "/bin"],
        )
        self.kit.shutil = types.SimpleNamespace(
            which=lambda name: None, rmtree=shutil.rmtree, copyfile=shutil.copyfile,
        )
        self.addCleanup(self.kit.__dict__.__setitem__, "shutil", shutil)
        notes = []
        self.kit.report = notes.append
        self.assertIsNone(self.kit.install_distro_packages(entry, []))
        self.assertTrue(any("did not deliver" in n for n in notes))

    def test_core_dev_stack_only_warns_about_base_tools_it_does_not_install(self):
        entry = self.kit.catalog_entry("core-dev-stack")
        system_bin = os.path.join(self.home, "fake-usr-bin")
        os.makedirs(system_bin, exist_ok=True)
        for name in self.kit.provided_binaries(entry):
            path = os.path.join(system_bin, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\nexit 0\n")
            os.chmod(path, 0o755)
        self.kit.SYSTEM_BINARY_DIRECTORIES = [system_bin]
        self.addCleanup(
            self.kit.__dict__.__setitem__, "SYSTEM_BINARY_DIRECTORIES", ["/usr/bin", "/bin"],
        )
        self.kit.shutil = types.SimpleNamespace(
            which=lambda name: None, rmtree=shutil.rmtree, copyfile=shutil.copyfile,
        )
        self.addCleanup(self.kit.__dict__.__setitem__, "shutil", shutil)
        notes = []
        self.kit.report = notes.append
        self.assertEqual(entry["version"], self.kit.install_distro_packages(entry, []))
        self.assertTrue(any("base tools this kit does not install" in n for n in notes))
        self.assertFalse(any("did not deliver" in n for n in notes))

    def test_core_dev_stack_verifies_every_binary_it_claims_to_provide(self):
        entry = self.kit.catalog_entry("core-dev-stack")
        self.assertEqual(["cc", "make", "pkg-config"], self.kit.provided_binaries(entry))
        for tool in self.kit.VERIFIED_CORE_TOOLS:
            self.assertNotIn(tool, self.kit.provided_binaries(entry))

    def test_receipt_records_the_verified_artifact(self):
        entry = self.kit.catalog_entry("codex")
        self.assertTrue(
            self.kit.write_receipt(
                entry,
                "0.175.0",
                "https://github.com/openai/codex/releases/download/rust-v0.175.0/codex-aarch64-unknown-linux-musl.tar.gz",
                "a" * 64,
            )
        )
        document = json.loads(
            read_text(os.path.join(self.home, ".local", "share", "pockd-kit", "codex.json"))
        )
        self.assertEqual(document["id"], "codex")
        self.assertEqual(document["version"], "0.175.0")
        self.assertEqual(document["method"], self.kit.METHOD_VENDOR_RELEASE)
        self.assertEqual(document["sha256"], "a" * 64)
        self.assertIn("installed_at", document)

        agy = self.kit.catalog_entry("agy")
        self.assertTrue(
            self.kit.write_receipt(
                agy,
                "1.4.0",
                "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.4.0/linux_arm64.tar.gz",
                "b" * 128,
                digest_alg="sha512",
            )
        )
        agy_doc = json.loads(
            read_text(os.path.join(self.home, ".local", "share", "pockd-kit", "agy.json"))
        )
        self.assertEqual(agy_doc["sha512"], "b" * 128)
        self.assertEqual(agy_doc["sha256"], "")

    def test_vendor_parsers_enforce_host_allowlist_and_checksum_formats(self):
        self.assertEqual(self.kit.parse_claude_version("2.1.341\n"), "2.1.341")
        self.assertEqual(self.kit.parse_claude_version("2.1.341-beta.1"), "2.1.341-beta.1")
        for bad_ver in ("", "v2.1.341", "2.1.341;id", "../2.1.341", "not-semver"):
            self.assertIsNone(self.kit.parse_claude_version(bad_ver))

        good_sha256 = "a" * 64
        good_claude = {
            "version": "2.1.341",
            "platforms": {
                "linux-arm64": {"binary": "claude", "checksum": good_sha256, "size": 1024},
                "linux-arm64-musl": {"binary": "claude", "checksum": good_sha256, "size": 1024},
            },
        }
        self.assertIsNotNone(self.kit.parse_claude_manifest(good_claude, "linux-arm64", "2.1.341"))
        self.assertIsNotNone(self.kit.parse_claude_manifest(good_claude, "linux-arm64-musl", "2.1.341"))
        self.assertIsNone(self.kit.parse_claude_manifest(good_claude, "linux-arm64", "9.9.9"))
        self.assertIsNone(
            self.kit.parse_claude_manifest(
                {"version": "2.1.341", "platforms": {"linux-arm64": {"checksum": "A" * 64, "size": 10}}},
                "linux-arm64",
                "2.1.341",
            )
        )
        self.assertIsNone(
            self.kit.parse_claude_manifest(
                {"version": "2.1.341", "platforms": {"linux-arm64": {"checksum": good_sha256, "size": True}}},
                "linux-arm64",
                "2.1.341",
            )
        )

        good_codex = {
            "tag_name": "rust-v0.175.0",
            "assets": [
                {
                    "name": self.kit.CODEX_ASSET_NAME,
                    "browser_download_url": self.kit.CODEX_DOWNLOAD_PREFIX + "rust-v0.175.0/" + self.kit.CODEX_ASSET_NAME,
                    "digest": "sha256:" + good_sha256,
                    "size": 2048,
                }
            ],
        }
        parsed_codex = self.kit.parse_codex_release(good_codex)
        self.assertEqual(parsed_codex["version"], "0.175.0")
        self.assertEqual(parsed_codex["sha256"], good_sha256)

        bad_codex_host = {
            "tag_name": "rust-v0.175.0",
            "assets": [
                {
                    "name": self.kit.CODEX_ASSET_NAME,
                    "browser_download_url": "https://evil.invalid/" + self.kit.CODEX_ASSET_NAME,
                    "digest": "sha256:" + good_sha256,
                }
            ],
        }
        self.assertIsNone(self.kit.parse_codex_release(bad_codex_host))
        bad_codex_no_digest = {
            "tag_name": "rust-v0.175.0",
            "assets": [
                {
                    "name": self.kit.CODEX_ASSET_NAME,
                    "browser_download_url": self.kit.CODEX_DOWNLOAD_PREFIX + "rust-v0.175.0/" + self.kit.CODEX_ASSET_NAME,
                }
            ],
        }
        self.assertIsNone(self.kit.parse_codex_release(bad_codex_no_digest))

        good_opencode = {
            "tag_name": "v2.5.1",
            "assets": [
                {
                    "name": self.kit.OPENCODE_ASSET_GLIBC,
                    "browser_download_url": self.kit.OPENCODE_DOWNLOAD_PREFIX + "v2.5.1/" + self.kit.OPENCODE_ASSET_GLIBC,
                    "digest": "sha256:" + good_sha256,
                    "size": 4096,
                },
                {
                    "name": self.kit.OPENCODE_ASSET_MUSL,
                    "browser_download_url": self.kit.OPENCODE_DOWNLOAD_PREFIX + "v2.5.1/" + self.kit.OPENCODE_ASSET_MUSL,
                    "digest": "sha256:" + good_sha256,
                    "size": 4096,
                },
            ],
        }
        parsed_oc_glibc = self.kit.parse_opencode_release(good_opencode, "glibc")
        self.assertEqual(parsed_oc_glibc["version"], "2.5.1")
        self.assertEqual(parsed_oc_glibc["asset"], self.kit.OPENCODE_ASSET_GLIBC)
        parsed_oc_musl = self.kit.parse_opencode_release(good_opencode, "musl")
        self.assertEqual(parsed_oc_musl["asset"], self.kit.OPENCODE_ASSET_MUSL)
        bad_oc_host = {
            "tag_name": "v2.5.1",
            "assets": [
                {
                    "name": self.kit.OPENCODE_ASSET_GLIBC,
                    "browser_download_url": "https://evil.invalid/" + self.kit.OPENCODE_ASSET_GLIBC,
                    "digest": "sha256:" + good_sha256,
                }
            ],
        }
        self.assertIsNone(self.kit.parse_opencode_release(bad_oc_host, "glibc"))
        bad_oc_no_digest = {
            "tag_name": "v2.5.1",
            "assets": [
                {
                    "name": self.kit.OPENCODE_ASSET_GLIBC,
                    "browser_download_url": self.kit.OPENCODE_DOWNLOAD_PREFIX + "v2.5.1/" + self.kit.OPENCODE_ASSET_GLIBC,
                }
            ],
        }
        self.assertIsNone(self.kit.parse_opencode_release(bad_oc_no_digest, "glibc"))

        good_sha512 = "f" * 128
        good_agy = {
            "version": "1.2.3",
            "url": self.kit.AGY_DOWNLOAD_PREFIX + "1.2.3/linux_arm64.tar.gz",
            "sha512": good_sha512,
        }
        self.assertEqual(self.kit.parse_agy_manifest(good_agy)["sha512"], good_sha512)
        self.assertIsNone(
            self.kit.parse_agy_manifest(dict(good_agy, url="https://evil.invalid/agy.tar.gz"))
        )
        self.assertIsNone(
            self.kit.parse_agy_manifest(dict(good_agy, url=self.kit.AGY_DOWNLOAD_PREFIX + "../escape.tar.gz"))
        )
        self.assertIsNone(self.kit.parse_agy_manifest(dict(good_agy, sha512="f" * 64)))
        self.assertIsNone(self.kit.parse_agy_manifest(dict(good_agy, sha512="F" * 128)))

    def test_install_vendor_claude_verifies_sha256_runs_install_and_cleans_staging(self):
        import hashlib

        payload = b"#!/bin/sh\nexit 0\n"
        digest = hashlib.sha256(payload).hexdigest()
        manifest = {
            "version": "2.1.341",
            "platforms": {
                "linux-arm64": {"binary": "claude", "checksum": digest, "size": len(payload)},
                "linux-arm64-musl": {"binary": "claude", "checksum": digest, "size": len(payload)},
            },
        }
        invoked = []

        def fake_run_step(argv, _env, interactive=False):
            invoked.append(argv)
            if argv[0] == "curl":
                dst = argv[-2]
                url = argv[-1]
                if url.endswith("/latest"):
                    with open(dst, "w", encoding="utf-8") as fh:
                        fh.write("2.1.341\n")
                elif url.endswith("/manifest.json"):
                    with open(dst, "w", encoding="utf-8") as fh:
                        json.dump(manifest, fh)
                elif url.endswith("/claude"):
                    with open(dst, "wb") as fh:
                        fh.write(payload)
                else:
                    return False
                return True
            if len(argv) == 2 and argv[1] == "install":
                self.assertTrue(os.access(argv[0], os.X_OK))
                return True
            return False

        self.kit.run_step = fake_run_step
        self.kit.emit = lambda _line: None
        entry = self.kit.catalog_entry("claude-code")
        outcome = self.kit.install_vendor_claude(entry, "musl")
        self.assertIsNotNone(outcome)
        version, url, checksum, alg = outcome
        self.assertEqual(version, "2.1.341")
        self.assertTrue(url.endswith("/2.1.341/linux-arm64-musl/claude"))
        self.assertEqual(checksum, digest)
        self.assertEqual(alg, "sha256")
        self.assertTrue(any(len(cmd) == 2 and cmd[1] == "install" for cmd in invoked))
        self.assertEqual(os.listdir(self.kit.staging_root("claude-code")), [])

        manifest["platforms"]["linux-arm64"]["checksum"] = "0" * 64
        invoked.clear()
        self.assertIsNone(self.kit.install_vendor_claude(entry, "glibc"))
        self.assertFalse(any(len(cmd) == 2 and cmd[1] == "install" for cmd in invoked))
        self.assertEqual(os.listdir(self.kit.staging_root("claude-code")), [])

    def test_install_vendor_codex_verifies_sha256_extracts_safely_and_cleans_staging(self):
        source = os.path.join(self.home, "codex-src")
        os.makedirs(source, exist_ok=True)
        member_path = os.path.join(source, self.kit.CODEX_BINARY_MEMBER)
        with open(member_path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        archive = os.path.join(self.home, self.kit.CODEX_ASSET_NAME)
        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(member_path, arcname=self.kit.CODEX_BINARY_MEMBER)
        digest = self.kit.sha256_file(archive)
        release = {
            "tag_name": "rust-v0.175.0",
            "assets": [
                {
                    "name": self.kit.CODEX_ASSET_NAME,
                    "browser_download_url": self.kit.CODEX_DOWNLOAD_PREFIX + "rust-v0.175.0/" + self.kit.CODEX_ASSET_NAME,
                    "digest": "sha256:" + digest,
                    "size": os.path.getsize(archive),
                }
            ],
        }
        seen_headers = []

        def fake_run_step(argv, _env, interactive=False):
            if argv[0] == "curl":
                dst = argv[-2]
                url = argv[-1]
                if url == self.kit.CODEX_RELEASE_API:
                    seen_headers.extend(argv)
                    with open(dst, "w", encoding="utf-8") as fh:
                        json.dump(release, fh)
                    return True
                if url.endswith(self.kit.CODEX_ASSET_NAME):
                    shutil.copyfile(archive, dst)
                    return True
                return False
            if argv[0] == "install":
                os.makedirs(os.path.dirname(argv[-1]), exist_ok=True)
                shutil.copyfile(argv[-2], argv[-1])
                os.chmod(argv[-1], 0o755)
                return True
            return False

        self.kit.run_step = fake_run_step
        self.kit.emit = lambda _line: None
        entry = self.kit.catalog_entry("codex")
        outcome = self.kit.install_vendor_codex(entry)
        self.assertIsNotNone(outcome)
        version, _url, checksum, alg = outcome
        self.assertEqual(version, "0.175.0")
        self.assertEqual(checksum, digest)
        self.assertEqual(alg, "sha256")
        self.assertIn("Accept: application/vnd.github+json", seen_headers)
        self.assertTrue(os.access(os.path.join(self.home, ".local", "bin", "codex"), os.X_OK))
        self.assertEqual(os.listdir(self.kit.staging_root("codex")), [])

    def test_install_vendor_opencode_verifies_sha256_extracts_and_cleans_staging(self):
        source = os.path.join(self.home, "opencode-src")
        os.makedirs(source, exist_ok=True)
        member_path = os.path.join(source, self.kit.OPENCODE_BINARY_MEMBER)
        with open(member_path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        archive = os.path.join(self.home, self.kit.OPENCODE_ASSET_GLIBC)
        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(member_path, arcname=self.kit.OPENCODE_BINARY_MEMBER)
        digest = self.kit.sha256_file(archive)
        release = {
            "tag_name": "v2.5.1",
            "assets": [
                {
                    "name": self.kit.OPENCODE_ASSET_GLIBC,
                    "browser_download_url": self.kit.OPENCODE_DOWNLOAD_PREFIX + "v2.5.1/" + self.kit.OPENCODE_ASSET_GLIBC,
                    "digest": "sha256:" + digest,
                    "size": os.path.getsize(archive),
                }
            ],
        }

        def fake_run_step(argv, _env, interactive=False):
            if argv[0] == "curl":
                dst = argv[-2]
                url = argv[-1]
                if url == self.kit.OPENCODE_RELEASE_API:
                    with open(dst, "w", encoding="utf-8") as fh:
                        json.dump(release, fh)
                    return True
                if url.endswith(self.kit.OPENCODE_ASSET_GLIBC):
                    shutil.copyfile(archive, dst)
                    return True
                return False
            if argv[0] == "install":
                os.makedirs(os.path.dirname(argv[-1]), exist_ok=True)
                shutil.copyfile(argv[-2], argv[-1])
                os.chmod(argv[-1], 0o755)
                return True
            return False

        self.kit.run_step = fake_run_step
        self.kit.emit = lambda _line: None
        entry = self.kit.catalog_entry("opencode")
        outcome = self.kit.install_vendor_opencode(entry, "glibc")
        self.assertIsNotNone(outcome)
        version, _url, checksum, alg = outcome
        self.assertEqual(version, "2.5.1")
        self.assertEqual(checksum, digest)
        self.assertEqual(alg, "sha256")
        self.assertTrue(os.access(os.path.join(self.home, ".local", "bin", "opencode"), os.X_OK))
        self.assertEqual(os.listdir(self.kit.staging_root("opencode")), [])

    def test_install_vendor_agy_verifies_sha512_and_handles_post_install_non_fatally(self):
        source = os.path.join(self.home, "agy-src")
        os.makedirs(source, exist_ok=True)
        member_path = os.path.join(source, self.kit.AGY_BINARY_MEMBER)
        with open(member_path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        archive = os.path.join(self.home, "agy-release.tar.gz")
        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(member_path, arcname="bin/" + self.kit.AGY_BINARY_MEMBER)
        digest512 = self.kit.sha512_file(archive)
        manifest = {
            "version": "1.5.2",
            "url": self.kit.AGY_DOWNLOAD_PREFIX + "1.5.2/linux_arm64_musl.tar.gz",
            "sha512": digest512,
        }
        post_install_called = []

        def fake_run_step(argv, _env, interactive=False):
            if argv[0] == "curl":
                dst = argv[-2]
                url = argv[-1]
                if url.endswith("/linux_arm64_musl.json") or url.endswith("/linux_arm64.json"):
                    with open(dst, "w", encoding="utf-8") as fh:
                        json.dump(manifest, fh)
                    return True
                if url == manifest["url"]:
                    shutil.copyfile(archive, dst)
                    return True
                return False
            if argv[0] == "install":
                os.makedirs(os.path.dirname(argv[-1]), exist_ok=True)
                shutil.copyfile(argv[-2], argv[-1])
                os.chmod(argv[-1], 0o755)
                return True
            if len(argv) == 2 and argv[1] == "install":
                post_install_called.append(argv)
                return False
            return False

        self.kit.run_step = fake_run_step
        self.kit.emit = lambda _line: None
        self.kit.report = lambda _line: None
        entry = self.kit.catalog_entry("agy")
        outcome = self.kit.install_vendor_agy(entry, "musl")
        self.assertIsNotNone(outcome)
        version, _url, checksum, alg = outcome
        self.assertEqual(version, "1.5.2")
        self.assertEqual(checksum, digest512)
        self.assertEqual(alg, "sha512")
        self.assertEqual(len(post_install_called), 1)
        self.assertTrue(os.access(os.path.join(self.home, ".local", "bin", "agy"), os.X_OK))
        self.assertEqual(os.listdir(self.kit.staging_root("agy")), [])

        manifest["sha512"] = "0" * 128
        self.assertIsNone(self.kit.install_vendor_agy(entry, "glibc"))
        self.assertEqual(os.listdir(self.kit.staging_root("agy")), [])

    def test_npm_node22_bootstrap_only_runs_when_min_node_exceeds_installed(self):
        synthetic_node22 = dict(
            self.kit.catalog_entry("zai-glm"),
            min_node_major=22,
            min_free_bytes=400 * 1024 * 1024,
        )
        base_probe = {
            "node_major": 20,
            "sudo_usable": True,
            "free_bytes": 4 * 1024 * 1024 * 1024,
            "free_inodes": 200000,
        }
        self.assertIsNone(self.kit.preflight(synthetic_node22, "debian", "glibc", base_probe))
        steps = self.kit.plan_for(synthetic_node22, "debian", "glibc", node_major=20)
        bootstrap_steps = [step for step in steps if step.get("bootstrap_node22")]
        self.assertEqual(len(bootstrap_steps), 3)
        self.assertIn(self.kit.PINNED_NODE_URL, bootstrap_steps[0]["argv"])
        self.assertIn("pinned:" + self.kit.PINNED_NODE_SHA256, bootstrap_steps[1]["argv"])
        self.assertTrue(steps[-1]["argv"][0].endswith("/.local/bin/npm"))

        musl_refusal = self.kit.preflight(synthetic_node22, "alpine", "musl", base_probe)
        self.assertIsNotNone(musl_refusal)
        self.assertIn("Node.js 22", musl_refusal)

        tight_node20 = dict(base_probe, free_bytes=550 * 1024 * 1024)
        space_refusal = self.kit.preflight(synthetic_node22, "debian", "glibc", tight_node20)
        self.assertIsNotNone(space_refusal)
        self.assertIn("600 MB", space_refusal)

        zai_steps = self.kit.plan_for(self.kit.catalog_entry("zai-glm"), "debian", "glibc", node_major=20)
        self.assertFalse(any(step.get("bootstrap_node22") for step in zai_steps))

        node_header_dir = os.path.join(
            self.home, ".local", "share", "pockd-node", "current", "include", "node"
        )
        os.makedirs(node_header_dir, exist_ok=True)
        with open(os.path.join(node_header_dir, "node_version.h"), "w", encoding="utf-8") as fh:
            fh.write("#define NODE_MAJOR_VERSION 22\n")
        self.assertEqual(self.kit.detect_node_major(), 22)

    def test_progress_sanitizes_control_chars_and_throttles_without_slicing_json(self):
        cleaned = self.kit.sanitize_bridge_text("\x1b[31m-error\r\tline\u202e\nnext", 40)
        self.assertEqual(cleaned, "-error line next")
        self.assertLessEqual(len(self.kit.sanitize_bridge_text("я" * 100, 30).encode("utf-8")), 30)

        sent = []
        original_send = self.kit.send_bridge_notify
        self.kit.send_bridge_notify = lambda title, body, tag: sent.append((title, body, tag))
        try:
            reporter = self.kit.ProgressReporter("claude-code", "Claude Code", 4)
            reporter.begin_step(2, "download", "Downloading", expected_bytes=1000, download=True)
            reporter.update_download(200, 1000, 100)
            reporter.update_download(800, 1000, 500)
            self.assertEqual(len(sent), 1)
            reporter._publish("running", detail="Ж" * 200, force=True)
            self.assertEqual(len(sent), 2)
            _title, body, tag = sent[-1]
            self.assertEqual(tag, "pockd-kit:progress:claude-code")
            self.assertLessEqual(len(body.encode("utf-8")), 480)
            parsed = json.loads(body)
            self.assertEqual(parsed["v"], 1)
            self.assertEqual(parsed["s"], 2)

            os.environ["COLUMNS"] = "42"
            try:
                reporter.is_tty = True
                reporter.begin_step(2, "download", "Downloading Claude Code binary very long label",
                                    detail="v2.1.345", expected_bytes=326 * 1024 * 1024, download=True)
                reporter.update_download(130 * 1024 * 1024, 326 * 1024 * 1024, 2 * 1024 * 1024)
                reporter.note_output("Installing very long path /home/mindone/.local/share/claude/versions/2.1.345")
                lines = reporter._build_live_lines()
                self.assertGreaterEqual(len(lines), 6)
                for line in lines:
                    plain = self.kit.ANSI_ESCAPE_RE.sub("", line)
                    self.assertLessEqual(len(plain), 41, plain)
                self.assertTrue(self.kit.is_sudo_noise_line("sudo: unable to resolve host pockd: Name or service not known"))
                self.assertTrue(self.kit.is_sudo_noise_line("sudo: unable to send audit message: Operation not permitted"))
                self.assertFalse(self.kit.is_sudo_noise_line("Setting up gcc-14 ..."))
            finally:
                os.environ.pop("COLUMNS", None)
        finally:
            self.kit.send_bridge_notify = original_send


if __name__ == "__main__":
    unittest.main(verbosity=2)
