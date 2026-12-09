#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import importlib.machinery
import importlib.util
import inspect
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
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
BUILD_ROOTFS = os.path.join(ROOTFS_DIR, "build-rootfs.py")
INSTALL_SCRIPT = os.path.join(CONTAINER_DIR, "install.sh")

TOKEN = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

sys.path.insert(0, BIN_DIR)
import pockd_bridge as bridge


def build_rootfs_module():
    spec = importlib.util.spec_from_file_location("pockd_build_rootfs", BUILD_ROOTFS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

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
    "nodejs",
    "npm",
    "curl",
    "ca-certificates",
    "openssh-client",
    "ripgrep",
    "jq",
    "nano",
    "sudo",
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
    completed = subprocess.run(
        ["bash", BUILD_SCRIPT, "--host-only"], capture_output=True, text=True, check=False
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
            "nameserver 8.8.8.8\noptions timeout:1 attempts:2\n",
        )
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
                "/usr/local/bin/pockd_bridge.py",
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
        source = inspect.getsource(build_rootfs_module().prepare_context)
        self.assertIn("ignore=COPY_IGNORE", source)
        ignored = build_rootfs_module().COPY_IGNORE(
            BIN_DIR, ["pockd_bridge.py", "__pycache__", "stale.pyc"]
        )
        self.assertEqual(sorted(ignored), ["__pycache__", "stale.pyc"])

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
            ["--rootfs-img", "a.img", "--rootfs-dir", "bdir"],
            ["--no-rootfs", "--rootfs-img", "a.img"],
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
