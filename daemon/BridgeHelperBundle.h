// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
#ifndef POCKD_BRIDGE_HELPER_BUNDLE_H
#define POCKD_BRIDGE_HELPER_BUNDLE_H

#include <sys/types.h>

#include <cstddef>

namespace pockd {

struct BridgeHelperSpec {
  const char* fileName;
  const char* sha256;
  mode_t mode;
  const char* data;
  std::size_t size;
};

inline constexpr std::size_t kBridgeHelperCount = 6;
inline constexpr std::size_t kBridgeHelperMaxBytes = 8621;

inline constexpr BridgeHelperSpec kBridgeHelpers[kBridgeHelperCount] = {
    {
        "pockd_bridge.py",
        "30fb25241a146c60254e0c1680b4b060d73537f8409fe9b81acd590c27c60b8b",
        0644,
        R"POCKDBRIDGE(# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import ipaddress
import json
import os
import socket
import sys
import time

DEFAULT_SOCKET = "/run/pockd/bridge.sock"
SOCKET_ENV = "POCKD_BRIDGE_SOCK"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_TRANSPORT = 3
EXIT_REJECTED = 4
EXIT_TIMEOUT = 5

MAX_URL_LENGTH = 2048
MAX_TITLE_LENGTH = 120
MAX_BODY_LENGTH = 500
MAX_TAG_LENGTH = 64
MAX_SESSION_NAME_LENGTH = 32
MAX_CHOICES = 3
MAX_CHOICE_LENGTH = 40
MAX_REPLY_LENGTH = 500
MIN_ASK_TIMEOUT_SECONDS = 1
MAX_ASK_TIMEOUT_SECONDS = 3600
DEFAULT_ASK_TIMEOUT_SECONDS = 300

TAG_ALLOWED = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:")
HOST_ALLOWED = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
URL_UNSAFE = set('"<>\\^`{|}')
CONNECT_TIMEOUT_SECONDS = 5.0
READ_LIMIT_BYTES = 65536


def socket_path(override=None):
    if override:
        return override
    return os.environ.get(SOCKET_ENV) or DEFAULT_SOCKET


def has_lone_surrogate(text):
    for character in text:
        code = ord(character)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def byte_length(text):
    return len(text.encode("utf-8"))


def is_valid_port(port_text):
    if not port_text or len(port_text) > 5 or not port_text.isdigit():
        return False
    port = int(port_text)
    return 1 <= port <= 65535


def has_non_empty_host(authority):
    if authority.startswith("["):
        closing = authority.find("]")
        if closing < 2:
            return False
        literal = authority[1:closing]
        try:
            ipaddress.IPv6Address(literal)
        except ValueError:
            return False
        rest = authority[closing + 1 :]
        if not rest:
            return True
        if not rest.startswith(":"):
            return False
        return is_valid_port(rest[1:])
    if ":" in authority:
        host, port_text = authority.split(":", 1)
        if ":" in port_text or not is_valid_port(port_text):
            return False
    else:
        host = authority
    if not host or host.startswith(".") or ".." in host:
        return False
    return all(ch in HOST_ALLOWED for ch in host)


def validate_url(url):
    if not url:
        return "url is empty"
    if has_lone_surrogate(url):
        return "url contains invalid utf-8"
    if byte_length(url) > MAX_URL_LENGTH:
        return "url exceeds %d characters" % MAX_URL_LENGTH
    lowered = url.lower()
    if lowered.startswith("http://"):
        scheme_length = 7
    elif lowered.startswith("https://"):
        scheme_length = 8
    else:
        return "url scheme must be http or https"
    for character in url:
        code = ord(character)
        if code <= 0x20 or code >= 0x7F or character in URL_UNSAFE:
            return "url contains a control, whitespace or unsafe character"
    remainder = url[scheme_length:]
    authority = remainder
    for index, character in enumerate(remainder):
        if character in "/?#":
            authority = remainder[:index]
            break
    if not authority:
        return "url has no host"
    if "@" in authority:
        return "url must not carry userinfo before the host"
    if not has_non_empty_host(authority):
        return "url has no host"
    return None


def current_session():
    value = os.environ.get("POCKD_SESSION") or ""
    if not value or len(value) > MAX_SESSION_NAME_LENGTH:
        return ""
    if value[0] in "-.":
        return ""
    for character in value:
        if not (character.isascii() and (character.isalnum() or character in "._-")):
            return ""
    return value


def validate_tag(tag):
    if not tag:
        return "tag is empty"
    if has_lone_surrogate(tag):
        return "tag contains invalid utf-8"
    if byte_length(tag) > MAX_TAG_LENGTH:
        return "tag exceeds %d characters" % MAX_TAG_LENGTH
    for character in tag:
        if character not in TAG_ALLOWED:
            return "tag allows only letters, digits, dot, underscore, hyphen and colon"
    return None


def validate_text(text, limit, field, allow_newlines):
    if has_lone_surrogate(text):
        return "%s contains invalid utf-8" % field
    if byte_length(text) > limit:
        return "%s exceeds %d characters" % (field, limit)
    for character in text:
        code = ord(character)
        if allow_newlines and code == 0x0A:
            continue
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            return "%s contains a control character" % field
        if (0x202A <= code <= 0x202E) or (0x2066 <= code <= 0x2069):
            return "%s contains a control character" % field
    return None


def validate_choices(choices):
    if len(choices) > MAX_CHOICES:
        return "choices cannot exceed %d items" % MAX_CHOICES
    for item in choices:
        if not item:
            return "choice must have at least 1 character"
        problem = validate_text(item, MAX_CHOICE_LENGTH, "choice", False)
        if problem is not None:
            return problem
    return None


def write_stdout(text):
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        devnull = None
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        finally:
            if devnull is not None:
                try:
                    os.close(devnull)
                except OSError:
                    pass


def call_bridge(payload, override=None, timeout=CONNECT_TIMEOUT_SECONDS):
    path = socket_path(override)
    try:
        encoded = (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
    except UnicodeEncodeError:
        return False, None, "payload contains invalid utf-8"
    try:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as error:
        return False, None, "cannot create a unix socket: %s" % error
    deadline = time.monotonic() + max(0.1, float(timeout))
    try:
        connection.settimeout(max(0.1, deadline - time.monotonic()))
        connection.connect(path)
        connection.sendall(encoded)
        buffer = b""
        while b"\n" not in buffer:
            if len(buffer) > READ_LIMIT_BYTES:
                return False, None, "bridge reply is too large"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False, None, "bridge socket %s timed out" % path
            connection.settimeout(remaining)
            chunk = connection.recv(4096)
            if not chunk:
                break
            buffer += chunk
    except FileNotFoundError:
        return False, None, "bridge socket %s does not exist" % path
    except ConnectionRefusedError:
        return False, None, "bridge socket %s refused the connection" % path
    except PermissionError:
        return False, None, "bridge socket %s is not accessible" % path
    except (socket.timeout, TimeoutError):
        return False, None, "bridge socket %s timed out" % path
    except OSError as error:
        return False, None, "bridge socket %s failed: %s" % (path, error)
    finally:
        try:
            connection.close()
        except OSError:
            pass

    if not buffer:
        return False, None, "bridge closed the connection without replying"
    if b"\n" not in buffer:
        return False, None, "bridge reply was truncated"
    text = buffer.split(b"\n", 1)[0].decode("utf-8", "replace")
    try:
        document = json.loads(text)
    except ValueError:
        return False, None, "bridge replied with invalid json"
    if not isinstance(document, dict):
        return False, None, "bridge replied with an unexpected json type"
    return True, document, ""


def report(message):
    try:
        sys.stderr.write("%s: %s\n" % (os.path.basename(sys.argv[0]), message))
    except BrokenPipeError:
        pass


def run_command(payload, override=None, timeout=CONNECT_TIMEOUT_SECONDS):
    delivered, document, transport_error = call_bridge(payload, override, timeout=timeout)
    if not delivered:
        report(transport_error)
        return EXIT_TRANSPORT, None
    if not document.get("ok"):
        error_text = str(document.get("error", "unspecified error"))
        report("rejected: %s" % error_text)
        if "timed out" in error_text.lower():
            return EXIT_TIMEOUT, document
        return EXIT_REJECTED, document
    return EXIT_OK, document
)POCKDBRIDGE",
        8621,
    },
    {
        "open-url",
        "b697c725574b667d74a6e2409fa87945f2d8fc402a4236ffc9bc785167c2f304",
        0755,
        R"POCKDBRIDGE(#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import fcntl
import os
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from pockd_bridge import EXIT_OK, EXIT_USAGE, report, run_command, validate_url, write_stdout

MAX_WATCH_TIMEOUT_SECONDS = 600
LOOPBACK_TCP_ADDRS = frozenset({"0100007F", "00000000"})
LOOPBACK_TCP6_ADDRS = frozenset(
    {
        "00000000000000000000000001000000",
        "00000000000000000000000000000000",
        "0000000000000000FFFF00000100007F",
    }
)


def extract_localhost_callback_port(url):
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.query:
        return None
    params = parse_qs(parsed.query, keep_blank_values=False)
    for key in ("redirect_uri", "redirect_url"):
        values = params.get(key)
        if not values:
            continue
        for raw_redirect in values:
            try:
                redirect = urlparse(raw_redirect)
            except ValueError:
                continue
            if redirect.scheme.lower() != "http":
                continue
            host = (redirect.hostname or "").lower()
            if host not in ("localhost", "127.0.0.1", "::1"):
                continue
            try:
                port = redirect.port
            except ValueError:
                continue
            if port is not None and 1 <= port <= 65535:
                return port
    return None


def is_local_port_listening(port):
    target_hex = "%04X" % port
    for proc_path, allowed_ips in (
        ("/proc/net/tcp", LOOPBACK_TCP_ADDRS),
        ("/proc/net/tcp6", LOOPBACK_TCP6_ADDRS),
    ):
        try:
            with open(proc_path, "r", encoding="utf-8") as handle:
                next(handle, None)
                for line in handle:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    local_addr = parts[1]
                    state = parts[3]
                    if state != "0A" or ":" not in local_addr:
                        continue
                    ip_hex, port_hex = local_addr.rsplit(":", 1)
                    if port_hex.upper() == target_hex and ip_hex.upper() in allowed_ips:
                        return True
        except OSError:
            continue
    return False


def acquire_watcher_lock(port):
    uid = os.getuid()
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if runtime_dir and os.path.isdir(runtime_dir) and not os.path.islink(runtime_dir):
        lock_dir = runtime_dir
    else:
        lock_dir = os.path.join(tempfile.gettempdir(), "pockd-watch-%d" % uid)
        try:
            os.makedirs(lock_dir, mode=0o700, exist_ok=True)
            st = os.lstat(lock_dir)
            if os.path.islink(lock_dir) or not os.path.isdir(lock_dir) or st.st_uid != uid:
                return None
            os.chmod(lock_dir, 0o700)
        except OSError:
            return None
    lock_path = os.path.join(lock_dir, "pockd-watch-%d.lock" % port)
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def spawn_oauth_return_watcher(port, socket_override):
    if not is_local_port_listening(port):
        return False
    command = [
        sys.executable,
        os.path.realpath(__file__),
        "--watch-port",
        str(port),
    ]
    if socket_override:
        command.append("--socket=" + socket_override)
    try:
        subprocess.Popen(
            command,
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        return True
    except OSError:
        return False


def watch_port_and_focus(port, socket_override, timeout_seconds):
    lock_fd = acquire_watcher_lock(port)
    if lock_fd is None:
        return EXIT_OK
    try:
        capped = min(max(1, int(timeout_seconds)), MAX_WATCH_TIMEOUT_SECONDS)
        deadline = time.monotonic() + capped
        while time.monotonic() < deadline:
            if not is_local_port_listening(port):
                time.sleep(0.4)
                code, _ = run_command({"cmd": "focus_app"}, socket_override)
                return code
            time.sleep(1.0)
        return EXIT_OK
    finally:
        try:
            os.close(lock_fd)
        except OSError:
            pass


def main(argv):
    parser = argparse.ArgumentParser(
        prog="open-url",
        description="Open an http or https URL in the Android browser on the host device.",
        epilog="Exit codes: 0 opened, 2 bad arguments, 3 bridge unreachable, 4 rejected.",
    )
    parser.add_argument("url", nargs="?", help="absolute http:// or https:// URL, at most 2048 characters")
    parser.add_argument("--socket", default=None, help="bridge socket path override")
    parser.add_argument("--quiet", action="store_true", help="do not print the opened URL")
    parser.add_argument("--watch-port", type=int, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--watch-timeout", type=int, default=300, help=argparse.SUPPRESS)
    arguments = parser.parse_args(argv)

    if arguments.watch_port is not None:
        if arguments.watch_port < 1 or arguments.watch_port > 65535:
            report("watch port must be between 1 and 65535")
            return EXIT_USAGE
        if arguments.watch_timeout < 1 or arguments.watch_timeout > MAX_WATCH_TIMEOUT_SECONDS:
            report("watch timeout must be between 1 and %d seconds" % MAX_WATCH_TIMEOUT_SECONDS)
            return EXIT_USAGE
        return watch_port_and_focus(arguments.watch_port, arguments.socket, arguments.watch_timeout)

    if arguments.url is None:
        parser.error("the following arguments are required: url")

    problem = validate_url(arguments.url)
    if problem is not None:
        report(problem)
        return EXIT_USAGE

    code, document = run_command({"cmd": "open_url", "url": arguments.url}, arguments.socket)
    if code != EXIT_OK:
        return code
    callback_port = extract_localhost_callback_port(arguments.url)
    if callback_port is not None:
        spawn_oauth_return_watcher(callback_port, arguments.socket)
    if not arguments.quiet:
        delivered = document.get("delivered", 0)
        write_stdout("opened %s (listeners: %s)\n" % (arguments.url, delivered))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
)POCKDBRIDGE",
        6911,
    },
    {
        "notify-android",
        "8aff98018a7e4670499e840bf70627ff4871a7881a73b9b7edb9bef0d32d56cd",
        0755,
        R"POCKDBRIDGE(#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from pockd_bridge import (
    EXIT_OK,
    EXIT_USAGE,
    MAX_BODY_LENGTH,
    MAX_TITLE_LENGTH,
    report,
    run_command,
    validate_tag,
    validate_text,
    validate_url,
    write_stdout,
)


def main(argv):
    parser = argparse.ArgumentParser(
        prog="notify-android",
        description="Post an Android notification from inside the pockd Linux container.",
        epilog="Exit codes: 0 posted, 2 bad arguments, 3 bridge unreachable, 4 rejected.",
    )
    parser.add_argument("title", help="notification title, 1 to 120 characters, single line")
    parser.add_argument(
        "body",
        nargs="*",
        default=[],
        help="notification body words, joined with spaces, at most 500 characters",
    )
    parser.add_argument("--body", dest="body_option", default=None, help="notification body text")
    parser.add_argument("--url", default=None, help="http or https URL opened when tapped")
    parser.add_argument("--tag", default=None, help="stable tag used to replace a notification")
    parser.add_argument("--socket", default=None, help="bridge socket path override")
    parser.add_argument("--quiet", action="store_true", help="do not print a confirmation")
    arguments = parser.parse_args(argv)

    if arguments.body_option is not None and arguments.body:
        report("pass the body either positionally or through --body, not both")
        return EXIT_USAGE

    body = arguments.body_option
    if body is None:
        body = " ".join(arguments.body)

    if not arguments.title:
        report("title must have at least 1 character")
        return EXIT_USAGE
    problem = validate_text(arguments.title, MAX_TITLE_LENGTH, "title", False)
    if problem is not None:
        report(problem)
        return EXIT_USAGE
    problem = validate_text(body, MAX_BODY_LENGTH, "body", True)
    if problem is not None:
        report(problem)
        return EXIT_USAGE

    payload = {"cmd": "notify", "title": arguments.title, "body": body}
    if arguments.url is not None:
        problem = validate_url(arguments.url)
        if problem is not None:
            report(problem)
            return EXIT_USAGE
        payload["url"] = arguments.url
    if arguments.tag is not None:
        problem = validate_tag(arguments.tag)
        if problem is not None:
            report(problem)
            return EXIT_USAGE
        payload["tag"] = arguments.tag

    code, document = run_command(payload, arguments.socket)
    if code != EXIT_OK:
        return code
    if not arguments.quiet:
        delivered = document.get("delivered", 0)
        write_stdout("notified (listeners: %s)\n" % delivered)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
)POCKDBRIDGE",
        2953,
    },
    {
        "ask-android",
        "7d50c1b1ad02c5182747a0e143cd447cbe0978a182b3ec9e026535cda16b6553",
        0755,
        R"POCKDBRIDGE(#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from pockd_bridge import (
    DEFAULT_ASK_TIMEOUT_SECONDS,
    EXIT_OK,
    EXIT_REJECTED,
    EXIT_USAGE,
    MAX_ASK_TIMEOUT_SECONDS,
    MAX_BODY_LENGTH,
    MAX_REPLY_LENGTH,
    MAX_TITLE_LENGTH,
    MIN_ASK_TIMEOUT_SECONDS,
    current_session,
    report,
    run_command,
    validate_choices,
    validate_tag,
    validate_text,
    write_stdout,
)

TMUX_TARGET_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,63}$")
TMUX_COMMAND_TIMEOUT_SECONDS = 10


def send_to_tmux(target, reply):
    problem = validate_text(reply, MAX_REPLY_LENGTH, "reply", False)
    if problem is not None:
        report("refusing to send unsafe reply to tmux: %s" % problem)
        return False
    for command in (
        ["tmux", "send-keys", "-t", target, "-l", "--", reply],
        ["tmux", "send-keys", "-t", target, "Enter"],
    ):
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=TMUX_COMMAND_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            report("tmux send-keys timed out")
            return False
        except OSError as error:
            report("tmux send-keys failed: %s" % error)
            return False
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            report("tmux send-keys failed: %s" % (detail or ("exit %d" % completed.returncode)))
            return False
    return True


def main(argv):
    parser = argparse.ArgumentParser(
        prog="ask-android",
        description="Ask a question via an Android notification with optional 1-tap choices "
        "and inline reply, and print the user reply to stdout.",
        epilog="Exit codes: 0 answered, 2 bad arguments, 3 bridge unreachable, "
        "4 rejected or cancelled, 5 timed out.",
    )
    parser.add_argument("title", help="question title, 1 to 120 characters, single line")
    parser.add_argument(
        "body",
        nargs="*",
        default=[],
        help="question details joined with spaces, at most 500 characters",
    )
    parser.add_argument("--body", dest="body_option", default=None, help="question details text")
    parser.add_argument(
        "--choice",
        action="append",
        default=[],
        help="1-tap notification choice button (repeat up to 3 times, 1 to 40 characters each)",
    )
    parser.add_argument(
        "--no-text",
        action="store_true",
        help="disable free-text inline reply and accept only --choice buttons",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_ASK_TIMEOUT_SECONDS,
        help="seconds to wait for a reply (1 to 3600, default 300)",
    )
    parser.add_argument("--tag", default=None, help="stable tag for grouping the question")
    parser.add_argument(
        "--send-tmux",
        default=None,
        help="also type the reply and press Enter in this tmux session or pane",
    )
    parser.add_argument("--socket", default=None, help="bridge socket path override")
    parser.add_argument("--json", action="store_true", help="print the raw JSON reply object")
    arguments = parser.parse_args(argv)

    if arguments.body_option is not None and arguments.body:
        report("pass the body either positionally or through --body, not both")
        return EXIT_USAGE

    body = arguments.body_option
    if body is None:
        body = " ".join(arguments.body)

    if not arguments.title:
        report("title must have at least 1 character")
        return EXIT_USAGE
    problem = validate_text(arguments.title, MAX_TITLE_LENGTH, "title", False)
    if problem is not None:
        report(problem)
        return EXIT_USAGE
    problem = validate_text(body, MAX_BODY_LENGTH, "body", True)
    if problem is not None:
        report(problem)
        return EXIT_USAGE
    problem = validate_choices(arguments.choice)
    if problem is not None:
        report(problem)
        return EXIT_USAGE
    if arguments.no_text and not arguments.choice:
        report("--no-text requires at least one --choice")
        return EXIT_USAGE
    if (
        arguments.timeout < MIN_ASK_TIMEOUT_SECONDS
        or arguments.timeout > MAX_ASK_TIMEOUT_SECONDS
    ):
        report(
            "--timeout must be between %d and %d seconds"
            % (MIN_ASK_TIMEOUT_SECONDS, MAX_ASK_TIMEOUT_SECONDS)
        )
        return EXIT_USAGE
    if arguments.send_tmux is not None and not TMUX_TARGET_PATTERN.match(arguments.send_tmux):
        report("invalid --send-tmux target")
        return EXIT_USAGE

    payload = {
        "cmd": "ask",
        "title": arguments.title,
        "body": body,
        "choices": list(arguments.choice),
        "allow_text": not arguments.no_text,
        "timeout_sec": arguments.timeout,
    }
    if arguments.tag is not None:
        problem = validate_tag(arguments.tag)
        if problem is not None:
            report(problem)
            return EXIT_USAGE
        payload["tag"] = arguments.tag
    session = current_session()
    if session:
        payload["session"] = session

    try:
        code, document = run_command(
            payload, arguments.socket, timeout=float(arguments.timeout) + 10.0
        )
    except KeyboardInterrupt:
        return 130
    if code != EXIT_OK:
        return code

    raw_reply = document.get("reply")
    if not isinstance(raw_reply, str):
        report("bridge replied without a string reply field")
        return EXIT_REJECTED
    if arguments.send_tmux is not None and not send_to_tmux(arguments.send_tmux, raw_reply):
        return 1
    if arguments.json:
        write_stdout(json.dumps(document, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        write_stdout(raw_reply + "\n")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
)POCKDBRIDGE",
        6226,
    },
    {
        "keep-awake",
        "96221eb98b9e3380f353434f9add771221ead661a7debc825383cac8dcd7a532",
        0755,
        R"POCKDBRIDGE(#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from pockd_bridge import EXIT_OK, EXIT_REJECTED, report, run_command, write_stdout


def main(argv):
    parser = argparse.ArgumentParser(
        prog="keep-awake",
        description="Hold or release the Android wake lock that keeps background agents running.",
        epilog="Exit codes: 0 applied, 2 bad arguments, 3 bridge unreachable, 4 rejected.",
    )
    parser.add_argument(
        "action",
        choices=["on", "off", "status"],
        help="on holds the wake lock, off releases it, status only reports",
    )
    parser.add_argument("--socket", default=None, help="bridge socket path override")
    arguments = parser.parse_args(argv)

    code, document = run_command(
        {"cmd": "keep_awake", "action": arguments.action}, arguments.socket
    )
    if code != EXIT_OK:
        return code
    value = document.get("keep_awake")
    if not isinstance(value, bool):
        report("bridge did not report keep_awake state")
        return EXIT_REJECTED
    write_stdout("on\n" if value else "off\n")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
)POCKDBRIDGE",
        1321,
    },
    {
        "xdg-open",
        "4d6626cc2bf9fa213ade5f5c45a10599c7bbbda83e112ccc58c9fcd0ab1e49dc",
        0755,
        R"POCKDBRIDGE(#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [ "$#" -lt 1 ]; then
  printf 'xdg-open: expected an http or https URL\n' >&2
  exit 2
fi

SCRIPT_PATH="${BASH_SOURCE[0]}"
if command -v readlink >/dev/null 2>&1; then
  RESOLVED="$(readlink -f "$SCRIPT_PATH" 2>/dev/null || true)"
  if [ -n "$RESOLVED" ]; then
    SCRIPT_PATH="$RESOLVED"
  fi
fi
SELF_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
exec "$SELF_DIR/open-url" --quiet -- "$1"
)POCKDBRIDGE",
        522,
    },
};

}

#endif
