# SPDX-FileCopyrightText: 2026 pockd Contributors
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
