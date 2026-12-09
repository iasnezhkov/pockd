# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import json
import os
import socket
import sys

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
MAX_CHOICES = 3
MAX_CHOICE_LENGTH = 40
MAX_REPLY_LENGTH = 500
MIN_ASK_TIMEOUT_SECONDS = 1
MAX_ASK_TIMEOUT_SECONDS = 3600
DEFAULT_ASK_TIMEOUT_SECONDS = 300

TAG_ALLOWED = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:")
URL_UNSAFE = set('"<>\\^`{|}')
CONNECT_TIMEOUT_SECONDS = 5.0
READ_LIMIT_BYTES = 65536


def socket_path(override=None):
    if override:
        return override
    return os.environ.get(SOCKET_ENV) or DEFAULT_SOCKET


def byte_length(text):
    return len(text.encode("utf-8"))


def has_non_empty_host(authority):
    if authority.startswith("["):
        closing = authority.find("]")
        if closing < 2:
            return False
        rest = authority[closing + 1 :]
        return not rest or rest.startswith(":")
    host = authority.split(":", 1)[0]
    return bool(host)


def validate_url(url):
    if not url:
        return "url is empty"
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


def validate_tag(tag):
    if not tag:
        return "tag is empty"
    if byte_length(tag) > MAX_TAG_LENGTH:
        return "tag exceeds %d characters" % MAX_TAG_LENGTH
    for character in tag:
        if character not in TAG_ALLOWED:
            return "tag allows only letters, digits, dot, underscore, hyphen and colon"
    return None


def validate_text(text, limit, field, allow_newlines):
    if byte_length(text) > limit:
        return "%s exceeds %d characters" % (field, limit)
    for character in text:
        code = ord(character)
        if allow_newlines and code == 0x0A:
            continue
        if code < 0x20 or code == 0x7F:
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


def call_bridge(payload, override=None, timeout=CONNECT_TIMEOUT_SECONDS):
    path = socket_path(override)
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
    try:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as error:
        return False, None, "cannot create a unix socket: %s" % error
    connection.settimeout(timeout)
    try:
        connection.connect(path)
        connection.sendall(line.encode("utf-8"))
        buffer = b""
        while b"\n" not in buffer:
            if len(buffer) > READ_LIMIT_BYTES:
                return False, None, "bridge reply is too large"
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
    except socket.timeout:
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
    text = buffer.split(b"\n", 1)[0].decode("utf-8", "replace")
    try:
        document = json.loads(text)
    except ValueError:
        return False, None, "bridge replied with invalid json"
    if not isinstance(document, dict):
        return False, None, "bridge replied with an unexpected json type"
    return True, document, ""


def report(message):
    sys.stderr.write("%s: %s\n" % (os.path.basename(sys.argv[0]), message))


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
