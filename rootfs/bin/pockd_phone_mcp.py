# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import base64
import json
import os
import sys
import time

import pockd_phone as phone

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "pockd-phone-mcp", "version": "0.5.0"}
DEFAULT_APPROVAL_WAIT_SEC = 25
PROGRESS_INTERVAL_SEC = 5
MAX_INLINE_IMAGE_BYTES = 2 * 1024 * 1024
MAX_MCP_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_MCP_HEADER_LINES = 64


class McpFramingError(ValueError):
    pass

TOOLS = [
    {
        "name": "phone_state",
        "description": "Read device telemetry, phone control status, ops catalog, or foreground clipboard.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "ops", "state", "battery", "network", "volume", "clipboard"],
                },
            },
            "required": ["action"],
        },
    },
    {
        "name": "phone_notify",
        "description": "Post a rich Android notification or list OTP-scrubbed allow-listed notifications.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["send", "list"]},
                "title": {"type": "string"},
                "body": {"type": "string"},
                "url": {"type": "string"},
                "tag": {"type": "string"},
                "priority": {"type": "string", "enum": ["low", "default", "high"]},
                "package": {"type": "string"},
                "limit": {"type": "integer"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "phone_chat",
        "description": "List or read OTP-scrubbed chats, or draft/send a scoped reply.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "read", "reply"]},
                "package": {"type": "string"},
                "conversation_id": {"type": "string"},
                "text": {"type": "string"},
                "auto": {"type": "boolean"},
                "limit": {"type": "integer"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "phone_ui",
        "description": "Lease-bounded Android UI automation, screenshots, and AppFunctions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "open_app",
                        "tree",
                        "screenshot",
                        "tap",
                        "swipe",
                        "type",
                        "back",
                        "appfunction_list",
                        "appfunction_execute",
                    ],
                },
                "package": {"type": "string"},
                "expected_package": {"type": "string"},
                "window_generation": {"type": "integer"},
                "max_nodes": {"type": "integer"},
                "format": {"type": "string", "enum": ["png", "webp", "jpg"]},
                "max_width": {"type": "integer"},
                "include_image": {"type": "boolean"},
                "x": {"type": "integer"},
                "y": {"type": "integer"},
                "x1": {"type": "integer"},
                "y1": {"type": "integer"},
                "x2": {"type": "integer"},
                "y2": {"type": "integer"},
                "duration_ms": {"type": "integer"},
                "node_id": {"type": "string"},
                "text": {"type": "string"},
                "clear": {"type": "boolean"},
                "confirm_sensitive": {"type": "boolean"},
                "function_id": {"type": "string"},
                "arguments": {"type": "object"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "phone_intent",
        "description": "Open draft-only Intents (view/geo/dial/sendto), media keys, or flashlight.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["intent", "media", "torch"]},
                "action": {"type": "string"},
                "uri": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "package": {"type": "string"},
                "enabled": {"type": "boolean"},
            },
            "required": ["kind"],
        },
    },
    {
        "name": "phone_location",
        "description": "Read device location under an active Location Lease (coarse by default).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "precision": {"type": "string", "enum": ["coarse", "fine"]},
            },
        },
    },
    {
        "name": "phone_approval",
        "description": "Poll or wait on a PENDING_APPROVAL claim ticket returned by an earlier call.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
                "wait_sec": {"type": "integer"},
            },
            "required": ["ticket_id"],
        },
    },
]


def tools_schema_token_estimate():
    raw = json.dumps({"tools": TOOLS}, separators=(",", ":"))
    return max(1, (len(raw) + 3) // 4)


def _rpc_mapping(tool_name, args):
    if tool_name == "phone_state":
        action = args.get("action")
        mapping = {
            "status": "session.state",
            "ops": "ops.list",
            "state": "device.state",
            "battery": "device.battery",
            "network": "device.network",
            "volume": "device.volume",
            "clipboard": "clipboard.read",
        }
        op = mapping.get(action)
        if not op:
            return None, None, "unknown phone_state action"
        return op, {}, None

    if tool_name == "phone_notify":
        action = args.get("action")
        if action == "list":
            params = {}
            if args.get("package"):
                params["package"] = args["package"]
            if args.get("limit") is not None:
                params["limit"] = int(args["limit"])
            return "notify.list", params, None
        if action == "send":
            params = {
                "title": str(args.get("title", "")),
                "body": str(args.get("body", "")),
                "priority": str(args.get("priority", "default")),
            }
            if args.get("url"):
                params["url"] = args["url"]
            if args.get("tag"):
                params["tag"] = args["tag"]
            return "notify.rich", params, None
        return None, None, "unknown phone_notify action"

    if tool_name == "phone_chat":
        action = args.get("action")
        if action == "list":
            params = {}
            if args.get("package"):
                params["package"] = args["package"]
            if args.get("limit") is not None:
                params["limit"] = int(args["limit"])
            return "chat.list", params, None
        if action == "read":
            params = {
                "package": str(args.get("package", "")),
                "conversation_id": str(args.get("conversation_id", "")),
            }
            if args.get("limit") is not None:
                params["limit"] = int(args["limit"])
            return "chat.read", params, None
        if action == "reply":
            params = {
                "package": str(args.get("package", "")),
                "conversation_id": str(args.get("conversation_id", "")),
                "text": str(args.get("text", "")),
                "mode": "auto" if args.get("auto") else "draft",
            }
            return "chat.reply", params, None
        return None, None, "unknown phone_chat action"

    if tool_name == "phone_ui":
        action = args.get("action")
        if action == "open_app":
            return "app.open", {"package": str(args.get("package", ""))}, None
        if action == "tree":
            params = {}
            if args.get("package"):
                params["package"] = args["package"]
            if args.get("max_nodes") is not None:
                params["max_nodes"] = int(args["max_nodes"])
            return "ui.tree", params, None
        if action == "screenshot":
            params = {}
            if args.get("package"):
                params["package"] = args["package"]
            if args.get("format"):
                params["format"] = args["format"]
            if args.get("max_width") is not None:
                params["max_width"] = int(args["max_width"])
            return "ui.screenshot", params, None
        if action == "tap":
            params = {
                "expected_package": str(args.get("expected_package", "")),
                "window_generation": int(args.get("window_generation", 0)),
            }
            for key in ("x", "y"):
                if args.get(key) is not None:
                    params[key] = int(args[key])
            for key in ("node_id", "text"):
                if args.get(key):
                    params[key] = str(args[key])
            if args.get("confirm_sensitive"):
                params["confirm_sensitive"] = True
            return "ui.tap", params, None
        if action == "swipe":
            params = {
                "expected_package": str(args.get("expected_package", "")),
                "window_generation": int(args.get("window_generation", 0)),
                "x1": int(args.get("x1", 0)),
                "y1": int(args.get("y1", 0)),
                "x2": int(args.get("x2", 0)),
                "y2": int(args.get("y2", 0)),
            }
            if args.get("duration_ms") is not None:
                params["duration_ms"] = int(args["duration_ms"])
            if args.get("confirm_sensitive"):
                params["confirm_sensitive"] = True
            return "ui.swipe", params, None
        if action == "type":
            params = {
                "expected_package": str(args.get("expected_package", "")),
                "window_generation": int(args.get("window_generation", 0)),
                "text": str(args.get("text", "")),
            }
            if args.get("node_id"):
                params["node_id"] = str(args["node_id"])
            if args.get("clear"):
                params["clear"] = True
            return "ui.type", params, None
        if action == "back":
            params = {}
            if args.get("expected_package"):
                params["expected_package"] = str(args["expected_package"])
            if args.get("window_generation") is not None:
                params["window_generation"] = int(args["window_generation"])
            return "ui.back", params, None
        if action == "appfunction_list":
            params = {}
            if args.get("package"):
                params["package"] = str(args["package"])
            return "appfunction.list", params, None
        if action == "appfunction_execute":
            params = {
                "package": str(args.get("package", "")),
                "function_id": str(args.get("function_id", "")),
            }
            if isinstance(args.get("arguments"), dict):
                params["arguments"] = args["arguments"]
            return "appfunction.execute", params, None
        return None, None, "unknown phone_ui action"

    if tool_name == "phone_intent":
        kind = args.get("kind")
        if kind == "intent":
            params = {
                "action": str(args.get("action", "view")),
                "uri": str(args.get("uri", "")),
            }
            for key in ("subject", "body", "package"):
                if args.get(key):
                    params[key] = str(args[key])
            return "intent.open", params, None
        if kind == "media":
            return "media.control", {"action": str(args.get("action", "toggle"))}, None
        if kind == "torch":
            return "flashlight.set", {"enabled": bool(args.get("enabled", False))}, None
        return None, None, "unknown phone_intent kind"

    if tool_name == "phone_location":
        prec = str(args.get("precision", "coarse"))
        return "location.get", {"precision": prec}, None

    return None, None, "unknown tool %s" % tool_name


def _default_stage_dir():
    return os.path.realpath(os.path.join(os.path.expanduser("~"), ".cache", "pockd", "phone"))


def _maybe_attach_image(content_blocks, rpc_resp, include_image, allowed_stage_dir=None):
    if not include_image or not isinstance(rpc_resp, dict) or not rpc_resp.get("ok"):
        return
    data = rpc_resp.get("data")
    if not isinstance(data, dict):
        return
    path = data.get("path")
    if not isinstance(path, str) or os.path.islink(path) or not os.path.isfile(path):
        return
    stage_root = os.path.realpath(allowed_stage_dir) if allowed_stage_dir else _default_stage_dir()
    real_target = os.path.realpath(path)
    if os.path.commonpath([stage_root, real_target]) != stage_root:
        return
    try:
        if os.path.getsize(real_target) > MAX_INLINE_IMAGE_BYTES:
            return
        with open(real_target, "rb") as fh:
            raw = fh.read()
    except OSError:
        return
    fmt = str(data.get("format", "png")).lower()
    mime = "image/jpeg" if fmt == "jpg" else ("image/webp" if fmt == "webp" else "image/png")
    content_blocks.append(
        {
            "type": "image",
            "data": base64.b64encode(raw).decode("ascii"),
            "mimeType": mime,
        }
    )


def _format_tool_result(doc, include_image=False, allowed_stage_dir=None):
    compact = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    blocks = [{"type": "text", "text": compact}]
    _maybe_attach_image(blocks, doc, include_image, allowed_stage_dir=allowed_stage_dir)
    is_err = not bool(doc.get("ok", False)) and doc.get("status") != "PENDING_APPROVAL"
    return {"content": blocks, "isError": is_err}


def _poll_with_progress(
    ticket_id,
    max_wait_sec,
    progress_interval_sec,
    socket_override,
    emit_notification,
    progress_token,
):
    deadline = time.monotonic() + max(0.0, float(max_wait_sec))
    elapsed = 0
    step_sec = max(1, int(progress_interval_sec))
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "ok": True,
                "status": "PENDING_APPROVAL",
                "ticket_id": ticket_id,
                "next_tool": "phone_approval",
                "message": "Awaiting owner approval on Android; call phone_approval with this ticket_id.",
            }
        wait_chunk = max(1, min(step_sec, int(remaining) if remaining >= 1 else 1))
        resp = phone.poll_ticket(ticket_id, wait_sec=wait_chunk, socket_override=socket_override)
        if not resp.get("ok") or resp.get("status") != "pending_approval":
            return resp
        elapsed += wait_chunk
        if progress_token is not None and emit_notification is not None:
            emit_notification(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {
                        "progressToken": progress_token,
                        "progress": elapsed,
                        "total": int(max_wait_sec),
                    },
                }
            )


def handle_mcp_message(
    msg,
    socket_override=None,
    emit_notification=None,
    max_wait_sec=DEFAULT_APPROVAL_WAIT_SEC,
    progress_interval_sec=PROGRESS_INTERVAL_SEC,
    allowed_stage_dir=None,
):
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        progress_token = meta.get("progressToken")

        if tool_name == "phone_approval":
            ticket_id = str(arguments.get("ticket_id", ""))
            if not ticket_id:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": _format_tool_result({"ok": False, "code": "E_INVALID_PARAMS", "error": "ticket_id required"}),
                }
            wait_sec = min(int(arguments.get("wait_sec", max_wait_sec)), max_wait_sec)
            resp = _poll_with_progress(
                ticket_id,
                wait_sec,
                progress_interval_sec,
                socket_override,
                emit_notification,
                progress_token,
            )
            return {"jsonrpc": "2.0", "id": msg_id, "result": _format_tool_result(resp)}

        op, rpc_params, err = _rpc_mapping(tool_name, arguments)
        if err is not None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": _format_tool_result({"ok": False, "code": "E_INVALID_PARAMS", "error": err}),
            }

        include_image = bool(arguments.get("include_image", False)) and op == "ui.screenshot"
        initial = phone.send(op, socket_override=socket_override, timeout=60, wait=False, **rpc_params)
        if initial.get("ok") and initial.get("status") == "pending_approval" and initial.get("id"):
            final_resp = _poll_with_progress(
                initial["id"],
                max_wait_sec,
                progress_interval_sec,
                socket_override,
                emit_notification,
                progress_token,
            )
        else:
            final_resp = initial
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": _format_tool_result(
                final_resp,
                include_image=include_image,
                allowed_stage_dir=allowed_stage_dir,
            ),
        }

    if msg_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": "method not found: %s" % method},
    }


def _read_exact(stream, length):
    buf = bytearray()
    while len(buf) < length:
        chunk = stream.read(length - len(buf))
        if not chunk:
            raise McpFramingError("truncated message body")
        buf.extend(chunk)
    return bytes(buf)


def _read_message(stream):
    line = stream.readline(MAX_MCP_MESSAGE_BYTES + 1)
    if not line:
        return None, None
    if len(line) > MAX_MCP_MESSAGE_BYTES:
        raise McpFramingError("message line exceeds %d bytes" % MAX_MCP_MESSAGE_BYTES)
    text = line.decode("utf-8", errors="replace").strip()
    if not text:
        return "", "line"
    if text.lower().startswith("content-length:"):
        raw_len = text.split(":", 1)[1].strip()
        if not raw_len.isdigit():
            raise McpFramingError("invalid Content-Length header")
        length = int(raw_len)
        if not 0 < length <= MAX_MCP_MESSAGE_BYTES:
            raise McpFramingError("Content-Length out of bounds (1..%d)" % MAX_MCP_MESSAGE_BYTES)
        header_lines = 0
        while True:
            header_lines += 1
            if header_lines > MAX_MCP_HEADER_LINES:
                raise McpFramingError("too many MCP header lines")
            hdr = stream.readline(8193)
            if len(hdr) > 8192:
                raise McpFramingError("MCP header line exceeds 8192 bytes")
            if not hdr or hdr in (b"\r\n", b"\n"):
                break
        body = _read_exact(stream, length)
        return body.decode("utf-8", errors="replace"), "lsp"
    return text, "line"


def _write_message(stream, payload, framing):
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        header = ("Content-Length: %d\r\n\r\n" % len(encoded)).encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(
    socket_override=None,
    in_stream=None,
    out_stream=None,
    max_wait_sec=DEFAULT_APPROVAL_WAIT_SEC,
    progress_interval_sec=PROGRESS_INTERVAL_SEC,
):
    inp = in_stream if in_stream is not None else sys.stdin.buffer
    out = out_stream if out_stream is not None else sys.stdout.buffer
    while True:
        try:
            raw, framing = _read_message(inp)
        except McpFramingError as exc:
            _write_message(
                out,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": str(exc)}},
                "lsp",
            )
            return 1
        if raw is None:
            return 0
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except ValueError:
            _write_message(
                out,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}},
                framing,
            )
            continue
        if not isinstance(msg, dict):
            continue
        reply = handle_mcp_message(
            msg,
            socket_override=socket_override,
            emit_notification=lambda notif: _write_message(out, notif, framing),
            max_wait_sec=max_wait_sec,
            progress_interval_sec=progress_interval_sec,
        )
        if reply is not None:
            _write_message(out, reply, framing)
