# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import importlib.util
import json
import os
import runpy
import sys
import tempfile
import time

import pockd_bridge as bridge

EXIT_PENDING = 8

DEFAULT_TIMEOUT_SEC = 60
TRANSIENT_WAIT_CODES = frozenset(
    {
        "E_PACKAGE_NOT_ALLOWED",
        "E_PROTECTED_WINDOW",
        "E_NO_ACTIVE_WINDOW",
        "E_TOCTOU_WINDOW_CHANGED",
    }
)
MAX_TIMEOUT_SEC = 300
MIN_TIMEOUT_SEC = 1
MAX_POLL_WAIT_SEC = 60
SUPPORTED_OPS_CACHE = None


def send(op, socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, wait=True, **params):
    if not isinstance(op, str) or not op:
        raise ValueError("op must be a non-empty string")
    clamped = max(MIN_TIMEOUT_SEC, min(MAX_TIMEOUT_SEC, int(timeout)))
    payload = {
        "cmd": "phone_rpc",
        "op": op,
        "params": params,
        "timeout_sec": clamped,
        "wait": bool(wait),
    }
    session = bridge.current_session()
    if session:
        payload["session"] = session
    sock_timeout = (clamped + 5.0) if wait else bridge.CONNECT_TIMEOUT_SECONDS
    delivered, doc, err = bridge.call_bridge(payload, override=socket_override, timeout=sock_timeout)
    if not delivered:
        return {"ok": False, "status": "transport_error", "code": "E_TRANSPORT", "error": err}
    return doc


def poll_ticket(ticket_id, wait_sec=0, socket_override=None):
    clamped = max(0, min(MAX_POLL_WAIT_SEC, int(wait_sec)))
    payload = {
        "cmd": "phone_rpc_poll",
        "id": ticket_id,
        "wait_sec": clamped,
    }
    sock_timeout = clamped + 5.0
    delivered, doc, err = bridge.call_bridge(payload, override=socket_override, timeout=sock_timeout)
    if not delivered:
        return {"ok": False, "status": "transport_error", "code": "E_TRANSPORT", "error": err}
    return doc


def wait_ticket(ticket_id, timeout=120, socket_override=None):
    deadline = time.monotonic() + max(1.0, float(timeout))
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "ok": False,
                "status": "timeout",
                "code": "E_TIMEOUT",
                "error": "timed out waiting for approval",
                "id": ticket_id,
            }
        step = min(15, max(1, int(remaining)))
        resp = poll_ticket(ticket_id, wait_sec=step, socket_override=socket_override)
        if not resp.get("ok"):
            return resp
        if resp.get("status") != "pending_approval":
            return resp


def ops(socket_override=None):
    global SUPPORTED_OPS_CACHE
    resp = send("ops.list", socket_override=socket_override, timeout=10, wait=True)
    if resp.get("ok") and isinstance(resp.get("data"), dict):
        items = resp["data"].get("ops")
        if isinstance(items, list):
            SUPPORTED_OPS_CACHE = items
            return items
    return []


def supports(op, socket_override=None):
    catalog = SUPPORTED_OPS_CACHE if SUPPORTED_OPS_CACHE is not None else ops(socket_override)
    return any(isinstance(entry, dict) and entry.get("op") == op for entry in catalog)


def notify_list(package=None, limit=20, socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, wait=True):
    params = {"limit": int(limit)}
    if package:
        params["package"] = package
    return send("notify.list", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def chat_list(package=None, limit=20, socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, wait=True):
    params = {"limit": int(limit)}
    if package:
        params["package"] = package
    return send("chat.list", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def chat_read(package, conversation_id, limit=20, socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, wait=True):
    return send(
        "chat.read",
        socket_override=socket_override,
        timeout=timeout,
        wait=wait,
        package=package,
        conversation_id=conversation_id,
        limit=int(limit),
    )


def chat_reply(
    package,
    conversation_id,
    text,
    auto=False,
    socket_override=None,
    timeout=DEFAULT_TIMEOUT_SEC,
    wait=True,
):
    return send(
        "chat.reply",
        socket_override=socket_override,
        timeout=timeout,
        wait=wait,
        package=package,
        conversation_id=conversation_id,
        text=text,
        mode="auto" if auto else "draft",
    )


def open_app(package, socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, wait=True):
    return send("app.open", socket_override=socket_override, timeout=timeout, wait=wait, package=package)


def ui_tree(package=None, max_nodes=120, socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, wait=True):
    params = {"max_nodes": int(max_nodes)}
    if package:
        params["package"] = package
    return send("ui.tree", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def ui_screenshot(
    package=None,
    fmt="png",
    max_width=720,
    socket_override=None,
    timeout=DEFAULT_TIMEOUT_SEC,
    wait=True,
):
    params = {"format": fmt, "max_width": int(max_width)}
    if package:
        params["package"] = package
    return send("ui.screenshot", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def ui_tap(
    expected_package,
    window_generation,
    x=None,
    y=None,
    node_id=None,
    text=None,
    confirm_sensitive=False,
    socket_override=None,
    timeout=DEFAULT_TIMEOUT_SEC,
    wait=True,
):
    params = {
        "expected_package": expected_package,
        "window_generation": int(window_generation),
    }
    if x is not None and y is not None:
        params["x"] = int(x)
        params["y"] = int(y)
    if node_id is not None:
        params["node_id"] = node_id
    if text is not None:
        params["text"] = text
    if confirm_sensitive:
        params["confirm_sensitive"] = True
    return send("ui.tap", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def ui_swipe(
    expected_package,
    window_generation,
    x1,
    y1,
    x2,
    y2,
    duration_ms=300,
    socket_override=None,
    timeout=DEFAULT_TIMEOUT_SEC,
    wait=True,
):
    return send(
        "ui.swipe",
        socket_override=socket_override,
        timeout=timeout,
        wait=wait,
        expected_package=expected_package,
        window_generation=int(window_generation),
        x1=int(x1),
        y1=int(y1),
        x2=int(x2),
        y2=int(y2),
        duration_ms=int(duration_ms),
    )


def ui_type(
    expected_package,
    window_generation,
    text,
    node_id=None,
    clear=False,
    socket_override=None,
    timeout=DEFAULT_TIMEOUT_SEC,
    wait=True,
):
    params = {
        "expected_package": expected_package,
        "window_generation": int(window_generation),
        "text": text,
    }
    if node_id is not None:
        params["node_id"] = node_id
    if clear:
        params["clear"] = True
    return send("ui.type", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def ui_back(
    expected_package=None,
    window_generation=None,
    socket_override=None,
    timeout=DEFAULT_TIMEOUT_SEC,
    wait=True,
):
    params = {}
    if expected_package:
        params["expected_package"] = expected_package
    if window_generation is not None:
        params["window_generation"] = int(window_generation)
    return send("ui.back", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def location_get(precision="coarse", socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, wait=True):
    return send(
        "location.get",
        socket_override=socket_override,
        timeout=timeout,
        wait=wait,
        precision=precision,
    )


def appfunction_list(package=None, socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, wait=True):
    params = {}
    if package:
        params["package"] = package
    return send("appfunction.list", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def appfunction_execute(
    package,
    function_id,
    arguments=None,
    socket_override=None,
    timeout=DEFAULT_TIMEOUT_SEC,
    wait=True,
):
    params = {"package": package, "function_id": function_id}
    if isinstance(arguments, dict):
        params["arguments"] = arguments
    return send("appfunction.execute", socket_override=socket_override, timeout=timeout, wait=wait, **params)


def _load_workspace_helpers():
    candidates = []
    override = os.environ.get("POCKD_AGENT_HELPERS")
    if override:
        candidates.append(override)
    home = os.path.expanduser("~")
    candidates.append(os.path.join(home, "agent-workspace", "agent_helpers.py"))
    for path in candidates:
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("agent_helpers", path)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
    return None


def make_batch_context(socket_override=None, timeout=DEFAULT_TIMEOUT_SEC):
    state = {"package": None, "window_generation": None, "last_screen": None}

    def _send(op, wait=True, **params):
        return send(op, socket_override=socket_override, timeout=timeout, wait=wait, **params)

    def _screen(package=None, max_nodes=120):
        resp = ui_tree(package=package, max_nodes=max_nodes, socket_override=socket_override, timeout=timeout)
        if resp.get("ok") and isinstance(resp.get("data"), dict):
            data = resp["data"]
            if data.get("package"):
                state["package"] = data["package"]
            if data.get("window_generation"):
                state["window_generation"] = int(data["window_generation"])
            state["last_screen"] = data
        return resp

    def _ensure_binding(expected_package=None, window_generation=None):
        pkg = expected_package or state["package"]
        gen = window_generation or state["window_generation"]
        if not pkg or not gen:
            snap = _screen(package=pkg)
            if not snap.get("ok"):
                return None, None, snap
            pkg = state["package"]
            gen = state["window_generation"]
        return pkg, gen, None

    def _find_text(query, screen_doc=None):
        doc = screen_doc or state["last_screen"]
        if doc is None:
            resp = _screen()
            doc = resp.get("data") if resp.get("ok") else {}
        nodes = doc.get("nodes", []) if isinstance(doc, dict) else []
        needle = str(query).lower()
        matches = []
        for node in nodes:
            if not isinstance(node, dict):
                continue
            hay = "%s %s" % (node.get("text", ""), node.get("desc", ""))
            if needle in hay.lower():
                matches.append(node)
        return matches

    def _tap(x=None, y=None, node_id=None, text=None, expected_package=None, window_generation=None, confirm_sensitive=False):
        pkg, gen, err = _ensure_binding(expected_package, window_generation)
        if err is not None:
            return err
        return ui_tap(
            pkg,
            gen,
            x=x,
            y=y,
            node_id=node_id,
            text=text,
            confirm_sensitive=confirm_sensitive,
            socket_override=socket_override,
            timeout=timeout,
        )

    def _tap_text(query, confirm_sensitive=False):
        resp = _screen()
        if not resp.get("ok"):
            return resp
        matches = _find_text(query, resp.get("data"))
        if not matches:
            return {"ok": False, "status": "unavailable", "code": "E_NODE_NOT_FOUND", "error": "text not found: %s" % query}
        return _tap(node_id=matches[0]["id"], text=query, confirm_sensitive=confirm_sensitive)

    def _type_text(text, node_id=None, clear=False, expected_package=None, window_generation=None):
        pkg, gen, err = _ensure_binding(expected_package, window_generation)
        if err is not None:
            return err
        return ui_type(
            pkg,
            gen,
            text,
            node_id=node_id,
            clear=clear,
            socket_override=socket_override,
            timeout=timeout,
        )

    def _swipe(x1, y1, x2, y2, duration_ms=300, expected_package=None, window_generation=None):
        pkg, gen, err = _ensure_binding(expected_package, window_generation)
        if err is not None:
            return err
        return ui_swipe(
            pkg,
            gen,
            x1,
            y1,
            x2,
            y2,
            duration_ms=duration_ms,
            socket_override=socket_override,
            timeout=timeout,
        )

    def _back(expected_package=None, window_generation=None):
        return ui_back(
            expected_package=expected_package or state["package"],
            window_generation=window_generation or state["window_generation"],
            socket_override=socket_override,
            timeout=timeout,
        )

    def _screenshot(package=None, fmt="png", max_width=720):
        resp = ui_screenshot(
            package=package,
            fmt=fmt,
            max_width=max_width,
            socket_override=socket_override,
            timeout=timeout,
        )
        if resp.get("ok") and isinstance(resp.get("data"), dict):
            data = resp["data"]
            if data.get("package"):
                state["package"] = data["package"]
            if data.get("window_generation"):
                state["window_generation"] = int(data["window_generation"])
        return resp

    def _open_intent(uri, action="view", subject=None, body=None, package=None, wait=True):
        params = {"action": action, "uri": uri}
        if subject is not None:
            params["subject"] = subject
        if body is not None:
            params["body"] = body
        if package is not None:
            params["package"] = package
        return send("intent.open", socket_override=socket_override, timeout=timeout, wait=wait, **params)

    def _wait_for(query, timeout_sec=15.0, interval=0.8, package=None):
        deadline = time.monotonic() + max(0.5, float(timeout_sec))
        while True:
            resp = _screen(package=package)
            if not resp.get("ok"):
                if resp.get("code") in TRANSIENT_WAIT_CODES and time.monotonic() < deadline:
                    time.sleep(max(0.1, float(interval)))
                    continue
                return resp
            matches = _find_text(query, resp.get("data"))
            if matches:
                return {"ok": True, "status": "approved", "data": {"matched": matches[0], "screen": resp.get("data")}}
            if time.monotonic() >= deadline:
                return {"ok": False, "status": "timeout", "code": "E_TIMEOUT", "error": "timed out waiting for: %s" % query}
            time.sleep(max(0.1, float(interval)))

    ns = {
        "json": json,
        "time": time,
        "send": _send,
        "ops": lambda: ops(socket_override=socket_override),
        "supports": lambda op_name: supports(op_name, socket_override=socket_override),
        "notify_list": lambda package=None, limit=20: notify_list(package=package, limit=limit, socket_override=socket_override, timeout=timeout),
        "chat_list": lambda package=None, limit=20: chat_list(package=package, limit=limit, socket_override=socket_override, timeout=timeout),
        "chat_read": lambda package, conv, limit=20: chat_read(package, conv, limit=limit, socket_override=socket_override, timeout=timeout),
        "chat_reply": lambda package, conv, text, auto=False: chat_reply(package, conv, text, auto=auto, socket_override=socket_override, timeout=timeout),
        "open_app": lambda package, wait=True: open_app(package, socket_override=socket_override, timeout=timeout, wait=wait),
        "open_intent": _open_intent,
        "screen": _screen,
        "find_text": _find_text,
        "tap": _tap,
        "tap_text": _tap_text,
        "type_text": _type_text,
        "swipe": _swipe,
        "back": _back,
        "screenshot": _screenshot,
        "wait_for": _wait_for,
        "location_get": lambda precision="coarse": location_get(precision=precision, socket_override=socket_override, timeout=timeout),
        "appfunction_list": lambda package=None: appfunction_list(package=package, socket_override=socket_override, timeout=timeout),
        "appfunction_execute": lambda package, fid, arguments=None: appfunction_execute(package, fid, arguments=arguments, socket_override=socket_override, timeout=timeout),
        "state": state,
        "helpers": _load_workspace_helpers(),
    }
    try:
        import pockd_phone_helpers as workflows
        ns["workflows"] = workflows
    except ImportError:
        ns["workflows"] = None
    return ns


def run_batch_source(source, socket_override=None, timeout=DEFAULT_TIMEOUT_SEC, filename="<pockd-phone-dsl>"):
    ns = make_batch_context(socket_override=socket_override, timeout=timeout)
    if filename != "<stdin>" and filename != "<pockd-phone-dsl>" and os.path.isfile(filename):
        runpy.run_path(filename, init_globals=ns, run_name="__main__")
        return 0
    fd, tmp_path = tempfile.mkstemp(prefix="pockd-phone-dsl-", suffix=".py")
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(source)
        runpy.run_path(tmp_path, init_globals=ns, run_name="__main__")
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return 0


def format_output(doc, compact=False):
    if compact:
        return json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n"
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def exit_code_for_response(doc):
    if not isinstance(doc, dict):
        return bridge.EXIT_TRANSPORT
    if doc.get("code") == "E_TRANSPORT":
        return bridge.EXIT_TRANSPORT
    status = str(doc.get("status", ""))
    if status == "pending_approval":
        return EXIT_PENDING
    if doc.get("ok"):
        return bridge.EXIT_OK
    code = str(doc.get("code", ""))
    err = str(doc.get("error", "")).lower()
    if code == "E_TIMEOUT" or "timed out" in err:
        return bridge.EXIT_TIMEOUT
    return bridge.EXIT_REJECTED


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pockd-phone",
        description="Policy-enforced Android device control CLI for pockd container agents.",
    )
    parser.add_argument("--socket", default=None, help="Override bridge Unix socket path")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SEC, help="RPC timeout seconds")
    parser.add_argument("--async", dest="async_mode", action="store_true", help="Return claim ticket immediately")
    parser.add_argument("--compact", action="store_true", help="Emit single-line JSON")

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("ops", help="List supported phone RPC operations")
    sub.add_parser("status", help="Query phone control session state and active leases")
    sub.add_parser("state", help="Query Android device state (Tier 0)")
    sub.add_parser("battery", help="Query battery level, charging state, and temperature")
    sub.add_parser("network", help="Query connectivity type and metered status (no SSID/MAC)")
    sub.add_parser("volume", help="Query audio stream volumes")
    sub.add_parser("clipboard", help="Request foreground clipboard read (requires approval)")

    p_call = sub.add_parser("call", help="Invoke any phone RPC op with JSON parameters")
    p_call.add_argument("op", help="Operation name, e.g. device.state")
    p_call.add_argument("--json", dest="params_json", default="{}", help="JSON object of parameters")

    p_wait = sub.add_parser("wait", help="Wait on a pending_approval claim ticket")
    p_wait.add_argument("ticket_id", help="Pending RPC ticket ID")

    p_notify = sub.add_parser("notify", help="Post a rich Android notification (Tier 2)")
    p_notify.add_argument("title", help="Notification title")
    p_notify.add_argument("--body", default="", help="Notification body")
    p_notify.add_argument("--url", default=None, help="Optional http/https URL")
    p_notify.add_argument("--tag", default=None, help="Optional deduplication tag")
    p_notify.add_argument("--priority", choices=["low", "default", "high"], default="default")

    p_media = sub.add_parser("media", help="Send media playback command (Tier 2)")
    p_media.add_argument("action", choices=["play", "pause", "toggle", "next", "previous", "stop"])

    p_torch = sub.add_parser("torch", help="Toggle device flashlight (Tier 2)")
    p_torch.add_argument("state", choices=["on", "off"])

    p_intent = sub.add_parser("open-intent", help="Open a draft-only Android Intent (Tier 2)")
    p_intent.add_argument("uri", help="Target URI (https:, http:, geo:, tel:, mailto:, smsto:)")
    p_intent.add_argument("--action", choices=["view", "geo", "dial", "sendto"], default="view")
    p_intent.add_argument("--subject", default=None)
    p_intent.add_argument("--body", default=None)
    p_intent.add_argument("--package", default=None)

    p_nlist = sub.add_parser("notify-list", help="List allow-listed Android notifications (OTP-scrubbed)")
    p_nlist.add_argument("--package", default=None, help="Filter by allow-listed package")
    p_nlist.add_argument("--limit", type=int, default=20, help="Maximum notifications (1..50)")

    p_chat = sub.add_parser("chat", help="Read allow-listed chats and draft or send scoped replies")
    chat_sub = p_chat.add_subparsers(dest="chat_command")

    p_clist = chat_sub.add_parser("list", help="List active allow-listed chat threads")
    p_clist.add_argument("--package", default=None, help="Filter by allow-listed package")
    p_clist.add_argument("--limit", type=int, default=20, help="Maximum threads (1..50)")

    p_cread = chat_sub.add_parser("read", help="Read recent messages from an allow-listed chat thread")
    p_cread.add_argument("package", help="Messenger package name, e.g. org.telegram.messenger")
    p_cread.add_argument("conversation_id", help="Conversation ID returned by chat list")
    p_cread.add_argument("--limit", type=int, default=20, help="Maximum messages (1..50)")

    p_creply = chat_sub.add_parser("reply", help="Reply to a chat thread (draft-approved by default)")
    p_creply.add_argument("package", help="Messenger package name")
    p_creply.add_argument("conversation_id", help="Conversation ID")
    p_creply.add_argument("text", help="Reply message text")
    p_creply.add_argument(
        "--auto",
        action="store_true",
        help="Use an active scoped auto-reply lease instead of waiting for approval",
    )

    p_open_app = sub.add_parser("open-app", help="Open an allow-listed Android app under active UI lease")
    p_open_app.add_argument("package", help="Allow-listed package name, e.g. com.booking")

    p_ui = sub.add_parser("ui", help="Safe UI automation commands under active UI lease")
    ui_sub = p_ui.add_subparsers(dest="ui_command")

    p_utree = ui_sub.add_parser("tree", help="Read sanitized foreground accessibility tree")
    p_utree.add_argument("--package", default=None)
    p_utree.add_argument("--max-nodes", type=int, default=120)

    p_ushot = ui_sub.add_parser("screenshot", help="Capture foreground screenshot staged at 0600")
    p_ushot.add_argument("--package", default=None)
    p_ushot.add_argument("--format", choices=["png", "webp", "jpg"], default="png")
    p_ushot.add_argument("--max-width", type=int, default=720)

    p_utap = ui_sub.add_parser("tap", help="Tap a TOCTOU-bound UI target")
    p_utap.add_argument("--package", required=True, dest="expected_package")
    p_utap.add_argument("--gen", required=True, type=int, dest="window_generation")
    p_utap.add_argument("--x", type=int, default=None)
    p_utap.add_argument("--y", type=int, default=None)
    p_utap.add_argument("--node-id", default=None)
    p_utap.add_argument("--text", default=None)
    p_utap.add_argument("--confirm-sensitive", action="store_true")

    p_uswipe = ui_sub.add_parser("swipe", help="Swipe inside a TOCTOU-bound window")
    p_uswipe.add_argument("--package", required=True, dest="expected_package")
    p_uswipe.add_argument("--gen", required=True, type=int, dest="window_generation")
    p_uswipe.add_argument("x1", type=int)
    p_uswipe.add_argument("y1", type=int)
    p_uswipe.add_argument("x2", type=int)
    p_uswipe.add_argument("y2", type=int)
    p_uswipe.add_argument("--duration-ms", type=int, default=300)

    p_utype = ui_sub.add_parser("type", help="Type into an editable non-sensitive input")
    p_utype.add_argument("--package", required=True, dest="expected_package")
    p_utype.add_argument("--gen", required=True, type=int, dest="window_generation")
    p_utype.add_argument("text")
    p_utype.add_argument("--node-id", default=None)
    p_utype.add_argument("--clear", action="store_true")

    p_uback = ui_sub.add_parser("back", help="Send Android Back inside allow-listed app")
    p_uback.add_argument("--package", default=None, dest="expected_package")
    p_uback.add_argument("--gen", type=int, default=None, dest="window_generation")

    p_run = sub.add_parser("run", help="Run a batch Python DSL script from stdin (-) or file")
    p_run.add_argument("script", nargs="?", default="-", help="Script path or - for stdin")

    p_loc = sub.add_parser("location", help="Read device location under active Location Lease")
    p_loc.add_argument("--precision", choices=["coarse", "fine"], default="coarse")

    p_af = sub.add_parser("appfunction", help="Inspect or execute Android AppFunctions (Android 16+)")
    af_sub = p_af.add_subparsers(dest="af_command")
    p_aflist = af_sub.add_parser("list", help="List available allow-listed AppFunctions")
    p_aflist.add_argument("--package", default=None)
    p_afexec = af_sub.add_parser("execute", help="Execute an allow-listed AppFunction")
    p_afexec.add_argument("package")
    p_afexec.add_argument("function_id")
    p_afexec.add_argument("--json", dest="args_json", default="{}")

    p_mcp = sub.add_parser("mcp", help="Run thin stdio MCP JSON-RPC 2.0 server over pockd-phone")
    p_mcp.add_argument("--max-wait-sec", type=int, default=25, help="Claim-ticket cutoff seconds")

    return parser


def dispatch_cli(args):
    wait = not args.async_mode
    sock = args.socket
    timeout = args.timeout

    if args.command == "ops":
        return send("ops.list", socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "status":
        return send("session.state", socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "state":
        return send("device.state", socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "battery":
        return send("device.battery", socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "network":
        return send("device.network", socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "volume":
        return send("device.volume", socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "clipboard":
        return send("clipboard.read", socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "wait":
        return wait_ticket(args.ticket_id, timeout=timeout, socket_override=sock)
    if args.command == "call":
        try:
            params = json.loads(args.params_json)
        except ValueError as exc:
            bridge.report("invalid --json payload: %s" % exc)
            return None
        if not isinstance(params, dict):
            bridge.report("--json payload must be a JSON object")
            return None
        return send(args.op, socket_override=sock, timeout=timeout, wait=wait, **params)
    if args.command == "notify":
        params = {"title": args.title, "body": args.body, "priority": args.priority}
        if args.url is not None:
            params["url"] = args.url
        if args.tag is not None:
            params["tag"] = args.tag
        return send("notify.rich", socket_override=sock, timeout=timeout, wait=wait, **params)
    if args.command == "media":
        return send("media.control", socket_override=sock, timeout=timeout, wait=wait, action=args.action)
    if args.command == "torch":
        return send(
            "flashlight.set",
            socket_override=sock,
            timeout=timeout,
            wait=wait,
            enabled=(args.state == "on"),
        )
    if args.command == "open-intent":
        params = {"action": args.action, "uri": args.uri}
        if args.subject is not None:
            params["subject"] = args.subject
        if args.body is not None:
            params["body"] = args.body
        if args.package is not None:
            params["package"] = args.package
        return send("intent.open", socket_override=sock, timeout=timeout, wait=wait, **params)
    if args.command == "notify-list":
        return notify_list(
            package=args.package,
            limit=args.limit,
            socket_override=sock,
            timeout=timeout,
            wait=wait,
        )
    if args.command == "chat":
        if args.chat_command == "list":
            return chat_list(
                package=args.package,
                limit=args.limit,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        if args.chat_command == "read":
            return chat_read(
                args.package,
                args.conversation_id,
                limit=args.limit,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        if args.chat_command == "reply":
            return chat_reply(
                args.package,
                args.conversation_id,
                args.text,
                auto=args.auto,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        bridge.report("chat requires a subcommand: list, read, or reply")
        return None
    if args.command == "open-app":
        return open_app(args.package, socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "ui":
        if args.ui_command == "tree":
            return ui_tree(
                package=args.package,
                max_nodes=args.max_nodes,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        if args.ui_command == "screenshot":
            return ui_screenshot(
                package=args.package,
                fmt=args.format,
                max_width=args.max_width,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        if args.ui_command == "tap":
            return ui_tap(
                args.expected_package,
                args.window_generation,
                x=args.x,
                y=args.y,
                node_id=args.node_id,
                text=args.text,
                confirm_sensitive=args.confirm_sensitive,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        if args.ui_command == "swipe":
            return ui_swipe(
                args.expected_package,
                args.window_generation,
                args.x1,
                args.y1,
                args.x2,
                args.y2,
                duration_ms=args.duration_ms,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        if args.ui_command == "type":
            return ui_type(
                args.expected_package,
                args.window_generation,
                args.text,
                node_id=args.node_id,
                clear=args.clear,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        if args.ui_command == "back":
            return ui_back(
                expected_package=args.expected_package,
                window_generation=args.window_generation,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        bridge.report("ui requires a subcommand: tree, screenshot, tap, swipe, type, or back")
        return None
    if args.command == "location":
        return location_get(precision=args.precision, socket_override=sock, timeout=timeout, wait=wait)
    if args.command == "appfunction":
        if args.af_command == "list":
            return appfunction_list(package=args.package, socket_override=sock, timeout=timeout, wait=wait)
        if args.af_command == "execute":
            try:
                parsed = json.loads(args.args_json)
            except ValueError as exc:
                bridge.report("invalid --json arguments: %s" % exc)
                return None
            if not isinstance(parsed, dict):
                bridge.report("--json arguments must be a JSON object")
                return None
            return appfunction_execute(
                args.package,
                args.function_id,
                arguments=parsed,
                socket_override=sock,
                timeout=timeout,
                wait=wait,
            )
        bridge.report("appfunction requires a subcommand: list or execute")
        return None
    return None


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout < MIN_TIMEOUT_SEC or args.timeout > MAX_TIMEOUT_SEC:
        bridge.report("timeout must be between %d and %d seconds" % (MIN_TIMEOUT_SEC, MAX_TIMEOUT_SEC))
        return bridge.EXIT_USAGE
    if args.command == "mcp":
        import pockd_phone_mcp as mcp_mod
        return mcp_mod.serve_stdio(
            socket_override=args.socket,
            max_wait_sec=max(5, min(55, int(args.max_wait_sec))),
        )
    if args.command == "run":
        if args.script == "-":
            source = sys.stdin.read()
            filename = "<stdin>"
        else:
            try:
                with open(args.script, "r", encoding="utf-8") as fh:
                    source = fh.read()
            except OSError as exc:
                bridge.report("cannot read script %s: %s" % (args.script, exc))
                return bridge.EXIT_USAGE
            filename = args.script
        return run_batch_source(source, socket_override=args.socket, timeout=args.timeout, filename=filename)
    if not args.command:
        if not sys.stdin.isatty():
            source = sys.stdin.read()
            if source.strip():
                return run_batch_source(source, socket_override=args.socket, timeout=args.timeout, filename="<stdin>")
        parser.print_help(sys.stderr)
        return bridge.EXIT_USAGE
    doc = dispatch_cli(args)
    if doc is None:
        return bridge.EXIT_USAGE
    bridge.write_stdout(format_output(doc, compact=args.compact))
    return exit_code_for_response(doc)


if __name__ == "__main__":
    raise SystemExit(main())
