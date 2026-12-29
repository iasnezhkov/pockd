#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOTFS_DIR = os.path.dirname(TESTS_DIR)
BIN_DIR = os.path.join(ROOTFS_DIR, "bin")
CLI_BIN = os.path.join(BIN_DIR, "pockd-phone")

sys.path.insert(0, BIN_DIR)
import pockd_phone as phone
import pockd_phone_helpers as helpers
import pockd_phone_mcp as mcp


class FakeBridgeServer:
    def __init__(self, handler):
        self._dir = tempfile.mkdtemp(prefix="pockd-phone-test-")
        self.sock_path = os.path.join(self._dir, "bridge.sock")
        self._handler = handler
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.sock_path)
        self._srv.listen(8)
        self._srv.settimeout(0.2)
        self.requests = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                if not buf:
                    continue
                req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
                self.requests.append(req)
                resp = self._handler(req)
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))

    def close(self):
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        try:
            if os.path.exists(self.sock_path):
                os.unlink(self.sock_path)
            os.rmdir(self._dir)
        except OSError:
            pass


class PhoneCliTests(unittest.TestCase):
    def test_sync_telemetry_and_exit_codes(self):
        def handler(req):
            if req.get("op") == "device.battery":
                return {"ok": True, "status": "approved", "data": {"percent": 82, "charging": True}}
            if req.get("op") == "clipboard.read" and not req.get("wait"):
                return {"ok": True, "status": "pending_approval", "id": "rpc-abc-1", "expires_sec": 60}
            if req.get("cmd") == "phone_rpc_poll":
                return {"ok": True, "status": "approved", "id": req["id"], "data": {"text": "hello"}}
            return {"ok": False, "status": "denied", "code": "E_DISABLED", "error": "disabled"}

        srv = FakeBridgeServer(handler)
        self.addCleanup(srv.close)

        proc = subprocess.run(
            [sys.executable, CLI_BIN, "--socket", srv.sock_path, "--compact", "battery"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["data"]["percent"], 82)

        async_proc = subprocess.run(
            [sys.executable, CLI_BIN, "--socket", srv.sock_path, "--async", "clipboard"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(async_proc.returncode, phone.EXIT_PENDING)
        ticket = json.loads(async_proc.stdout)["id"]
        self.assertEqual(ticket, "rpc-abc-1")

        wait_proc = subprocess.run(
            [sys.executable, CLI_BIN, "--socket", srv.sock_path, "wait", ticket],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(wait_proc.returncode, 0)
        self.assertEqual(json.loads(wait_proc.stdout)["data"]["text"], "hello")

        denied_proc = subprocess.run(
            [sys.executable, CLI_BIN, "--socket", srv.sock_path, "state"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(denied_proc.returncode, 4)

    def test_intent_and_notify_payload_shape(self):
        srv = FakeBridgeServer(lambda _req: {"ok": True, "status": "approved", "data": {}})
        self.addCleanup(srv.close)

        proc = subprocess.run(
            [
                sys.executable,
                CLI_BIN,
                "--socket",
                srv.sock_path,
                "open-intent",
                "geo:35.68,139.76?q=coffee",
                "--action",
                "geo",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(srv.requests[-1]["op"], "intent.open")
        self.assertEqual(srv.requests[-1]["params"]["action"], "geo")
        self.assertEqual(srv.requests[-1]["params"]["uri"], "geo:35.68,139.76?q=coffee")

    def test_chat_and_notify_list_payloads(self):
        srv = FakeBridgeServer(lambda _req: {"ok": True, "status": "approved", "data": {"threads": []}})
        self.addCleanup(srv.close)

        p1 = subprocess.run(
            [sys.executable, CLI_BIN, "--socket", srv.sock_path, "notify-list", "--limit", "10"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p1.returncode, 0, p1.stderr)
        self.assertEqual(srv.requests[-1]["op"], "notify.list")
        self.assertEqual(srv.requests[-1]["params"]["limit"], 10)

        p2 = subprocess.run(
            [
                sys.executable,
                CLI_BIN,
                "--socket",
                srv.sock_path,
                "chat",
                "read",
                "org.telegram.messenger",
                "conv_42",
                "--limit",
                "5",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertEqual(srv.requests[-1]["op"], "chat.read")
        self.assertEqual(srv.requests[-1]["params"]["package"], "org.telegram.messenger")
        self.assertEqual(srv.requests[-1]["params"]["conversation_id"], "conv_42")

        p3 = subprocess.run(
            [
                sys.executable,
                CLI_BIN,
                "--socket",
                srv.sock_path,
                "chat",
                "reply",
                "org.telegram.messenger",
                "conv_42",
                "On my way",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p3.returncode, 0, p3.stderr)
        self.assertEqual(srv.requests[-1]["op"], "chat.reply")
        self.assertEqual(srv.requests[-1]["params"]["mode"], "draft")

        p4 = subprocess.run(
            [
                sys.executable,
                CLI_BIN,
                "--socket",
                srv.sock_path,
                "chat",
                "reply",
                "org.telegram.messenger",
                "conv_42",
                "Got it",
                "--auto",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p4.returncode, 0, p4.stderr)
        self.assertEqual(srv.requests[-1]["params"]["mode"], "auto")

    def test_ui_cli_and_batch_python_dsl_tracks_toctou_and_loads_helpers(self):
        def handler(req):
            op = req.get("op")
            if op == "app.open":
                return {"ok": True, "status": "approved", "data": {"opened": True, "package": req["params"]["package"]}}
            if op == "ui.tree":
                return {
                    "ok": True,
                    "status": "approved",
                    "data": {
                        "package": "com.booking",
                        "window_generation": 9,
                        "secure": False,
                        "nodes": [
                            {"id": "n1", "text": "Search destination", "desc": "", "bounds": [10, 20, 400, 120], "clickable": True, "editable": False},
                            {"id": "n2", "text": "", "desc": "Destination input", "bounds": [10, 140, 400, 240], "clickable": True, "editable": True},
                        ],
                    },
                }
            if op == "ui.tap":
                return {"ok": True, "status": "approved", "data": {"tapped": True}}
            if op == "ui.type":
                return {"ok": True, "status": "approved", "data": {"typed": True}}
            return {"ok": True, "status": "approved", "data": {}}

        srv = FakeBridgeServer(handler)
        self.addCleanup(srv.close)

        helper_dir = tempfile.mkdtemp(prefix="pockd-helpers-")
        helper_path = os.path.join(helper_dir, "agent_helpers.py")
        with open(helper_path, "w", encoding="utf-8") as fh:
            fh.write("def pick_city():\n    return 'Tokyo'\n")
        self.addCleanup(lambda: shutil.rmtree(helper_dir, ignore_errors=True))

        script = "\n".join(
            [
                "open_app('com.booking')",
                "res = tap_text('Search destination')",
                "city = helpers.pick_city()",
                "typed = type_text(city, node_id='n2', clear=True)",
                "print(json.dumps({'tap': res['ok'], 'typed': typed['ok'], 'city': city}))",
            ]
        )
        env = dict(os.environ)
        env["POCKD_AGENT_HELPERS"] = helper_path
        proc = subprocess.run(
            [sys.executable, CLI_BIN, "--socket", srv.sock_path],
            input=script,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout.strip())
        self.assertEqual(out, {"tap": True, "typed": True, "city": "Tokyo"})

        tap_reqs = [r for r in srv.requests if r.get("op") == "ui.tap"]
        self.assertEqual(len(tap_reqs), 1)
        self.assertEqual(tap_reqs[0]["params"]["expected_package"], "com.booking")
        self.assertEqual(tap_reqs[0]["params"]["window_generation"], 9)
        self.assertEqual(tap_reqs[0]["params"]["node_id"], "n1")

        type_reqs = [r for r in srv.requests if r.get("op") == "ui.type"]
        self.assertEqual(len(type_reqs), 1)
        self.assertEqual(type_reqs[0]["params"]["expected_package"], "com.booking")
        self.assertEqual(type_reqs[0]["params"]["window_generation"], 9)
        self.assertEqual(type_reqs[0]["params"]["text"], "Tokyo")
        self.assertTrue(type_reqs[0]["params"]["clear"])

    def test_mcp_adapter_schema_budget_progress_claim_ticket_and_screenshot_modes(self):
        self.assertLessEqual(len(mcp.TOOLS), 7)
        self.assertLess(mcp.tools_schema_token_estimate(), 1500)

        shot_dir = tempfile.mkdtemp(prefix="pockd-mcp-shot-")
        shot_path = os.path.join(shot_dir, "0123456789abcdef.png")
        with open(shot_path, "wb") as fh:
            fh.write(b"\x89PNG\r\n\x1a\nfake")
        self.addCleanup(lambda: shutil.rmtree(shot_dir, ignore_errors=True))

        def handler(req):
            if req.get("op") == "ui.screenshot":
                return {
                    "ok": True,
                    "status": "approved",
                    "data": {"path": shot_path, "format": "png", "bytes": 12, "width": 360, "height": 360},
                }
            if req.get("op") == "clipboard.read":
                return {"ok": True, "status": "pending_approval", "id": "rpc-wait-1", "expires_sec": 60}
            if req.get("cmd") == "phone_rpc_poll":
                return {"ok": True, "status": "pending_approval", "id": req["id"], "expires_sec": 55}
            return {"ok": True, "status": "approved", "data": {"latitude": 35.68, "longitude": 139.77, "precision": "coarse"}}

        srv = FakeBridgeServer(handler)
        self.addCleanup(srv.close)

        init_reply = mcp.handle_mcp_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_reply["result"]["serverInfo"]["name"], "pockd-phone-mcp")

        list_reply = mcp.handle_mcp_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        self.assertEqual(len(list_reply["result"]["tools"]), 7)

        shot_compact = mcp.handle_mcp_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "phone_ui", "arguments": {"action": "screenshot"}},
            },
            socket_override=srv.sock_path,
        )
        self.assertEqual(len(shot_compact["result"]["content"]), 1)
        self.assertEqual(shot_compact["result"]["content"][0]["type"], "text")

        shot_img = mcp.handle_mcp_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "phone_ui", "arguments": {"action": "screenshot", "include_image": True}},
            },
            socket_override=srv.sock_path,
            allowed_stage_dir=shot_dir,
        )
        self.assertEqual(len(shot_img["result"]["content"]), 2)
        self.assertEqual(shot_img["result"]["content"][1]["type"], "image")
        self.assertEqual(shot_img["result"]["content"][1]["mimeType"], "image/png")

        shot_escaped = mcp.handle_mcp_message(
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {"name": "phone_ui", "arguments": {"action": "screenshot", "include_image": True}},
            },
            socket_override=srv.sock_path,
            allowed_stage_dir=os.path.join(shot_dir, "nested-only"),
        )
        self.assertEqual(len(shot_escaped["result"]["content"]), 1)

        notifs = []
        pending_reply = mcp.handle_mcp_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "phone_state",
                    "arguments": {"action": "clipboard"},
                    "_meta": {"progressToken": "tok-1"},
                },
            },
            socket_override=srv.sock_path,
            emit_notification=notifs.append,
            max_wait_sec=2,
            progress_interval_sec=1,
        )
        self.assertGreaterEqual(len(notifs), 1)
        self.assertEqual(notifs[0]["method"], "notifications/progress")
        body = json.loads(pending_reply["result"]["content"][0]["text"])
        self.assertEqual(body["status"], "PENDING_APPROVAL")
        self.assertEqual(body["ticket_id"], "rpc-wait-1")
        self.assertFalse(pending_reply["result"]["isError"])

    def test_booking_and_maps_helpers_filter_and_hard_stop_on_payment(self):
        maps_screen = {
            "nodes": [
                {"id": "n1", "text": "Ramen Nagi · 4.6 · 350 m · Open now", "desc": ""},
                {"id": "n2", "text": "Average Cafe · 3.8 · 1.2 km · Closed", "desc": ""},
            ]
        }
        places = helpers.maps_extract_places(maps_screen, min_rating=4.2, open_only=True)
        self.assertEqual(len(places), 1)
        self.assertEqual(places[0]["name"], "Ramen Nagi")

        booking_screen = {
            "nodes": [
                {"id": "h1", "text": "Hotel Gracery · $140 · 8.9 · Free cancellation · Genius", "desc": ""},
                {"id": "h2", "text": "Luxury Tower · $420 · 9.4 · Free cancellation", "desc": ""},
                {"id": "h3", "text": "Budget Pod · $60 · 7.1 · Non-refundable", "desc": ""},
            ]
        }
        res = helpers.booking_filter_listings(
            booking_screen,
            max_price=200,
            min_rating=8.0,
            free_cancellation_only=True,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["listings"]), 1)
        self.assertEqual(res["listings"][0]["name"], "Hotel Gracery")
        self.assertTrue(res["listings"][0]["genius"])

        checkout_screen = {
            "nodes": [
                {"id": "c1", "text": "Hotel Gracery · $140", "desc": ""},
                {"id": "c2", "text": "Complete Booking", "desc": ""},
            ]
        }
        stopped = helpers.booking_filter_listings(checkout_screen)
        self.assertFalse(stopped["ok"])
        self.assertEqual(stopped["code"], "E_PAYMENT_HARD_STOP")

    def test_mcp_read_message_bounds_content_length(self):
        valid_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
        stream = io.BytesIO(b"Content-Length: %d\r\n\r\n%s" % (len(valid_body), valid_body))
        raw, framing = mcp._read_message(stream)
        self.assertEqual(framing, "lsp")
        self.assertEqual(json.loads(raw)["method"], "ping")

        for bad_header in (
            b"Content-Length: 0\r\n\r\n",
            b"Content-Length: -12\r\n\r\n",
            b"Content-Length: 4194305\r\n\r\n",
            b"Content-Length: 999999999999\r\n\r\n",
            b"Content-Length: notanumber\r\n\r\n",
        ):
            with self.assertRaises(mcp.McpFramingError):
                mcp._read_message(io.BytesIO(bad_header))

        out = io.BytesIO()
        rc = mcp.serve_stdio(
            in_stream=io.BytesIO(b"Content-Length: 5000000\r\n\r\n{}"),
            out_stream=out,
        )
        self.assertEqual(rc, 1)
        written = out.getvalue().decode("utf-8")
        self.assertIn("Content-Length:", written)
        payload = json.loads(written.split("\r\n\r\n", 1)[1])
        self.assertEqual(payload["error"]["code"], -32600)

    def test_wait_for_retries_transient_transition_and_aborts_on_hard_denial(self):
        calls = {"tree": 0}

        def handler(req):
            op = req.get("op")
            if op == "ui.tree":
                calls["tree"] += 1
                if calls["tree"] == 1:
                    return {
                        "ok": False,
                        "status": "denied",
                        "code": "E_PACKAGE_NOT_ALLOWED",
                        "error": "active app com.android.launcher3 is not in allow-list",
                    }
                if calls["tree"] == 2:
                    return {
                        "ok": False,
                        "status": "denied",
                        "code": "E_PROTECTED_WINDOW",
                        "error": "transitioning window",
                    }
                return {
                    "ok": True,
                    "status": "approved",
                    "data": {
                        "package": "com.android.calculator2",
                        "window_generation": 4,
                        "nodes": [{"id": "n1", "text": "9", "desc": "", "clickable": True}],
                    },
                }
            if op == "app.open":
                return {"ok": True, "status": "pending_approval", "id": "rpc-1"}
            if op == "intent.open":
                return {"ok": True, "status": "approved", "data": {"opened": True}}
            return {"ok": False, "status": "denied", "code": "E_DISABLED", "error": "disabled"}

        srv = FakeBridgeServer(handler)
        self.addCleanup(srv.close)

        ns = phone.make_batch_context(socket_override=srv.sock_path, timeout=5)
        res = ns["wait_for"]("9", timeout_sec=3.0, interval=0.1)
        self.assertTrue(res["ok"])
        self.assertEqual(calls["tree"], 3)
        self.assertEqual(res["data"]["matched"]["text"], "9")

        async_open = ns["open_app"]("org.telegram.messenger", wait=False)
        self.assertEqual(async_open["status"], "pending_approval")
        intent_res = ns["open_intent"]("geo:0,0?q=coffee", action="geo")
        self.assertTrue(intent_res["ok"])

        hard_calls = {"tree": 0}

        def hard_handler(_req):
            hard_calls["tree"] += 1
            return {"ok": False, "status": "denied", "code": "E_DISABLED", "error": "disabled"}

        srv_hard = FakeBridgeServer(hard_handler)
        self.addCleanup(srv_hard.close)
        ns_hard = phone.make_batch_context(socket_override=srv_hard.sock_path, timeout=5)
        hard_res = ns_hard["wait_for"]("9", timeout_sec=3.0, interval=0.1)
        self.assertFalse(hard_res["ok"])
        self.assertEqual(hard_res["code"], "E_DISABLED")
        self.assertEqual(hard_calls["tree"], 1)


if __name__ == "__main__":
    unittest.main()
