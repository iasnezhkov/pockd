// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use pockd_protocol::bridge::{
    parse_bridge_reply, parse_request, serialize_failure, serialize_success, BridgeCommandKind,
    BridgeRequest, KeepAwakeAction,
};
use pockd_protocol::json::{json_bool, json_number, json_quote};
use pockd_protocol::protocol::{epoch_seconds_now, monotonic_ms_now, LineReader, MAX_CONTROL_LINE};

use crate::io_util::{
    read_line_with_timeout, read_unix_peer_identity, write_all_socket, LineReadResult,
};
use crate::server::{
    DaemonInner, PendingAskState, BRIDGE_IDLE_TIMEOUT_MS, FOCUS_APP_MIN_INTERVAL_MS,
    MAX_PENDING_ASKS,
};

impl DaemonInner {
    pub fn handle_bridge_client(self: &Arc<Self>, client_id: u64, fd: i32) {
        let mut reader = LineReader::new(MAX_CONTROL_LINE);
        while !self.stop_requested.load(Ordering::Relaxed) {
            let line = match read_line_with_timeout(
                fd,
                &mut reader,
                BRIDGE_IDLE_TIMEOUT_MS,
                &self.stop_requested,
            ) {
                LineReadResult::Line(l) => l,
                LineReadResult::Timeout | LineReadResult::EofOrError | LineReadResult::Overflow => {
                    break;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            let req = match parse_request(&line) {
                Ok(r) => r,
                Err(err) => {
                    let resp = format!("{}\n", serialize_failure(&err));
                    if !write_all_socket(fd, resp.as_bytes()) {
                        break;
                    }
                    continue;
                }
            };
            if !self.allow_bridge_request(&req) {
                let resp = format!("{}\n", serialize_failure("rate limit exceeded"));
                if !write_all_socket(fd, resp.as_bytes()) {
                    break;
                }
                continue;
            }
            if req.kind == BridgeCommandKind::Ask {
                let Some(resp) = self.handle_bridge_ask(&req, fd) else {
                    break;
                };
                if !write_all_socket(fd, format!("{resp}\n").as_bytes()) {
                    break;
                }
                continue;
            }
            if req.kind == BridgeCommandKind::PhoneRpc {
                let rpc = req.phone_rpc.unwrap();
                let caller = read_unix_peer_identity(fd, &rpc.session);
                let Some(resp) = self.handle_bridge_phone_rpc(&rpc, &caller, client_id, fd) else {
                    break;
                };
                if !write_all_socket(fd, format!("{resp}\n").as_bytes()) {
                    break;
                }
                continue;
            }
            if req.kind == BridgeCommandKind::PhoneRpcPoll {
                let poll_req = req.phone_rpc_poll.unwrap();
                let Some(resp) = self.handle_bridge_phone_rpc_poll(&poll_req, client_id, fd) else {
                    break;
                };
                if !write_all_socket(fd, format!("{resp}\n").as_bytes()) {
                    break;
                }
                continue;
            }
            let resp = self.dispatch_non_blocking_bridge(&req);
            if !write_all_socket(fd, format!("{resp}\n").as_bytes()) {
                break;
            }
        }
        self.remove_bridge_client(client_id, fd);
    }

    pub fn allow_bridge_request(&self, req: &BridgeRequest) -> bool {
        let now = monotonic_ms_now();
        let mut buckets = self.rate_limiters.lock().unwrap();
        match req.kind {
            BridgeCommandKind::OpenUrl => buckets.open_url.try_consume(now),
            BridgeCommandKind::Notify => {
                if req.has_tag && req.tag.starts_with("pockd-kit:progress:") {
                    buckets.kit_progress.try_consume(now)
                } else {
                    buckets.notify.try_consume(now)
                }
            }
            BridgeCommandKind::KeepAwake => {
                if req.action == KeepAwakeAction::Status {
                    true
                } else {
                    buckets.keep_awake.try_consume(now)
                }
            }
            BridgeCommandKind::Ask => buckets.ask.try_consume(now),
            BridgeCommandKind::ShowQr => buckets.show_qr.try_consume(now),
            BridgeCommandKind::FocusApp => true,
            BridgeCommandKind::PhoneRpc => true,
            BridgeCommandKind::PhoneRpcPoll => buckets.phone_poll.try_consume(now),
        }
    }

    pub fn dispatch_non_blocking_bridge(&self, req: &BridgeRequest) -> String {
        let ts = epoch_seconds_now();
        match req.kind {
            BridgeCommandKind::OpenUrl => {
                let event = format!(
                    "{{\"event\":\"open_url\",\"url\":{},\"ts\":{}}}",
                    json_quote(&req.url),
                    ts
                );
                let delivered = self.event_bus.publish(&event);
                serialize_success(&[("delivered", &delivered.to_string())])
            }
            BridgeCommandKind::Notify => {
                if req.has_tag && req.tag.starts_with("pockd-kit:done:") {
                    self.invalidate_kit_probe_cache();
                }
                let mut event = format!(
                    "{{\"event\":\"notify\",\"title\":{},\"body\":{}",
                    json_quote(&req.title),
                    json_quote(&req.body)
                );
                if req.has_url {
                    event.push_str(",\"url\":");
                    event.push_str(&json_quote(&req.url));
                }
                if req.has_tag {
                    event.push_str(",\"tag\":");
                    event.push_str(&json_quote(&req.tag));
                }
                event.push_str(&format!(",\"ts\":{ts}}}"));
                let delivered = self.event_bus.publish(&event);
                serialize_success(&[("delivered", &delivered.to_string())])
            }
            BridgeCommandKind::KeepAwake => {
                let state = match req.action {
                    KeepAwakeAction::On => {
                        self.keep_awake.store(true, Ordering::Relaxed);
                        true
                    }
                    KeepAwakeAction::Off => {
                        self.keep_awake.store(false, Ordering::Relaxed);
                        false
                    }
                    KeepAwakeAction::Status => self.keep_awake.load(Ordering::Relaxed),
                };
                self.publish_keep_awake_event(state);
                serialize_success(&[("keep_awake", json_bool(state))])
            }
            BridgeCommandKind::ShowQr => {
                let event = format!(
                    "{{\"event\":\"show_qr\",\"mode\":{},\"payload\":{},\"title\":{},\"expires_sec\":{},\"ts\":{}}}",
                    json_quote(&req.qr_mode),
                    json_quote(&req.qr_payload),
                    json_quote(&req.title),
                    json_number(req.expires_sec as i64),
                    ts
                );
                let delivered = self.event_bus.publish(&event);
                serialize_success(&[("delivered", &delivered.to_string())])
            }
            BridgeCommandKind::FocusApp => {
                let now = monotonic_ms_now();
                let mut last_focus = self.last_focus_ms.lock().unwrap();
                if *last_focus != 0 && now - *last_focus < FOCUS_APP_MIN_INTERVAL_MS {
                    return serialize_success(&[("delivered", "0"), ("throttled", "true")]);
                }
                *last_focus = now;
                drop(last_focus);
                let event = format!("{{\"event\":\"focus_app\",\"ts\":{ts}}}");
                let delivered = self.event_bus.publish(&event);
                self.launch_focus_app_helper();
                serialize_success(&[("delivered", &delivered.to_string())])
            }
            BridgeCommandKind::Ask => serialize_failure("ask must be sent on the bridge socket"),
            BridgeCommandKind::PhoneRpc | BridgeCommandKind::PhoneRpcPoll => {
                serialize_failure("phone_rpc must be sent on the bridge socket")
            }
        }
    }

    pub fn publish_keep_awake_event(&self, state: bool) {
        let ts = epoch_seconds_now();
        let event = format!(
            "{{\"event\":\"keep_awake\",\"keep_awake\":{},\"ts\":{}}}",
            json_bool(state),
            ts
        );
        self.event_bus.publish(&event);
    }

    pub fn publish_ask_closed(&self, id: &str, reason: &str) {
        let ts = epoch_seconds_now();
        let event = format!(
            "{{\"event\":\"ask_closed\",\"id\":{},\"reason\":{},\"ts\":{}}}",
            json_quote(id),
            json_quote(reason),
            ts
        );
        self.event_bus.publish(&event);
    }

    fn handle_bridge_ask(&self, req: &BridgeRequest, bridge_fd: i32) -> Option<String> {
        if self.stop_requested.load(Ordering::Relaxed) {
            return Some(serialize_failure("daemon stopping"));
        }
        let ask_id = {
            let mut asks = self.pending_asks.lock().unwrap();
            if asks.len() >= MAX_PENDING_ASKS {
                return Some(serialize_failure("too many pending asks"));
            }
            let seq = self.next_ask_id.fetch_add(1, Ordering::Relaxed);
            let id = format!("ask-{}-{seq}", self.boot_nonce);
            asks.insert(id.clone(), PendingAskState::default());
            id
        };

        let ts = epoch_seconds_now();
        let mut choices_json = String::from("[");
        for (idx, choice) in req.choices.iter().enumerate() {
            if idx > 0 {
                choices_json.push(',');
            }
            choices_json.push_str(&json_quote(choice));
        }
        choices_json.push(']');

        let mut event = format!(
            "{{\"event\":\"ask\",\"id\":{},\"title\":{},\"body\":{},\"choices\":{},\"allow_text\":{},\"timeout_sec\":{}",
            json_quote(&ask_id),
            json_quote(&req.title),
            json_quote(&req.body),
            choices_json,
            json_bool(req.allow_text),
            json_number(req.timeout_sec as i64)
        );
        if req.has_tag {
            event.push_str(",\"tag\":");
            event.push_str(&json_quote(&req.tag));
        }
        if req.has_session {
            event.push_str(",\"session\":");
            event.push_str(&json_quote(&req.session));
        }
        event.push_str(&format!(",\"ts\":{ts}}}"));
        self.event_bus.publish(&event);

        let deadline = monotonic_ms_now() + (req.timeout_sec as i64) * 1000;
        let mut guard = self.pending_asks.lock().unwrap();
        loop {
            if let Some(state) = guard.get(&ask_id) {
                if state.answered {
                    let reply = state.reply.clone();
                    guard.remove(&ask_id);
                    drop(guard);
                    let id_q = json_quote(&ask_id);
                    let rep_q = json_quote(&reply);
                    return Some(serialize_success(&[("id", &id_q), ("reply", &rep_q)]));
                }
                if state.cancelled {
                    guard.remove(&ask_id);
                    drop(guard);
                    return Some(serialize_failure("ask cancelled"));
                }
            } else {
                drop(guard);
                return Some(serialize_failure("ask cancelled"));
            }

            if self.stop_requested.load(Ordering::Relaxed) {
                guard.remove(&ask_id);
                drop(guard);
                self.publish_ask_closed(&ask_id, "cancelled");
                return Some(serialize_failure("ask cancelled"));
            }

            if is_socket_disconnected(bridge_fd) {
                guard.remove(&ask_id);
                drop(guard);
                self.publish_ask_closed(&ask_id, "cancelled");
                return None;
            }

            let remaining = deadline - monotonic_ms_now();
            if remaining <= 0 {
                guard.remove(&ask_id);
                drop(guard);
                self.publish_ask_closed(&ask_id, "timeout");
                return Some(serialize_failure("timed out waiting for reply"));
            }
            let wait_ms = remaining.min(250) as u64;
            let (next_guard, _) = self
                .pending_asks_cv
                .wait_timeout(guard, Duration::from_millis(wait_ms))
                .unwrap();
            guard = next_guard;
        }
    }

    pub fn handle_bridge_reply_command(&self, argument: &str) -> Result<(), String> {
        let parsed = parse_bridge_reply(argument)?;
        let mut asks = self.pending_asks.lock().unwrap();
        let Some(state) = asks.get_mut(&parsed.id) else {
            return Err("unknown or expired ask id".to_string());
        };
        if state.answered || state.cancelled {
            return Err("unknown or expired ask id".to_string());
        }
        state.answered = true;
        state.reply = parsed.reply;
        drop(asks);
        self.pending_asks_cv.notify_all();
        self.publish_ask_closed(&parsed.id, "answered");
        Ok(())
    }

    pub fn cancel_all_pending_asks(&self, reason: &str) {
        let ids: Vec<String> = {
            let mut asks = self.pending_asks.lock().unwrap();
            let mut list = Vec::new();
            for (id, state) in asks.iter_mut() {
                if !state.answered && !state.cancelled {
                    state.cancelled = true;
                    list.push(id.clone());
                }
            }
            list
        };
        self.pending_asks_cv.notify_all();
        for id in ids {
            self.publish_ask_closed(&id, reason);
        }
    }

    pub fn launch_focus_app_helper(&self) {
        #[cfg(target_os = "android")]
        {
            if self
                .focus_helper_active
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            let prev = self.focus_helper_thread.lock().unwrap().take();
            if let Some(handle) = prev {
                let _ = handle.join();
            }
            let argv = [
                c"/system/bin/am".as_ptr(),
                c"start".as_ptr(),
                c"-a".as_ptr(),
                c"android.intent.action.MAIN".as_ptr(),
                c"-c".as_ptr(),
                c"android.intent.category.LAUNCHER".as_ptr(),
                c"--activity-reorder-to-front".as_ptr(),
                c"-n".as_ptr(),
                c"dev.nonbiri.pockd/.ui.MainActivity".as_ptr(),
                std::ptr::null(),
            ];
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                pockd_protocol::proc_util::set_process_name_cstr(c"pockd-focus");
                pockd_protocol::proc_util::reset_child_signals();
                pockd_protocol::proc_util::close_descriptors_above(libc::STDERR_FILENO, -1, -1);
                unsafe {
                    let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
                    if fd >= 0 {
                        libc::dup2(fd, libc::STDIN_FILENO);
                        libc::dup2(fd, libc::STDOUT_FILENO);
                        libc::dup2(fd, libc::STDERR_FILENO);
                        if fd > libc::STDERR_FILENO {
                            libc::close(fd);
                        }
                    }
                    libc::execv(c"/system/bin/am".as_ptr(), argv.as_ptr());
                    libc::_exit(127);
                }
            }
            if pid < 0 {
                self.focus_helper_active.store(false, Ordering::SeqCst);
                return;
            }
            let active = Arc::clone(&self.focus_helper_active);
            let handle = std::thread::spawn(move || {
                if pockd_runtime::fs_ops::reap_child_bounded(pid, 3000).is_none() {
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                    let _ = pockd_runtime::fs_ops::reap_child_bounded(pid, 500);
                }
                active.store(false, Ordering::SeqCst);
            });
            *self.focus_helper_thread.lock().unwrap() = Some(handle);
        }
        #[cfg(not(target_os = "android"))]
        {}
    }

    pub fn await_focus_helper(&self) {
        let handle = self.focus_helper_thread.lock().unwrap().take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

pub(crate) fn is_socket_disconnected(fd: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc <= 0 {
        return false;
    }
    if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }
    if (pfd.revents & libc::POLLIN) != 0 {
        let mut peek = [0u8; 1];
        let n = unsafe {
            libc::recv(
                fd,
                peek.as_mut_ptr() as *mut libc::c_void,
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n == 0 {
            return true;
        }
    }
    false
}
