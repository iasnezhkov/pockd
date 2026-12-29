// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::ffi::CString;
use std::sync::atomic::Ordering;
use std::time::Duration;

use pockd_crypto::ecdsa_p256::{
    is_valid_p256_spki_der, verify_biometric_attestation, P256_SPKI_DER_LEN,
};
use pockd_crypto::token_auth::random_hex;
use pockd_protocol::json::{json_bool, json_number, json_quote, serialize_json_value, JsonValue};
use pockd_protocol::mount_plan::join_path;
#[cfg(any(target_os = "android", feature = "test-hooks"))]
use pockd_protocol::phone::parse_dumpsys_window_secure;
use pockd_protocol::phone::{
    lookup_phone_op, parse_bridge_rpc_reply, parse_phone_control_command, parse_phone_stage_write,
    serialize_ops_catalog, CallerIdentity, PhoneCategory, PhoneControlCommand, PhoneRpcPollRequest,
    PhoneRpcReply, PhoneRpcRequest, SecureWindowProbe, TaintSnapshot, MAX_PENDING_PHONE_RPCS,
};
use pockd_protocol::phone_scrub::scrub_json_value;
use pockd_protocol::protocol::{epoch_seconds_now, monotonic_ms_now, sanitize_message, LineReader};
use pockd_runtime::fs_ops::ensure_directory;

const ATTESTATION_PUBKEY_FILE: &str = "phone-attestation.pub";
#[cfg(target_os = "android")]
const DUMPSYS_WINDOW_TIMEOUT_MS: i64 = 2000;
#[cfg(any(target_os = "android", feature = "test-hooks"))]
const DUMPSYS_WINDOW_MAX_BYTES: usize = 512 * 1024;

pub fn load_pinned_attestation_pubkey(state_dir: &str) -> Option<Vec<u8>> {
    if state_dir.is_empty() {
        return None;
    }
    let path = join_path(state_dir, ATTESTATION_PUBKEY_FILE);
    let cpath = CString::new(path.as_str()).ok()?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0
        || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_size as usize != P256_SPKI_DER_LEN
    {
        unsafe { libc::close(fd) };
        return None;
    }
    let mut buf = vec![0u8; P256_SPKI_DER_LEN];
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let n = unsafe {
            libc::read(
                fd,
                buf[read_total..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - read_total,
            )
        };
        if n <= 0 {
            break;
        }
        read_total += n as usize;
    }
    unsafe { libc::close(fd) };
    if read_total == P256_SPKI_DER_LEN && is_valid_p256_spki_der(&buf) {
        Some(buf)
    } else {
        None
    }
}

fn save_pinned_attestation_pubkey(state_dir: &str, pubkey_der: &[u8]) {
    if state_dir.is_empty() || pubkey_der.len() != P256_SPKI_DER_LEN {
        return;
    }
    if !ensure_directory(state_dir, 0o700) {
        return;
    }
    let target = join_path(state_dir, ATTESTATION_PUBKEY_FILE);
    let suffix = random_hex(8).unwrap_or_else(|_| format!("{:016x}", monotonic_ms_now()));
    let tmp = join_path(
        state_dir,
        &format!(".{ATTESTATION_PUBKEY_FILE}.{suffix}.tmp"),
    );
    let (Ok(ctmp), Ok(ctarget)) = (CString::new(tmp.as_str()), CString::new(target.as_str()))
    else {
        return;
    };
    let fd = unsafe {
        libc::open(
            ctmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return;
    }
    let mut ok = true;
    let mut off = 0usize;
    while off < pubkey_der.len() {
        let n = unsafe {
            libc::write(
                fd,
                pubkey_der[off..].as_ptr() as *const libc::c_void,
                pubkey_der.len() - off,
            )
        };
        if n <= 0 {
            ok = false;
            break;
        }
        off += n as usize;
    }
    if ok {
        let _ = unsafe { libc::fchmod(fd, 0o600) };
        let _ = unsafe { libc::fsync(fd) };
    }
    unsafe { libc::close(fd) };
    if !ok || unsafe { libc::rename(ctmp.as_ptr(), ctarget.as_ptr()) } != 0 {
        unsafe { libc::unlink(ctmp.as_ptr()) };
    }
}

fn clear_pinned_attestation_pubkey(state_dir: &str) {
    if state_dir.is_empty() {
        return;
    }
    let target = join_path(state_dir, ATTESTATION_PUBKEY_FILE);
    if let Ok(ctarget) = CString::new(target.as_str()) {
        unsafe { libc::unlink(ctarget.as_ptr()) };
    }
}

#[cfg(target_os = "android")]
fn run_dumpsys_window_windows() -> Result<String, String> {
    use pockd_protocol::proc_util::{
        close_descriptors_above, relocate_fd_above_stderr, reset_child_signals,
    };

    let mut pipe_fds = [-1i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err("pipe failed for dumpsys window".to_string());
    }
    unsafe {
        libc::fcntl(pipe_fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(pipe_fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let argv = [
        c"/system/bin/dumpsys".as_ptr(),
        c"window".as_ptr(),
        c"windows".as_ptr(),
        std::ptr::null(),
    ];
    let envp = [
        c"PATH=/system/bin:/sbin:/usr/sbin:/usr/bin:/bin".as_ptr(),
        c"LANG=C".as_ptr(),
        std::ptr::null(),
    ];
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
        return Err("fork failed for dumpsys window".to_string());
    }
    if pid == 0 {
        reset_child_signals();
        unsafe {
            libc::close(pipe_fds[0]);
            let mut out_fd = pipe_fds[1];
            if !relocate_fd_above_stderr(&mut out_fd) {
                libc::_exit(126);
            }
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if devnull >= 0 {
                libc::dup2(devnull, libc::STDIN_FILENO);
                libc::dup2(devnull, libc::STDERR_FILENO);
                if devnull > libc::STDERR_FILENO {
                    libc::close(devnull);
                }
            }
            libc::dup2(out_fd, libc::STDOUT_FILENO);
            if out_fd > libc::STDERR_FILENO {
                libc::close(out_fd);
            }
            close_descriptors_above(libc::STDERR_FILENO, -1, -1);
            libc::execve(
                c"/system/bin/dumpsys".as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
            );
            libc::_exit(127);
        }
    }
    unsafe {
        libc::close(pipe_fds[1]);
        let fl = libc::fcntl(pipe_fds[0], libc::F_GETFL, 0);
        if fl >= 0 {
            libc::fcntl(pipe_fds[0], libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
    let deadline = monotonic_ms_now() + DUMPSYS_WINDOW_TIMEOUT_MS;
    let mut output = Vec::new();
    let mut buf = [0u8; 8192];
    let mut timed_out = false;
    loop {
        let remaining = deadline - monotonic_ms_now();
        if remaining <= 0 {
            timed_out = true;
            break;
        }
        let mut pfd = libc::pollfd {
            fd: pipe_fds[0],
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, remaining.min(100) as libc::c_int) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        let n = unsafe {
            libc::read(
                pipe_fds[0],
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n > 0 {
            let take = (n as usize).min(DUMPSYS_WINDOW_MAX_BYTES.saturating_sub(output.len()));
            output.extend_from_slice(&buf[..take]);
            if output.len() >= DUMPSYS_WINDOW_MAX_BYTES {
                break;
            }
        } else if n == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(libc::EAGAIN)
                || err == Some(libc::EWOULDBLOCK)
                || err == Some(libc::EINTR)
            {
                continue;
            }
            break;
        }
    }
    unsafe { libc::close(pipe_fds[0]) };
    if timed_out || output.len() >= DUMPSYS_WINDOW_MAX_BYTES {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let mut status: libc::c_int = 0;
    let reap_deadline = monotonic_ms_now() + 500;
    let mut reaped = false;
    while monotonic_ms_now() < reap_deadline {
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid {
            reaped = true;
            break;
        }
        if r < 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !reaped {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &mut status, 0);
        }
    }
    if timed_out {
        return Err("dumpsys window timed out".to_string());
    }
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err("dumpsys window exited with non-zero status".to_string());
    }
    Ok(String::from_utf8_lossy(&output).into_owned())
}

use crate::bridge::is_socket_disconnected;
use crate::io_util::{
    read_exact_with_timeout, reject_and_drain, write_all_socket, ExactReadResult,
};
use crate::server::{
    DaemonInner, HANDOFF_BODY_READ_TIMEOUT_MS, UPDATE_REJECT_DRAIN_BYTES, UPDATE_REJECT_DRAIN_MS,
};

#[derive(Debug, Clone)]
pub struct PendingPhoneRpcState {
    pub id: String,
    pub op: String,
    pub tier: u8,
    pub category: String,
    pub params_json: String,
    pub caller: CallerIdentity,
    pub lease_id: String,
    pub target_package: String,
    pub allowed_packages: Vec<String>,
    pub requires_approval: bool,
    pub requires_biometric: bool,
    pub auto_reply: bool,
    pub location_precision: String,
    pub approval_nonce: String,
    pub taint: TaintSnapshot,
    pub kill_epoch: u64,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub timeout_sec: i32,
    pub ts: i64,
    pub untrusted_read: bool,
    pub done: bool,
    pub cancelled: bool,
    pub cancel_code: String,
    pub cancel_error: String,
    pub reply: Option<PhoneRpcReply>,
}

impl PendingPhoneRpcState {
    fn allowed_packages_json(&self) -> String {
        let mut out = String::from("[");
        for (idx, pkg) in self.allowed_packages.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&json_quote(pkg));
        }
        out.push(']');
        out
    }

    pub fn to_event_json(&self) -> String {
        format!(
            "{{\"event\":\"phone_rpc\",\"id\":{},\"op\":{},\"tier\":{},\"category\":{},\"params\":{},\"caller\":{},\"lease_id\":{},\"package\":{},\"allowed_packages\":{},\"requires_approval\":{},\"requires_biometric\":{},\"auto_reply\":{},\"location_precision\":{},\"approval_nonce\":{},\"taint\":{},\"timeout_sec\":{},\"ts\":{}}}",
            json_quote(&self.id),
            json_quote(&self.op),
            self.tier,
            json_quote(&self.category),
            self.params_json,
            self.caller.to_json(),
            json_quote(&self.lease_id),
            json_quote(&self.target_package),
            self.allowed_packages_json(),
            json_bool(self.requires_approval),
            json_bool(self.requires_biometric),
            json_bool(self.auto_reply),
            json_quote(&self.location_precision),
            json_quote(&self.approval_nonce),
            self.taint.to_json(),
            json_number(self.timeout_sec as i64),
            self.ts,
        )
    }

    pub fn to_pending_summary_json(&self) -> String {
        format!(
            "{{\"kind\":\"phone_rpc\",\"id\":{},\"op\":{},\"tier\":{},\"category\":{},\"params\":{},\"caller\":{},\"lease_id\":{},\"package\":{},\"allowed_packages\":{},\"requires_approval\":{},\"requires_biometric\":{},\"auto_reply\":{},\"location_precision\":{},\"approval_nonce\":{},\"taint\":{},\"timeout_sec\":{},\"ts\":{}}}",
            json_quote(&self.id),
            json_quote(&self.op),
            self.tier,
            json_quote(&self.category),
            self.params_json,
            self.caller.to_json(),
            json_quote(&self.lease_id),
            json_quote(&self.target_package),
            self.allowed_packages_json(),
            json_bool(self.requires_approval),
            json_bool(self.requires_biometric),
            json_bool(self.auto_reply),
            json_quote(&self.location_precision),
            json_quote(&self.approval_nonce),
            self.taint.to_json(),
            json_number(self.timeout_sec as i64),
            self.ts,
        )
    }
}

fn serialize_rpc_error(code: &str, message: &str, id: Option<&str>) -> String {
    match id {
        Some(req_id) => format!(
            "{{\"ok\":false,\"status\":\"denied\",\"id\":{},\"code\":{},\"error\":{}}}",
            json_quote(req_id),
            json_quote(code),
            json_quote(message),
        ),
        None => format!(
            "{{\"ok\":false,\"status\":\"denied\",\"code\":{},\"error\":{}}}",
            json_quote(code),
            json_quote(message),
        ),
    }
}

fn serialize_rpc_reply_to_bridge(id: &str, reply: &PhoneRpcReply) -> String {
    if reply.status == "approved" {
        format!(
            "{{\"ok\":true,\"status\":\"approved\",\"id\":{},\"data\":{}}}",
            json_quote(id),
            serialize_json_value(&reply.data),
        )
    } else {
        let code = if reply.code.is_empty() {
            match reply.status.as_str() {
                "denied" => "E_DENIED",
                "unavailable" => "E_UNAVAILABLE",
                _ => "E_ERROR",
            }
        } else {
            reply.code.as_str()
        };
        let err = if reply.error.is_empty() {
            reply.status.as_str()
        } else {
            reply.error.as_str()
        };
        format!(
            "{{\"ok\":false,\"status\":{},\"id\":{},\"code\":{},\"error\":{}}}",
            json_quote(&reply.status),
            json_quote(id),
            json_quote(code),
            json_quote(err),
        )
    }
}

impl DaemonInner {
    pub fn probe_host_secure_window(&self) -> SecureWindowProbe {
        #[cfg(feature = "test-hooks")]
        if let Ok(path) = std::env::var("POCKD_TEST_DUMPSYS_WINDOW_FILE") {
            if !path.is_empty() {
                return match std::fs::read(&path) {
                    Ok(bytes) => {
                        let capped = &bytes[..bytes.len().min(DUMPSYS_WINDOW_MAX_BYTES)];
                        let text = String::from_utf8_lossy(capped);
                        parse_dumpsys_window_secure(&text)
                    }
                    Err(e) => SecureWindowProbe::Unavailable(format!(
                        "cannot read dumpsys window test fixture: {e}"
                    )),
                };
            }
        }
        #[cfg(target_os = "android")]
        {
            match run_dumpsys_window_windows() {
                Ok(out) => parse_dumpsys_window_secure(&out),
                Err(e) => SecureWindowProbe::Unavailable(e),
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            SecureWindowProbe::Clear
        }
    }

    pub fn phone_status_summary(&self) -> (bool, usize, usize) {
        let now = monotonic_ms_now();
        let (enabled, leases) = {
            let mut policy = self.phone_policy.lock().unwrap();
            policy.prune_expired(now);
            (policy.enabled, policy.leases.len())
        };
        let pending = self
            .pending_phone_rpcs
            .lock()
            .unwrap()
            .values()
            .filter(|r| !r.done && !r.cancelled && now < r.expires_at_ms)
            .count();
        (enabled, leases, pending)
    }

    pub fn publish_phone_rpc_closed(&self, id: &str, status: &str) {
        let ts = epoch_seconds_now();
        let event = format!(
            "{{\"event\":\"phone_rpc_closed\",\"id\":{},\"status\":{},\"ts\":{}}}",
            json_quote(id),
            json_quote(status),
            ts,
        );
        self.event_bus.publish(&event);
    }

    pub fn publish_phone_kill_event(&self, revoked_leases: usize, cancelled_rpcs: usize) {
        let ts = epoch_seconds_now();
        let event = format!(
            "{{\"event\":\"phone_kill\",\"revoked_leases\":{},\"cancelled_rpcs\":{},\"ts\":{}}}",
            revoked_leases, cancelled_rpcs, ts,
        );
        self.event_bus.publish(&event);
    }

    pub fn publish_phone_circuit_breaker_event(&self, package: &str, caller: &CallerIdentity) {
        let ts = epoch_seconds_now();
        let event = format!(
            "{{\"event\":\"phone_circuit_breaker\",\"package\":{},\"caller\":{},\"ts\":{}}}",
            json_quote(package),
            caller.to_json(),
            ts,
        );
        self.event_bus.publish(&event);
    }

    pub fn handle_bridge_phone_rpc(
        &self,
        req: &PhoneRpcRequest,
        caller: &CallerIdentity,
        bridge_client_id: u64,
        bridge_fd: i32,
    ) -> Option<String> {
        if self.stop_requested.load(Ordering::Relaxed) {
            return Some(serialize_rpc_error("E_STOPPING", "daemon stopping", None));
        }
        let now_ms = monotonic_ms_now();
        let ts = epoch_seconds_now();

        if req.op == "ops.list" {
            let mut policy = self.phone_policy.lock().unwrap();
            if !policy.try_consume_telemetry(now_ms) {
                return Some(serialize_rpc_error(
                    "E_RATE_LIMITED",
                    "phone rpc rate limit exceeded",
                    None,
                ));
            }
            if !policy.enabled {
                return Some(serialize_rpc_error(
                    "E_DISABLED",
                    "phone control is disabled in pockd Controls",
                    None,
                ));
            }
            return Some(format!(
                "{{\"ok\":true,\"status\":\"approved\",\"data\":{}}}",
                serialize_ops_catalog(),
            ));
        }

        if req.op == "session.state" {
            let mut policy = self.phone_policy.lock().unwrap();
            if !policy.try_consume_telemetry(now_ms) {
                return Some(serialize_rpc_error(
                    "E_RATE_LIMITED",
                    "phone rpc rate limit exceeded",
                    None,
                ));
            }
            if !policy.enabled {
                return Some(
                    "{\"ok\":true,\"status\":\"approved\",\"data\":{\"enabled\":false,\"categories\":[],\"leases\":[]}}"
                        .to_string(),
                );
            }
            drop(policy);
            let audit_head = self.phone_audit.lock().unwrap().head_hash().to_string();
            let pending = self.pending_phone_rpcs.lock().unwrap().len();
            let state_json =
                self.phone_policy
                    .lock()
                    .unwrap()
                    .status_json(now_ms, pending, &audit_head);
            return Some(format!(
                "{{\"ok\":true,\"status\":\"approved\",\"data\":{state_json}}}"
            ));
        }

        let has_pending_approval = {
            let rpcs = self.pending_phone_rpcs.lock().unwrap();
            rpcs.values().any(|item| {
                !item.done
                    && !item.cancelled
                    && now_ms < item.expires_at_ms
                    && item.requires_approval
            })
        };
        if has_pending_approval
            && lookup_phone_op(&req.op).is_some_and(|spec| spec.category == PhoneCategory::Ui)
        {
            self.phone_audit.lock().unwrap().append(
                ts,
                "rpc_denied",
                &req.op,
                3,
                "denied",
                "E_APPROVAL_ACTIVE",
                caller.pid,
                &caller.comm,
                "",
                "",
                false,
                0,
            );
            return Some(serialize_rpc_error(
                "E_APPROVAL_ACTIVE",
                "ui automation is blocked while an approval request is pending",
                None,
            ));
        }

        let decision = {
            let mut policy = self.phone_policy.lock().unwrap();
            policy.evaluate_rpc(req, caller.uid, now_ms)
        };
        let decision = match decision {
            Ok(d) => d,
            Err(denial) => {
                let target_pkg = req
                    .params
                    .find("package")
                    .and_then(|v| v.as_str())
                    .or_else(|| req.params.find("expected_package").and_then(|v| v.as_str()))
                    .unwrap_or("");
                self.phone_audit.lock().unwrap().append(
                    ts,
                    "rpc_denied",
                    &req.op,
                    4,
                    "denied",
                    denial.code,
                    caller.pid,
                    &caller.comm,
                    target_pkg,
                    "",
                    false,
                    0,
                );
                if denial.circuit_breaker_tripped {
                    let cancelled = self.cancel_all_pending_phone_rpcs(
                        "E_CIRCUIT_BREAKER",
                        "circuit breaker tripped after repeated tier-4 denials",
                        true,
                    );
                    self.phone_audit.lock().unwrap().append(
                        ts,
                        "circuit_breaker",
                        &req.op,
                        4,
                        "revoked_all",
                        "E_CIRCUIT_BREAKER",
                        caller.pid,
                        &caller.comm,
                        target_pkg,
                        "",
                        false,
                        0,
                    );
                    self.publish_phone_circuit_breaker_event(target_pkg, caller);
                    self.publish_phone_kill_event(0, cancelled);
                }
                return Some(serialize_rpc_error(denial.code, &denial.message, None));
            }
        };

        if matches!(
            req.op.as_str(),
            "ui.tree" | "ui.screenshot" | "ui.tap" | "ui.swipe" | "ui.type" | "ui.back"
        ) {
            match self.probe_host_secure_window() {
                SecureWindowProbe::Clear => {}
                SecureWindowProbe::SecureVisible { window } => {
                    self.phone_policy.lock().unwrap().clear_ui_window();
                    self.phone_audit.lock().unwrap().append(
                        ts,
                        "rpc_denied",
                        &req.op,
                        decision.spec.tier as u8,
                        "denied",
                        "E_PROTECTED_WINDOW",
                        caller.pid,
                        &caller.comm,
                        &decision.target_package,
                        &decision.lease_id,
                        decision.taint.active,
                        0,
                    );
                    return Some(serialize_rpc_error(
                        "E_PROTECTED_WINDOW",
                        &format!("visible FLAG_SECURE window blocks ui automation ({window})"),
                        None,
                    ));
                }
                SecureWindowProbe::Unavailable(reason) => {
                    self.phone_policy.lock().unwrap().clear_ui_window();
                    self.phone_audit.lock().unwrap().append(
                        ts,
                        "rpc_denied",
                        &req.op,
                        decision.spec.tier as u8,
                        "denied",
                        "E_PROTECTED_WINDOW",
                        caller.pid,
                        &caller.comm,
                        &decision.target_package,
                        &decision.lease_id,
                        decision.taint.active,
                        0,
                    );
                    return Some(serialize_rpc_error(
                        "E_PROTECTED_WINDOW",
                        &format!("unable to verify FLAG_SECURE window state ({reason})"),
                        None,
                    ));
                }
            }
        }

        if self.event_bus.subscriber_count() == 0 {
            self.phone_audit.lock().unwrap().append(
                ts,
                "rpc_unavailable",
                &req.op,
                decision.spec.tier as u8,
                "unavailable",
                "E_APP_OFFLINE",
                caller.pid,
                &caller.comm,
                &decision.target_package,
                &decision.lease_id,
                decision.taint.active,
                0,
            );
            return Some(
                "{\"ok\":false,\"status\":\"unavailable\",\"code\":\"E_APP_OFFLINE\",\"error\":\"pockd Android app is not connected\"}"
                    .to_string(),
            );
        }

        let kill_epoch = self.phone_policy.lock().unwrap().kill_epoch;
        let approval_nonce = random_hex(16).unwrap_or_else(|_| format!("{:032x}", now_ms));
        let params_json = serialize_json_value(&req.params);
        let rpc_id = {
            let mut rpcs = self.pending_phone_rpcs.lock().unwrap();
            rpcs.retain(|_, item| !item.done && !item.cancelled && now_ms < item.expires_at_ms);
            if rpcs.len() >= MAX_PENDING_PHONE_RPCS {
                return Some(serialize_rpc_error(
                    "E_TOO_MANY_PENDING",
                    "too many pending phone rpc requests",
                    None,
                ));
            }
            let seq = self.next_phone_rpc_id.fetch_add(1, Ordering::Relaxed);
            let id = format!("rpc-{}-{seq}", self.boot_nonce);
            let state = PendingPhoneRpcState {
                id: id.clone(),
                op: req.op.clone(),
                tier: decision.spec.tier as u8,
                category: decision.spec.category.as_str().to_string(),
                params_json,
                caller: caller.clone(),
                lease_id: decision.lease_id.clone(),
                target_package: decision.target_package.clone(),
                allowed_packages: decision.allowed_packages.clone(),
                requires_approval: decision.requires_approval,
                requires_biometric: decision.requires_biometric,
                auto_reply: decision.auto_reply,
                location_precision: decision.location_precision.clone(),
                approval_nonce,
                taint: decision.taint.clone(),
                kill_epoch,
                created_at_ms: now_ms,
                expires_at_ms: now_ms + (req.timeout_sec as i64) * 1000,
                timeout_sec: req.timeout_sec,
                ts,
                untrusted_read: decision.spec.untrusted_read,
                done: false,
                cancelled: false,
                cancel_code: String::new(),
                cancel_error: String::new(),
                reply: None,
            };
            let event_json = state.to_event_json();
            rpcs.insert(id.clone(), state);
            drop(rpcs);
            self.event_bus.publish(&event_json);
            id
        };

        self.phone_audit.lock().unwrap().append(
            ts,
            "rpc_dispatched",
            &req.op,
            decision.spec.tier as u8,
            if decision.requires_approval {
                "pending_approval"
            } else {
                "dispatched"
            },
            "",
            caller.pid,
            &caller.comm,
            &decision.target_package,
            &decision.lease_id,
            decision.taint.active,
            0,
        );

        if !req.wait {
            return Some(format!(
                "{{\"ok\":true,\"status\":\"pending_approval\",\"id\":{},\"requires_approval\":{},\"expires_sec\":{}}}",
                json_quote(&rpc_id),
                json_bool(decision.requires_approval),
                req.timeout_sec,
            ));
        }

        self.phone_rpc_bridge_fds
            .lock()
            .unwrap()
            .insert(bridge_client_id, bridge_fd);
        let result = self.wait_for_phone_rpc(&rpc_id, req.timeout_sec, bridge_fd, true);
        self.phone_rpc_bridge_fds
            .lock()
            .unwrap()
            .remove(&bridge_client_id);
        result
    }

    pub fn handle_bridge_phone_rpc_poll(
        &self,
        req: &PhoneRpcPollRequest,
        bridge_client_id: u64,
        bridge_fd: i32,
    ) -> Option<String> {
        if self.stop_requested.load(Ordering::Relaxed) {
            return Some(serialize_rpc_error(
                "E_STOPPING",
                "daemon stopping",
                Some(&req.id),
            ));
        }
        if req.wait_sec == 0 {
            let now = monotonic_ms_now();
            let mut rpcs = self.pending_phone_rpcs.lock().unwrap();
            let Some(state) = rpcs.get(&req.id) else {
                return Some(serialize_rpc_error(
                    "E_UNKNOWN_TICKET",
                    "unknown or expired rpc id",
                    Some(&req.id),
                ));
            };
            if state.done {
                let reply = state.reply.clone().unwrap();
                rpcs.remove(&req.id);
                return Some(serialize_rpc_reply_to_bridge(&req.id, &reply));
            }
            if state.cancelled {
                let code = state.cancel_code.clone();
                let err = state.cancel_error.clone();
                rpcs.remove(&req.id);
                return Some(serialize_rpc_error(&code, &err, Some(&req.id)));
            }
            let remaining = ((state.expires_at_ms - now).max(0)) / 1000;
            if remaining <= 0 {
                rpcs.remove(&req.id);
                drop(rpcs);
                self.publish_phone_rpc_closed(&req.id, "timeout");
                return Some(serialize_rpc_error(
                    "E_TIMEOUT",
                    "timed out waiting for rpc reply",
                    Some(&req.id),
                ));
            }
            return Some(format!(
                "{{\"ok\":true,\"status\":\"pending_approval\",\"id\":{},\"requires_approval\":{},\"expires_sec\":{}}}",
                json_quote(&req.id),
                json_bool(state.requires_approval),
                remaining,
            ));
        }

        self.phone_rpc_bridge_fds
            .lock()
            .unwrap()
            .insert(bridge_client_id, bridge_fd);
        let result = self.wait_for_phone_rpc(&req.id, req.wait_sec, bridge_fd, false);
        self.phone_rpc_bridge_fds
            .lock()
            .unwrap()
            .remove(&bridge_client_id);
        result
    }

    fn wait_for_phone_rpc(
        &self,
        rpc_id: &str,
        wait_sec: i32,
        bridge_fd: i32,
        cancel_on_disconnect_or_timeout: bool,
    ) -> Option<String> {
        let wait_deadline = monotonic_ms_now() + (wait_sec as i64) * 1000;
        let mut guard = self.pending_phone_rpcs.lock().unwrap();
        loop {
            let now = monotonic_ms_now();
            if let Some(state) = guard.get(rpc_id) {
                if state.done {
                    let reply = state.reply.clone().unwrap();
                    guard.remove(rpc_id);
                    drop(guard);
                    return Some(serialize_rpc_reply_to_bridge(rpc_id, &reply));
                }
                if state.cancelled {
                    let code = state.cancel_code.clone();
                    let err = state.cancel_error.clone();
                    guard.remove(rpc_id);
                    drop(guard);
                    return Some(serialize_rpc_error(&code, &err, Some(rpc_id)));
                }
                if now >= state.expires_at_ms {
                    guard.remove(rpc_id);
                    drop(guard);
                    self.publish_phone_rpc_closed(rpc_id, "timeout");
                    return Some(serialize_rpc_error(
                        "E_TIMEOUT",
                        "timed out waiting for rpc reply",
                        Some(rpc_id),
                    ));
                }
            } else {
                drop(guard);
                return Some(serialize_rpc_error(
                    "E_UNKNOWN_TICKET",
                    "unknown or expired rpc id",
                    Some(rpc_id),
                ));
            }

            if self.stop_requested.load(Ordering::Relaxed) {
                guard.remove(rpc_id);
                drop(guard);
                self.publish_phone_rpc_closed(rpc_id, "cancelled");
                return Some(serialize_rpc_error(
                    "E_STOPPING",
                    "daemon stopping",
                    Some(rpc_id),
                ));
            }

            if is_socket_disconnected(bridge_fd) {
                if cancel_on_disconnect_or_timeout {
                    guard.remove(rpc_id);
                    drop(guard);
                    self.publish_phone_rpc_closed(rpc_id, "cancelled");
                } else {
                    drop(guard);
                }
                return None;
            }

            let rem_wait = wait_deadline - now;
            if rem_wait <= 0 {
                if cancel_on_disconnect_or_timeout {
                    guard.remove(rpc_id);
                    drop(guard);
                    self.publish_phone_rpc_closed(rpc_id, "timeout");
                    return Some(serialize_rpc_error(
                        "E_TIMEOUT",
                        "timed out waiting for rpc reply",
                        Some(rpc_id),
                    ));
                } else {
                    let state = guard.get(rpc_id).unwrap();
                    let remaining_sec = ((state.expires_at_ms - now).max(0)) / 1000;
                    let req_app = state.requires_approval;
                    drop(guard);
                    return Some(format!(
                        "{{\"ok\":true,\"status\":\"pending_approval\",\"id\":{},\"requires_approval\":{},\"expires_sec\":{}}}",
                        json_quote(rpc_id),
                        json_bool(req_app),
                        remaining_sec,
                    ));
                }
            }

            let step_ms = rem_wait.min(200) as u64;
            let (next_guard, _) = self
                .pending_phone_rpcs_cv
                .wait_timeout(guard, Duration::from_millis(step_ms))
                .unwrap();
            guard = next_guard;
        }
    }

    pub fn handle_bridge_rpc_reply_command(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> Result<(), String> {
        if !mutually_authenticated {
            return Err("mutual authentication required for bridge rpc reply".to_string());
        }
        let mut parsed = parse_bridge_rpc_reply(argument)?;
        let now_ms = monotonic_ms_now();
        let ts = epoch_seconds_now();
        let current_kill_epoch = self.phone_policy.lock().unwrap().kill_epoch;

        let (
            op,
            tier,
            caller,
            pkg,
            lease_id,
            untrusted_read,
            tainted,
            redaction_total,
            ui_blocked_by_host,
        ) = {
            let mut rpcs = self.pending_phone_rpcs.lock().unwrap();
            let Some(state) = rpcs.get_mut(&parsed.id) else {
                return Err("unknown or expired rpc id".to_string());
            };
            if state.done || state.cancelled || now_ms >= state.expires_at_ms {
                return Err("unknown or expired rpc id".to_string());
            }
            if state.kill_epoch != current_kill_epoch {
                state.cancelled = true;
                state.cancel_code = "E_KILLED".to_string();
                state.cancel_error = "phone control kill switch was activated".to_string();
                return Err("rpc invalidated by kill switch".to_string());
            }
            if parsed.status == "approved" && state.requires_biometric {
                let mut pinned = self.pinned_attestation_pubkey.lock().unwrap();
                let verified_pk = verify_biometric_attestation(
                    parsed.attestation.as_ref(),
                    &state.id,
                    &state.op,
                    &state.approval_nonce,
                    pinned.as_deref(),
                )?;
                if pinned.is_none() {
                    save_pinned_attestation_pubkey(&self.config.state_dir, &verified_pk);
                    *pinned = Some(verified_pk);
                }
            }
            let mut ui_blocked_by_host = false;
            if parsed.status == "approved" && (state.op == "ui.tree" || state.op == "ui.screenshot")
            {
                let app_reported_secure = parsed
                    .data
                    .find("secure")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let host_probe = self.probe_host_secure_window();
                if app_reported_secure || !matches!(host_probe, SecureWindowProbe::Clear) {
                    ui_blocked_by_host = true;
                    let reason = match host_probe {
                        SecureWindowProbe::SecureVisible { window } => {
                            format!("visible FLAG_SECURE window detected ({window})")
                        }
                        SecureWindowProbe::Unavailable(err) => {
                            format!("unable to verify FLAG_SECURE state ({err})")
                        }
                        SecureWindowProbe::Clear => {
                            "active window is marked FLAG_SECURE".to_string()
                        }
                    };
                    let win_pkg = parsed
                        .data
                        .find("package")
                        .and_then(JsonValue::as_str)
                        .unwrap_or(&state.target_package)
                        .to_string();
                    let win_gen = parsed
                        .data
                        .find("window_generation")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0);
                    let mut policy = self.phone_policy.lock().unwrap();
                    if win_gen > 0 && !win_pkg.is_empty() {
                        policy.record_ui_window(&win_pkg, win_gen, true, now_ms);
                    } else {
                        policy.clear_ui_window();
                    }
                    parsed.status = "denied".to_string();
                    parsed.code = "E_PROTECTED_WINDOW".to_string();
                    parsed.error = reason;
                    parsed.data = JsonValue::Object(Vec::new());
                } else if let JsonValue::Object(ref mut members) = parsed.data {
                    members.retain(|(k, _)| k != "secure");
                    members.push(("secure".to_string(), JsonValue::Bool(false)));
                }
            }
            let mut redaction_total = 0u32;
            if parsed.status == "approved" && state.untrusted_read {
                let (mut scrubbed, counts) = scrub_json_value(&parsed.data);
                redaction_total = counts.values().copied().sum();
                if let JsonValue::Object(ref mut members) = scrubbed {
                    if !members.iter().any(|(k, _)| k == "untrusted_source") {
                        members.push(("untrusted_source".to_string(), JsonValue::Bool(true)));
                    }
                    if !counts.is_empty() {
                        let red_obj: Vec<(String, JsonValue)> = counts
                            .into_iter()
                            .map(|(k, v)| (k, JsonValue::Number(v as f64)))
                            .collect();
                        members.retain(|(k, _)| k != "redactions");
                        members.push(("redactions".to_string(), JsonValue::Object(red_obj)));
                    }
                }
                parsed.data = scrubbed;
            }
            let info = (
                state.op.clone(),
                state.tier,
                state.caller.clone(),
                state.target_package.clone(),
                state.lease_id.clone(),
                state.untrusted_read,
                state.taint.active,
                redaction_total,
                ui_blocked_by_host,
            );
            state.done = true;
            state.reply = Some(parsed.clone());
            info
        };

        if parsed.status == "approved" && untrusted_read {
            let (taint_pkg, taint_conv) = resolve_taint_source(&op, &pkg, &parsed.data);
            let mut policy = self.phone_policy.lock().unwrap();
            policy.arm_taint(caller.uid, &taint_pkg, &taint_conv, &op, now_ms);
            if op == "ui.tree" || op == "ui.screenshot" {
                let win_pkg = parsed
                    .data
                    .find("package")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(&pkg);
                let win_gen = parsed
                    .data
                    .find("window_generation")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                let win_sec = parsed
                    .data
                    .find("secure")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(true);
                policy.record_ui_window(win_pkg, win_gen, win_sec, now_ms);
            }
        } else if !ui_blocked_by_host
            && (op == "ui.tree" || op == "ui.screenshot")
            && matches!(
                parsed.code.as_str(),
                "E_PROTECTED_WINDOW"
                    | "E_DEVICE_LOCKED"
                    | "E_TIER4_FORBIDDEN"
                    | "E_APPROVAL_ACTIVE"
            )
        {
            self.phone_policy.lock().unwrap().clear_ui_window();
        }

        self.phone_audit.lock().unwrap().append(
            ts,
            "rpc_reply",
            &op,
            tier,
            &parsed.status,
            &parsed.code,
            caller.pid,
            &caller.comm,
            &pkg,
            &lease_id,
            tainted,
            redaction_total,
        );

        self.pending_phone_rpcs_cv.notify_all();
        self.publish_phone_rpc_closed(&parsed.id, &parsed.status);
        Ok(())
    }

    pub fn handle_pending_requests_command(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> String {
        if !mutually_authenticated {
            return "ERR mutual authentication required for pending requests\n".to_string();
        }
        if !argument.is_empty() {
            return "ERR PENDING_REQUESTS takes no argument\n".to_string();
        }
        let now = monotonic_ms_now();
        let mut items = Vec::new();
        {
            let rpcs = self.pending_phone_rpcs.lock().unwrap();
            for state in rpcs.values() {
                if !state.done && !state.cancelled && now < state.expires_at_ms {
                    items.push(state.to_pending_summary_json());
                }
            }
        }
        format!("OK {{\"requests\":[{}]}}\n", items.join(","))
    }

    pub fn handle_phone_stage_write_command(
        &self,
        fd: i32,
        reader: &mut LineReader,
        argument: &str,
        mutually_authenticated: bool,
    ) -> bool {
        if !mutually_authenticated {
            reject_and_drain(
                fd,
                "ERR mutual authentication required for phone stage write\n",
                UPDATE_REJECT_DRAIN_BYTES,
                UPDATE_REJECT_DRAIN_MS,
                true,
            );
            return false;
        }
        let req = match parse_phone_stage_write(argument) {
            Ok(r) => r,
            Err(e) => {
                reject_and_drain(
                    fd,
                    &format!("ERR {}\n", sanitize_message(&e)),
                    UPDATE_REJECT_DRAIN_BYTES,
                    UPDATE_REJECT_DRAIN_MS,
                    true,
                );
                return false;
            }
        };
        let allowed = self
            .rate_limiters
            .lock()
            .unwrap()
            .phone_stage_write
            .try_consume(monotonic_ms_now());
        if !allowed {
            reject_and_drain(
                fd,
                "ERR phone stage rate limit exceeded\n",
                UPDATE_REJECT_DRAIN_BYTES,
                UPDATE_REJECT_DRAIN_MS,
                true,
            );
            return false;
        }
        let can_write = {
            let mut rt = self.runtime.lock().unwrap();
            !rt.config().context_home_path.is_empty()
                || (!rt.config().host_pty_mode && rt.running())
        };
        if !can_write {
            reject_and_drain(
                fd,
                "ERR container is not running\n",
                UPDATE_REJECT_DRAIN_BYTES,
                UPDATE_REJECT_DRAIN_MS,
                true,
            );
            return false;
        }

        let mut prefill = reader.take_remainder();
        let body = match read_exact_with_timeout(
            fd,
            &mut prefill,
            req.size,
            HANDOFF_BODY_READ_TIMEOUT_MS,
            &self.stop_requested,
        ) {
            ExactReadResult::Ok(b) => b,
            ExactReadResult::Timeout | ExactReadResult::Closed => {
                let _ = write_all_socket(
                    fd,
                    b"ERR cannot read the phone stage body from the client\n",
                );
                return false;
            }
        };
        if !reader.restore_remainder(prefill) {
            let _ = write_all_socket(
                fd,
                b"ERR pipelined command exceeds the control line limit\n",
            );
            return false;
        }

        let (write_res, guest_path) = {
            let mut rt = self.runtime.lock().unwrap();
            let still_ready = !rt.config().context_home_path.is_empty()
                || (!rt.config().host_pty_mode && rt.running());
            if !still_ready {
                (
                    Err("container is not running".to_string()),
                    rt.phone_stage_file_path(&req.file_name),
                )
            } else {
                (
                    rt.write_phone_stage_file(&req.file_name, &body),
                    rt.phone_stage_file_path(&req.file_name),
                )
            }
        };
        match write_res {
            Ok(()) => {
                let resp = format!(
                    "OK {{\"path\":{},\"bytes\":{}}}\n",
                    json_quote(&guest_path),
                    body.len()
                );
                write_all_socket(fd, resp.as_bytes())
            }
            Err(e) => {
                let resp = format!("ERR {}\n", sanitize_message(&e));
                write_all_socket(fd, resp.as_bytes())
            }
        }
    }

    pub fn handle_phone_control_command(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> String {
        if !mutually_authenticated {
            return "ERR mutual authentication required for phone control\n".to_string();
        }
        let cmd = match parse_phone_control_command(argument) {
            Ok(c) => c,
            Err(e) => return format!("ERR {}\n", sanitize_message(&e)),
        };
        let now_ms = monotonic_ms_now();
        let ts = epoch_seconds_now();

        match cmd {
            PhoneControlCommand::Status => {
                let audit_head = self.phone_audit.lock().unwrap().head_hash().to_string();
                let pending = self
                    .pending_phone_rpcs
                    .lock()
                    .unwrap()
                    .values()
                    .filter(|r| !r.done && !r.cancelled && now_ms < r.expires_at_ms)
                    .count();
                let json =
                    self.phone_policy
                        .lock()
                        .unwrap()
                        .status_json(now_ms, pending, &audit_head);
                format!("OK {json}\n")
            }
            PhoneControlCommand::Enable {
                enabled,
                categories,
            } => {
                let _killed = self
                    .phone_policy
                    .lock()
                    .unwrap()
                    .set_enabled(enabled, categories);
                if !enabled {
                    let cancelled = self.cancel_all_pending_phone_rpcs(
                        "E_KILLED",
                        "phone control disabled by owner",
                        true,
                    );
                    self.publish_phone_kill_event(0, cancelled);
                }
                self.phone_audit.lock().unwrap().append(
                    ts,
                    if enabled {
                        "control_enabled"
                    } else {
                        "control_disabled"
                    },
                    "",
                    0,
                    if enabled { "enabled" } else { "disabled" },
                    "",
                    0,
                    "app",
                    "",
                    "",
                    false,
                    0,
                );
                let audit_head = self.phone_audit.lock().unwrap().head_hash().to_string();
                let pending = self
                    .pending_phone_rpcs
                    .lock()
                    .unwrap()
                    .values()
                    .filter(|r| !r.done && !r.cancelled && now_ms < r.expires_at_ms)
                    .count();
                let json =
                    self.phone_policy
                        .lock()
                        .unwrap()
                        .status_json(now_ms, pending, &audit_head);
                format!("OK {json}\n")
            }
            PhoneControlCommand::LeaseGrant(req) => {
                let res = self.phone_policy.lock().unwrap().grant_lease(req, now_ms);
                match res {
                    Ok(lease) => {
                        let pkg_summary =
                            lease.packages.iter().cloned().collect::<Vec<_>>().join(",");
                        self.phone_audit.lock().unwrap().append(
                            ts,
                            "lease_granted",
                            "",
                            1,
                            "granted",
                            "",
                            0,
                            "app",
                            &pkg_summary,
                            &lease.id,
                            false,
                            0,
                        );
                        format!("OK {}\n", lease.to_json(now_ms))
                    }
                    Err(e) => format!("ERR {}\n", sanitize_message(&e)),
                }
            }
            PhoneControlCommand::LeaseRevoke { id, all } => {
                let revoked = self
                    .phone_policy
                    .lock()
                    .unwrap()
                    .revoke_lease(id.as_deref(), all);
                let cancelled = if all {
                    self.cancel_all_pending_phone_rpcs(
                        "E_LEASE_REVOKED",
                        "all phone leases revoked by owner",
                        false,
                    )
                } else if let Some(ref target) = id {
                    self.cancel_pending_rpcs_for_lease(target)
                } else {
                    0
                };
                self.phone_audit.lock().unwrap().append(
                    ts,
                    "lease_revoked",
                    "",
                    0,
                    "revoked",
                    "",
                    0,
                    "app",
                    "",
                    id.as_deref().unwrap_or("all"),
                    false,
                    0,
                );
                format!(
                    "OK {{\"revoked\":{},\"cancelled_rpcs\":{}}}\n",
                    revoked, cancelled
                )
            }
            PhoneControlCommand::Kill => {
                let revoked = self.phone_policy.lock().unwrap().trigger_kill();
                let cancelled = self.cancel_all_pending_phone_rpcs(
                    "E_KILLED",
                    "phone control kill switch activated",
                    true,
                );
                self.phone_audit.lock().unwrap().append(
                    ts,
                    "kill_switch",
                    "",
                    0,
                    "killed",
                    "E_KILLED",
                    0,
                    "app",
                    "",
                    "all",
                    false,
                    0,
                );
                self.publish_phone_kill_event(revoked, cancelled);
                format!(
                    "OK {{\"revoked_leases\":{},\"cancelled_rpcs\":{}}}\n",
                    revoked, cancelled
                )
            }
            PhoneControlCommand::ScreenLock => {
                let revoked = self.phone_policy.lock().unwrap().on_screen_lock();
                let cancelled = self.cancel_pending_rpcs_for_category("ui", "E_DEVICE_LOCKED");
                if revoked > 0 || cancelled > 0 {
                    self.phone_audit.lock().unwrap().append(
                        ts,
                        "screen_lock",
                        "",
                        0,
                        "revoked",
                        "E_DEVICE_LOCKED",
                        0,
                        "app",
                        "",
                        "",
                        false,
                        0,
                    );
                }
                format!(
                    "OK {{\"revoked_leases\":{},\"cancelled_rpcs\":{}}}\n",
                    revoked, cancelled
                )
            }
            PhoneControlCommand::ApprovalState { active } => {
                self.phone_policy.lock().unwrap().approval_ui_active = active;
                format!("OK {{\"approval_ui_active\":{}}}\n", json_bool(active))
            }
            PhoneControlCommand::AuditTail { limit } => {
                let audit = self.phone_audit.lock().unwrap();
                let records = audit.tail(limit);
                let valid = audit.chain_valid();
                let head = audit.head_hash().to_string();
                drop(audit);
                let mut arr = String::from("[");
                for (idx, rec) in records.iter().enumerate() {
                    if idx > 0 {
                        arr.push(',');
                    }
                    arr.push_str(&rec.to_json());
                }
                arr.push(']');
                format!(
                    "OK {{\"chain_valid\":{},\"head_hash\":{},\"entries\":{}}}\n",
                    json_bool(valid),
                    json_quote(&head),
                    arr,
                )
            }
            PhoneControlCommand::ResetAttestationKey => {
                *self.pinned_attestation_pubkey.lock().unwrap() = None;
                clear_pinned_attestation_pubkey(&self.config.state_dir);
                self.phone_audit.lock().unwrap().append(
                    ts,
                    "attestation_key_reset",
                    "",
                    0,
                    "reset",
                    "",
                    0,
                    "app",
                    "",
                    "",
                    false,
                    0,
                );
                "OK {\"attestation_key_pinned\":false}\n".to_string()
            }
        }
    }

    pub fn cancel_all_pending_phone_rpcs(
        &self,
        code: &str,
        reason: &str,
        disconnect_bridge_clients: bool,
    ) -> usize {
        let ids: Vec<String> = {
            let mut rpcs = self.pending_phone_rpcs.lock().unwrap();
            let mut list = Vec::new();
            for (id, state) in rpcs.iter_mut() {
                if !state.done && !state.cancelled {
                    state.cancelled = true;
                    state.cancel_code = code.to_string();
                    state.cancel_error = reason.to_string();
                    list.push(id.clone());
                }
            }
            list
        };
        self.pending_phone_rpcs_cv.notify_all();
        if disconnect_bridge_clients {
            let fds: Vec<i32> = self
                .phone_rpc_bridge_fds
                .lock()
                .unwrap()
                .values()
                .copied()
                .collect();
            for fd in fds {
                unsafe { libc::shutdown(fd, libc::SHUT_RDWR) };
            }
        }
        for id in &ids {
            self.publish_phone_rpc_closed(id, "cancelled");
        }
        ids.len()
    }

    fn cancel_pending_rpcs_for_lease(&self, lease_id: &str) -> usize {
        let ids: Vec<String> = {
            let mut rpcs = self.pending_phone_rpcs.lock().unwrap();
            let mut list = Vec::new();
            for (id, state) in rpcs.iter_mut() {
                if !state.done && !state.cancelled && state.lease_id == lease_id {
                    state.cancelled = true;
                    state.cancel_code = "E_LEASE_REVOKED".to_string();
                    state.cancel_error = "phone lease revoked by owner".to_string();
                    list.push(id.clone());
                }
            }
            list
        };
        self.pending_phone_rpcs_cv.notify_all();
        for id in &ids {
            self.publish_phone_rpc_closed(id, "cancelled");
        }
        ids.len()
    }

    fn cancel_pending_rpcs_for_category(&self, category: &str, code: &str) -> usize {
        let ids: Vec<String> = {
            let mut rpcs = self.pending_phone_rpcs.lock().unwrap();
            let mut list = Vec::new();
            for (id, state) in rpcs.iter_mut() {
                if !state.done && !state.cancelled && state.category == category {
                    state.cancelled = true;
                    state.cancel_code = code.to_string();
                    state.cancel_error = "cancelled due to device state change".to_string();
                    list.push(id.clone());
                }
            }
            list
        };
        self.pending_phone_rpcs_cv.notify_all();
        for id in &ids {
            self.publish_phone_rpc_closed(id, "cancelled");
        }
        ids.len()
    }
}

fn resolve_taint_source(op: &str, requested_pkg: &str, data: &JsonValue) -> (String, String) {
    let mut pkgs = std::collections::BTreeSet::new();
    let mut convs = std::collections::BTreeSet::new();
    if !requested_pkg.is_empty() {
        pkgs.insert(requested_pkg.to_string());
    }
    if let Some(pkg) = data.find("package").and_then(JsonValue::as_str) {
        if !pkg.is_empty() {
            pkgs.insert(pkg.to_string());
        }
    }
    if let Some(conv) = data.find("conversation_id").and_then(JsonValue::as_str) {
        if !conv.is_empty() {
            convs.insert(conv.to_string());
        }
    }
    for array_key in ["threads", "notifications", "messages"] {
        if let Some(items) = data.find(array_key).and_then(JsonValue::as_array) {
            for item in items {
                if let Some(pkg) = item.find("package").and_then(JsonValue::as_str) {
                    if !pkg.is_empty() {
                        pkgs.insert(pkg.to_string());
                    }
                }
                if let Some(conv) = item.find("conversation_id").and_then(JsonValue::as_str) {
                    if !conv.is_empty() {
                        convs.insert(conv.to_string());
                    }
                }
            }
        }
    }
    let taint_pkg = match pkgs.len() {
        0 => "android.external".to_string(),
        1 => pkgs.into_iter().next().unwrap(),
        _ => "*".to_string(),
    };
    let taint_conv = if op == "chat.read" {
        match convs.len() {
            1 => convs.into_iter().next().unwrap(),
            _ => "*".to_string(),
        }
    } else if op == "chat.list" || op == "notify.list" {
        "*".to_string()
    } else {
        String::new()
    };
    (taint_pkg, taint_conv)
}
