// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use pockd_crypto::token_auth::{
    build_proof, verify_hmac_proof, CLIENT_PROOF_LABEL, SERVER_PROOF_LABEL,
};
use pockd_daemon::event_bus::{EventBus, MAX_EVENT_QUEUE};
use pockd_protocol::protocol::{
    decode_frame, encode_data_frame, encode_heartbeat_frame, encode_resize_frame,
    parse_exit_payload, Frame, FrameDecodeStatus, FrameType,
};

static WORK_SEQ: AtomicU64 = AtomicU64::new(1);

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn unique_dir(tag: &str) -> PathBuf {
    let n = WORK_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("pockd-it-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn daemon_binary() -> PathBuf {
    if let Ok(p) = std::env::var("POCKD_TEST_DAEMON_BINARY") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_pockd"))
}

struct LiveDaemon {
    child: Child,
    port: u16,
    work_dir: PathBuf,
    bridge_sock: PathBuf,
    resolv_path: PathBuf,
    context_home: PathBuf,
}

impl LiveDaemon {
    fn start(tag: &str, extra_args: &[&str]) -> Self {
        Self::start_with_env(tag, extra_args, &[])
    }

    fn start_with_env(tag: &str, extra_args: &[&str], extra_env: &[(&str, &str)]) -> Self {
        let work_dir = unique_dir(tag);
        let token_file = work_dir.join("pockd.token");
        fs::write(&token_file, format!("{TEST_TOKEN}\n")).unwrap();
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();

        let state_dir = work_dir.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let port_file = work_dir.join("pockd.port");
        let bridge_sock = state_dir.join("run/bridge.sock");
        let resolv_path = work_dir.join("resolv.conf");
        let context_home = work_dir.join("home");

        let mut cmd = Command::new(daemon_binary());
        cmd.args([
            "--host-pty",
            "--host-shell",
            "/bin/sh",
            "--tcp",
            "0",
            "--token-file",
            token_file.to_str().unwrap(),
            "--port-file",
            port_file.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--bridge-socket",
            bridge_sock.to_str().unwrap(),
            "--resolv-path",
            resolv_path.to_str().unwrap(),
            "--context-home",
            context_home.to_str().unwrap(),
            "--dns",
            "9.9.9.9",
            "--distro",
            "debian",
        ]);
        cmd.args(extra_args);
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let child = cmd.spawn().expect("spawn pockd");

        let deadline = Instant::now() + Duration::from_secs(5);
        let port = loop {
            if let Ok(raw) = fs::read_to_string(&port_file) {
                if let Ok(p) = raw.trim().parse::<u16>() {
                    if p > 0 {
                        break p;
                    }
                }
            }
            assert!(Instant::now() < deadline, "daemon did not write port file");
            std::thread::sleep(Duration::from_millis(20));
        };

        Self {
            child,
            port,
            work_dir,
            bridge_sock,
            resolv_path,
            context_home,
        }
    }

    fn connect(&self) -> TcpStream {
        let s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    }

    fn connect_mutual(&self) -> (TcpStream, BufReader<TcpStream>) {
        let mut s = self.connect();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let client_nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        writeln!(s, "AUTH_CHALLENGE {client_nonce}").unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "unexpected challenge line: {line}");
        assert_eq!(parts[0], "CHALLENGE");
        let server_nonce = parts[1];
        let server_proof = parts[2];
        assert!(verify_hmac_proof(
            TEST_TOKEN,
            SERVER_PROOF_LABEL,
            client_nonce,
            server_nonce,
            server_proof
        ));
        let client_proof = build_proof(TEST_TOKEN, CLIENT_PROOF_LABEL, client_nonce, server_nonce);
        writeln!(s, "AUTH_PROOF {client_proof}").unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "OK");
        (s, reader)
    }
}

impl Drop for LiveDaemon {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
        }
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

fn send_cmd(s: &mut TcpStream, r: &mut BufReader<TcpStream>, cmd: &str) -> String {
    writeln!(s, "{cmd}").unwrap();
    next_line(r)
}

fn next_line<R: BufRead>(r: &mut R) -> String {
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    line.trim_end_matches(['\r', '\n']).to_string()
}

#[test]
fn event_bus_backpressure_drops_oldest() {
    let bus = EventBus::new();
    let sub = bus.subscribe().unwrap();
    for i in 0..(MAX_EVENT_QUEUE + 10) {
        bus.publish(&format!("{{\"i\":{i}}}"));
    }
    assert_eq!(sub.dropped(), 10);
    let items = sub.pop_all();
    assert_eq!(items.len(), MAX_EVENT_QUEUE);
    assert_eq!(items.first().map(String::as_str), Some("{\"i\":10}"));
    bus.unsubscribe(sub.id());
}

#[test]
fn live_control_mutual_auth_dns_context_and_handoff() {
    let d = LiveDaemon::start("ctrl", &[]);

    {
        let mut bad = d.connect();
        let mut r = BufReader::new(bad.try_clone().unwrap());
        assert_eq!(send_cmd(&mut bad, &mut r, "STATUS"), "ERR unauthorized");
    }

    let (mut s, mut r) = d.connect_mutual();
    assert_eq!(send_cmd(&mut s, &mut r, "PING"), "PONG");
    let st = send_cmd(&mut s, &mut r, "STATUS");
    assert!(st.starts_with("OK {\"state\":\"host-pty\""));
    assert_eq!(send_cmd(&mut s, &mut r, "SYNC_DNS"), "OK");
    assert!(fs::read_to_string(&d.resolv_path)
        .unwrap()
        .contains("nameserver 9.9.9.9"));
    assert_eq!(
        send_cmd(&mut s, &mut r, "SYNC_DNS not-an-ip"),
        "ERR invalid dns server"
    );

    assert_eq!(
        send_cmd(&mut s, &mut r, "SYNC_CONTEXT {\"content\":\"hello rust\"}"),
        "OK"
    );
    assert!(fs::read_to_string(d.context_home.join("AGENTS.md"))
        .unwrap()
        .contains("hello rust"));

    assert_eq!(
        send_cmd(&mut s, &mut r, "PROBE_KITS"),
        "ERR kits are not available in host-pty mode"
    );
    assert_eq!(
        send_cmd(&mut s, &mut r, "KEEP_AWAKE on"),
        "OK {\"keep_awake\":true}"
    );
    assert_eq!(
        send_cmd(&mut s, &mut r, "SET_SUDO off"),
        "OK {\"allow_sudo\":false,\"active_allow_sudo\":false,\"restart_required\":false}"
    );
    assert_eq!(
        send_cmd(&mut s, &mut r, "UNKNOWN_CMD"),
        "ERR unknown command"
    );

    let brief_body = b"{\"brief\":1}";
    writeln!(
        s,
        "HANDOFF_WRITE 0123456789abcdef brief {}",
        brief_body.len()
    )
    .unwrap();
    s.write_all(brief_body).unwrap();
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert!(
        line.starts_with("OK {\"path\":\"/home/pockd/.cache/pockd/handoff/0123456789abcdef.json\"")
    );
    assert_eq!(
        fs::read(
            d.context_home
                .join(".cache/pockd/handoff/0123456789abcdef.json")
        )
        .unwrap(),
        brief_body
    );

    {
        let mut legacy = d.connect();
        let mut lr = BufReader::new(legacy.try_clone().unwrap());
        assert_eq!(
            send_cmd(&mut legacy, &mut lr, &format!("AUTH {TEST_TOKEN}")),
            "OK"
        );
        assert_eq!(
            send_cmd(
                &mut legacy,
                &mut lr,
                "HANDOFF_WRITE 0123456789abcdef brief 2"
            ),
            "ERR mutual authentication required for handoff write"
        );
    }
}

#[test]
fn live_attach_pty_pipelined_data_resize_and_exit() {
    let d = LiveDaemon::start("pty", &[]);
    let (mut s, mut r) = d.connect_mutual();
    let mut req = Vec::new();
    req.extend_from_slice(b"ATTACH work 100 35\n");
    req.extend_from_slice(&encode_resize_frame(111, 33));
    req.extend_from_slice(&encode_heartbeat_frame());
    req.extend_from_slice(&encode_data_frame(b"echo POCKD_RUST_OK; exit 7\n"));
    s.write_all(&req).unwrap();

    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "OK");

    let mut raw = r.into_inner();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut collected = Vec::new();
    let mut saw_hb = false;
    let mut exit_code = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && exit_code.is_none() {
        let n = raw.read(&mut tmp).unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        let mut frame = Frame::default();
        while decode_frame(&mut buf, &mut frame) == FrameDecodeStatus::Ok {
            match frame.frame_type {
                FrameType::Data => collected.extend_from_slice(&frame.payload),
                FrameType::Heartbeat => saw_hb = true,
                FrameType::Exit => exit_code = parse_exit_payload(&frame.payload),
                _ => {}
            }
        }
    }
    let text = String::from_utf8_lossy(&collected);
    assert!(text.contains("POCKD_RUST_OK"), "pty output: {text}");
    assert!(saw_hb);
    assert_eq!(exit_code, Some(7));
}

#[test]
fn live_bridge_subscribe_ask_reply_and_focus_throttle() {
    let d = LiveDaemon::start("bridge", &[]);
    let (mut sub_s, mut sub_r) = d.connect_mutual();
    assert_eq!(send_cmd(&mut sub_s, &mut sub_r, "SUBSCRIBE"), "OK");

    let mut bridge = UnixStream::connect(&d.bridge_sock).unwrap();
    bridge
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut bridge_r = BufReader::new(bridge.try_clone().unwrap());

    writeln!(
        bridge,
        "{{\"cmd\":\"open_url\",\"url\":\"http://127.0.0.1:8080/\"}}"
    )
    .unwrap();
    let mut b_line = String::new();
    bridge_r.read_line(&mut b_line).unwrap();
    assert!(b_line.contains("\"ok\":true"));

    let mut ev_line = String::new();
    sub_r.read_line(&mut ev_line).unwrap();
    assert!(ev_line.contains("\"event\":\"open_url\""));

    writeln!(bridge, "{{\"cmd\":\"focus_app\"}}").unwrap();
    b_line.clear();
    bridge_r.read_line(&mut b_line).unwrap();
    assert!(b_line.contains("\"ok\":true"));
    ev_line.clear();
    sub_r.read_line(&mut ev_line).unwrap();
    assert!(ev_line.contains("\"event\":\"focus_app\""));

    writeln!(bridge, "{{\"cmd\":\"focus_app\"}}").unwrap();
    b_line.clear();
    bridge_r.read_line(&mut b_line).unwrap();
    assert!(b_line.contains("\"throttled\":true"));

    let bridge_sock = d.bridge_sock.clone();
    let ask_thread = std::thread::spawn(move || {
        let mut bs = UnixStream::connect(&bridge_sock).unwrap();
        bs.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut br = BufReader::new(bs.try_clone().unwrap());
        writeln!(
            bs,
            "{{\"cmd\":\"ask\",\"title\":\"Theme\",\"choices\":[\"Dark\",\"Light\"],\"timeout_sec\":5}}"
        )
        .unwrap();
        let mut resp = String::new();
        br.read_line(&mut resp).unwrap();
        resp
    });

    ev_line.clear();
    sub_r.read_line(&mut ev_line).unwrap();
    assert!(ev_line.contains("\"event\":\"ask\""));
    let parsed = pockd_protocol::json::parse_json(ev_line.trim()).unwrap();
    let ask_id = parsed
        .find("id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    let (mut ctrl_s, mut ctrl_r) = d.connect_mutual();
    let reply_cmd = format!("BRIDGE_REPLY {{\"id\":\"{ask_id}\",\"reply\":\"Dark\"}}");
    assert_eq!(send_cmd(&mut ctrl_s, &mut ctrl_r, &reply_cmd), "OK");
    assert_eq!(
        send_cmd(&mut ctrl_s, &mut ctrl_r, &reply_cmd),
        "ERR unknown or expired ask id"
    );

    let ask_resp = ask_thread.join().unwrap();
    assert!(ask_resp.contains("\"reply\":\"Dark\""));
}

#[test]
fn live_self_update_signed_in_place_restart() {
    let candidate_env = std::env::var("POCKD_TEST_UPDATE_BINARY").ok();
    let sign_tool_env = std::env::var("POCKD_TEST_SIGN_TOOL").ok();
    let (Some(candidate_path), Some(sign_tool)) = (candidate_env, sign_tool_env) else {
        return;
    };
    if !Path::new(&candidate_path).is_file() || !Path::new(&sign_tool).is_file() {
        return;
    }

    let work = unique_dir("selfupdate");
    let state_dir = work.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let live_bin = state_dir.join("pockd-live");
    fs::copy(daemon_binary(), &live_bin).unwrap();
    fs::set_permissions(&live_bin, fs::Permissions::from_mode(0o700)).unwrap();

    let priv_pem = work.join("update.pem");
    assert!(Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "ED25519",
            "-out",
            priv_pem.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());
    let pub_out = Command::new("python3")
        .args([
            &sign_tool,
            "pubkey-hex",
            "--key",
            priv_pem.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(pub_out.status.success());
    let pub_hex = String::from_utf8(pub_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    let pub_file = work.join("update.pub");
    fs::write(&pub_file, format!("{pub_hex}\n")).unwrap();

    let sig_file = work.join("candidate.sig");
    assert!(Command::new("python3")
        .args([
            &sign_tool,
            "sign",
            "--key",
            priv_pem.to_str().unwrap(),
            "--binary",
            &candidate_path,
            "--version",
            "9.9.9",
            "--arch",
            "host",
            "--output",
            sig_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let token_file = work.join("pockd.token");
    fs::write(&token_file, format!("{TEST_TOKEN}\n")).unwrap();
    fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();
    let port_file = work.join("pockd.port");

    let mut child = Command::new(&live_bin)
        .args([
            "--host-pty",
            "--host-shell",
            "/bin/sh",
            "--tcp",
            "0",
            "--token-file",
            token_file.to_str().unwrap(),
            "--port-file",
            port_file.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--update-pubkey-file",
            pub_file.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let original_pid = child.id();

    let wait_port = |pf: &Path| -> u16 {
        let dl = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(raw) = fs::read_to_string(pf) {
                if let Ok(p) = raw.trim().parse::<u16>() {
                    if p > 0 {
                        return p;
                    }
                }
            }
            assert!(Instant::now() < dl, "timed out waiting for port file");
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let port1 = wait_port(&port_file);
    let mut s = TcpStream::connect(("127.0.0.1", port1)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut r = BufReader::new(s.try_clone().unwrap());
    let nonce = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    writeln!(s, "AUTH_CHALLENGE {nonce}").unwrap();
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let parts: Vec<&str> = line.split_whitespace().collect();
    let proof = build_proof(TEST_TOKEN, CLIENT_PROOF_LABEL, nonce, parts[1]);
    writeln!(s, "AUTH_PROOF {proof}").unwrap();
    line.clear();
    r.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "OK");

    assert_eq!(
        send_cmd(&mut s, &mut r, "SET_SUDO off"),
        "OK {\"allow_sudo\":false,\"active_allow_sudo\":false,\"restart_required\":false}"
    );

    let st1 = send_cmd(&mut s, &mut r, "STATUS");
    assert!(st1.contains("\"self_update_supported\":true"), "st1: {st1}");

    let sig_bytes = fs::read(&sig_file).unwrap();
    let bin_bytes = fs::read(&candidate_path).unwrap();
    let _ = fs::remove_file(&port_file);

    writeln!(s, "SELF_UPDATE {} {}", bin_bytes.len(), sig_bytes.len()).unwrap();
    s.write_all(&sig_bytes).unwrap();
    s.write_all(&bin_bytes).unwrap();
    line.clear();
    r.read_line(&mut line).unwrap();
    assert_eq!(
        line.trim(),
        "OK {\"version\":\"9.9.9\",\"restarting\":true}"
    );
    drop(r);
    drop(s);

    let port2 = wait_port(&port_file);
    let mut s2 = TcpStream::connect(("127.0.0.1", port2)).unwrap();
    s2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut r2 = BufReader::new(s2.try_clone().unwrap());
    assert_eq!(
        send_cmd(&mut s2, &mut r2, &format!("AUTH {TEST_TOKEN}")),
        "OK"
    );
    let st2 = send_cmd(&mut s2, &mut r2, "STATUS");
    assert!(st2.contains("\"version\":\"9.9.9\""), "st2: {st2}");
    assert!(
        st2.contains("\"allow_sudo\":false"),
        "sudo lost across update: {st2}"
    );
    assert!(
        st2.contains(&format!("\"pid\":{original_pid}")),
        "pid changed: {st2}"
    );

    unsafe {
        libc::kill(original_pid as libc::pid_t, libc::SIGTERM);
    }
    let _ = child.wait();
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn live_usb_listing_lockdown_and_revoke() {
    let work = unique_dir("usb");
    let sysfs = work.join("sys");
    let dev_root = work.join("dev");
    let dev_dir = sysfs.join("bus/usb/devices/1-1");
    let iface_dir = dev_dir.join("1-1:1.0");
    let tty_dir = iface_dir.join("tty/ttyACM0");
    fs::create_dir_all(&tty_dir).unwrap();
    fs::create_dir_all(dev_root.join("bus/usb/001")).unwrap();
    fs::write(dev_dir.join("idVendor"), "303a\n").unwrap();
    fs::write(dev_dir.join("idProduct"), "1001\n").unwrap();
    fs::write(dev_dir.join("busnum"), "1\n").unwrap();
    fs::write(dev_dir.join("devnum"), "2\n").unwrap();
    fs::write(dev_dir.join("bDeviceClass"), "ef\n").unwrap();
    fs::write(dev_dir.join("manufacturer"), "Espressif\n").unwrap();
    fs::write(dev_dir.join("product"), "USB JTAG\n").unwrap();
    fs::write(iface_dir.join("bInterfaceClass"), "02\n").unwrap();
    fs::write(iface_dir.join("bInterfaceSubClass"), "02\n").unwrap();
    fs::write(tty_dir.join("dev"), "166:0\n").unwrap();

    let hidden_dir = sysfs.join("bus/usb/devices/1-2");
    fs::create_dir_all(&hidden_dir).unwrap();
    fs::write(hidden_dir.join("idVendor"), "0781\n").unwrap();
    fs::write(hidden_dir.join("idProduct"), "5583\n").unwrap();
    fs::write(hidden_dir.join("busnum"), "1\n").unwrap();
    fs::write(hidden_dir.join("devnum"), "3\n").unwrap();
    fs::write(hidden_dir.join("bDeviceClass"), "08\n").unwrap();

    let d = LiveDaemon::start(
        "usb-srv",
        &[
            "--usb-sysfs-root",
            sysfs.to_str().unwrap(),
            "--usb-dev-root",
            dev_root.to_str().unwrap(),
            "--usb-max-grants",
            "4",
        ],
    );
    let (mut s, mut r) = d.connect_mutual();
    let list = send_cmd(&mut s, &mut r, "USB_LIST");
    assert!(list.starts_with("OK {\"supported\":true,\"policy\":\"full\""));
    assert!(list.contains("\"hidden\":1"));
    assert!(list.contains("\"ttyACM0\""));

    let json_str = list.strip_prefix("OK ").unwrap();
    let parsed = pockd_protocol::json::parse_json(json_str).unwrap();
    let fp = parsed.find("devices").and_then(|v| v.as_array()).unwrap()[0]
        .find("fingerprint")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    assert_eq!(
        send_cmd(&mut s, &mut r, "SET_SUDO off"),
        "OK {\"allow_sudo\":false,\"active_allow_sudo\":false,\"restart_required\":false}"
    );
    let lockdown_grant =
        format!("USB_GRANT {{\"id\":\"1-1\",\"fingerprint\":\"{fp}\",\"kind\":\"usbfs\"}}");
    assert_eq!(
        send_cmd(&mut s, &mut r, &lockdown_grant),
        "ERR raw usb access is refused in lockdown mode, grant the serial port instead"
    );
    assert_eq!(
        send_cmd(&mut s, &mut r, "USB_REVOKE {\"all\":true}"),
        "OK {\"revision\":0,\"revoked\":0,\"holders\":[]}"
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn live_log_file_and_unauth_cap() {
    let work = unique_dir("logcap");
    let log_path = work.join("pockd.log");
    let d = LiveDaemon::start(
        "logcap-srv",
        &[
            "--log-file",
            log_path.to_str().unwrap(),
            "--log-max-bytes",
            "65536",
            "--log-keep",
            "2",
        ],
    );
    assert!(log_path.is_file());
    let log_text = fs::read_to_string(&log_path).unwrap();
    assert!(log_text.contains("pockd: listening tcp 127.0.0.1:"));

    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(d.connect());
    }
    std::thread::sleep(Duration::from_millis(80));
    let ninth = d.connect();
    let mut nr = BufReader::new(ninth.try_clone().unwrap());
    let mut line = String::new();
    let _ = nr.read_line(&mut line);
    assert_eq!(line.trim(), "ERR too many clients");
    drop(ninth);
    drop(held);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn live_workspace_snapshot_restore_and_restart_persistence() {
    let work = unique_dir("ws-live");
    let state_dir = work.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let state_arg = state_dir.to_str().unwrap().to_string();

    {
        let d = LiveDaemon::start("ws-srv-1", &["--state-dir", &state_arg]);
        let (mut s, mut r) = d.connect_mutual();

        let status0 = send_cmd(&mut s, &mut r, "STATUS");
        assert!(status0.contains("\"workspace_tabs\":0"));

        let empty = send_cmd(&mut s, &mut r, "WORKSPACE_SNAPSHOT");
        assert!(empty.starts_with("OK {\"schema\":1,"));
        assert!(empty.contains("\"tabs\":[]"));

        let saved = send_cmd(
            &mut s,
            &mut r,
            "WORKSPACE_SNAPSHOT save {\"active_tab\":\"work\",\"tab_order\":[\"main\",\"work\"],\"tab_colors\":{\"work\":\"blue\"}}",
        );
        assert!(saved.starts_with("OK {\"schema\":1,"));
        assert!(saved.contains("\"active_tab\":\"work\""));
        assert!(saved.contains("\"session\":\"main\""));
        assert!(saved.contains("\"session\":\"work\""));
        assert!(saved.contains("\"color\":\"blue\""));

        let renamed = send_cmd(&mut s, &mut r, "RENAME_SESSION work api");
        assert_eq!(renamed, "OK {\"old\":\"work\",\"name\":\"api\"}");
        let after_rename = send_cmd(&mut s, &mut r, "WORKSPACE_SNAPSHOT get");
        assert!(after_rename.contains("\"session\":\"api\""));
        assert!(after_rename.contains("\"color\":\"blue\""));
        let cleared_color = send_cmd(
            &mut s,
            &mut r,
            "WORKSPACE_SNAPSHOT save {\"active_tab\":\"api\",\"tab_order\":[\"main\",\"api\"],\"tab_colors\":{}}",
        );
        assert!(!cleared_color.contains("\"color\":"));
        let renamed_back = send_cmd(&mut s, &mut r, "RENAME_SESSION api work");
        assert_eq!(renamed_back, "OK {\"old\":\"api\",\"name\":\"work\"}");
        let restored_color = send_cmd(
            &mut s,
            &mut r,
            "WORKSPACE_SNAPSHOT save {\"active_tab\":\"work\",\"tab_order\":[\"main\",\"work\"],\"tab_colors\":{\"work\":\"blue\"}}",
        );
        assert!(restored_color.contains("\"color\":\"blue\""));
        assert!(send_cmd(&mut s, &mut r, "RENAME_SESSION work -bad").starts_with("ERR "));
        assert!(send_cmd(&mut s, &mut r, "RENAME_SESSION work work").starts_with("ERR "));

        let snap_file = state_dir.join("session-snapshot.json");
        assert!(snap_file.is_file());
        let mode = fs::metadata(&snap_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let status1 = send_cmd(&mut s, &mut r, "STATUS");
        assert!(status1.contains("\"workspace_tabs\":2"));

        let restored = send_cmd(&mut s, &mut r, "WORKSPACE_RESTORE");
        assert!(restored.starts_with("OK {\"active_tab\":\"work\",\"restored\":["));
        assert!(restored.contains("\"session\":\"main\""));
        assert!(restored.contains("\"session\":\"work\""));

        let restored_no_scroll =
            send_cmd(&mut s, &mut r, "WORKSPACE_RESTORE {\"scrollback\":false}");
        assert!(restored_no_scroll.starts_with("OK {\"active_tab\":\"work\",\"restored\":["));

        let bad_restore = send_cmd(&mut s, &mut r, "WORKSPACE_RESTORE {\"cmd\":\"rm\"}");
        assert!(bad_restore.starts_with("ERR "));

        {
            let mut legacy = d.connect();
            let mut lr = BufReader::new(legacy.try_clone().unwrap());
            assert_eq!(
                send_cmd(&mut legacy, &mut lr, &format!("AUTH {TEST_TOKEN}")),
                "OK"
            );
            assert!(send_cmd(&mut legacy, &mut lr, "WORKSPACE_SNAPSHOT")
                .starts_with("ERR mutual authentication required"));
            assert!(send_cmd(&mut legacy, &mut lr, "WORKSPACE_RESTORE")
                .starts_with("ERR mutual authentication required"));
            assert!(send_cmd(&mut legacy, &mut lr, "CONTAINER_STATS")
                .starts_with("ERR mutual authentication required"));
            assert!(send_cmd(&mut legacy, &mut lr, "LIST_PORTS")
                .starts_with("ERR mutual authentication required"));
            assert!(send_cmd(&mut legacy, &mut lr, "RENAME_SESSION work api")
                .starts_with("ERR mutual authentication required"));
        }

        let stats = send_cmd(&mut s, &mut r, "CONTAINER_STATS");
        assert!(stats.starts_with("OK {\"process_count\":1,"));
        assert!(stats.contains("\"comm\":\"pockd\""));
        assert_eq!(
            send_cmd(&mut s, &mut r, "CONTAINER_STATS extra"),
            "ERR CONTAINER_STATS takes no argument"
        );
        assert_eq!(send_cmd(&mut s, &mut r, "LIST_PORTS"), "OK {\"ports\":[]}");
        assert_eq!(
            send_cmd(&mut s, &mut r, "LIST_PORTS extra"),
            "ERR LIST_PORTS takes no argument"
        );
    }

    {
        let d2 = LiveDaemon::start("ws-srv-2", &["--state-dir", &state_arg]);
        let (mut s, mut r) = d2.connect_mutual();

        let status_after = send_cmd(&mut s, &mut r, "STATUS");
        assert!(status_after.contains("\"workspace_tabs\":2"));

        let loaded = send_cmd(&mut s, &mut r, "WORKSPACE_SNAPSHOT get");
        assert!(loaded.contains("\"active_tab\":\"work\""));
        assert!(loaded.contains("\"session\":\"main\""));
        assert!(loaded.contains("\"session\":\"work\""));
        assert!(loaded.contains("\"color\":\"blue\""));

        let cleared = send_cmd(&mut s, &mut r, "WORKSPACE_SNAPSHOT clear");
        assert_eq!(cleared, "OK {\"cleared\":true}");
        assert!(!state_dir.join("session-snapshot.json").exists());

        let status_cleared = send_cmd(&mut s, &mut r, "STATUS");
        assert!(status_cleared.contains("\"workspace_tabs\":0"));
    }

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn live_phone_control_pep_leases_audit_and_kill_switch() {
    let d = LiveDaemon::start("phone-pep", &[]);
    let (mut ctrl, mut cr) = d.connect_mutual();

    {
        let mut legacy = d.connect();
        let mut lr = BufReader::new(legacy.try_clone().unwrap());
        assert_eq!(
            send_cmd(&mut legacy, &mut lr, &format!("AUTH {TEST_TOKEN}")),
            "OK"
        );
        assert!(send_cmd(&mut legacy, &mut lr, "PHONE_CONTROL status")
            .starts_with("ERR mutual authentication required"));
        assert!(send_cmd(
            &mut legacy,
            &mut lr,
            "BRIDGE_RPC_REPLY {\"id\":\"rpc-1\",\"status\":\"approved\"}"
        )
        .starts_with("ERR mutual authentication required"));
        assert!(send_cmd(&mut legacy, &mut lr, "PENDING_REQUESTS")
            .starts_with("ERR mutual authentication required"));
        assert!(send_cmd(
            &mut legacy,
            &mut lr,
            "PHONE_STAGE_WRITE 0123456789abcdef png 4"
        )
        .starts_with("ERR mutual authentication required"));
    }

    let st0 = send_cmd(&mut ctrl, &mut cr, "STATUS");
    assert!(st0.contains("\"phone_control_enabled\":false"));

    let mut b0 = UnixStream::connect(&d.bridge_sock).unwrap();
    b0.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    b0.write_all(b"{\"cmd\":\"phone_rpc\",\"op\":\"device.state\"}\n")
        .unwrap();
    let mut b0r = BufReader::new(b0);
    let mut disabled_resp = String::new();
    b0r.read_line(&mut disabled_resp).unwrap();
    assert!(disabled_resp.contains("\"E_DISABLED\""));

    let en = send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL enable {\"enabled\":true,\"categories\":[\"telemetry\",\"intents\",\"clipboard\"]}",
    );
    assert!(en.starts_with("OK {\"enabled\":true"));

    let mut b_offline = UnixStream::connect(&d.bridge_sock).unwrap();
    b_offline
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    b_offline
        .write_all(b"{\"cmd\":\"phone_rpc\",\"op\":\"device.state\"}\n")
        .unwrap();
    let mut bor = BufReader::new(b_offline);
    let mut offline_resp = String::new();
    bor.read_line(&mut offline_resp).unwrap();
    assert!(offline_resp.contains("\"E_APP_OFFLINE\""));

    let (mut sub, mut sr) = d.connect_mutual();
    assert_eq!(send_cmd(&mut sub, &mut sr, "SUBSCRIBE"), "OK");

    let mut b_async = UnixStream::connect(&d.bridge_sock).unwrap();
    b_async
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    b_async
        .write_all(b"{\"cmd\":\"phone_rpc\",\"op\":\"device.battery\",\"wait\":false,\"session\":\"work\"}\n")
        .unwrap();
    let mut bar = BufReader::new(b_async.try_clone().unwrap());
    let mut ticket_line = String::new();
    bar.read_line(&mut ticket_line).unwrap();
    assert!(ticket_line.contains("\"status\":\"pending_approval\""));
    let ev_line = next_line(&mut sr);
    assert!(ev_line.contains("\"event\":\"phone_rpc\""));
    assert!(ev_line.contains("\"op\":\"device.battery\""));
    assert!(ev_line.contains("\"caller\":{"));
    assert!(ev_line.contains("\"session\":\"work\""));

    let pending_line = send_cmd(&mut ctrl, &mut cr, "PENDING_REQUESTS");
    assert!(pending_line.starts_with("OK {\"requests\":["));
    assert!(pending_line.contains("\"op\":\"device.battery\""));

    let id_start = ev_line.find("\"id\":\"").unwrap() + 6;
    let id_end = ev_line[id_start..].find('"').unwrap() + id_start;
    let rpc_id = &ev_line[id_start..id_end];

    let reply_cmd = format!(
        "BRIDGE_RPC_REPLY {{\"id\":\"{rpc_id}\",\"status\":\"approved\",\"data\":{{\"percent\":91,\"charging\":true}}}}"
    );
    assert_eq!(send_cmd(&mut ctrl, &mut cr, &reply_cmd), "OK");
    let closed_ev = next_line(&mut sr);
    assert!(closed_ev.contains("\"event\":\"phone_rpc_closed\""));

    b_async
        .write_all(
            format!("{{\"cmd\":\"phone_rpc_poll\",\"id\":\"{rpc_id}\",\"wait_sec\":1}}\n")
                .as_bytes(),
        )
        .unwrap();
    let mut poll_resp = String::new();
    bar.read_line(&mut poll_resp).unwrap();
    assert!(poll_resp.contains("\"ok\":true"));
    assert!(poll_resp.contains("\"percent\":91"));

    let stage_bytes = b"\x89PNG\r\n\x1a\nstage-test";
    ctrl.write_all(
        format!(
            "PHONE_STAGE_WRITE 0123456789abcdef png {}\n",
            stage_bytes.len()
        )
        .as_bytes(),
    )
    .unwrap();
    ctrl.write_all(stage_bytes).unwrap();
    ctrl.flush().unwrap();
    let stage_reply = next_line(&mut cr);
    assert!(stage_reply
        .starts_with("OK {\"path\":\"/home/pockd/.cache/pockd/phone/0123456789abcdef.png\""));
    let staged_disk = d
        .context_home
        .join(".cache/pockd/phone/0123456789abcdef.png");
    assert_eq!(fs::read(&staged_disk).unwrap(), stage_bytes);
    assert_eq!(
        fs::metadata(&staged_disk).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let granted = send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL lease_grant {\"categories\":[\"clipboard\"],\"packages\":[],\"ttl_sec\":120,\"max_calls\":5}",
    );
    assert!(granted.starts_with("OK {\"id\":\"lease-1\""));

    let bridge_sock = d.bridge_sock.clone();
    let killer_waiter = std::thread::spawn(move || {
        let mut s = UnixStream::connect(&bridge_sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"{\"cmd\":\"phone_rpc\",\"op\":\"clipboard.read\",\"timeout_sec\":30}\n")
            .unwrap();
        let mut r = BufReader::new(s);
        let mut resp = String::new();
        let _ = r.read_line(&mut resp);
        resp
    });
    let clip_ev = next_line(&mut sr);
    assert!(clip_ev.contains("\"op\":\"clipboard.read\""));
    assert!(clip_ev.contains("\"requires_approval\":true"));

    let kill_resp = send_cmd(&mut ctrl, &mut cr, "PHONE_CONTROL kill");
    assert!(kill_resp.contains("\"revoked_leases\":1"));
    assert!(kill_resp.contains("\"cancelled_rpcs\":1"));
    let _ = killer_waiter.join().unwrap();

    assert_eq!(send_cmd(&mut ctrl, &mut cr, "PING"), "PONG");

    let audit = send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL audit_tail {\"limit\":20}",
    );
    assert!(audit.contains("\"chain_valid\":true"));
    assert!(audit.contains("\"kill_switch\""));
}

#[test]
fn live_phone_chat_otp_scrubber_taint_latch_and_scoped_reply() {
    let d = LiveDaemon::start("phone-chat", &[]);
    let (mut ctrl, mut cr) = d.connect_mutual();
    let (mut sub, mut sr) = d.connect_mutual();
    assert_eq!(send_cmd(&mut sub, &mut sr, "SUBSCRIBE"), "OK");

    let en = send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL enable {\"enabled\":true,\"categories\":[\"notify\",\"chat\",\"intents\",\"ui\"]}",
    );
    assert!(en.starts_with("OK {\"enabled\":true"));

    let grant = send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL lease_grant {\"categories\":[\"notify\",\"chat\",\"ui\"],\"packages\":[\"org.telegram.messenger\",\"com.whatsapp\",\"com.booking\"],\"ttl_sec\":180,\"max_calls\":30,\"chat_scope\":{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"conv_42\",\"max_messages\":1}}",
    );
    assert!(grant.starts_with("OK {\"id\":\"lease-1\""));

    let mut b = UnixStream::connect(&d.bridge_sock).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut br = BufReader::new(b.try_clone().unwrap());

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"chat.reply\",\"params\":{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"conv_42\",\"text\":\"hi\",\"mode\":\"auto\"},\"wait\":false,\"session\":\"clean\"}\n",
    )
    .unwrap();
    let clean_ticket = next_line(&mut br);
    assert!(clean_ticket.contains("\"requires_approval\":false"));
    let ev_auto = next_line(&mut sr);
    assert!(ev_auto.contains("\"auto_reply\":true"));
    assert!(ev_auto.contains("\"requires_approval\":false"));
    let id2_start = ev_auto.find("\"id\":\"").unwrap() + 6;
    let id2_end = ev_auto[id2_start..].find('"').unwrap() + id2_start;
    let auto_id = ev_auto[id2_start..id2_end].to_string();
    assert_eq!(
        send_cmd(
            &mut ctrl,
            &mut cr,
            &format!("BRIDGE_RPC_REPLY {{\"id\":\"{auto_id}\",\"status\":\"approved\",\"data\":{{\"sent\":true}}}}"),
        ),
        "OK"
    );
    let _ = next_line(&mut sr);

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"chat.reply\",\"params\":{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"conv_42\",\"text\":\"second\",\"mode\":\"auto\"},\"session\":\"clean\"}\n",
    )
    .unwrap();
    let exhausted = next_line(&mut br);
    assert!(exhausted.contains("\"E_NO_SCOPED_CHAT_LEASE\""));

    assert!(send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL lease_grant {\"categories\":[\"chat\"],\"packages\":[\"org.telegram.messenger\"],\"ttl_sec\":180,\"max_calls\":10,\"chat_scope\":{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"conv_42\",\"max_messages\":5}}",
    )
    .starts_with("OK {\"id\":\"lease-2\""));

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"ui.tree\",\"params\":{\"package\":\"com.booking\"},\"wait\":false,\"session\":\"reader\"}\n",
    )
    .unwrap();
    assert!(next_line(&mut br).contains("\"status\":\"pending_approval\""));
    let ev_tree = next_line(&mut sr);
    let tid_s = ev_tree.find("\"id\":\"").unwrap() + 6;
    let tid_e = ev_tree[tid_s..].find('"').unwrap() + tid_s;
    let tree_id = ev_tree[tid_s..tid_e].to_string();
    assert_eq!(
        send_cmd(
            &mut ctrl,
            &mut cr,
            &format!(
                "BRIDGE_RPC_REPLY {{\"id\":\"{tree_id}\",\"status\":\"approved\",\"data\":{{\"package\":\"com.booking\",\"window_generation\":4,\"secure\":null,\"nodes\":[]}}}}"
            ),
        ),
        "OK"
    );
    let _ = next_line(&mut sr);

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"chat.read\",\"params\":{\"package\":\"com.whatsapp\",\"conversation_id\":\"wa_1\"},\"wait\":false,\"session\":\"reader\"}\n",
    )
    .unwrap();
    let ticket_line = next_line(&mut br);
    assert!(ticket_line.contains("\"status\":\"pending_approval\""));
    let ev_read = next_line(&mut sr);
    assert!(ev_read.contains("\"op\":\"chat.read\""));
    assert!(ev_read.contains(
        "\"allowed_packages\":[\"com.booking\",\"com.whatsapp\",\"org.telegram.messenger\"]"
    ));
    let id_start = ev_read.find("\"id\":\"").unwrap() + 6;
    let id_end = ev_read[id_start..].find('"').unwrap() + id_start;
    let read_id = ev_read[id_start..id_end].to_string();

    let reply_with_otp = format!(
        "BRIDGE_RPC_REPLY {{\"id\":\"{read_id}\",\"status\":\"approved\",\"data\":{{\"package\":\"com.whatsapp\",\"conversation_id\":\"wa_1\",\"messages\":[{{\"sender\":\"Bank\",\"text\":\"Your verification code is 739104. Keep secret.\"}}]}}}}"
    );
    assert_eq!(send_cmd(&mut ctrl, &mut cr, &reply_with_otp), "OK");
    let _ = next_line(&mut sr);

    b.write_all(
        format!("{{\"cmd\":\"phone_rpc_poll\",\"id\":\"{read_id}\",\"wait_sec\":1}}\n").as_bytes(),
    )
    .unwrap();
    let poll_read = next_line(&mut br);
    assert!(poll_read.contains("[REDACTED:OTP]"));
    assert!(!poll_read.contains("739104"));
    assert!(poll_read.contains("\"untrusted_source\":true"));
    assert!(poll_read.contains("\"redactions\":{\"OTP\":1}"));

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"chat.reply\",\"params\":{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"conv_42\",\"text\":\"hi\",\"mode\":\"auto\"},\"session\":\"writer\"}\n",
    )
    .unwrap();
    let tainted_auto = next_line(&mut br);
    assert!(tainted_auto.contains("\"E_CROSS_APP_TAINT\""));

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"intent.open\",\"params\":{\"action\":\"view\",\"uri\":\"https://example.com\"},\"wait\":false,\"session\":\"writer\"}\n",
    )
    .unwrap();
    let tainted_intent = next_line(&mut br);
    assert!(tainted_intent.contains("\"requires_approval\":true"));
    let ev_intent = next_line(&mut sr);
    let iid_s = ev_intent.find("\"id\":\"").unwrap() + 6;
    let iid_e = ev_intent[iid_s..].find('"').unwrap() + iid_s;
    let intent_id = ev_intent[iid_s..iid_e].to_string();
    assert_eq!(
        send_cmd(
            &mut ctrl,
            &mut cr,
            &format!("BRIDGE_RPC_REPLY {{\"id\":\"{intent_id}\",\"status\":\"denied\",\"code\":\"E_OWNER_DENIED\"}}"),
        ),
        "OK"
    );
    let _ = next_line(&mut sr);

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"ui.tap\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":4,\"x\":100,\"y\":200},\"wait\":false,\"session\":\"writer\"}\n",
    )
    .unwrap();
    let tainted_tap = next_line(&mut br);
    assert!(tainted_tap.contains("\"requires_approval\":true"));
    let ev_tap = next_line(&mut sr);
    assert!(ev_tap.contains("\"requires_biometric\":true"));

    let audit = send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL audit_tail {\"limit\":20}",
    );
    assert!(audit.contains("\"chain_valid\":true"));
    assert!(audit.contains("\"redactions\":1"));
    assert!(audit.contains("\"E_CROSS_APP_TAINT\""));
}

fn openssl_generate_p256(dir: &Path, name: &str) -> (PathBuf, String) {
    let priv_path = dir.join(format!("{name}.pem"));
    let pub_der = dir.join(format!("{name}.pub.der"));
    let st1 = Command::new("openssl")
        .args([
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            priv_path.to_str().unwrap(),
        ])
        .status()
        .expect("run openssl ecparam");
    assert!(st1.success());
    let st2 = Command::new("openssl")
        .args([
            "pkey",
            "-in",
            priv_path.to_str().unwrap(),
            "-pubout",
            "-outform",
            "DER",
            "-out",
            pub_der.to_str().unwrap(),
        ])
        .status()
        .expect("run openssl pkey");
    assert!(st2.success());
    let b64_out = Command::new("openssl")
        .args(["base64", "-A", "-in", pub_der.to_str().unwrap()])
        .output()
        .expect("run openssl base64");
    assert!(b64_out.status.success());
    let pub_b64 = String::from_utf8(b64_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    (priv_path, pub_b64)
}

fn openssl_sign_p256(dir: &Path, priv_path: &Path, tag: &str, payload: &[u8]) -> String {
    let msg_path = dir.join(format!("{tag}.msg"));
    let sig_path = dir.join(format!("{tag}.sig"));
    fs::write(&msg_path, payload).unwrap();
    let st = Command::new("openssl")
        .args([
            "dgst",
            "-sha256",
            "-sign",
            priv_path.to_str().unwrap(),
            "-out",
            sig_path.to_str().unwrap(),
            msg_path.to_str().unwrap(),
        ])
        .status()
        .expect("run openssl dgst");
    assert!(st.success());
    let b64_out = Command::new("openssl")
        .args(["base64", "-A", "-in", sig_path.to_str().unwrap()])
        .output()
        .expect("run openssl base64");
    assert!(b64_out.status.success());
    String::from_utf8(b64_out.stdout)
        .unwrap()
        .trim()
        .to_string()
}

#[test]
fn live_phone_ui_toctou_anti_self_approval_and_biometric_gate() {
    let d = LiveDaemon::start("phone-ui", &[]);
    let (mut ctrl, mut cr) = d.connect_mutual();
    let (mut sub, mut sr) = d.connect_mutual();
    assert_eq!(send_cmd(&mut sub, &mut sr, "SUBSCRIBE"), "OK");

    assert!(send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL enable {\"enabled\":true,\"categories\":[\"ui\",\"clipboard\"]}",
    )
    .starts_with("OK {\"enabled\":true"));

    assert!(send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL lease_grant {\"categories\":[\"ui\",\"clipboard\"],\"packages\":[\"com.booking\"],\"ttl_sec\":180,\"max_calls\":30}",
    )
    .starts_with("OK {\"id\":\"lease-1\""));

    let mut b = UnixStream::connect(&d.bridge_sock).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut br = BufReader::new(b.try_clone().unwrap());

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"ui.tap\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":3,\"x\":100,\"y\":200}}\n",
    )
    .unwrap();
    assert!(next_line(&mut br).contains("\"E_TOCTOU_NO_SNAPSHOT\""));

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"ui.tree\",\"params\":{\"package\":\"com.booking\"},\"wait\":false}\n",
    )
    .unwrap();
    assert!(next_line(&mut br).contains("\"status\":\"pending_approval\""));
    let tree_ev = next_line(&mut sr);
    let tid_s = tree_ev.find("\"id\":\"").unwrap() + 6;
    let tid_e = tree_ev[tid_s..].find('"').unwrap() + tid_s;
    let tree_id = tree_ev[tid_s..tid_e].to_string();
    assert_eq!(
        send_cmd(
            &mut ctrl,
            &mut cr,
            &format!(
                "BRIDGE_RPC_REPLY {{\"id\":\"{tree_id}\",\"status\":\"approved\",\"data\":{{\"package\":\"com.booking\",\"window_generation\":3,\"secure\":null,\"nodes\":[]}}}}"
            ),
        ),
        "OK"
    );
    let _ = next_line(&mut sr);

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"ui.tap\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":3,\"text\":\"Complete Booking\"},\"wait\":false}\n",
    )
    .unwrap();
    let pay_ticket = next_line(&mut br);
    assert!(pay_ticket.contains("\"requires_approval\":true"));
    let pay_ev = next_line(&mut sr);
    assert!(pay_ev.contains("\"requires_biometric\":true"));
    let pid_s = pay_ev.find("\"id\":\"").unwrap() + 6;
    let pid_e = pay_ev[pid_s..].find('"').unwrap() + pid_s;
    let pay_id = pay_ev[pid_s..pid_e].to_string();
    let ns = pay_ev.find("\"approval_nonce\":\"").unwrap() + 18;
    let ne = pay_ev[ns..].find('"').unwrap() + ns;
    let nonce = pay_ev[ns..ne].to_string();

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"ui.tap\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":3,\"x\":10,\"y\":20}}\n",
    )
    .unwrap();
    assert!(next_line(&mut br).contains("\"E_APPROVAL_ACTIVE\""));

    let missing_att = send_cmd(
        &mut ctrl,
        &mut cr,
        &format!(
            "BRIDGE_RPC_REPLY {{\"id\":\"{pay_id}\",\"status\":\"approved\",\"data\":{{\"tapped\":true}}}}"
        ),
    );
    assert!(missing_att.starts_with("ERR missing biometric attestation"));

    let unsigned_dc = send_cmd(
        &mut ctrl,
        &mut cr,
        &format!(
            "BRIDGE_RPC_REPLY {{\"id\":\"{pay_id}\",\"status\":\"approved\",\"data\":{{\"tapped\":true}},\"attestation\":{{\"alg\":\"DEVICE_CREDENTIAL\",\"rpc_id\":\"{pay_id}\",\"op\":\"ui.tap\",\"nonce\":\"{nonce}\",\"validity_sec\":0}}}}"
        ),
    );
    assert!(unsigned_dc.starts_with("ERR biometric attestation must use Keystore-signed ES256"));

    let forged_att = send_cmd(
        &mut ctrl,
        &mut cr,
        &format!(
            "BRIDGE_RPC_REPLY {{\"id\":\"{pay_id}\",\"status\":\"approved\",\"data\":{{\"tapped\":true}},\"attestation\":{{\"alg\":\"ES256\",\"rpc_id\":\"{pay_id}\",\"op\":\"ui.tap\",\"nonce\":\"{nonce}\",\"validity_sec\":0,\"pubkey_b64\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"sig_b64\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\"}}}}"
        ),
    );
    assert!(forged_att.starts_with("ERR "));

    let (key1_priv, key1_pub_b64) = openssl_generate_p256(&d.work_dir, "att1");
    let (key2_priv, key2_pub_b64) = openssl_generate_p256(&d.work_dir, "att2");
    let challenge1 = format!("pockd-phone-approval-v1\n{pay_id}\nui.tap\n{nonce}");
    let sig1_b64 = openssl_sign_p256(&d.work_dir, &key1_priv, "s1", challenge1.as_bytes());
    let valid_att = format!(
        "BRIDGE_RPC_REPLY {{\"id\":\"{pay_id}\",\"status\":\"approved\",\"data\":{{\"tapped\":true}},\"attestation\":{{\"alg\":\"ES256\",\"rpc_id\":\"{pay_id}\",\"op\":\"ui.tap\",\"nonce\":\"{nonce}\",\"validity_sec\":0,\"pubkey_b64\":\"{key1_pub_b64}\",\"sig_b64\":\"{sig1_b64}\"}}}}"
    );
    assert_eq!(send_cmd(&mut ctrl, &mut cr, &valid_att), "OK");
    let _ = next_line(&mut sr);

    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"ui.tap\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":3,\"text\":\"Pay Now\"},\"wait\":false}\n",
    )
    .unwrap();
    assert!(next_line(&mut br).contains("\"requires_approval\":true"));
    let pay2_ev = next_line(&mut sr);
    let p2s = pay2_ev.find("\"id\":\"").unwrap() + 6;
    let p2e = pay2_ev[p2s..].find('"').unwrap() + p2s;
    let pay2_id = pay2_ev[p2s..p2e].to_string();
    let n2s = pay2_ev.find("\"approval_nonce\":\"").unwrap() + 18;
    let n2e = pay2_ev[n2s..].find('"').unwrap() + n2s;
    let nonce2 = pay2_ev[n2s..n2e].to_string();

    let challenge2 = format!("pockd-phone-approval-v1\n{pay2_id}\nui.tap\n{nonce2}");
    let sig2_wrong_key = openssl_sign_p256(&d.work_dir, &key2_priv, "s2k2", challenge2.as_bytes());
    let sub_key_resp = send_cmd(
        &mut ctrl,
        &mut cr,
        &format!(
            "BRIDGE_RPC_REPLY {{\"id\":\"{pay2_id}\",\"status\":\"approved\",\"data\":{{\"tapped\":true}},\"attestation\":{{\"alg\":\"ES256\",\"rpc_id\":\"{pay2_id}\",\"op\":\"ui.tap\",\"nonce\":\"{nonce2}\",\"validity_sec\":0,\"pubkey_b64\":\"{key2_pub_b64}\",\"sig_b64\":\"{sig2_wrong_key}\"}}}}"
        ),
    );
    assert!(sub_key_resp.contains("pinned keystore key"));

    let sig2_pinned_key = openssl_sign_p256(&d.work_dir, &key1_priv, "s2k1", challenge2.as_bytes());
    let pinned_ok = send_cmd(
        &mut ctrl,
        &mut cr,
        &format!(
            "BRIDGE_RPC_REPLY {{\"id\":\"{pay2_id}\",\"status\":\"approved\",\"data\":{{\"tapped\":true}},\"attestation\":{{\"alg\":\"ES256\",\"rpc_id\":\"{pay2_id}\",\"op\":\"ui.tap\",\"nonce\":\"{nonce2}\",\"validity_sec\":0,\"pubkey_b64\":\"{key1_pub_b64}\",\"sig_b64\":\"{sig2_pinned_key}\"}}}}"
        ),
    );
    assert_eq!(pinned_ok, "OK");
    let _ = next_line(&mut sr);
}

#[test]
fn live_host_flag_secure_blocks_ui_and_audit_rotation_preserves_chain() {
    use pockd_daemon::phone_audit::PhoneAuditLog;

    let fixture_dir = unique_dir("flag-secure-fixture");
    let fixture_path = fixture_dir.join("dumpsys-window.txt");
    fs::write(
        &fixture_path,
        "  Window #1 Window{111 u0 com.example.vault/Main}:\n    mAttrs={ty=BASE_APPLICATION fl=LAYOUT_IN_SCREEN SECURE}\n    isOnScreen=true\n    isVisible=true\n",
    )
    .unwrap();

    let d = LiveDaemon::start_with_env(
        "flag-secure",
        &[],
        &[(
            "POCKD_TEST_DUMPSYS_WINDOW_FILE",
            fixture_path.to_str().unwrap(),
        )],
    );
    let (mut ctrl, mut cr) = d.connect_mutual();
    let (mut sub, mut sr) = d.connect_mutual();
    assert_eq!(send_cmd(&mut sub, &mut sr, "SUBSCRIBE"), "OK");

    assert!(send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL enable {\"enabled\":true,\"categories\":[\"ui\"]}",
    )
    .starts_with("OK {\"enabled\":true"));
    assert!(send_cmd(
        &mut ctrl,
        &mut cr,
        "PHONE_CONTROL lease_grant {\"categories\":[\"ui\"],\"packages\":[\"com.booking\"],\"ttl_sec\":120,\"max_calls\":10}",
    )
    .starts_with("OK {\"id\":\"lease-1\""));

    let mut b = UnixStream::connect(&d.bridge_sock).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut br = BufReader::new(b.try_clone().unwrap());
    b.write_all(
        b"{\"cmd\":\"phone_rpc\",\"op\":\"ui.tree\",\"params\":{\"package\":\"com.booking\"}}\n",
    )
    .unwrap();
    let blocked = next_line(&mut br);
    assert!(blocked.contains("\"E_PROTECTED_WINDOW\""));
    let _ = fs::remove_dir_all(&fixture_dir);

    let audit_dir = unique_dir("audit-rotation");
    let mut log = PhoneAuditLog::open_with_max_bytes(audit_dir.to_str().unwrap(), 300);
    let mut prev_hash = String::new();
    let mut last_seq = 0u64;
    for i in 1..=8 {
        let rec = log.append(
            1000 + i,
            "rpc_reply",
            "device.state",
            0,
            "approved",
            "",
            42,
            "claude",
            "",
            "",
            false,
            0,
        );
        if !prev_hash.is_empty() {
            assert_eq!(rec.prev_hash, prev_hash);
            assert_eq!(rec.seq, last_seq + 1);
        }
        prev_hash = rec.hash.clone();
        last_seq = rec.seq;
    }
    assert!(audit_dir.join("phone-audit.jsonl.1").is_file());
    assert!(audit_dir.join("phone-audit.jsonl").is_file());

    let reopened = PhoneAuditLog::open_with_max_bytes(audit_dir.to_str().unwrap(), 300);
    assert!(reopened.chain_valid());
    assert_eq!(reopened.head_hash(), prev_hash);
    assert_eq!(reopened.tail(1).last().unwrap().seq, last_seq);

    let rot_path = audit_dir.join("phone-audit.jsonl.1");
    let tampered = fs::read_to_string(&rot_path)
        .unwrap()
        .replace("\"approved\"", "\"tampered\"");
    fs::write(&rot_path, tampered).unwrap();
    let bad = PhoneAuditLog::open_with_max_bytes(audit_dir.to_str().unwrap(), 300);
    assert!(!bad.chain_valid());
    let _ = fs::remove_dir_all(&audit_dir);
}

#[test]
fn bridge_run_directory_survives_strict_init_umask_077() {
    use std::os::unix::process::CommandExt;

    for pre_create_0700 in [false, true] {
        let work_dir = unique_dir(if pre_create_0700 {
            "umask-heal"
        } else {
            "umask-fresh"
        });
        let token_file = work_dir.join("pockd.token");
        fs::write(&token_file, format!("{TEST_TOKEN}\n")).unwrap();
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();

        let state_dir = work_dir.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let run_dir = state_dir.join("run");
        if pre_create_0700 {
            fs::create_dir_all(&run_dir).unwrap();
            fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let port_file = work_dir.join("pockd.port");
        let bridge_sock = run_dir.join("bridge.sock");

        let mut cmd = Command::new(daemon_binary());
        cmd.args([
            "--host-pty",
            "--host-shell",
            "/bin/sh",
            "--tcp",
            "0",
            "--token-file",
            token_file.to_str().unwrap(),
            "--port-file",
            port_file.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--bridge-socket",
            bridge_sock.to_str().unwrap(),
            "--distro",
            "debian",
        ]);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                libc::umask(0o077);
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn pockd under umask 077");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !bridge_sock.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let run_mode = fs::metadata(&run_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = fs::metadata(&bridge_sock).unwrap().permissions().mode() & 0o777;
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir_all(&work_dir);

        assert_eq!(run_mode, 0o755);
        assert_eq!(sock_mode, 0o660);
    }
}
