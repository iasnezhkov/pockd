// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pockd_protocol::mount_plan::RootfsKind;
use pockd_runtime::fs_ops::{
    classify_e2fsck_exit, merge_managed_block, short_fsck_message, FsckStatus, ToolRunResult,
    CONTEXT_TARGETS,
};
use pockd_runtime::helpers::{
    parse_kit_helper_version, BRIDGE_HELPERS, HANDOFF_HELPER_BYTES, HANDOFF_HELPER_SHA256,
    KIT_HELPER_SCRIPT, KIT_HELPER_VERSION,
};
use pockd_runtime::runtime::{
    build_container_session_env_for_config, is_safe_timezone, parse_live_session_line,
    ContainerRuntime, RuntimeConfig,
};
use pockd_runtime::usb::{usb_resolve_within_root, UsbSysfs, UsbUeventMonitor};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("pockd-rt-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn embedded_helpers_and_rootfs_install_with_symlink_guards() {
    const { assert!(KIT_HELPER_VERSION >= 8) };
    assert_eq!(
        parse_kit_helper_version(&String::from_utf8_lossy(KIT_HELPER_SCRIPT)),
        KIT_HELPER_VERSION
    );
    assert!(HANDOFF_HELPER_BYTES.starts_with(b"#!/usr/bin/env python3\n"));
    assert_eq!(HANDOFF_HELPER_SHA256.len(), 64);
    assert_eq!(BRIDGE_HELPERS.len(), 10);

    let root = temp_dir("helpers");
    let mut cfg = RuntimeConfig::default();
    cfg.mount.mount_point = root.to_str().unwrap().to_string();
    let rt = ContainerRuntime::new(cfg);

    rt.install_kit_helper().unwrap();
    rt.install_handoff_helper().unwrap();
    rt.install_bridge_helpers().unwrap();

    let bin = root.join("usr/local/bin");
    assert!(bin.join("pockd-kit").is_file());
    assert!(bin.join("pockd-handoff").is_file());
    assert_eq!(
        fs::metadata(bin.join("pockd_bridge.py"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(bin.join("open-url"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );

    fs::write(bin.join("open-url"), b"stale").unwrap();
    fs::set_permissions(bin.join("open-url"), fs::Permissions::from_mode(0o600)).unwrap();
    rt.install_bridge_helpers().unwrap();
    assert_eq!(
        fs::metadata(bin.join("open-url"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert_ne!(fs::read(bin.join("open-url")).unwrap(), b"stale");

    let target = root.join("outside.txt");
    fs::write(&target, b"keep").unwrap();
    fs::remove_file(bin.join("xdg-open")).unwrap();
    symlink(&target, bin.join("xdg-open")).unwrap();
    fs::write(bin.join("open-url"), b"before-fail").unwrap();
    let err = rt.install_bridge_helpers().unwrap_err();
    assert!(err.contains("non-regular bridge helper"));
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert_eq!(fs::read(bin.join("open-url")).unwrap(), b"before-fail");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sync_context_opt_out_and_handoff_write() {
    let home = temp_dir("ctx");
    let cfg = RuntimeConfig {
        context_home_path: home.to_str().unwrap().to_string(),
        ..Default::default()
    };
    let rt = ContainerRuntime::new(cfg);

    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(
        home.join(".claude/CLAUDE.md"),
        "<!-- pockd-context:off -->\nmanual rules\n",
    )
    .unwrap();
    fs::write(home.join("AGENTS.md"), "existing manual line\n").unwrap();

    rt.sync_context("managed line").unwrap();
    assert_eq!(
        fs::read_to_string(home.join(".claude/CLAUDE.md")).unwrap(),
        "<!-- pockd-context:off -->\nmanual rules\n"
    );
    let agents = fs::read_to_string(home.join("AGENTS.md")).unwrap();
    assert!(agents.contains("<!-- pockd-context:start -->"));
    assert!(agents.contains("managed line"));
    assert!(agents.contains("existing manual line"));
    for rel in CONTEXT_TARGETS {
        assert!(home.join(rel).is_file(), "missing {rel}");
    }

    rt.sync_context("").unwrap();
    assert_eq!(
        fs::read_to_string(home.join("AGENTS.md")).unwrap(),
        "existing manual line\n"
    );
    assert!(!home.join(".codex/AGENTS.md").exists());
    assert!(home.join(".claude/CLAUDE.md").exists());

    rt.write_handoff_file("0123456789abcdef.json", b"{\"ok\":true}")
        .unwrap();
    let hdir = home.join(".cache/pockd/handoff");
    let hfile = hdir.join("0123456789abcdef.json");
    assert_eq!(
        fs::metadata(&hdir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&hfile).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(&hfile).unwrap(), b"{\"ok\":true}");

    assert_eq!(
        merge_managed_block("alpha\n", "beta"),
        "<!-- pockd-context:start -->\nbeta\n<!-- pockd-context:end -->\n\nalpha\n"
    );

    let _ = fs::remove_dir_all(&home);
}

#[test]
fn resize_rootfs_image_with_stub_tools() {
    let dir = temp_dir("resize");
    let img = dir.join("rootfs.img");
    fs::write(&img, vec![0u8; 2 * 1024 * 1024]).unwrap();

    let fsck = dir.join("fake-e2fsck");
    fs::write(&fsck, "#!/bin/sh\necho 'clean'\nexit 0\n").unwrap();
    fs::set_permissions(&fsck, fs::Permissions::from_mode(0o755)).unwrap();

    let resize = dir.join("fake-resize2fs");
    fs::write(&resize, "#!/bin/sh\necho 'resized'\nexit 0\n").unwrap();
    fs::set_permissions(&resize, fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg = RuntimeConfig::default();
    cfg.mount.rootfs_kind = RootfsKind::Ext4Image;
    cfg.mount.rootfs_path = img.to_str().unwrap().to_string();
    cfg.e2fsck_path = fsck.to_str().unwrap().to_string();
    cfg.resize2fs_path = resize.to_str().unwrap().to_string();
    let mut rt = ContainerRuntime::new(cfg);

    assert!(rt
        .resize_rootfs_image(1024 * 1024)
        .unwrap_err()
        .contains("shrinking rootfs is not supported"));

    let usage = rt.resize_rootfs_image(4 * 1024 * 1024).unwrap();
    assert_eq!(usage.total_bytes, 4 * 1024 * 1024);
    assert_eq!(usage.used_bytes, -1);
    assert_eq!(fs::metadata(&img).unwrap().len(), 4 * 1024 * 1024);
    assert_eq!(rt.fsck_status(), FsckStatus::Clean);

    assert_eq!(
        classify_e2fsck_exit(&ToolRunResult {
            exited: true,
            exit_code: 1,
            ..Default::default()
        }),
        FsckStatus::Repaired
    );
    assert_eq!(short_fsck_message("  a\n\tb  c "), "a b c");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phone_stage_write_and_skill_install_enforce_symlink_guards() {
    let dir = temp_dir("phone-stage");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();
    let cfg = RuntimeConfig {
        context_home_path: home.to_str().unwrap().to_string(),
        ..Default::default()
    };
    let rt = ContainerRuntime::new(cfg);

    rt.sync_context("Phone control ready").unwrap();
    let skill = home.join(".agents/skills/pockd-phone/SKILL.md");
    assert!(skill.is_file());
    assert!(fs::read_to_string(&skill).unwrap().contains("pockd-phone"));
    assert!(fs::symlink_metadata(home.join(".claude/skills/pockd-phone")).is_ok());

    rt.write_phone_stage_file("0123456789abcdef.png", b"png-bytes")
        .unwrap();
    let staged = home.join(".cache/pockd/phone/0123456789abcdef.png");
    assert_eq!(fs::read(&staged).unwrap(), b"png-bytes");
    assert_eq!(
        fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let outside = dir.join("escape.png");
    fs::write(&outside, b"keep").unwrap();
    let sym = home.join(".cache/pockd/phone/fedcba9876543210.png");
    symlink(&outside, &sym).unwrap();
    assert!(rt
        .write_phone_stage_file("fedcba9876543210.png", b"overwrite")
        .is_err());
    assert_eq!(fs::read(&outside).unwrap(), b"keep");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn usb_sysfs_enumeration_and_uevent_parsing() {
    let dir = temp_dir("sysfs");
    let sysfs = dir.join("sys");
    let dev_dir = sysfs.join("bus/usb/devices/1-1");
    let iface_dir = dev_dir.join("1-1:1.0");
    let tty_dir = iface_dir.join("tty/ttyACM0");
    fs::create_dir_all(&tty_dir).unwrap();

    fs::write(dev_dir.join("idVendor"), "303a\n").unwrap();
    fs::write(dev_dir.join("idProduct"), "1001\n").unwrap();
    fs::write(dev_dir.join("busnum"), "1\n").unwrap();
    fs::write(dev_dir.join("devnum"), "2\n").unwrap();
    fs::write(dev_dir.join("bDeviceClass"), "ef\n").unwrap();
    fs::write(dev_dir.join("manufacturer"), "Espressif\n").unwrap();
    fs::write(dev_dir.join("product"), "JTAG\n").unwrap();
    fs::write(iface_dir.join("bInterfaceClass"), "02\n").unwrap();
    fs::write(iface_dir.join("bInterfaceSubClass"), "02\n").unwrap();
    fs::write(tty_dir.join("dev"), "166:0\n").unwrap();

    let hidden_storage = sysfs.join("bus/usb/devices/1-2");
    fs::create_dir_all(&hidden_storage).unwrap();
    fs::write(hidden_storage.join("idVendor"), "0781\n").unwrap();
    fs::write(hidden_storage.join("idProduct"), "5583\n").unwrap();
    fs::write(hidden_storage.join("busnum"), "1\n").unwrap();
    fs::write(hidden_storage.join("devnum"), "3\n").unwrap();
    fs::write(hidden_storage.join("bDeviceClass"), "08\n").unwrap();

    let probe = UsbSysfs::new(
        sysfs.to_str().unwrap().to_string(),
        dir.join("dev").to_str().unwrap().to_string(),
        false,
        String::new(),
    );
    assert!(probe.supported());
    let (devices, hidden) = probe.enumerate().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(hidden, 1);
    assert_eq!(devices[0].sysname, "1-1");
    assert_eq!(devices[0].ttys.len(), 1);
    assert_eq!(devices[0].ttys[0].name, "ttyACM0");

    assert!(
        usb_resolve_within_root("/sys/bus/usb/devices", "../../../../etc/passwd", "/sys").is_none()
    );
    assert!(
        usb_resolve_within_root("/sys/bus/usb/devices", "../../../devices/usb1/1-1", "/sys")
            .is_some()
    );

    let msg =
        b"add@/devices/1-1\0ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/1-1\0MAJOR=189\0MINOR=1\0";
    let ev = UsbUeventMonitor::parse_message(msg).unwrap();
    assert_eq!(ev.action, "add");
    assert_eq!(ev.subsystem, "usb");
    assert!(ev.has_node);
    assert_eq!(ev.major_number, 189);
    assert_eq!(ev.minor_number, 1);

    assert!(is_safe_timezone("Asia/Tokyo"));
    assert!(!is_safe_timezone("../etc/passwd"));
    let sess = parse_live_session_line("work 1796947217").unwrap();
    assert_eq!(sess.name, "work");
    assert_eq!(sess.activity_epoch, 1796947217);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn workspace_snapshot_persistence_panes_and_claude_discovery() {
    use pockd_protocol::workspace::{
        WorkspaceSnapshot, WorkspaceTab, WORKSPACE_SNAPSHOT_FILE, WORKSPACE_SNAPSHOT_SCHEMA,
    };
    use pockd_runtime::workspace_ops::{
        clear_workspace_snapshot, find_latest_claude_session_under, load_workspace_snapshot,
        parse_tmux_panes_output, prioritize_panes, save_workspace_snapshot,
    };

    let dir = temp_dir("workspace");
    let dir_str = dir.to_str().unwrap();

    assert_eq!(load_workspace_snapshot(dir_str).unwrap(), None);

    let uuid_old = "11111111-1111-4111-8111-111111111111";
    let uuid_new = "22222222-2222-4222-8222-222222222222";
    let snap = WorkspaceSnapshot {
        schema: WORKSPACE_SNAPSHOT_SCHEMA,
        saved_at: 1796951000,
        active_tab: "work".to_string(),
        tabs: vec![
            WorkspaceTab {
                session: "main".to_string(),
                cwd: "/home/pockd".to_string(),
                agent: String::new(),
                agent_session_id: String::new(),
                scrollback: vec!["$ ls".to_string()],
                color: String::new(),
            },
            WorkspaceTab {
                session: "work".to_string(),
                cwd: "/home/pockd/work/demo".to_string(),
                agent: "claude".to_string(),
                agent_session_id: uuid_new.to_string(),
                scrollback: vec!["ready".to_string()],
                color: "amber".to_string(),
            },
        ],
    };

    save_workspace_snapshot(dir_str, &snap).unwrap();
    let snap_path = dir.join(WORKSPACE_SNAPSHOT_FILE);
    let mode = fs::metadata(&snap_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let loaded = load_workspace_snapshot(dir_str).unwrap().unwrap();
    assert_eq!(loaded, snap);

    clear_workspace_snapshot(dir_str).unwrap();
    assert!(!snap_path.exists());
    assert_eq!(load_workspace_snapshot(dir_str).unwrap(), None);

    let evil_target = dir.join("other.json");
    fs::write(&evil_target, "{}").unwrap();
    std::os::unix::fs::symlink(&evil_target, &snap_path).unwrap();
    assert!(load_workspace_snapshot(dir_str).is_err());
    fs::remove_file(&snap_path).unwrap();

    let tmux_out = "\
main\t/home/pockd/a\tbash\t101\t0\t0\t%0\n\
main\t/home/pockd/b\tclaude\t102\t1\t1\t%1\n\
work\t../unsafe\tcodex\t205\t1\t1\t%12\n\
-bad\t/home/pockd\tbash\t300\t1\t1\t%99\n";
    let panes = parse_tmux_panes_output(tmux_out, "/home/pockd");
    assert_eq!(panes.len(), 2);
    assert_eq!(panes[0].session, "main");
    assert_eq!(panes[0].cwd, "/home/pockd/b");
    assert_eq!(panes[0].command, "claude");
    assert_eq!(panes[0].pid, 102);
    assert_eq!(panes[0].pane_id, "%1");
    assert_eq!(panes[1].session, "work");
    assert_eq!(panes[1].cwd, "/home/pockd");
    assert_eq!(panes[1].pane_id, "%12");

    let prioritized = prioritize_panes(panes, &["work".to_string()]);
    assert_eq!(prioritized[0].session, "work");
    assert_eq!(prioritized[1].session, "main");

    let fake_root = dir.join("rootfs");
    let proj_dir = fake_root.join("home/pockd/.claude/projects/-home-pockd-work-demo");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join(format!("{uuid_old}.jsonl")), "{}\n").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(25));
    fs::write(proj_dir.join(format!("{uuid_new}.jsonl")), "{}\n").unwrap();
    fs::write(proj_dir.join("not-a-uuid.jsonl"), "{}\n").unwrap();

    let found = find_latest_claude_session_under(
        fake_root.to_str().unwrap(),
        "/home/pockd",
        "/home/pockd/work/demo",
    );
    assert_eq!(found, uuid_new);

    let sym_root = dir.join("sym-rootfs");
    fs::create_dir_all(sym_root.join("home/pockd")).unwrap();
    std::os::unix::fs::symlink(&proj_dir, sym_root.join("home/pockd/.claude")).unwrap();
    assert_eq!(
        find_latest_claude_session_under(
            sym_root.to_str().unwrap(),
            "/home/pockd",
            "/home/pockd/work/demo"
        ),
        ""
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn container_session_env_exports_xdg_runtime_dir_for_uid() {
    let mut cfg = RuntimeConfig::default();
    let default_env = build_container_session_env_for_config(&cfg, "main");
    assert!(default_env.contains(&"XDG_RUNTIME_DIR=/run/user/6500".to_string()));

    cfg.container_uid = 7000;
    let custom_env = build_container_session_env_for_config(&cfg, "dev");
    assert!(custom_env.contains(&"XDG_RUNTIME_DIR=/run/user/7000".to_string()));
}
