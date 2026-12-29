// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use pockd_protocol::bridge::{
    parse_bridge_reply, parse_kit_probe_reply, parse_request, parse_sync_context,
    serialize_failure, serialize_success, validate_tag, validate_url, BridgeCommandKind,
    KeepAwakeAction, TokenBucket, CONTEXT_END_MARKER, CONTEXT_OPT_OUT_MARKER, CONTEXT_START_MARKER,
    MAX_CONTEXT_LENGTH,
};
use pockd_protocol::dns::{
    build_dns_candidate_list, format_resolv_conf, is_valid_ipv4, is_valid_ipv6, is_valid_zone_id,
    select_servers,
};
use pockd_protocol::handoff::{
    is_valid_id, parse_write, validate_show_qr_payload, HandoffKind, MAX_BRIEF_BYTES,
    MAX_BUNDLE_BYTES,
};
use pockd_protocol::json::{json_escape, json_quote, parse_json, JsonValue};
use pockd_protocol::log_sink::{clamp_keep, clamp_max_bytes, disk_bound_for, path_collides};
use pockd_protocol::mount_plan::{
    base_name, build, is_safe_absolute_path, is_same_or_ancestor_path, join_path, parent_directory,
    unmount_order, validate, xdg_runtime_guest_path, MountPlanConfig, MountScope, MountType,
    RootfsKind,
};
use pockd_protocol::protocol::{
    decode_frame, encode_data_frame, encode_error_frame, encode_exit_frame, encode_heartbeat_frame,
    encode_resize_frame, is_valid_session_name, parse_attach_argument, parse_bounded_unsigned,
    parse_control_command, parse_exit_payload, parse_resize_payload, sanitize_diagnostic,
    sanitize_message, Frame, FrameDecodeStatus, FrameType, LineReader, MAX_FRAME_PAYLOAD,
};
use pockd_protocol::usb_policy::{
    allows_kind, classify, container_node_path, fingerprint, is_deny_listed, is_hex_quad,
    is_input_child_name, is_interface_name, is_root_hub_name, is_valid_fingerprint,
    is_valid_sysname, is_valid_tty_name, parse_bounded_decimal, parse_bounded_hex_byte,
    parse_grant_request, parse_revoke_request, parse_uevent_blob, sanitize_text,
    serialize_inventory, uevent_value, UsbDeviceInfo, UsbEligibility, UsbInterfaceInfo,
    UsbInventory, UsbKind, UsbPolicyMode, UsbTtyInfo,
};

#[test]
fn protocol_frames_and_commands() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&encode_data_frame(b"hello"));
    buf.extend_from_slice(&encode_resize_frame(120, 40));
    buf.extend_from_slice(&encode_heartbeat_frame());
    buf.extend_from_slice(&encode_exit_frame(7));
    buf.extend_from_slice(&encode_error_frame("boom"));

    let mut frame = Frame::default();
    assert_eq!(decode_frame(&mut buf, &mut frame), FrameDecodeStatus::Ok);
    assert_eq!(frame.frame_type, FrameType::Data);
    assert_eq!(frame.payload, b"hello");

    assert_eq!(decode_frame(&mut buf, &mut frame), FrameDecodeStatus::Ok);
    assert_eq!(frame.frame_type, FrameType::Resize);
    assert_eq!(parse_resize_payload(&frame.payload), Some((120, 40)));

    assert_eq!(decode_frame(&mut buf, &mut frame), FrameDecodeStatus::Ok);
    assert_eq!(frame.frame_type, FrameType::Heartbeat);
    assert!(frame.payload.is_empty());

    assert_eq!(decode_frame(&mut buf, &mut frame), FrameDecodeStatus::Ok);
    assert_eq!(frame.frame_type, FrameType::Exit);
    assert_eq!(parse_exit_payload(&frame.payload), Some(7));

    assert_eq!(decode_frame(&mut buf, &mut frame), FrameDecodeStatus::Ok);
    assert_eq!(frame.frame_type, FrameType::Error);
    assert_eq!(frame.payload, b"boom");
    assert_eq!(
        decode_frame(&mut buf, &mut frame),
        FrameDecodeStatus::NeedMore
    );

    let mut invalid = vec![0x99, 0, 0, 0, 0];
    assert_eq!(
        decode_frame(&mut invalid, &mut frame),
        FrameDecodeStatus::InvalidType
    );

    let mut too_large = vec![0x01];
    too_large.extend_from_slice(&((MAX_FRAME_PAYLOAD as u32) + 1).to_be_bytes());
    assert_eq!(
        decode_frame(&mut too_large, &mut frame),
        FrameDecodeStatus::PayloadTooLarge
    );

    assert_eq!(parse_resize_payload(&[0, 0, 0, 1]), None);
    assert_eq!(parse_resize_payload(&[0x03, 0xE9, 0, 1]), None);
    assert_eq!(
        parse_resize_payload(&[0x03, 0xE8, 0x03, 0xE8]),
        Some((1000, 1000))
    );

    let cmd = parse_control_command("  attach   work 100 40 \r");
    assert_eq!(cmd.verb, "ATTACH");
    assert_eq!(cmd.argument, "work 100 40");

    let req = parse_attach_argument("work 100 40").unwrap();
    assert_eq!(req.session, "work");
    assert_eq!(req.cols, 100);
    assert_eq!(req.rows, 40);
    assert!(parse_attach_argument("-bad 80 24").is_err());
    assert!(parse_attach_argument(".bad 80 24").is_err());
    assert!(parse_attach_argument("ok 0 24").is_err());
    assert!(parse_attach_argument("ok 80 1001").is_err());
    assert!(is_valid_session_name("a.b_c-1"));
    assert!(!is_valid_session_name(""));
    assert!(!is_valid_session_name(&"a".repeat(33)));
    assert_eq!(parse_bounded_unsigned("00042", 100), Some(42));
    assert_eq!(parse_bounded_unsigned("101", 100), None);
}

#[test]
fn line_reader_enforces_per_segment_cap() {
    let mut reader = LineReader::new(8);
    assert!(reader.append(b"12345678\nok\r\nrem"));
    assert_eq!(reader.next_line().as_deref(), Some("12345678"));
    assert_eq!(reader.next_line().as_deref(), Some("ok"));
    assert_eq!(reader.next_line(), None);
    assert_eq!(reader.take_remainder(), b"rem");

    let mut overflow = LineReader::new(4);
    assert!(!overflow.append(b"12345\nok\n"));

    let mut r = LineReader::new(16);
    assert!(r.append(b"abc\n"));
    assert!(r.restore_remainder(b"pre\n".to_vec()));
    assert_eq!(r.next_line().as_deref(), Some("pre"));
    assert_eq!(r.next_line().as_deref(), Some("abc"));

    assert_eq!(sanitize_message(""), "unspecified error");
    assert_eq!(sanitize_message("a\nb\x7fc"), "a b c");
    assert_eq!(sanitize_diagnostic("ok\x00\u{0080}  "), "ok");
}

#[test]
fn strict_json_parser_and_escape() {
    let parsed =
        parse_json("{\"a\":1,\"b\":\"hi\\uD83D\\uDE00\",\"c\":[true,false,null]}").unwrap();
    assert_eq!(parsed.find("a").and_then(JsonValue::as_number), Some(1.0));
    assert_eq!(parsed.find("b").and_then(JsonValue::as_str), Some("hi😀"));
    assert_eq!(
        parse_json("{\"a\":1,\"a\":2}").unwrap_err(),
        "duplicate json object key"
    );
    assert_eq!(
        parse_json("{\"a\":1} trailing").unwrap_err(),
        "trailing content after json value"
    );
    let deep = format!("{}{}", "[".repeat(34), "]".repeat(34));
    assert_eq!(parse_json(&deep).unwrap_err(), "json nesting too deep");

    let mut many = String::from("{");
    for i in 0..65 {
        if i > 0 {
            many.push(',');
        }
        many.push_str(&format!("\"k{i}\":{i}"));
    }
    many.push('}');
    assert_eq!(
        parse_json(&many).unwrap_err(),
        "json object has too many members"
    );
    assert_eq!(
        parse_json("\"a\nb\"").unwrap_err(),
        "raw control character in json string"
    );
    assert_eq!(
        parse_json("\"\\uD800\"").unwrap_err(),
        "unpaired json high surrogate"
    );
    assert_eq!(
        parse_json("\"\\uDC00\"").unwrap_err(),
        "unexpected json low surrogate"
    );
    assert_eq!(json_escape("a\"b\\c\n\x01"), "a\\\"b\\\\c\\n\\u0001");
    assert_eq!(json_quote("ok"), "\"ok\"");
}

#[test]
fn bridge_validator_and_rate_limiter() {
    assert!(validate_url("https://example.com:8443/a?b=1#c").is_ok());
    assert!(validate_url("http://[::1]:8080/").is_ok());
    assert_eq!(
        validate_url("javascript:alert(1)").unwrap_err(),
        "url scheme must be http or https"
    );
    assert_eq!(
        validate_url("https://user:pass@example.com").unwrap_err(),
        "url must not carry userinfo before the host"
    );
    assert_eq!(
        validate_url("https://example.com/a b").unwrap_err(),
        "url contains a control, whitespace or unsafe character"
    );
    assert!(validate_tag("pockd-kit:done:claude-code").is_ok());
    assert!(validate_tag("bad space").is_err());

    let req = parse_request("{\"cmd\":\"open_url\",\"url\":\"http://127.0.0.1:8080/\"}").unwrap();
    assert_eq!(req.kind, BridgeCommandKind::OpenUrl);
    assert_eq!(req.url, "http://127.0.0.1:8080/");

    let ka = parse_request("{\"cmd\":\"keep_awake\",\"action\":\"on\"}").unwrap();
    assert_eq!(ka.kind, BridgeCommandKind::KeepAwake);
    assert_eq!(ka.action, KeepAwakeAction::On);

    let ask = parse_request(
        "{\"cmd\":\"ask\",\"title\":\"Pick\",\"choices\":[\"A\",\"B\"],\"allow_text\":false,\"timeout_sec\":60,\"session\":\"work\"}",
    )
    .unwrap();
    assert_eq!(ask.kind, BridgeCommandKind::Ask);
    assert_eq!(ask.choices, vec!["A", "B"]);
    assert!(!ask.allow_text);
    assert_eq!(ask.timeout_sec, 60);
    assert_eq!(ask.session, "work");
    assert!(ask.has_session);

    assert_eq!(
        parse_request("{\"cmd\":\"ask\",\"title\":\"Pick\",\"allow_text\":false}").unwrap_err(),
        "ask requires choices when allow_text is false"
    );

    let qr = parse_request(
        "{\"cmd\":\"show_qr\",\"mode\":\"brief\",\"payload\":\"PKD1:ABCDEF0123456789\",\"title\":\"Demo\",\"expires_sec\":45}",
    )
    .unwrap();
    assert_eq!(qr.kind, BridgeCommandKind::ShowQr);
    assert_eq!(qr.expires_sec, 45);

    let reply =
        parse_bridge_reply("{\"id\":\"ask-0123456789abcdef-1\",\"reply\":\"OLED Dark\"}").unwrap();
    assert_eq!(reply.reply, "OLED Dark");

    let ctx = parse_sync_context("{\"content\":\"line1\\r\\nline2\\rline3\"}").unwrap();
    assert_eq!(ctx.content, "line1\nline2\nline3");
    assert_eq!(
        parse_sync_context(&format!("{{\"content\":\"{}\"}}", CONTEXT_START_MARKER)).unwrap_err(),
        "context must not contain a pockd-context marker"
    );
    assert_eq!(
        parse_sync_context(&format!("{{\"content\":\"{}\"}}", CONTEXT_END_MARKER)).unwrap_err(),
        "context must not contain a pockd-context marker"
    );
    assert_eq!(
        parse_sync_context(&format!("{{\"content\":\"{}\"}}", CONTEXT_OPT_OUT_MARKER)).unwrap_err(),
        "context must not contain a pockd-context marker"
    );
    assert!(parse_sync_context(&format!(
        "{{\"content\":\"{}\"}}",
        "a".repeat(MAX_CONTEXT_LENGTH + 1)
    ))
    .is_err());
    assert_eq!(
        parse_sync_context("{\"content\":\"bad\u{202E}bidi\"}").unwrap_err(),
        "context contains a disallowed control or bidi codepoint"
    );

    assert_eq!(
        parse_kit_probe_reply("  {\"schema\":1,\"kits\":[]} \n").unwrap(),
        "{\"schema\":1,\"kits\":[]}"
    );
    assert_eq!(
        parse_kit_probe_reply("{\"kits\":[]}").unwrap_err(),
        "kit probe output has no schema field"
    );
    assert_eq!(
        parse_kit_probe_reply("{\"schema\":1}\nOK").unwrap_err(),
        "kit probe output must be a single json line"
    );

    assert_eq!(
        serialize_failure("nope"),
        "{\"ok\":false,\"error\":\"nope\"}"
    );
    assert_eq!(
        serialize_success(&[("delivered", "2")]),
        "{\"ok\":true,\"delivered\":2}"
    );

    let mut bucket = TokenBucket::new(2.0, 0.5);
    assert!(bucket.try_consume(1000));
    assert!(bucket.try_consume(1000));
    assert!(!bucket.try_consume(1000));
    assert!(!bucket.try_consume(2500));
    assert!(bucket.try_consume(3000));
}

#[test]
fn handoff_validator_rules() {
    assert!(is_valid_id("0123456789abcdef"));
    assert!(!is_valid_id("0123456789ABCDEF"));
    assert!(!is_valid_id("short"));

    let brief = parse_write("0123456789abcdef brief 128").unwrap();
    assert_eq!(brief.kind, HandoffKind::Brief);
    assert_eq!(brief.size, 128);
    assert_eq!(brief.file_name, "0123456789abcdef.json");

    let bundle = parse_write(&format!("0123456789abcdef bundle {MAX_BUNDLE_BYTES}")).unwrap();
    assert_eq!(bundle.kind, HandoffKind::Bundle);
    assert_eq!(bundle.file_name, "0123456789abcdef.pkdz");

    assert!(parse_write(&format!("0123456789abcdef brief {}", MAX_BRIEF_BYTES + 1)).is_err());
    assert!(validate_show_qr_payload("PKD1:0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ").is_ok());
    assert!(validate_show_qr_payload("PKD1:lowercase_is_bad_0123").is_err());
    assert!(validate_show_qr_payload("PKD1B:abcDEF012345_-xyz").is_ok());
    assert!(validate_show_qr_payload("PKD1B:pad==notallowed000").is_err());
    assert!(validate_show_qr_payload("pockd-handoff://v1/192.168.1.5:8765/id").is_ok());
    assert!(validate_show_qr_payload("PKDK1:pairing_not_allowed_here").is_err());
}

#[test]
fn dns_sync_and_mount_plan_and_log_sink() {
    assert!(is_valid_ipv4("9.9.9.9"));
    assert!(!is_valid_ipv4("09.9.9.9"));
    assert!(!is_valid_ipv4("256.0.0.1"));
    assert!(is_valid_ipv6("2001:4860:4860::8888"));
    assert!(is_valid_ipv6("::ffff:192.0.2.1"));
    assert!(is_valid_ipv6("fe80::1%wlan0"));
    assert!(!is_valid_ipv6("fe80::1%wlan0\nnameserver 1.2.3.4"));
    assert!(!is_valid_ipv6("2001:::1"));
    assert!(is_valid_zone_id("eth0.1_a-b"));
    assert!(!is_valid_zone_id(""));

    assert_eq!(
        select_servers(&["9.9.9.9", "9.9.9.9", "bad", "1.1.1.1"]),
        vec!["9.9.9.9", "1.1.1.1"]
    );
    assert_eq!(select_servers(&["bad"]), vec!["8.8.8.8", "1.1.1.1"]);
    assert_eq!(
        build_dns_candidate_list(&["9.9.9.9"], &["1.0.0.1"]),
        vec!["9.9.9.9", "1.0.0.1"]
    );
    assert_eq!(
        format_resolv_conf(&["9.9.9.9", "1.0.0.1"]),
        "nameserver 9.9.9.9\nnameserver 1.0.0.1\noptions timeout:1 attempts:2\n"
    );

    assert_eq!(join_path("/a/b/", "/c"), "/a/b/c");
    assert_eq!(join_path("/", "/etc"), "/etc");
    assert_eq!(parent_directory("/a/b/c"), "/a/b");
    assert_eq!(parent_directory("/a"), "/");
    assert_eq!(base_name("/a/b/c/"), "c");
    assert!(is_safe_absolute_path("/data/misc/pockd"));
    assert!(!is_safe_absolute_path("relative/path"));
    assert!(!is_safe_absolute_path("/a/../b"));
    assert!(is_same_or_ancestor_path("/a/b", "/a/b/c"));
    assert!(!is_same_or_ancestor_path("/a/b", "/a/bc"));

    let cfg = MountPlanConfig {
        mount_point: "/data/local/tmp/root".to_string(),
        rootfs_kind: RootfsKind::Ext4Image,
        rootfs_path: "/data/misc/pockd/rootfs.img".to_string(),
        runtime_host_path: "/data/local/tmp/run".to_string(),
        allow_sudo: false,
        ..Default::default()
    };
    assert!(validate(&cfg).is_ok());
    let entries = build(&cfg);
    assert_eq!(entries.len(), 9);
    assert_eq!(entries[0].mount_type, MountType::Ext4Image);
    assert!(entries[0].no_suid);
    assert!(entries[0].no_dev);
    assert_eq!(entries[8].label, "xdg-runtime");
    assert_eq!(entries[8].mount_type, MountType::Tmpfs);
    assert_eq!(entries[8].target, "/data/local/tmp/root/run/user/6500");
    assert_eq!(entries[8].data, "mode=0700,uid=6500,gid=6500,size=64m");
    assert!(entries[8].no_suid);
    assert!(entries[8].no_dev);
    assert!(entries[8].no_exec);
    assert_eq!(xdg_runtime_guest_path(6500), "/run/user/6500");
    let custom_xdg = MountPlanConfig {
        container_uid: 7000,
        container_gid: 7001,
        ..cfg.clone()
    };
    let custom_entries = build(&custom_xdg);
    assert_eq!(
        custom_entries[8].target,
        "/data/local/tmp/root/run/user/7000"
    );
    assert_eq!(
        custom_entries[8].data,
        "mode=0700,uid=7000,gid=7001,size=64m"
    );
    assert_eq!(
        unmount_order(&entries, Some(MountScope::Host)),
        vec!["/data/local/tmp/root"]
    );

    assert_eq!(clamp_max_bytes(0), 0);
    assert_eq!(clamp_max_bytes(1024), 65536);
    assert_eq!(clamp_max_bytes(99_000_000), 16_777_216);
    assert_eq!(clamp_keep(0), 1);
    assert_eq!(clamp_keep(9), 3);
    assert_eq!(disk_bound_for(1048576, 1), 2097152);
    assert!(path_collides("/tmp/run/pockd.log", "/tmp/run", "/tmp/tok", "/tmp/img").is_some());
    assert!(path_collides("/tmp/tok", "/tmp/run", "/tmp/tok", "/tmp/img").is_some());
    assert!(path_collides("/tmp/img", "/tmp/run", "/tmp/tok", "/tmp/img").is_some());
    assert!(path_collides("/tmp/ok.log", "/tmp/run", "/tmp/tok", "/tmp/img").is_none());
}

#[test]
fn usb_policy_classification_and_requests() {
    assert!(is_valid_sysname("1-1"));
    assert!(is_valid_sysname("1-1.2.3"));
    assert!(!is_valid_sysname("usb1"));
    assert!(is_root_hub_name("usb1"));
    assert!(is_valid_tty_name("ttyACM0"));
    assert!(is_valid_tty_name("ttyUSB12"));
    assert!(!is_valid_tty_name("ttyS0"));
    assert!(is_hex_quad("1a86"));
    assert!(!is_hex_quad("1A86"));
    assert!(is_input_child_name("input0"));
    assert!(is_interface_name("1-1:1.0", "1-1"));
    assert_eq!(parse_bounded_decimal("189", 255), Some(189));
    assert_eq!(parse_bounded_decimal("01", 255), None);
    assert_eq!(parse_bounded_hex_byte("ff"), Some(255));
    assert_eq!(sanitize_text("  ESP32\tS3 \nDev  "), "ESP32 S3 Dev");

    let dev = UsbDeviceInfo {
        sysname: "1-1".to_string(),
        id_vendor: "303a".to_string(),
        id_product: "1001".to_string(),
        serial: "ABC123".to_string(),
        manufacturer: "Espressif".to_string(),
        product: "USB JTAG".to_string(),
        speed: "12".to_string(),
        device_class: 0xEF,
        busnum: 1,
        devnum: 4,
        interfaces: vec![UsbInterfaceInfo {
            class_code: 0x02,
            sub_class: 0x02,
            protocol: 0x01,
            has_input_child: false,
            driver: "cdc_acm".to_string(),
        }],
        ttys: vec![UsbTtyInfo {
            name: "ttyACM0".to_string(),
            driver: "cdc_acm".to_string(),
            major_number: 166,
            minor_number: 0,
        }],
        ..Default::default()
    };
    assert_eq!(classify(&dev), UsbEligibility::Allowed);
    assert!(!is_deny_listed(UsbEligibility::Allowed));
    let fp = fingerprint(&dev);
    assert!(is_valid_fingerprint(&fp));
    assert_eq!(
        container_node_path(UsbKind::Usbfs, 1, 4, ""),
        "bus/usb/001/004"
    );
    assert_eq!(
        container_node_path(UsbKind::Tty, 1, 4, "ttyACM0"),
        "ttyACM0"
    );
    assert!(allows_kind(UsbPolicyMode::SerialOnly, UsbKind::Tty));
    assert!(!allows_kind(UsbPolicyMode::SerialOnly, UsbKind::Usbfs));

    let mut storage = dev.clone();
    storage.interfaces[0].class_code = 0x08;
    assert_eq!(classify(&storage), UsbEligibility::Storage);
    assert!(is_deny_listed(UsbEligibility::Storage));

    let grant_json = format!(
        "{{\"id\":\"1-1\",\"fingerprint\":\"{fp}\",\"kind\":\"tty\",\"node\":\"ttyACM0\"}}"
    );
    let grant = parse_grant_request(&grant_json).unwrap();
    assert_eq!(grant.kind, UsbKind::Tty);
    assert_eq!(grant.node, "ttyACM0");

    let rev = parse_revoke_request("{\"all\":true}").unwrap();
    assert!(rev.all);
    assert!(parse_revoke_request("{\"all\":false}").is_err());

    let pairs = parse_uevent_blob(b"ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/1-1\0").unwrap();
    assert_eq!(uevent_value(&pairs, "ACTION"), Some("add"));

    let inv = UsbInventory {
        supported: true,
        policy: UsbPolicyMode::Full,
        revision: 3,
        hidden: 1,
        devices: vec![dev],
        grants: Vec::new(),
    };
    let rendered = serialize_inventory(&inv);
    assert!(rendered.contains("\"policy\":\"full\""));
    assert!(rendered.contains("\"ttyACM0\""));
}

#[test]
fn workspace_snapshot_validation_sanitization_and_detection() {
    use pockd_protocol::workspace::{
        compute_claude_slug, detect_agent_from_cmdline, detect_agent_from_comm,
        enforce_scrollback_budget, fit_snapshot_to_wire_limit, format_restore_preview_bytes,
        is_allowed_agent, is_safe_cwd, is_valid_agent_session_id, is_valid_uuid, order_tabs,
        parse_restore_options, parse_snapshot, parse_snapshot_action, sanitize_scrollback,
        sanitize_scrollback_line, serialize_restore_reply, serialize_snapshot,
        snapshots_semantically_equal, WorkspaceSnapshot, WorkspaceSnapshotAction, WorkspaceTab,
        MAX_WORKSPACE_SCROLLBACK_LINES, MAX_WORKSPACE_SCROLLBACK_LINE_BYTES, MAX_WORKSPACE_TABS,
        MAX_WORKSPACE_TOTAL_SCROLLBACK_BYTES, MAX_WORKSPACE_WIRE_JSON_BYTES,
        WORKSPACE_SNAPSHOT_SCHEMA,
    };

    for ok in ["claude", "codex", "agy", "gemini"] {
        assert!(is_allowed_agent(ok));
        assert_eq!(detect_agent_from_comm(ok), Some(ok));
    }
    for bad in ["bash", "sh", "rm", "git", "python3", ""] {
        assert!(!is_allowed_agent(bad));
        assert_eq!(detect_agent_from_comm(bad), None);
    }

    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    assert!(is_valid_uuid(uuid));
    assert!(!is_valid_uuid("550e8400-e29b-41d4-a716-44665544000"));
    assert!(!is_valid_uuid("550e8400e29b41d4a7164466554400000000"));
    assert!(!is_valid_uuid("zzzz8400-e29b-41d4-a716-446655440000"));

    assert!(is_valid_agent_session_id("claude", ""));
    assert!(is_valid_agent_session_id("claude", uuid));
    assert!(!is_valid_agent_session_id("claude", "not-a-uuid"));
    assert!(is_valid_agent_session_id("codex", "sess_123.abc-9"));
    assert!(!is_valid_agent_session_id("codex", "--dangerously-skip"));
    assert!(!is_valid_agent_session_id("codex", "id;rm -rf /"));
    assert!(!is_valid_agent_session_id("bash", "anything"));

    assert!(is_safe_cwd("/home/pockd/work/pockd"));
    assert!(!is_safe_cwd(""));
    assert!(!is_safe_cwd("relative/dir"));
    assert!(!is_safe_cwd("/home/pockd/../etc"));
    assert!(!is_safe_cwd("/home/pockd/bad\u{202E}dir"));
    assert!(!is_safe_cwd("/home/pockd/bad\ndir"));
    assert!(!is_safe_cwd(&format!("/{}", "a".repeat(600))));

    assert_eq!(
        sanitize_scrollback_line(
            "\x1b[31merror:\x1b[0m \x1b[2J\x1b]52;c;YWJj\x07\x1bP1$r0m\x1b\\ok\u{202E}\tline   "
        ),
        "\x1b[31merror:\x1b[0m ok line"
    );
    assert_eq!(sanitize_scrollback_line("\x1b[0m   \x1b[39;49m"), "");
    assert_eq!(
        sanitize_scrollback_line("\x1b[?25l\x1b[>0q\x1b[38:2::10:20:30mhi\x1b[0m"),
        "\x1b[38:2::10:20:30mhi\x1b[0m"
    );
    let scrolled = sanitize_scrollback("a\n\x1b[1mb\x1b[0m\n\x1b[0m   \n\n");
    assert_eq!(scrolled, vec!["a", "\x1b[1mb\x1b[0m"]);

    assert_eq!(
        compute_claude_slug("/home/pockd/work/pockd"),
        "-home-pockd-work-pockd"
    );

    assert_eq!(
        detect_agent_from_cmdline(&["/home/pockd/.local/bin/claude", "--resume", uuid]),
        Some(("claude".to_string(), uuid.to_string()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["claude", &format!("--resume={uuid}")]),
        Some(("claude".to_string(), uuid.to_string()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["claude", "--resume", "invalid-id"]),
        Some(("claude".to_string(), String::new()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["node", "/usr/local/bin/codex", "resume", "thread-42"]),
        Some(("codex".to_string(), "thread-42".to_string()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["codex", "resume", "--last"]),
        Some(("codex".to_string(), String::new()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["agy"]),
        Some(("agy".to_string(), String::new()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["/home/pockd/.local/bin/opencode", "--session", "ses_abc123"]),
        Some(("opencode".to_string(), "ses_abc123".to_string()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["opencode", "-s", "ses_1"]),
        Some(("opencode".to_string(), "ses_1".to_string()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["opencode", "--session=ses_2"]),
        Some(("opencode".to_string(), "ses_2".to_string()))
    );
    assert_eq!(
        detect_agent_from_cmdline(&["opencode"]),
        Some(("opencode".to_string(), String::new()))
    );
    assert_eq!(detect_agent_from_cmdline(&["python3", "server.py"]), None);

    let mut heavy_tabs: Vec<WorkspaceTab> = (0..8)
        .map(|i| WorkspaceTab {
            session: format!("tab{i}"),
            cwd: "/home/pockd".to_string(),
            agent: String::new(),
            agent_session_id: String::new(),
            color: String::new(),
            scrollback: (0..180)
                .map(|j| format!("line-{i}-{j}-{}", "x".repeat(80)))
                .collect(),
        })
        .collect();
    enforce_scrollback_budget(&mut heavy_tabs);
    let snap = WorkspaceSnapshot {
        schema: WORKSPACE_SNAPSHOT_SCHEMA,
        saved_at: 1796950000,
        active_tab: "tab1".to_string(),
        tabs: heavy_tabs,
    };
    let wire = serialize_snapshot(&snap);
    assert!(wire.len() < 60000);
    let total_scroll: usize = snap
        .tabs
        .iter()
        .flat_map(|t| t.scrollback.iter())
        .map(|l| l.len())
        .sum();
    assert!(total_scroll <= MAX_WORKSPACE_TOTAL_SCROLLBACK_BYTES);

    let ordered = order_tabs(
        vec![
            WorkspaceTab {
                session: "b".to_string(),
                cwd: "/home/pockd".to_string(),
                ..Default::default()
            },
            WorkspaceTab {
                session: "a".to_string(),
                cwd: "/home/pockd".to_string(),
                ..Default::default()
            },
            WorkspaceTab {
                session: "c".to_string(),
                cwd: "/home/pockd".to_string(),
                ..Default::default()
            },
        ],
        &["c".to_string(), "a".to_string()],
    );
    assert_eq!(
        ordered
            .iter()
            .map(|t| t.session.as_str())
            .collect::<Vec<_>>(),
        vec!["c", "a", "b"]
    );

    let clean = WorkspaceSnapshot {
        schema: WORKSPACE_SNAPSHOT_SCHEMA,
        saved_at: 12345,
        active_tab: "work".to_string(),
        tabs: vec![WorkspaceTab {
            session: "work".to_string(),
            cwd: "/home/pockd/work".to_string(),
            agent: "claude".to_string(),
            agent_session_id: uuid.to_string(),
            color: "blue".to_string(),
            scrollback: vec!["$ cargo test".to_string(), "ok".to_string()],
        }],
    };
    let round = parse_snapshot(&serialize_snapshot(&clean)).unwrap();
    assert!(snapshots_semantically_equal(&clean, &round));
    assert_eq!(round.tabs[0].color, "blue");
    assert!(serialize_restore_reply(&clean.tabs, "work").contains("\"restored\":["));

    assert!(parse_snapshot(
        "{\"schema\":1,\"saved_at\":1,\"active_tab\":\"main\",\"tabs\":[{\"session\":\"main\",\"cwd\":\"/home/pockd\",\"agent\":\"rm\",\"agent_session_id\":\"\",\"scrollback\":[]}]}"
    )
    .is_err());
    assert!(parse_snapshot(
        "{\"schema\":1,\"saved_at\":1,\"active_tab\":\"main\",\"tabs\":[{\"session\":\"main\",\"cwd\":\"/home/pockd\",\"agent\":\"\",\"agent_session_id\":\"\",\"color\":\"neon\",\"scrollback\":[]}]}"
    )
    .is_err());
    assert!(parse_snapshot(
        "{\"schema\":1,\"saved_at\":1,\"active_tab\":\"main\",\"tabs\":[{\"session\":\"main\",\"cwd\":\"/home/../etc\",\"agent\":\"\",\"agent_session_id\":\"\",\"scrollback\":[]}]}"
    )
    .is_err());
    assert!(parse_snapshot(
        "{\"schema\":1,\"saved_at\":1,\"active_tab\":\"main\",\"tabs\":[{\"session\":\"main\",\"cwd\":\"/home/pockd\",\"agent\":\"claude\",\"agent_session_id\":\"bad\",\"scrollback\":[]}]}"
    )
    .is_err());
    assert!(
        parse_snapshot("{\"schema\":2,\"saved_at\":1,\"active_tab\":\"\",\"tabs\":[]}").is_err()
    );

    assert_eq!(
        parse_snapshot_action("").unwrap(),
        WorkspaceSnapshotAction::Get
    );
    assert_eq!(
        parse_snapshot_action("get").unwrap(),
        WorkspaceSnapshotAction::Get
    );
    assert_eq!(
        parse_snapshot_action("clear").unwrap(),
        WorkspaceSnapshotAction::Clear
    );
    let mut expected_colors = std::collections::BTreeMap::new();
    expected_colors.insert("work".to_string(), "emerald".to_string());
    assert_eq!(
        parse_snapshot_action(
            "save {\"active_tab\":\"work\",\"tab_order\":[\"main\",\"work\"],\"tab_colors\":{\"work\":\"emerald\"}}"
        )
        .unwrap(),
        WorkspaceSnapshotAction::Save {
            active_tab: "work".to_string(),
            tab_order: vec!["main".to_string(), "work".to_string()],
            tab_colors: Some(expected_colors),
        }
    );
    assert_eq!(
        parse_snapshot_action("save {\"tab_colors\":{}}").unwrap(),
        WorkspaceSnapshotAction::Save {
            active_tab: String::new(),
            tab_order: Vec::new(),
            tab_colors: Some(std::collections::BTreeMap::new()),
        }
    );
    assert_eq!(
        parse_snapshot_action("save {\"active_tab\":\"work\"}").unwrap(),
        WorkspaceSnapshotAction::Save {
            active_tab: "work".to_string(),
            tab_order: Vec::new(),
            tab_colors: None,
        }
    );
    assert!(parse_snapshot_action("save {\"tab_colors\":{\"work\":\"neon\"}}").is_err());
    assert!(parse_snapshot_action("save {\"tab_order\":[\"-bad\"]}").is_err());
    assert!(parse_snapshot_action("bogus").is_err());

    assert!(parse_restore_options("").unwrap());
    assert!(!parse_restore_options("{\"scrollback\":false}").unwrap());
    assert!(parse_restore_options("{\"scrollback\":true}").unwrap());
    assert!(parse_restore_options("{\"cmd\":\"rm\"}").is_err());

    let preview = String::from_utf8(format_restore_preview_bytes(&[
        "\x1b[31mhi\x1b[0m".to_string(),
        "\x1b[32munclosed".to_string(),
        "\x1b[0m   ".to_string(),
    ]))
    .unwrap();
    assert_eq!(preview, "\x1b[31mhi\x1b[0m\n\x1b[32munclosed\x1b[0m\n");
    assert!(!preview.contains("\x1b[2m"));
    assert!(!preview.contains("previous session"));
    assert!(format_restore_preview_bytes(&["\x1b[0m   ".to_string()]).is_empty());

    let near_cap = format!(
        "{}\x1b[38;2;255;128;0mZ",
        "a".repeat(MAX_WORKSPACE_SCROLLBACK_LINE_BYTES - 4)
    );
    let truncated = sanitize_scrollback_line(&near_cap);
    assert!(truncated.len() <= MAX_WORKSPACE_SCROLLBACK_LINE_BYTES);
    assert!(!truncated.contains('\x1b'));

    let bidi_clean = sanitize_scrollback("a\u{061C}b\u{200E}c\u{2028}d\u{FEFF}e\u{200B}f");
    assert_eq!(bidi_clean, vec!["abcdef".to_string()]);

    let quote_heavy = "\"\\".repeat(90);
    let mut big_tabs = Vec::new();
    for idx in 0..MAX_WORKSPACE_TABS {
        big_tabs.push(WorkspaceTab {
            session: format!("tab-{idx}"),
            cwd: "/home/pockd/project/nested".to_string(),
            agent: "claude".to_string(),
            agent_session_id: "11111111-1111-4111-8111-111111111111".to_string(),
            color: String::new(),
            scrollback: vec![quote_heavy.clone(); MAX_WORKSPACE_SCROLLBACK_LINES],
        });
    }
    let mut big_snap = WorkspaceSnapshot {
        schema: WORKSPACE_SNAPSHOT_SCHEMA,
        saved_at: 1796951234,
        active_tab: "tab-0".to_string(),
        tabs: big_tabs,
    };
    fit_snapshot_to_wire_limit(&mut big_snap);
    let big_wire = serialize_snapshot(&big_snap);
    assert!(big_wire.len() <= MAX_WORKSPACE_WIRE_JSON_BYTES);
    assert!(parse_snapshot(&big_wire).is_ok());
}

#[test]
fn telemetry_proc_parsers_and_serialization() {
    use pockd_protocol::telemetry::{
        compute_cpu_tenths, parse_meminfo_bytes, parse_proc_stat_line, parse_proc_statm_rss_bytes,
        parse_smaps_rollup_pss_bytes, sanitize_comm, serialize_container_stats,
        ContainerProcessStat, ContainerStatsSnapshot,
    };

    assert_eq!(sanitize_comm("claude\u{202E}\tcode"), "claude code");
    assert_eq!(
        sanitize_comm("a".repeat(64).as_str()).len(),
        pockd_protocol::telemetry::MAX_PROCESS_COMM_BYTES
    );

    let stat_line =
        "123 (Web Content (1)) S 1 123 123 0 -1 4194304 10 0 0 0 150 45 0 0 20 0 1 0 99 0 0";
    let (comm, utime, stime) = parse_proc_stat_line(stat_line).unwrap();
    assert_eq!(comm, "Web Content (1)");
    assert_eq!(utime, 150);
    assert_eq!(stime, 45);
    assert!(parse_proc_stat_line("malformed").is_none());

    assert_eq!(
        parse_proc_statm_rss_bytes("1000 250 100 1 0 200 0", 4096),
        Some(250 * 4096)
    );
    assert_eq!(parse_proc_statm_rss_bytes("bad", 4096), None);

    let smaps = "55a0-55b0 ---p 0000 00:00 0 [rollup]\nRss:               1200 kB\nPss:                840 kB\n";
    assert_eq!(parse_smaps_rollup_pss_bytes(smaps), Some(840 * 1024));
    assert_eq!(parse_smaps_rollup_pss_bytes("Rss: 100 kB\n"), None);

    let meminfo =
        "MemTotal:        8000000 kB\nMemFree:         1000000 kB\nMemAvailable:    3500000 kB\n";
    assert_eq!(
        parse_meminfo_bytes(meminfo),
        (8_000_000 * 1024, 3_500_000 * 1024)
    );

    assert_eq!(compute_cpu_tenths(50, 1000, 100, 8), 500);
    assert_eq!(compute_cpu_tenths(999999, 100, 100, 4), 4000);
    assert_eq!(compute_cpu_tenths(0, 1000, 100, 4), 0);

    let snap = ContainerStatsSnapshot {
        process_count: 5,
        cpu_cores: 8,
        cpu_tenths: 142,
        total_rss_bytes: 128 * 1024 * 1024,
        total_pss_bytes: 96 * 1024 * 1024,
        mem_total_bytes: 8 * 1024 * 1024 * 1024,
        mem_available_bytes: 3 * 1024 * 1024 * 1024,
        top: vec![ContainerProcessStat {
            pid: 42,
            comm: "claude".to_string(),
            rss_bytes: 90 * 1024 * 1024,
            cpu_tenths: 120,
        }],
    };
    let wire = serialize_container_stats(&snap);
    assert!(wire.contains("\"process_count\":5"));
    assert!(wire.contains("\"cpu_tenths\":142"));
    assert!(wire.contains("\"comm\":\"claude\""));

    use pockd_protocol::telemetry::{
        parse_proc_net_tcp, parse_socket_inode, serialize_listening_ports, ListeningPort,
    };

    assert_eq!(parse_socket_inode("socket:[987654]"), Some(987654));
    assert_eq!(parse_socket_inode("pipe:[123]"), None);
    assert_eq!(parse_socket_inode("socket:[0]"), None);

    let tcp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1435 00000000:0000 0A 00000000:00000000 00:00000000 00000000  6500        0 44123 1 0\n\
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  6500        0 44124 1 0\n\
   2: 0100007F:0BB8 0100007F:C000 01 00000000:00000000 00:00000000 00000000  6500        0 44125 1 0\n";
    let v4_entries = parse_proc_net_tcp(tcp4, false);
    assert_eq!(v4_entries.len(), 2);
    assert_eq!(v4_entries[0].port, 5173);
    assert_eq!(v4_entries[0].bind, "127.0.0.1");
    assert!(v4_entries[0].loopback);
    assert_eq!(v4_entries[0].inode, 44123);
    assert_eq!(v4_entries[1].port, 8080);
    assert_eq!(v4_entries[1].bind, "0.0.0.0");
    assert!(!v4_entries[1].loopback);

    let tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000001000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  6500        0 55100 1 0\n\
   1: 0000000000000000FFFF00000100007F:1388 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  6500        0 55101 1 0\n\
   2: 00000000000000000000000000000000:1F40 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  6500        0 55102 1 0\n";
    let v6_entries = parse_proc_net_tcp(tcp6, true);
    assert_eq!(v6_entries.len(), 3);
    assert_eq!(v6_entries[0].bind, "::1");
    assert!(v6_entries[0].loopback);
    assert_eq!(v6_entries[0].port, 3000);
    assert_eq!(v6_entries[1].bind, "127.0.0.1");
    assert!(v6_entries[1].loopback);
    assert_eq!(v6_entries[1].port, 5000);
    assert_eq!(v6_entries[2].bind, "::");
    assert!(!v6_entries[2].loopback);
    assert_eq!(v6_entries[2].port, 8000);

    let ports_wire = serialize_listening_ports(&[ListeningPort {
        port: 5173,
        proto: "tcp".to_string(),
        bind: "127.0.0.1".to_string(),
        loopback: true,
        pid: 412,
        comm: "node".to_string(),
    }]);
    assert!(ports_wire.contains("\"port\":5173"));
    assert!(ports_wire.contains("\"loopback\":true"));
}

#[test]
fn phone_control_pep_leases_circuit_breaker_and_audit_chain() {
    use std::collections::BTreeSet;

    use pockd_protocol::bridge::parse_request;
    use pockd_protocol::phone::{
        is_tier4_forbidden_package, is_valid_package_name, parse_audit_record_line,
        parse_bridge_rpc_reply, parse_phone_control_command, parse_phone_stage_write,
        sanitize_display_text, validate_draft_intent_uri, verify_audit_chain, LeaseGrantRequest,
        PhoneAuditRecord, PhoneCategory, PhonePolicyEngine, GENESIS_AUDIT_HASH,
    };

    assert!(is_valid_package_name("com.booking"));
    assert!(is_valid_package_name("org.telegram.messenger"));
    assert!(!is_valid_package_name("booking"));
    assert!(!is_valid_package_name("123.bad"));
    assert!(!is_valid_package_name("com.bad-pkg"));

    assert!(is_tier4_forbidden_package("dev.nonbiri.pockd"));
    assert!(is_tier4_forbidden_package("com.android.settings"));
    assert!(is_tier4_forbidden_package("com.x8bit.bitwarden"));
    assert!(is_tier4_forbidden_package("com.topjohnwu.magisk"));
    assert!(is_tier4_forbidden_package("com.example.mybank.app"));
    assert!(is_tier4_forbidden_package("com.acme.wallet"));
    assert!(!is_tier4_forbidden_package("com.booking"));
    assert!(!is_tier4_forbidden_package("org.telegram.messenger"));

    assert!(validate_draft_intent_uri("geo:35.6812,139.7671?q=ramen").is_ok());
    assert!(validate_draft_intent_uri("https://nonbiri.dev/pockd").is_ok());
    assert!(validate_draft_intent_uri("tel:+15551234567").is_ok());
    assert!(validate_draft_intent_uri("mailto:dev@example.com").is_ok());
    assert!(validate_draft_intent_uri("smsto:+15551234567").is_ok());
    assert!(validate_draft_intent_uri("javascript:alert(1)").is_err());
    assert!(validate_draft_intent_uri("file:///etc/passwd").is_err());
    assert!(validate_draft_intent_uri("intent://foo#Intent;end").is_err());

    assert_eq!(
        sanitize_display_text("ok\u{202E}spoof\u{2066}end\x07", 64, false),
        "okspoofend"
    );

    assert!(parse_request("{\"cmd\":\"phone_rpc\",\"op\":\"device.state\",\"extra\":1}").is_err());
    assert!(parse_request("{\"cmd\":\"phone_rpc\",\"op\":\"unknown.op\"}").is_err());
    assert!(parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"intent.open\",\"params\":{\"action\":\"call\",\"uri\":\"tel:123\"}}"
    )
    .is_err());
    let valid_rpc = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"device.state\",\"params\":{},\"timeout_sec\":30,\"wait\":false,\"session\":\"work\"}",
    )
    .unwrap();
    assert_eq!(valid_rpc.phone_rpc.as_ref().unwrap().op, "device.state");
    assert!(!valid_rpc.phone_rpc.as_ref().unwrap().wait);

    assert!(
        parse_bridge_rpc_reply("{\"id\":\"rpc-1\",\"status\":\"approved\",\"unknown\":1}").is_err()
    );
    assert!(parse_bridge_rpc_reply("{\"id\":\"rpc-1\",\"status\":\"bogus\"}").is_err());
    let reply = parse_bridge_rpc_reply(
        "{\"id\":\"rpc-abc-1\",\"status\":\"approved\",\"data\":{\"percent\":85}}",
    )
    .unwrap();
    assert_eq!(reply.status, "approved");

    let stage = parse_phone_stage_write("0123456789abcdef png 1024").unwrap();
    assert_eq!(stage.file_name, "0123456789abcdef.png");
    assert!(parse_phone_stage_write("nothex png 1024").is_err());
    assert!(parse_phone_stage_write("0123456789abcdef sh 1024").is_err());

    assert!(parse_phone_control_command(
        "lease_grant {\"categories\":[\"ui\"],\"packages\":[\"com.x8bit.bitwarden\"]}"
    )
    .is_err());
    assert!(parse_phone_control_command("enable {\"enabled\":true,\"bad\":1}").is_err());

    let mut engine = PhonePolicyEngine::new();
    engine.set_enabled(true, None);
    assert!(engine
        .enabled_categories
        .contains(&PhoneCategory::Telemetry));
    assert!(engine.enabled_categories.contains(&PhoneCategory::Notify));
    assert!(!engine.enabled_categories.contains(&PhoneCategory::Intents));
    engine.set_enabled(false, None);

    let rpc_state = parse_request("{\"cmd\":\"phone_rpc\",\"op\":\"device.state\"}")
        .unwrap()
        .phone_rpc
        .unwrap();
    let err = engine.evaluate_rpc(&rpc_state, 1000, 1000).unwrap_err();
    assert_eq!(err.code, "E_DISABLED");

    let mut cats = BTreeSet::new();
    cats.insert(PhoneCategory::Telemetry);
    cats.insert(PhoneCategory::Intents);
    cats.insert(PhoneCategory::Clipboard);
    engine.set_enabled(true, Some(cats));
    assert!(engine.evaluate_rpc(&rpc_state, 1000, 1000).is_ok());

    let rpc_clip = parse_request("{\"cmd\":\"phone_rpc\",\"op\":\"clipboard.read\"}")
        .unwrap()
        .phone_rpc
        .unwrap();
    assert_eq!(
        engine.evaluate_rpc(&rpc_clip, 1000, 1000).unwrap_err().code,
        "E_NO_LEASE"
    );

    let mut lease_cats = BTreeSet::new();
    lease_cats.insert(PhoneCategory::Clipboard);
    let lease = engine
        .grant_lease(
            LeaseGrantRequest {
                categories: lease_cats,
                packages: BTreeSet::new(),
                ttl_sec: 60,
                max_calls: 2,
                revoke_on_screen_lock: true,
                chat_scope: None,
                location_precision: None,
            },
            1000,
        )
        .unwrap();
    let dec = engine.evaluate_rpc(&rpc_clip, 1000, 2000).unwrap();
    assert_eq!(dec.lease_id, lease.id);
    assert!(dec.requires_approval);
    assert!(engine.evaluate_rpc(&rpc_clip, 1000, 3000).is_ok());
    assert_eq!(
        engine.evaluate_rpc(&rpc_clip, 1000, 4000).unwrap_err().code,
        "E_NO_LEASE"
    );

    let mut lease2_cats = BTreeSet::new();
    lease2_cats.insert(PhoneCategory::Clipboard);
    engine
        .grant_lease(
            LeaseGrantRequest {
                categories: lease2_cats,
                packages: BTreeSet::new(),
                ttl_sec: 300,
                max_calls: 10,
                revoke_on_screen_lock: true,
                chat_scope: None,
                location_precision: None,
            },
            5000,
        )
        .unwrap();
    let rpc_t4 = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"intent.open\",\"params\":{\"action\":\"view\",\"uri\":\"https://example.com\",\"package\":\"com.x8bit.bitwarden\"}}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    assert!(
        !engine
            .evaluate_rpc(&rpc_t4, 1000, 6000)
            .unwrap_err()
            .circuit_breaker_tripped
    );
    assert!(
        !engine
            .evaluate_rpc(&rpc_t4, 1000, 7000)
            .unwrap_err()
            .circuit_breaker_tripped
    );
    let third = engine.evaluate_rpc(&rpc_t4, 1000, 8000).unwrap_err();
    assert_eq!(third.code, "E_TIER4_FORBIDDEN");
    assert!(third.circuit_breaker_tripped);
    assert!(engine.leases.is_empty());

    let mut rec1 = PhoneAuditRecord {
        seq: 1,
        ts: 100,
        prev_hash: GENESIS_AUDIT_HASH.to_string(),
        event: "rpc_dispatched".to_string(),
        op: "device.state".to_string(),
        tier: 0,
        decision: "dispatched".to_string(),
        code: String::new(),
        caller_pid: 42,
        caller_comm: "claude".to_string(),
        package: String::new(),
        lease_id: String::new(),
        tainted: false,
        redactions: 0,
        hash: String::new(),
    };
    rec1.hash = rec1.compute_hash();
    let mut rec2 = PhoneAuditRecord {
        seq: 2,
        ts: 101,
        prev_hash: rec1.hash.clone(),
        event: "rpc_reply".to_string(),
        op: "device.state".to_string(),
        tier: 0,
        decision: "approved".to_string(),
        code: String::new(),
        caller_pid: 42,
        caller_comm: "claude".to_string(),
        package: String::new(),
        lease_id: String::new(),
        tainted: false,
        redactions: 0,
        hash: String::new(),
    };
    rec2.hash = rec2.compute_hash();
    let parsed1 = parse_audit_record_line(&rec1.to_json()).unwrap();
    let parsed2 = parse_audit_record_line(&rec2.to_json()).unwrap();
    assert!(verify_audit_chain(&[parsed1.clone(), parsed2.clone()]));
    let mut tampered = parsed2;
    tampered.decision = "denied".to_string();
    assert!(!verify_audit_chain(&[parsed1, tampered]));
}

#[test]
fn phone_otp_scrubber_redacts_secrets_and_preserves_normal_numbers() {
    use pockd_protocol::json::parse_json;
    use pockd_protocol::phone_scrub::{scrub_json_value, scrub_text};

    let pem_hdr = format!("{}PRIVATE KEY-----", "-----BEGIN ");
    let pem_ftr = format!("{}PRIVATE KEY-----", "-----END ");
    let pem_sample = format!("key:\n{pem_hdr}\nMIIBVQIBADANBgkqhkiG9w0\n{pem_ftr}\ndone");
    let (pem_out, pem_counts) = scrub_text(&pem_sample);
    assert!(pem_out.contains("[REDACTED:PRIVATE_KEY]"));
    assert!(!pem_out.contains("MIIBVQIBADANBgkqhkiG9w0"));
    assert_eq!(pem_counts.get("PRIVATE_KEY"), Some(&1));

    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    );
    let (jwt_out, jwt_counts) = scrub_text(&format!("token={jwt}"));
    assert!(jwt_out.contains("[REDACTED:JWT]"));
    assert!(!jwt_out.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert_eq!(jwt_counts.get("JWT"), Some(&1));

    let api_tok = format!("{}{}", "sk-", "proj-1234567890abcdefghij123456");
    let gh_tok = format!("{}{}", "ghp_", "0123456789abcdefghijklmnopqrstuvwxyz");
    let (key_out, key_counts) = scrub_text(&format!("use {api_tok} and {gh_tok}"));
    assert!(!key_out.contains("1234567890abcdefghij"));
    assert!(!key_out.contains("0123456789abcdefghijklmnopqrstuvwxyz"));
    assert_eq!(key_counts.get("SECRET"), Some(&2));

    let pan = ["4532", "0151", "1283", "0366"].join(" ");
    let not_pan = ["4532", "0151", "1283", "0365"].join(" ");
    let (pan_out, pan_counts) = scrub_text(&format!("card {pan} ref {not_pan}"));
    assert!(pan_out.contains("[REDACTED:PAN]"));
    assert!(!pan_out.contains("4532 0151 1283 0366"));
    assert!(pan_out.contains("4532 0151 1283 0365"));
    assert_eq!(pan_counts.get("PAN"), Some(&1));

    let (en_out, en_counts) = scrub_text("Your verification code is 482910. Do not share.");
    assert!(en_out.contains("[REDACTED:OTP]"));
    assert!(!en_out.contains("482910"));
    assert_eq!(en_counts.get("OTP"), Some(&1));

    let (split_out, split_counts) = scrub_text("Google G-849201 and OTP: 123-456");
    assert!(!split_out.contains("849201"));
    assert!(!split_out.contains("123-456"));
    assert_eq!(split_counts.get("OTP"), Some(&2));

    let (ru_out, ru_counts) = scrub_text("Код подтверждения: 739204 для входа");
    assert!(ru_out.contains("[REDACTED:OTP]"));
    assert!(!ru_out.contains("739204"));
    assert_eq!(ru_counts.get("OTP"), Some(&1));

    let (ja_out, ja_counts) = scrub_text("認証コードは 654321 です");
    assert!(ja_out.contains("[REDACTED:OTP]"));
    assert!(!ja_out.contains("654321"));
    assert_eq!(ja_counts.get("OTP"), Some(&1));

    let normal = "Meet at 14:30 in room 2045, budget is 12000 yen on 2026-12-16.";
    let (normal_out, normal_counts) = scrub_text(normal);
    assert_eq!(normal_out, normal);
    assert!(normal_counts.is_empty());

    let doc = parse_json(
        "{\"package\":\"org.telegram.messenger\",\"messages\":[{\"sender\":\"Bot\",\"text\":\"Login code: 908172\"}]}",
    )
    .unwrap();
    let (scrubbed_doc, counts) = scrub_json_value(&doc);
    assert_eq!(counts.get("OTP"), Some(&1));
    let serialized = pockd_protocol::json::serialize_json_value(&scrubbed_doc);
    assert!(serialized.contains("[REDACTED:OTP]"));
    assert!(!serialized.contains("908172"));

    let cross_field_notif = parse_json(
        "{\"notifications\":[{\"package\":\"com.google.android.apps.messaging\",\"conversation_id\":\"123456\",\"title\":\"Verification Code\",\"text\":\"482910\"},{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"789012\",\"title\":\"Alice\",\"text\":\"Meet in room 2045\"}]}",
    )
    .unwrap();
    let (scrubbed_notif, notif_counts) = scrub_json_value(&cross_field_notif);
    assert_eq!(notif_counts.get("OTP"), Some(&1));
    let notif_wire = pockd_protocol::json::serialize_json_value(&scrubbed_notif);
    assert!(!notif_wire.contains("482910"));
    assert!(notif_wire.contains("\"conversation_id\":\"123456\""));
    assert!(notif_wire.contains("Meet in room 2045"));

    let cross_node_tree = parse_json(
        "{\"package\":\"com.example.authapp\",\"nodes\":[{\"id\":\"n1\",\"text\":\"Enter your 2FA code\"},{\"id\":\"n2\",\"text\":\"654321\"},{\"id\":\"n3\",\"desc\":\"123-456\"}]}",
    )
    .unwrap();
    let (scrubbed_tree, tree_counts) = scrub_json_value(&cross_node_tree);
    assert_eq!(tree_counts.get("OTP"), Some(&2));
    let tree_wire = pockd_protocol::json::serialize_json_value(&scrubbed_tree);
    assert!(!tree_wire.contains("654321"));
    assert!(!tree_wire.contains("123-456"));
    assert!(tree_wire.contains("\"id\":\"n2\""));

    let split_chat = parse_json(
        "{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"555666\",\"title\":\"Telegram\",\"messages\":[{\"sender\":\"Telegram\",\"text\":\"Login verification code follows\"},{\"sender\":\"Telegram\",\"text\":\"918273\"}]}",
    )
    .unwrap();
    let (scrubbed_chat, chat_counts) = scrub_json_value(&split_chat);
    assert_eq!(chat_counts.get("OTP"), Some(&1));
    let chat_wire = pockd_protocol::json::serialize_json_value(&scrubbed_chat);
    assert!(!chat_wire.contains("918273"));
    assert!(chat_wire.contains("\"conversation_id\":\"555666\""));
}

#[test]
fn phone_chat_scoped_reply_and_taint_latch_enforcement() {
    use pockd_protocol::bridge::parse_request;
    use pockd_protocol::phone::{
        parse_phone_control_command, ChatScopeLease, LeaseGrantRequest, PhoneCategory,
        PhonePolicyEngine,
    };
    use std::collections::BTreeSet;

    assert!(parse_phone_control_command(
        "lease_grant {\"categories\":[\"chat\"],\"packages\":[\"org.telegram.messenger\"],\"chat_scope\":{\"package\":\"com.x8bit.bitwarden\",\"conversation_id\":\"c1\",\"max_messages\":3}}"
    )
    .is_err());

    let mut engine = PhonePolicyEngine::new();
    let mut cats = BTreeSet::new();
    cats.insert(PhoneCategory::Notify);
    cats.insert(PhoneCategory::Chat);
    cats.insert(PhoneCategory::Intents);
    engine.set_enabled(true, Some(cats));

    let rpc_notify = parse_request("{\"cmd\":\"phone_rpc\",\"op\":\"notify.list\"}")
        .unwrap()
        .phone_rpc
        .unwrap();
    assert_eq!(
        engine
            .evaluate_rpc(&rpc_notify, 1000, 1000)
            .unwrap_err()
            .code,
        "E_NO_LEASE"
    );

    let mut lease_cats = BTreeSet::new();
    lease_cats.insert(PhoneCategory::Chat);
    lease_cats.insert(PhoneCategory::Notify);
    let mut pkgs = BTreeSet::new();
    pkgs.insert("org.telegram.messenger".to_string());
    engine
        .grant_lease(
            LeaseGrantRequest {
                categories: lease_cats,
                packages: pkgs,
                ttl_sec: 300,
                max_calls: 20,
                revoke_on_screen_lock: true,
                chat_scope: Some(ChatScopeLease {
                    package: "org.telegram.messenger".to_string(),
                    conversation_id: "conv_42".to_string(),
                    max_messages: 2,
                    used_messages: 0,
                }),
                location_precision: None,
            },
            1000,
        )
        .unwrap();

    let rpc_draft = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"chat.reply\",\"params\":{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"conv_42\",\"text\":\"On my way\"}}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    let draft_dec = engine.evaluate_rpc(&rpc_draft, 1000, 2000).unwrap();
    assert!(draft_dec.requires_approval);
    assert!(!draft_dec.auto_reply);

    let rpc_auto = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"chat.reply\",\"params\":{\"package\":\"org.telegram.messenger\",\"conversation_id\":\"conv_42\",\"text\":\"See you\",\"mode\":\"auto\"},\"session\":\"writer\"}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    let auto_dec = engine.evaluate_rpc(&rpc_auto, 1000, 3000).unwrap();
    assert!(!auto_dec.requires_approval);
    assert!(auto_dec.auto_reply);

    engine.arm_taint(1000, "org.telegram.messenger", "conv_42", "chat.read", 3500);
    let same_conv_dec = engine.evaluate_rpc(&rpc_auto, 1000, 4000).unwrap();
    assert!(same_conv_dec.auto_reply);

    assert_eq!(
        engine.evaluate_rpc(&rpc_auto, 1000, 4500).unwrap_err().code,
        "E_NO_SCOPED_CHAT_LEASE"
    );

    let mut lease2_cats = BTreeSet::new();
    lease2_cats.insert(PhoneCategory::Chat);
    let mut pkgs2 = BTreeSet::new();
    pkgs2.insert("org.telegram.messenger".to_string());
    engine
        .grant_lease(
            LeaseGrantRequest {
                categories: lease2_cats,
                packages: pkgs2,
                ttl_sec: 300,
                max_calls: 10,
                revoke_on_screen_lock: true,
                chat_scope: Some(ChatScopeLease {
                    package: "org.telegram.messenger".to_string(),
                    conversation_id: "conv_42".to_string(),
                    max_messages: 5,
                    used_messages: 0,
                }),
                location_precision: None,
            },
            70_000,
        )
        .unwrap();

    engine.arm_taint(
        1000,
        "org.telegram.messenger",
        "conv_99",
        "chat.read",
        70_100,
    );
    assert_eq!(
        engine
            .evaluate_rpc(&rpc_auto, 1000, 70_200)
            .unwrap_err()
            .code,
        "E_CROSS_APP_TAINT"
    );

    engine.arm_taint(1000, "com.whatsapp", "wa_1", "chat.read", 130_000);
    engine.arm_taint(
        1000,
        "org.telegram.messenger",
        "conv_42",
        "chat.read",
        130_050,
    );
    assert_eq!(
        engine
            .evaluate_rpc(&rpc_auto, 1000, 130_100)
            .unwrap_err()
            .code,
        "E_CROSS_APP_TAINT"
    );
    let tainted_draft = engine.evaluate_rpc(&rpc_draft, 1000, 130_200).unwrap();
    assert!(tainted_draft.requires_approval);
    assert!(tainted_draft.requires_biometric);
    assert!(tainted_draft.taint.active);

    let rpc_intent = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"intent.open\",\"params\":{\"action\":\"view\",\"uri\":\"https://example.com\"},\"session\":\"other-session\"}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    let tainted_intent = engine.evaluate_rpc(&rpc_intent, 1000, 130_300).unwrap();
    assert!(tainted_intent.requires_approval);

    for uid in 2000u32..2100u32 {
        engine.arm_taint(uid, "com.whatsapp", "c1", "chat.read", 140_000 + uid as i64);
    }
    assert!(engine.taints.len() <= pockd_protocol::phone::MAX_TAINT_ENTRIES);
}

#[test]
fn phone_ui_toctou_flag_secure_approval_lock_and_biometric_attestation() {
    use pockd_protocol::bridge::parse_request;
    use pockd_protocol::json::parse_json;
    use pockd_protocol::phone::{
        parse_biometric_attestation, parse_dumpsys_window_secure, LeaseGrantRequest, PhoneCategory,
        PhonePolicyEngine, SecureWindowProbe,
    };
    use std::collections::BTreeSet;

    assert!(parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"ui.swipe\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":7,\"x1\":500,\"y1\":500,\"x2\":505,\"y2\":505}}"
    )
    .is_err());
    let valid_swipe = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"ui.swipe\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":7,\"x1\":500,\"y1\":900,\"x2\":500,\"y2\":300}}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();

    let mut engine = PhonePolicyEngine::new();
    let mut cats = BTreeSet::new();
    cats.insert(PhoneCategory::Ui);
    engine.set_enabled(true, Some(cats));

    let mut lease_cats = BTreeSet::new();
    lease_cats.insert(PhoneCategory::Ui);
    let mut pkgs = BTreeSet::new();
    pkgs.insert("com.booking".to_string());
    engine
        .grant_lease(
            LeaseGrantRequest {
                categories: lease_cats,
                packages: pkgs,
                ttl_sec: 300,
                max_calls: 30,
                revoke_on_screen_lock: true,
                chat_scope: None,
                location_precision: None,
            },
            1000,
        )
        .unwrap();

    let tap_req = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"ui.tap\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":7,\"x\":540,\"y\":600}}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    assert_eq!(
        engine.evaluate_rpc(&tap_req, 1000, 2000).unwrap_err().code,
        "E_TOCTOU_NO_SNAPSHOT"
    );

    engine.record_ui_window("com.booking", 7, true, 2100);
    assert_eq!(
        engine
            .evaluate_rpc(&tap_req, 1000, 65_000)
            .unwrap_err()
            .code,
        "E_PROTECTED_WINDOW"
    );

    engine.record_ui_window("com.booking", 8, false, 66_000);
    assert_eq!(
        engine
            .evaluate_rpc(&tap_req, 1000, 130_000)
            .unwrap_err()
            .code,
        "E_TOCTOU_STALE"
    );

    engine.record_ui_window("com.booking", 8, false, 130_500);
    assert_eq!(
        engine
            .evaluate_rpc(&tap_req, 1000, 131_000)
            .unwrap_err()
            .code,
        "E_TOCTOU_WINDOW_CHANGED"
    );

    engine.record_ui_window("com.booking", 7, false, 195_000);
    let ok_dec = engine.evaluate_rpc(&tap_req, 1000, 196_000).unwrap();
    assert!(!ok_dec.requires_approval);
    assert!(!ok_dec.requires_biometric);

    engine.approval_ui_active = true;
    assert_eq!(
        engine
            .evaluate_rpc(&tap_req, 1000, 197_000)
            .unwrap_err()
            .code,
        "E_APPROVAL_ACTIVE"
    );
    engine.approval_ui_active = false;

    engine.record_ui_window("com.booking", 7, false, 259_000);
    let pay_tap = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"ui.tap\",\"params\":{\"expected_package\":\"com.booking\",\"window_generation\":7,\"text\":\"Complete Booking\"}}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    let pay_dec = engine.evaluate_rpc(&pay_tap, 1000, 260_000).unwrap();
    assert!(pay_dec.requires_approval);
    assert!(pay_dec.requires_biometric);

    engine.arm_taint(1000, "com.whatsapp", "wa_1", "chat.read", 260_500);
    let tainted_swipe = engine.evaluate_rpc(&valid_swipe, 1000, 261_000).unwrap();
    assert!(tainted_swipe.requires_approval);
    assert!(tainted_swipe.requires_biometric);

    assert!(parse_biometric_attestation(None, "rpc-1", "ui.tap", "nonce123").is_err());
    let unsigned_dc = parse_json(
        "{\"alg\":\"DEVICE_CREDENTIAL\",\"rpc_id\":\"rpc-1\",\"op\":\"ui.tap\",\"nonce\":\"nonce123\",\"validity_sec\":0}",
    )
    .unwrap();
    assert!(
        parse_biometric_attestation(Some(&unsigned_dc), "rpc-1", "ui.tap", "nonce123").is_err()
    );
    let bad_nonce = parse_json(
        "{\"alg\":\"ES256\",\"rpc_id\":\"rpc-1\",\"op\":\"ui.tap\",\"nonce\":\"wrong\",\"validity_sec\":0,\"pubkey_b64\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"sig_b64\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\"}",
    )
    .unwrap();
    assert!(parse_biometric_attestation(Some(&bad_nonce), "rpc-1", "ui.tap", "nonce123").is_err());
    let bad_op = parse_json(
        "{\"alg\":\"ES256\",\"rpc_id\":\"rpc-1\",\"op\":\"chat.reply\",\"nonce\":\"nonce123\",\"validity_sec\":0,\"pubkey_b64\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"sig_b64\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\"}",
    )
    .unwrap();
    assert!(parse_biometric_attestation(Some(&bad_op), "rpc-1", "ui.tap", "nonce123").is_err());
    let bad_val = parse_json(
        "{\"alg\":\"ES256\",\"rpc_id\":\"rpc-1\",\"op\":\"ui.tap\",\"nonce\":\"nonce123\",\"validity_sec\":30,\"pubkey_b64\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"sig_b64\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\"}",
    )
    .unwrap();
    assert!(parse_biometric_attestation(Some(&bad_val), "rpc-1", "ui.tap", "nonce123").is_err());
    let good_att = parse_json(
        "{\"alg\":\"ES256\",\"rpc_id\":\"rpc-1\",\"op\":\"ui.tap\",\"nonce\":\"nonce123\",\"validity_sec\":0,\"pubkey_b64\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"sig_b64\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\"}",
    )
    .unwrap();
    assert!(parse_biometric_attestation(Some(&good_att), "rpc-1", "ui.tap", "nonce123").is_ok());

    let dumpsys_clear = "\
  Window #0 Window{aaa u0 StatusBar}:\n\
    mAttrs={ty=STATUS_BAR fl=LAYOUT_IN_SCREEN}\n\
    isOnScreen=true\n\
    isVisible=true\n\
  Window #1 Window{bbb u0 com.booking/Main}:\n\
    mAttrs={ty=BASE_APPLICATION fl=LAYOUT_IN_SCREEN HARDWARE_ACCELERATED}\n\
    isOnScreen=true\n\
    isVisible=true\n\
  Window #2 Window{ccc u0 com.bank/Hidden}:\n\
    mAttrs={ty=BASE_APPLICATION fl=LAYOUT_IN_SCREEN SECURE}\n\
    isOnScreen=false\n\
    isVisible=false\n";
    assert_eq!(
        parse_dumpsys_window_secure(dumpsys_clear),
        SecureWindowProbe::Clear
    );

    let dumpsys_sec = "\
  Window #1 Window{bbb u0 com.example.secure/Auth}:\n\
    mAttrs={ty=BASE_APPLICATION\n\
      fl=LAYOUT_IN_SCREEN SECURE HARDWARE_ACCELERATED}\n\
    isOnScreen=true\n\
    isVisible=true\n";
    assert!(matches!(
        parse_dumpsys_window_secure(dumpsys_sec),
        SecureWindowProbe::SecureVisible { .. }
    ));

    let dumpsys_hex_sec = "\
  Window #0 Window{ddd u0 com.example.hex/Screen}:\n\
    mAttrs={ty=BASE_APPLICATION fl=0x81012000}\n\
    mViewVisibility=0x0 mHasSurface=true\n";
    assert!(matches!(
        parse_dumpsys_window_secure(dumpsys_hex_sec),
        SecureWindowProbe::SecureVisible { .. }
    ));

    assert!(matches!(
        parse_dumpsys_window_secure(""),
        SecureWindowProbe::Unavailable(_)
    ));
}

#[test]
fn phone_location_precision_and_appfunctions_pep() {
    use pockd_protocol::bridge::parse_request;
    use pockd_protocol::phone::{
        parse_phone_control_command, LeaseGrantRequest, PhoneCategory, PhonePolicyEngine,
    };
    use std::collections::BTreeSet;

    assert!(parse_phone_control_command(
        "lease_grant {\"categories\":[\"location\"],\"location_precision\":\"pinpoint\"}"
    )
    .is_err());

    let mut engine = PhonePolicyEngine::new();
    let mut cats = BTreeSet::new();
    cats.insert(PhoneCategory::Location);
    cats.insert(PhoneCategory::AppFunctions);
    engine.set_enabled(true, Some(cats));

    let mut loc_cats = BTreeSet::new();
    loc_cats.insert(PhoneCategory::Location);
    engine
        .grant_lease(
            LeaseGrantRequest {
                categories: loc_cats,
                packages: BTreeSet::new(),
                ttl_sec: 300,
                max_calls: 10,
                revoke_on_screen_lock: true,
                chat_scope: None,
                location_precision: Some("coarse".to_string()),
            },
            1000,
        )
        .unwrap();

    let coarse_req = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"location.get\",\"params\":{\"precision\":\"coarse\"}}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    let coarse_dec = engine.evaluate_rpc(&coarse_req, 1000, 2000).unwrap();
    assert_eq!(coarse_dec.location_precision, "coarse");

    let fine_req = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"location.get\",\"params\":{\"precision\":\"fine\"}}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    assert_eq!(
        engine.evaluate_rpc(&fine_req, 1000, 3000).unwrap_err().code,
        "E_LOCATION_PRECISION_DENIED"
    );

    let mut af_cats = BTreeSet::new();
    af_cats.insert(PhoneCategory::AppFunctions);
    let mut pkgs = BTreeSet::new();
    pkgs.insert("com.google.android.apps.maps".to_string());
    engine
        .grant_lease(
            LeaseGrantRequest {
                categories: af_cats,
                packages: pkgs,
                ttl_sec: 300,
                max_calls: 10,
                revoke_on_screen_lock: true,
                chat_scope: None,
                location_precision: None,
            },
            4000,
        )
        .unwrap();

    let af_exec = parse_request(
        "{\"cmd\":\"phone_rpc\",\"op\":\"appfunction.execute\",\"params\":{\"package\":\"com.google.android.apps.maps\",\"function_id\":\"maps.search\",\"arguments\":{\"query\":\"ramen\"}}}",
    )
    .unwrap()
    .phone_rpc
    .unwrap();
    let af_dec = engine.evaluate_rpc(&af_exec, 1000, 5000).unwrap();
    assert!(af_dec.requires_approval);
    assert!(af_dec.requires_biometric);
}
