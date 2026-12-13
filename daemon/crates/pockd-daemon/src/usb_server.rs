// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use pockd_protocol::json::json_quote;
use pockd_protocol::protocol::{
    epoch_seconds_now, monotonic_ms_now, sanitize_diagnostic, sanitize_message,
};
use pockd_protocol::usb_policy::{
    allows_kind, classify, container_node_path, find_tty, fingerprint, is_acceptable_node,
    is_valid_sysname, kind_name, parse_grant_request, parse_revoke_request, serialize_grant,
    serialize_inventory, serialize_revoke, UsbEligibility, UsbGrant, UsbInventory, UsbKind,
    UsbNodeSpec, UsbPolicyMode, UsbUevent,
};

use crate::server::DaemonInner;

fn extract_usb_sysname_from_devpath(devpath: &str) -> String {
    let mut end = devpath.len();
    while end > 0 {
        while end > 0 && devpath.as_bytes()[end - 1] == b'/' {
            end -= 1;
        }
        if end == 0 {
            break;
        }
        let slice = &devpath[..end];
        let slash = slice.rfind('/');
        let start = slash.map(|i| i + 1).unwrap_or(0);
        let segment = &devpath[start..end];
        if is_valid_sysname(segment) {
            return segment.to_string();
        }
        match slash {
            Some(pos) => end = pos,
            None => break,
        }
    }
    String::new()
}

impl DaemonInner {
    pub fn usb_policy_mode(&self) -> UsbPolicyMode {
        if !self.config.runtime.usb_enabled || !self.usb_supported {
            return UsbPolicyMode::Off;
        }
        let allow_sudo = self.runtime.lock().unwrap().active_allow_sudo();
        if allow_sudo {
            UsbPolicyMode::Full
        } else {
            UsbPolicyMode::SerialOnly
        }
    }

    pub fn publish_usb_event(&self, action: &str, id: &str, kind: UsbKind, revision: u64) {
        let ts = epoch_seconds_now();
        let event = format!(
            "{{\"event\":\"usb\",\"action\":{},\"id\":{},\"kind\":{},\"revision\":{},\"ts\":{}}}",
            json_quote(action),
            json_quote(id),
            json_quote(kind_name(kind)),
            revision,
            ts
        );
        self.event_bus.publish(&event);
    }

    pub fn usb_test_node_major(&self) -> u32 {
        #[cfg(feature = "test-hooks")]
        {
            self.config.runtime.usb_test_node_major
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            0
        }
    }

    pub fn handle_usb_list(&self, argument: &str) -> Result<String, String> {
        if !argument.is_empty() {
            return Err("USB_LIST takes no argument".to_string());
        }
        if !self.config.runtime.usb_enabled {
            return Err("usb passthrough is disabled".to_string());
        }
        if !self.usb_supported {
            return Err("usb passthrough is not supported on this kernel".to_string());
        }
        let _guard = self.usb_mutex.lock().unwrap();
        let (mut devices, hidden) = self.usb_sysfs.enumerate()?;
        let now = monotonic_ms_now();
        let mut grants = self.usb_grants.snapshot();
        for g in &mut grants {
            g.since_monotonic_ms = (now - g.since_monotonic_ms).max(0);
        }
        for dev in &mut devices {
            dev.granted = self.usb_grants.contains(&dev.sysname);
        }
        let inv = UsbInventory {
            supported: true,
            policy: self.usb_policy_mode(),
            revision: self.usb_grants.revision(),
            hidden,
            devices,
            grants,
        };
        Ok(serialize_inventory(&inv))
    }

    pub fn handle_usb_grant(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> Result<String, String> {
        if !self.config.runtime.usb_enabled {
            return Err("usb passthrough is disabled".to_string());
        }
        if !self.usb_supported {
            return Err("usb passthrough is not supported on this kernel".to_string());
        }
        if !mutually_authenticated {
            return Err("mutual authentication required for usb grants".to_string());
        }
        if argument.is_empty() {
            return Err("expected USB_GRANT <json>".to_string());
        }
        let req = parse_grant_request(argument)?;
        let _mutation = self.begin_mutation()?;
        let _usb_guard = self.usb_mutex.lock().unwrap();

        let (running, policy, uid, gid) = {
            let mut rt = self.runtime.lock().unwrap();
            let run = rt.running();
            let allow_sudo = rt.active_allow_sudo();
            let pol = if allow_sudo {
                UsbPolicyMode::Full
            } else {
                UsbPolicyMode::SerialOnly
            };
            (
                run,
                pol,
                rt.config().container_uid,
                rt.config().container_gid,
            )
        };
        if !running {
            return Err("container is not running".to_string());
        }
        if !allows_kind(policy, req.kind) {
            return Err(
                "raw usb access is refused in lockdown mode, grant the serial port instead"
                    .to_string(),
            );
        }
        let device = self.usb_sysfs.read_device(&req.sysname)?;
        match classify(&device) {
            UsbEligibility::Allowed => {}
            UsbEligibility::ClassNotAllowed => {
                return Err("usb device class is not eligible for passthrough".to_string());
            }
            _ => {
                return Err("unknown usb device".to_string());
            }
        }
        let fp = fingerprint(&device);
        if fp != req.fingerprint {
            return Err("usb device changed since it was listed".to_string());
        }

        let (sysfs_major, sysfs_minor, tty_name) = match req.kind {
            UsbKind::Tty => {
                let Some(tty) = find_tty(&device, &req.node) else {
                    return Err("usb node does not belong to this device".to_string());
                };
                (tty.major_number, tty.minor_number, tty.name.clone())
            }
            UsbKind::Usbfs => (device.major_number, device.minor_number, String::new()),
        };

        if self.usb_grants.contains(&device.sysname) {
            return Err("usb device is already granted".to_string());
        }
        if self.usb_grants.len() >= self.config.runtime.usb_max_grants {
            return Err("too many usb grants, revoke one first".to_string());
        }

        let (node_stat, host_path) = self
            .usb_sysfs
            .stat_host_node(&device, req.kind, &tty_name)?;
        is_acceptable_node(
            &node_stat,
            sysfs_major,
            sysfs_minor,
            req.kind,
            self.usb_test_node_major(),
        )?;

        let spec = UsbNodeSpec {
            kind: req.kind,
            busnum: device.busnum,
            devnum: device.devnum,
            major_number: sysfs_major,
            minor_number: sysfs_minor,
            tty_name: tty_name.clone(),
        };
        let label = self.runtime.lock().unwrap().create_usb_node(&spec)?;

        let recheck_ok = self
            .usb_sysfs
            .read_device(&req.sysname)
            .is_ok_and(|after| fingerprint(&after) == fp);
        if !recheck_ok {
            let _ = self.runtime.lock().unwrap().remove_usb_node(&spec);
            return Err("usb device disappeared while granting".to_string());
        }

        let grant = UsbGrant {
            sysname: device.sysname.clone(),
            fingerprint: fp,
            container_node: container_node_path(req.kind, device.busnum, device.devnum, &tty_name),
            host_node: host_path,
            label,
            id_vendor: device.id_vendor.clone(),
            id_product: device.id_product.clone(),
            tty_name,
            devpath: device.devpath.clone(),
            kind: req.kind,
            busnum: device.busnum,
            devnum: device.devnum,
            major_number: sysfs_major,
            minor_number: sysfs_minor,
            since_monotonic_ms: monotonic_ms_now(),
        };

        if let Err(err) = self
            .usb_grants
            .insert(grant.clone(), self.config.runtime.usb_max_grants)
        {
            let _ = self.runtime.lock().unwrap().remove_usb_node(&spec);
            return Err(err);
        }
        let revision = self.usb_grants.bump_revision();
        self.publish_usb_event("granted", &grant.sysname, grant.kind, revision);
        Ok(serialize_grant(&grant, revision, uid, gid))
    }

    pub fn handle_usb_revoke(
        &self,
        argument: &str,
        mutually_authenticated: bool,
    ) -> Result<String, String> {
        if !self.config.runtime.usb_enabled {
            return Err("usb passthrough is disabled".to_string());
        }
        if !self.usb_supported {
            return Err("usb passthrough is not supported on this kernel".to_string());
        }
        if !mutually_authenticated {
            return Err("mutual authentication required for usb grants".to_string());
        }
        if argument.is_empty() {
            return Err("expected USB_REVOKE <json>".to_string());
        }
        let req = parse_revoke_request(argument)?;
        let _mutation = self.begin_mutation()?;
        let _usb_guard = self.usb_mutex.lock().unwrap();

        let targets: Vec<UsbGrant> = if req.all {
            self.usb_grants.snapshot()
        } else {
            self.usb_grants.find(&req.sysname).into_iter().collect()
        };

        let mut revoked = 0usize;
        let mut holders = Vec::new();
        let mut stale = Vec::new();
        let mut revision = self.usb_grants.revision();

        for grant in targets {
            let spec = UsbNodeSpec {
                kind: grant.kind,
                busnum: grant.busnum,
                devnum: grant.devnum,
                major_number: grant.major_number,
                minor_number: grant.minor_number,
                tty_name: grant.tty_name.clone(),
            };
            let (unlinked, node_err, found_holders) = {
                let rt = self.runtime.lock().unwrap();
                let h = rt.usb_node_holders(grant.major_number, grant.minor_number);
                let res = rt.remove_usb_node(&spec);
                let (ok, err) = match res {
                    Ok(()) => (true, String::new()),
                    Err(e) => (false, e),
                };
                if ok && self.config.runtime.usb_hard_revoke && grant.kind == UsbKind::Tty {
                    if let Err(he) =
                        rt.hangup_usb_tty(&grant.host_node, grant.major_number, grant.minor_number)
                    {
                        eprintln!(
                            "pockd: usb hard revoke for {} failed: {}",
                            sanitize_diagnostic(&grant.sysname),
                            sanitize_diagnostic(&he)
                        );
                    }
                }
                (ok, err, h)
            };
            for h in found_holders {
                if !holders.contains(&h) {
                    holders.push(h);
                }
            }
            if !unlinked {
                eprintln!(
                    "pockd: warning could not unlink usb node for {}: {}",
                    sanitize_diagnostic(&grant.sysname),
                    sanitize_diagnostic(&node_err)
                );
                stale.push(grant.sysname);
                continue;
            }
            if let Some(removed) = self.usb_grants.erase(&grant.sysname) {
                revoked += 1;
                revision = self.usb_grants.bump_revision();
                self.publish_usb_event("revoked", &removed.sysname, removed.kind, revision);
            }
        }
        if !stale.is_empty() {
            return Err(format!(
                "cannot remove the device node for {}; the grant is kept and the next sweep retries",
                sanitize_message(&stale[0])
            ));
        }
        Ok(serialize_revoke(revision, revoked, &holders))
    }

    pub fn drop_all_usb_grants(&self, action: &str) {
        let grants = self.usb_grants.clear_all();
        for grant in grants {
            let spec = UsbNodeSpec {
                kind: grant.kind,
                busnum: grant.busnum,
                devnum: grant.devnum,
                major_number: grant.major_number,
                minor_number: grant.minor_number,
                tty_name: grant.tty_name.clone(),
            };
            let _ = self.runtime.lock().unwrap().remove_usb_node(&spec);
            let rev = self.usb_grants.bump_revision();
            self.publish_usb_event(action, &grant.sysname, grant.kind, rev);
        }
    }

    fn retire_usb_grant_locked(&self, sysname: &str, action: &str) -> bool {
        let Some(grant) = self.usb_grants.find(sysname) else {
            return false;
        };
        let spec = UsbNodeSpec {
            kind: grant.kind,
            busnum: grant.busnum,
            devnum: grant.devnum,
            major_number: grant.major_number,
            minor_number: grant.minor_number,
            tty_name: grant.tty_name.clone(),
        };
        let removed_ok = self.runtime.lock().unwrap().remove_usb_node(&spec).is_ok();
        if !removed_ok {
            return false;
        }
        if let Some(removed) = self.usb_grants.erase(sysname) {
            let rev = self.usb_grants.bump_revision();
            self.publish_usb_event(action, &removed.sysname, removed.kind, rev);
            return true;
        }
        false
    }

    pub fn sweep_usb_grants(&self) {
        if !self.config.runtime.usb_enabled || !self.usb_supported || self.usb_grants.is_empty() {
            return;
        }
        let running = self.runtime.lock().unwrap().running();
        if !running {
            let _guard = self.usb_mutex.lock().unwrap();
            self.drop_all_usb_grants("unplugged");
            return;
        }
        let _guard = self.usb_mutex.lock().unwrap();
        for grant in self.usb_grants.snapshot() {
            let alive = match self.usb_sysfs.read_device(&grant.sysname) {
                Ok(dev) if fingerprint(&dev) == grant.fingerprint => {
                    match self
                        .usb_sysfs
                        .stat_host_node(&dev, grant.kind, &grant.tty_name)
                    {
                        Ok((st, _)) => is_acceptable_node(
                            &st,
                            grant.major_number,
                            grant.minor_number,
                            grant.kind,
                            self.usb_test_node_major(),
                        )
                        .is_ok(),
                        Err(_) => false,
                    }
                }
                _ => false,
            };
            if !alive {
                let _ = self.retire_usb_grant_locked(&grant.sysname, "unplugged");
            }
        }
    }

    pub fn on_usb_uevent(&self, event: &UsbUevent) {
        if event.subsystem != "usb" && event.subsystem != "tty" {
            return;
        }
        let sysname = extract_usb_sysname_from_devpath(&event.devpath);
        let event_kind = if event.subsystem == "tty" {
            UsbKind::Tty
        } else {
            UsbKind::Usbfs
        };
        if event.action == "add" {
            let rev = self.usb_grants.bump_revision();
            if !sysname.is_empty() {
                self.publish_usb_event("added", &sysname, event_kind, rev);
            }
            return;
        }
        if event.action != "remove" {
            return;
        }
        let _guard = self.usb_mutex.lock().unwrap();
        let mut retired_any = false;
        for grant in self.usb_grants.snapshot() {
            let matches_path = !event.devpath.is_empty()
                && !grant.devpath.is_empty()
                && (event.devpath == grant.devpath
                    || event.devpath.starts_with(&format!("{}/", grant.devpath)));
            let matches_tty = event.subsystem == "tty"
                && !event.devname.is_empty()
                && event.devname == grant.tty_name;
            let matches_node = event.has_node
                && event.major_number == grant.major_number
                && event.minor_number == grant.minor_number;
            if !matches_path && !matches_tty && !matches_node {
                continue;
            }
            retired_any = true;
            let _ = self.retire_usb_grant_locked(&grant.sysname, "unplugged");
        }
        if !retired_any && !sysname.is_empty() {
            let rev = self.usb_grants.bump_revision();
            self.publish_usb_event("unplugged", &sysname, event_kind, rev);
        }
    }

    pub fn start_usb_monitor(self: &Arc<Self>) {
        if !self.config.runtime.usb_enabled || !self.usb_supported {
            return;
        }
        let mut mon = self.usb_monitor.lock().unwrap();
        let weak_ev = Arc::downgrade(self);
        let weak_sw = Arc::downgrade(self);
        if let Err(err) = mon.start(
            move |ev| {
                if let Some(d) = weak_ev.upgrade() {
                    d.on_usb_uevent(ev);
                }
            },
            move || {
                if let Some(d) = weak_sw.upgrade() {
                    d.sweep_usb_grants();
                }
            },
        ) {
            eprintln!("pockd: usb monitor warning {err}");
        }
    }

    pub fn stop_usb_monitor(&self) {
        self.usb_monitor.lock().unwrap().stop();
    }
}
