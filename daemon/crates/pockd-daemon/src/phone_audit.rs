// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::ffi::CString;

use pockd_protocol::mount_plan::{join_path, parent_directory};
use pockd_protocol::phone::{
    parse_audit_record_line, verify_audit_chain, verify_audit_chain_from, PhoneAuditRecord,
    GENESIS_AUDIT_HASH,
};
use pockd_runtime::fs_ops::ensure_directory;

const AUDIT_FILE_NAME: &str = "phone-audit.jsonl";
const AUDIT_MAX_BYTES: u64 = 1024 * 1024;
const AUDIT_MEMORY_CAP: usize = 200;

pub struct PhoneAuditLog {
    path: String,
    max_bytes: u64,
    next_seq: u64,
    head_hash: String,
    records: VecDeque<PhoneAuditRecord>,
    chain_valid: bool,
}

impl PhoneAuditLog {
    pub fn open(state_dir: &str) -> Self {
        Self::open_with_max_bytes(state_dir, AUDIT_MAX_BYTES)
    }

    pub fn open_with_max_bytes(state_dir: &str, max_bytes: u64) -> Self {
        let path = if state_dir.is_empty() {
            String::new()
        } else {
            join_path(state_dir, AUDIT_FILE_NAME)
        };
        let mut log = Self {
            path,
            max_bytes: max_bytes.max(128),
            next_seq: 1,
            head_hash: GENESIS_AUDIT_HASH.to_string(),
            records: VecDeque::new(),
            chain_valid: true,
        };
        log.load_existing();
        log
    }

    fn read_records_file(
        file_path: &str,
        max_bytes: u64,
    ) -> Option<Result<Vec<PhoneAuditRecord>, ()>> {
        let cpath = CString::new(file_path).ok()?;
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
        if unsafe { libc::fstat(fd, &mut st) } != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        {
            unsafe { libc::close(fd) };
            return Some(Err(()));
        }
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        let cap = (max_bytes as usize).saturating_add(65536);
        loop {
            if raw.len() > cap {
                break;
            }
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n as usize]);
        }
        unsafe { libc::close(fd) };

        let text = String::from_utf8_lossy(&raw);
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match parse_audit_record_line(trimmed) {
                Ok(rec) => out.push(rec),
                Err(_) => return Some(Err(())),
            }
        }
        Some(Ok(out))
    }

    fn load_existing(&mut self) {
        if self.path.is_empty() {
            return;
        }
        let rotated_path = format!("{}.1", self.path);
        let mut anchor: Option<(u64, String)> = None;
        let mut rotated_records = Vec::new();
        if let Some(res) = Self::read_records_file(&rotated_path, self.max_bytes) {
            match res {
                Ok(recs) => {
                    if let Some(first) = recs.first() {
                        let valid_rot = if first.seq == 1 {
                            verify_audit_chain(&recs)
                        } else {
                            verify_audit_chain_from(&recs, first.seq, &first.prev_hash)
                        };
                        if !valid_rot {
                            self.chain_valid = false;
                            return;
                        }
                        if let Some(last) = recs.last() {
                            anchor = Some((last.seq.saturating_add(1), last.hash.clone()));
                        }
                        rotated_records = recs;
                    }
                }
                Err(()) => {
                    self.chain_valid = false;
                    return;
                }
            }
        }

        let current_records = match Self::read_records_file(&self.path, self.max_bytes) {
            None => Vec::new(),
            Some(Ok(recs)) => recs,
            Some(Err(())) => {
                self.chain_valid = false;
                return;
            }
        };

        if let Some((expected_seq, ref expected_prev)) = anchor {
            self.chain_valid =
                verify_audit_chain_from(&current_records, expected_seq, expected_prev);
            if let Some(last) = current_records.last() {
                self.next_seq = last.seq.saturating_add(1);
                self.head_hash = last.hash.clone();
            } else {
                self.next_seq = expected_seq;
                self.head_hash = expected_prev.clone();
            }
        } else {
            self.chain_valid = verify_audit_chain(&current_records);
            if let Some(last) = current_records.last() {
                self.next_seq = last.seq.saturating_add(1);
                self.head_hash = last.hash.clone();
            }
        }

        let mut combined = rotated_records;
        combined.extend(current_records);
        let keep_from = combined.len().saturating_sub(AUDIT_MEMORY_CAP);
        for rec in combined.into_iter().skip(keep_from) {
            self.records.push_back(rec);
        }
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    pub fn chain_valid(&self) -> bool {
        self.chain_valid
    }

    pub fn tail(&self, limit: usize) -> Vec<PhoneAuditRecord> {
        let take = limit.clamp(1, AUDIT_MEMORY_CAP);
        let skip = self.records.len().saturating_sub(take);
        self.records.iter().skip(skip).cloned().collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        ts: i64,
        event: &str,
        op: &str,
        tier: u8,
        decision: &str,
        code: &str,
        caller_pid: i32,
        caller_comm: &str,
        package: &str,
        lease_id: &str,
        tainted: bool,
        redactions: u32,
    ) -> PhoneAuditRecord {
        self.maybe_rotate();
        let mut rec = PhoneAuditRecord {
            seq: self.next_seq,
            ts,
            prev_hash: self.head_hash.clone(),
            event: event.to_string(),
            op: op.to_string(),
            tier,
            decision: decision.to_string(),
            code: code.to_string(),
            caller_pid,
            caller_comm: caller_comm.to_string(),
            package: package.to_string(),
            lease_id: lease_id.to_string(),
            tainted,
            redactions,
            hash: String::new(),
        };
        rec.hash = rec.compute_hash();
        self.next_seq = self.next_seq.saturating_add(1);
        self.head_hash = rec.hash.clone();
        if self.records.len() >= AUDIT_MEMORY_CAP {
            self.records.pop_front();
        }
        self.records.push_back(rec.clone());
        let line = format!("{}\n", rec.to_json());
        self.write_line(line.as_bytes());
        rec
    }

    fn maybe_rotate(&mut self) {
        if self.path.is_empty() {
            return;
        }
        let Ok(cpath) = CString::new(self.path.as_str()) else {
            return;
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(cpath.as_ptr(), &mut st) } != 0 {
            return;
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || (st.st_size as u64) < self.max_bytes {
            return;
        }
        let rotated = format!("{}.1", self.path);
        if let Ok(crot) = CString::new(rotated.as_str()) {
            unsafe {
                libc::rename(cpath.as_ptr(), crot.as_ptr());
            }
        }
    }

    fn write_line(&self, data: &[u8]) {
        if self.path.is_empty() {
            return;
        }
        let parent = parent_directory(&self.path);
        let _ = ensure_directory(&parent, 0o700);
        let Ok(cpath) = CString::new(self.path.as_str()) else {
            return;
        };
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_APPEND
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        {
            let _ = unsafe { libc::fchmod(fd, 0o600) };
            let mut offset = 0usize;
            while offset < data.len() {
                let n = unsafe {
                    libc::write(
                        fd,
                        data[offset..].as_ptr() as *const libc::c_void,
                        data.len() - offset,
                    )
                };
                if n <= 0 {
                    break;
                }
                offset += n as usize;
            }
        }
        unsafe { libc::close(fd) };
    }
}
