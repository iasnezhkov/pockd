// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use pockd_protocol::telemetry::{ContainerProcessStat, ContainerStatsSnapshot, ListeningPort};

use crate::runtime::WorkspaceRuntimeContext;

#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_SCANNED_PROCESSES: usize = 512;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_PSS_PROCESSES: usize = 64;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MIN_CPU_DELTA_MS: i64 = 200;

#[derive(Debug, Default, Clone)]
pub struct CpuSampleState {
    pub sampled_at_ms: i64,
    pub proc_ticks: BTreeMap<i32, u64>,
}

impl CpuSampleState {
    pub fn reset(&mut self) {
        self.sampled_at_ms = 0;
        self.proc_ticks.clear();
    }
}

pub fn collect_container_stats(
    ctx: &WorkspaceRuntimeContext,
    prev: &mut CpuSampleState,
    now_ms: i64,
) -> Result<ContainerStatsSnapshot, String> {
    if ctx.config.host_pty_mode {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);
        let pid = unsafe { libc::getpid() };
        let rss = 4 * 1024 * 1024u64;
        return Ok(ContainerStatsSnapshot {
            process_count: 1,
            cpu_cores: cores,
            cpu_tenths: 0,
            total_rss_bytes: rss,
            total_pss_bytes: -1,
            mem_total_bytes: 8 * 1024 * 1024 * 1024,
            mem_available_bytes: 4 * 1024 * 1024 * 1024,
            top: vec![ContainerProcessStat {
                pid,
                comm: "pockd".to_string(),
                rss_bytes: rss,
                cpu_tenths: 0,
            }],
        });
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (prev, now_ms);
        Err("container stats require Linux".to_string())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use pockd_protocol::telemetry::{
            compute_cpu_tenths, parse_meminfo_bytes, parse_proc_stat_line,
            parse_proc_statm_rss_bytes, parse_smaps_rollup_pss_bytes, MAX_TOP_PROCESSES,
        };

        if !ctx.running || ctx.container_pid <= 0 {
            return Err("container is not running".to_string());
        }
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size_u64 = if page_size > 0 {
            page_size as u64
        } else {
            4096
        };
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let ticks_per_sec = if clk_tck > 0 { clk_tck as u64 } else { 100 };
        let ncpu = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        let cpu_cores = if ncpu > 0 { ncpu as u32 } else { 1 };

        let (mem_total_bytes, mem_available_bytes) = std::fs::read_to_string("/proc/meminfo")
            .map(|text| parse_meminfo_bytes(&text))
            .unwrap_or((0, 0));

        let pids = crate::linux_ns::scan_container_processes(
            ctx.mnt_ns_dev,
            ctx.mnt_ns_ino,
            ctx.supervisor_pid,
            ctx.container_pid,
            true,
        );
        let elapsed_ms = if prev.sampled_at_ms > 0 && now_ms > prev.sampled_at_ms {
            (now_ms - prev.sampled_at_ms) as u64
        } else {
            0
        };
        let compute_delta =
            prev.sampled_at_ms > 0 && (now_ms - prev.sampled_at_ms) >= MIN_CPU_DELTA_MS;
        let read_pss = pids.len() <= MAX_PSS_PROCESSES;

        let mut next_ticks: BTreeMap<i32, u64> = BTreeMap::new();
        let mut entries: Vec<ContainerProcessStat> =
            Vec::with_capacity(pids.len().min(MAX_SCANNED_PROCESSES));
        let mut total_rss = 0u64;
        let mut total_pss = 0u64;
        let mut pss_seen = false;
        let mut total_delta_ticks = 0u64;

        for pid in pids.into_iter().take(MAX_SCANNED_PROCESSES) {
            let Ok(stat_text) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            let Some((comm, utime, stime)) = parse_proc_stat_line(&stat_text) else {
                continue;
            };
            let ticks = utime.saturating_add(stime);
            next_ticks.insert(pid, ticks);
            let delta = if compute_delta {
                prev.proc_ticks
                    .get(&pid)
                    .map(|&old| ticks.saturating_sub(old))
                    .unwrap_or(0)
            } else {
                0
            };
            total_delta_ticks = total_delta_ticks.saturating_add(delta);
            let rss_bytes = std::fs::read_to_string(format!("/proc/{pid}/statm"))
                .ok()
                .and_then(|s| parse_proc_statm_rss_bytes(&s, page_size_u64))
                .unwrap_or(0);
            total_rss = total_rss.saturating_add(rss_bytes);
            if read_pss {
                if let Some(pss) = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))
                    .ok()
                    .and_then(|s| parse_smaps_rollup_pss_bytes(&s))
                {
                    total_pss = total_pss.saturating_add(pss);
                    pss_seen = true;
                }
            }
            let proc_cpu = if compute_delta {
                compute_cpu_tenths(delta, elapsed_ms, ticks_per_sec, cpu_cores)
            } else {
                0
            };
            entries.push(ContainerProcessStat {
                pid,
                comm,
                rss_bytes,
                cpu_tenths: proc_cpu,
            });
        }

        prev.sampled_at_ms = now_ms;
        prev.proc_ticks = next_ticks;

        let process_count = entries.len() as u32;
        let cpu_tenths = if compute_delta {
            compute_cpu_tenths(total_delta_ticks, elapsed_ms, ticks_per_sec, cpu_cores)
        } else {
            0
        };
        entries.sort_by(|a, b| {
            b.rss_bytes
                .cmp(&a.rss_bytes)
                .then_with(|| b.cpu_tenths.cmp(&a.cpu_tenths))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        entries.truncate(MAX_TOP_PROCESSES);

        Ok(ContainerStatsSnapshot {
            process_count,
            cpu_cores,
            cpu_tenths,
            total_rss_bytes: total_rss,
            total_pss_bytes: if pss_seen {
                total_pss.min(i64::MAX as u64) as i64
            } else {
                -1
            },
            mem_total_bytes,
            mem_available_bytes,
            top: entries,
        })
    }
}

pub fn collect_listening_ports(
    ctx: &WorkspaceRuntimeContext,
    exclude_loopback_port: u16,
) -> Result<Vec<ListeningPort>, String> {
    if ctx.config.host_pty_mode {
        let _ = exclude_loopback_port;
        return Ok(Vec::new());
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = exclude_loopback_port;
        Err("listening port scan requires Linux".to_string())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use pockd_protocol::telemetry::{
            parse_proc_net_tcp, parse_socket_inode, sanitize_comm, ProcTcpEntry,
            MAX_LISTENING_PORTS,
        };
        use std::collections::{HashMap, HashSet};

        const MAX_FDS_PER_PROC: usize = 1024;

        if !ctx.running || ctx.container_pid <= 0 {
            return Err("container is not running".to_string());
        }
        let read_net = |leaf: &str| -> String {
            std::fs::read_to_string(format!("/proc/{}/net/{leaf}", ctx.container_pid))
                .or_else(|_| std::fs::read_to_string(format!("/proc/net/{leaf}")))
                .unwrap_or_default()
        };
        let mut by_inode: HashMap<u64, Vec<ProcTcpEntry>> = HashMap::new();
        for entry in parse_proc_net_tcp(&read_net("tcp"), false)
            .into_iter()
            .chain(parse_proc_net_tcp(&read_net("tcp6"), true))
        {
            if exclude_loopback_port > 0 && entry.port == exclude_loopback_port {
                continue;
            }
            by_inode.entry(entry.inode).or_default().push(entry);
        }
        if by_inode.is_empty() {
            return Ok(Vec::new());
        }

        let pids = crate::linux_ns::scan_container_processes(
            ctx.mnt_ns_dev,
            ctx.mnt_ns_ino,
            ctx.supervisor_pid,
            ctx.container_pid,
            true,
        );
        let mut seen: HashSet<(String, u16, String)> = HashSet::new();
        let mut ports: Vec<ListeningPort> = Vec::new();

        for pid in pids.into_iter().take(MAX_SCANNED_PROCESSES) {
            let Ok(fd_dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            let mut comm_cache: Option<String> = None;
            for fd_entry in fd_dir.take(MAX_FDS_PER_PROC).flatten() {
                let Ok(target) = std::fs::read_link(fd_entry.path()) else {
                    continue;
                };
                let Some(target_str) = target.to_str() else {
                    continue;
                };
                let Some(inode) = parse_socket_inode(target_str) else {
                    continue;
                };
                let Some(matched) = by_inode.get(&inode) else {
                    continue;
                };
                let comm = comm_cache.get_or_insert_with(|| {
                    std::fs::read_to_string(format!("/proc/{pid}/comm"))
                        .map(|s| sanitize_comm(s.trim()))
                        .unwrap_or_default()
                });
                for item in matched {
                    let key = (item.proto.clone(), item.port, item.bind.clone());
                    if seen.insert(key) {
                        ports.push(ListeningPort {
                            port: item.port,
                            proto: item.proto.clone(),
                            bind: item.bind.clone(),
                            loopback: item.loopback,
                            pid,
                            comm: comm.clone(),
                        });
                    }
                }
            }
        }

        ports.sort_by(|a, b| {
            a.port
                .cmp(&b.port)
                .then_with(|| a.proto.cmp(&b.proto))
                .then_with(|| a.bind.cmp(&b.bind))
        });
        ports.truncate(MAX_LISTENING_PORTS);
        Ok(ports)
    }
}
