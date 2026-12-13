// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

use pockd_daemon::cli::{parse_args, CliAction};
use pockd_daemon::server::Daemon;
use pockd_protocol::log_sink::LogSink;
use pockd_runtime::linux_ns::{apply_oom_score_adjust, DAEMON_OOM_SCORE_ADJUST};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg = match parse_args(&args) {
        CliAction::Exit(code) => std::process::exit(code),
        CliAction::Run(c) => *c,
    };

    let mut log_sink = LogSink::new();
    if !cfg.log_file_path.is_empty() {
        if let Err(err) = log_sink.open(&cfg.log_file_path, cfg.log_max_bytes, cfg.log_keep) {
            eprintln!("pockd: {err}");
            std::process::exit(2);
        }
        let _ = log_sink.maybe_rotate(true);
    }

    if !cfg.runtime.host_pty_mode && unsafe { libc::geteuid() } == 0 {
        apply_oom_score_adjust(DAEMON_OOM_SCORE_ADJUST);
    }

    Daemon::install_signal_handlers();

    let daemon = match Daemon::initialize(cfg, log_sink) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("pockd: {err}");
            std::process::exit(1);
        }
    };

    daemon.run();
    daemon.shutdown();

    if daemon.has_pending_reexec() {
        daemon.perform_reexec();
    }
}
