// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

fn main() {
    println!("cargo:rerun-if-env-changed=POCKD_DAEMON_VERSION");
    println!("cargo:rerun-if-env-changed=POCKD_UPDATE_PUBKEY_HEX");
}
