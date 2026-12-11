// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0

include!(concat!(env!("OUT_DIR"), "/embedded_helpers.rs"));

pub fn parse_kit_helper_version(content: &str) -> i32 {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("HELPER_VERSION = ") {
            let trimmed = rest.trim();
            if !trimmed.is_empty()
                && trimmed.len() <= 6
                && trimmed.bytes().all(|b| b.is_ascii_digit())
            {
                if let Ok(v) = trimmed.parse::<i32>() {
                    return v;
                }
            }
        }
    }
    -1
}
