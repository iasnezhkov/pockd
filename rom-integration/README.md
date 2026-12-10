# ROM Integration Assets (Optional Mode B)

These files are optional reference assets for AOSP and LineageOS ROM builders who want `init` to launch `pockd` over `/dev/socket/pockd` with SELinux Enforcing policy.

If you are installing `pockd` on an already rooted phone (Magisk, KernelSU, APatch, or `adb root`), you do not need this directory. Use the WebUSB installer or `install.sh` instead.

See [docs/ROM-INTEGRATION.md](../docs/ROM-INTEGRATION.md) for setup and verification steps.

## Types and labels

| Type | Purpose |
|---|---|
| `pockd` | The privileged daemon domain started by `init` |
| `pockd_container` | Intended domain for processes running inside the container rootfs |
| `pockd_exec` | `/system_ext/bin/pockd` |
| `pockd_socket` | `/dev/socket/pockd` control socket |
| `pockd_data_file` | `/data/misc/pockd` state, including the bearer token |
| `pockd_rootfs_file` | The `ext4` rootfs image and its mount point |

`pockd.rc` declares the control socket as `0666 root system` because the Android app runs as an `untrusted_app` UID that is not a member of the `system` group. Access is gated by SELinux policy, by the 256-bit bearer token (or the `AUTH_CHALLENGE` / `AUTH_PROOF` HMAC handshake), and optionally by `--allowed-uid` `SO_PEERCRED` checks — never by the file mode alone.

## Wiring the container domain

`pockd.te` declares `pockd_container` and its `allow` / `neverallow` set, but it deliberately does **not** declare a domain transition. Container payloads live on a `data_file_type` rootfs, and AOSP `neverallow` assertions require domain entrypoints to be `exec_type`, which conflicts with `data_file_type`. How to bridge that is a per-tree decision, so ROM builders must choose one of:

- label the rootfs image contents through a dedicated `exec_type` and add `domain_auto_trans(pockd, <that type>, pockd_container)`;
- keep container sessions in the `pockd` domain (the default behaviour of this policy module) and rely on the capability allow-list, namespaces, and `uid 6500` for isolation;
- run `pockd_container` permissive during bring-up to collect the real rule set for your tree.

Verify the policy compiles for your tree before shipping: `m selinux_policy` fails closed on an unknown type or a `neverallow` violation. Types such as `proc_sched`, `proc_security`, and `proc_bus` exist in current AOSP but have moved between releases; drop any that your tree does not define.
