#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

PLAN_VERSION = 1
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SOURCE_DATE_EPOCH = 1767225600
DEFAULT_SIZE_MB = 6144
BLOCK_SIZE = 4096
BYTES_PER_INODE = 16384
MIN_INODES = 65536
FILESYSTEM_LABEL = "pockd-rootfs"
USER_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
HOSTNAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
COPY_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc")

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_FAILED = 3

CORE_TOOLS = ["tmux", "git", "python3", "node", "npm", "curl", "ssh", "rg", "jq", "nano", "sudo"]

DEBIAN_NODE_VERSION = "22.24.0"
DEBIAN_NODE_TARBALL = "node-v%s-linux-arm64.tar.xz" % DEBIAN_NODE_VERSION
DEBIAN_NODE_URL = "https://nodejs.org/dist/v%s/%s" % (DEBIAN_NODE_VERSION, DEBIAN_NODE_TARBALL)
DEBIAN_NODE_SHA256 = "2c80687029b236cb3db838be270e061391b6cee0bf32ac9aa303a3f15c405152"

DEBIAN_PACKAGES = [
    "bash",
    "bash-completion",
    "ca-certificates",
    "curl",
    "e2fsprogs",
    "file",
    "gh",
    "git",
    "gnupg",
    "iproute2",
    "jq",
    "less",
    "locales",
    "nano",
    "openssh-client",
    "procps",
    "python3",
    "python3-cryptography",
    "python3-pip",
    "python3-venv",
    "ripgrep",
    "sudo",
    "tmux",
    "tzdata",
    "unzip",
    "wget",
    "xz-utils",
]

DEBIAN_TOOLCHAIN_PACKAGES = ["build-essential", "pkg-config"]

ALPINE_PACKAGES = [
    "bash",
    "ca-certificates",
    "coreutils",
    "curl",
    "e2fsprogs",
    "e2fsprogs-extra",
    "file",
    "git",
    "github-cli",
    "gnupg",
    "iproute2",
    "jq",
    "less",
    "nano",
    "nodejs",
    "npm",
    "openssh-client-default",
    "procps-ng",
    "python3",
    "py3-cryptography",
    "py3-pip",
    "ripgrep",
    "shadow",
    "sudo",
    "tmux",
    "tzdata",
    "unzip",
    "wget",
    "xz",
]

ALPINE_TOOLCHAIN_PACKAGES = ["build-base", "pkgconf"]

DISTROS = {
    "debian": {
        "base_image": "debian:trixie-slim",
        "libc": "glibc",
        "release": "Debian 13 trixie",
        "packages": DEBIAN_PACKAGES,
        "toolchain_packages": DEBIAN_TOOLCHAIN_PACKAGES,
    },
    "alpine": {
        "base_image": "alpine:3.22",
        "libc": "musl",
        "release": "Alpine Linux 3.22",
        "packages": ALPINE_PACKAGES,
        "toolchain_packages": ALPINE_TOOLCHAIN_PACKAGES,
    },
}

INSTALLED_FILES = [
    ("bin/open-url", "/usr/local/bin/open-url", "0755"),
    ("bin/xdg-open", "/usr/local/bin/xdg-open", "0755"),
    ("bin/notify-android", "/usr/local/bin/notify-android", "0755"),
    ("bin/ask-android", "/usr/local/bin/ask-android", "0755"),
    ("bin/keep-awake", "/usr/local/bin/keep-awake", "0755"),
    ("bin/pockd-kit", "/usr/local/bin/pockd-kit", "0755"),
    ("bin/pockd-handoff", "/usr/local/bin/pockd-handoff", "0755"),
    ("bin/pockd-phone", "/usr/local/bin/pockd-phone", "0755"),
    ("bin/pockd_bridge.py", "/usr/local/bin/pockd_bridge.py", "0644"),
    ("bin/pockd_phone.py", "/usr/local/bin/pockd_phone.py", "0644"),
    ("bin/pockd_phone_mcp.py", "/usr/local/bin/pockd_phone_mcp.py", "0644"),
    ("bin/pockd_phone_helpers.py", "/usr/local/bin/pockd_phone_helpers.py", "0644"),
    ("bin/pockd_handoff.py", "/usr/local/bin/pockd_handoff.py", "0644"),
    ("bin/pockd_qr.py", "/usr/local/bin/pockd_qr.py", "0644"),
    ("bin/pockd_secrets.py", "/usr/local/bin/pockd_secrets.py", "0644"),
    ("bin/pockd_aesgcm.py", "/usr/local/bin/pockd_aesgcm.py", "0644"),
    ("etc/tmux.conf", "/etc/tmux.conf", "0644"),
]

DEBIAN_DOCKERFILE = """FROM {base_image}
ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8
ENV SOURCE_DATE_EPOCH={epoch}
RUN apt-get update \\
 && apt-get install --yes --no-install-recommends {packages} \\
 && apt-get clean \\
 && rm -rf /var/lib/apt/lists/*
RUN curl --fail --silent --show-error --location --proto =https --tlsv1.2 \\
      --output /tmp/{node_tarball} {node_url} \\
 && printf '%s  /tmp/%s\\n' '{node_sha256}' '{node_tarball}' | sha256sum --check - \\
 && tar -xJf /tmp/{node_tarball} --strip-components=1 --no-same-owner -C /usr/local \\
 && rm -f /tmp/{node_tarball} \\
 && node -v | grep -Eq '^v22\\.'
RUN groupadd --gid {gid} {user} \\
 && useradd --uid {uid} --gid {gid} --create-home --shell /bin/bash {user}
RUN install -d -m 0755 -o {uid} -g {gid} /home/{user}/shared /home/{user}/work \\
 && install -d -m 0755 /run/pockd \\
 && install -d -m 0755 /mnt/android
RUN printf '{user} ALL=(ALL) NOPASSWD:ALL\\n' > /etc/sudoers.d/{user} \\
 && chmod 0440 /etc/sudoers.d/{user} \\
 && printf 'prefix=/home/{user}/.local\\ncache=/home/{user}/.cache/npm\\n' > /etc/npmrc \\
 && chmod 0644 /etc/npmrc
COPY bin/ /usr/local/bin/
COPY etc/tmux.conf /etc/tmux.conf
COPY manifest.json /etc/pockd-rootfs.json
RUN chmod 0755 {executables} \\
 && chmod 0644 {libraries} /etc/tmux.conf /etc/pockd-rootfs.json
RUN dpkg-query -W -f='${{Package}}=${{Version}}\\n' > /etc/pockd-packages.txt
RUN for tool in {core_tools}; do command -v "$tool" >/dev/null || exit 1; done
"""

ALPINE_DOCKERFILE = """FROM {base_image}
ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8
ENV SOURCE_DATE_EPOCH={epoch}
RUN apk add --no-cache {packages}
RUN addgroup -g {gid} {user} \\
 && adduser -u {uid} -G {user} -s /bin/bash -D {user}
RUN install -d -m 0755 -o {uid} -g {gid} /home/{user}/shared /home/{user}/work \\
 && install -d -m 0755 /run/pockd \\
 && install -d -m 0755 /mnt/android
RUN printf '{user} ALL=(ALL) NOPASSWD:ALL\\n' > /etc/sudoers.d/{user} \\
 && chmod 0440 /etc/sudoers.d/{user} \\
 && printf 'prefix=/home/{user}/.local\\ncache=/home/{user}/.cache/npm\\n' > /etc/npmrc \\
 && chmod 0644 /etc/npmrc
COPY bin/ /usr/local/bin/
COPY etc/tmux.conf /etc/tmux.conf
COPY manifest.json /etc/pockd-rootfs.json
RUN chmod 0755 {executables} \\
 && chmod 0644 {libraries} /etc/tmux.conf /etc/pockd-rootfs.json
RUN apk info -v | sort > /etc/pockd-packages.txt
RUN for tool in {core_tools}; do command -v "$tool" >/dev/null || exit 1; done
"""

MKIMAGE_SCRIPT = """#!/bin/sh
set -eu

WORK=/work
STAGE="/tmp/pockd-stage"
EPOCH="{epoch}"
export E2FSPROGS_FAKE_TIME="$EPOCH"

trap 'rm -rf "$STAGE"' EXIT
rm -rf "$STAGE"
mkdir -p "$STAGE"
tar -C "$STAGE" -xpf "$WORK/rootfs.tar"
rm -f "$STAGE/.dockerenv"

rm -f "$STAGE/etc/resolv.conf" "$STAGE/etc/hostname" "$STAGE/etc/hosts"
printf 'nameserver 1.1.1.1\\nnameserver 8.8.8.8\\noptions timeout:2 attempts:2\\n' \\
  > "$STAGE/etc/resolv.conf"
printf '{hostname}\\n' > "$STAGE/etc/hostname"
printf '127.0.0.1 localhost {hostname}\\n::1 localhost ip6-localhost\\n' > "$STAGE/etc/hosts"
mkdir -p "$STAGE/proc" "$STAGE/sys" "$STAGE/dev/pts" "$STAGE/dev/shm" "$STAGE/run/pockd"
chmod 1777 "$STAGE/dev/shm"
mkdir -p "$STAGE/home/{user}/shared"
chown {uid}:{gid} "$STAGE/home/{user}/shared"

find "$STAGE" -depth -exec touch -h -d "@$EPOCH" {{}} +

rm -f "$WORK/rootfs.img"
truncate -s {size_bytes} "$WORK/rootfs.img"
mke2fs -q -t ext4 -b {block_size} -I 256 -N {inodes} -m 1 -e remount-ro \\
  -L '{label}' -U '{uuid}' \\
  -E 'hash_seed={hash_seed},root_owner=0:0' \\
  -O 'has_journal,^metadata_csum_seed,^orphan_file' \\
  -d "$STAGE" -F "$WORK/rootfs.img" {blocks}
tune2fs -c 0 -i 0 "$WORK/rootfs.img"
e2fsck -fn "$WORK/rootfs.img"
tune2fs -l "$WORK/rootfs.img"
if [ -n "${{HOST_UID:-}}" ] && [ -n "${{HOST_GID:-}}" ]; then
  chown "$HOST_UID:$HOST_GID" "$WORK/rootfs.img" || true
fi
"""


def deterministic_uuid(seed_material):
    digest = hashlib.sha256(seed_material.encode("utf-8")).hexdigest()
    return "%s-%s-%s-%s-%s" % (
        digest[0:8],
        digest[8:12],
        digest[12:16],
        digest[16:20],
        digest[20:32],
    )


def build_plan(arguments):
    profile = DISTROS[arguments.distro]
    packages = list(profile["packages"])
    if arguments.with_toolchain:
        packages = sorted(set(packages) | set(profile["toolchain_packages"]))

    size_bytes = arguments.size_mb * 1024 * 1024
    blocks = size_bytes // BLOCK_SIZE
    inodes = max(MIN_INODES, size_bytes // BYTES_PER_INODE)
    seed_material = "|".join(
        [
            str(PLAN_VERSION),
            arguments.distro,
            profile["base_image"],
            arguments.platform,
            str(arguments.size_mb),
            str(arguments.source_date_epoch),
            ",".join(packages),
            DEBIAN_NODE_SHA256 if arguments.distro == "debian" else "",
        ]
    )
    image_uuid = deterministic_uuid("uuid:" + seed_material)
    hash_seed = deterministic_uuid("hash:" + seed_material)

    output_path = os.path.abspath(arguments.output)
    context_dir = os.path.abspath(arguments.context or os.path.join(SCRIPT_DIR, "build", "context"))
    tag = arguments.tag or ("pockd-rootfs:" + arguments.distro)
    container_name = arguments.container_name or ("pockd-rootfs-export-" + arguments.distro)
    executables = " ".join(
        target for _, target, mode in INSTALLED_FILES if mode == "0755"
    )
    libraries = " ".join(
        target for _, target, mode in INSTALLED_FILES
        if mode == "0644" and target.startswith("/usr/local/bin/")
    )

    dockerfile_template = (
        DEBIAN_DOCKERFILE if arguments.distro == "debian" else ALPINE_DOCKERFILE
    )
    dockerfile = dockerfile_template.format(
        base_image=profile["base_image"],
        packages=" ".join(packages),
        epoch=arguments.source_date_epoch,
        user=arguments.user,
        uid=arguments.uid,
        gid=arguments.gid,
        executables=executables,
        libraries=libraries,
        core_tools=" ".join(CORE_TOOLS),
        node_tarball=DEBIAN_NODE_TARBALL,
        node_url=DEBIAN_NODE_URL,
        node_sha256=DEBIAN_NODE_SHA256,
    )
    mkimage = MKIMAGE_SCRIPT.format(
        epoch=arguments.source_date_epoch,
        hostname=arguments.hostname,
        user=arguments.user,
        uid=arguments.uid,
        gid=arguments.gid,
        size_bytes=size_bytes,
        block_size=BLOCK_SIZE,
        inodes=inodes,
        blocks=blocks,
        label=FILESYSTEM_LABEL,
        uuid=image_uuid,
        hash_seed=hash_seed,
    )

    docker = arguments.docker
    steps = [
        {
            "name": "prepare-context",
            "kind": "local",
            "description": "write the Dockerfile, the image script and the manifest, "
            "then copy bin and etc into the build context",
        },
        {
            "name": "build-image",
            "kind": "command",
            "argv": [
                docker,
                "buildx",
                "build",
                "--platform",
                arguments.platform,
                "--tag",
                tag,
                "--file",
                os.path.join(context_dir, "Dockerfile"),
                "--build-arg",
                "SOURCE_DATE_EPOCH=%d" % arguments.source_date_epoch,
                "--load",
                context_dir,
            ],
        },
        {
            "name": "remove-stale-container",
            "kind": "command",
            "argv": [docker, "rm", "--force", container_name],
            "allow_failure": True,
        },
        {
            "name": "create-container",
            "kind": "command",
            "argv": [
                docker,
                "create",
                "--platform",
                arguments.platform,
                "--name",
                container_name,
                tag,
                "/bin/true",
            ],
        },
        {
            "name": "export-rootfs",
            "kind": "command",
            "argv": [
                docker,
                "export",
                "--output",
                os.path.join(context_dir, "rootfs.tar"),
                container_name,
            ],
        },
        {
            "name": "remove-container",
            "kind": "command",
            "argv": [docker, "rm", "--force", container_name],
        },
        {
            "name": "make-ext4-image",
            "kind": "command",
            "argv": [
                docker,
                "run",
                "--rm",
                "--platform",
                arguments.platform,
                "--env",
                "HOST_UID=%d" % os.getuid(),
                "--env",
                "HOST_GID=%d" % os.getgid(),
                "--volume",
                "%s:/work" % context_dir,
                "--entrypoint",
                "/bin/sh",
                tag,
                "/work/mkimage.sh",
            ],
        },
        {
            "name": "collect-image",
            "kind": "local",
            "description": "move context rootfs.img to the output path and report its sha256",
        },
    ]

    if arguments.android_sparse:
        steps.append(
            {
                "name": "convert-android-sparse",
                "kind": "command",
                "argv": ["img2simg", output_path, output_path + ".simg"],
            }
        )

    manifest = {
        "plan_version": PLAN_VERSION,
        "distro": arguments.distro,
        "release": profile["release"],
        "base_image": profile["base_image"],
        "libc": profile["libc"],
        "platform": arguments.platform,
        "source_date_epoch": arguments.source_date_epoch,
        "core_tools": CORE_TOOLS,
        "packages": packages,
        "user": {
            "name": arguments.user,
            "uid": arguments.uid,
            "gid": arguments.gid,
            "home": "/home/%s" % arguments.user,
            "shell": "/bin/bash",
            "sudo": "NOPASSWD",
        },
        "image": {
            "filename": os.path.basename(output_path),
            "filesystem": "ext4",
            "size_mb": arguments.size_mb,
            "size_bytes": size_bytes,
            "block_size": BLOCK_SIZE,
            "blocks": blocks,
            "inodes": inodes,
            "label": FILESYSTEM_LABEL,
            "uuid": image_uuid,
            "hash_seed": hash_seed,
            "sparse_file": True,
            "android_sparse": bool(arguments.android_sparse),
        },
        "installed_files": [
            {"source": source, "target": target, "mode": mode}
            for source, target, mode in INSTALLED_FILES
        ],
        "hostname": arguments.hostname,
    }

    plan = dict(manifest)
    plan["output_path"] = output_path
    plan["context_dir"] = context_dir
    plan["image_tag"] = tag
    plan["container_name"] = container_name
    plan["docker"] = docker
    plan["dockerfile"] = dockerfile
    plan["mkimage_script"] = mkimage
    plan["steps"] = steps
    plan["manifest"] = manifest
    return plan


CONTEXT_MARKER = ".pockd-build-context"


def prepare_context(plan, quiet):
    context_dir = plan["context_dir"]
    if os.path.isdir(context_dir):
        existing_entries = os.listdir(context_dir)
        marker_path = os.path.join(context_dir, CONTEXT_MARKER)
        if existing_entries and not os.path.isfile(marker_path):
            raise RuntimeError(
                "refusing to remove non-empty directory %s without %s marker"
                % (context_dir, CONTEXT_MARKER)
            )
        shutil.rmtree(context_dir)
    os.makedirs(context_dir, exist_ok=True)
    with open(os.path.join(context_dir, CONTEXT_MARKER), "w", encoding="utf-8") as handle:
        handle.write("pockd-rootfs-build-context\n")

    with open(os.path.join(context_dir, "Dockerfile"), "w", encoding="utf-8") as handle:
        handle.write(plan["dockerfile"])
    script_path = os.path.join(context_dir, "mkimage.sh")
    with open(script_path, "w", encoding="utf-8") as handle:
        handle.write(plan["mkimage_script"])
    os.chmod(script_path, 0o755)
    with open(os.path.join(context_dir, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(plan["manifest"], handle, indent=2, sort_keys=True)
        handle.write("\n")

    bin_dest = os.path.join(context_dir, "bin")
    os.makedirs(bin_dest, exist_ok=True)
    for rel_source, _, _ in INSTALLED_FILES:
        if not rel_source.startswith("bin/"):
            continue
        name = os.path.basename(rel_source)
        if name in COPY_IGNORE(os.path.join(SCRIPT_DIR, "bin"), [name]):
            continue
        shutil.copy2(os.path.join(SCRIPT_DIR, rel_source), os.path.join(bin_dest, name))
    os.makedirs(os.path.join(context_dir, "etc"), exist_ok=True)
    shutil.copy2(
        os.path.join(SCRIPT_DIR, "etc", "tmux.conf"), os.path.join(context_dir, "etc", "tmux.conf")
    )
    if not quiet:
        sys.stdout.write("prepared build context %s\n" % context_dir)


def move_preserving_sparse(source, dest):
    try:
        os.replace(source, dest)
        return
    except OSError:
        pass
    tmp_dest = "%s.tmp.%d" % (dest, os.getpid())
    total_size = os.path.getsize(source)
    block_size = 1024 * 1024
    zero_block = b"\x00" * block_size
    try:
        with open(source, "rb") as src, open(tmp_dest, "wb") as dst:
            dst.truncate(total_size)
            offset = 0
            while True:
                chunk = src.read(block_size)
                if not chunk:
                    break
                if len(chunk) == block_size and chunk == zero_block:
                    offset += len(chunk)
                    continue
                if any(chunk):
                    dst.seek(offset)
                    dst.write(chunk)
                offset += len(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp_dest, dest)
        os.remove(source)
    except Exception:
        if os.path.exists(tmp_dest):
            os.remove(tmp_dest)
        raise


def collect_image(plan, quiet):
    produced = os.path.join(plan["context_dir"], "rootfs.img")
    output = plan["output_path"]
    if not os.path.exists(produced):
        sys.stderr.write("build-rootfs.py: %s was not produced\n" % produced)
        return False
    os.makedirs(os.path.dirname(output) or ".", exist_ok=True)
    move_preserving_sparse(produced, output)
    exported_tar = os.path.join(plan["context_dir"], "rootfs.tar")
    if os.path.exists(exported_tar):
        os.remove(exported_tar)
    digest = hashlib.sha256()
    with open(output, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    if not quiet:
        apparent = os.path.getsize(output)
        allocated = os.stat(output).st_blocks * 512
        sys.stdout.write("image %s\n" % output)
        sys.stdout.write("sha256 %s\n" % digest.hexdigest())
        sys.stdout.write(
            "apparent %d bytes, allocated %d bytes\n" % (apparent, allocated)
        )
    return True


def run_steps(plan, quiet):
    created_container = False
    try:
        for step in plan["steps"]:
            if step["kind"] == "local":
                if step["name"] == "prepare-context":
                    prepare_context(plan, quiet)
                elif step["name"] == "collect-image":
                    if not collect_image(plan, quiet):
                        return EXIT_FAILED
                continue
            if not quiet:
                sys.stdout.write("run %s\n" % " ".join(step["argv"]))
            try:
                completed = subprocess.run(step["argv"], check=False)
            except OSError as error:
                sys.stderr.write("build-rootfs.py: cannot run %s: %s\n" % (step["name"], error))
                return EXIT_FAILED
            if step["name"] == "create-container" and completed.returncode == 0:
                created_container = True
            elif step["name"] == "remove-container" and completed.returncode == 0:
                created_container = False
            if completed.returncode != 0 and not step.get("allow_failure"):
                sys.stderr.write(
                    "build-rootfs.py: step %s failed with exit %d\n"
                    % (step["name"], completed.returncode)
                )
                return EXIT_FAILED
        return EXIT_OK
    finally:
        if created_container:
            subprocess.run(
                [plan["docker"], "rm", "--force", plan["container_name"]],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        exported_tar = os.path.join(plan["context_dir"], "rootfs.tar")
        if os.path.exists(exported_tar):
            try:
                os.remove(exported_tar)
            except OSError:
                pass


def describe_plan(plan):
    lines = []
    lines.append("distro        %s (%s, %s)" % (plan["distro"], plan["release"], plan["libc"]))
    lines.append("base image    %s on %s" % (plan["base_image"], plan["platform"]))
    lines.append(
        "image         %s, %d MB, %d blocks of %d bytes, %d inodes"
        % (
            plan["output_path"],
            plan["image"]["size_mb"],
            plan["image"]["blocks"],
            plan["image"]["block_size"],
            plan["image"]["inodes"],
        )
    )
    lines.append("uuid          %s" % plan["image"]["uuid"])
    lines.append("hash seed     %s" % plan["image"]["hash_seed"])
    lines.append("epoch         %d" % plan["source_date_epoch"])
    lines.append(
        "user          %s uid %d gid %d home %s"
        % (
            plan["user"]["name"],
            plan["user"]["uid"],
            plan["user"]["gid"],
            plan["user"]["home"],
        )
    )
    lines.append("packages      %d (%s)" % (len(plan["packages"]), ", ".join(plan["packages"])))
    lines.append("context       %s" % plan["context_dir"])
    lines.append("steps")
    for index, step in enumerate(plan["steps"], start=1):
        if step["kind"] == "local":
            lines.append("  %d. %s (local) %s" % (index, step["name"], step["description"]))
        else:
            lines.append("  %d. %s %s" % (index, step["name"], " ".join(step["argv"])))
    return "\n".join(lines) + "\n"


def main(argv):
    parser = argparse.ArgumentParser(
        prog="build-rootfs.py",
        description="Build an ext4 rootfs image with deterministic filesystem metadata for pockd.",
        epilog="Exit codes: 0 done, 2 bad arguments, 3 a build step failed.",
    )
    parser.add_argument(
        "--distro", choices=sorted(DISTROS), default="debian", help="distribution profile"
    )
    parser.add_argument(
        "--output",
        default=os.path.join(SCRIPT_DIR, "build", "rootfs.img"),
        help="output ext4 image path",
    )
    parser.add_argument(
        "--size-mb", type=int, default=DEFAULT_SIZE_MB, help="image size in megabytes"
    )
    parser.add_argument("--platform", default="linux/arm64", help="Docker platform to build for")
    parser.add_argument("--docker", default="docker", help="Docker command")
    parser.add_argument("--tag", default=None, help="intermediate Docker image tag")
    parser.add_argument("--container-name", default=None, help="intermediate container name")
    parser.add_argument("--context", default=None, help="build context directory")
    parser.add_argument("--user", default="pockd", help="container user name")
    parser.add_argument("--uid", type=int, default=6500, help="container user id")
    parser.add_argument("--gid", type=int, default=6500, help="container group id")
    parser.add_argument("--hostname", default="pockd", help="hostname written into the image")
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=DEFAULT_SOURCE_DATE_EPOCH,
        help="fixed timestamp applied to every file in the image",
    )
    parser.add_argument(
        "--with-toolchain",
        action="store_true",
        help="also install a C toolchain for native node modules",
    )
    parser.add_argument(
        "--android-sparse",
        action="store_true",
        help="also convert the image with img2simg",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="print the plan without running any step"
    )
    parser.add_argument(
        "--plan-json",
        default=None,
        help="write the plan as json to this path, or to stdout when the path is a single hyphen",
    )
    arguments = parser.parse_args(argv)

    if arguments.size_mb < 512 or arguments.size_mb > 131072:
        sys.stderr.write("build-rootfs.py: --size-mb must be between 512 and 131072\n")
        return EXIT_USAGE
    if arguments.uid < 1 or arguments.uid > 65533 or arguments.gid < 1 or arguments.gid > 65533:
        sys.stderr.write("build-rootfs.py: --uid and --gid must be between 1 and 65533\n")
        return EXIT_USAGE
    if arguments.source_date_epoch < 0:
        sys.stderr.write("build-rootfs.py: --source-date-epoch must not be negative\n")
        return EXIT_USAGE
    if not HOSTNAME_PATTERN.match(arguments.hostname or ""):
        sys.stderr.write(
            "build-rootfs.py: --hostname must be 1 to 63 characters, letters, digits and "
            "hyphens, starting with a letter or a digit\n"
        )
        return EXIT_USAGE
    if not USER_PATTERN.match(arguments.user or ""):
        sys.stderr.write(
            "build-rootfs.py: --user must be 1 to 32 characters, lowercase letters, digits, "
            "underscore and hyphen, starting with a letter or an underscore\n"
        )
        return EXIT_USAGE

    plan = build_plan(arguments)
    stdout_json = arguments.plan_json == "-"

    if arguments.plan_json:
        serialized = json.dumps(plan, indent=2, sort_keys=True) + "\n"
        if stdout_json:
            sys.stdout.write(serialized)
        else:
            directory = os.path.dirname(os.path.abspath(arguments.plan_json))
            os.makedirs(directory, exist_ok=True)
            with open(arguments.plan_json, "w", encoding="utf-8") as handle:
                handle.write(serialized)
            sys.stdout.write("wrote plan %s\n" % arguments.plan_json)

    if arguments.dry_run:
        if not stdout_json:
            sys.stdout.write(describe_plan(plan))
        return EXIT_OK

    if shutil.which(arguments.docker) is None:
        sys.stderr.write(
            "build-rootfs.py: %s is not available, use --dry-run to inspect the plan\n"
            % arguments.docker
        )
        return EXIT_FAILED

    return run_steps(plan, stdout_json)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
