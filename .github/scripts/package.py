# Copyright (c) 2026 rin contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "https://github.com/sylvieisnton/rin"
TARGETS = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
}
BINARIES = {"rin-client": "rin", "rin-server": "rin-server"}
NOTICES = [
    "LICENSE",
    "server/LICENSE",
    "NOTICE.md",
    "COPYRIGHT.md",
    "THIRD-PARTY.md",
    "TRADEMARKS.md",
]
LICENSE_NAME = re.compile(r"^(licen[cs]e|copying|notice|unlicense|copyright)", re.IGNORECASE)
SHARED_LICENSES = {"alloc-stdlib": "alloc-no-stdlib"}


def run(*command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def linked_packages(target):
    metadata = json.loads(
        run("cargo", "metadata", "--format-version=1", "--locked", "--filter-platform", target)
    )
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    members = set(metadata["workspace_members"])
    pending = [identifier for identifier in members if packages[identifier]["name"] in BINARIES]
    seen = set()
    while pending:
        identifier = pending.pop()
        if identifier in seen:
            continue
        seen.add(identifier)
        for dependency in nodes[identifier]["deps"]:
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                pending.append(dependency["pkg"])
    linked = [packages[identifier] for identifier in seen - members]
    versions = {name: packages[identifier]["version"] for identifier in members
                for name in [packages[identifier]["name"]] if name in BINARIES}
    return sorted(linked, key=lambda package: (package["name"], package["version"])), versions


def license_files(package):
    directory = Path(package["manifest_path"]).parent
    return sorted(
        path for path in directory.rglob("*") if path.is_file() and LICENSE_NAME.match(path.name)
    )


def third_party_licenses(packages):
    by_name = {package["name"]: package for package in packages}
    texts = {}
    referenced = []
    for package in packages:
        label = f"{package['name']} {package['version']} ({package['license']})"
        files = license_files(package)
        if not files and package["name"] in SHARED_LICENSES:
            files = license_files(by_name[SHARED_LICENSES[package["name"]]])
        if not files:
            if "Apache-2.0" not in (package["license"] or ""):
                sys.exit(f"no license text for {label}")
            referenced.append(f"{label}: {', '.join(package['authors'])}")
            continue
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            texts.setdefault(text, []).append(label)

    minmax = (ROOT / "third_party/quiche/src/minmax.rs").read_text(encoding="utf-8")
    header = []
    for line in minmax.splitlines():
        if not line.startswith("//"):
            break
        header.append(line.removeprefix("//").removeprefix(" "))
    texts.setdefault("\n".join(header).strip(), []).append("quiche src/minmax.rs")

    sections = [
        f"{chr(10).join(dict.fromkeys(labels))}\n\n{text}" for text, labels in texts.items()
    ]
    if referenced:
        apache = (ROOT / "LICENSE").read_text(encoding="utf-8").strip()
        sections.append(
            "The following are used under the Apache License, Version 2.0:\n"
            f"{chr(10).join(referenced)}\n\n{apache}"
        )
    return f"\n\n{'=' * 80}\n\n".join(sections) + "\n"


def add(archive, name, data, mode):
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    entry.mode = mode
    archive.addfile(entry, io.BytesIO(data))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("arch", choices=TARGETS)
    parser.add_argument("output", type=Path)
    parser.add_argument("--channel", choices=["stable", "canary"], required=True)
    parser.add_argument("--binaries", type=Path, default=ROOT / "target/release")
    arguments = parser.parse_args()

    packages, versions = linked_packages(TARGETS[arguments.arch])
    if len(set(versions.values())) != 1:
        sys.exit(f"client and relay versions differ: {versions}")
    version = versions["rin-server"]
    commit = run("git", "rev-parse", "HEAD")
    if arguments.channel == "canary":
        version = f"{version}-canary.{run('git', 'log', '-1', '--format=%ct')}.g{commit[:7]}"

    source = (
        f"rin {version} was built from commit {commit}.\n\n"
        f"The complete corresponding source is available at no charge from:\n"
        f"{REPOSITORY}/tree/{commit}\n"
        f"{REPOSITORY}/archive/{commit}.tar.gz\n"
    )
    build = {"version": version, "channel": arguments.channel, "commit": commit}

    arguments.output.mkdir(parents=True, exist_ok=True)
    archive_path = arguments.output / f"rin-{arguments.arch}-linux.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        for binary in BINARIES.values():
            add(archive, binary, (arguments.binaries / binary).read_bytes(), 0o755)
        for notice in NOTICES:
            add(archive, notice, (ROOT / notice).read_bytes(), 0o644)
        add(archive, "THIRD-PARTY-LICENSES.txt", third_party_licenses(packages).encode(), 0o644)
        add(archive, "SOURCE.txt", source.encode(), 0o644)
        add(archive, "version.json", (json.dumps(build) + "\n").encode(), 0o644)

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    checksum = archive_path.with_name(f"{archive_path.name}.sha256")
    checksum.write_text(f"{digest}  {archive_path.name}\n")
    print(f"{archive_path} {version}")


if __name__ == "__main__":
    main()
