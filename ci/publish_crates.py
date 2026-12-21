#!/usr/bin/env python3
"""Publishes the workspace's crates to crates.io in dependency order; safe to run again.

Crates whose version is already on crates.io are skipped, so a failed or interrupted release
continues where it stopped. crates.io limits how fast one account creates new crates; when it
answers 429, the script waits and tries the same crate again.

Usage: python3 ci/publish_crates.py [--list]     (--list prints the order and publishes nothing)
Needs CARGO_REGISTRY_TOKEN. Archives are not rebuilt here (--no-verify): the release workflow's
`package` job has already built every crate from its own archive.
"""

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

WAIT_SECONDS = 11 * 60  # crates.io allows a new crate about every 10 minutes after the first few
MAX_WAITS = 20


def publish_order(metadata: dict) -> list[tuple[str, str]]:
    """Published crates (name, version), each after the workspace crates it depends on.

    Development dependencies have no version requirement ("*"), are removed from the published
    manifest, and so do not affect the order.
    """
    crates = {p["name"]: p for p in metadata["packages"] if p["publish"] != []}
    needs = {
        name: {d["name"] for d in p["dependencies"] if d.get("path") and d["req"] != "*"}
        for name, p in crates.items()
    }
    order: list[tuple[str, str]] = []
    done: set[str] = set()
    while len(done) < len(crates):
        ready = sorted(n for n in crates if n not in done and needs[n] <= done)
        if not ready:
            sys.exit(f"dependency cycle or unpublished dependency among {sorted(set(crates) - done)}")
        order += [(n, crates[n]["version"]) for n in ready]
        done.update(ready)
    return order


def is_published(name: str, version: str) -> bool:
    """Whether the sparse index lists this version (names here have four or more characters)."""
    url = f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}"
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            lines = response.read().decode().splitlines()
    except urllib.error.HTTPError as error:
        if error.code in (404, 410, 451):
            return False
        raise
    return any(json.loads(line)["vers"] == version for line in lines if line)


def publish(name: str, version: str) -> None:
    for _ in range(MAX_WAITS):
        result = subprocess.run(
            ["cargo", "publish", "--locked", "--no-verify", "-p", name],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
        )
        print(result.stdout, flush=True)
        if result.returncode == 0:
            return
        output = result.stdout.lower()
        if "already exists" in output or "already uploaded" in output:
            print(f"{name} {version}: already published", flush=True)
            return
        if "429" not in output and "too many" not in output:
            sys.exit(f"{name} {version}: publishing failed")
        print(f"{name} {version}: rate limited; next attempt in {WAIT_SECONDS // 60} minutes", flush=True)
        time.sleep(WAIT_SECONDS)
    sys.exit(f"{name} {version}: still rate limited; run this job again later")


def main() -> None:
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"]))
    order = publish_order(metadata)
    for name, version in order:
        if sys.argv[1:] == ["--list"]:
            print(name, version, "published" if is_published(name, version) else "not published")
        elif is_published(name, version):
            print(f"{name} {version}: already published", flush=True)
        else:
            publish(name, version)


if __name__ == "__main__":
    main()
