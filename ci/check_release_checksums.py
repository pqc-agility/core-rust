#!/usr/bin/env python3
"""After a release: checks that every crate on crates.io is byte-identical to the archive in the
GitHub release, whose SHA256SUMS and files carry build-provenance attestations.

The publish job runs `cargo publish --no-verify` from a fresh checkout, so this confirms that the
attested archives are the ones crates.io serves.

Usage: python3 ci/check_release_checksums.py v0.1.0-beta.5
Needs the GitHub CLI (`gh`), signed in, for the release download.
"""

import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

REPO = "pqc-agility/pqc-agility-rust"


def index_path(name: str) -> str:
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def crates_io_cksum(name: str, version: str) -> str | None:
    request = urllib.request.Request(f"https://index.crates.io/{index_path(name)}",
                                     headers={"User-Agent": "pqc-agility-release-check"})
    with urllib.request.urlopen(request, timeout=30) as response:
        for line in response.read().decode().splitlines():
            entry = json.loads(line)
            if entry["vers"] == version:
                return entry["cksum"]
    return None


def main() -> int:
    if len(sys.argv) != 2 or not sys.argv[1].startswith("v"):
        sys.exit(__doc__)
    tag = sys.argv[1]
    version = tag[1:]
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["gh", "release", "download", tag, "-R", REPO, "-p", "SHA256SUMS", "-D", tmp],
                       check=True)
        sums = Path(tmp, "SHA256SUMS").read_text().splitlines()
    suffix = f"-{version}.crate"
    crates = [(line.split()[1][: -len(suffix)], line.split()[0])
              for line in sums if line.strip().endswith(suffix)]
    if not crates:
        sys.exit(f"no crates for {version} in SHA256SUMS")
    failures = 0
    for name, released in crates:
        published = crates_io_cksum(name, version)
        ok = published == released
        failures += not ok
        print(f"{'same' if ok else 'DIFFERENT' if published else 'NOT ON CRATES.IO'}  {name}")
        time.sleep(1)  # be gentle with the index
    print(f"{len(crates) - failures} of {len(crates)} crates match the attested archives")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
