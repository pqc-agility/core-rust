"""Validates CycloneDX 1.6 documents against the official schema (tag 1.6.1, checked by hash).

Usage: python ci/validate_cbom.py <schema folder> <document>...
Needs `jsonschema`. The schema files are downloaded into the folder when they are missing.
"""

import hashlib
import json
import pathlib
import sys
import urllib.request

from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

BASE = "https://raw.githubusercontent.com/CycloneDX/specification/8a27bfd1be5be0dcb2c208a34d2f4fa0b6d75bd7/schema/"
SCHEMAS = {
    "bom-1.6.schema.json": "efc54d749e32a6e16abd19394b80b4c67d846e12c782e04505130375f94ea541",
    "spdx.schema.json": "c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}


def load(folder: pathlib.Path, name: str) -> dict:
    path = folder / name
    if not path.exists():
        with urllib.request.urlopen(BASE + name, timeout=30) as r:  # noqa: S310 (fixed https URL)
            path.write_bytes(r.read())
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != SCHEMAS[name]:
        sys.exit(f"{name}: unexpected SHA-256")
    return json.loads(data)


def main() -> None:
    folder = pathlib.Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    schemas = {n: load(folder, n) for n in SCHEMAS}
    registry = Registry().with_resources(
        (uri, Resource.from_contents(s, default_specification=DRAFT7))
        for n, s in schemas.items()
        for uri in (s["$id"], "http://cyclonedx.org/schema/" + n)
    )
    validator = Draft7Validator(
        schemas["bom-1.6.schema.json"], registry=registry, format_checker=FormatChecker()
    )
    if len(sys.argv) < 3:
        sys.exit("no documents given")
    failed = False
    for doc in sys.argv[2:]:
        bom = json.loads(pathlib.Path(doc).read_text(encoding="utf-8"))
        errors = list(validator.iter_errors(bom))
        for e in errors[:20]:
            print(f"{doc}: {list(e.absolute_path)}: {e.message[:300]}")
        print(f"{doc}: {len(bom['components'])} components, {len(errors)} schema errors")
        failed = failed or bool(errors)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
