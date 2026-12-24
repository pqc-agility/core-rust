"""Counts OpenBao requests per library call, from failures.sh openbao-reads.

Usage: python3 -I benchmarks/openbao_reads.py COUNTS.csv AUDIT.log
COUNTS.csv: key cache seconds, set, operation, calls, start and end in Unix milliseconds.
AUDIT.log: OpenBao's file audit log (one JSON object per line). Each request is logged twice, as
"request" and "response"; the responses are counted, by path and operation, within each window.
"""

import csv
import json
import sys
from collections import Counter
from datetime import datetime

responses = []
for line in open(sys.argv[2], encoding="utf-8"):
    entry = json.loads(line)
    if entry.get("type") != "response":
        continue
    when = datetime.fromisoformat(entry["time"].replace("Z", "+00:00")).timestamp() * 1000
    request = entry.get("request", {})
    responses.append((when, f"{request.get('operation', '?')} {request.get('path', '?')}"))

print("| Key cache | Set | Operation | Calls | OpenBao requests | Per call | Requests |")
print("| ---: | :--- | :--- | ---: | ---: | ---: | :--- |")
for ttl, column, operation, calls, begin, end in csv.reader(open(sys.argv[1], encoding="utf-8")):
    seen = Counter(what for when, what in responses if int(begin) <= when <= int(end))
    total = sum(seen.values())
    # Paths name a key; show only their shape.
    shapes = Counter()
    for what, n in seen.items():
        op, path = what.split(" ", 1)
        parts = path.split("/")
        shapes[f"{op} {'/'.join(parts[:2])}/..."] += n
    listed = ", ".join(f"{k}: {v}" for k, v in shapes.most_common())
    print(f"| {ttl} s | {column} | {operation} | {calls} | {total} | {total / int(calls):.2f} | {listed or '-'} |")
