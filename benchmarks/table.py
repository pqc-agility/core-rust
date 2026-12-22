"""Prints benchmarks/results.csv (or the file named) as Markdown: the median of the repetitions, and their spread."""
import csv
import statistics
from collections import defaultdict
from pathlib import Path

groups = defaultdict(list)
import sys

name = sys.argv[1] if len(sys.argv) > 1 else "results.csv"
with open(Path(__file__).with_name(name), encoding="utf-8") as f:
    for r in csv.DictReader(f):
        groups[r["database"], r["keys"], r["operation"], int(r["threads"])].append(r)

print("| Database | Keys | Operation | Threads | Per second | Lowest to highest | Median ms | 95% ms | 99% ms |")
print("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
for (database, keys, operation, threads), rows in groups.items():
    rate = [int(r["per_second"]) for r in rows]
    ms = [statistics.median(float(r[c]) for r in rows) / 1000 for c in ("median_us", "p95_us", "p99_us")]
    print(f"| {database} | {keys} | {operation} | {threads} | {statistics.median(rate):,.0f} | "
          f"{min(rate):,} to {max(rate):,} | " + " | ".join(f"{x:.2f}" for x in ms) + " |")
