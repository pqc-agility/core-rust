"""Summarizes failures.sh results: one row per run and phase, in the order they happened.

Usage: python benchmarks/failures_table.py results-failures.csv
For each phase: seconds, correct and failed rounds, the failure reasons, the slowest round, and,
after a fault, how many seconds passed before every round was correct again. Then memory, open
files and threads at the start and the end of each run.
"""

import csv
import sys
from collections import Counter

rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
runs = {}
for r in rows:
    runs.setdefault(r["run"], []).append(r)

print("| Run | Phase | Seconds | Correct | Failed | Reasons | Slowest round, ms | Back to no errors after |")
print("| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: |")
for run, lines in runs.items():
    phases = []
    for line in lines:
        if not phases or phases[-1][0] != line["phase"]:
            phases.append((line["phase"], []))
        phases[-1][1].append(line)
    for phase, part in phases:
        reasons = Counter()
        for line in part:
            for item in filter(None, line["reasons"].split(";")):
                name, count = item.rsplit(":", 1)
                reasons[name] += int(count)
        recovered = ""
        if phase.startswith("after-"):
            for i, line in enumerate(part):
                if int(line["failed"]) == 0 and int(line["ok"]) > 0:
                    recovered = f"{i} s"
                    break
            else:
                recovered = "not within the phase"
        print(
            f"| {run} | {phase} | {len(part)} | {sum(int(l['ok']) for l in part):,} "
            f"| {sum(int(l['failed']) for l in part):,} "
            f"| {', '.join(f'{k} {v}' for k, v in reasons.most_common()) or '-'} "
            f"| {max(int(l['slowest_ms']) for l in part):,} | {recovered} |"
        )
print()
print("| Run | Memory, start and end (MB) | Open files, start and end | Threads, start and end |")
print("| :--- | ---: | ---: | ---: |")
for run, lines in runs.items():
    first, last = lines[0], lines[-1]
    mb = lambda line: f"{int(line['memory_kib']) / 1024:.0f}"
    print(
        f"| {run} | {mb(first)} / {mb(last)} | {first['files']} / {last['files']} "
        f"| {first['threads']} / {last['threads']} |"
    )
