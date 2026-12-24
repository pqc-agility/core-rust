"""Summarizes the soak lines of the Python and PHP benchmarks (SOAK=minutes in their
benchmarks/run.sh): per binding, the correct rounds, errors, median and 99% of a round, and each
worker's resident memory after the first minute and at the end, with the highest growth.
Arguments: name=file pairs, for example Python=soak-python.csv PHP=soak-php.csv."""
import csv
import statistics as st
import sys

print("| Binding | Workers | Minutes | Correct rounds | Errors | Median ms | 99% ms, per minute |"
      " Memory MB per worker, after minute 1 | At the end | Largest growth after minute 5 |")
print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
for arg in sys.argv[1:]:
    name, path = arg.split("=", 1)
    rows = [r for r in csv.reader(open(path)) if r and r[0] == "soak"]
    by = {}
    for _, w, _, minute, rounds, errors, med, p99, rss in rows:
        by.setdefault(int(w), []).append((int(minute), int(rounds), int(errors), float(med), float(p99), int(rss)))
    minutes = max(m for v in by.values() for m, *_ in v)
    last = [sorted(v)[-1] for v in by.values()]
    rounds = sum(x[1] for x in last)
    errors = sum(x[2] for x in last)
    med = st.median(x[3] for v in by.values() for x in v)
    p99s = [x[4] for v in by.values() for x in v]
    first = [sorted(v)[0][5] / 1024 for v in by.values()]
    end = [x[5] / 1024 for x in last]
    growth = max(sorted(v)[-1][5] - dict((m, r) for m, *_, r in v).get(5, sorted(v)[0][5]) for v in by.values()) / 1024
    print(f"| {name} | {len(by)} | {minutes} | {rounds:,} | {errors} | {med:.2f} | {min(p99s):.2f} to {max(p99s):.2f} |"
          f" {min(first):.1f} to {max(first):.1f} | {min(end):.1f} to {max(end):.1f} | {growth:.1f} |")
