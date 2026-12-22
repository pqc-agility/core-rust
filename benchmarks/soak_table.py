"""Prints a long run's results as Markdown: benchmarks/soak_table.py [folder] [minutes between cuts]."""
import re
import statistics
import sys
from pathlib import Path

folder = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("soak")
pause = 60 * int(sys.argv[2] if len(sys.argv) > 2 else 30)
columns = "database minute rounds errors median_us p99_us slowest_ms memory_kib files threads".split()

print("| Database | Minutes | Correct rounds | Errors (at a cut) | Median ms | 99% ms, per minute | "
      "Slowest ms | Memory MB: start, highest, end | Open files | Threads |")
print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
for path in sorted(folder.glob("*.csv")):
    rows = [dict(zip(columns, line.rsplit(",", 9))) for line in path.read_text().splitlines()]
    num = lambda c: [int(r[c]) for r in rows]
    # An error "at a cut" happened within 5 seconds of ending the connections.
    seconds = [int(s) for s in re.findall(r": second (\d+):", path.with_suffix(".err").read_text())]
    at_cut = sum(1 for s in seconds if min(s % pause, pause - s % pause) <= 5)
    memory = [m / 1024 for m in num("memory_kib")]
    p99 = num("p99_us")
    print(f"| {rows[0]['database']} | {len(rows)} | {sum(num('rounds')):,} | {sum(num('errors'))} ({at_cut}) | "
          f"{statistics.median(num('median_us')) / 1000:.2f} | {min(p99) / 1000:.2f} to {max(p99) / 1000:.2f} | "
          f"{max(num('slowest_ms'))} | {memory[0]:.0f}, {max(memory):.0f}, {memory[-1]:.0f} | "
          f"{min(num('files'))} to {max(num('files'))} | {min(num('threads'))} to {max(num('threads'))} |")
