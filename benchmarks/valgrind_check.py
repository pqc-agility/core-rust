"""Reads Valgrind memcheck logs (arguments) and fails if any error involves the PQC Agility
library: an invalid read or write, a use of freed or uninitialised memory, an invalid or
mismatched free (in any process), or memory definitely lost in a main process.

Leaks in forked children are counted but do not fail the check: a child made by fork() that ends
with _exit() (as the fork tests do) frees nothing, so its thread-local state (aws-lc's random
generator, 192 bytes) and anything another thread of the parent was using at the moment of the
fork stay allocated. The parent process is checked in full. The interpreter's own reports are
counted but do not fail the check (Python and PHP keep some memory until exit by design).
Prints one line per log."""
import re
import sys

ACCESS = re.compile(r"Invalid (read|write|free)|Mismatched free|use of uninitialised|"
                    r"Conditional jump or move depends on uninitialised")
LEAK = re.compile(r"definitely lost in")
failed = False
for path in sys.argv[1:]:
    text = open(path, errors="replace").read()
    # A main process prints its command line; a forked child (without exec) does not.
    mains = set(re.findall(r"==(\d+)== Command:", text))
    records = re.split(r"\n==\d+== \n", text)
    access = leaks_main = leaks_child = others = 0
    for record in records:
        pid = re.search(r"==(\d+)==", record)
        pid = pid.group(1) if pid else ""
        is_access, is_leak = bool(ACCESS.search(record)), bool(LEAK.search(record))
        if not (is_access or is_leak):
            continue
        if "libpqc_agility" not in record:
            others += 1
        elif is_access:
            access += 1
            print(record[:3000])
        elif pid in mains:
            leaks_main += 1
            print(record[:3000])
        else:
            leaks_child += 1
    print(f"{path}: library: invalid accesses {access}, leaks in main processes {leaks_main}, "
          f"leaks in forked children ending with _exit {leaks_child} (expected); "
          f"interpreter or other reports {others}")
    failed = failed or access > 0 or leaks_main > 0 or "ERROR SUMMARY" not in text
sys.exit(1 if failed else 0)
