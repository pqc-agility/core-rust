# Benchmarks

How many fields per second the library protects, opens, and searches, and how long one call takes, with PostgreSQL, MySQL, and MariaDB.

```bash
benchmarks/run.sh            # about 12 minutes; needs Docker (or RUNTIME=nerdctl) and Bash
python benchmarks/table.py   # the results as a table
```

`run.sh` starts one database at a time in a container, over TLS, and writes `results.csv`. It uses only containers whose names start with `pqca-bench`, and keeps its build files in `target/bench`.

## What is measured

- Calls to `Engine` through the same interface as the C library and the PHP package, with 1, 4, 16, and 64 threads and one database connection per thread.
- A field of 20 bytes with the classification "sensitive, searchable". Opened values are checked.
- Two sets of algorithms. Both are meant to resist quantum computers:
  - `symmetric`: AES-256-CTR and HMAC-SHA512
  - `asymmetric`: X25519MLKEM768 with AES-256-CTR, and ML-DSA-65 signatures
- Not the application's own query that stores or reads the protected value.

Each measurement lasts 3 seconds after a warm-up of 0.5 seconds and is repeated 3 times. The databases use their default settings, so this is not a comparison of databases.

## The results in `results.csv`

Version `0.1.0-beta.4`, 21 December 2026: AMD Ryzen 7 250 (8 cores), Windows 11, containers in Rancher Desktop sharing 8 virtual CPUs. Other programs there used about 5% of the CPU.

## A long run

```bash
benchmarks/soak.sh 480 30    # 480 minutes; ends all connections every 30 minutes
benchmarks/soak.sh stop      # removes the containers
```

`soak.sh` runs all three databases at the same time, in the background, with a client at a steady rate for each. Every round protects, searches, and opens a value and checks it. Once a minute, `target/bench/soak/*.csv` gets a line with the correct rounds, errors, times, memory, open files, and threads; `examples/soak.rs` describes the columns.
