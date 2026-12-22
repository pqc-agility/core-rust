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
  - `shared_key`: AES-256-CTR encryption, and HMAC-SHA512 message authentication codes
  - `public_key_envelope`: a new data key for each value by X25519MLKEM768 key encapsulation (a post-quantum hybrid), AES-256-CTR encryption with that key, and ML-DSA-65 digital signatures

  Search uses an HMAC-SHA512 blind index with both.- Not the application's own query that stores or reads the protected value.

Each measurement lasts 3 seconds after a warm-up of 0.5 seconds and is repeated 3 times. The databases use their default settings, so this is not a comparison of databases.

## The results in `results.csv`

Version `0.1.0-beta.4`, 21 December 2026: AMD Ryzen 7 250 (8 cores), Windows 11, containers in Rancher Desktop sharing 8 virtual CPUs. Other programs there used about 5% of the CPU.

## A long run

```bash
benchmarks/soak.sh 480 30           # 480 minutes; ends all connections every 30 minutes
benchmarks/soak.sh stop             # removes the containers
python benchmarks/soak_table.py     # the results in benchmarks/soak as a table
```

`soak.sh` runs all three databases at the same time, in the background, with its own client for each: 8 threads, each doing 60 rounds a second (`RATE`). Half the threads use the shared-key set and half the public-key envelope. Every round protects a value, searches for it, and opens it, and checks both results; a wrong value stops the client. Once a minute, `target/bench/soak/<database>.csv` gets a line with: database, minute, correct rounds, errors, median and 99% of a round in microseconds, slowest round in milliseconds, resident memory in KiB, open files, and threads. Errors go to `<database>.err` with the second they happened.

To check that the connection pools recover, the database ends all of the client's connections every 30 minutes, as a restart or failover would.

### The results in `soak/`

Library code of commit `d9a6870` (`0.1.0-beta.4` and one MySQL change), 22 December 2026, 00:14 to 08:15, on the computer described above:

| Database | Minutes | Correct rounds | Errors (at a cut) | Median ms | 99% ms, per minute | Slowest ms | Memory MB: start, highest, end | Open files | Threads |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| MariaDB 12.3.3 | 480 | 13,822,688 | 6 (6) | 2.57 | 3.47 to 21.02 | 189 | 40, 74, 58 | 11 to 12 | 5 to 9 |
| MySQL 8.4 | 480 | 13,822,704 | 12 (12) | 2.54 | 3.42 to 20.87 | 222 | 40, 77, 66 | 11 to 12 | 5 to 9 |
| PostgreSQL 19.0 | 480 | 13,822,625 | 72 (72) | 2.13 | 2.98 to 17.76 | 142 | 10, 15, 15 | 36 to 36 | 9 to 21 |

- **No wrong values.** About 41.5 million rounds, each with three calls.
- **Errors only at the cuts:** `store_unavailable`, for the rounds that were using a connection when it was ended; the next round worked. PostgreSQL reports more because the client notices an ended connection at once. No errors at any other time.
- **Steady speed.** The 99% time was between 3 and 4 ms in almost every minute, including the minutes with a cut. It was higher in minutes 4 and 352 for all three databases at once: other work on the same computer (in minute 4, a build). MariaDB alone reached 7 ms once, in minute 436.
- **Memory: no leak.** With MySQL and MariaDB, memory rose in the first two to three hours and then went up and down. With PostgreSQL it rose by about 5 MB in 8 hours, mostly at the cuts, and more slowly as the hours passed. A separate run of 12 minutes with PostgreSQL, ending the connections every minute, was traced with heaptrack: of 138 million allocations, 41 were not freed at the end (16.7 KB, the thread data of threads still running), and the program never used more than 1.1 MB of heap. The growth is memory that the Linux C library keeps for reuse: each reconnection starts short-lived threads, and freed memory stays in their pools. With `MALLOC_ARENA_MAX=1` the same run grew about half as much.
- **Open files and threads stayed level.** The extra threads with PostgreSQL appear only during reconnections, while each connection is made on its own thread.
