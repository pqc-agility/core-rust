# Benchmarks

How many fields per second the library protects, opens, and searches, and how long one call takes, with PostgreSQL, MySQL, and MariaDB.

```bash
benchmarks/run.sh            # about 12 minutes; needs Docker (or RUNTIME=nerdctl) and Bash
python benchmarks/table.py   # the results as a table
```

`run.sh` starts one database at a time in a container, over TLS, and writes `results.csv`. It uses only containers whose names start with `pqca-bench`, and keeps its build files in `target/bench`.

Options, as environment variables (the comments at the top of `run.sh` list them all): `THREADS`, `DATABASES`, `SETS`, `OUT`; `PG_SSL_GROUPS` (PostgreSQL's key exchange groups); `SECRETS=vault_kv` (keys in OpenBao) with `KEY_TTL` (the key cache); `CONNECT=n` (the first call of a new engine, n times).

The same databases measure the other languages: `benchmarks/run.sh` in [pqc-agility-python](https://github.com/pqc-agility/pqc-agility-python/tree/main/benchmarks) and [pqc-agility-php](https://github.com/pqc-agility/pqc-agility-php/tree/main/benchmarks), and the PHP servers with `benchmarks/servers.sh` there. `valgrind_check.py` reads the memory checks of both (`benchmarks/memcheck.sh` there).

## What is measured

- Calls to `Engine` through the same interface as the C library and the PHP package, with 1, 4, 16, and 64 threads and one database connection per thread.
- A field of 20 bytes with the classification "sensitive, searchable". Opened values are checked.
- Two sets of algorithms. Both are meant to resist quantum computers:
  - `shared_key`: AES-256-CTR encryption, and HMAC-SHA512 message authentication codes
  - `public_key_envelope`: a new data key for each value by X25519MLKEM768 key encapsulation (a post-quantum hybrid), AES-256-CTR encryption with that key, and ML-DSA-65 digital signatures

  - `public_key_envelope_category_5`: the same with ML-KEM-1024 key encapsulation (post-quantum only) and ML-DSA-87 digital signatures, NIST security category 5 instead of 3

  - `envelope_with_hmac` and `shared_key_with_ml_dsa`: one part of the public-key envelope each, X25519MLKEM768 key encapsulation with HMAC-SHA512, or a shared key with ML-DSA-65 signatures
  Search uses an HMAC-SHA512 blind index with all of them.
- Not the application's own query that stores or reads the protected value.

Each measurement lasts 3 seconds after a warm-up of 0.5 seconds and is repeated 3 times. The databases use their default settings, so this is not a comparison of databases.

## The results in `results.csv`

Version `0.1.0-beta.4`, 21 December 2026: AMD Ryzen 7 250 (8 cores), Windows 11, containers in Rancher Desktop sharing 8 virtual CPUs. Other programs there used about 5% of the CPU.

## Version 0.1.0-beta.5, up to 256 threads: `results-beta.5.csv`

24 December 2026, the same computer, library code of commit `fbafb04` (`0.1.0-beta.5` and the old-format value count, which these operations do not use): `THREADS="1 4 16 64 128 256" SETS=shared_key,public_key_envelope OUT=benchmarks/results-beta.5.csv benchmarks/run.sh`. The databases allow 600 connections.

- **Highest throughput at 16 threads**, with every database: as many threads as the computer has virtual CPUs, twice over, since each call also waits for the database. With the shared key, about 30,000 opens and 12,000 to 15,000 protects a second; with the public-key envelope, about 18,500 opens and 8,000 to 9,500 protects.
- **Up to 256 threads: no errors**, and 75 to 100% of the highest throughput, but calls wait: the 99% time grows from 1 to 5 ms (16 threads) to 30 to 240 ms (256 threads). More threads than about 4 per CPU only make calls queue.
- **Compared with beta.4** (`results.csv`), at the same thread counts: MySQL and MariaDB within 3% (median change -0.7% and -0.1%). PostgreSQL measured 6% lower in this run (-3 to -11%), more than the usual variation, so we measured it again later the same day with nothing else running (1 to 64 threads, `results-beta.5-postgresql-recheck.csv`): within 2% of beta.4 (median -1.1%, -2.1 to +0.6%). The first run was slowed by other work on the computer.

## The first call of a new engine: `results-first-open.csv`

`CONNECT=200 benchmarks/run.sh`: 200 times one after another, a new engine (no connection open, nothing cached) and its first `open_field`, which connects to the database over TLS and reads the key. This is what PHP-FPM pays on every request, since it keeps nothing between requests.

| Database | Shared key, median ms | 99% ms | Public-key envelope, median ms | 99% ms |
| :--- | ---: | ---: | ---: | ---: |
| PostgreSQL 19.0, TLS with X25519MLKEM768 (post-quantum hybrid) | 18.9 | 27.0 | 24.4 | 34.0 |
| PostgreSQL 19.0, TLS with X25519 only (`PG_SSL_GROUPS=X25519:prime256v1`) | 18.4 | 26.1 | 23.8 | 32.1 |
| MySQL 8.4 | 10.4 | 17.5 | 14.6 | 19.7 |
| MariaDB 12.3.3 | 12.1 | 18.5 | 16.0 | 22.5 |
| PostgreSQL 19.0, keys in OpenBao 2.7.3 (TLS) | 25.0 | 32.8 | 32.4 | 42.1 |

The post-quantum hybrid key exchange costs no measurable time here (0.5 ms, within the variation). MySQL and MariaDB offer no hybrid group (see the support matrix).

## Keys in OpenBao: `results-openbao.csv`

`SECRETS=vault_kv THREADS="1 4 16 64"`: the keys in OpenBao 2.7.3 (KV version 2, over TLS, in memory) instead of the database, with PostgreSQL 19.0.

- **With the key cache** (300 seconds, the default): as fast as with the keys in the database, within 2 to 6%.
- **Without it** (`KEY_TTL=0`, every call reads its keys): about 12 ms a call for the shared key and 16 ms for the envelope with one thread, and no more than about 500 calls a second with any number of threads. Keep the cache on; a shorter time (such as 30 seconds) still saves almost every read.

## Category 5: `results-category-5.csv`

22 December 2026, the same computer, the library code of the long run below: `SETS=public_key_envelope,public_key_envelope_category_5 OUT=benchmarks/results-category-5.csv benchmarks/run.sh`, and `python benchmarks/table.py results-category-5.csv` for the table.

The category 3 envelope was measured again in the same run, as a check: its results were within 3% of `results.csv`. Compared with it, the category 5 envelope protected 1% slower to 5% faster, within the variation between repetitions (up to 7%). It opened 1 to 6% slower with 4 or more threads, in every case. Timed alone in the same container, the cryptography explains this: to protect, ML-KEM-1024 encapsulation and an ML-DSA-87 signature took 172 µs, against 181 µs for X25519MLKEM768 and ML-DSA-65; to open, decapsulation and verification took 94 µs against 86 µs, and each value is larger to read. Each value stores more: a 1,568-byte encapsulation and a 4,627-byte signature instead of 1,120 and 3,309 bytes (FIPS 203 and 204).

## The two parts of the envelope: `results-mixed.csv`

22 December 2026, the same computer and library code: `SETS=shared_key,public_key_envelope,envelope_with_hmac,shared_key_with_ml_dsa OUT=benchmarks/results-mixed.csv benchmarks/run.sh`, and `python benchmarks/table.py results-mixed.csv`. The shared key and the public-key envelope were measured again in the same run, as a check: within 3% of `results.csv`.

Operations per second, compared with the shared key:

| | Protect, 16 or 64 threads | Open, 16 or 64 threads | Protect, 1 or 4 threads | Open, 1 or 4 threads |
| :--- | ---: | ---: | ---: | ---: |
| Shared key with ML-DSA-65 | 22 to 28% fewer | 25 to 27% fewer | 15 to 18% fewer | 14 to 16% fewer |
| X25519MLKEM768 with HMAC-SHA512 | 12 to 17% fewer | 26 to 29% fewer | 8 to 14% fewer | 16 to 20% fewer |
| Public-key envelope | 29 to 38% fewer | 37 to 42% fewer | 21 to 27% fewer | 25 to 29% fewer |

Two measurements varied by about 13% between repetitions, each because of a single outlying repetition; the tables use the middle one.

## When something fails: `failures.sh`

`failures.sh` keeps one `Engine` busy (`examples/failures.rs`: 8 threads, 40 rounds a second each; a round protects a value, searches for it, opens it, and opens one protected earlier, and checks every result) while it breaks what the engine depends on. The engine reaches the database and OpenBao through [Toxiproxy](https://github.com/Shopify/toxiproxy) 2.12.0 (checked against its published SHA-256), which can cut, reset, hold or delay connections; containers are also frozen and restarted. The library's timeout was 2 seconds (`PQCA_DB_TIMEOUT_MS`, `PQCA_VAULTRT_TIMEOUT_MS`). Every line of `results-failures.csv` is one second: the fault, correct and failed rounds, the failure reasons, the slowest round, memory, open files and threads. `failures_table.py` summarizes it.

24 December 2026, the library of commit `e2ab11c` (`0.1.0-beta.5` and later commits these calls do not use):

| Fault | PostgreSQL 19.0 | MySQL 8.4 | MariaDB 12.3.3 |
| :--- | :--- | :--- | :--- |
| Frozen for 15 s (the server stops answering) | `store_busy`, `store_unavailable`; slowest 3.1 s; back after 1 s | `store_unavailable`; 2.0 s; back at once | the same as MySQL |
| Connections reset, 3 s | `store_unavailable` at once; back at once | `store_unavailable` at once; back after 1 s | the same as MySQL |
| Unreachable, 10 s | `store_unavailable` at once; back at once | the same; back after 1 s | the same; back after 1 s |
| Connections held, no answer, 15 s | `store_busy`, `store_unavailable`; slowest 3.1 s; back after 1 s | `store_unavailable`; 2.0 s; back after 1 s | the same as MySQL |
| Restarted, at a new address (connecting directly) | back 2 s after the restart | back after 3 s | back after 2 s |

- **No wrong value** in any run: 370,922 correct rounds, each checked, including a value protected earlier opened again in every round; 20,990 rounds failed with a reason.
- **One break costs one error per pool** (PostgreSQL rows measured again on 25 December, after commit F-2): when a call finds its connection broken, the pool checks the other idle connections before handing them out. Before, each idle connection failed once on its next use: 240 failed rounds after the reset, now 0. MySQL and MariaDB: the driver checks every connection it hands out.
- **An unanswered connection attempt gives up its place** (PostgreSQL, after commit F-1): when the database is frozen, or a proxy holds connection attempts without answering, each attempt leaves the pool's count when its caller's wait ends; once twice `pool_max` attempts are waiting, further calls fail at once with `store_unavailable` instead of each waiting for the timeout. Measured again with the freeze: the same recovery (correct rounds again within 1 s), calls failing at once instead of after about 3 s, at most 43 threads in the client (17 before). Without the change, a pool whose every place held an unanswered attempt stayed full (`store_busy`) until those attempts ended, even after the server answered again (test `unanswered_connection_attempts_give_up_their_place`).
- **Every failure had a reason** for the application: `store_unavailable` (try again shortly), `store_busy` (the pool was full while the database did not answer). None was reported as tampering, a wrong key or an internal error.
- **Each call ended within the timeout and 1 second** (at most 3.1 s with a 2 s timeout): no call waited for the database to come back.
- **Recovery needed no restart** of the application: at most 3 s after the database was back.
- **Memory, files and threads** stayed level with PostgreSQL (12 to 15 MB). With MySQL and MariaDB the client's memory rose during the faults (from 15 MB to between 48 and 72 MB) and stayed there, as in the 8-hour run, where it levelled off: memory the C library keeps for reuse after reconnections.
- **Restarts are measured without the proxy** (`RESTART=1`): Toxiproxy dials the database in the loop that accepts connections, so a dial to the old address held up every new connection for up to 2 minutes, whatever the client did.

**Distance:** with 1, 10 and 50 ms added to each round trip, a round took about 5 round trips with PostgreSQL and about 9 with MySQL and MariaDB; with 50 ms, 31 rounds a second instead of 320 with PostgreSQL, 17 with MySQL. No errors.

**OpenBao** (keys in OpenBao 2.7.3, KV version 2, PostgreSQL for the rest), the same faults, then a restart (OpenBao comes back sealed), sealed for 15 s, and the engine's token revoked:

| Key cache | During faults of OpenBao | After its token is revoked |
| :--- | :--- | :--- |
| On, 300 s (the default) | No errors while frozen, reset, unreachable, held, 50 ms away, or sealed: the cache served every call. Errors (`store_unavailable`) only once the cached keys had expired during the 100 s restart; back 1 s after unsealing | No errors in the 7 s measured: cached keys are used until they expire |
| Off, 0 s | `store_unavailable`; slowest 6.5 s (3 tries of 2 s); back within 1 s | `store_refused` on every call: a configuration error, not worth repeating |

**A key rotation under faults** (`failures.sh rotation`, `examples/faults/rotation_faults.rs`, `results-rotation-faults.csv`): 200 values in batches of 20. Each step was called first with the database unreachable, then with the connection cut after a random number of bytes, then repeated until it worked, as a job runner would: 96 calls. All 58 calls under a fault failed with `store_unavailable` within 29 ms; all 38 repeats worked. Adding a key version and planning the job create a record each time, so they were tried only with the database unreachable. Afterwards all 200 values were under the new version, opened to their text, and were found by their blind index; the audit chain (12 events) matched signed checkpoints taken before and after.

**Requests to OpenBao per call** (`failures.sh openbao-reads`, OpenBao's audit log, `results-openbao-reads.csv`, 100 calls of each):

| Key cache | Shared key: protect / search / open | Public-key envelope: protect / search / open |
| :--- | :--- | :--- |
| Off | 3 / 1 / 3 | 4 / 1 / 5 |
| On, 300 s | 0 / 0 / 0 | 0 / 0 / 0.05 |

With the cache off, each call reads each of its keys once (a search only its blind-index key), and a call to OpenBao on the same computer took 3 to 10 ms. Until 25 December each call read its keys twice, because the stored-form conversions of the C interface looked them up again; that took 7.5 to 18 ms.

**Python and PHP** (`BINDING=python` or `php`, `BINDING_DIR`): the packages, in one process at 50 rounds a second, with the database frozen, unreachable and holding connections. Every failure reached the application as `PqcaError` (Python) or `PqcaException` (PHP) with the reason `store_unavailable`, within 3.2 s; back within 1 s; memory level (Python 25 to 26 MB, PHP 32 to 33 MB). Results in each package's `benchmarks/failures.csv`.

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
