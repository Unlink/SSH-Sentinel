# Statistics normalization: measurements and verification

Date: 2026-12-05. Synthetic data only; no captured credentials or attacker payloads were used.

## Change

The dashboard previously grouped full raw JSON command/user strings on every request. It now stores a normalized label dictionary and hourly counts, maintained transactionally on event inserts, updates and deletes. Hash lookups compare the full original scalar value, including collision tests. SHA-256 keys keep the dictionary index compact even for 4096-character commands. Hourly counters group by integer label ID; their primary-key order avoids an unbounded GROUP BY sort. Only the bounded top ten need ranking. Connection statistics use a small partial covering index; remaining counts and chart buckets use existing indexed ranges. Each report uses one WAL read snapshot.

Existing databases are backfilled once in 64-row batches under an atomic migration (`user_version=1`). No full history is buffered in Python and raw events/admin accounts are preserved. Failed migrations roll back. Derived data follows raw-event retention and shares the database file limit; it does not change the raw event-data budget. Extra storage is required and old images need the pre-upgrade backup for rollback.

## Workload and method

WSL Ubuntu, Python 3, SQLite 3.45.1; Windows regression tests also used SQLite 3.50.4. Compared source at `de9d673` with the revised implementation. These are local development measurements, not Raspberry Pi latency promises.

Each case contained 24,000 events: 12,000 commands, 6,000 authentication attempts, and 2,000 each of connections, shell starts and disconnects. Commands were about 4,017 ASCII characters; timestamps covered 144 hours, connection addresses covered 128 IPs and authentication attempts used 32 usernames. The repeated case used 50 command labels; the unique case used 12,000. The seven-day statistics results were compared for exact equality.

A private Linux mount namespace mounted a 16 MiB tmpfs at `/tmp`. Each query phase ran in a fresh process with its own `SQLITE_TMPDIR`, avoiding SQLite temporary-directory caching. The baseline was also measured against an unrestricted scratch directory. A monitor sampled open SQLite `etilqs` temporary-file sizes through `/proc/self/fd` every 2 ms. Peak bytes are observed file lengths, not a proof of zero allocation at every instant. Database sizes were measured after WAL checkpoint/truncation. Timings are one local run with OS caches, not a statistical distribution.

| Metric | Repeated labels | Unique labels |
|---|---:|---:|
| Baseline statistics time | 110.6 ms | 135.5 ms |
| Normalized statistics time | 3.9 ms | 16.5 ms |
| Baseline observed temporary files | 99,743,256 bytes | 99,743,256 bytes |
| Normalized observed temporary files | 0 bytes | 0 bytes |
| Baseline with 16 MiB scratch | `database or disk is full` | `database or disk is full` |
| Normalized with 16 MiB scratch | Passed | Passed |
| Original database size | 64,077,824 bytes | 64,077,824 bytes |
| Normalized database size | 64,573,440 bytes | 120,578,048 bytes |
| One-time backfill | 207.3 ms | 403.4 ms |
| Original bulk insert time | 330.3 ms | 322.5 ms |
| Normalized bulk insert time | 670.8 ms | 709.6 ms |

Normalization substantially reduces repeated read work and temporary sorting, at the cost of more write work and persistent derived data. Unique random markers reduce deduplication benefits. Keep `/data` scratch routing for migrations and other queries; this change does not establish a fixed scratch-space bound for session lists, exports or all future queries.

## Verification

Regression coverage compares 1/7/30-day totals, top lists and activity against raw-event queries. It covers legacy migration, repeated startup, duplicate event insertion, existing admin preservation, forced hash collisions, numeric/null labels, retention cleanup, kind/timestamp/data updates, rollback, migration retry, concurrent import snapshots and unpaired Unicode surrogates. Query-plan checks reject unbounded dashboard GROUP BY/DISTINCT temporary sorting. Final Windows suite: 137 passed, one skipped because the OS does not permit symlink creation (24.53 seconds). Independent review found a surrogate-decoding issue at the SQLite/Python UDF boundary; byte transport and regression coverage resolved it, and follow-up review found no additional actionable issues. `git diff --check` passed. No remote Raspberry Pi deployment was performed.
