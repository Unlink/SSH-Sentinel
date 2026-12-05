# Statistics normalization implementation plan

> **For agentic workers:** Use superpowers:executing-plans to execute this focused plan.

**Goal:** Reduce dashboard temporary storage and repeated work while preserving exact retained-event statistics.

**Architecture:** Keep the existing event protocol and database queries compatible. Add a normalized dictionary of command/user labels and compact hourly counts. SQLite triggers maintain counts transactionally on inserts, updates and retention deletes. Hashes narrow dictionary lookups; full-value comparison resolves collisions. Backfill existing databases once in bounded batches. Use indexed counts/ranges for the remaining statistics.

**Tech stack:** Python standard library, SQLite, existing pytest suite; no new dependencies.

- [x] Reproduce sort pressure and capture a baseline on synthetic long-command history.
- [x] Add failing tests for exact statistics, migration, collisions, updates, duplicate imports and retention cleanup.
- [x] Implement normalized statistics and one-time atomic migration; keep memory and lookup keys bounded.
- [x] Replace raw text grouping and activity sorting with normalized/indexed queries.
- [x] Compare results, temporary files, read/write time and database size; retain `/data` scratch-space protection.
- [x] Run the full suite, review the change and document tradeoffs. Exclude local RPi Compose from delivery.

Verification: 137 tests passed, one skipped because Windows does not permit symlink creation. Independent review identified a Unicode UDF-boundary issue; regression coverage and BLOB transport fixed it, and follow-up review found no additional issues. See the dated performance report for baseline and normalized measurements.
