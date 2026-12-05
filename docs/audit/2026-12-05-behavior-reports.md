# Behavior report verification

Date: 2026-12-05. Synthetic data only. No captured commands were executed and no destination was contacted.

## Scope and implementation

Authenticated, on-demand `/reports` provides disjoint post-login behavior categories, virtual forwarding destination request counts, and repeated ordered command families. It supports the established UTC periods and an optional validated source IP. Dashboard and session source-context links expose global and scoped entry points.

Version-2 migration adds separate normalized labels and event mappings, backfilled in 64-row batches under one transaction. Updates/deletes maintain mappings and remove labels without remaining references. Dictionary digests narrow lookups, with full-value collision checks. Only the explicit `check_<32 hex digits>` marker shape is normalized. Sequence equality uses complete packed integer-ID lists, avoiding hash-only matches and raw command-text sorting. Sessions with fewer than two or more than 512 retained text commands in the period are excluded; long sequences are never matched by a truncated prefix. Previews are capped at twelve steps of 256 characters, with ten result groups.

Sequences use timestamp then retained first-import order, also used in session detail. This is the best available ordering for older records whose millisecond timestamps tie; the event protocol does not contain a separate command ordinal. Window/retention boundaries may produce partial sequences, and matching input does not establish common attacker identity. Host/port values are client requests, with invalid/missing metadata counted separately.

## Verification

- Regression suite: **158 passed, 1 skipped**, 25.91 seconds on the Windows repository environment. The skipped symlink test is prevented by OS permissions.
- Tests cover classification, request multiplicity, unknown targets, order and marker normalization, IP/time scope, bounds, retention, duplicate imports, updates, hash collisions, surrogate input, version-1 upgrade/rollback/retry, and authenticated escaped HTML.
- Independent review identified random UUID ordering of same-millisecond commands. Persisted import order, matching previews/session detail and regression tests resolve it; follow-up review found no additional issues.
- Desktop and 430-pixel mobile browser rendering checked using the isolated preview account/database. Three report sections and a repeated group rendered, no page-width overflow, no console/CSP errors.
- `git diff --check` passed. No remote deployment performed.

## Local performance sample

WSL Ubuntu, Python 3 and SQLite 3.45.1, private mount namespace with a 16 MiB `/tmp` tmpfs. The workload had 40,000 events across 5,000 sessions and 100 IPs: connection, accepted authentication, four commands, and two forwarding requests per session. Four normalized sequence patterns covered all 5,000 sessions. Exact assertions checked behavior, 10,000 destination requests, repeated pattern totals and a 50-session IP scope.

| Measurement | Result |
|---|---:|
| Global report | 31.9 ms |
| Single-IP report | 1.1 ms |
| New tables and all associated indexes | 15,466,496 bytes |
| 16 MiB scratch test | Passed |

These are one local cached run, not Raspberry Pi latency promises or a universal temporary-space bound. Larger/unique workloads need more index and temporary space. `/data` scratch routing remains required. Derived storage and WAL need upgrade headroom, and all persistent tables/indexes share the main-file limit. Back up before upgrading; rolling back to an older image requires the matching pre-upgrade backup because new triggers depend on functions supplied by this version.
