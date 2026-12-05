# Source activity reports implementation plan

> **For agentic workers:** Use superpowers:executing-plans for inline execution and one final independent review.

**Goal:** Add useful source context primarily to session details, with complementary dashboard reports.

**Architecture:** Reuse local SQLite, the existing Chart.js asset, session summaries and offline GeoIP. Source context excludes the selected session and uses explicit 24-hour/7-day/30-day UTC buckets. Count distinct related sessions, not raw events, and link at most ten recent sessions. Queries use bound IP/session parameters, fixed time ranges and compact grouped fields; never group raw command text. Add a covering source/session index for grouped source reports. Keep raw payloads and passwords in authenticated session detail/export only.

**Reports:** Other sessions from the same IP, other authentication attempts/commands/virtual tunnel requests, time diagram and recent related sessions. Dashboard: returning sources (2+ recorded connections in range), additional recorded connections, simulated authentication outcomes, and command/forwarding series in the time chart. Counts describe retained observations, not confirmed unique attackers or real compromise.

- [x] Add failing tests for source/session isolation, distinct counts, period boundaries, partial sessions, empty results, query plans, authentication and escaping.
- [x] Implement indexed source aggregates and dashboard extensions with bounded results and consistent snapshots.
- [x] Add English report sections and local charts; preserve the command-first detail layout and keyboard access.
- [x] Verify desktop/mobile rendering, exact counts, full tests and independent review.
- [x] Document definitions and index/startup tradeoffs; prepare delivery without the local RPi Compose.

Verification: 148 passed, one skipped because Windows does not permit symlink creation. Local browser verification rendered both charts with no console/CSP errors; the 430 px viewport had no page-width overflow. An isolated Linux test with 50,000 synthetic events and 16 MiB scratch returned exact counts for 9,999 other sessions in 41.5 ms; the new source index used 5,488,640 bytes. Independent review found no actionable issues.
