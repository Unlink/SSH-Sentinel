# Behavior, forwarding targets and repeated command sequences

> **For agentic workers:** Execute inline with superpowers:executing-plans and a final independent review.

**Goal:** Add three exact, retained-data reports with global and source-IP scopes.

**Design:** An authenticated on-demand `/reports` page links from the dashboard and session source context. It shares the 24-hour/7-day/30-day UTC windows. Post-login behavior classifies sessions once into no command/tunnel activity, commands only, forwarding only or both; sessions without retained accepted-login/shell/tunnel evidence are reported separately. Forwarding targets aggregate recorded requests, never actual outbound connections. Repeated sequences preserve order and collapse only `check_<32 hex digits>` markers; exact normalized command values resolve digest collisions. Original events remain intact.

**Storage:** Add separate normalized command-family/target labels and compact event mappings for both report scopes. Atomic version-2 migration and triggers maintain insert/delete/update consistency, with bounded backfill batches. Group sequences by packed integer family IDs, not payload text. Analyze sequences of 2–512 retained commands in the selected window; explicitly report excluded shorter/longer sessions. Return at most ten repeated groups and short previews, with an example-session link. New mappings and indexes share the main DB limit and need migration headroom.

- [x] Reproduce missing behavior with tests for classification, targets, order, marker normalization, IP/time filters and bounds.
- [x] Implement migration, transactional maintenance and compact report queries; preserve retention, surrogate handling and rollback.
- [x] Build English report UI, source/global navigation and escaped previews without new dependencies or outbound activity.
- [x] Verify desktop/mobile, storage/query behavior, full tests and independent review.
- [x] Document semantics and upgrade costs; prepare delivery excluding local RPi Compose.

Ruling: use normalized event mappings for targets as well as command families instead of global hourly target counters; this supports exact IP scopes without a second duplicate aggregation, at the cost of more compact metadata/index storage.

Verification: 158 passed, one OS symlink skip. Independent review caught same-millisecond UUID ordering; persisted first-import ordering and matching session detail resolve it. Desktop/mobile rendering and the 16 MiB scratch performance sample passed. See the dated verification report.
