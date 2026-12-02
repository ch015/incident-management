# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org/); before 1.0
any minor version may change formats.

## [0.3.0] - 2026-12-02

The first version meant for real incident handling on your own machine and data.

### Added
- **Workspace** (`incman init`): users with roles (viewer, responder, lead) and web
  tokens (only hashes stored), one append-only store for all cases, HMAC key, H anchor
  file, content-addressed evidence store, editable playbooks and a frozen copy of every
  playbook a case was opened with.
- **Alert import** (`incman alert import`): Chainsaw (`hunt --json/--jsonl`), Hayabusa
  (`dfir-timeline` JSON/JSONL/CSV) and generic JSON/NDJSON/CSV with `--map`. Grouping into
  cases by host or rule, re-import detection, `--min-level`, `--dry-run`; the input file
  is registered as evidence.
- **Case work from the CLI**: `case`, `step` (done, assign, skip request, approve,
  reject), `phase`, `note` (with `--at` for earlier events), `observable`, `fact`,
  `evidence` (add, transfer, list, get).
- **Reports**: Markdown, single-file HTML and JSON built from the log and its
  verification (`incman report`).
- **Bundles**: `incman export` writes a self-contained case bundle with
  `verify_bundle.py`, a standard-library-only verifier; `incman verify-bundle` also
  replays playbook rules.
- **Backup and restore** of a whole workspace, consistent while the server runs.
- **Local web UI** (`incman serve`): loopback only, token login, CSRF and origin checks,
  strict CSP; the same case path as the CLI with a live elapsed-time clock.
- **Playbook pack**: phishing and account compromise, ransomware, credential theft or
  leaks, cloud access key exposure, web shell, insider data exfiltration, detection-rule
  hits on a host, generic.
- Playbook format: optional `references`, `tags` and per-step `guidance`.
- Engine: `step_assigned`, `skip_requested`, `skip_rejected`; store transactions and
  incremental reads.
- Exit code 3 for refusals (gate, role, engine rule).
- `scripts/bench_workspace.py` (1,000 cases, ~100,000 events, two HTTP users) and
  `scripts/realuse/` (pinned public tools and data, end-to-end HTTP check).
- `SECURITY.md`, `CHANGELOG.md`.

### Changed
- The verifier's anchor time bound is computed with prefix maxima (same results,
  linear time).
- The planned v0.3 LLM experiment moves to v0.4.

### Fixed before release (independent review of v0.3)
- Web: the playbook field took a server file path and echoed parts of the file in
  errors; it now takes playbook ids only (the CLI may still name a file).
- Backups taken while another process was writing could fail to restore; the
  snapshot, anchors, config and playbooks are now copied under the write lock and
  the archive checks itself. A failed restore removes the half-restored directory.
- Alert import: a record of an unexpected shape (infinite or out-of-range time, bad
  time zone, a huge or non-UTF-8 CSV field, a non-object where an object was
  expected) is rejected with its line instead of aborting the file; the import is
  one transaction, so exit code 2 means nothing was written.
- Hayabusa `-t json` output (concatenated objects) is read; numeric levels are
  `unknown` unless `--level-scale` says what they mean, and unknown levels are not
  dropped by `--min-level`; epoch microseconds and nanoseconds are recognised.
- Import counts separate records repeated in the file from ones imported before;
  case titles no longer carry an alert count that goes stale.
- Web uploads and evidence downloads are streamed (a 24 MiB upload peaked at
  274 MiB of server memory before); odd upload names such as `..` are handled;
  wrong tokens no longer lock out the right one; background polling no longer keeps
  a session alive; note times keep a typed offset.
- `incman step withdraw` takes back your own skip request (approval needs a second lead).
- Markdown reports escape `>` and link syntax from alert data.

### Unchanged
- v0.2 experiment results (`releases/v0.2/`) and all earlier tests.

## [0.2.0] - 2026-11-30

Synthetic experiment path: public scenario families with ground truth, playbook renderers,
the T2 rule-based responder, deterministic scorer and statistics, the full RQ3 tamper
matrix, the RQ4 exception simulation, the T3a LLM loop with offline fixture replay
(no real model results), and T3b collection tools. Results in `releases/v0.2/`.

## [0.1.0] - 2026-11-29

Engine core: hash-chained append-only event store (RFC 8785), H and M anchors and a
read-only verifier, six-phase state machine with none/soft/hard gates and strict
replay, YAML playbooks, automatic timeline, deterministic demo.
