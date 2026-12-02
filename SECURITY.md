# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **private vulnerability
reporting**: open the repository's **Security** tab and choose **Report a
vulnerability**. Do not open a public issue for a vulnerability.

Include the incman version (`incman --version`), how to reproduce it, and what an
attacker gains. You should get an acknowledgement within 7 days. Fixes are released
as a new version with a CHANGELOG entry; reporters are credited unless they ask not
to be.

Supported versions: the latest release only.

## What incman protects, and what it does not

incman is a **local** tool. The trust boundary is the operating system account
that owns the workspace directory.

- **Integrity of the case log.** Records are hash-chained (SHA-256 over RFC 8785
  JSON). With anchors (H) kept **somewhere an attacker cannot write** and the HMAC
  key (M) held by the verifier, edits, deletions, insertions, reordering and
  truncation before the last anchor are detected. Anchors and the key inside the
  workspace or inside an exported bundle travel with the log, so they only show
  internal consistency: someone with write access to all of them can rewrite
  history undetected (DESIGN.md §5.5). Copy `anchors/anchors.jsonl` off the machine
  regularly, or set `anchor_path` to storage the writer cannot rewrite.
- **Web UI.** Listens on loopback only and refuses other addresses; checks the
  `Host` header; token login (only token hashes are stored); `HttpOnly`,
  `SameSite=Strict` session cookie that expires after 8 hours without a page
  load or form post (the case page's background change check does not count);
  CSRF token and same-origin check on every POST; wrong tokens are throttled per
  user id (429 after 5 in 5 minutes) while the right token always works, so
  guessing cannot lock a user out; uploads are streamed to disk with a size
  limit; playbooks are chosen by id only, never by a server path; strict CSP
  without inline script.
  There is no TLS: do not expose it to a network. For remote use, tunnel it
  (`ssh -L 8765:127.0.0.1:8765 host`).
- **CLI.** `--as USER` is trusted. Role checks in the CLI prevent mistakes; they
  are not a security boundary, because whoever can run the CLI can write the files.
- **Evidence.** Files are stored by SHA-256 and set read-only; verification
  re-hashes them. Tampering *before* registration cannot be detected.
- **Not provided:** encryption at rest, TLS, SSO, multi-host deployment, legal
  admissibility guarantees. Workspaces may hold sensitive incident data: keep them
  on encrypted disks with restrictive permissions (`incman init` creates them 0700).

## Handling secrets

The HMAC key (`keys/mac.key`, 0600) and web tokens are the only secrets. Backups
leave the key out unless `--include-keys` is given. Never commit a workspace.
