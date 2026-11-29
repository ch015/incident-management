# Dependencies and licenses

Every package in `uv.lock` (v0.1.0). Versions are pinned by `uv.lock`; direct
dependencies are also pinned exactly in `pyproject.toml`. License data was
checked on 2026-11-29 from PyPI JSON metadata (`license_expression`, then
`license`, then classifiers) and, for `rfc8785`, the repository LICENSE file.

Runtime dependencies may only be MIT, BSD or Apache-2.0 (DESIGN.md §10).

| Package | Version | Kind | License (SPDX) | Source of the license data |
|---|---|---|---|---|
| pyyaml | 6.0.4 | runtime | MIT | PyPI `license` field |
| rfc8785 | 0.1.4 | runtime | Apache-2.0 | PyPI classifier; `trailofbits/rfc8785.py` LICENSE |
| pytest | 9.2.0 | dev (test) | MIT | PyPI `license_expression` |
| hypothesis | 6.170.24 | dev (test) | MPL-2.0 | PyPI `license_expression` (test-only, not distributed; DESIGN.md §10 ⚖️) |
| sortedcontainers | 2.4.0 | dev (via hypothesis) | Apache-2.0 | PyPI `license` field |
| iniconfig | 2.3.1 | dev (via pytest) | MIT | PyPI `license_expression` |
| packaging | 26.4 | dev (via pytest) | Apache-2.0 OR BSD-2-Clause | PyPI `license_expression` |
| pluggy | 1.7.0 | dev (via pytest) | MIT | PyPI `license` field |
| pygments | 2.21.0 | dev (via pytest) | BSD-2-Clause | PyPI `license_expression` |
| colorama | 0.4.6 | dev (via pytest, Windows only) | BSD (variant not stated) ⚠️ | PyPI classifier "BSD License" only |

Build backend (not in `uv.lock`, pinned in `pyproject.toml`): hatchling 1.33.0, MIT
(PyPI `license_expression`).

When adding a dependency, add a row here with the SPDX ID and the date you checked it.
