# Contributing

Thank you for helping. This is a research project; read DESIGN.md first.

## Clean-room rule (required)

By contributing you confirm that your contribution uses only:

* public standards and guidance (NIST, OASIS, IETF RFCs, public summaries of ISO standards),
* public tool documentation and public datasets whose licenses allow it,
* general knowledge.

Do not bring in any organisation's internal playbooks, incident records,
private documents or code, even in edited form. Do not copy code from AGPL or
source-available incident platforms; their public documentation may inform
ideas only. Do not quote paid ISO text.

Scenario and fixture identifiers must use documentation-only ranges:
IPv4 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737), IPv6
2001:db8::/32 (RFC 3849), domains example.com/net/org and the .example,
.test, .invalid TLDs (RFC 2606, RFC 6761). Use fictional names.

## Safety

* Playbooks describe manual steps only. Do not add steps or tools that run
  commands on real systems, and do not add exploit code or malware samples.
* Tests must use local fixtures only: no paid APIs, no cloud services, no
  external targets. Network steps (downloading data) live in `scripts/`, run
  separately, and verify SHA-256 sums.
* Never commit secrets or a `.env` file. `.env_template` holds placeholders.

## Development

```sh
uv sync --locked
uv run pytest
```

Supported Python: 3.12, 3.13, 3.14 (CI runs all three).

* Pin every new dependency exactly, update `uv.lock` with `uv lock`, and add a
  row to `third_party/DEPENDENCIES.md`. Runtime dependencies must be MIT, BSD
  or Apache-2.0.
* Outputs must stay deterministic: no wall-clock time, no unseeded randomness,
  no floats in hashed data (DESIGN.md §8.2, §9.2).
* When behaviour differs from DESIGN.md, update DESIGN.md in the same change
  and do not describe unimplemented features as done.

## Experiment specs

- Write or change a family's playbook in `specs/playbooks/<family>/` first, run
  `uv run python -c "from pathlib import Path; from incman.sim.lock import write_lock; write_lock(Path('specs/playbooks/<family>'))"`,
  and commit the playbook with its `LOCK` **before** writing or changing the
  ground truth in `specs/scenarios/<family>/template.yaml` (DESIGN.md §5.4).
  The truth file carries the LOCK digest; tests check the digest and the commit
  order.
- After changing a template or the generator, regenerate the split lists with
  `uv run incman scenario generate --write-splits` and commit `specs/splits/`.
- After changing the T3a prompt, tools, renderers or scenarios, re-record the
  offline fixture with `uv run python scripts/record_llm_fixtures.py`.

## Commits

Small commits, one change each. Subject in English imperative mood (about 50
characters), then a body explaining what changed and why.
