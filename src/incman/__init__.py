"""incman: local incident case manager and research engine (v0.3).

v0.1 built the engine core (DESIGN.md §13): an append-only, hash-chained event
store with JCS canonicalisation, head-hash and HMAC anchors, a virtual clock,
the six-phase case state machine, a YAML playbook format with soft/hard gates,
and the automatic timeline projection.

v0.2 adds the experiment side: scenario families with ground truth and a
variant generator, renderers for the experiment conditions, the T2 rule-based
responder, a deterministic scorer and statistics, the RQ3 custody matrix with
evidence store, the RQ4 exception registry and simulation, the T3a LLM loop
with offline fixture replay, and T3b collection tools.

v0.3 adds the path for real use on your own data (DESIGN.md §8.6): a
workspace with users and roles, alert import (Chainsaw, Hayabusa, generic
JSON), the CLI case commands, a loopback web UI, reports, verifiable case
bundles with a standalone verifier, backup and restore, and a playbook pack.
"""

__version__ = "0.3.0"
