"""incman: research incident-management engine (v0.1).

v0.1 covers the engine core described in DESIGN.md §13: an append-only,
hash-chained event store with JCS canonicalisation, head-hash and HMAC
anchors, a virtual clock, the six-phase case state machine, a YAML playbook
format with soft/hard gates, and the automatic timeline projection.
"""

__version__ = "0.1.0"
