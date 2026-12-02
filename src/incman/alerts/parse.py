"""Parse alert files into normalised ``Alert`` records (v0.3).

Supported inputs (``--format auto`` detects them per file and per record):

* ``chainsaw``: ``chainsaw hunt --json`` (array) or ``--jsonl`` output. A
  record has ``group``, ``kind``, ``document``, ``name`` and ``timestamp``.
  Checked against Chainsaw 2.18.1 with SigmaHQ rules (docs/real-use).
* ``hayabusa``: ``hayabusa dfir-timeline -t jsonl|json`` or the default CSV.
  A record has ``Timestamp``, ``RuleTitle`` and ``Level``. Checked against
  Hayabusa 4.5.1 (docs/real-use).
* ``generic``: any JSON object per alert (JSON array, NDJSON, a single
  object, or an object holding a list under ``alerts``, ``hits``,
  ``detections``, ``results`` or ``matches``) or a CSV with a header row.
  Fields are found by common names (``title``, ``rule.name``,
  ``@timestamp``, ``host.name``, ...) or by ``--map field=dotted.path``.

Large inputs: NDJSON and CSV are read line by line. A JSON array or object
is parsed whole and is refused above ``max_json_bytes`` (convert it to
NDJSON, e.g. ``jq -c '.[]'``). Each bad record is reported with its line
or index and skipped; ``strict=True`` stops at the first one.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

FORMATS = ("auto", "chainsaw", "hayabusa", "generic")
LEVELS = ("informational", "low", "medium", "high", "critical")
_LEVEL_ALIASES = {
    "info": "informational", "informational": "informational", "information": "informational",
    "low": "low", "med": "medium", "medium": "medium", "moderate": "medium",
    "high": "high", "crit": "critical", "critical": "critical", "emergency": "critical",
}
LIST_KEYS = ("alerts", "hits", "detections", "results", "matches")
DEFAULT_MAX_JSON_BYTES = 256 * 1024 * 1024

GENERIC_FIELDS: dict[str, tuple[str, ...]] = {
    "title": ("title", "rule.name", "rule_name", "rule.title", "alert.name", "alert_name", "name", "signature", "rule", "summary", "message", "event.action"),
    "time": ("@timestamp", "timestamp", "time", "event_time", "eventTime", "event.created", "created_at", "createdAt", "date", "ts"),
    "level": ("severity", "level", "rule.level", "event.severity", "alert.severity", "priority", "risk"),
    "host": ("host.name", "hostname", "host", "computer", "Computer", "device", "agent.hostname", "src_host", "dvc"),
    "user": ("user.name", "username", "user", "account", "src_user", "actor"),
    "rule_id": ("rule.id", "rule_id", "ruleId", "signature_id", "id", "alert_id", "uuid"),
}


class AlertError(ValueError):
    pass


@dataclass(frozen=True)
class Alert:
    format: str
    title: str
    level: str
    time_ms: int | None
    host: str
    user: str
    rule_id: str
    ref: str
    tags: tuple[str, ...]
    line: int
    raw_sha256: str
    time_assumed_utc: bool = False

    @property
    def fingerprint(self) -> str:
        """Same record in the same format -> same fingerprint (used to skip re-imports)."""
        return hashlib.sha256(f"{self.format}\n{self.raw_sha256}".encode()).hexdigest()

    @property
    def level_rank(self) -> int:
        return LEVELS.index(self.level) if self.level in LEVELS else -1

    def to_payload(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "format": self.format, "title": self.title, "level": self.level, "host": self.host or None,
            "user": self.user or None, "rule_id": self.rule_id or None, "ref": self.ref or None,
            "tags": list(self.tags) or None, "line": self.line, "raw_sha256": self.raw_sha256,
        }
        if self.time_assumed_utc:
            out["time_assumed_utc"] = True
        return out


@dataclass
class ParseResult:
    alerts: list[Alert] = field(default_factory=list)
    errors: list[tuple[int, str]] = field(default_factory=list)
    records: int = 0
    formats: dict[str, int] = field(default_factory=dict)


# -- time -------------------------------------------------------------------------
_FRACTION = re.compile(r"(\.\d{1,6})\d*")
_SPACE_TZ = re.compile(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*([+-]\d{2}:?\d{2}|Z|UTC)?$")


def parse_time(value: Any) -> tuple[int | None, bool]:
    """Return (epoch ms, assumed_utc). Accepts ISO 8601 / RFC 3339 text and epoch s or ms numbers."""
    if value is None or value == "":
        return None, False
    if isinstance(value, bool):
        raise AlertError(f"time {value!r} is not a timestamp")
    if isinstance(value, (int, float)):
        ms = int(value) if value > 10**11 else int(value * 1000)
        return ms, False
    if not isinstance(value, str):
        raise AlertError(f"time {value!r} is not a timestamp")
    text = value.strip()
    if text.isdigit():
        return parse_time(int(text))
    m = _SPACE_TZ.match(text)
    if not m:
        raise AlertError(f"unrecognised time {value!r}")
    date, clock, tz = m.groups()
    clock = _FRACTION.sub(lambda x: x.group(1), clock)
    assumed = tz is None
    if tz in (None, "Z", "UTC"):
        tzinfo: timezone = UTC
    else:
        sign = 1 if tz[0] == "+" else -1
        hh, mm = int(tz[1:3]), int(tz[-2:])
        tzinfo = timezone(sign * timedelta(hours=hh, minutes=mm))
    try:
        dt = datetime.fromisoformat(f"{date}T{clock}").replace(tzinfo=tzinfo)
    except ValueError as exc:
        raise AlertError(f"unrecognised time {value!r}") from exc
    return int(dt.timestamp() * 1000), assumed


def norm_level(value: Any) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, int) and not isinstance(value, bool):
        # 1-5 scales (1 informational .. 5 critical) and 0-100 risk scores are both common; map coarsely.
        scale = value - 1 if value <= 5 else value // 20
        return LEVELS[max(0, min(4, scale))]
    return _LEVEL_ALIASES.get(str(value).strip().lower(), str(value).strip().lower() or "unknown")


# -- field access --------------------------------------------------------------------
def get_path(obj: Any, path: str) -> Any:
    """``a.b.c`` lookup; a literal key containing dots wins over the nested walk."""
    if isinstance(obj, dict) and path in obj:
        return obj[path]
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        for key in ("name", "title", "value"):
            if isinstance(value.get(key), str):
                return value[key].strip()
        return json.dumps(value, sort_keys=True, ensure_ascii=False)[:200]
    if isinstance(value, list):
        return ", ".join(_text(v) for v in value[:5])
    return str(value)


def _first(obj: dict[str, Any], names: tuple[str, ...]) -> Any:
    for name in names:
        value = get_path(obj, name)
        if value not in (None, "", [], {}):
            return value
    return None


def _clip(text: str, limit: int = 300) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


# -- per-format normalisers ---------------------------------------------------------
def detect_record(obj: Any) -> str:
    if isinstance(obj, dict):
        if {"group", "kind", "document", "name", "timestamp"} <= obj.keys() or {"group", "kind", "documents", "name", "timestamp"} <= obj.keys():
            return "chainsaw"
        if {"Timestamp", "RuleTitle", "Level"} <= obj.keys():
            return "hayabusa"
    return "generic"


def _chainsaw(obj: dict[str, Any], line: int, raw_sha: str) -> Alert:
    docs = obj.get("documents") if obj.get("kind") == "aggregate" else [obj.get("document")]
    system: dict[str, Any] = {}
    data: dict[str, Any] = {}
    path = ""
    for doc in docs or []:
        if isinstance(doc, dict):
            path = path or str(doc.get("path", ""))
            event = get_path(doc, "data.Event") or {}
            system = system or (event.get("System") or {})
            data = data or (event.get("EventData") or {})
    host = _text(system.get("Computer"))
    user = _text(data.get("SubjectUserName") or data.get("TargetUserName") or data.get("User"))
    ref_parts = []
    if system.get("Channel"):
        ref_parts.append(f"channel={system['Channel']}")
    if system.get("EventID") is not None:
        ref_parts.append(f"event_id={_text(system['EventID'])}")
    if system.get("EventRecordID") is not None:
        ref_parts.append(f"record_id={system['EventRecordID']}")
    if path:
        ref_parts.append(f"file={Path(path).name}")
    if obj.get("kind") == "aggregate":
        ref_parts.append(f"documents={len(docs or [])}")
    t, assumed = parse_time(obj.get("timestamp"))
    tags = tuple(str(t) for t in obj.get("tags") or [] if isinstance(t, str))
    return Alert("chainsaw", _clip(_text(obj.get("name")) or "chainsaw detection"), norm_level(obj.get("level")), t, host, user,
                 _text(obj.get("id")), " ".join(ref_parts), tags, line, raw_sha, assumed)


def _hayabusa(obj: dict[str, Any], line: int, raw_sha: str) -> Alert:
    details = obj.get("Details")
    user = ""
    if isinstance(details, dict):
        user = _text(details.get("User") or details.get("TgtUser") or details.get("SrcUser"))
    elif isinstance(details, str):
        m = re.search(r"\b(?:User|TgtUser|SrcUser): ([^¦|]+)", details)
        user = m.group(1).strip() if m else ""
    ref = " ".join(
        f"{name}={_text(obj[key])}"
        for key, name in (("Channel", "channel"), ("EventID", "event_id"), ("RecordID", "record_id"))
        if obj.get(key) not in (None, "")
    )
    if obj.get("EvtxFile"):
        ref += f" file={Path(str(obj['EvtxFile'])).name}"
    t, assumed = parse_time(obj.get("Timestamp"))
    tags = tuple(x.strip() for x in str(obj.get("MitreTactics") or "").split("¦") if x.strip())
    return Alert("hayabusa", _clip(_text(obj.get("RuleTitle")) or "hayabusa detection"), norm_level(obj.get("Level")), t,
                 _text(obj.get("Computer")), user, _text(obj.get("RuleID")), ref.strip(), tags, line, raw_sha, assumed)


def _generic(obj: Any, line: int, raw_sha: str, mapping: dict[str, str]) -> Alert:
    if not isinstance(obj, dict):
        raise AlertError("record is not a JSON object")

    def pick(name: str) -> Any:
        if name in mapping:
            return get_path(obj, mapping[name])
        return _first(obj, GENERIC_FIELDS[name])

    title = _text(pick("title"))
    if not title:
        raise AlertError("no title field (tried " + ", ".join(GENERIC_FIELDS["title"]) + "; use --map title=PATH)")
    t, assumed = parse_time(pick("time"))
    tags_raw = obj.get("tags")
    tags = tuple(str(x) for x in tags_raw if isinstance(x, (str, int))) if isinstance(tags_raw, list) else ()
    return Alert("generic", _clip(title), norm_level(pick("level")), t, _text(pick("host")), _text(pick("user")),
                 _text(pick("rule_id")), "", tags, line, raw_sha, assumed)


def normalise(obj: Any, line: int, raw: bytes, fmt: str = "auto", mapping: dict[str, str] | None = None) -> Alert:
    raw_sha = hashlib.sha256(raw).hexdigest()
    kind = detect_record(obj) if fmt == "auto" else fmt
    if kind == "chainsaw":
        if not isinstance(obj, dict) or "name" not in obj:
            raise AlertError("not a Chainsaw detection (no name)")
        return _chainsaw(obj, line, raw_sha)
    if kind == "hayabusa":
        if not isinstance(obj, dict) or "RuleTitle" not in obj:
            raise AlertError("not a Hayabusa detection (no RuleTitle)")
        return _hayabusa(obj, line, raw_sha)
    return _generic(obj, line, raw_sha, mapping or {})


# -- readers ------------------------------------------------------------------------------
def _stable_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def iter_records(path: str | Path, *, max_json_bytes: int = DEFAULT_MAX_JSON_BYTES) -> Iterator[tuple[int, bytes, Any, str | None]]:
    """Yield ``(line_or_index, raw_bytes, parsed_or_None, error_or_None)``."""
    path = Path(path)
    with path.open("rb") as fh:
        head = fh.read(4096)
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not stripped:
        return
    first = stripped[:1]
    if first == b"[" or (first == b"{" and not _looks_like_ndjson(path)):
        size = path.stat().st_size
        if size > max_json_bytes:
            raise AlertError(f"{path}: {size} bytes of JSON is above the limit of {max_json_bytes}; convert it to NDJSON (jq -c '.[]')")
        try:
            data = json.loads(path.read_bytes().decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AlertError(f"{path}: invalid JSON: {exc}") from exc
        if isinstance(data, dict):
            inner = next((data[k] for k in LIST_KEYS if isinstance(data.get(k), list)), None)
            data = inner if inner is not None else [data]
        if not isinstance(data, list):
            raise AlertError(f"{path}: top-level JSON must be an array or an object")
        for index, obj in enumerate(data, start=1):
            yield index, _stable_bytes(obj), obj, None
        return
    if first == b"{":
        with path.open("rb") as fh:
            for lineno, raw in enumerate(fh, start=1):
                line = raw.strip()
                if lineno == 1:
                    line = line.lstrip(b"\xef\xbb\xbf")
                if not line:
                    continue
                try:
                    yield lineno, line, json.loads(line), None
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    yield lineno, line, None, f"invalid JSON: {exc.msg if hasattr(exc, 'msg') else exc}"
        return
    # CSV with a header row (Hayabusa's default output, or any spreadsheet export).
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or len(reader.fieldnames) < 2:
            raise AlertError(f"{path}: not JSON, NDJSON or CSV with a header row")
        for row in reader:
            lineno = reader.line_num
            if None in row:
                yield lineno, b"", None, "more fields than the header"
                continue
            obj = {k: v for k, v in row.items() if v not in (None, "")}
            yield lineno, _stable_bytes(obj), obj, None


def _looks_like_ndjson(path: Path) -> bool:
    """True when the first line is a complete JSON value and another value follows."""
    with path.open("rb") as fh:
        first = fh.readline()
        second = fh.readline()
    try:
        json.loads(first)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return bool(second.strip())


def parse_file(
    path: str | Path,
    *,
    fmt: str = "auto",
    mapping: dict[str, str] | None = None,
    strict: bool = False,
    max_json_bytes: int = DEFAULT_MAX_JSON_BYTES,
) -> ParseResult:
    if fmt not in FORMATS:
        raise AlertError(f"format must be one of {FORMATS}")
    result = ParseResult()
    for line, raw, obj, error in iter_records(path, max_json_bytes=max_json_bytes):
        result.records += 1
        if error is None:
            try:
                alert = normalise(obj, line, raw, fmt, mapping)
            except AlertError as exc:
                error = str(exc)
            else:
                result.alerts.append(alert)
                result.formats[alert.format] = result.formats.get(alert.format, 0) + 1
                continue
        result.errors.append((line, error))
        if strict:
            raise AlertError(f"{path}:{line}: {error}")
    return result


def parse_mapping(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        key, sep, value = item.partition("=")
        if not sep or key not in GENERIC_FIELDS or not value:
            raise AlertError(f"--map {item!r}: expected FIELD=PATH with FIELD one of {sorted(GENERIC_FIELDS)}")
        out[key] = value
    return out
