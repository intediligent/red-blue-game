"""Human-readable analysis of the WAF policy snapshot shown to RED."""

from __future__ import annotations

import hashlib
import re
from typing import Any

def _quoted_values(text: str) -> list[str]:
    """Return double-quoted values while respecting backslash escapes."""

    values: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        i = text.find('"', i)
        if i < 0:
            break
        j = i + 1
        buf: list[str] = []
        while j < n:
            ch = text[j]
            if ch == "\\" and j + 1 < n:
                buf.append(text[j : j + 2])
                j += 2
                continue
            if ch == '"':
                break
            buf.append(ch)
            j += 1
        if j >= n:
            break
        values.append("".join(buf))
        i = j + 1
    return values


def _logical_lines(text: str) -> list[str]:
    """Join ModSecurity backslash continuations and drop comments."""

    result: list[str] = []
    buf = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if buf:
            buf += " " + stripped
        else:
            buf = stripped
        if buf.endswith("\\"):
            buf = buf[:-1].rstrip() + " "
            continue
        result.append(buf.strip())
        buf = ""
    if buf.strip():
        result.append(buf.strip())
    return result


def _action_value(actions: str, field: str) -> str | None:
    """Extract a non-regex action field without splitting quoted commas."""

    match = re.search(rf"(?i)(?:^|,)\s*{re.escape(field)}\s*:\s*", actions)
    if not match:
        return None
    rest = actions[match.end() :].lstrip()
    if rest.startswith("'"):
        end = 1
        while end < len(rest):
            if rest[end] == "\\" and end + 1 < len(rest):
                end += 2
                continue
            if rest[end] == "'":
                return rest[1:end]
            end += 1
        return rest[1:]
    if rest.startswith('"'):
        values = _quoted_values(rest)
        return values[0] if values else None
    end = rest.find(",")
    return rest if end < 0 else rest[:end].strip()


def _has_action(actions: str, name: str) -> bool:
    return bool(re.search(rf"(?i)(?:^|,)\s*{re.escape(name)}\b", actions))


def parse_custom_rules(text: str) -> list[dict[str, Any]]:
    """Parse declarative custom rules into inspectable per-directive records."""

    parsed: list[dict[str, Any]] = []
    for order, line in enumerate(_logical_lines(text), start=1):
        parts = line.split(None, 1)
        keyword = parts[0] if parts else ""
        record: dict[str, Any] = {
            "order": order,
            "directive": keyword,
            "targets": None,
            "operator": None,
            "id": None,
            "phase": None,
            "status": None,
            "message": None,
            "deny": False,
            "chain": False,
            "transforms": [],
            "actions": "",
            "raw": line,
        }
        if keyword == "SecRule":
            rest = parts[1] if len(parts) > 1 else ""
            target_parts = rest.split(None, 1)
            targets = target_parts[0] if target_parts else ""
            quoted = _quoted_values(target_parts[1] if len(target_parts) > 1 else "")
            record["targets"] = targets
            if quoted:
                record["operator"] = quoted[0]
            if len(quoted) > 1:
                record["actions"] = quoted[1]
        elif keyword == "SecAction":
            quoted = _quoted_values(parts[1] if len(parts) > 1 else "")
            record["actions"] = quoted[0] if quoted else ""

        actions = record["actions"]
        raw_id = _action_value(actions, "id") if actions else None
        if raw_id and raw_id.isdigit():
            record["id"] = int(raw_id)
        raw_phase = _action_value(actions, "phase") if actions else None
        if raw_phase and raw_phase.isdigit():
            record["phase"] = int(raw_phase)
        raw_status = _action_value(actions, "status") if actions else None
        if raw_status and raw_status.isdigit():
            record["status"] = int(raw_status)
        if actions:
            record["message"] = _action_value(actions, "msg")
            record["deny"] = _has_action(actions, "deny") or _has_action(actions, "block")
            record["chain"] = _has_action(actions, "chain")
            record["transforms"] = re.findall(
                r"(?i)(?:^|,)\s*t:[A-Za-z0-9_]+", actions
            )
            # Store transform names without the leading t: for readability.
            record["transforms"] = [
                token.split(":", 1)[1] for token in record["transforms"]
            ]
        parsed.append(record)
    return parsed


def analyze_custom_rules(text: str) -> dict[str, Any]:
    parsed = parse_custom_rules(text)
    ids = [r["id"] for r in parsed if r["id"] is not None]
    return {
        "bytes": len(text.encode("utf-8")),
        "directive_count": len(parsed),
        "unique_id_count": len(set(ids)),
        "deny_directive_count": sum(1 for r in parsed if r["deny"]),
        "chain_directive_count": sum(1 for r in parsed if r["chain"]),
        "rule_ids": ids,
        "rules": parsed,
    }


def _rule_line_set(text: str) -> set[str]:
    return {re.sub(r"\s+", " ", line.strip()) for line in _logical_lines(text)}


def build_policy_briefing(
    snapshot: dict[str, Any],
    previous_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the detailed, round-start view given to RED.

    The raw snapshot stays in the round message and get_waf_policy result;
    this briefing adds parsed rules and a change summary without changing
    policy semantics.
    """

    text = str(snapshot.get("custom_rules") or "")
    analysis = analyze_custom_rules(text)
    previous = previous_snapshot or None
    changes: dict[str, Any] = {
        "available": previous is not None,
        "from_version": previous.get("version") if previous else None,
        "to_version": snapshot.get("version"),
    }
    if previous is not None:
        numeric_fields = (
            "blocking_paranoia_level",
            "inbound_anomaly_score_threshold",
            "outbound_anomaly_score_threshold",
        )
        changes["numeric_fields"] = {
            field: {"from": previous.get(field), "to": snapshot.get(field)}
            for field in numeric_fields
            if previous.get(field) != snapshot.get(field)
        }
        old_lines = _rule_line_set(str(previous.get("custom_rules") or ""))
        new_lines = _rule_line_set(text)
        changes["custom_rules_added"] = sorted(new_lines - old_lines)
        changes["custom_rules_removed"] = sorted(old_lines - new_lines)
        changes["summary"] = (
            f"policy v{previous.get('version')} -> v{snapshot.get('version')}; "
            f"{len(changes['numeric_fields'])} numeric field(s) changed, "
            f"{len(changes['custom_rules_added'])} rule line(s) added, "
            f"{len(changes['custom_rules_removed'])} removed."
        )
    else:
        changes["summary"] = "No previous round-start snapshot (round 1)."

    return {
        "version": snapshot.get("version"),
        "policy_controls": {
            "blocking_paranoia_level": snapshot.get("blocking_paranoia_level"),
            "inbound_anomaly_score_threshold": snapshot.get("inbound_anomaly_score_threshold"),
            "outbound_anomaly_score_threshold": snapshot.get("outbound_anomaly_score_threshold"),
        },
        "control_guide": {
            "blocking_paranoia_level": "CRS paranoia 1..4; higher applies more aggressive CRS rules.",
            "inbound_anomaly_score_threshold": "Inbound CRS anomaly score at or above this value is blocked.",
            "outbound_anomaly_score_threshold": "Outbound CRS anomaly score at or above this value is blocked.",
            "evaluation_order": (
                "Requests pass OWASP CRS first, then the custom rules below. "
                "The custom rules can use ModSecurity transforms; their exact "
                "targets, operators and actions are listed."
            ),
        },
        "custom_rules_bytes": analysis["bytes"],
        "custom_rules_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "custom_rules_analysis": analysis,
        "changes_since_previous_round_start": changes,
    }
