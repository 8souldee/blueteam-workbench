#!/usr/bin/env python3
"""
detections.py — Pure-stdlib Defensive Detection & Sigma-Subset Runner
Evaluates structured telemetry events or parsed raw log text against a safe,
documented Sigma subset without executing code or invoking a shell.
"""

from __future__ import annotations

import json
from typing import Any

from parse_logs import parse_text

MAX_EVENTS = 500
MAX_RULES = 50
MAX_YAML_BYTES = 65_536

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "id": "bt-rat-persistence",
        "title": "Quasar-style .NET RAT Persistence / Masquerade",
        "level": "critical",
        "mitre": "T1547.001, T1036.005",
        "description": "Flags WinTelemetrySync Run-key persistence or svch0st_upd.exe masquerading.",
        "match": [
            {"field": "*", "op": "contains", "values": ["svch0st_upd.exe", "WinTelemetrySync", "QL_RAT_2026_MUTEX"]},
        ],
    },
    {
        "id": "bt-c2-beacon",
        "title": "Suspicious Outbound C2 Beacon Indicator",
        "level": "high",
        "mitre": "T1071.001",
        "description": "Flags reserved lab C2 beacon domain/port indicators.",
        "match": [
            {"field": "*", "op": "contains", "values": ["cobalt-relay.example", "198.51.100.42", "4443"]},
        ],
    },
    {
        "id": "bt-encoded-powershell",
        "title": "Encoded PowerShell Download Cradle",
        "level": "high",
        "mitre": "T1059.001",
        "description": "Flags hidden/encoded PowerShell download cradle strings.",
        "match": [
            {"field": "*", "op": "contains", "values": ["-encodedcommand", "-enc ", "downloadstring", "iex ("]},
        ],
    },
    {
        "id": "bt-ransom-precursor",
        "title": "Shadow Copy / Recovery Inhibition Cue",
        "level": "critical",
        "mitre": "T1490",
        "description": "Flags destructive backup/shadow-copy deletion keywords in telemetry.",
        "match": [
            {"field": "*", "op": "contains", "values": ["vssadmin delete shadows", "wbadmin delete", "recoveryenabled no"]},
        ],
    },
]


def _unquote(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def parse_sigma_subset_yaml(yaml_text: str) -> dict[str, Any]:
    """Parse a single safe Sigma-subset YAML rule into our internal match dict."""
    if len(yaml_text.encode("utf-8", errors="ignore")) > MAX_YAML_BYTES:
        raise ValueError("Sigma rule YAML exceeds 64 KB limit.")

    title = "Custom Sigma Rule"
    rule_id = "custom-sigma"
    level = "medium"
    description = ""
    mitre: list[str] = []
    match_clauses: list[dict[str, Any]] = []
    condition_mode = "any"

    in_detection = False
    in_selection = False
    in_tags = False
    current_field: str | None = None
    current_op = "equals"

    for raw_line in yaml_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        line = raw_line.strip()

        if indent == 0:
            in_detection = line == "detection:"
            in_selection = False
            in_tags = line == "tags:"
            current_field = None
            if line.startswith("title:"):
                title = _unquote(line.split(":", 1)[1])[:200] or title
            elif line.startswith("id:"):
                rule_id = _unquote(line.split(":", 1)[1])[:120] or rule_id
            elif line.startswith("level:"):
                lvl = _unquote(line.split(":", 1)[1]).lower()
                if lvl in ("informational", "info", "low", "medium", "high", "critical"):
                    level = lvl
            elif line.startswith("description:"):
                description = _unquote(line.split(":", 1)[1])[:400]
            continue

        if in_tags and line.startswith("- "):
            tag = _unquote(line[2:])
            if tag.lower().startswith("attack."):
                mitre.append(tag[7:].upper())
            continue

        if not in_detection:
            continue

        if indent == 2:
            if line.startswith("selection"):
                in_selection = True
                current_field = None
            elif line.startswith("condition:"):
                in_selection = False
                current_field = None
                cond = _unquote(line.split(":", 1)[1]).lower()
                if "all of" in cond:
                    condition_mode = "all"
                else:
                    condition_mode = "any"
            else:
                in_selection = False
                current_field = None
            continue

        if in_selection and indent == 4 and ":" in line and not line.startswith("- "):
            key, val = line.split(":", 1)
            key = key.strip()
            val = val.strip()
            if "|" in key:
                field_name, modifier = key.split("|", 1)
                modifier = modifier.strip().lower()
                op = modifier if modifier in ("contains", "startswith", "endswith", "equals") else "contains"
            else:
                field_name, op = key, "equals"
            field_name = field_name.strip() or "*"
            current_field = field_name
            current_op = op
            if val:
                match_clauses.append({"field": field_name, "op": op, "values": [_unquote(val)]})
                current_field = None
            else:
                match_clauses.append({"field": field_name, "op": op, "values": []})
            continue

        if in_selection and current_field and line.startswith("- "):
            item = _unquote(line[2:])
            if match_clauses and match_clauses[-1]["field"] == current_field and match_clauses[-1]["op"] == current_op:
                match_clauses[-1]["values"].append(item)

    match_clauses = [c for c in match_clauses if c.get("values")]
    if not match_clauses:
        raise ValueError("Sigma rule must contain at least one detection.selection field/value pair.")

    return {
        "id": rule_id,
        "title": title,
        "level": level,
        "mitre": ", ".join(mitre) or "Custom",
        "description": description,
        "condition": condition_mode,
        "match": match_clauses,
    }


def _match_value(haystack: str, needle: str, op: str) -> bool:
    h = haystack.lower()
    n = needle.lower()
    if op == "equals":
        return h == n
    if op == "startswith":
        return h.startswith(n)
    if op == "endswith":
        return h.endswith(n)
    return n in h


def _event_matches_rule(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    clauses = rule.get("match") or []
    if not clauses:
        return False

    flat_text = json.dumps(event, ensure_ascii=False)
    results: list[bool] = []
    for clause in clauses:
        field = str(clause.get("field", "*"))
        op = str(clause.get("op", "contains")).lower()
        values = clause.get("values") or []
        if not isinstance(values, list) or not values:
            continue

        if field == "*":
            candidates = [flat_text]
        else:
            raw_val = event.get(field)
            candidates = [str(raw_val)] if raw_val is not None else []
            if not candidates and field.lower() in ("commandline", "message", "raw", "summary", "detail"):
                candidates = [flat_text]

        hit = any(
            _match_value(cand, str(v), op)
            for cand in candidates
            for v in values
            if str(v) != ""
        )
        results.append(hit)

    if not results:
        return False
    return all(results) if rule.get("condition") == "all" else any(results)


def run_detections(
    events: list[dict[str, Any]] | None = None,
    raw_text: str = "",
    rule_yaml: str = "",
    custom_rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run defensive detections safely against structured events and/or raw log text."""
    normalized_events: list[dict[str, Any]] = []
    if isinstance(events, list):
        for idx, ev in enumerate(events[:MAX_EVENTS]):
            if isinstance(ev, dict):
                normalized_events.append(ev)
            else:
                normalized_events.append({"id": f"evt-{idx + 1}", "raw": str(ev)[:4000]})

    if raw_text and str(raw_text).strip():
        parsed = parse_text(str(raw_text)[:200_000])
        for ev in parsed:
            if len(normalized_events) >= MAX_EVENTS:
                break
            normalized_events.append(ev)

    rules: list[dict[str, Any]] = []
    if rule_yaml and str(rule_yaml).strip():
        rules.append(parse_sigma_subset_yaml(str(rule_yaml)))
    if isinstance(custom_rules, list):
        for r in custom_rules[:MAX_RULES]:
            if isinstance(r, dict) and isinstance(r.get("match"), list):
                rules.append(r)
    if not rules:
        rules = list(DEFAULT_RULES)

    matches: list[dict[str, Any]] = []
    rule_stats: list[dict[str, Any]] = []

    for rule in rules[:MAX_RULES]:
        hit_count = 0
        for idx, ev in enumerate(normalized_events):
            if _event_matches_rule(ev, rule):
                hit_count += 1
                matches.append({
                    "rule_id": rule.get("id", "unknown"),
                    "rule_title": rule.get("title", "Unnamed rule"),
                    "level": rule.get("level", "medium"),
                    "mitre": rule.get("mitre", "Custom"),
                    "event_index": idx,
                    "event_id": ev.get("id") or f"evt-{idx + 1}",
                    "summary": str(ev.get("summary") or ev.get("raw") or ev.get("message") or json.dumps(ev))[:240],
                })
        rule_stats.append({
            "rule_id": rule.get("id", "unknown"),
            "title": rule.get("title", "Unnamed rule"),
            "level": rule.get("level", "medium"),
            "hits": hit_count,
        })

    return {
        "mode": "local-defensive",
        "evaluated_events": len(normalized_events),
        "rules_run": len(rules[:MAX_RULES]),
        "total_matches": len(matches),
        "matches": matches,
        "rule_stats": rule_stats,
    }
