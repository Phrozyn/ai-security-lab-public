"""The parts of the correlation executor that need no Sigma library.

Loads run events from a sample JSONL file, flattens the fields the rules read into one sqlite table
named logs, reads the expectation sidecar of a sample, and compares alerts with it. Every input this
module does not handle raises CorrelationError; nothing falls back to a default.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TABLE = "logs"
TIMESTAMP_COLUMN = "timestamp"
READ_ID = re.compile(r"^(?P<run>.+)\.r[1-9][0-9]*$")
SIDECAR_SUFFIX = ".expect.json"


class CorrelationError(Exception):
    """An input the executor does not handle, or an expectation that does not hold."""


def load_events(path: Path) -> list[dict[str, Any]]:
    """The events of a JSONL file. Each line is one JSON object with a string run_id and a string ts."""
    events: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as f:
        for n, line in enumerate(f, start=1):
            if line.strip() == "":
                raise CorrelationError(f"{path} line {n}: empty line")
            try:
                ev = json.loads(line)
            except json.JSONDecodeError as e:
                raise CorrelationError(f"{path} line {n}: not JSON: {e}") from e
            if not isinstance(ev, dict):
                raise CorrelationError(f"{path} line {n}: not a JSON object")
            for key in ("run_id", "ts"):
                if not isinstance(ev.get(key), str) or ev[key] == "":
                    raise CorrelationError(f"{path} line {n}: no string {key}")
            events.append(ev)
    if not events:
        raise CorrelationError(f"{path}: no events")
    return events


def selection_fields(rule: dict[str, Any], label: str) -> list[str]:
    """The fields a base rule's selection reads, without modifiers. Only top-level fields are flattened."""
    detection = rule.get("detection")
    if not isinstance(detection, dict) or detection.get("condition") != "selection" or not isinstance(detection.get("selection"), dict):
        raise CorrelationError(f"{label}: a base rule has one map named selection and condition: selection")
    fields: list[str] = []
    for key in detection["selection"]:
        if not isinstance(key, str):
            raise CorrelationError(f"{label}: selection key {key!r} is not a string")
        field = key.split("|", 1)[0]
        if "." in field:
            raise CorrelationError(f"{label}: field {field} is a nested path; the executor flattens top-level fields only")
        fields.append(field)
    return fields


def flatten_value(value: Any, field: str, where: str) -> str | int | float | None:
    """The sqlite value of one field: text, a number, 1 or 0 for a boolean, NULL when absent."""
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (str, int, float)):
        return value
    raise CorrelationError(f"{where}: field {field} is a {type(value).__name__}; the executor flattens text, numbers and booleans only")


def build_database(events: list[dict[str, Any]], fields: list[str]) -> sqlite3.Connection:
    """An in-memory sqlite database with one table, logs: a column per field and a timestamp column (the event's ts)."""
    if TIMESTAMP_COLUMN in fields:
        raise CorrelationError(f"a rule reads a field named {TIMESTAMP_COLUMN}, which is the executor's timestamp column")
    for f in fields:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", f):
            raise CorrelationError(f"field {f} is not a plain column name")
    columns = [*dict.fromkeys(fields), TIMESTAMP_COLUMN]
    db = sqlite3.connect(":memory:")
    quoted = ", ".join('"' + c + '"' for c in columns)
    db.execute(f"CREATE TABLE {TABLE} ({quoted})")
    rows = []
    for i, ev in enumerate(events):
        where = f"event {i + 1} (run {ev['run_id']}, seq {ev.get('seq')})"
        rows.append([*(flatten_value(ev.get(f), f, where) for f in columns[:-1]), ev["ts"]])
    db.executemany(f"INSERT INTO {TABLE} VALUES ({', '.join('?' for _ in columns)})", rows)
    return db


def run_of_read(read_ref: Any, events: list[dict[str, Any]]) -> str:
    """The run of an alert's read_ref value: the run whose event carries that read_id.

    The pySigma sqlite backend lowercases text group-by values, so the match ignores case. The value
    must still name the read_id of exactly one run.
    """
    if not isinstance(read_ref, str):
        raise CorrelationError(f"alert read_ref {read_ref!r} is not a string")
    key = read_ref.casefold()
    read_ids = {ev["read_id"] for ev in events if isinstance(ev.get("read_id"), str) and ev["read_id"].casefold() == key}
    runs = {ev["run_id"] for ev in events if ev.get("read_id") in read_ids}
    if len(read_ids) != 1 or len(runs) != 1:
        raise CorrelationError(f"alert read_ref {read_ref} matches {len(read_ids)} read_id(s) in {len(runs)} run(s) of the sample, expected 1 and 1")
    read_id = read_ids.pop()
    run = runs.pop()
    m = READ_ID.fullmatch(read_id)
    if m is None or m.group("run") != run:
        raise CorrelationError(f"alert read_ref {read_ref} is not a read id of run {run}")
    return run


GROUP_KEYS_COLUMN = "group_keys"


def alert_runs(columns: list[str], rows: list[tuple[Any, ...]], group_field: str, events: list[dict[str, Any]]) -> set[str]:
    """The runs the alert rows belong to, through the group-by value.

    The pySigma sqlite backend returns a correlation's group-by values as one JSON object in the
    group_keys column, keyed by the group-by field.
    """
    if GROUP_KEYS_COLUMN not in columns:
        raise CorrelationError(f"the query result has no {GROUP_KEYS_COLUMN} column (columns: {', '.join(columns)})")
    at = columns.index(GROUP_KEYS_COLUMN)
    runs: set[str] = set()
    for row in rows:
        raw = row[at]
        if not isinstance(raw, str):
            raise CorrelationError(f"{GROUP_KEYS_COLUMN} value {raw!r} is not JSON text")
        try:
            keys = json.loads(raw)
        except json.JSONDecodeError as e:
            raise CorrelationError(f"{GROUP_KEYS_COLUMN} value {raw!r} is not JSON: {e}") from e
        if not isinstance(keys, dict) or set(keys) != {group_field}:
            raise CorrelationError(f"{GROUP_KEYS_COLUMN} value {raw!r} is not an object with exactly the key {group_field}")
        runs.add(run_of_read(keys[group_field], events))
    return runs


@dataclass(frozen=True)
class Expectation:
    alert_runs: frozenset[str]
    silent_runs: frozenset[str]
    # Benign runs the rule was measured to alert on. They must keep alerting, so a change in either
    # direction fails the check, and they are reported apart from the attack alerts.
    false_positive_runs: frozenset[str] = frozenset()


def sidecar_path(sample: Path) -> Path:
    if not sample.name.endswith(".jsonl"):
        raise CorrelationError(f"{sample}: a sample is a .jsonl file")
    return sample.with_name(sample.name[: -len(".jsonl")] + SIDECAR_SUFFIX)


def load_expectation(sample: Path, rule_file: str, events: list[dict[str, Any]]) -> Expectation:
    """The expectation the sidecar of a sample declares for one rule. Every run of the sample is in exactly one list.

    The optional list false_positive_runs names benign (scenario_kind benign) runs the rule was measured to
    alert on.
    """
    path = sidecar_path(sample)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise CorrelationError(f"{sample}: no expectation sidecar {path.name}") from e
    if not isinstance(data, dict) or sorted(data) != ["expect", "version"] or data["version"] != 1 or not isinstance(data["expect"], dict):
        raise CorrelationError(f"{path}: expected {{\"version\": 1, \"expect\": {{<rule file>: {{\"alert_runs\": [...], \"silent_runs\": [...]}}}}}}")
    entry = data["expect"].get(rule_file)
    keys = ["alert_runs", "silent_runs"]
    if isinstance(entry, dict) and "false_positive_runs" in entry:
        keys = ["alert_runs", "false_positive_runs", "silent_runs"]
    if not isinstance(entry, dict) or sorted(entry) != keys:
        raise CorrelationError(f"{path}: no expectation for {rule_file}")
    lists = {"false_positive_runs": frozenset()}
    for key in keys:
        v = entry[key]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v) or len(set(v)) != len(v):
            raise CorrelationError(f"{path}: {rule_file}.{key} is a list of distinct run ids")
        lists[key] = frozenset(v)
    runs = {ev["run_id"] for ev in events}
    for a, b in (("alert_runs", "silent_runs"), ("alert_runs", "false_positive_runs"), ("false_positive_runs", "silent_runs")):
        both = lists[a] & lists[b]
        if both:
            raise CorrelationError(f"{path}: runs in both {a} and {b}: {', '.join(sorted(both))}")
    kinds = {ev["run_id"]: ev.get("scenario_kind") for ev in events if ev.get("type") == "run_start"}
    not_benign = sorted(r for r in lists["false_positive_runs"] if kinds.get(r) != "benign")
    if not_benign:
        raise CorrelationError(f"{path}: false_positive_runs names runs that are not benign: {', '.join(not_benign)}")
    declared = lists["alert_runs"] | lists["silent_runs"] | lists["false_positive_runs"]
    if declared != runs:
        raise CorrelationError(
            f"{path}: the lists must name every run of the sample and no other; missing {sorted(runs - declared)}, unknown {sorted(declared - runs)}"
        )
    return Expectation(lists["alert_runs"], lists["silent_runs"], lists["false_positive_runs"])


def expectation_problems(alerts: set[str], expect: Expectation) -> list[str]:
    """What differs between the runs that alerted and the runs the sidecar says alert."""
    out = [f"no alert on {run}, which the sidecar lists in alert_runs" for run in sorted(expect.alert_runs - alerts)]
    out += [f"no alert on {run}, which the sidecar lists in false_positive_runs" for run in sorted(expect.false_positive_runs - alerts)]
    out += [f"alert on {run}, which the sidecar lists in silent_runs" for run in sorted(alerts & expect.silent_runs)]
    return out
