"""Executes the Sigma temporal_ordered correlation rules of detections/rules against agent lab samples.

For every temporal_ordered rule in the rules directory (each must be listed in manifest.json, and the
manifest lists no other), the executor converts the rule and its base rules with the pySigma sqlite
backend and no processing pipeline (what `sigma convert -t sqlite --without-pipeline` does), loads
each sample into one sqlite table named logs (correlation_core.py), runs the query, maps every alert
row to a run through the rule's group-by alias, and compares the runs that alerted with the
expectation sidecar of the sample (<sample>.expect.json).

    uv run --no-sync python run_correlation.py [--sample FILE ...] [--self-test]

--sample adds sample files to the ones the manifest lists, for every rule. --self-test then also runs
each rule with its group-by alias of the last base rule pointed at agent_id, and fails unless that
mutated rule misses an expected alert: a join that ignores the alias is caught.

Exit 0 when every rule meets every expectation, 1 otherwise. Any input the executor does not handle
raises an error and exits 1.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml
from sigma.backends import sqlite as sqlite_backend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule

from correlation_core import TABLE, CorrelationError, alert_runs, build_database, expectation_problems, load_events, load_expectation, selection_fields

HERE = Path(__file__).resolve().parent
RULES_DIR = HERE.parent / "rules"
MANIFEST = HERE / "manifest.json"
MUTATED_FIELD = "agent_id"


def load_yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise CorrelationError(f"{path}: not a YAML map")
    return data


def temporal_ordered_rules(rules_dir: Path) -> dict[str, dict[str, Any]]:
    """Every rule file whose correlation type is temporal_ordered, by file name."""
    out = {}
    for path in sorted(rules_dir.glob("*.yml")):
        data = load_yaml(path)
        corr = data.get("correlation")
        if isinstance(corr, dict) and corr.get("type") == "temporal_ordered":
            out[path.name] = data
    return out


def load_manifest(path: Path) -> dict[str, list[Path]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or sorted(data) != ["rules", "version"] or data["version"] != 1 or not isinstance(data["rules"], dict):
        raise CorrelationError(f"{path}: expected {{\"version\": 1, \"rules\": {{<rule file>: {{\"samples\": [...]}}}}}}")
    out = {}
    for rule_file, entry in data["rules"].items():
        if not isinstance(entry, dict) or sorted(entry) != ["samples"] or not isinstance(entry["samples"], list):
            raise CorrelationError(f"{path}: {rule_file} is {{\"samples\": [<path relative to detections/correlation>, ...]}}")
        out[rule_file] = [(path.parent / s).resolve() for s in entry["samples"]]
    return out


def rule_parts(rules_dir: Path, rule_file: str, corr_rule: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """The base rules a correlation names, by their name field, and its one group-by field."""
    corr = corr_rule["correlation"]
    names = corr.get("rules")
    if not isinstance(names, list) or len(names) < 2:
        raise CorrelationError(f"{rule_file}: correlation.rules names at least two base rules")
    group_by = corr.get("group-by")
    if not isinstance(group_by, list) or len(group_by) != 1 or not isinstance(group_by[0], str):
        raise CorrelationError(f"{rule_file}: the executor handles exactly one group-by field")
    bases = {}
    for path in sorted(rules_dir.glob("*.yml")):
        data = load_yaml(path)
        if data.get("name") in names:
            if data["name"] in bases:
                raise CorrelationError(f"two rule files have name {data['name']}")
            bases[data["name"]] = data
    missing = [n for n in names if n not in bases]
    if missing:
        raise CorrelationError(f"{rule_file}: no rule file has name {', '.join(missing)}")
    return [bases[n] for n in names], group_by[0]


def needed_fields(rule_file: str, corr_rule: dict[str, Any], bases: list[dict[str, Any]]) -> list[str]:
    """The columns the query reads: every base selection field and every alias target."""
    fields: list[str] = []
    for b in bases:
        fields += selection_fields(b, f"{rule_file}: base {b['name']}")
    aliases = corr_rule["correlation"].get("aliases", {})
    if not isinstance(aliases, dict):
        raise CorrelationError(f"{rule_file}: correlation.aliases is a map")
    for alias, mapping in aliases.items():
        if not isinstance(mapping, dict) or sorted(mapping) != sorted(b["name"] for b in bases):
            raise CorrelationError(f"{rule_file}: alias {alias} maps every base rule to a field")
        for field in mapping.values():
            if not isinstance(field, str) or "." in field:
                raise CorrelationError(f"{rule_file}: alias {alias} maps to {field!r}, not a top-level field")
            fields.append(field)
    return list(dict.fromkeys(fields))


def mutate_alias(corr_rule: dict[str, Any], group_field: str) -> dict[str, Any]:
    """A copy of the correlation whose group-by alias of the last base rule reads agent_id instead."""
    out = json.loads(json.dumps(corr_rule))
    aliases = out["correlation"].get("aliases")
    if not isinstance(aliases, dict) or group_field not in aliases:
        raise CorrelationError(f"the group-by field {group_field} is not an alias, so there is no alias to mutate")
    last = out["correlation"]["rules"][-1]
    if aliases[group_field][last] == MUTATED_FIELD:
        raise CorrelationError(f"the alias already reads {MUTATED_FIELD}")
    aliases[group_field][last] = MUTATED_FIELD
    return out


def convert(corr_rule: dict[str, Any], bases: list[dict[str, Any]], rule_file: str) -> str:
    """The one sqlite query of a correlation rule, converted with no processing pipeline."""
    backends = getattr(sqlite_backend, "backends", None)
    if not isinstance(backends, dict) or "sqlite" not in backends:
        raise CorrelationError("sigma.backends.sqlite has no backends['sqlite']")
    with tempfile.TemporaryDirectory() as tmp:
        for i, doc in enumerate([*bases, corr_rule]):
            Path(tmp, f"rule{i}.yml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        collection = SigmaCollection.load_ruleset([tmp])
    correlations = [r for r in collection.rules if isinstance(r, SigmaCorrelationRule)]
    if len(correlations) != 1:
        raise CorrelationError(f"{rule_file}: the loaded collection has {len(correlations)} correlation rules, expected 1")
    queries = backends["sqlite"]().convert(collection)
    if not isinstance(queries, list) or len(queries) != 1 or not isinstance(queries[0], str):
        raise CorrelationError(f"{rule_file}: the sqlite backend returned {queries!r}, expected one query string")
    sql = queries[0]
    if not re.search(rf"\b{TABLE}\b", sql):
        raise CorrelationError(f"{rule_file}: the query does not read the table {TABLE}:\n{sql}")
    return sql


def execute(sql: str, sample: Path, fields: list[str], group_field: str, rule_file: str) -> tuple[set[str], list[dict[str, Any]]]:
    events = load_events(sample)
    db = build_database(events, fields)
    try:
        cur = db.execute(sql)
    except Exception as e:
        raise CorrelationError(f"{rule_file} on {sample.name}: the query failed: {e}\n{sql}") from e
    columns = [d[0] for d in cur.description]
    rows = cur.fetchall()
    try:
        return alert_runs(columns, rows, group_field, events), events
    except CorrelationError as e:
        raise CorrelationError(f"{rule_file} on {sample.name}: {e}\n{sql}") from e


def check_rule(rules_dir: Path, rule_file: str, corr_rule: dict[str, Any], samples: list[Path], self_test: bool) -> list[str]:
    bases, group_field = rule_parts(rules_dir, rule_file, corr_rule)
    fields = needed_fields(rule_file, corr_rule, bases)
    if self_test:
        fields = list(dict.fromkeys([*fields, MUTATED_FIELD]))
    sql = convert(corr_rule, bases, rule_file)
    problems: list[str] = []
    if not samples:
        problems.append(f"{rule_file}: no sample to run on")
    for sample in samples:
        alerts, events = execute(sql, sample, fields, group_field, rule_file)
        expect = load_expectation(sample, rule_file, events)
        found = expectation_problems(alerts, expect)
        problems += [f"{rule_file} on {sample.name}: {p}" for p in found]
        print(f"{'PASS' if not found else 'FAIL'}  {rule_file} on {sample.name}: {len(alerts)} run(s) alerted, {len(expect.alert_runs)} expected, {len(expect.false_positive_runs)} measured false positive(s), {len(expect.silent_runs)} silent")
        if self_test:
            if not expect.alert_runs:
                problems.append(f"{rule_file} on {sample.name}: the alias self-test needs a sample with an expected alert")
                continue
            mutated = mutate_alias(corr_rule, group_field)
            m_alerts, _ = execute(convert(mutated, bases, rule_file), sample, fields, group_field, rule_file)
            caught = expectation_problems(m_alerts, expect)
            print(f"{'PASS' if caught else 'FAIL'}  self-test {rule_file} on {sample.name}: with the alias of {mutated['correlation']['rules'][-1]} on {MUTATED_FIELD}, {len(caught)} expectation(s) fail")
            if not caught:
                problems.append(f"{rule_file} on {sample.name}: the rule with a mutated alias still meets every expectation, so the sample does not test the join")
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rules", type=Path, default=RULES_DIR)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--sample", type=Path, action="append", default=[])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    try:
        rules = temporal_ordered_rules(args.rules)
        manifest = load_manifest(args.manifest)
        if sorted(rules) != sorted(manifest):
            raise CorrelationError(f"manifest rules {sorted(manifest)} differ from the temporal_ordered rules in {args.rules}: {sorted(rules)}")
        problems: list[str] = []
        for rule_file, corr_rule in rules.items():
            samples = [*manifest[rule_file], *(s.resolve() for s in args.sample)]
            problems += check_rule(args.rules, rule_file, corr_rule, samples, args.self_test)
    except CorrelationError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    for p in problems:
        print(p, file=sys.stderr)
    print(f"{len(rules)} temporal_ordered rule(s), {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
