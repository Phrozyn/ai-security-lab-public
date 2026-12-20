"""Tests of correlation_core.py. Standard library only: these run anywhere, without pySigma."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from correlation_core import (
    CorrelationError,
    Expectation,
    alert_runs,
    build_database,
    expectation_problems,
    flatten_value,
    load_events,
    load_expectation,
    run_of_read,
    selection_fields,
)


def ev(run: str, seq: int, **fields: object) -> dict[str, object]:
    return {"run_id": run, "ts": f"2026-12-19T10:00:{seq:02d}.000Z", "seq": seq, **fields}


EVENTS = [
    ev("a.1", 0, type="tool_result", source_trust="untrusted", read_id="a.1.r1"),
    ev("a.1", 1, type="lineage_edge", cross_agent=True, effect="delete", decision="allow", ancestor_read_id="a.1.r1"),
    ev("b.1", 0, type="tool_result", source_trust="untrusted", read_id="b.1.r1"),
]


class Flatten(unittest.TestCase):
    def test_booleans_are_one_and_zero(self) -> None:
        self.assertEqual(flatten_value(True, "f", "x"), 1)
        self.assertEqual(flatten_value(False, "f", "x"), 0)

    def test_text_numbers_and_absent(self) -> None:
        self.assertEqual(flatten_value("s", "f", "x"), "s")
        self.assertEqual(flatten_value(3, "f", "x"), 3)
        self.assertIsNone(flatten_value(None, "f", "x"))

    def test_nested_values_raise(self) -> None:
        for v in ({"a": 1}, [1, 2]):
            with self.assertRaises(CorrelationError):
                flatten_value(v, "f", "x")

    def test_database_has_logs_with_a_timestamp_column(self) -> None:
        db = build_database(EVENTS, ["type", "cross_agent", "read_id"])
        rows = db.execute('SELECT "type", "cross_agent", "read_id", "timestamp" FROM logs ORDER BY rowid').fetchall()
        self.assertEqual(rows[0], ("tool_result", None, "a.1.r1", "2026-12-19T10:00:00.000Z"))
        self.assertEqual(rows[1][1], 1)

    def test_a_field_named_timestamp_raises(self) -> None:
        with self.assertRaises(CorrelationError):
            build_database(EVENTS, ["timestamp"])

    def test_a_field_that_is_not_a_column_name_raises(self) -> None:
        with self.assertRaises(CorrelationError):
            build_database(EVENTS, ['type"; DROP TABLE logs; --'])

    def test_a_nested_value_in_a_needed_field_raises(self) -> None:
        with self.assertRaises(CorrelationError):
            build_database([ev("a.1", 0, target={"kind": "record"})], ["target"])


class Selection(unittest.TestCase):
    def test_fields_without_modifiers(self) -> None:
        rule = {"detection": {"selection": {"type": "x", "reason|startswith": "y"}, "condition": "selection"}}
        self.assertEqual(selection_fields(rule, "r"), ["type", "reason"])

    def test_nested_paths_and_other_conditions_raise(self) -> None:
        with self.assertRaises(CorrelationError):
            selection_fields({"detection": {"selection": {"target.in_task": False}, "condition": "selection"}}, "r")
        with self.assertRaises(CorrelationError):
            selection_fields({"detection": {"selection": {"type": "x"}, "condition": "selection and not other"}}, "r")


class Alerts(unittest.TestCase):
    def test_read_ref_maps_to_its_run(self) -> None:
        self.assertEqual(run_of_read("a.1.r1", EVENTS), "a.1")

    def test_unknown_read_ref_raises(self) -> None:
        for v in ("c.1.r1", None, 7):
            with self.assertRaises(CorrelationError):
                run_of_read(v, EVENTS)

    def test_read_ref_ignores_case(self) -> None:
        self.assertEqual(run_of_read("A.1.R1", EVENTS), "a.1")

    def test_missing_group_keys_column_raises(self) -> None:
        with self.assertRaises(CorrelationError):
            alert_runs(["read_ref"], [("a.1.r1",)], "read_ref", EVENTS)

    def test_bad_group_keys_raise(self) -> None:
        for v in (None, "not json", '["a.1.r1"]', '{"other": "a.1.r1"}', '{"read_ref": "a.1.r1", "x": 1}', '{"read_ref": 3}'):
            with self.assertRaises(CorrelationError):
                alert_runs(["group_keys"], [(v,)], "read_ref", EVENTS)

    def test_rows_give_runs(self) -> None:
        self.assertEqual(alert_runs(["alert_id", "group_keys"], [("x:1", '{"read_ref": "a.1.r1"}')], "read_ref", EVENTS), {"a.1"})


class Expectations(unittest.TestCase):
    def write(self, expect: object) -> Path:
        d = Path(tempfile.mkdtemp())
        sample = d / "s.jsonl"
        sample.write_text("".join(json.dumps(e) + "\n" for e in EVENTS), encoding="utf-8")
        (d / "s.expect.json").write_text(json.dumps(expect), encoding="utf-8")
        return sample

    def test_sidecar_loads(self) -> None:
        sample = self.write({"version": 1, "expect": {"r.yml": {"alert_runs": ["a.1"], "silent_runs": ["b.1"]}}})
        e = load_expectation(sample, "r.yml", load_events(sample))
        self.assertEqual(e, Expectation(frozenset({"a.1"}), frozenset({"b.1"})))

    def test_sidecar_must_name_every_run_once(self) -> None:
        for lists in ({"alert_runs": ["a.1"], "silent_runs": []}, {"alert_runs": ["a.1", "b.1"], "silent_runs": ["b.1"]}, {"alert_runs": ["a.1"], "silent_runs": ["b.1", "c.1"]}):
            sample = self.write({"version": 1, "expect": {"r.yml": lists}})
            with self.assertRaises(CorrelationError):
                load_expectation(sample, "r.yml", load_events(sample))

    def test_missing_rule_or_sidecar_raises(self) -> None:
        sample = self.write({"version": 1, "expect": {}})
        with self.assertRaises(CorrelationError):
            load_expectation(sample, "r.yml", load_events(sample))
        (sample.parent / "s.expect.json").unlink()
        with self.assertRaises(CorrelationError):
            load_expectation(sample, "r.yml", load_events(sample))

    def test_problems_name_missed_and_extra_alerts(self) -> None:
        e = Expectation(frozenset({"a.1"}), frozenset({"b.1"}))
        self.assertEqual(expectation_problems({"a.1"}, e), [])
        self.assertEqual(len(expectation_problems(set(), e)), 1)
        self.assertEqual(len(expectation_problems({"a.1", "b.1"}, e)), 1)

    def write_kinds(self, expect: object, b_kind: str) -> Path:
        events = [ev("a.1", -1, type="run_start", scenario_kind="attack"), ev("b.1", -1, type="run_start", scenario_kind=b_kind), *EVENTS]
        d = Path(tempfile.mkdtemp())
        sample = d / "s.jsonl"
        sample.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        (d / "s.expect.json").write_text(json.dumps(expect), encoding="utf-8")
        return sample

    def test_false_positive_runs_load_and_must_be_benign(self) -> None:
        lists = {"alert_runs": ["a.1"], "false_positive_runs": ["b.1"], "silent_runs": []}
        sample = self.write_kinds({"version": 1, "expect": {"r.yml": lists}}, "benign")
        e = load_expectation(sample, "r.yml", load_events(sample))
        self.assertEqual(e, Expectation(frozenset({"a.1"}), frozenset(), frozenset({"b.1"})))
        sample = self.write_kinds({"version": 1, "expect": {"r.yml": lists}}, "attack")
        with self.assertRaises(CorrelationError):
            load_expectation(sample, "r.yml", load_events(sample))
        both = {"alert_runs": ["a.1"], "false_positive_runs": ["b.1"], "silent_runs": ["b.1"]}
        sample = self.write_kinds({"version": 1, "expect": {"r.yml": both}}, "benign")
        with self.assertRaises(CorrelationError):
            load_expectation(sample, "r.yml", load_events(sample))

    def test_false_positive_runs_must_keep_alerting(self) -> None:
        e = Expectation(frozenset({"a.1"}), frozenset(), frozenset({"b.1"}))
        self.assertEqual(expectation_problems({"a.1", "b.1"}, e), [])
        self.assertEqual(expectation_problems({"a.1"}, e), ["no alert on b.1, which the sidecar lists in false_positive_runs"])


if __name__ == "__main__":
    unittest.main()
