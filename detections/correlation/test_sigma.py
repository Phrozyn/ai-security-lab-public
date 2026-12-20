"""Tests that convert and execute the rules with pySigma 2.5.0 and pysigma-backend-sqlite 2.3.0.

They need those packages, which the CI detections job installs from uv.lock. Where they are not
installed the tests are skipped with that reason printed, except when CI is set to true: then a
missing package is a failure, so CI never skips them.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

try:
    import run_correlation

    HAVE_SIGMA = True
    WHY = ""
except ImportError as e:
    HAVE_SIGMA = False
    WHY = f"NOT RUN HERE: pySigma 2.5.0 and pysigma-backend-sqlite 2.3.0 are not installed ({e}); the CI detections job runs these tests"

if not HAVE_SIGMA and os.environ.get("CI") == "true":
    raise RuntimeError(WHY)


@unittest.skipUnless(HAVE_SIGMA, WHY)
class Convert(unittest.TestCase):
    def test_every_temporal_ordered_rule_is_in_the_manifest(self) -> None:
        rules = run_correlation.temporal_ordered_rules(run_correlation.RULES_DIR)
        self.assertEqual(sorted(rules), sorted(run_correlation.load_manifest(run_correlation.MANIFEST)))
        self.assertGreater(len(rules), 0)

    def test_each_rule_converts_to_one_query_on_logs(self) -> None:
        for rule_file, corr in run_correlation.temporal_ordered_rules(run_correlation.RULES_DIR).items():
            bases, group = run_correlation.rule_parts(run_correlation.RULES_DIR, rule_file, corr)
            sql = run_correlation.convert(corr, bases, rule_file)
            self.assertIn("logs", sql)
            mutated = run_correlation.convert(run_correlation.mutate_alias(corr, group), bases, rule_file)
            self.assertNotEqual(sql, mutated, "the alias must change the query")

    def test_self_test_sample_meets_expectations(self) -> None:
        sample = os.environ.get("CORRELATION_SELFTEST_SAMPLE")
        if sample is None:
            self.fail("CORRELATION_SELFTEST_SAMPLE names the self-test sample built by selftest-runs.ts")
        self.assertEqual(run_correlation.main(["--sample", sample, "--self-test"]), 0)


if __name__ == "__main__":
    unittest.main()
