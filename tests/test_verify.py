"""Unit tests with explicitly simulated observations, not evidence of process isolation."""
from dataclasses import dataclass, replace
import unittest

from harness.verify import (Observation, UnavailableRunner, baseline, verify, paired_budget)
from harness.workspace import Snapshot, FileEntry


@dataclass(frozen=True)
class Case:
    id: str
    kind: str
    argv: tuple = ("python", "cli.py")
    stdin: str = ""
    stdout: str | None = None
    stderr: str | None = None
    exit_code: int | None = None
    compare: str = "exact"
    required: bool = True
    source_id: str = "owner"


@dataclass(frozen=True)
class Contract:
    cases: tuple
    digest: str = "contract-r1"


def snap(code):
    return Snapshot({"cli.py": FileEntry(code.encode(), 0o644)}, frozenset({"cli.py"}))


def out(data, code=0, err=b""):
    return Observation(code, data, err)


class Simulated:
    """A map, not an executor. No candidate/fixture program is executed here."""
    def __init__(self, observations):
        self.observations = observations
        self.calls = []

    def run(self, snapshot, case, env, *, fresh):
        key = snapshot.digest, case.id
        self.calls.append((key, fresh))
        result = self.observations.get(key)
        if isinstance(result, list):
            result = result.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.base, self.cand = snap("old"), snap("candidate")
        self.change = Case("new-order", "change", stdout='[{"b":1,"a":2}]',
                           exit_code=0, compare="ordered_json")
        self.keep = Case("plain", "preserve")
        self.c = Contract((self.change, self.keep))
        self.obs = {(self.base.digest, "new-order"): out(b"", 2, b"unknown option"),
                    (self.cand.digest, "new-order"): out(b'[{"b":1,"a":2}]\n'),
                    (self.base.digest, "plain"): out(b"original\n"),
                    (self.cand.digest, "plain"): out(b"original\n")}

    def check(self, contract=None):
        return verify(self.base, self.cand, contract or self.c, "test-image", Simulated(self.obs))

    def test_pass_and_fresh_replay(self):
        runner = Simulated(self.obs)
        first = verify(self.base, self.cand, self.c, "test-image", runner)
        second = verify(self.base, self.cand, self.c, "test-image", runner)
        self.assertEqual(first.status, "observed_checks_passed")
        self.assertEqual(first.verdict, "PASS")
        self.assertTrue(all(row.base_observation and row.candidate_observation for row in first.cases))
        self.assertEqual(len(runner.calls), 16)
        self.assertTrue(all(fresh for _, fresh in runner.calls))
        self.assertEqual(first.to_dict(), second.to_dict())

    def test_original_already_works(self):
        self.obs[self.base.digest, "new-order"] = self.obs[self.cand.digest, "new-order"]
        report = baseline(self.base, self.c, "test-image", Simulated(self.obs))
        self.assertEqual(report.status, "already_satisfied")
        self.assertEqual(self.check().status, "already_satisfied")

    def test_same_artifact_cannot_be_credited_for_a_fix(self):
        original = self.obs[self.base.digest, "new-order"]
        fixed = self.obs[self.cand.digest, "new-order"]
        self.obs[self.base.digest, "new-order"] = [original, original, fixed, fixed]
        r = verify(self.base, self.base, self.c, "test-image", Simulated(self.obs))
        self.assertEqual(r.verdict, "UNKNOWN")

    def test_refuses_protected_content_changes(self):
        b = Snapshot(dict(self.base.files, **{"ref.txt": FileEntry(b"a", 0o644)}), self.base.editable)
        c = Snapshot(dict(b.files, **{"ref.txt": FileEntry(b"b", 0o644)}), b.editable)
        runner = Simulated({})
        self.assertEqual(verify(b, c, self.c, "test-image", runner).verdict, "UNKNOWN")
        self.assertEqual(runner.calls, [])

    def test_unexpected_adapter_error_is_not_a_pass(self):
        self.obs[self.cand.digest, "new-order"] = RuntimeError("broken")
        self.assertEqual(self.check().verdict, "UNKNOWN")

    def test_hardcoded_one_visible_example_is_not_general_correctness(self):
        # Simulated narrow oracle: even a nonzero exit is outside a stdout-only claim.
        change = replace(self.change, exit_code=None)
        self.obs[self.cand.digest, "new-order"] = out(b'[{"b":1,"a":2}]', 1, b'warning')
        doc = self.check(Contract((change,))).to_dict()
        self.assertEqual(doc["status"], "observed_checks_passed")
        self.assertEqual(doc["cases"][0]["compared_facets"], ("stdout",))
        self.assertEqual(doc["cases"][0]["observed_exit_code"], 1)
        self.assertEqual(doc["cases"][0]["unchecked_facets"], ["exit_code","stderr"])
        self.assertEqual(doc["coverage"]["passing_required_candidate_cases"], {"change":1,"preserve":0})

    def test_cross_round_reference_bindings(self):
        b = baseline(self.base, self.c, "test-image", Simulated(self.obs))
        self.assertTrue(b.same_reference(self.check()))
        self.obs[self.base.digest, "plain"] = self.obs[self.cand.digest, "plain"] = out(b"different")
        drifted = self.check()
        self.assertEqual(drifted.verdict, "PASS")  # locally consistent this round only
        self.assertFalse(b.same_reference(drifted))  # cannot be exported against previous baseline

    def test_reference_respects_json_comparator_and_case_id(self):
        old = self.obs[self.base.digest, "new-order"]
        self.obs[self.base.digest, "new-order"] = out(b'[{"a":2,"b":1}]')
        c = self.check()
        self.obs[self.base.digest, "new-order"] = out(b' [ { "a":2.00, "b":1e0 } ] ')
        self.assertTrue(c.same_reference(self.check()))
        renamed = replace(self.change, id="renamed")
        self.obs[self.base.digest, "renamed"] = old
        self.obs[self.cand.digest, "renamed"] = self.obs[self.cand.digest, "new-order"]
        self.assertFalse(c.same_reference(self.check(Contract((renamed,self.keep)))))
        self.assertFalse(c.same_reference(self.check(Contract(self.c.cases, digest="revision"))))

    def test_needs_change(self):
        self.assertEqual(baseline(self.base, self.c, "test-image", Simulated(self.obs)).status,
                         "needs_change")

    def test_original_fixture_contract_matches_snapshot_scope(self):
        from pathlib import Path
        from harness.contract import load_contract
        root = Path(__file__).resolve().parents[1]
        contract = load_contract(root / "examples/csvjson/contract.json")
        runner = Simulated({})
        report = baseline(self.base, contract, "test-image", runner)
        self.assertEqual(report.verdict, "UNKNOWN")
        self.assertIn("scope", report.reason)
        self.assertFalse(runner.calls)

    def test_binding_rejects_stale(self):
        report = self.check()
        self.assertTrue(report.matches(self.base, self.cand, self.c, "test-image"))
        self.assertFalse(report.matches(self.base, snap("later"), self.c, "test-image"))
        self.assertFalse(report.matches(self.base, self.cand, self.c, "other image"))
        self.assertFalse(report.matches(self.base, self.cand, replace(self.c, digest="v2"),
                                        "test-image"))
        changed_input = replace(self.c, cases=(replace(self.change, stdin="different"), self.keep))
        self.assertFalse(report.matches(self.base, self.cand, changed_input, "test-image"))

    def test_wrong_order_rejected(self):
        self.obs[self.cand.digest, "new-order"] = out(b'[{"a":2,"b":1}]')
        r = self.check()
        self.assertEqual((r.verdict, r.first_difference.id, r.first_difference.reason),
                         ("FAIL", "new-order", "stdout"))

    def test_json_types_duplicates_and_nan(self):
        for data in [b'[{"b":true,"a":2}]', b'[{"b":3,"b":1,"a":2}]',
                     b'[{"b":NaN,"a":2}]', b'not json']:
            with self.subTest(data=data):
                self.obs[self.cand.digest, "new-order"] = out(data)
                self.assertEqual(self.check().verdict, "FAIL")
        self.obs[self.cand.digest, "new-order"] = out(b'[ { "b":1.00, "a":2 } ]')
        self.assertEqual(self.check().verdict, "PASS")

    def test_preserved_outcome_all_three_facets(self):
        for observation, facet in [(out(b"original"), "stdout"), (out(b"original\n",1), "exit_code"),
                                   (out(b"original\n",err=b"new warning"), "stderr")]:
            with self.subTest(facet=facet):
                self.obs[self.cand.digest, "plain"] = observation
                r = self.check()
                self.assertEqual((r.verdict, r.first_difference.kind, r.first_difference.reason),
                                 ("FAIL", "preserve", facet))

    def test_missing_skip_timeout_and_no_backend(self):
        for value in [None, "skipped", TimeoutError(), Observation(None, b"a", b""), Observation(-9, b"", b"")]:
            with self.subTest(value=value):
                self.obs[self.cand.digest, "new-order"] = value
                self.assertEqual(self.check().verdict, "UNKNOWN")
        b = baseline(self.base, self.c, "test-image", UnavailableRunner())
        self.assertEqual((b.status, b.verdict), ("unverified", "UNKNOWN"))

    def test_missing_or_duplicate_contract_cases(self):
        for cases in [(), (self.keep,), (self.change, self.change),
                      (replace(self.change, required=False),)]:
            with self.subTest(cases=cases):
                self.assertEqual(self.check(Contract(cases)).verdict, "UNKNOWN")

    def test_optional_cases_dont_mask_required(self):
        opt = replace(self.keep, id="optional", required=False)
        r = self.check(Contract((self.change, self.keep, opt)))
        self.assertEqual(r.verdict, "PASS")
        self.assertEqual(r.cases[-1].verdict, "UNKNOWN")
        self.obs[self.cand.digest, self.keep.id] = out(b"wrong")
        del self.obs[self.cand.digest, self.change.id]
        r = self.check()
        self.assertEqual(r.verdict, "FAIL")
        self.assertEqual([c.verdict for c in r.cases], ["UNKNOWN", "FAIL"])

    def test_unstable_baseline_and_unstable_candidate(self):
        for s, c in [(self.base,self.keep), (self.cand,self.keep), (self.cand,self.change)]:
            key, old = (s.digest, c.id), self.obs[s.digest, c.id]
            self.obs[key] = [old, out(b"other")]
            self.assertEqual(self.check().verdict, "UNKNOWN")
            self.obs[key] = old

    def test_conflicting_reference_is_not_a_candidate_failure(self):
        c = Contract((self.change, replace(self.keep, stdout="different from original")))
        self.assertEqual(self.check(c).verdict, "UNKNOWN")

    def test_bad_expected_json_and_oracle_free_change(self):
        for change in [replace(self.change, stdout="{"), replace(self.change, stdout=None, exit_code=None)]:
            self.assertEqual(self.check(Contract((change, self.keep))).verdict, "UNKNOWN")


class IntegratedRevisionTests(unittest.TestCase):
    """Use published fixtures and simulated changes in trusted inputs. No project execution."""
    def setUp(self):
        from pathlib import Path
        from harness import workspace as ws
        from harness.contract import load_contract
        self.root = Path(__file__).resolve().parents[1]
        self.ex = self.root / "examples/csvjson"
        self.c = load_contract(self.ex / "contract.json")
        self.b = ws.capture(self.ex / "project", self.c.read_paths, self.c.edit_paths)
        self.diff = (self.root / "bench/smoke/patches/reference.diff").read_text("utf-8")

    def test_engine_cannot_convert_unstable_base_to_already_satisfied(self):
        from harness import engine
        base = self.b.digest
        for stable_reads in (2, 4):
            with self.subTest(stable_reads=stable_reads):
                class SimulatedChange:
                    base_reads = 0
                    def run(self, tree, c, env, *, fresh):
                        if c.kind == "preserve":
                            return out(b"constant")
                        if tree.digest == base:
                            self.base_reads += 1
                            if self.base_reads <= stable_reads:
                                return out(b"", 2)
                        return out(c.stdout.encode())
                r = engine.check(self.b, self.diff, self.c, "simulation", SimulatedChange())
                self.assertEqual(r["status"], "unverified")
                self.assertNotIn("patch", r)

    def test_cli_withholds_diagnostic_result_for_superseded_contract(self):
        import io, json
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from harness import cli
        args = ["propose", "--legacy-spans","--repo", str(self.ex/"project"), "--contract", str(self.ex/"contract.json"),
                "--action", str(self.ex/"reference-action.json"), "--base-digest", self.b.digest,
                "--contract-digest", self.c.digest]
        stream = io.StringIO()
        revised = self.c.revise(cases=tuple(c for c in self.c.cases if c.id != "quoted"))
        with patch.object(cli, "load_contract", side_effect=[self.c, revised]), redirect_stdout(stream):
            rc = cli.main(args)
        result = json.loads(stream.getvalue())
        self.assertNotEqual(rc, 0)
        self.assertEqual(result["status"], "unverified")
        self.assertIn("contract", result["reason"])
        self.assertNotIn("patch", result)
        self.assertNotIn("diagnostic_patch", result)


class PerformanceHelperTests(unittest.TestCase):
    def test_decisions(self):
        ways = [([1.0] * 12, "PASS"), ([1.4] * 12, "FAIL"),
                ([1.0] * 6 + [1.5] * 6, "UNKNOWN")]
        for ratios, verdict in ways:
            with self.subTest(ratios=ratios):
                self.assertEqual(paired_budget([(1.0,r) for r in ratios], 1.2,
                                               planned_pairs=12)["verdict"], verdict)

    def test_no_budget_missing_pairs_or_unusable_samples(self):
        for vals, limit, n in [([], None, 6), ([(1,1)] * 5, 1.1, 6),
                               ([(0.,1)] * 8, 1.1, 8), ([(1.,float("nan"))] * 6, 1.1, 6),
                               ([(1,1)] * 5, 1.1, 5)]:
            self.assertEqual(paired_budget(vals, limit, planned_pairs=n)["verdict"], "UNKNOWN")


    def assert_exact_paired_report(self, pairs, limit):
        import json
        import math
        from fractions import Fraction

        ratios = sorted(candidate / baseline for baseline, candidate in pairs)
        n = len(ratios)
        # Exact rational midpoint of the *validated binary64 ratios*, rounded
        # once to binary64; never copy the production averaging formula.
        if n % 2:
            median = ratios[n // 2]
        else:
            median = float((Fraction(ratios[n // 2 - 1]) +
                            Fraction(ratios[n // 2])) / 2)
        # Independent exact binomial tail calculation: the largest order
        # statistic count whose lower tail is at most 1/40.
        k = max(i for i in range(1, n // 2 + 1)
                if Fraction(sum(math.comb(n, j) for j in range(i)), 2**n)
                <= Fraction(1, 40))
        lo, hi = ratios[k - 1], ratios[n - k]
        verdict = "PASS" if hi <= limit else ("FAIL" if lo > limit else "UNKNOWN")
        result = paired_budget(pairs, limit, planned_pairs=n)
        expected = {"verdict": verdict, "workload_median_ratio": median,
                    "interval": [lo, hi], "max_ratio": limit, "pairs": n}
        self.assertEqual(result, expected)
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), expected)

    def test_even_median_finite_when_intermediate_sum_overflows(self):
        import math
        import sys

        top = sys.float_info.max
        below = math.nextafter(top, 0.0)
        high = float.fromhex("0x1.0000000000000p+1023")
        # The same finite midpoint defect must not alter PASS/FAIL/UNKNOWN,
        # threshold order statistics, or strict JSON report serialization.
        for ratios, limit in (
                ([1e308] * 6, 1e308),
                ([1e308] * 6, 9e307),
                ([1e308, 1.5e308] * 3, 1.25e308),
                ([top] * 6, top),
                ([below, top] * 3, top),
                ([top, 1.0, high, top, high, 2.0, high, top], high)):
            with self.subTest(ratios=ratios, limit=limit):
                self.assert_exact_paired_report([(1.0, r) for r in ratios], limit)
        # Use different baselines and unsorted observations. Binary power-of-two
        # scaling keeps the supplied finite sample values exactly representable.
        self.assert_exact_paired_report(
            [(0.5, top / 2), (0.25, below / 4)] * 5, top)

    def test_median_preserves_ordinary_subnormal_and_odd_reports(self):
        import math
        import sys

        tiny = math.ulp(0.0)
        normal = sys.float_info.min
        half_top = sys.float_info.max / 2
        ordinary_next = math.nextafter(1.0, math.inf)
        # A global half-before-add formula rounds subnormals incorrectly.
        # Include both directions of round-to-nearest-even midpoint ties.
        for ratios, limit in (
                ([0.25, 2.5, 1.0, 1.5, 2.0, 1.0], 1.5),
                ([0.25, 1.75, 2.0, 1.0, 3.5, 2.0, 4.0], 2.0),
                ([ordinary_next, 1.0] * 3, ordinary_next),
                ([tiny] * 6, tiny),
                ([tiny, 2 * tiny] * 3, 2 * tiny),
                ([2 * tiny, 3 * tiny] * 3, 3 * tiny),
                ([tiny, 5 * tiny] * 3, 4 * tiny),
                ([2 * tiny, tiny, tiny, 3 * tiny, tiny, 4 * tiny, tiny], tiny),
                ([math.nextafter(normal, 0.0), normal] * 3, normal),
                ([half_top] * 6, half_top),
                ([math.nextafter(half_top, 0.0), half_top] * 3, half_top),
                ([sys.float_info.max] * 7, sys.float_info.max)):
            with self.subTest(ratios=ratios, limit=limit):
                self.assert_exact_paired_report([(1.0, r) for r in ratios], limit)

    def test_median_preserves_unknown_validation_reasons(self):
        import math
        import sys

        tiny, top = math.ulp(0.0), sys.float_info.max
        good = [(1.0, 1.0)] * 6
        for pairs, limit, planned, reason in (
                ([], None, 6, "no performance budget specified"),
                (good[:-1], 1.0, 6, "insufficient or incomplete planned pairs"),
                (good, 1.0, 6.0, "insufficient or incomplete planned pairs"),
                (good, True, 6, "invalid budget ratio"),
                (good, float("inf"), 6, "invalid budget ratio"),
                ([(0.0, 1.0)] * 6, 1.0, 6, "invalid sample"),
                ([(1.0, float("nan"))] * 6, 1.0, 6, "invalid sample"),
                ([(True, 1.0)] * 6, 1.0, 6, "invalid sample"),
                ([(1.0, 1.0, 1.0)] * 6, 1.0, 6, "invalid sample"),
                ([(tiny, top)] * 6, 1.0, 6, "invalid measured ratio"),
                ([(top, tiny)] * 6, 1.0, 6, "invalid measured ratio")):
            with self.subTest(limit=limit, planned=planned, reason=reason):
                self.assertEqual(paired_budget(pairs, limit, planned_pairs=planned),
                                 {"verdict": "UNKNOWN", "reason": reason})

if __name__ == "__main__":
    unittest.main()
