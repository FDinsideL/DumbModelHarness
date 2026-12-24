"""QA verifies the independent *grader*. These tests do not execute candidates."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench" / "smoke"))
from grader import Observation, cases, grade
from make_fixtures import make

sys.path.insert(0, str(ROOT / "src"))
from harness import workspace


class SmokeOracleTests(unittest.TestCase):
    def ideal(self):
        # Hand-authored expected observations, not model/candidate output.
        return [Observation(c.id, 0, c.stdout, b"") for c in cases()]

    def test_ideal_observation(self):
        self.assertTrue(grade(self.ideal()).passed)

    def test_key_order_and_single_value_types(self):
        for output in (b'[{"id":"01","desc":"blue, teal"}]', b'[{"desc":1,"id":"01"}]',
                       b'[{"desc":"bad","desc":"bad","id":"01"}]', b'[[["desc","x"]]]',
                       b'{"desc":"x"}', b'\xff'):
            with self.subTest(output=output):
                rows = self.ideal()
                rows[2] = replace(rows[2], stdout=output)
                self.assertFalse(grade(rows).passed)
        rows = self.ideal()
        rows[5] = replace(rows[5], stdout=b'[{"one":"01","mid":"2","last":"3"}]')
        self.assertFalse(grade(rows).passed)
        rows[5] = replace(rows[5], stdout=b'[ { "last" : "3", "one":"01","mid":"2" } ]')
        self.assertTrue(grade(rows).passed)

    def test_no_missing_skipped_or_extra_cases(self):
        rows = self.ideal()
        for wrong in [[],rows[:-1],rows+[rows[0]],rows+[replace(rows[0],id="other")],
                      rows[:-1]+[replace(rows[-1],exit_code=None)],
                      rows[:-1]+[replace(rows[-1],completed=False)],
                      rows[:-1]+[replace(rows[-1],exit_code=2)],
                      rows[:-1]+[replace(rows[-1],stderr=b"warning")]]:
            with self.subTest(wrong=wrong):
                self.assertFalse(grade(wrong).passed)

    def test_prior_stdout_is_byte_exact(self):
        rows = self.ideal()
        rows[0] = replace(rows[0],stdout=rows[0].stdout.rstrip())
        self.assertFalse(grade(rows).passed)

    @unittest.skipUnless(workspace.capture_capability().available, 'requires secure live capture')
    def test_fixture_diffs_replay_without_touching_project(self):
        home = ROOT / "bench" / "smoke"
        source = ROOT / "examples" / "csvjson" / "project"
        base = workspace.capture(source, ["csvjson.py"], ["csvjson.py"])
        patches = make()
        for label, patch in patches.items():
            with self.subTest(label=label):
                self.assertEqual((home/"patches"/(label+".diff")).read_bytes(),patch.encode())
                if label=="out-of-scope":
                    with self.assertRaises(workspace.ScopeDenied):
                        workspace.apply_patch(base,patch)
                    continue
                candidate=workspace.apply_patch(base,patch)
                self.assertEqual(workspace.patch(base,candidate),patch)
                self.assertEqual(candidate.digest==base.digest,label=="noop")
        self.assertEqual(workspace.drift(source,base),())
