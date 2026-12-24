"""Trusted author's fixture unit tests; not arbitrary project or model execution."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"bench"/"smoke"))
from pinned_lab import matrix
from harness import workspace


@unittest.skipUnless(workspace.capture_capability().available, 'reviewed/pinned QA scripts require Linux snapshot support')
class KnownFixtures(unittest.TestCase):
    def test_known_reference_and_negatives(self):
        rows=matrix()
        self.assertEqual({name for name,r in rows.items() if r["holdout_pass"]},{"reference"})
        self.assertEqual({name for name,r in rows.items() if not r["public_failed"]},
                         {"reference","overfit","utf8-regression"})
        self.assertIn("columns",rows["noop"]["public_failed"])
        self.assertIn("columns",rows["wrong-key-order"]["public_failed"])
        self.assertIn("quoted",rows["broken-csv-quoting"]["public_failed"])
        self.assertIn("preserve-unicode-quoted",rows["utf8-regression"]["holdout_failed"])
        self.assertIn("delta-multirow",rows["overfit"]["holdout_failed"])
