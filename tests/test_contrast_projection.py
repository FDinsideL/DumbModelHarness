"""Explicit links are projections, not extra tests or editable oracle."""
from dataclasses import replace
import json
import unittest
from harness import engine, repair, delivery, verify, workspace
from test_obligation_feedback import setup, Samples
from harness.verify import Observation, RunUnavailable


class Outcomes(Samples):
    def __init__(self, base, regress=False, unavailable=False):
        super().__init__(base)
        self.regress, self.unavailable = regress, unavailable
    def run(self, t, c, e, *, fresh):
        self.count += 1
        if self.unavailable and c.id=="w":
            raise RunUnavailable("profile refused fixture")
        return Observation(0,("X" if self.regress and c.id=="p" and t.digest!=self.base else
            c.stdout if (c.kind=="preserve" or t.digest!=self.base) else "?").encode(),b"")


class ContrastView(unittest.TestCase):
    def test_bound_view_and_repair_no_unselected_coverage(self):
        old, b = setup()
        c=replace(old, preserve_contrasts={"west":"p"})
        r=Outcomes(b.digest,regress=True)
        f=engine.observe_frame(b,c,"test",r)
        ledger=f["verification"]["coverage"]["preserve_contrasts"]
        self.assertEqual(ledger,[{"source_id":"west","case_id":"p","original_state":"pass","candidate_state":"not_measured"}])
        self.assertEqual(f["witness"]["preserve_contrasts"],ledger)
        self.assertIn("paired_preserve_cases",f["messages"][1]["content"])
        a=workspace.edit_exact(b,"cli.py",b.files["cli.py"].digest,b"v=0",b"v=1");p=workspace.patch(b,a)
        report=engine.check(b,p,c,"test",r)
        self.assertEqual(report["status"],"no_verified_patch");self.assertNotIn("patch",report)
        self.assertEqual(report["verification"]["coverage"]["preserve_contrasts"][0]["candidate_state"],"fail")
        self.assertEqual(repair.frame_after_failure(b,c,p,report)["witness"]["preserve_contrasts"][0]["candidate_state"],"fail")
        r=Outcomes(b.digest)
        result=engine.check(b,p,c,"test",r)
        r2=Outcomes(b.digest);other=engine.check(b,p,old,"test",r2)
        self.assertEqual(r.count,r2.count);self.assertNotIn("preserve_contrasts",other["verification"]["coverage"])
        self.assertEqual(delivery.validate_delivery(result,b,c,"test")["status"],"observed_checks_passed")
        proof=result["verification"];proof["coverage"]["preserve_contrasts"][0]["case_id"]="bogus"
        proof["evidence_id"]=verify._hash({k:v for k,v in proof.items() if k!="evidence_id"})
        self.assertEqual(delivery.validate_delivery(result,b,c,"test")["reason"],"invalid_delivery_binding")

    def test_unknown_is_not_missing_expectation(self):
        old,b=setup();c=replace(old,preserve_contrasts={"west":"p"})
        out=engine.observe_frame(b,c,"test",Outcomes(b.digest,unavailable=True))
        self.assertEqual(out["status"],"unverified")
        self.assertIn("profile refused fixture",out["verification"]["reason"])
        self.assertNotIn("messages",out);self.assertNotIn("question",out)
