"""Delivery integrity only; synthetic observations below are not runtime attestations."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import unittest

from harness import artifacts, delivery, engine, verify, workspace
from harness.contract import load_contract

ROOT = Path(__file__).resolve().parents[1]

class ControlledObservations:
    """Known comparison fixture. Never execute project code on the host."""
    def __init__(self, accepted):
        self.accepted = accepted
    def run(self, snap, case, environment, *, fresh):
        assert environment == "unit-profile" and fresh
        if case.kind == "preserve":
            return verify.Observation(0, b"stable", b"")
        return (verify.Observation(0, case.stdout.encode(), b"") if snap.digest == self.accepted
                else verify.Observation(2, b"", b"not implemented"))


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.contract = load_contract(ROOT / "examples/csvjson/contract.json")
        self.base = workspace.capture(ROOT / "examples/csvjson/project",
                                      self.contract.read_paths, self.contract.edit_paths)
        self.patch = (ROOT / "bench/smoke/patches/reference.diff").read_text()
        self.good = workspace.apply_patch(self.base, self.patch)
        self.runner = ControlledObservations(self.good.digest)
        self.result = engine.check(self.base, self.patch, self.contract, "unit-profile", self.runner)
        self.assertEqual(self.result["status"], "observed_checks_passed")
    def validate(self, report, **kw):
        return delivery.validate_delivery(report, kw.get("base", self.base),
                                          kw.get("contract", self.contract), kw.get("env","unit-profile"))
    def invalid(self, result):
        self.assertEqual((result["status"], result["reason"]), ("unverified", "invalid_delivery_binding"))
        self.assertEqual(set(artifacts._contents(result)), {"report.json"})
        self.assertFalse(set(result) & {"verification","candidate","patch","patch_sha256","attempts"})
    def test_valid_receipt_keeps_exact_patch_and_observed_claim(self):
        result = self.validate(self.result)
        self.assertEqual(result, self.result)
        self.assertIsNot(result, self.result)
        files = artifacts._contents(result)
        self.assertEqual(set(files), {"report.json","patch.diff"})
        self.assertEqual(sha256(files["patch.diff"]).hexdigest(), self.result["patch_sha256"])
    def test_wrong_base_changed_owner_decision_and_changed_profile_all_fail_closed(self):
        revised = self.contract.revise()
        for mismatch in ({"base":self.good}, {"contract":revised}, {"env":"changed-profile"}):
            with self.subTest(mismatch=list(mismatch)):
                self.invalid(self.validate(self.result, **mismatch))
    def test_other_patch_cannot_use_same_receipt_even_when_its_patch_hash_is_correct(self):
        other = self.patch.replace("keys = args.columns", "names = args.columns")
        report = {**self.result, "patch":other, "patch_sha256":sha256(other.encode()).hexdigest()}
        self.invalid(self.validate(report))
        report["candidate"] = workspace.apply_patch(self.base, other).digest
        self.invalid(self.validate(report))
    def test_stale_or_incomplete_evidence_cannot_be_delivered(self):
        for mutation in ("tamper","drop_case","drop_observation","drop_compared_facet","wrong_profile"):
            with self.subTest(mutation=mutation):
                r = deepcopy(self.result)
                proof = r["verification"]
                if mutation == "tamper":
                    proof["reason"] = "not the original receipt"
                else:
                    if mutation == "drop_case": proof["cases"].pop()
                    if mutation == "drop_observation": proof["cases"][0]["candidate_observation"] = ""
                    if mutation == "drop_compared_facet": proof["cases"][0]["compared_facets"] = ["exit_code"]
                    if mutation == "wrong_profile": proof["binding"]["environment"] = "other"
                    proof.pop("evidence_id")
                    proof["evidence_id"] = verify._hash(proof)
                self.invalid(self.validate(r))
    def test_real_profile_requires_noncontradictory_execution_counts(self):
        env = "python-wasi:sha256:" + "a"*64  # fake identity only for schema validation
        r = deepcopy(self.result)
        r["environment"] = r["verification"]["binding"]["environment"] = env
        proof = r["verification"]
        proof.pop("evidence_id")
        proof["evidence_id"] = verify._hash(proof)
        self.invalid(self.validate(r,env=env))
        r["execution"] = {"backend":"python-wasi","attempts":12,"observations":12,
                          "fresh_instance_per_case":True,"checkout_mounted":False}
        self.assertEqual(self.validate(r,env=env)["status"],"observed_checks_passed")
        for key, bad in (("observations",0),("attempts",0),("attempts",True),
                         ("checkout_mounted",True),("fresh_instance_per_case",False)):
            altered = deepcopy(r)
            altered["execution"][key]=bad
            self.invalid(self.validate(altered,env=env))
    def test_original_drift_disarms_inline_and_durable_results_including_nested_old_pass(self):
        r = {**self.result, "attempts":[{"status":"observed_checks_passed"}]}
        stale = delivery.invalidate_delivery(r, "source_changed_since_capture", changed=["csvjson.py"])
        self.assertEqual(stale["source_drift"], ["csvjson.py"])
        self.assertEqual(stale["status"], "unverified")
        self.assertFalse(stale["current_verified_result"])
        self.assertFalse(any(k in stale for k in ("patch","patch_sha256","verification","candidate","attempts")))
        self.assertEqual(set(artifacts._contents(stale)), {"report.json"})
        self.assertIn("verification",r)  # don't mutate evidence another inspector may be using
    def test_unneeded_patch_is_not_delivered_as_verified(self):
        runner = ControlledObservations(self.base.digest)
        r = engine.check(self.base, self.patch, self.contract, "unit-profile", runner)
        self.assertEqual(self.validate(r)["status"], "already_satisfied")
        self.invalid(self.validate(dict(r, patch=self.patch)))
    def test_ordinary_failure_and_static_report_not_promoted(self):
        for status in ("unverified","no_verified_patch","needs_decision"):
            self.assertEqual(self.validate({"status":status}), {"status":status})
            self.invalid(self.validate({"status":status,"patch":self.patch}))
