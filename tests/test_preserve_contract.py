"""Owner-selected input and role checks only. No project or model code runs."""
from dataclasses import replace
import json
from pathlib import Path
import unittest

from harness.contract import Case, Contract, ContractError, OpenItem, Source
from harness import verify, workspace

ROOT = Path(__file__).resolve().parents[1]
TARGET = ("python", "demo.py", "longest_unique")


def planned():
    intent = "Fix the repeated-character case but keep what the current function does on None."
    original = Contract.from_request(intent, read_paths=["demo.py"], edit_paths=["demo.py"])
    delta = Case("bug", "change", TARGET, "request", stdin='{"args":["dvdf"],"kwargs":{}}',
                 stdout='{"return":3}\n', stderr="", exit_code=0, compare="ordered_json")
    keep = Case("keep-none", "preserve", TARGET, "request", stdin='{"args":[null],"kwargs":{}}',
                capture=["stdout"], compare="ordered_json")
    return original, delta, keep


class PreserveContractTests(unittest.TestCase):
    def test_legacy_unchanged_and_input_only(self):
        raw = json.loads((ROOT/"examples/csvjson/contract.json").read_text())
        legacy = Contract.from_dict(raw)
        # Frozen independently from v0.5 CSV example prior to any v0.6 edits.
        self.assertEqual(legacy.digest,"7c048d11264a8247e4a9b93e88602f34e242e7629a4d1259f0e865cfaaceeefa")
        self.assertNotIn('"capture":',legacy.canonical_json())
        self.assertNotIn('"allow_error":',legacy.canonical_json())
        original,delta,keep = planned()
        c = original.revise(cases=(delta,keep))
        c.validate_capture_inputs(functions=True)
        self.assertIsNone(keep.stdout)
        self.assertIsNone(keep.stderr)
        self.assertIsNone(keep.exit_code)
        self.assertEqual(Contract.from_dict(json.loads(c.canonical_json())), c)

    def test_facet_sets_revision_identity_and_staleness(self):
        original,delta,keep = planned()
        def case(**kw):
            return original.revise(cases=(delta,replace(keep,**kw)))
        two=case(capture=["stdout","exit_code"])
        self.assertEqual(two.digest,case(capture=["exit_code","stdout"]).digest)
        self.assertEqual(two.cases[1].capture,("exit_code","stdout"))
        for newer in (case(capture=["stdout"]),case(stdin='{"args":[0],"kwargs":{}}'),case(allow_error=True)):
            self.assertNotEqual(newer.digest,two.digest)
        item=OpenItem("meaning","Should this input be preserved or changed?",("request",),("preserve","change"))
        unresolved=two.revise(open_items=(item,))
        self.assertEqual(unresolved.parent_digest,two.digest)
        self.assertTrue(unresolved.next_question())
        # A material decision must not be converted into an implicit execution approval.
        class NoRun:
            def run(self,*args,**kwargs):
                raise AssertionError("unresolved owner approval executed a subject")
        snap=workspace.Snapshot({"demo.py":workspace.FileEntry(b"# fixture\n",0o644)},frozenset({"demo.py"}))
        got=verify.baseline(snap,unresolved,"inert-test",NoRun())
        self.assertEqual((got.verdict,got.cases),("UNKNOWN",()))

    def test_authority_and_role(self):
        original,delta,keep=planned()
        sources=(Source("guess","model","This might be a good input"),
                 Source("observation","run","Observed output","fixture#1"),
                 Source("document","repo","Old readme","docs:15"),
                 Source("approved","repo","Opted-in regression example","tests:24",approved_by="request"))
        for st in sources[:3]:
            with self.subTest(st=st.id), self.assertRaises(ContractError):
                original.revise(sources=sources,cases=(delta,replace(keep,source_id=st.id)))
        approved=original.revise(sources=sources,cases=(delta,replace(keep,source_id="approved")))
        self.assertIsNone(approved.next_question())
        with self.assertRaisesRegex(ContractError,"distinct required"):
            original.revise(cases=(keep,replace(delta,required=False)))
        for kw in ({"kind":"change"},{"required":False},{"stderr":""},{"stdout":"0"},{"exit_code":0},
                   {"capture":["stdout","stdout"]},{"capture":[1]},{"capture":["stdout",{}]},
                   {"capture":["all"]},{"allow_error":1},{"capture":["exit_code"]}):
            with self.subTest(kw=kw),self.assertRaises(ContractError):
                replace(keep,**kw)
        with self.assertRaises(ContractError):
            replace(delta,allow_error=True)

    def test_explicit_empty_capture_does_not_disable_checks(self):
        o,d,k=planned()
        for features in ({"capture":[]},{"capture":None},{"capture":"stdout"},{"allow_error":False},
                         {"capture":[],"allow_error":True}):
            raw=json.loads(o.revise(cases=(d,k)).canonical_json())
            row=raw["cases"][-1];row.pop("capture");row.update(features)
            with self.subTest(features=features),self.assertRaises(ContractError):
                Contract.from_dict(raw)

    def test_duplicates_exact_canonical_function_vs_literal_cli(self):
        o,d,k=planned()
        for cases in ((d,replace(k,stdin=d.stdin)),(d,k,replace(k,id="twin")),
                      (d,k,replace(k,id="old-style",capture=()))):
            with self.subTest(cases=cases),self.assertRaisesRegex(ContractError,"one role"):
                o.revise(cases=cases)
        delta=replace(d,stdin='{"args":[{"a":1,"b":2}],"kwargs":{}}')
        cap=replace(k,stdin=' { "kwargs":{}, "args":[{"b":2,"a":1}] } ')
        c=o.revise(cases=(delta,cap))
        c.validate_capture_inputs(functions=False)   # CLI stdin is an uninterpreted stream.
        with self.assertRaisesRegex(ContractError,"one role"):
            c.validate_capture_inputs(functions=True)
        for invalid in ('{"args":[],"args":[],"kwargs":{}}','{"args":{},"kwargs":{}}',
                        '{"args":[1e999],"kwargs":{}}','not json'):
            with self.subTest(invalid=invalid),self.assertRaisesRegex(ContractError,"invalid bounded function input"):
                o.revise(cases=(d,replace(k,stdin=invalid))).validate_capture_inputs(functions=True)
        missed=o.revise(cases=(d,replace(k,capture=["exit_code"],compare="exact")))
        with self.assertRaisesRegex(ContractError,"tagged outcome"):
            missed.validate_capture_inputs(functions=True)
        # JSON bool/numeric are not conflated, even though Python True == 1.
        distinct=o.revise(cases=(replace(d,stdin='{"args":[true],"kwargs":{}}'),
                                 replace(k,stdin='{"args":[1],"kwargs":{}}')))
        distinct.validate_capture_inputs(functions=True)
