"""Per-source discrimination on known fixtures. Simulated tests never execute file contents."""
from dataclasses import dataclass,replace
import os
import unittest

from harness.contract import Case, Contract, Permission, Source, ContractError
from harness.verify import Observation,RunUnavailable,baseline,verify
from harness.workspace import Snapshot,FileEntry

def snap(raw):
    return Snapshot({"calc.py":FileEntry(raw,0o644)},frozenset({"calc.py"}))
def case(id,source,text,expected,kind="change"):
    return Case(id,kind,("python","calc.py"),source,stdin=text,exit_code=0,stdout=expected)
A=case("left","direction","left","L\n"); B=case("right","reverse","right","R\n"); K=case("keep","original","keep","ok\n","preserve")

@dataclass(frozen=True)
class Bound:
    cases:tuple=(A,B,K)
    change_obligations:tuple=("direction","reverse")
    digest:str="mock-contract-same"  # opts also independently bound in verification

def obs(t,err=""):
    return Observation(0,t.encode(),err.encode())
def native(cases=(A,B,K)):
    return Contract("Repair the three-state CLI",Permission(("calc.py",),("calc.py",)),
                    (Source("direction","owner","Repair the three-state CLI"),
                     Source("reverse","owner","Handle right"),Source("original","owner","Keep other state")),
                    cases=cases,change_obligations=("direction","reverse"))

class Stub:
    def __init__(self,base,old,new):
        self.base=base.digest;self.old=old;self.new=new;self.calls=[]
    def run(self,snapshot,case,env,*,fresh):
        assert fresh
        is_old=snapshot.digest==self.base
        self.calls.append((is_old,case.id)); value=(self.old if is_old else self.new).get(case.id)
        if isinstance(value,list):value=value.pop(0)
        if isinstance(value,Exception):raise value
        return value
class Obligations(unittest.TestCase):
    def setUp(self):
        self.b=snap(b"old");self.p=snap(b"candidate")
        self.src={"left":obs("?\n"),"right":obs("?\n"),"keep":obs("ok\n")}
        self.patch={"left":obs("L\n"),"right":obs("R\n"),"keep":obs("ok\n")}
    def run_case(self,c=Bound(),*,initial=False):
        self.runner=Stub(self.b,self.src,self.patch)
        return (baseline(self.b,c,"fixture",self.runner) if initial else verify(self.b,self.p,c,"fixture",self.runner))
    def test_bound_originals_then_all_candidate_cases(self):
        r=self.run_case()
        self.assertEqual(r.status,"observed_checks_passed")
        self.assertEqual(self.runner.calls[:6],[(True,name) for name in ("left","right","keep") for _ in range(2)])
        self.assertTrue(all(not old for old,_ in self.runner.calls[6:]))
        self.assertTrue(r.same_reference(self.run_case(initial=True)))
        self.assertEqual([(o.source_id,o.witness_case_id,o.witness_facet,o.candidate_state) for o in r.obligations],
                         [("direction","left","stdout","pass"),("reverse","right","stdout","pass")])
        self.assertIn("obligation_policy",dict(r.binding))
        self.assertFalse(r.matches(self.b,self.p,replace(Bound(),change_obligations=("direction",)),"fixture"))
    def test_no_candidate_for_old_green_duplicated_role_optional_or_missing(self):
        self.src["right"]=self.patch["right"]
        for c in [Bound(),Bound((A,K)),Bound((A,replace(B,required=False),K)),Bound((A,replace(B,kind="preserve"),K))]:
            r=self.run_case(c)
            self.assertEqual(r.verdict,"UNKNOWN");self.assertIn("reverse",r.reason)
            self.assertTrue(all(old for old,_ in self.runner.calls))
            self.assertEqual(r.obligations[-1].candidate_state,"not_measured")
    def test_unstable_or_unavailable_is_not_red(self):
        for x in [[obs("first"),obs("second")],RunUnavailable("runtime unavailable")]:
            self.src["right"]=x
            r=self.run_case()
            self.assertEqual(r.obligations[-1].original_state,"unknown")
            self.assertEqual(r.verdict,"UNKNOWN");self.assertTrue(all(old for old,_ in self.runner.calls))
    def test_real_contract_requires_distinct_input_even_if_more_facets_differ(self):
        a=replace(A,stderr="warning",stdout="new")
        b=replace(B,stdin=a.stdin,stdout="new")
        with self.assertRaisesRegex(ContractError,"distinct inputs"):
            native((a,b,K))
    def test_missing_native_obligation_returns_focused_owner_question_no_calls(self):
        c=native((A,K));r=self.run_case(c)
        self.assertEqual(r.verdict,"UNKNOWN");self.assertIn("reverse",r.reason)
        self.assertIn("?",r.reason);self.assertEqual(self.runner.calls,[])
    def test_candidate_partial_unknown_and_regression_rejected(self):
        self.patch["right"]=obs("?")
        r=self.run_case();self.assertEqual(r.verdict,"FAIL")
        self.assertEqual([o.candidate_state for o in r.obligations],["pass","fail"])
        self.patch["right"]=RunUnavailable("timeout")
        r=self.run_case();self.assertEqual(r.verdict,"UNKNOWN")
        self.assertEqual(r.obligations[-1].candidate_state,"unknown")
        self.patch["right"]=obs("R\n");self.patch["keep"]=obs("regression")
        r=self.run_case();self.assertEqual(r.verdict,"FAIL");self.assertEqual(r.first_difference.id,"keep")
    def test_legacy_receipt_shape_and_digest(self):
        r=self.run_case(Bound(change_obligations=()))
        self.assertNotIn("change_obligations",r.to_dict()["coverage"])
        self.assertNotIn("obligation_policy",dict(r.binding))
        self.assertEqual(r.to_dict()["evidence_id"],"15dc7ded702270c6762e64f5d8e1c333bd67961817fe8c63ad61eea869880c9b")

@unittest.skipUnless(os.getenv("HARNESS_WASI_TEST_DIR"),"pinned WASI runtime required")
class ActualGuest(unittest.TestCase):
    def test_original_partial_complete_and_unchanged_only(self):
        from harness.python_wasi import PythonWasiRunner
        src=lambda L,R: ("import sys\nprint({'left':"+repr(L)+",'right':"+repr(R)+",'keep':'ok'}[sys.stdin.read()])\n").encode()
        b,partial,done=map(snap,(src("?","?"),src("L","?"),src("L","R")))
        with PythonWasiRunner(os.environ["HARNESS_WASI_TEST_DIR"]) as run:
            env=run.environment
            old=baseline(b,native(),env,run)
            self.assertEqual(old.status,"needs_change")
            self.assertEqual(verify(b,partial,native(),env,run).verdict,"FAIL")
            green=verify(b,done,native(),env,run)
            self.assertEqual(green.verdict,"PASS");self.assertTrue(old.same_reference(green))
            invalid=baseline(partial,native(),env,run)
            self.assertEqual(invalid.verdict,"UNKNOWN")
            self.assertEqual(invalid.obligations[0].original_state,"unproven")
