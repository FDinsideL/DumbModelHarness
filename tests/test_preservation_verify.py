"""Exact-seam tests; simulated observations here do not establish runtime isolation."""
import unittest
from dataclasses import replace
from types import MappingProxyType

from harness.contract import Case, Contract, Permission, Source
from harness.verify import Observation, RunUnavailable, captured_key, verify
from harness.workspace import FileEntry, Snapshot

PATH="case.py"
ENV="simulated-observation"
BASE=Snapshot({PATH:FileEntry(b"old\n",0o644)},frozenset({PATH}))
CAND=Snapshot({PATH:FileEntry(b"new\n",0o644)},frozenset({PATH}))
ARGS=("python",PATH,"read")
CHANGE=Case("change","change",ARGS,"owner",stdin='{"args":[2],"kwargs":{}}',stdout='{"return":2}\n',exit_code=0)
KEEP=Case("keep","preserve",ARGS,"owner",stdin='{"args":[null],"kwargs":{}}',capture=("stdout",))
def contract(case):
    return Contract("change one input, preserve another",Permission((PATH,),(PATH,)),
                    (Source("owner","owner","change one input, preserve another"),),(CHANGE,case))
def ob(value=b'{"return":0}\n',code=0,err=b""):
    return Observation(code,value,err)
class Fake:
    def __init__(self, original, candidate=None):
        self.original=list(original);self.candidate=candidate or ob();self.calls=[]
    def run(self,snap,c,env,*,fresh):
        if fresh is not True: raise AssertionError("cached invocation")
        self.calls.append((snap.digest,c.id))
        if c.id=="change": return ob(CHANGE.stdout.encode() if snap is CAND else b'{"return":1}\n')
        result=self.original.pop(0) if snap is BASE else self.candidate
        if isinstance(result,Exception):raise result
        return result

class PreservationVerify(unittest.TestCase):
    def key(self,a,b=None,case=KEEP,fn=True):
        runner=Fake([a,a if b is None else b])
        key=captured_key(runner,BASE,case,ENV,functions=fn)
        self.assertEqual(runner.calls,[(BASE.digest,"keep")]*2)
        return key
    def check(self,pin,obs=ob(),cand=None,case=KEEP,fn=True,env=ENV):
        runner=Fake([obs,obs],cand)
        if pin is not None: runner.preservation_keys=MappingProxyType({"keep":pin})
        runner.preservation_functions=fn
        return verify(BASE,CAND,contract(case),env,runner),runner

    def test_capture_stability_ids_inputs_facets_and_comparator(self):
        k=self.key(ob())
        for case in [replace(KEEP,stdin='{"args":[0],"kwargs":{}}'),replace(KEEP,allow_error=True),
                     replace(KEEP,capture=("exit_code","stdout")),replace(KEEP,compare="ordered_json")]:
            self.assertNotEqual(k,self.key(ob(),case=case))
        for a,b in [(ob(b'{"return":1}\n'),ob()),(ob(b'{"return":false}\n'),ob())]:
            with self.assertRaises(RunUnavailable):
                self.key(a,b,replace(KEEP,compare="ordered_json"))
        raw=replace(KEEP,compare="ordered_json")
        self.assertEqual(self.key(ob(b'{"x":1.0}'),ob(b' { "x" : 1e0 }\n'),raw,False),
                         self.key(ob(b'{"x":1}'),case=raw,fn=False))

    def test_missing_stale_pin_means_unknown_and_candidate_not_observed(self):
        k=self.key(ob())
        for pin,obs,env in [(None,ob(),ENV),("incorrect",ob(),ENV),(k,ob(b'{"return":1}'),ENV),
                            (k,ob(),"another profile")]:
            r,w=self.check(pin,obs,env=env)
            self.assertEqual(r.cases[1].verdict,"UNKNOWN")
            self.assertNotIn((CAND.digest,"keep"),w.calls)

    def test_true_regression_is_fail_not_infrastructure_and_success_preserves_only_claimed_facets(self):
        k=self.key(ob())
        r,w=self.check(k,cand=ob(b'{"raises":"TypeError"}\n'))
        self.assertEqual((r.status,r.first_difference.id,r.first_difference.reason),
                         ("no_verified_patch","keep","stdout"))
        self.assertEqual(w.calls.count((BASE.digest,"keep")),2)
        self.assertEqual(w.calls.count((CAND.digest,"keep")),2)
        k=self.key(ob(b"same"),fn=False)
        r,w=self.check(k,ob(b"same"),ob(b"same",2,b"warning"),fn=False)
        self.assertEqual((r.verdict,r.cases[1].compared_facets),("PASS",("stdout",)))
        self.assertEqual(r.to_dict()["cases"][1]["unchecked_facets"],["exit_code","stderr"])

    def test_default_error_policy_checks_both_original_observations(self):
        for value,fn in [(ob(b"same",1),False),(ob(b'{"raises":"TypeError"}'),True)]:
            with self.assertRaises(RunUnavailable):self.key(value,fn=fn)
            with self.assertRaises(RunUnavailable):self.key(ob(),value,fn=fn)
            with self.assertRaises(RunUnavailable):self.key(value,ob(),fn=fn)
        err=replace(KEEP,allow_error=True)
        k=self.key(ob(b'{"raises":"TypeError"}'),case=err)
        self.assertEqual(self.check(k,ob(b'{"raises":"TypeError"}'),
                                   ob(b'{"raises":"IndexError"}'),case=err)[0].verdict,"FAIL")
        with self.assertRaisesRegex(RunUnavailable,"selecting exit_code"):
            self.key(ob(b"x",1),case=err,fn=False)
        with self.assertRaisesRegex(RunUnavailable,"replays disagree"):
            self.key(ob(b"x",1),ob(b"x",2),replace(err,capture=("exit_code","stdout")),False)
        with self.assertRaises(RunUnavailable):self.key(ob(b"malformed"),case=err)
        with self.assertRaises(RunUnavailable):self.key(RunUnavailable("timeout"),case=err)
        with self.assertRaises(RunUnavailable):self.key(ob(b'{"raises":"MemoryError"}'),case=err)
        with self.assertRaises(RunUnavailable):self.key(ob(),case=replace(err,capture=("exit_code",)))

    def test_selected_ordinary_error_exit_is_pinned(self):
        c=replace(KEEP,allow_error=True,capture=("exit_code","stdout"))
        k=self.key(ob(b"x",1),case=c,fn=False)
        r,_=self.check(k,ob(b"x",2),ob(b"x",2),case=c,fn=False)
        self.assertEqual(r.cases[1].verdict,"UNKNOWN")

if __name__=="__main__":
    unittest.main()
