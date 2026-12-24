"""Engine protocol tests with injected deterministic observations; NO code execution."""
from pathlib import Path
import json
import unittest
from harness import engine as E, workspace as W, model as M, verify as V
from harness.contract import load_contract

ROOT = Path(__file__).resolve().parents[1]
class Script:
    name = "explicit_test_fixture"
    def __init__(self,*actions):
        self.items = list(actions)
        self.frames = []
    def count_input(self, frame, **kw):
        return 105  # synthetic count, not a measurement of a model
    def generate(self,frame,max_output,deadline,request_id,**kw):
        self.frames.append(frame.messages())
        return M.Generation(M.parse_action(json.dumps(self.items.pop(0))),M.Usage(source="synthetic"),"stop")


class Recorded:
    """A test-only explicit table of recorded values, NOT an adapter selecting Python."""
    def __init__(self,base,good):
        self.base,self.good = base,good
        self.events = []
    def run(self,snap,c,env,*,fresh):
        assert env == "synthetic" and fresh is True
        self.events.append((snap.digest,c.id))
        if c.kind == "preserve":
            return V.Observation(0,b"unchanged",b"")
        if snap.digest == self.good:
            return V.Observation(0,c.stdout.encode(),b"")
        return V.Observation(2,b"",b"not implemented")


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.contract=load_contract(ROOT/"examples/csvjson/contract.json")
        self.base=W.capture(ROOT/"examples/csvjson/project",self.contract.read_paths,self.contract.edit_paths)
        self.diff=(ROOT/"bench/smoke/patches/reference.diff").read_text()
        self.good=W.apply_patch(self.base,self.diff)
        self.runner=Recorded(self.base.digest,self.good.digest)
    def act(self,txt,span="v0:s1"):
        return {"action":"propose","edits":[{"span":span,"replacement":txt}]}
    def run_model(self,script,**kw):
        return E.run(self.base,self.contract,"synthetic",self.runner,script,**kw)
    def test_preflight_local_transport_diagnosis_does_not_reserve_a_model_call(self):
        from unittest.mock import MagicMock, patch
        conn = MagicMock()
        conn.connect.side_effect = ConnectionRefusedError("PRIVATE-RESPONSE")
        adapter = M.LocalAdapter("http://127.0.0.1:8090/v1", "demo")
        with patch("harness.model.http.client.HTTPConnection", return_value=conn) as factory:
            report = self.run_model(adapter)
        self.assertEqual((report["status"], report["reason"], report["detail"]),
                         ("unverified","frame_or_tokenizer_unavailable","local model connection refused"))
        self.assertEqual((report["calls"], report["reserved_tokens"], report["attempts"]), (0,0,[]))
        self.assertIsNone(report.get("patch"))
        self.assertNotIn("PRIVATE-RESPONSE",json.dumps(report))
        factory.assert_called_once()
        conn.close.assert_called_once()
        conn.request.assert_not_called()

    def test_preflight_does_not_relay_custom_error_text(self):
        from unittest.mock import patch
        for error in (M.ModelError("PRIVATE-RESPONSE"),
                      M._LocalTransportError("PRIVATE-RESPONSE")):
            script = Script()
            with patch.object(script,"count_input",side_effect=error):
                report = self.run_model(script)
            self.assertEqual(report["detail"],"ModelError")
            self.assertEqual(report["calls"],0)
            self.assertNotIn("PRIVATE-RESPONSE",json.dumps(report))

    def test_all_pass_and_replay_uses_actual_diff(self):
        script=Script(self.act(self.good.files["csvjson.py"].data.decode()))
        report=self.run_model(script)
        self.assertEqual((report["status"],report["patch"],report["calls"]),
                         ("observed_checks_passed",self.diff,1))
        self.assertGreaterEqual(self.runner.events.count((self.good.digest,"columns")),4)
        self.assertEqual(report["attempts"][0]["usage"]["source"],"synthetic")
    def test_original_retained_and_repeated_tree_stops(self):
        report=self.run_model(Script(self.act(self.base.files["csvjson.py"].data.decode())))
        self.assertEqual(report["reason"],"repeated_candidate")
        self.assertNotIn("patch",report)
    def test_duplicate_stale_and_bad_read_no_more_than_one_repair(self):
        script=Script(self.act("x","v552:s1"),{"action":"read","span":"made-up"})
        report=self.run_model(script)
        self.assertEqual((report["reason"],len(script.frames)),("invalid_or_stale_proposal",2))
        self.assertTrue(all(d == self.base.digest for d,_ in self.runner.events))
    def test_no_model_call_on_unknown_or_insufficient_budget(self):
        s=Script()
        r=E.run(self.base,self.contract,"no_backend",V.UnavailableRunner(),s)
        self.assertEqual(r["status"],"unverified")
        self.assertEqual(s.frames,[])
        self.assertEqual(self.run_model(s,limits=E.Limits(tokens=105))["reason"],"token_budget")
    def test_new_candidate_needs_fresh_views(self):
        script=Script(self.act("# wrong"),self.act("bad","v0:s1"),self.act("bad","v0:s1"))
        r=self.run_model(script)
        self.assertEqual(r["reason"],"invalid_or_stale_proposal")
        self.assertIn('"id":"columns"',script.frames[1][1]["content"])
    def test_adapter_cannot_claim_success(self):
        r=self.run_model(Script({"action":"success"}))
        self.assertEqual(r["status"],"unverified")
        self.assertNotIn("patch",r)
    def test_diagnostic_exact_bindings(self):
        frame=E.diagnostic(self.base,self.contract,[])
        action=json.dumps(self.act(self.good.files["csvjson.py"].data.decode()))
        r=E.diagnostic(self.base,self.contract,[],expected_base=frame["base"],expected_contract=frame["contract"],action=action)
        self.assertEqual(r["diagnostic_patch"],self.diff)
        self.assertEqual(r["status"],"unverified")
        self.assertNotIn("patch",r)
        with self.assertRaisesRegex(ValueError,"stale"):
            E.diagnostic(self.base,self.contract,[],expected_base="old",expected_contract=frame["contract"],action=action)

class RecoveryTests(unittest.TestCase):
    setUp = EngineTests.setUp
    act = EngineTests.act
    def test_regression_gets_small_witness_then_corrected(self):
        # Candidate regression is a controlled observation, not executed code.
        class Regression(Recorded):
            def run(self,snap,c,env,*,fresh):
                if snap.digest not in (self.base,self.good) and c.kind == "preserve":
                    return V.Observation(0,b"regressed default",b"")
                return super().run(snap,c,env,fresh=fresh)
        script=Script(self.act("# regression"),self.act(self.good.files["csvjson.py"].data.decode(),"v1:s1"))
        runner=Regression(self.base.digest,self.good.digest)
        result=E.run(self.base,self.contract,"synthetic",runner,script)
        self.assertEqual(result["status"],"observed_checks_passed")
        self.assertEqual(result["calls"],2)
        self.assertIn("regressed default",script.frames[1][1]["content"])
        self.assertEqual(W.drift(ROOT/"examples/csvjson/project",self.base),())
    def test_slow_final_replay_cannot_become_pass(self):
        from unittest.mock import patch
        clock = [1.]
        outer = self
        class Slow(Recorded):
            def run(self,snap,c,env,*,fresh):
                obs=super().run(snap,c,env,fresh=fresh)
                if self.events.count((outer.good.digest,"columns")) >= 3:
                    clock[0] = 99.
                return obs
        with patch.object(E.time,"monotonic",side_effect=lambda:clock[0]):
            r=E.run(self.base,self.contract,"synthetic",Slow(self.base.digest,self.good.digest),Script(self.act(self.good.files["csvjson.py"].data.decode())),E.Limits(seconds=10))
        self.assertEqual(r["status"],"unverified")
        self.assertNotIn("patch",r)

class EvidenceIntegrityTests(unittest.TestCase):
    setUp = EngineTests.setUp
    act = EngineTests.act
    def test_changed_baseline_between_verifications_blocks_export(self):
        outer = self
        class Epoch(Recorded):
            def run(self,snap,c,env,*,fresh):
                item=super().run(snap,c,env,fresh=fresh)
                if c.kind == "preserve":
                    # Stable within each pair; drifts only after first full round.
                    if self.events.count((outer.good.digest,"columns")) >= 3:
                        return V.Observation(0,b"changed environment",b"")
                return item
        r=E.run(self.base,self.contract,"synthetic",Epoch(self.base.digest,self.good.digest),Script(self.act(self.good.files["csvjson.py"].data.decode())))
        self.assertEqual(r["status"],"unverified")
        self.assertNotIn("patch",r)
    def test_one_format_correction_keeps_observed_witness(self):
        class MalformedOnce(Script):
            def generate(self,frame,*args,**kwargs):
                if not self.frames:
                    self.frames.append(frame.messages())
                    raise M.ModelActionError("synthetic bad action",usage=M.Usage(output_tokens=7,source="synthetic"))
                return super().generate(frame,*args,**kwargs)
        s=MalformedOnce(self.act(self.good.files["csvjson.py"].data.decode()))
        r=E.run(self.base,self.contract,"synthetic",self.runner,s)
        self.assertEqual((r["status"],len(s.frames)),("observed_checks_passed",2))
        msg=json.loads(s.frames[1][1]["content"].split("\n",1)[1])
        self.assertEqual(msg["witness"]["check"]["id"],"columns")
        self.assertIn("action_feedback",msg["witness"])
        self.assertEqual(r["attempts"][0]["usage"]["output_tokens"],7)
