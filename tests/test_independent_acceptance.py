"""Independent acceptance gate synthetic controls. No real project/model execution."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from harness import acceptance as A, cli, contract as C, engine as E
from harness import execution, model as M, verify as V, workspace as W

ENV=A.expected_environment()
INTENT="Trim only requested ASCII edge spaces; leave other modes unchanged."
SECRET="HELD_SENTINEL_SHOULD_NEVER_ENTER_ACTOR"

def case(id, kind, stdin, stdout):
    return C.Case(id,kind,("python","trim.py"),"owner",stdin=stdin,stdout=stdout,stderr="",exit_code=0)

def contract(cases,open_items=()):
    return C.Contract(INTENT,C.Permission(("trim.py",),("trim.py",)),
                      (C.Source("owner","owner",INTENT),),tuple(cases),tuple(open_items))

class Backend:
    """Deterministic synthetic observations; not a WASI emulator or claim of execution."""
    environment=ENV
    def __init__(self,base,good,bad,*,unknown=False,public_green=False,bad_original=False):
        self.base,self.good,self.bad=base,good,bad
        self.unknown=unknown;self.public_green=public_green;self.bad_original=bad_original;self.runs=[]
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def run(self,snap,c,env,*,fresh):
        assert fresh is True and env==ENV
        self.runs.append((snap.digest,c.id))
        hidden=c.id.startswith("held")
        if self.unknown and hidden and snap.digest==self.bad:
            raise V.RunUnavailable(SECRET)
        if c.kind=="preserve":
            if self.bad_original and hidden and snap.digest==self.base:
                return V.Observation(0,b"bad private original",b"")
            return V.Observation(0,c.stdout.encode(),b"")
        if snap.digest==self.good or (snap.digest==self.bad and not hidden) or (
                self.public_green and snap.digest==self.base and not hidden):
            return V.Observation(0,c.stdout.encode(),b"")
        return V.Observation(0,b"old output",b"")

class Script:
    name="synthetic_explicit_test"
    def __init__(self,text):self.frames=[];self.text=text
    def count_input(self,frame,**kw):return 100
    def generate(self,frame,max_output,deadline,request_id,**kw):
        self.frames.append(frame.messages())
        action=M.parse_action(json.dumps({"action":"propose","edits":[{"span":"v0:s1","replacement":self.text}]}))
        return M.Generation(action,M.Usage(source="synthetic"),"stop")

class IndependentAcceptanceTests(unittest.TestCase):
    def setUp(self):
        # These trusted synthetic tests emulate a hypothetically qualified
        # backend, not the held real runtime. No actual worker may start.
        for guard in (patch("harness.python_wasi.execution_hold_reason",return_value=None),
                      patch("harness.python_wasi.subprocess.Popen",
                            side_effect=AssertionError("synthetic acceptance cannot start a worker"))):
            guard.start();self.addCleanup(guard.stop)
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.repo=self.root/"repo";self.repo.mkdir()
        self.src=self.repo/"trim.py";self.src.write_bytes(b"mode='identity'\n")
        self.src.chmod(0o644)
        self.public=contract((case("pub-left","change","  Ada  ","Ada  "),case("pub-right","change","  Bob  ","  Bob"),case("pub-keep","preserve","literal","keep")))
        self.private=contract((case("held-left","change",SECRET+" left","different "+SECRET),case("held-right","change",SECRET+" right","different right"),case("held-keep","preserve",SECRET+" keep","kept private")))
        self.public_path=self.root/"public.json";self.private_path=self.root/"private.json"
        self.public_path.write_text(self.public.canonical_json());self.private_path.write_text(self.private.canonical_json())
        self.base=W.capture(self.repo,self.public.read_paths,self.public.edit_paths)
        self.good=W.edit_exact(self.base,"trim.py",self.base.files["trim.py"].digest,self.base.files["trim.py"].data,b"mode='correct'\n")
        self.bad=W.edit_exact(self.base,"trim.py",self.base.files["trim.py"].digest,self.base.files["trim.py"].data,b"mode='public-hardcode'\n")
        self.pin=A.admission_digest(self.base,self.public,self.private)
        self.assertNotEqual(self.base.digest,self.bad.digest)
    def gate(self,**kw):
        approval=A.admit(self.private_path,self.pin,self.base,self.public)
        b=Backend(self.base.digest,self.good.digest,self.bad.digest,**kw)
        deadline=time.monotonic()+30
        return A.Gate(approval,self.base,self.public,ENV,b,deadline),execution.Observed(b,deadline),b
    def get_public(self,runner,candidate):
        r=E.check(self.base,W.patch(self.base,candidate),self.public,ENV,runner)
        r["execution"]=runner.summary()
        return r
    def check_original(self):
        self.assertEqual(self.src.read_bytes(),b"mode='identity'\n")
        self.assertEqual(self.src.stat().st_mode&0o777,0o644)
    def assert_hidden(self,report):
        s=json.dumps(report)
        self.assertNotIn(SECRET,s)
        self.assertNotIn("held-left",s)
        self.assertNotIn("held-right",s)
        self.assertNotIn("held-keep",s)
        self.assertNotIn("kept private",s)
    def test_hardcode_public_passes_private_fails_without_artifact(self):
        g,runner,b=self.gate();self.assertIsNone(g.preflight())
        r=self.get_public(runner,self.bad)
        self.assertEqual(r["status"],"observed_checks_passed")
        self.assertIn("patch",r)
        final=g.finish(r)
        self.assertEqual(final["status"],"no_verified_patch")
        self.assertEqual(final["reason"],"independent_acceptance_failed")
        self.assertNotIn("patch",final);self.assertNotIn("repair_frame",final)
        self.assertEqual(g.runner.attempts,18);self.assertEqual(g.runner.completed,18)
        self.assertEqual(final["acceptance"]["outcomes"], {"passed":1,"failed":2,"unavailable":0,"total":3})
        self.assert_hidden(final);self.check_original()
    def test_correct_both_success_bound_and_reversible(self):
        g,runner,b=self.gate();self.assertIsNone(g.preflight())
        final=g.finish(self.get_public(runner,self.good))
        self.assertEqual(final["status"],"observed_checks_passed")
        summary=final["acceptance"]
        self.assertEqual(summary["status"],"observed_checks_passed")
        self.assertEqual(summary["candidate"],self.good.digest)
        self.assertEqual(summary["private_contract"],self.private.digest)
        self.assertEqual(summary["passing_required_candidate_cases"],{"change":2,"preserve":1})
        self.assertEqual(summary["execution"]["observations"],18)
        self.assertEqual(summary["outcomes"], {"passed":3,"failed":0,"unavailable":0,"total":3})
        t=W.apply_patch(self.base,final["patch"]);self.assertEqual(t,self.good)
        self.assertEqual(W.apply_patch(t,W.patch(t,self.base)),self.base)
        self.assert_hidden(final);self.check_original()
    def test_unknown_private_unverified_no_witness(self):
        g,runner,b=self.gate(unknown=True);self.assertIsNone(g.preflight())
        final=g.finish(self.get_public(runner,self.bad))
        self.assertEqual(final["status"],"unverified")
        self.assertNotIn("patch",final);self.assert_hidden(final)
    def test_private_original_preservation_fail_prevents_candidate(self):
        g,runner,b=self.gate(bad_original=True)
        final=g.preflight();self.assertEqual(final["status"],"unverified")
        self.assertTrue(all(s==self.base.digest for s,_ in b.runs))
        self.assertEqual(runner.attempts,0);self.assert_hidden(final)
    def test_private_contract_drift_withholds(self):
        g,runner,b=self.gate();self.assertIsNone(g.preflight())
        r=self.get_public(runner,self.good)
        self.private_path.write_text(self.private.canonical_json().replace("kept private","new value"))
        before=g.runner.attempts;final=g.finish(r)
        self.assertEqual(final["status"],"unverified");self.assertEqual(g.runner.attempts,before)
        self.assertNotIn("patch",final);self.assert_hidden(final)
    def test_public_already_satisfied_is_not_independent_success(self):
        g,runner,b=self.gate(public_green=True);self.assertIsNone(g.preflight())
        final=g.finish(self.get_public(runner,self.good))
        self.assertEqual(final["status"],"needs_decision")
        self.assertNotIn("patch",final);self.assert_hidden(final)
    def test_admission_pin_and_distinct(self):
        with self.assertRaises(A.AdmissionError):
            A.admit(self.private_path,"0"*64,self.base,self.public)
        # Independent roster must never duplicate a public invocation, even
        # if relabeled, and its approval pin binds both exact Contracts.
        dup=contract((case("held-a","change","  Ada  ","Ada  "),self.private.cases[-1]))
        self.private_path.write_text(dup.canonical_json())
        with self.assertRaises(A.AdmissionError):
            A.admit(self.private_path,A.admission_digest(self.base,self.public,dup),self.base,self.public)
        self.private_path.write_text(self.private.canonical_json())
        with self.assertRaises(A.AdmissionError):
            A.admit(self.private_path,self.pin,self.bad,self.public)
        self.check_original()
    def test_cli_scripted_model_never_sees_private_evidence(self):
        script=Script("mode='public-hardcode'\n")
        b=Backend(self.base.digest,self.good.digest,self.bad.digest)
        args=["run","--repo",str(self.repo),"--contract",str(self.public_path),
              "--python-wasi","/not-real-fixture-runtime","--legacy-spans",
              "--endpoint","http://127.0.0.1:9999/v1","--model","neutral-script",
              "--acceptance",str(self.private_path),self.pin,"--out",str(self.root/"refused-out")]
        f=io.StringIO()
        with patch("harness.python_wasi.PythonWasiRunner",return_value=b),patch("harness.cli.LocalAdapter",return_value=script),contextlib.redirect_stdout(f):
            rc=cli.main(args)
        result=json.loads(f.getvalue())
        self.assertEqual(rc,1)
        self.assertEqual(result["reason"],"independent_acceptance_failed")
        self.assertEqual(len(script.frames),1)
        transcript=json.dumps(script.frames)
        self.assertNotIn(SECRET,transcript);self.assertNotIn("held-left",transcript)
        self.assertIn("pub-left",transcript);self.assert_hidden(result)
        self.assertFalse((self.root/"refused-out").exists());self.check_original()
    def test_cli_wrong_pin_never_adapter_or_worker(self):
        args=["run","--repo",str(self.repo),"--contract",str(self.public_path),
              "--python-wasi","/not-real-fixture-runtime","--endpoint","http://127.0.0.1:9999/v1","--model","none",
              "--acceptance",str(self.private_path),"0"*64]
        with patch("harness.python_wasi.PythonWasiRunner") as backend,patch("harness.cli.LocalAdapter") as model,contextlib.redirect_stdout(io.StringIO()) as out:
            rc=cli.main(args)
        self.assertEqual(rc,3);backend.assert_not_called();model.assert_not_called()
        self.assert_hidden(json.loads(out.getvalue()))
    def test_cli_unresolved_private_never_adapter_or_worker(self):
        p=contract(self.private.cases,(C.OpenItem("decision","Need owner decision",("owner",)),))
        self.private_path.write_text(p.canonical_json())
        pin=A.admission_digest(self.base,self.public,p)
        args=["run","--repo",str(self.repo),"--contract",str(self.public_path),
              "--python-wasi","/not-real-fixture-runtime","--endpoint","http://127.0.0.1:9999/v1","--model","none",
              "--acceptance",str(self.private_path),pin]
        with patch("harness.python_wasi.PythonWasiRunner") as backend,patch("harness.cli.LocalAdapter") as model,contextlib.redirect_stdout(io.StringIO()) as out:
            rc=cli.main(args)
        self.assertEqual(rc,4);backend.assert_not_called();model.assert_not_called()
        self.assert_hidden(json.loads(out.getvalue()))

    def test_foreign_scope_intent_zero_private_denied(self):
        variants=[
            C.Contract(INTENT,C.Permission(("trim.py","unrelated.txt"),("trim.py",)),
                       self.private.sources,self.private.cases),
            C.Contract("Foreign intent",self.private.scope,(C.Source("owner","owner","Foreign intent"),),self.private.cases),
            contract(()),
        ]
        for p in variants:
            self.private_path.write_text(p.canonical_json())
            with self.assertRaises(A.AdmissionError):
                A.admit(self.private_path,A.admission_digest(self.base,self.public,p),self.base,self.public)

    def test_expired_private_deadline_and_mismatched_env(self):
        approval=A.admit(self.private_path,self.pin,self.base,self.public)
        b=Backend(self.base.digest,self.good.digest,self.bad.digest)
        g=A.Gate(approval,self.base,self.public,ENV,b,time.monotonic()-1)
        result=g.preflight()
        self.assertEqual(result["status"],"unverified")
        self.assertEqual(b.runs,[]);self.assert_hidden(result)
        with self.assertRaises(A.AdmissionError):
            A.Gate(approval,self.base,self.public,"other",b,time.monotonic()+5)

    def test_cli_rejects_unsupported_profile_before_adapter_or_worker(self):
        for flags in ([],["--python-wasi","/fixture","--call-functions"],
                      ["--python-wasi","/fixture","--call-package"]):
            args=["run","--repo",str(self.repo),"--contract",str(self.public_path),
                  "--endpoint","http://127.0.0.1:9999/v1","--model","none",
                  "--acceptance",str(self.private_path),self.pin]+flags
            with patch("harness.python_wasi.PythonWasiRunner") as backend,patch("harness.cli.LocalAdapter") as model,contextlib.redirect_stdout(io.StringIO()) as out:
                rc=cli.main(args)
            self.assertEqual(rc,3);backend.assert_not_called();model.assert_not_called()
            self.assert_hidden(json.loads(out.getvalue()))

    def test_cli_source_drift_during_final_private_check_withholds(self):
        b=Backend(self.base.digest,self.good.digest,self.bad.digest)
        initial=b.run
        def drift(snap,c,env,*,fresh):
            r=initial(snap,c,env,fresh=fresh)
            if c.id.startswith("held") and snap.digest==self.good.digest:
                # Synthetic concurrent user edit, not a source write by runner.
                self.src.write_bytes(b"concurrent edit")
            return r
        b.run=drift
        diff=self.root/"good.diff";diff.write_text(W.patch(self.base,self.good))
        args=["check","--repo",str(self.repo),"--contract",str(self.public_path),
              "--python-wasi","/fixture","--legacy-spans","--patch",str(diff),
              "--acceptance",str(self.private_path),self.pin,"--out",str(self.root/"withheld")]
        with patch("harness.python_wasi.PythonWasiRunner",return_value=b),contextlib.redirect_stdout(io.StringIO()) as out:
            rc=cli.main(args)
        r=json.loads(out.getvalue());self.assertEqual(rc,3);self.assertNotIn("patch",r)
        self.assertEqual(r["reason"],"source_changed_since_capture")
        self.assertFalse((self.root/"withheld").exists());self.assert_hidden(r)

    def test_direct_nonpass_never_retains_malformed_public_fields(self):
        g,runner,b=self.gate();self.assertIsNone(g.preflight())
        result={"status":"no_verified_patch", "base":SECRET, "contract":SECRET,
                "reason":SECRET, "patch":SECRET, "candidate":SECRET,
                "diagnostic_patch":SECRET, "repair_frame":SECRET,
                "verification":{"held-left":SECRET}, "calls":1,
                "execution":{"backend":"python-wasi",
                             "attempts":3,"observations":2,"private":SECRET}}
        report=g.finish(result)
        self.assertEqual(report["status"],"no_verified_patch")
        self.assertEqual(report["reason"],"public_checks_incomplete_for_independent_acceptance")
        self.assertEqual(report["base"],self.base.digest)
        self.assertEqual(report["contract"],self.public.digest)
        self.assertEqual(report["execution"],{"backend":"python-wasi","attempts":3,"observations":2})
        self.assertEqual(report["acceptance"]["status"],"not_evaluated_public_incomplete")
        self.assertNotIn("patch",report);self.assertNotIn("candidate",report)
        self.assertNotIn("repair_frame",report);self.assertNotIn("verification",report)
        self.assertNotIn("diagnostic_patch",report);self.assert_hidden(report)
        self.assertEqual(g.runner.attempts,6)
        self.check_original()

    def test_owner_approval_pin_explicitly_binds_environment(self):
        from hashlib import sha256
        payload={"schema":A.SCHEMA,"profile":A.PROFILE,"base":self.base.digest,
                 "public":self.public.digest,"private":self.private.digest,
                 "environment":ENV}
        self.assertEqual(self.pin,sha256(json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest())
        other="python-wasi:sha256:"+"d"*64
        approval=A.admit(self.private_path,self.pin,self.base,self.public)
        self.assertEqual(approval.environment,ENV)
        b=Backend(self.base.digest,self.good.digest,self.bad.digest);b.environment=other
        with self.assertRaises(A.AdmissionError):
            A.Gate(approval,self.base,self.public,other,b,time.monotonic()+30)
        with patch("harness.acceptance.expected_environment",return_value=other):
            self.assertNotEqual(A.admission_digest(self.base,self.public,self.private),self.pin)
            self.assertFalse(approval.current(self.base,self.public))
            with self.assertRaises(A.AdmissionError):
                A.admit(self.private_path,self.pin,self.base,self.public)
        self.assertEqual(b.runs,[])

    def test_mixed_known_failure_and_unknown_has_honest_counts(self):
        g,runner,b=self.gate();self.assertIsNone(g.preflight())
        real=b.run
        def run(snap,c,env,*,fresh):
            if c.id=="held-right" and snap.digest==self.bad.digest:
                raise V.RunUnavailable(SECRET)
            return real(snap,c,env,fresh=fresh)
        b.run=run
        result=g.finish(self.get_public(runner,self.bad))
        self.assertEqual(result["status"],"no_verified_patch")
        self.assertEqual(result["acceptance"]["outcomes"], {"passed":1,"failed":1,"unavailable":1,"total":3})
        self.assertNotIn("patch",result);self.assert_hidden(result)

if __name__=="__main__":unittest.main()
