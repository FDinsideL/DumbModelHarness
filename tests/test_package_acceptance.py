"""Trusted synthetic package-gate controls; no WASI or models are launched."""
import contextlib
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from harness import acceptance as A, package_acceptance as P, cli, contract as C
from harness import engine as E, model as M, verify as V, workspace as W
from harness import execution, preservation

INIT="settle/__init__.py"
NORMAL="settle/normal.py"
MAIN="settle/main.py"
PATHS=(INIT,NORMAL,MAIN)
INTENT="Trim and lowercase labels and increment units; preserve echo output."
SECRET="PRIVATE_PACKAGE_SENTINEL"
FILES={INIT:b'"""Fixture."""\n',
       NORMAL:b'def clean(value): return value\n',
       MAIN:b'from .normal import clean\ndef report(name, units): return [clean(name), units]\ndef echo(value): return value\n'}

def tagged(v):
    return json.dumps({"return":v},separators=(",",":"))+"\n"

def case(id, kind, symbol, args, answer):
    return C.Case(id,kind,("python",MAIN,symbol),"owner",
                  stdin=json.dumps({"args":args,"kwargs":{}}),
                  stdout=tagged(answer),stderr="",exit_code=0)

def contract(rows,**extra):
    return C.Contract(INTENT,C.Permission(PATHS,(NORMAL,MAIN)),
                      (C.Source("owner","owner",INTENT),),tuple(rows),**extra)

class Fixture:
    def __init__(self,test,**opts):
        self.test=test;self.opts=opts;self.opened=[];self.closed=[]
        self.calls=[];self.active=None
    def make(self,runtime,contract):
        t=self.test;private=contract.digest==t.private.digest
        assert contract.digest in (t.public.digest,t.private.digest)
        pos=len(self.opened)
        outer=self
        class Backend:
            environment=(t.environments.private if private else t.environments.public)
            def __enter__(self):
                if outer.active is not None:raise AssertionError("two live contexts")
                outer.opened.append("private" if private else "public")
                if outer.opts.get("startup_fail")==pos:raise V.RunUnavailable(SECRET)
                outer.active=pos
                if outer.opts.get("enter_partial_failure")==pos:
                    raise V.RunUnavailable(SECRET)
                if outer.opts.get("wrong_env")==pos:self.environment="wrong"
                return self
            def __exit__(self,*args):
                assert outer.active==pos
                outer.active=None
                if outer.opts.get("close_fail")==pos:raise V.RunUnavailable(SECRET)
                outer.closed.append(pos)
            def close(self):
                if outer.active==pos:outer.active=None
            def run(self,snap,c,env,*,fresh):
                assert fresh is True and env==self.environment and outer.active==pos
                assert c.id.startswith("held") is private
                outer.calls.append((pos,snap.digest,c.id))
                if c.kind=="preserve":
                    if private and outer.opts.get("bad_preserve") and snap.digest==t.base.digest:
                        return V.Observation(0,tagged("wrong").encode(),b"")
                    expected=c.stdout if c.stdout is not None else tagged(json.loads(c.stdin)["args"][0])
                    return V.Observation(0,expected.encode(),b"")
                if private and outer.opts.get("private_green") and snap.digest==t.base.digest:
                    return V.Observation(0,c.stdout.encode(),b"")
                if private and outer.opts.get("unknown") and snap.digest==t.trap.digest:
                    raise V.RunUnavailable(SECRET)
                if snap.digest==t.good.digest or (snap.digest in (t.bad.digest,t.trap.digest) and not private):
                    return V.Observation(0,c.stdout.encode(),b"")
                return V.Observation(0,tagged("old").encode(),b"")
        return Backend()

class Script(M.ScriptedAdapter):
    def __init__(self,reply):
        super().__init__([reply]);self.frames=[]
    def count_input(self,frame,**kw):
        return 100
    def generate(self,frame,max_output,deadline,request_id,**kw):
        self.frames.append(frame.messages())
        return super().generate(frame,max_output,deadline,request_id)

class IndependentPackageTests(unittest.TestCase):
    def setUp(self):
        # These trusted synthetic tests emulate a hypothetically qualified
        # backend, not the held real runtime. No actual worker may start.
        for guard in (patch("harness.python_wasi.execution_hold_reason",return_value=None),
                      patch("harness.python_wasi.subprocess.Popen",
                            side_effect=AssertionError("synthetic acceptance cannot start a worker"))):
            guard.start();self.addCleanup(guard.stop)
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.repo=self.root/"project";self.repo.mkdir()
        for p,b in FILES.items():
            q=self.repo/p;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(b);q.chmod(0o644)
        (self.repo/"draft.txt").write_bytes(b"untracked")
        self.public=contract((case("pub-change","change","report",[" Ada ",1],["ada",2]),
                              case("pub-keep","preserve","echo",["visible"],"visible")))
        self.private=contract((case("held-change","change","report",[SECRET,8],[SECRET.lower(),9]),
                               case("held-keep","preserve","echo",[SECRET+" preserve"],SECRET+" preserve")))
        self.public_path=self.root/"public.json";self.private_path=self.root/"private.json"
        self.public_path.write_text(self.public.canonical_json());self.private_path.write_text(self.private.canonical_json())
        self.base=W.capture(self.repo,self.public.read_paths,self.public.edit_paths)
        self.good=self.edit(self.base,NORMAL,b"def clean(value): return value.strip().lower()\n")
        self.good=self.edit(self.good,MAIN,b"from .normal import clean\ndef report(name, units): return [clean(name), units+1]\ndef echo(value): return value\n")
        self.bad=self.edit(self.base,MAIN,b'from .normal import clean\ndef report(name, units): return ["ada", 2]\ndef echo(value): return value\n')
        self.trap=self.edit(self.good,MAIN,b'from .normal import clean\ndef report(name, units):\n while units>3: pass\n return [clean(name), units+1]\ndef echo(value): return value\n')
        self.environments=P.expected_environments(self.public,self.private)
        self.pin=P.admission_digest(self.base,self.public,self.private)
        self.approval=P.admit(self.private_path,self.pin,self.base,self.public)
    def edit(self,snap,path,body):
        e=snap.files[path];return W.edit_exact(snap,path,e.digest,e.data,body)
    def hidden(self,result):
        text=json.dumps(result)
        self.assertNotIn(SECRET,text);self.assertNotIn(SECRET.lower(),text)
        self.assertNotIn("held-change",text);self.assertNotIn("held-keep",text)
    def unchanged(self):
        self.assertEqual(W.capture(self.repo,self.public.read_paths,self.public.edit_paths).digest,self.base.digest)
        self.assertEqual((self.repo/"draft.txt").read_bytes(),b"untracked")
    def gate(self,candidate,*,deadline=None,current=lambda:True,opts=None,action=None):
        fixture=Fixture(self,**(opts or {}))
        g=P.Gate(self.approval,self.base,self.public,"/fixture",
                 deadline if deadline is not None else time.monotonic()+150,current)
        if action is None:
            def action(r,e,d):
                self.assertEqual(e,self.environments.public)
                return E.check(self.base,W.patch(self.base,candidate),self.public,e,r)
        with patch("harness.package_wasi.PythonPackageRunner",side_effect=fixture.make):
            result=g.execute(action)
        self.assertIsNone(fixture.active)
        self.hidden(result)
        return result,fixture
    def test_distinct_environment_pins_and_scope_validation(self):
        e=self.environments
        self.assertEqual(len({e.common,e.private,e.public,A.expected_environment()}),4)
        self.assertTrue(all(x.startswith("python-wasi:sha256:") for x in vars(e).values()))
        self.assertFalse(self.approval.final_summary_matches({},e.public))
        with self.assertRaises(A.AdmissionError):P.admit(self.private_path,A.admission_digest(self.base,self.public,self.private),self.base,self.public)
        with patch("harness.package_acceptance.expected_environments",return_value=replace(e,private=e.public)):
            self.assertFalse(self.approval.current(self.base,self.public))
            with self.assertRaises(A.AdmissionError):P.admit(self.private_path,self.pin,self.base,self.public)
    def test_parsed_invocation_collision_exact_and_order_variants(self):
        public=self.public.cases[0]
        raw=json.dumps({"kwargs":{},"args":[" Ada ",1]},indent=2)
        same=replace(self.private.cases[0],stdin=raw)
        p=contract((same,self.private.cases[1]))
        self.private_path.write_text(p.canonical_json())
        with self.assertRaisesRegex(A.AdmissionError,"distinct"):
            P.admit(self.private_path,P.admission_digest(self.base,self.public,p),self.base,self.public)
        p=contract((replace(same,id=public.id),self.private.cases[1]))
        self.private_path.write_text(p.canonical_json())
        with self.assertRaises(A.AdmissionError):
            P.admit(self.private_path,P.admission_digest(self.base,self.public,p),self.base,self.public)
    def test_private_preservation_and_optional_or_missing_expectation_denied(self):
        row=self.private.cases[1]
        variants=(replace(row,required=False),replace(row,stdout=None),replace(row,exit_code=None),
                  replace(row,stdout=None,stderr=None,exit_code=None,capture=("stdout",)))
        for x in variants:
            with self.subTest(x=x):
                p=contract((self.private.cases[0],x));self.private_path.write_text(p.canonical_json())
                # A structurally invalid profile cannot even produce a pin.
                try: pin=P.admission_digest(self.base,self.public,p)
                except V.RunUnavailable: pin="0"*64
                with self.assertRaises(A.AdmissionError):
                    P.admit(self.private_path,pin,self.base,self.public)
    def test_scope_and_intent_mismatch_denied(self):
        p=replace(self.private,intent="Unrelated owner request",
                  sources=(C.Source("owner","owner","Unrelated owner request"),))
        self.private_path.write_text(p.canonical_json())
        with self.assertRaises(A.AdmissionError):
            P.admit(self.private_path,P.admission_digest(self.base,self.public,p),self.base,self.public)
    def test_success_two_modules_exact_replay_and_sequential_contexts(self):
        r,b=self.gate(self.good)
        self.assertEqual(r["status"],"observed_checks_passed")
        self.assertEqual(W.apply_patch(self.base,r["patch"]).digest,self.good.digest)
        self.assertEqual(W.apply_patch(self.good,W.patch(self.good,self.base)).digest,self.base.digest)
        self.assertEqual(r["execution"]["observations"],20)
        self.assertEqual(r["acceptance"]["execution"]["observations"],12)
        self.assertEqual(r["acceptance"]["outcomes"],{"passed":2,"failed":0,"unavailable":0,"total":2})
        self.assertEqual(r["acceptance"]["runner_contexts_started"],3)
        self.assertEqual(r["acceptance"]["runner_contexts_closed"],3)
        self.assertEqual(b.opened,["private","public","private"]);self.assertEqual(b.closed,[0,1,2])
        self.assertEqual(len(b.calls),32)
        self.assertTrue(self.approval.final_summary_matches(r["acceptance"],self.environments.public))
        self.unchanged()
    def test_public_hardcode_private_failure_never_exports(self):
        r,b=self.gate(self.bad)
        self.assertEqual(r["status"],"no_verified_patch")
        self.assertEqual(r["acceptance"]["outcomes"],{"passed":1,"failed":1,"unavailable":0,"total":2})
        self.assertNotIn("patch",r);self.assertNotIn("candidate",r);self.assertNotIn("verification",r)
        self.assertEqual(len(b.calls),32);self.unchanged()
    def test_held_unknown_never_exports(self):
        r,b=self.gate(self.trap,opts={"unknown":True})
        self.assertEqual(r["status"],"unverified")
        self.assertEqual(r["acceptance"]["outcomes"],{"passed":1,"failed":0,"unavailable":1,"total":2})
        self.assertNotIn("patch",r);self.assertEqual(len(b.calls),31);self.unchanged()
    def test_public_failure_skips_private_final(self):
        r,b=self.gate(self.base)
        self.assertNotIn("patch",r);self.assertEqual(b.opened,["private","public"])
        self.assertEqual(r["acceptance"]["execution"]["attempts"],4)
    def test_fake_success_without_live_public_proof_is_withheld(self):
        r,b=self.gate(self.good,action=lambda *a:{"status":"observed_checks_passed","patch":SECRET})
        self.assertNotIn("patch",r);self.assertEqual(r["status"],"unverified")
        self.assertEqual(b.opened,["private","public"])
    def test_gate_single_use(self):
        b=Fixture(self)
        g=P.Gate(self.approval,self.base,self.public,"/fixture",time.monotonic()+150,lambda:True)
        with patch("harness.package_wasi.PythonPackageRunner",side_effect=b.make):
            a=g.execute(lambda r,e,d:E.check(self.base,W.patch(self.base,self.good),self.public,e,r))
            later=g.execute(lambda *a:self.fail("second actor invocation"))
        self.assertEqual(a["status"],"observed_checks_passed")
        self.assertEqual(later["reason"],"package_acceptance_single_use_required")
        self.assertNotIn("patch",later);self.assertEqual(len(b.calls),32)
    def test_forged_public_nonpass_redacted(self):
        r,b=self.gate(self.bad,action=lambda *a:{"status":"unverified","patch":SECRET,
                                                "verification":SECRET,"repair_frame":SECRET})
        self.assertNotIn("patch",r);self.assertNotIn("repair_frame",r)
        self.assertEqual(b.opened,["private","public"])
    def test_private_baseline_unavailable_or_satisfied_before_public(self):
        for opts in ({"bad_preserve":True},{"private_green":True}):
            with self.subTest(opts=opts):
                r,b=self.gate(self.good,opts=opts)
                self.assertNotIn("patch",r);self.assertEqual(b.opened,["private"])
    def test_all_context_start_and_shutdown_failures_withhold(self):
        for flag in ("startup_fail","enter_partial_failure","close_fail","wrong_env"):
            for pos in (0,1,2):
                with self.subTest(flag=flag,pos=pos):
                    r,b=self.gate(self.good,opts={flag:pos})
                    self.assertNotIn("patch",r);self.assertNotEqual(r["status"],"observed_checks_passed")
                    self.assertEqual(len(b.opened),pos+1)
    def test_remaining_time_and_stale_identity_no_runner(self):
        for kw in ({"deadline":time.monotonic()+64},{"current":lambda:False}):
            r,b=self.gate(self.good,**kw)
            self.assertNotIn("patch",r);self.assertEqual(b.opened,[])
    def test_forged_approval_foreign_contract_cannot_bypass_admit(self):
        p=replace(self.private,intent="Different owner requirement",
                  sources=(C.Source("owner","owner","Different owner requirement"),))
        self.private_path.write_text(p.canonical_json())
        env=P.expected_environments(self.public,p)
        fake=P.Approval(self.private_path,P.admission_digest(self.base,self.public,p),
                        p,self.base.digest,self.public.digest,env)
        self.assertFalse(fake.current(self.base,self.public))
        g=P.Gate(fake,self.base,self.public,"/fixture",time.monotonic()+150,lambda:True)
        with patch("harness.package_wasi.PythonPackageRunner") as constructor:
            result=g.execute(lambda *a:self.fail("actor called for invalid approval"))
        constructor.assert_not_called();self.assertNotIn("patch",result)
    def test_public_phase_deadline_reservation(self):
        b=Fixture(self).make("/fixture",self.public)
        with b:
            observed=P._PhaseObserved(b,time.monotonic()+9,limit=144)
            with self.assertRaises(V.RunUnavailable):
                observed.run(self.base,self.public.cases[0],self.environments.public,fresh=True)
            self.assertEqual(observed.attempts,0)
    def test_stale_after_public_stops_before_private_reopen(self):
        flag=[True]
        def action(r,e,d):
            result=E.check(self.base,W.patch(self.base,self.good),self.public,e,r)
            flag[0]=False
            return result
        r,b=self.gate(self.good,current=lambda:flag[0],action=action)
        self.assertNotIn("patch",r);self.assertEqual(b.opened,["private","public"])
    def cli_args(self,which="check"):
        args=[which,"--repo",str(self.repo),"--contract",str(self.public_path),
              "--python-wasi","/fixture","--call-package","--acceptance",str(self.private_path),self.pin,
              "--out",str(self.root/"delivery")]
        if which=="check":
            diff=self.root/"candidate.diff";diff.write_text(W.patch(self.base,self.good));args.extend(["--patch",str(diff)])
        else:
            args.extend(["--endpoint","http://127.0.0.1:1/v1","--model","synthetic","--unified-diffs"])
        return args
    def test_cli_check_public_and_held_then_artifact(self):
        b=Fixture(self)
        args=self.cli_args()
        with patch("harness.package_wasi.PythonPackageRunner",side_effect=b.make),contextlib.redirect_stdout(io.StringIO()) as out:
            rc=cli.main(args)
        r=json.loads(out.getvalue());self.assertEqual(rc,0,r);self.hidden(r)
        self.assertTrue((self.root/"delivery").is_dir());self.unchanged()
    def test_cli_public_only_package_retains_ordinary_semantics(self):
        b=Fixture(self);args=self.cli_args()
        j=args.index("--acceptance");del args[j:j+3]
        with patch("harness.package_wasi.PythonPackageRunner",side_effect=b.make),contextlib.redirect_stdout(io.StringIO()) as out:
            rc=cli.main(args)
        r=json.loads(out.getvalue());self.assertEqual(rc,0,r)
        self.assertNotIn("acceptance",r);self.assertEqual(b.opened,["public"])
        self.assertEqual(r["execution"]["observations"],20)
        self.assertTrue((self.root/"delivery").is_dir());self.unchanged()
    def test_package_acceptance_preserves_existing_public_capture_binding(self):
        keep=replace(self.public.cases[1],stdout=None,stderr=None,exit_code=None,
                     capture=("exit_code","stdout","stderr"))
        self.public=contract((self.public.cases[0],keep));self.public_path.write_text(self.public.canonical_json())
        self.environments=P.expected_environments(self.public,self.private)
        self.pin=P.admission_digest(self.base,self.public,self.private)
        # Build an independently retained ordinary public preservation receipt
        # using only the same synthetic backend, not a real guest.
        before=Fixture(self)
        with before.make("/fixture",self.public) as backend:
            observed=execution.Observed(backend,time.monotonic()+20)
            capture=preservation.capture(self.base,self.public,self.environments.public,observed,functions=True)
        capture["execution"]=observed.summary()
        fixture=self.root/"public-preservation.json";fixture.write_text(json.dumps(capture))
        pin=capture["preservation"]["digest"]
        args=self.cli_args()+["--preservation",str(fixture),pin]
        b=Fixture(self)
        with patch("harness.package_wasi.PythonPackageRunner",side_effect=b.make),contextlib.redirect_stdout(io.StringIO()) as out:
            rc=cli.main(args)
        r=json.loads(out.getvalue());self.assertEqual(rc,0,r);self.hidden(r)
        self.assertEqual(r["preservation_digest"],pin)
        self.assertEqual(b.opened,["private","public","private"])
        self.assertEqual(r["acceptance"]["execution"]["observations"],12)
        self.assertTrue((self.root/"delivery").is_dir());self.unchanged()
    def test_cli_scripted_normal_completion_no_private_actor_evidence(self):
        b=Fixture(self);script=Script(W.patch(self.base,self.bad))
        with patch("harness.package_wasi.PythonPackageRunner",side_effect=b.make),patch("harness.cli.LocalAdapter",return_value=script),contextlib.redirect_stdout(io.StringIO()) as out:
            rc=cli.main(self.cli_args("run"))
        r=json.loads(out.getvalue());self.hidden(r)
        self.assertEqual(rc,1,r);self.assertEqual(r["reason"],"package_acceptance_failed")
        self.assertEqual(len(script.frames),1);self.hidden(script.frames)
        self.assertFalse((self.root/"delivery").exists());self.unchanged()
    def test_cli_wrong_pin_and_private_unresolved_before_worker_adapter(self):
        args=self.cli_args("run")
        for p in (None,replace(self.private,open_items=(C.OpenItem("decision","Private "+SECRET,("owner",)),))):
            with self.subTest(p=p):
                if p is None:
                    args[args.index("--acceptance")+2]="0"*64
                    expected=3
                else:
                    self.private_path.write_text(p.canonical_json());args[args.index("--acceptance")+2]=P.admission_digest(self.base,self.public,p)
                    expected=4
                with patch("harness.package_wasi.PythonPackageRunner") as b,patch("harness.cli.LocalAdapter") as m,contextlib.redirect_stdout(io.StringIO()) as out:
                    rc=cli.main(args)
                self.assertEqual(rc,expected);b.assert_not_called();m.assert_not_called()
                self.hidden(json.loads(out.getvalue()))
