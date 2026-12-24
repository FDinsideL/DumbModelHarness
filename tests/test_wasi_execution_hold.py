"""Execution-hold controls: no native artifacts, guest, subject or model execution."""
import contextlib
import io
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch,Mock

from harness import acceptance, cli, function_wasi, package_acceptance, package_wasi, python_wasi as host, workspace as w
from harness import _python_wasi_worker as worker
from harness.contract import Case, Contract, Permission, Source
from harness.verify import RunUnavailable

ADVISORY="GHSA-2w65-gj86-pqc2"
INTENT="Change the selected value and preserve its other case."
P="unit.py"
PKG=("neutralpkg/__init__.py","neutralpkg/work.py")
SRC=b"def value():\n    return 1\n"
MODE=0o750

def contract(paths=(P,),editable=(P,),functions=False,private=False):
    path=editable[0]
    cases=[]
    for kind,n in (("change",1),("preserve",2)):
        if private:n+=2
        case_id=("held-" if private else "public-")+kind
        argv=("python",path,"value") if functions else ("python",path)
        stdin=json.dumps({"args":[n],"kwargs":{}}) if functions else str(n)
        stdout='{"return":1}\n' if functions else "1\n"
        cases.append(Case(case_id,kind,argv,"owner",stdin=stdin,stdout=stdout,stderr="",exit_code=0))
    return Contract(INTENT,Permission(tuple(sorted(paths)),tuple(sorted(editable))),
                    (Source("owner","owner",INTENT),),tuple(cases))

@unittest.skipUnless(sys.platform=="linux","host-only WASI boundary controls")
class RuntimeHold(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.missing=self.root/"no-runtime-archives";self.missing.mkdir()
        self.direct=contract()
        self.function=contract(functions=True)
        self.package=contract(PKG,(PKG[1],),functions=True)
        self.private=contract(PKG,(PKG[1],),functions=True,private=True)

    def reason(self,text):
        self.assertIn(ADVISORY,text)
        self.assertIn("unavailable",text)
        self.assertIn("independently qualified patched runtime",text)

    def test_exact_pin_and_unqualified_profile_fail_closed(self):
        self.assertEqual(worker.ASSETS[0][2],"cb4a48bae3de3c0ca99a67e05debbe4bfe48bea7f25ac71ee42fb3fd681ef93c")
        msg=worker.execution_hold_reason()
        self.reason(msg);self.assertIn("blocked Wasmtime 51.0.0",msg)
        self.assertEqual(host.execution_hold_reason(),msg)
        for altered in ((),(("different-patched-wheel",1,"a"*64,"wheel"),),None,("malformed",)):
            with self.subTest(altered=altered),patch.object(worker,"ASSETS",altered):
                self.reason(worker.execution_hold_reason())
                self.assertIn("profile held",host.execution_hold_reason())
                with patch.object(host.subprocess,"Popen") as pop:
                    with self.assertRaisesRegex(RunUnavailable,ADVISORY):
                        host.require_execution_available()
                    pop.assert_not_called()
        self.assertEqual(worker.execution_hold_reason(),msg)

    def test_all_parent_contexts_refuse_before_temp_socket_or_popen(self):
        for cls,args in ((host.PythonWasiRunner,()),(function_wasi.PythonFunctionRunner,(self.function,)),
                         (package_wasi.PythonPackageRunner,(self.package,))):
            runner=cls(self.missing,*args)
            with self.subTest(cls=cls.__name__),patch.object(host.tempfile,"TemporaryDirectory") as tmp, \
                    patch.object(host.socket,"socketpair") as sock,patch.object(host.subprocess,"Popen") as pop:
                with self.assertRaisesRegex(RunUnavailable,ADVISORY):
                    with runner:
                        self.fail("held runner entered")
                tmp.assert_not_called();sock.assert_not_called();pop.assert_not_called()
                self.assertIsNone(runner.environment);self.assertIsNone(runner._p)
                self.assertIsNone(runner._sock);self.assertIsNone(runner._tmp)
        self.assertEqual(list(self.missing.iterdir()),[])

    def test_worker_serve_never_installs_imports_or_preflights(self):
        peer=Mock()
        with patch.object(worker.sys,"argv",["worker",str(self.missing),str(self.root/"dest"),"7"]), \
                patch.object(worker.socket,"socket",return_value=peer),patch.object(worker,"reply") as reply, \
                patch.object(worker.resource,"setrlimit") as rlimit,patch.object(worker,"install") as install, \
                patch.object(worker,"engine_setup") as setup,patch.object(worker,"observe") as observe:
            function_case,canary=Mock(),Mock()
            worker.serve(function_case=function_case,function_canary=canary)
            for m in (rlimit,install,setup,observe,function_case,canary):
                m.assert_not_called()
            self.assertEqual(reply.call_args.args,(peer,{"ready":False,"reason":worker.execution_hold_reason()}))
            reply.assert_called_once()

    def test_private_helpers_refuse_before_io_import_or_instance(self):
        src=self.missing;dest=self.root/"dest"
        before=list(sys.path)
        with patch.object(worker.os,"open") as opened:
            with self.assertRaisesRegex(worker.Unsupported,ADVISORY):
                worker.install(src,dest)
            opened.assert_not_called()
        with patch("builtins.__import__",side_effect=AssertionError("no native import")) as imp:
            with self.assertRaisesRegex(worker.Unsupported,ADVISORY):
                worker.engine_setup(dest)
            imp.assert_not_called()
        with patch.object(worker.tempfile,"TemporaryDirectory") as tmp:
            with self.assertRaisesRegex(worker.Unsupported,ADVISORY):
                worker.observe(None,dest,"not_executed.py",b"",[],b"")
            tmp.assert_not_called()
        self.assertEqual(sys.path,before)
        self.assertFalse(dest.exists())

    def test_all_actual_private_worker_entrypoints_refuse_empty_archive_dir(self):
        # Run only the trusted private host scripts. No runtime artifacts exist,
        # no source/job is submitted, and no guest/model can be started here.
        for script in (host.WORKER,function_wasi.PythonFunctionRunner._worker,package_wasi.PythonPackageRunner._worker):
            with self.subTest(worker=script.name):
                dest=self.root/script.stem;dest.mkdir()
                parent,child=socket.socketpair()
                try:
                    with subprocess.Popen([sys.executable,"-IBS",str(script.resolve()),str(self.missing),str(dest),str(child.fileno())],
                            cwd="/",env={},pass_fds=(child.fileno(),),stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
                        child.close()
                        received=host._packet(parent,time.monotonic()+5)
                        self.assertEqual(received,{"ready":False,"reason":worker.execution_hold_reason()})
                        out,err=proc.communicate(timeout=5)
                        self.assertEqual((proc.returncode,out,err),(0,b"",b""))
                finally:
                    parent.close();child.close()
                self.assertEqual(list(dest.iterdir()),[])

    def test_pure_fingerprints_are_not_runtime_startup(self):
        with patch.object(host.subprocess,"Popen") as pop,patch.object(worker,"install") as install:
            e=acceptance.expected_environment()
            self.assertRegex(e,r"^python-wasi:sha256:[a-f0-9]{64}$")
            self.assertEqual(acceptance.expected_environment(),e)
            got=package_acceptance.expected_environments(self.package,self.private)
            self.assertEqual(got,package_acceptance.expected_environments(self.package,self.private))
            self.assertEqual(len({e,got.common,got.public,got.private}),4)
            pop.assert_not_called();install.assert_not_called()
        self.reason(host.execution_hold_reason())

    def files(self,case,label):
        root=self.root/label;root.mkdir()
        repo=root/"repo";repo.mkdir()
        for p in case.read_paths:
            f=repo/p;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(b"" if p.endswith("__init__.py") else SRC);f.chmod(MODE)
        c=root/"contract.json";c.write_text(case.canonical_json())
        base=w.capture(repo,case.read_paths,case.edit_paths)
        path=case.edit_paths[0]
        candidate=w.edit_exact(base,path,base.files[path].digest,SRC,SRC.replace(b"return 1",b"return 2"))
        diff=root/"candidate.diff";diff.write_text(w.patch(base,candidate))
        return root,repo,c,base,diff

    def invoke(self,args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc=cli.main(args)
        return rc,json.loads(out.getvalue())

    @unittest.skipUnless(w.capture_capability().available,"requires local fixture capture only")
    def test_requested_native_cli_routes_refuse_before_acceptance_model_and_outputs(self):
        for label,case,flag in (("direct",self.direct,[]),("function",self.function,["--call-functions"]),
                                ("package",self.package,["--call-package"])):
            root,repo,c,base,diff=self.files(case,label)
            target=root/"must-not-create"
            common=["--repo",str(repo),"--contract",str(c),"--out",str(target),"--python-wasi",str(self.missing),*flag]
            routes=[["frame"],["capture"],["run","--endpoint","http://127.0.0.1:1","--model","never"],
                    ["check","--patch",str(diff)],["check","--patch",str(diff),"--repair-frame"]]
            if label!="function":
                routes+=[["run","--acceptance",str(root/"private-not-read"),"0"*64,
                          "--endpoint","http://127.0.0.1:1","--model","never"],
                         ["check","--patch",str(diff),"--acceptance",str(root/"private-not-read"),"0"*64]]
            for route in routes:
                with self.subTest(label=label,route=route), \
                        patch.object(host.subprocess,"Popen") as pop,patch.object(cli,"LocalAdapter") as model, \
                        patch.object(acceptance,"admit") as admit,patch.object(package_acceptance,"admit") as pkg_admit:
                    rc,result=self.invoke([route[0],*common,*route[1:]])
                    self.assertEqual((rc,result["status"],result["original_written"]),(3,"unverified",False))
                    self.reason(result["reason"])
                    self.assertFalse(set(result)&{"messages","patch","patch_sha256","verification","candidate","diagnostic_patch","execution","acceptance"})
                    for m in (pop,model,admit,pkg_admit):m.assert_not_called()
                    self.assertFalse(target.exists())
                    self.assertEqual(w.capture(repo,case.read_paths,case.edit_paths),base)

    @unittest.skipUnless(w.capture_capability().available,"requires local fixture capture only")
    def test_programmatic_package_gate_held_before_private_or_public_phase(self):
        root,repo,c,base,_=self.files(self.package,"pkg-gate")
        private=root/"private.json";private.write_text(self.private.canonical_json())
        pin=package_acceptance.admission_digest(base,self.package,self.private)
        self.assertRegex(pin,r"^[a-f0-9]{64}$")
        approval=package_acceptance.admit(private,pin,base,self.package)
        gate=package_acceptance.Gate(approval,base,self.package,self.missing,time.monotonic()+150,lambda:True)
        action=Mock()
        with patch.object(gate,"_opened") as opened,patch.object(host.subprocess,"Popen") as pop:
            result=gate.execute(action)
            self.assertEqual(result["status"],"unverified")
            self.assertIs(result["current_verified_result"],False)
            self.reason(result["reason"])
            self.assertEqual(result["acceptance"]["execution"]["attempts"],0)
            self.assertEqual(result["acceptance"]["execution"]["observations"],0)
            self.assertEqual(result["acceptance"]["runner_contexts_started"],0)
            opened.assert_not_called();pop.assert_not_called();action.assert_not_called()
        self.assertEqual(w.capture(repo,self.package.read_paths,self.package.edit_paths),base)

    @unittest.skipUnless(w.capture_capability().available,"requires local fixture capture only")
    def test_static_diagnostics_remain_available_without_native_profile(self):
        root,repo,c,base,diff=self.files(self.direct,"static")
        opts=["--repo",str(repo),"--contract",str(c)]
        with patch.object(host,"require_execution_available",side_effect=AssertionError("static must not touch native gate")), \
                patch.object(host.subprocess,"Popen") as pop,patch.object(cli,"LocalAdapter") as model:
            rc,frame=self.invoke(["frame",*opts,"--all"])
            self.assertEqual((rc,frame["status"],frame["reason"]),(0,"unverified","diagnostic_frame"))
            action=root/"action.json"
            action.write_text(json.dumps({"action":"propose","edits":[{"span":frame["shown"][0],"old":"return 1","new":"return 2"}]}))
            rc,proposal=self.invoke(["propose",*opts,"--all","--action",str(action),"--base-digest",frame["base"],"--contract-digest",frame["contract"]])
            self.assertEqual((rc,proposal["status"],proposal["observed_checks"]),(0,"unverified",0))
            self.assertEqual(w.apply_patch(base,proposal["diagnostic_patch"]),w.apply_patch(base,diff.read_text()))
            rc,inspection=self.invoke(["inspect",*opts,"--patch",str(diff)])
            self.assertEqual((rc,inspection["reason"]),(0,"patch_applies_in_memory_only"))
            rc,checked=self.invoke(["check",*opts,"--patch",str(diff)])
            self.assertEqual(rc,3);self.assertEqual(checked["status"],"unverified")
            self.assertNotIn(ADVISORY,checked["reason"]);self.assertNotIn("patch",checked)
            pop.assert_not_called();model.assert_not_called()
        self.assertEqual(w.capture(repo,self.direct.read_paths,self.direct.edit_paths),base)
