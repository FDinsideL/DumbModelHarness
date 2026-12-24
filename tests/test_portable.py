import base64
import json
from pathlib import Path
import os
from unittest.mock import patch
import subprocess
import sys
import unittest
from harness import portable

ROOT=Path(__file__).resolve().parents[1]
def encoded(d): return json.dumps(d,ensure_ascii=True).encode("ascii")

class PortableTests(unittest.TestCase):
    def setUp(self):
        case=ROOT/"examples/csvjson"
        self.data={"schema":1,"contract":json.loads((case/"contract.json").read_text()),
                   "files":{"csvjson.py":{"mode":420,"base64":base64.b64encode((case/"project/csvjson.py").read_bytes()).decode()}}}
    def test_no_os_io_and_exact_roundtrip(self):
        with patch("os.open",side_effect=AssertionError("portable mode attempted a file open")):
            f=portable.request("frame",encoded(self.data))
        self.assertEqual(f["source_origin"],"caller_supplied_bytes")
        self.assertFalse(f["host_tree_attested"])
        action={"action":"propose","edits":[{"span":"v0:s1","replacement":"# 한글\r\n"}]}
        r=portable.request("propose",encoded({**self.data,"action":action,"base_digest":f["base"],"contract_digest":f["contract"]}))
        self.assertEqual(r["status"],"unverified")
        self.assertIn("\r\n",r["diagnostic_patch"])
        inspected=portable.request("inspect",encoded({**self.data,"patch":r["diagnostic_patch"]}))
        self.assertEqual(inspected["candidate"],r["candidate"])
        self.assertEqual(inspected["observed_checks"],0)

        # Optional legacy inspect pins are revision assertions, not fields to
        # ignore. Use an exact patch that remains valid after unrelated drift.
        from harness.contract import Contract, OpenItem
        contract=Contract.from_request("Set the selected neutral rate to 2.",
                                       read_paths=["prefs.txt","guide.txt"],edit_paths=["prefs.txt"])
        def entry(raw,mode):
            return {"base64":base64.b64encode(raw).decode(),"mode":mode}
        bundle={"schema":1,"contract":json.loads(contract.canonical_json()),
                "files":{"prefs.txt":entry(b"rate = 1\n",0o640),"guide.txt":entry(b"owner note\n",0o444)},
                "patch":"--- a/prefs.txt\n+++ b/prefs.txt\n@@ -1 +1 @@\n-rate = 1\n+rate = 2\n"}
        result=portable.request("inspect",encoded(bundle))
        self.assertEqual((result["status"],result["observed_checks"],result["changed_paths"],result["original_written"]),
                         ("unverified",0,["prefs.txt"],False))
        pins={"base_digest":result["base"],"contract_digest":result["contract"]}
        for selected in ({"base_digest":pins["base_digest"]},{"contract_digest":pins["contract_digest"]},pins):
            self.assertEqual(encoded(portable.request("inspect",encoded({**bundle,**selected}))),encoded(result))
        # A stale/malformed supplied pin must be rejected before the replay
        # function is reached, even with the other correct pin or none at all.
        def reject_pin(data,field):
            with patch("harness.portable.workspace.apply_patch",side_effect=AssertionError("stale inspect replay")) as replay:
                with self.assertRaisesRegex(ValueError,field):
                    portable.request("inspect",encoded(data))
                replay.assert_not_called()
        for field in pins:
            for bad in (None,True,42,[],{},"","0"*64,"G"*64):
                for other_present in (False,True):
                    with self.subTest(field=field,bad=bad,other_present=other_present):
                        supplied=pins if other_present else {}
                        reject_pin({**bundle,**supplied,field:bad},field)
        drifted={**bundle,"files":{**bundle["files"],"guide.txt":entry(b"new owner note\n",0o444)}}
        fresh=portable.request("inspect",encoded(drifted))
        self.assertNotEqual(fresh["base"],result["base"])
        self.assertEqual(fresh["contract"],result["contract"])
        self.assertEqual(portable.request("inspect",encoded({**drifted,"contract_digest":pins["contract_digest"]})),fresh)
        with self.subTest(revision="base"):
            reject_pin({**drifted,**pins},"base_digest")
        # A pending decision can still be inspected, with its own exact pin.
        pending=contract.revise(open_items=(OpenItem("decision","What is the desired format?",("request",)),))
        revised={**bundle,"contract":json.loads(pending.canonical_json())}
        fresh=portable.request("inspect",encoded(revised))
        self.assertEqual(fresh["base"],result["base"])
        self.assertNotEqual(fresh["contract"],result["contract"])
        self.assertEqual(fresh["status"],"unverified")
        self.assertEqual(portable.request("inspect",encoded({**revised,"base_digest":pins["base_digest"]})),fresh)
        self.assertEqual(portable.request("inspect",encoded({**revised,"base_digest":pins["base_digest"],"contract_digest":fresh["contract"]})),fresh)
        with self.subTest(revision="contract"):
            reject_pin({**revised,**pins},"contract_digest")
        with self.assertRaises(ValueError):
            portable.request("inspect",encoded({**bundle,**pins,"patch":"--- a/guide.txt\n+++ b/guide.txt\n@@ -1 +1 @@\n-owner note\n+changed\n"}))
        # v1 frame still ignores optional pins; v1 propose still requires both.
        self.assertEqual(portable.request("frame",encoded({**self.data,"base_digest":None,"contract_digest":"stale"})),f)
        with self.assertRaises(ValueError):
            portable.request("propose",encoded({**self.data,"action":action,"base_digest":f["base"]}))
    def test_reject_path_outside_or_invalid_bytes(self):
        from copy import deepcopy
        for what in ("scope","encoding","mode"):
            d=deepcopy(self.data)
            if what=="scope": d["files"]["../extra"]={"mode":420,"base64":""}
            elif what=="encoding": d["files"]["csvjson.py"]["base64"]="***"
            else: d["files"]["csvjson.py"]["mode"]=True
            with self.subTest(what=what),self.assertRaises(ValueError):
                portable.request("frame",encoded(d))
    def test_duplicate_and_excessive_input(self):
        for buf in (b'{"schema":1,"schema":1}',b'['*2000+b']'*2000,b' '*((4<<20)+1)):
            with self.assertRaises(ValueError): portable.request("frame",buf)
    def test_real_entrypoint_ascii_wire(self):
        proc=subprocess.run([sys.executable,"-B","-m","harness","portable","frame"],
                            input=encoded(self.data),capture_output=True,cwd=ROOT,
                            env={**os.environ,"PYTHONPATH":"src"},check=True)
        self.assertEqual(json.loads(proc.stdout.decode("ascii"))["source_origin"],"caller_supplied_bytes")

class UnsupportedHostTests(unittest.TestCase):
    def test_live_mode_refuses_without_touching_input(self):
        from harness import cli, workspace
        import io
        from contextlib import redirect_stdout
        cap=workspace.CaptureCapability(False,"test: missing live capture")
        with patch.object(workspace,"capture_capability",return_value=cap), \
             patch.object(cli,"load_contract",side_effect=AssertionError("should not open manifest")), \
             patch.object(workspace,"capture",side_effect=AssertionError("should not open input")), \
             redirect_stdout(io.StringIO()) as output:
            rc=cli.main(["run","--repo","nonexistent","--contract","not-opened"])
        self.assertEqual(rc,3)
        self.assertEqual(json.loads(output.getvalue())["status"],"unverified")

    def _assert_native_identity_unavailable(self, calculate):
        import builtins
        from harness import acceptance, python_wasi as host
        real_import = builtins.__import__

        def reject_worker(name, globals=None, locals=None, fromlist=(), level=0):
            if (name == "resource" or name.endswith("_python_wasi_worker")
                    or "_python_wasi_worker" in (fromlist or ())):
                raise AssertionError("unsupported host attempted native worker import")
            return real_import(name, globals, locals, fromlist, level)

        for system in ("darwin", "win32"):
            with self.subTest(system=system), patch.object(sys, "platform", system), \
                    patch.object(builtins, "__import__", side_effect=reject_worker), \
                    patch.object(host.subprocess, "Popen", side_effect=AssertionError("unexpected startup")), \
                    patch.object(host.PythonWasiRunner, "__enter__", side_effect=AssertionError("unexpected runner")):
                with self.assertRaisesRegex(acceptance.AdmissionError, "requires Linux.*held"):
                    calculate()

    def test_direct_identity_refuses_unsupported_platform_before_worker_import(self):
        from harness import acceptance
        self._assert_native_identity_unavailable(acceptance.expected_environment)

    def test_package_identity_refuses_unsupported_platform_before_worker_import(self):
        from harness import package_acceptance
        from harness.contract import Contract
        public = Contract.from_dict(json.loads((ROOT / "examples/package_labels/contract.json").read_bytes()))
        self._assert_native_identity_unavailable(
            lambda: package_acceptance.expected_environments(public, public))
