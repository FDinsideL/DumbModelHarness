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
