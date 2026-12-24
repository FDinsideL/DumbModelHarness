"""Exercise the actual python -m harness boundary with disposable dirty inputs."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples" / "csvjson"
PATCHES = ROOT / "bench" / "smoke" / "patches"


def identity(path):
    return {p.relative_to(path).as_posix(): (p.stat().st_mode, hashlib.sha256(p.read_bytes()).hexdigest())
            for p in path.rglob("*") if p.is_file()}


from harness import workspace


@unittest.skipUnless(workspace.capture_capability().available, "Linux native secure-capture CLI tests")
class CriticCliTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.home = Path(self.t.name)
        self.work = self.home / "work"
        shutil.copytree(EX / "project", self.work)
        (self.work / "rough-notes.txt").write_bytes(b"untracked personal draft\n")
        target = self.work / "csvjson.py"
        target.write_bytes(target.read_bytes() + b"\n# uncommitted operator draft\n")
        self.start = identity(self.work)

    def invoke(self, cmd, label=None, *args):
        opts = [] if cmd=="doctor" else ["--repo",str(self.work),"--contract",str(EX/"contract.json")]
        if label is not None:
            opts.extend(["--patch",str(PATCHES/(label+".diff"))])
        res = subprocess.run([sys.executable,"-B","-m","harness",cmd,*opts,*args],
                             cwd=self.home, capture_output=True, timeout=8,
                             env={"PYTHONPATH":str(ROOT/"src"),"PATH":os.defpath,
                                  "PYTHONDONTWRITEBYTECODE":"1","LC_ALL":"C.UTF-8"})
        self.assertFalse(res.stderr, res.stderr)
        return res.returncode, json.loads(res.stdout)

    def tearDown(self):
        self.assertEqual(self.start, identity(self.work))

    def test_static_good_and_bad_are_not_execution(self):
        for label in ["reference","wrong-key-order","overfit","broken-csv-quoting","utf8-regression","noop"]:
            with self.subTest(label=label):
                rc,obj=self.invoke("inspect",label)
                self.assertEqual(rc,0,obj)
                self.assertEqual(obj["status"],"unverified")
                self.assertFalse(obj["original_written"])
                self.assertEqual(obj["observed_checks"],0)
                self.assertEqual(obj["changed_paths"],[] if label=="noop" else ["csvjson.py"])

    def test_out_of_scope_and_output_in_source(self):
        rc,obj=self.invoke("inspect","out-of-scope")
        self.assertNotEqual(rc,0,obj)
        self.assertFalse(obj["original_written"])
        out=self.work/"reports"
        rc,obj=self.invoke("inspect","reference","--out",str(out))
        self.assertNotEqual(rc,0,obj)
        self.assertFalse(out.exists())

    def test_receipt_changes_when_dirty_source_changes(self):
        rc,first=self.invoke("inspect","reference")
        self.assertEqual(rc,0,first)
        p=self.work/"csvjson.py"
        prior=p.read_bytes()
        try:
            p.write_bytes(prior+b"# another edit\n")
            rc,second=self.invoke("inspect","reference")
            self.assertEqual(rc,0,second)
            self.assertNotEqual(first["base"],second["base"])
            self.assertNotEqual(first["candidate"],second["candidate"])
            self.assertEqual(first["patch_sha256"],second["patch_sha256"])
        finally:
            p.write_bytes(prior)

    def test_no_execution_without_backend_and_no_published_patch(self):
        rc,doctor=self.invoke("doctor")
        if doctor["project_execution"]:
            self.skipTest("fail-closed configuration test; separate isolated-backend acceptance is required")
        self.assertEqual(rc,3,doctor)
        out=self.home/"report"
        rc,checked=self.invoke("check","reference","--out",str(out))
        self.assertEqual(rc,3,checked)
        self.assertEqual(checked["verification"]["verdict"],"UNKNOWN")
        self.assertEqual(set(r["id"] for r in checked["verification"]["cases"]),{"columns","plain","quoted"})
        self.assertTrue(all(r["verdict"]=="UNKNOWN" for r in checked["verification"]["cases"]))
        self.assertNotIn("patch",checked)
        self.assertFalse((out/"patch.diff").exists())
        self.assertEqual(json.loads((out/"report.json").read_text()),checked)
        rc,ran=self.invoke("run")
        self.assertEqual(rc,3,ran)
        self.assertNotIn("patch",ran)

    def test_same_native_and_portable_bytes_not_same_provenance(self):
        # The user assembles the static bundle; it is not an attested live snapshot.
        p=self.work/"csvjson.py"
        payload={"schema":1,"contract":json.loads((EX/"contract.json").read_bytes()),
                 "files":{"csvjson.py":{"base64":base64.b64encode(p.read_bytes()).decode("ascii"),
                                        "mode":stat.S_IMODE(p.stat().st_mode)}}}
        def portable_inspect():
            inp=json.dumps(payload,ensure_ascii=True).encode("ascii")
            proc=subprocess.run([sys.executable,"-B","-m","harness","portable","inspect"],
                                input=inp,capture_output=True,cwd=self.home,timeout=8,
                                env={"PYTHONPATH":str(ROOT/"src"),"PATH":os.defpath,
                                     "PYTHONIOENCODING":"ascii","PYTHONDONTWRITEBYTECODE":"1"})
            self.assertEqual(proc.returncode,0,proc.stderr)
            return json.loads(proc.stdout.decode("ascii"))
        rc,native=self.invoke("inspect","reference")
        self.assertEqual(rc,0,native)
        payload["patch"]=(PATCHES/"reference.diff").read_bytes().decode("utf-8")
        static=portable_inspect()
        for key in ("base","contract","candidate","patch_sha256","changed_paths","observed_checks"):
            self.assertEqual(static[key],native[key],key)
        self.assertEqual(static["observed_checks"],0)
        self.assertEqual(static["source_origin"],"caller_supplied_bytes")
        self.assertFalse(static["host_tree_attested"])
        self.assertFalse(static["project_execution"])
        payload["files"]["csvjson.py"]["base64"]=base64.b64encode(p.read_bytes()+b"# bundle only\n").decode("ascii")
        distinct=portable_inspect()
        self.assertNotEqual(distinct["base"],native["base"])
        self.assertFalse(distinct["host_tree_attested"])

    def test_approved_frames_and_offline_proposals_have_no_hidden_answers(self):
        rc,frame=self.invoke("frame")
        self.assertEqual(rc,0,frame)
        messages=json.dumps(frame["messages"],ensure_ascii=False)
        self.assertIn("csvjson.py",messages)
        self.assertNotIn("rough-notes.txt",messages)
        self.assertNotIn("untracked personal draft",messages)
        for case in json.loads((ROOT/"bench/smoke/cases.json").read_text()):
            self.assertNotIn(case["id"],messages)
        text=(self.work/"csvjson.py").read_text()
        proposal=self.home/"proposal.json"
        proposal.write_text(json.dumps({"action":"propose","edits":[
            {"span":frame["shown"][0],"replacement":text.replace("uncommitted operator draft","reworded harmless comment")}]}))
        out=self.home/"diagnostic"
        opts=("--action",str(proposal),"--base-digest",frame["base"],
              "--contract-digest",frame["contract"])
        rc,result=self.invoke("propose",None,"--legacy-spans",*opts,"--out",str(out))
        self.assertEqual(rc,0,result)
        self.assertEqual(result["status"],"unverified")
        self.assertEqual(result["observed_checks"],0)
        self.assertNotIn("patch",result)
        self.assertFalse((out/"patch.diff").exists())
        self.assertTrue((out/"diagnostic-unverified.diff").is_file())
        self.assertEqual(hashlib.sha256((out/"diagnostic-unverified.diff").read_bytes()).hexdigest(),
                         result["diagnostic_patch_sha256"])
        rc,obj=self.invoke("propose",None,"--legacy-spans",*opts,"--out",str(out))
        self.assertNotEqual(rc,0,obj)  # may not overwrite earlier results
        p=self.work/"csvjson.py"; original=p.read_bytes()
        try:
            p.write_bytes(original+b"# another owner revision\n")
            rc,obj=self.invoke("propose",None,"--legacy-spans",*opts)
            self.assertNotEqual(rc,0,obj)
            self.assertNotIn("diagnostic_patch",obj)
            self.assertNotIn("patch",obj)
        finally:
            p.write_bytes(original)
