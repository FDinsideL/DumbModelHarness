"""V2 portable policy CLI contract. Uses local stdlib and trusted fixtures only."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from harness import portable

ROOT=Path(__file__).resolve().parents[1]
def packed(x):return json.dumps(x,ensure_ascii=True).encode("ascii")
def base(fmt="json"):
    if fmt=="toml":
        path="prefs.toml";raw=b"# preserve!\n[prefs]\nactive = false # old\n"; shape="boolean"
    else:
        path="prefs.json";raw=b'{ "prefs": { "active": false }, "note": "preserve" }\n'; shape="boolean"
    return {"schema":2,"files":{path:{"base64":base64.b64encode(raw).decode(),"mode":420}},
            "contract":{"version":1,"intent":"Switch active on without other edits.","scope":{"read_paths":[path],"edit_paths":[path]},
                        "sources":[{"id":"req","origin":"owner","text":"Switch active on without other edits."}],"cases":[]},
            "policy":{"version":1,"files":{path:fmt},"shapes":{"flag":shape},
                      "rules":[{"file":path,"path":["prefs","active"],"op":"replace","shape":"flag"}]}}
def run(kind,b):return portable.request(kind,packed(b))
def action(value):return {"action":"propose","edits":[{"id":"r1","value":value}]}
def bound(b):
    f=run("frame",b)
    return {**b,"base_digest":f["base"],"contract_digest":f["contract"],"policy_digest":f["policy_digest"]}

class StructuredPolicyTests(unittest.TestCase):
    def test_true_is_not_one(self):
        b=bound(base())
        for v in (1,None,{},[],"true",False):
            with self.subTest(value=v), self.assertRaises(ValueError):run("propose",{**b,"action":action(v)})
    def test_shape_metadata_closed_explicit_allowed(self):
        b=base();rule=b["policy"]["rules"][0];rule.update(path=["prefs","extra"],op="add")
        shape={"object":{"type":{"const":"boolean"}}};b["policy"]["shapes"]["flag"]=shape
        d=bound(b)
        for v in ({"type":"boolean","description":"invented"},{"type":"number"},{},True):
            with self.subTest(value=v),self.assertRaises(ValueError):run("propose",{**d,"action":action(v)})
        run("propose",{**d,"action":action({"type":"boolean"})})
        shape["object"]["description"]={"const":"Owner-approved text"}
        d=bound(b)
        run("propose",{**d,"action":action({"type":"boolean","description":"Owner-approved text"})})
        with self.assertRaises(ValueError):run("propose",{**d,"action":action({"type":"boolean","description":"Other text"})})
    def test_guards_and_v1_do_not_mix(self):
        b=bound(base())
        for k in ("base_digest","contract_digest","policy_digest"):
            wrong={**b,k:"0"*64,"action":action(True)}
            with self.subTest(k=k),self.assertRaises(ValueError):run("propose",wrong)
        with self.assertRaises(ValueError):run("frame",{**base(),"schema":1})
        bad=base();bad["policy"]["files"]={"other.json":"json"}
        with self.assertRaises(ValueError):run("frame",bad)
        for mistake in ({"action":"propose","edits":[]},{"action":"propose","edits":[{"id":"r2","value":True}]},
                        {"action":"propose","edits":[{"id":"r1","value":True,"policy":"mine"}]}):
            with self.assertRaises(ValueError):run("propose",{**b,"action":mistake})
    def test_overlap_and_closed_policy(self):
        b=base();r=b["policy"]["rules"][0]
        for op,pt in (("add",["prefs","active"]),("replace",["prefs","no"]),("add",["prefs","active","a"])):
            with self.subTest(path=pt),self.assertRaises(ValueError):run("frame",{**b,"policy":{**b["policy"],"rules":[r,{**r,"op":op,"path":pt}]}})
        with self.assertRaises(ValueError):run("frame",{**b,"policy":{**b["policy"],"optional_fields":True}})
    def test_cannot_replace_existing_subtree_or_scalar_with_object(self):
        b=base();r=b["policy"]["rules"][0]
        for raw,pt,shape in ((b'{"prefs":{}}',["prefs"],"string"),(b'{"prefs":[]}',["prefs"],"integer"),
                            (b'{"prefs":false}',["prefs"],{"object":{"new":"boolean"}})):
            b["files"]["prefs.json"]["base64"]=base64.b64encode(raw).decode()
            r["path"]=pt;b["policy"]["shapes"]["flag"]=shape
            with self.subTest(path=pt,shape=shape), self.assertRaises(ValueError):run("frame",b)
    def test_exact_byte_scope_and_reverse(self):
        b=bound(base())
        r=run("propose",{**b,"action":action(True),"include_rollback":True})
        rc=r["policy_receipt"]
        self.assertEqual(r["status"],"unverified");self.assertEqual(r["observed_checks"],0)
        self.assertTrue(rc["rollback_replay_verified"]);self.assertEqual(rc["rollback_base"],b["base_digest"])
        self.assertEqual(rc["rollback_sha256"],hashlib.sha256(r["rollback_patch"].encode()).hexdigest())
        self.assertEqual(run("inspect",{**b,"patch":r["diagnostic_patch"]})["policy_receipt"],rc)
        patch=r["diagnostic_patch"].replace('true }, "note": "preserve"','true }, "note": "rewritten"')
        self.assertNotEqual(patch,r["diagnostic_patch"])
        with self.assertRaises(ValueError):run("inspect",{**b,"patch":patch})
        with self.assertRaises(ValueError):run("inspect",{**b,"patch":r["diagnostic_patch"].replace("true }","true  }")})
    def test_infeasible_toml_contract_refused_before_model_frame(self):
        b=base("toml");b["files"]["prefs.toml"]["base64"]=base64.b64encode(b"[a.b]\nx=1\n").decode()
        r=b["policy"]["rules"][0];r.update(op="add")
        for pt,shape in ((["a","new"],"boolean"),(["a","b","x#"],"string"),(["a","b","new"],"null"),
                         (["a","b","new"],{"object":{"nested":"integer"}})):
            r["path"]=pt;b["policy"]["shapes"]["flag"]=shape
            with self.subTest(path=pt,shape=shape),self.assertRaises(ValueError):run("frame",b)
    def test_real_cli_json_and_toml(self):
        def cli(kind,b):
            p=subprocess.run([sys.executable,"-B","-m","harness","portable",kind],input=packed(b),
                             env={**os.environ,"PYTHONPATH":"src"},cwd=ROOT,capture_output=True,timeout=8)
            self.assertEqual(p.returncode,0,p.stdout+p.stderr);return json.loads(p.stdout)
        for fmt in ("json","toml"):
            b=base(fmt);f=cli("frame",b)
            b.update(base_digest=f["base"],contract_digest=f["contract"],policy_digest=f["policy_digest"])
            r=cli("propose",{**b,"action":action(True)})
            i=cli("inspect",{**b,"patch":r["diagnostic_patch"]})
            self.assertEqual(i["policy_receipt"]["status"],"within_policy")
            self.assertFalse(i["project_execution"]);self.assertFalse(i["original_written"])
