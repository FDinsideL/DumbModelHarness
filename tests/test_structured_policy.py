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
from unittest import mock
from harness import portable, structured_render as codec, workspace as ws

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

def toml_add(raw=b"", path=("active",)):
    b=base("toml")
    b["files"]["prefs.toml"]={"base64":base64.b64encode(raw).decode(),"mode":0o640}
    b["policy"]["rules"][0].update(path=list(path),op="add")
    return b

def snapshot(bundle):
    return ws.Snapshot({p:ws.FileEntry(base64.b64decode(r["base64"]),r["mode"])
                        for p,r in bundle["files"].items()},
                       frozenset(bundle["contract"]["scope"]["edit_paths"]))

class StructuredPolicyTests(unittest.TestCase):
    def assert_toml_replay(self, bundle, edits, output):
        initial=snapshot(bundle)
        expected=ws.Snapshot({**initial.files,"prefs.toml":ws.FileEntry(output,initial.files["prefs.toml"].mode)},
                             initial.editable)
        b=bound(bundle)
        r=run("propose",{**b,"action":{"action":"propose","edits":edits},"include_rollback":True})
        receipt=r["policy_receipt"]
        self.assertEqual((r["status"],receipt["status"],r["observed_checks"]),("unverified","within_policy",0))
        self.assertFalse(r["project_execution"]);self.assertFalse(r["original_written"])
        self.assertFalse(r["host_tree_attested"])
        self.assertEqual(r["candidate"],expected.digest)
        self.assertEqual(r["diagnostic_patch"],ws.patch(initial,expected))
        self.assertEqual(r["rollback_patch"],ws.patch(expected,initial))
        self.assertEqual(ws.apply_patch(initial,r["diagnostic_patch"]),expected)
        self.assertEqual(ws.apply_patch(expected,r["rollback_patch"]),initial)
        self.assertTrue(receipt["rollback_replay_verified"]);self.assertEqual(receipt["rollback_base"],initial.digest)
        self.assertEqual(receipt["forward_sha256"],hashlib.sha256(r["diagnostic_patch"].encode()).hexdigest())
        self.assertEqual(receipt["rollback_sha256"],hashlib.sha256(r["rollback_patch"].encode()).hexdigest())
        self.assertEqual(snapshot(bundle),initial)
        inspected=run("inspect",{**b,"patch":r["diagnostic_patch"],"include_rollback":True})
        self.assertEqual(inspected["policy_receipt"],receipt)
        self.assertEqual(inspected["rollback_patch"],r["rollback_patch"])
        self.assertEqual((inspected["status"],inspected["observed_checks"]),("unverified",0))
        self.assertFalse(inspected["project_execution"]);self.assertFalse(inspected["original_written"])
        return b,initial,expected,r

    def test_true_is_not_one(self):
        b=bound(base())
        for v in (1,None,{},[],"true",False):
            with self.subTest(value=v), self.assertRaises(ValueError):run("propose",{**b,"action":action(v)})
    def test_impossible_singleton_replace_refused_before_frame(self):
        for fmt in ("json","toml"):
            path=f"prefs.{fmt}"
            cases=[(b"false",False),(b"7",7),(br'"s\u0061me"',"same")]
            if fmt=="json":
                cases+=[(b"null",None),(b"-0",0)]
            else:
                cases+=[(b"+7",7)]
            for literal,value in cases:
                for shape in ([{"const":value},"null"] if value is None else [{"const":value}]):
                    with self.subTest(fmt=fmt,literal=literal,shape=shape):
                        b=base(fmt)
                        raw=(b'{ "prefs": { "active": '+literal+b' }, "note": "preserve" }\n'
                             if fmt=="json" else b"# preserve!\n[prefs]\nactive = "+literal+b" # old\n")
                        b["files"][path]["base64"]=base64.b64encode(raw).decode()
                        b["policy"]["shapes"]["flag"]=shape
                        before=copy.deepcopy(b)
                        with self.assertRaisesRegex(ValueError,"r1: singleton replacement would be a no-op"):
                            run("frame",b)
                        self.assertEqual(b,before)
        # The entire policy fails, in either order, even with a valid add.
        b=base();p=b["policy"];p["shapes"]["flag"]={"const":False}
        add={**p["rules"][0],"path":["prefs","extra"],"op":"add"}
        p["rules"].append(add)
        for impossible_id in ("r1","r2"):
            with self.assertRaisesRegex(ValueError,impossible_id+": singleton replacement would be a no-op"):
                run("frame",b)
            p["rules"].reverse()

    def test_singleton_policy_preserves_types_and_feasible_edits(self):
        for fmt in ("json","toml"):
            path=f"prefs.{fmt}"
            # Python equality alone would reject equal but differently typed
            # values (False/0, True/1, 1.0/1); these are real changes.
            cases=[(b"false",{"const":True},True),(b"false",{"const":0},0),
                   (b"0",{"const":False},False),(b"true",{"const":1},1),
                   (b"1.0",{"const":1},1),(b'"same"',{"const":"new"},"new"),
                   (b"false","boolean",True),(b"1","integer",2)]
            if fmt=="json":
                cases.extend([(b"0","null",None),(b"null",{"const":1},1)])
            for literal,shape,value in cases:
                with self.subTest(fmt=fmt,literal=literal,shape=shape,value=value):
                    b=base(fmt)
                    head,tail=((b'{ "prefs": { "active": ',b' }, "note": "preserve" }\n') if fmt=="json"
                               else (b"# preserve!\n[prefs]\nactive = ",b" # old\n"))
                    b["files"][path]["base64"]=base64.b64encode(head+literal+tail).decode()
                    b["policy"]["shapes"]["flag"]=shape
                    initial=snapshot(b);d=bound(b)
                    r=run("propose",{**d,"action":action(value),"include_rollback":True})
                    candidate=ws.apply_patch(initial,r["diagnostic_patch"])
                    self.assertEqual(candidate.files[path],ws.FileEntry(head+packed(value)+tail,initial.files[path].mode))
                    self.assertEqual(ws.apply_patch(candidate,r["rollback_patch"]),initial)
                    self.assertEqual(snapshot(b),initial)
                    self.assertEqual(r["observed_checks"],0)
                    self.assertEqual(run("inspect",{**d,"patch":r["diagnostic_patch"]})["policy_receipt"],r["policy_receipt"])
        # Singleton adds are not subject to the no-op test, even if another
        # field already has that value. Keep all rules in an atomic batch.
        for fmt,value,shape in (("json",False,{"const":False}),("json",None,"null"),
                                ("json",None,{"const":None}),("toml",False,{"const":False})):
            with self.subTest(fmt=fmt,shape=shape):
                b=base(fmt);path=f"prefs.{fmt}";p=b["policy"]
                p["shapes"].update(flag={"const":True},extra=shape)
                p["rules"].append({**p["rules"][0],"path":["prefs","extra"],"op":"add","shape":"extra"})
                initial=snapshot(b);d=bound(b)
                with self.assertRaisesRegex(ValueError,"exactly one value"):
                    run("propose",{**d,"action":action(True)})
                edits=[{"id":"r2","value":value},{"id":"r1","value":True}]
                r=run("propose",{**d,"action":{"action":"propose","edits":edits},"include_rollback":True})
                candidate=ws.apply_patch(initial,r["diagnostic_patch"])
                expected=(b'{ "prefs": { "active": true, "extra": '+packed(value)+b' }, "note": "preserve" }\n'
                          if fmt=="json" else b"# preserve!\n[prefs]\nactive = true # old\nextra = false\n")
                self.assertEqual(candidate.files[path],ws.FileEntry(expected,initial.files[path].mode))
                self.assertEqual([row["id"] for row in r["policy_receipt"]["changes"]],["r1","r2"])
                self.assertEqual(ws.apply_patch(candidate,r["rollback_patch"]),initial)
                self.assertEqual(snapshot(b),initial)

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
        # Unreferenced shapes remain validated and digest-bound, but do not
        # consume model frame bytes. A feasible Boolean add must still work.
        b=base();p=b["policy"]
        p["rules"][0].update(path=["prefs","extra"],op="add")
        b["contract"]["sources"].append(dict(id="keep",origin="owner",text="Preserve all other bytes."))
        initial=snapshot(b)
        small=run("frame",b)
        p["shapes"]["spare"]={"const":"Z"*70123}
        original=copy.deepcopy(b)
        full=run("frame",b)
        self.assertEqual(full["messages"],small["messages"])
        self.assertEqual(full["base"],small["base"])
        self.assertEqual(full["contract"],small["contract"])
        self.assertNotEqual(full["policy_digest"],small["policy_digest"])
        canonical=json.dumps(p,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()
        self.assertEqual(full["policy_digest"],hashlib.sha256(b"weak-harness-structured-policy-v1\x00"+canonical).hexdigest())
        d={**b,"base_digest":full["base"],"contract_digest":full["contract"],"policy_digest":full["policy_digest"]}
        with self.assertRaisesRegex(ValueError,"stale or missing"):
            run("propose",{**d,"policy_digest":small["policy_digest"],"action":action(True)})
        r=run("propose",{**d,"action":action(True),"include_rollback":True})
        candidate=ws.apply_patch(initial,r["diagnostic_patch"])
        expected=b'{ "prefs": { "active": false, "extra": true }, "note": "preserve" }\n'
        self.assertEqual(candidate.files["prefs.json"],ws.FileEntry(expected,initial.files["prefs.json"].mode))
        self.assertEqual(ws.apply_patch(candidate,r["rollback_patch"]),initial)
        self.assertEqual(r["observed_checks"],0)
        self.assertFalse(r["original_written"]);self.assertFalse(r["project_execution"])
        self.assertEqual(run("inspect",{**d,"patch":r["diagnostic_patch"]})["policy_receipt"],r["policy_receipt"])
        self.assertEqual(b,original)
        needed=copy.deepcopy(b);needed["policy"]["rules"][0]["shape"]="spare"
        with self.assertRaisesRegex(ValueError,"byte limit"):
            run("frame",needed)
        invalid=copy.deepcopy(b);invalid["policy"]["shapes"]["spare"]="invalid-shape"
        with self.assertRaisesRegex(ValueError,"unknown shape"):
            run("frame",invalid)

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
        empty=bound(toml_add())
        for label,proposal,reason in (
                ("unissued rule",{"action":"propose","edits":[{"id":"r9","value":True}]},"all issued rule IDs"),
                ("invalid value",action(1),"value violates closed shape"),
                ("missing rule",{"action":"propose","edits":[]},"exactly one value"),
                ("extra duplicate",{"action":"propose","edits":[{"id":"r1","value":True},{"id":"r1","value":True}]},"exactly one value")):
            with self.subTest(empty_toml=label),self.assertRaisesRegex(ValueError,reason):
                run("propose",{**empty,"action":proposal})
        for key in ("base_digest","contract_digest","policy_digest"):
            with self.subTest(empty_toml="stale "+key),self.assertRaisesRegex(ValueError,"stale or missing"):
                run("propose",{**empty,key:"0"*64,"action":action(True)})
        explicit=toml_add()
        explicit["contract"]["scope"]["edit_regions"]=[dict(path="prefs.toml",start=0,stop=0,
            source_sha256=hashlib.sha256(b"").hexdigest(),mode=0o640,operation="insert",source_id="req")]
        with self.subTest(empty_toml="schema 2 explicit regions stay excluded"),self.assertRaisesRegex(ValueError,"owner byte regions"):
            run("frame",explicit)
        initial=snapshot(toml_add())
        with self.subTest(empty_toml="generic empty anchor stays excluded"),self.assertRaisesRegex(ws.WorkspaceError,"nonempty exact anchor"):
            ws.edit_exact(initial,"prefs.toml",initial.files["prefs.toml"].digest,b"",b"active = true\n")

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
        for label,raw,path,expected in (
                ("first root add",b"",("active",),b"active = true\n"),
                ("comment-only preserves bytes",b"# keep\n",("active",),b"# keep\nactive = true\n"),
                ("existing table preserves header",b"[prefs]\n",("prefs","active"),b"[prefs]\nactive = true\n")):
            with self.subTest(toml_add=label):
                self.assert_toml_replay(toml_add(raw,path),action(True)["edits"],expected)
        with self.subTest(toml_add="two roots lexical order; other paths and modes preserved"):
            b=toml_add()
            b["files"].update({"other.txt":{"base64":base64.b64encode(b"other\n").decode(),"mode":0o600},
                               "read.txt":{"base64":base64.b64encode(b"read\n").decode(),"mode":0o444}})
            b["contract"]["scope"]["read_paths"]+=["other.txt","read.txt"]
            b["contract"]["scope"]["edit_paths"].append("other.txt")
            b["policy"]["shapes"]["number"]="integer"
            b["policy"]["rules"][0].update(path=["zed"],shape="number")
            b["policy"]["rules"].append(dict(file="prefs.toml",path=["alpha"],op="add",shape="flag"))
            edits=[{"id":"r2","value":False},{"id":"r1","value":7}]
            bound_b,initial,expected,r=self.assert_toml_replay(b,edits,b"alpha = false\nzed = 7\n")
            for label,candidate in (
                    ("noncanonical spelling",ws.Snapshot({**expected.files,"prefs.toml":ws.FileEntry(b"alpha  = false\nzed = 7\n",0o640)},expected.editable)),
                    ("unapproved writable file",ws.Snapshot({**expected.files,"other.txt":ws.FileEntry(b"changed\n",0o600)},expected.editable))):
                with self.subTest(inspect=label),self.assertRaisesRegex(ValueError,"outside the deterministic authorized edit"):
                    run("inspect",{**bound_b,"patch":ws.patch(initial,candidate)})
            for label,patch in (
                    ("read-only file",r["diagnostic_patch"]+"--- a/read.txt\n+++ b/read.txt\n@@ -1 +1 @@\n-read\n+rewrite\n"),
                    ("new file",r["diagnostic_patch"]+"--- a/new.txt\n+++ b/new.txt\n@@ -0,0 +1 @@\n+new\n"),
                    ("mode metadata",r["diagnostic_patch"]+"old mode 100640\nnew mode 100600\n")):
                with self.subTest(inspect=label),self.assertRaises(ValueError):
                    run("inspect",{**bound_b,"patch":patch})

        with self.subTest(toml_numeric="untouched sibling and selected radix literal"):
            raw=('# 설정\r\n[prefs]\r\n').encode()+(
                b'quota = 0xCA_FE # old\r\n'
                b'keep = 0xCA_FE # same spelling\r\n'
                b'count = +1_000\r\n'
                b'ratio = 1_2.3_4e-0_2\r\n'
                b'mask = 0b10_01\r\n'
                b'perm = 0o7_5_5\r\n'
                b'active = false # switch\r\n')
            b=base("toml")
            b["files"]["prefs.toml"]={"base64":base64.b64encode(raw).decode(),"mode":0o640}
            changed=raw.replace(b'active = false',b'active = true')
            self.assert_toml_replay(b,action(True)["edits"],changed)
            b["policy"]["shapes"]["number"]="integer"
            b["policy"]["rules"].append(dict(file="prefs.toml",path=["prefs","quota"],op="replace",shape="number"))
            edits=[{"id":"r1","value":True},{"id":"r2","value":42}]
            self.assert_toml_replay(b,edits,changed.replace(b'quota = 0xCA_FE',b'quota = 42'))

        # Pair equal typed numbers with different valid spellings, selected
        # only. Include multibyte preceding text and exact CRLF preservation.
        variants=(
            ("json",b"6.0",b"6e0",6.0,
             '{\r\n  "메모": "보존", "prefs": {"active": '.encode(),
             b', "keep": -0, "mark": false, "label": "123e4"}\r\n}\r\n',b"-0"),
            ("toml",b"2048",b"2_048",2048,
             '# 메모\r\n[prefs]\r\nactive = '.encode(),
             b' # selected\r\nkeep = 0xCA_FE\r\nmark = false\r\nlabel = "123e4"\r\n',b"0xCA_FE"),
        )
        for fmt,canonical,alternate,typed,head,tail,unselected in variants:
            path=f"prefs.{fmt}"
            for literal in (canonical,alternate):
                with self.subTest(fmt=fmt,number_text=literal):
                    b=base(fmt)
                    raw=head+literal+tail
                    b["files"][path]={"base64":base64.b64encode(raw).decode(),"mode":0o640}
                    b["files"]["reference.txt"]={"base64":base64.b64encode(b"READ_ONLY_SENTINEL").decode(),"mode":0o444}
                    b["contract"]["scope"]["read_paths"].append("reference.txt")
                    intent="Convert active to its exact numeric spelling, enable mark, update label, and add extra."
                    b["contract"]["intent"]=b["contract"]["sources"][0]["text"]=intent
                    p=b["policy"];p["shapes"].update(flag="string",toggle="boolean")
                    p["rules"] += [dict(file=path,path=["prefs",key],op=op,shape=shape)
                                   for key,op,shape in (("mark","replace","toggle"),("label","replace","flag"),
                                                         ("extra","add","flag"))]
                    with mock.patch.object(codec,"_parse",wraps=codec._parse) as parsed:
                        f=run("frame",b)
                    self.assertEqual(parsed.call_count,1)
                    last=json.loads(f["messages"][1]["content"].split("\n")[-1])
                    self.assertEqual(last["old_by_id"],{"r1":typed,"r2":False,"r3":"123e4"})
                    self.assertNotIn(unselected.decode(),f["messages"][1]["content"])
                    self.assertNotIn("READ_ONLY_SENTINEL",f["messages"][1]["content"])
                    if literal==canonical:
                        stock=f["messages"]
                        self.assertNotIn("old_number_text_by_id",last)
                        self.assertNotIn("old_number_text_by_id",stock[0]["content"])
                    else:
                        self.assertEqual(last["old_number_text_by_id"],{"r1":literal.decode()})
                        self.assertEqual(f["messages"][1]["content"].rsplit("\n",1)[0],
                                         stock[1]["content"].rsplit("\n",1)[0])
                        self.assertEqual(last["old_by_id"],json.loads(stock[1]["content"].split("\n")[-1])["old_by_id"])
                        self.assertEqual(sum(len(m["content"].encode()) for m in f["messages"])
                                         -sum(len(m["content"].encode()) for m in stock),196+len(literal))
                    # An actual value is still selected by the owner shape; no
                    # presentation field is accepted in an action or receipt.
                    b["policy"]["rules"]=p["rules"][:1]
                    intent="Convert active to its exact numeric spelling as a string; preserve all other bytes."
                    b["contract"]["intent"]=b["contract"]["sources"][0]["text"]=intent
                    initial=snapshot(b);d=bound(b)
                    r=run("propose",{**d,"action":action(literal.decode()),"include_rollback":True})
                    candidate=ws.apply_patch(initial,r["diagnostic_patch"])
                    self.assertEqual(candidate.files[path],ws.FileEntry(head+packed(literal.decode())+tail,0o640))
                    self.assertEqual(candidate.files["reference.txt"],initial.files["reference.txt"])
                    self.assertEqual(ws.apply_patch(candidate,r["rollback_patch"]),initial)
                    self.assertEqual(snapshot(b),initial)
                    receipt=r["policy_receipt"]
                    self.assertEqual(receipt["changes"],[dict(id="r1",file=path,path=["prefs","active"],op="replace")])
                    self.assertNotIn("old_number_text_by_id",receipt)
                    self.assertEqual(run("inspect",{**d,"patch":r["diagnostic_patch"]})["policy_receipt"],receipt)
                    self.assertEqual((r["status"],r["observed_checks"],r["original_written"]),("unverified",0,False))
                    for wrong in (action(typed), {"action":"propose","edits":[{"id":"r1","value":literal.decode(),
                                                                               "old_number_text_by_id":literal.decode()}]}):
                        with self.assertRaises(ValueError):run("propose",{**d,"action":wrong})

        # Do not clip a genuine long spelling or alter the existing frame cap.
        b=base();b["policy"]["shapes"]["flag"]="string"
        raw=b'{"prefs":{"active":1.'+b'0'*66000+b'}}'
        b["files"]["prefs.json"]["base64"]=base64.b64encode(raw).decode()
        with self.assertRaisesRegex(ValueError,"structured frame exceeds input byte limit"):
            run("frame",b)
        # Malformed candidate paths still go through the unchanged normal policy
        # validation, not through a second source grammar or new authority.
        b=base();row=b["policy"]["rules"][0]
        for updates in ({"file":"missing.json"},{"file":[]},{"shape":"missing"},
                        {"path":["prefs",None]},{"path":["prefs","\ud800"]},
                        {"path":["prefs"]*25},{"path":["prefs","active","child"]},
                        {"op":"add"}):
            with self.subTest(preselection=repr(updates)),self.assertRaises(ValueError):
                run("frame",{**b,"policy":{**b["policy"],"rules":[{**row,**updates}]}})

    def test_infeasible_toml_contract_refused_before_model_frame(self):
        b=base("toml");b["files"]["prefs.toml"]["base64"]=base64.b64encode(b"[a.b]\nx=1\n").decode()
        r=b["policy"]["rules"][0];r.update(op="add")
        for pt,shape in ((["a","new"],"boolean"),(["a","b","x#"],"string"),(["a","b","new"],"null"),
                         (["a","b","new"],{"object":{"nested":"integer"}})):
            r["path"]=pt;b["policy"]["shapes"]["flag"]=shape
            with self.subTest(path=pt,shape=shape),self.assertRaises(ValueError):run("frame",b)
        missing=toml_add();del missing["files"]["prefs.toml"]
        readonly=toml_add();readonly["contract"]["scope"]["edit_paths"]=[]
        replace=toml_add();replace["policy"]["rules"][0]["op"]="replace"
        invalid_shape=toml_add();invalid_shape["policy"]["shapes"]["flag"]="null"
        empty_json=base();empty_json["files"]["prefs.json"]["base64"]=""
        empty_json["policy"]["rules"][0].update(path=["active"],op="add")
        for label,bad,reason in (
                ("missing existing file",missing,"bundle files must match"),
                ("not writable",readonly,"policy file scope"),
                ("missing parent",toml_add(path=("prefs","active")),"addressable existing object"),
                ("replace absent",replace,"policy precondition"),
                ("unsupported scalar",invalid_shape,"supported scalar"),
                ("empty JSON is not a document",empty_json,"")):
            with self.subTest(empty_toml=label),self.assertRaisesRegex(ValueError,reason):
                run("frame",bad)

    @staticmethod
    def json_batch(n, *, split=False, general=False, padding=False, rescue=False,
                   other_flexible=False, unused=False, value="x"*4096):
        paths=["p.json","q.json"] if split or other_flexible else ["p.json"]
        raw={p:b"{}\n" for p in paths}
        if padding:
            raw["p.json"]=b'{"padding":"'+b"P"*10000+b'","guard":"keep"}\r\n'
        files={p:dict(base64=base64.b64encode(data).decode(),mode=0o640) for p,data in raw.items()}
        files["read.txt"]=dict(base64=base64.b64encode(b"keep\n").decode(),mode=0o444)
        rules=[dict(file=paths[i%2] if split else "p.json",path=[f"k{i:02}"],op="add",shape="value")
               for i in range(n)]
        shapes={"value":"string" if general else {"const":value}}
        values=["x" if general else value for _ in rules]
        if rescue:
            shapes["flex"]="string"
            rules.append(dict(file="p.json",path=["padding"],op="replace",shape="flex"))
            values.append("ok")
        if other_flexible:
            shapes["flex"]="string"
            rules.append(dict(file="q.json",path=["extra"],op="add",shape="flex"))
            values.append("ok")
        if unused:
            shapes["spare"]={"const":"Y"*20000}
        intent="Add only approved values; preserve all other bytes."
        data={"schema":2,"files":files,"contract":{"version":1,"intent":intent,
              "scope":{"read_paths":paths+["read.txt"],"edit_paths":paths},
              "sources":[{"id":"req","origin":"owner","text":intent}],"cases":[]},
              "policy":{"version":1,"files":{p:"json" for p in paths},"shapes":shapes,"rules":rules}}
        edits=[dict(id=f"r{i+1}",value=v) for i,v in enumerate(values)]
        return data,edits

    def test_impossible_fixed_json_file_refused_before_frame(self):
        # Each constant is valid individually. Only the complete file render
        # proves the joint value/encoded-byte/separator budget contradiction.
        for n,kw,reason in (
                (64,{},"candidate byte budget exceeded"),
                (66,{},"value byte budget exceeded"),
                (63,{"padding":True},"candidate byte budget exceeded"),
                (64,{"other_flexible":True},"candidate byte budget exceeded"),
                (64,{"value":"é"*2048},"bounded bytes required")):
            b,_=self.json_batch(n,**kw);before=copy.deepcopy(b)
            pins={k:"0"*64 for k in ("base_digest","contract_digest","policy_digest")}
            # No frame, stale/action/patch check or preview result may escape.
            for kind,extra in (("frame",{}),("propose",{**pins,"action":action(0)}),
                               ("inspect",{**pins,"patch":""})):
                with self.subTest(n=n,reason=reason,kind=kind),self.assertRaisesRegex(ValueError,reason):
                    run(kind,{**b,**extra})
            with self.subTest(n=n,reason=reason,kind="cli"):
                p=subprocess.run([sys.executable,"-B","-m","harness","portable","frame"],
                    input=packed(b),env={**os.environ,"PYTHONPATH":"src"},cwd=ROOT,capture_output=True,timeout=8)
                self.assertEqual(p.returncode,3,p.stdout[:200]+p.stderr)
                self.assertEqual(p.stderr,b"")
                refusal=json.loads(p.stdout)
                self.assertEqual(refusal["status"],"unverified")
                self.assertIn(reason,refusal["reason"])
                self.assertFalse(refusal["original_written"])
                self.assertTrue({"messages","candidate","diagnostic_patch","policy_receipt"}.isdisjoint(refusal))
            self.assertEqual(b,before)
        # Grouping must not depend on policy rule order, including a different
        # flexible file preceding the impossible fixed file.
        b,_=self.json_batch(64,other_flexible=True)
        b["policy"]["rules"].reverse()
        with self.assertRaisesRegex(ValueError,"candidate byte budget exceeded"):
            run("frame",b)

    def assert_json_batch_replay(self,b,edits,expected):
        initial=snapshot(b);before=copy.deepcopy(b);f=run("frame",b);d=bound(b)
        self.assertEqual((f["status"],f["observed_checks"]),("unverified",0))
        self.assertFalse(f["original_written"]);self.assertFalse(f["project_execution"])
        canonical=json.dumps(b["policy"],sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()
        self.assertEqual(f["policy_digest"],hashlib.sha256(b"weak-harness-structured-policy-v1\0"+canonical).hexdigest())
        self.assertTrue({"candidate","diagnostic_patch","policy_receipt"}.isdisjoint(f))
        r=run("propose",{**d,"action":{"action":"propose","edits":edits},"include_rollback":True})
        candidate=ws.apply_patch(initial,r["diagnostic_patch"])
        self.assertEqual(candidate,ws.Snapshot({**initial.files,**{p:ws.FileEntry(raw,initial.files[p].mode)
                                                   for p,raw in expected.items()}},initial.editable))
        self.assertEqual(ws.apply_patch(candidate,r["rollback_patch"]),initial)
        self.assertEqual(run("inspect",{**d,"patch":r["diagnostic_patch"],"include_rollback":True})["policy_receipt"],r["policy_receipt"])
        self.assertTrue(r["policy_receipt"]["rollback_replay_verified"])
        self.assertEqual(r["observed_checks"],0)
        self.assertFalse(r["original_written"]);self.assertFalse(r["project_execution"])
        self.assertEqual(snapshot(b),initial);self.assertEqual(b,before)
        return f

    def test_feasible_fixed_json_batches_keep_exact_scope_and_replay(self):
        frames={}
        for n,kw,sizes in ((63,{},[258742]),(66,{"split":True},[135532,135532]),
                           (66,{"general":True},[793]),(63,{"padding":True,"rescue":True},[258648]),
                           (63,{"unused":True},[258742])):
            with self.subTest(n=n,options=kw):
                b,edits=self.json_batch(n,**kw);rules=b["policy"]["rules"]
                # The fixtures are ASCII with known root spelling. Independently
                # construct exact expected original-preserving JSON bytes.
                after={p:{} for p in b["policy"]["files"]}
                if kw.get("padding"): after["p.json"].update(padding="ok",guard="keep")
                for rule,e in zip(rules,edits):after[rule["file"]][rule["path"][0]]=e["value"]
                expected={p:(json.dumps(values,separators=(",",":")).encode()+b"\r\n"
                             if kw.get("padding") else packed(values)+b"\n") for p,values in after.items()}
                self.assertEqual(list(map(len,expected.values())),sizes)
                f=self.assert_json_batch_replay(b,edits,expected)
                if n==63 and (not kw or kw.get("unused")):frames[bool(kw)]=f
                if kw.get("rescue"):
                    # A later fixed rule may not re-enable preflight once a
                    # flexible shrinking rule for that same file was seen.
                    rules.insert(0,rules.pop());edits.insert(0,edits.pop())
                    for i,e in enumerate(edits,1):e["id"]=f"r{i}"
                    self.assert_json_batch_replay(b,edits,expected)
        self.assertEqual(frames[False]["messages"],frames[True]["messages"])
        self.assertNotEqual(frames[False]["policy_digest"],frames[True]["policy_digest"])
        self.assertEqual(frames[False]["base"],frames[True]["base"])

    def test_fixed_json_batch_exact_encoded_boundary(self):
        # 64 members, 4085 characters each, with the actual empty-root
        # renderer's spaces and separators, is exactly one byte over cap.
        # Reduce only the final required constant by one byte to fit exactly.
        b,edits=self.json_batch(64,value="x"*4085)
        expected=packed({r["path"][0]:e["value"] for r,e in zip(b["policy"]["rules"],edits)})+b"\n"
        self.assertEqual(len(expected),262145)
        with self.assertRaisesRegex(ValueError,"bounded bytes required"):
            run("frame",b)
        b["policy"]["shapes"]["short"]={"const":"y"*4084}
        b["policy"]["rules"][-1]["shape"]="short";edits[-1]["value"]="y"*4084
        expected=packed({r["path"][0]:e["value"] for r,e in zip(b["policy"]["rules"],edits)})+b"\n"
        self.assertEqual(len(expected),262144)
        self.assert_json_batch_replay(b,edits,{"p.json":expected})

    def nested_json_batch(self,n,*,value="x"*4096,null_leaf=False,**kw):
        b,edits=self.json_batch(n,value=value,**kw)
        fields={"data":{"const":value}}
        if null_leaf:
            fields["static_nil"]="null"
        b["policy"]["shapes"]["value"]={"object":{"box":{"object":fields}}}
        for e in edits[:n]:
            e["value"]={"box":{"data":value,**({"static_nil":None} if null_leaf else {})}}
        return b,edits

    @staticmethod
    def nested_json_expected(b,edits):
        # Build independent exact bytes for these fixtures (existing empty root
        # or padding root), not via the renderer being tested.
        def literal(v):
            return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
        result={}
        for file in b["policy"]["files"]:
            raw=base64.b64decode(b["files"][file]["base64"])
            pairs={r["path"][0]:e["value"] for r,e in zip(b["policy"]["rules"],edits)
                   if r["file"]==file and r["op"]=="add"}
            items=[literal(k)+ (b": " if raw==b"{}\n" else b":")+literal(v)
                   for k,v in sorted(pairs.items())]
            if raw==b"{}\n":
                result[file]=b"{"+b", ".join(items)+b"}\n"
            else:
                for r,e in zip(b["policy"]["rules"],edits):
                    if r["file"]==file and r["op"]=="replace":
                        raw=raw.replace(b'"'+b"P"*10000+b'"',literal(e["value"]),1)
                result[file]=raw[:-3]+b","+b",".join(items)+raw[-3:]
        return result

    def test_impossible_fixed_nested_json_refused_before_frame(self):
        cases=[
            (self.nested_json_batch(64)[0],"value byte budget exceeded"),
            (self.nested_json_batch(64,null_leaf=True)[0],"value byte budget exceeded"),
            (self.nested_json_batch(64,value="é"*2048)[0],"bounded bytes required"),
            (self.nested_json_batch(63,value="x"*4068,padding=True)[0],"candidate byte budget exceeded"),
            (self.nested_json_batch(64,value="x"*4068)[0],"bounded bytes required"),
        ]
        b,_=self.json_batch(65)
        b["policy"]["shapes"]["empty"]={"object":{}}
        b["policy"]["rules"][-1]["shape"]="empty"
        cases.append((b,"candidate byte budget exceeded"))
        # Fixed JSON file feasibility is independent of another flexible file
        # or an unused general shape, in either rule order.
        for reverse in (False,True):
            b,_=self.nested_json_batch(64,other_flexible=True)
            b["policy"]["shapes"]["unused"]="string"
            if reverse:
                b["policy"]["rules"].reverse()
            cases.append((b,"value byte budget exceeded"))
        pins={k:"0"*64 for k in ("base_digest","contract_digest","policy_digest")}
        for i,(b,reason) in enumerate(cases):
            before=copy.deepcopy(b)
            for kind,extra in (("frame",{}),("propose",{**pins,"action":action(0)}),
                               ("inspect",{**pins,"patch":""})):
                with self.subTest(case=i,kind=kind):
                    with self.assertRaises(ValueError) as err:
                        run(kind,{**b,**extra})
                    self.assertEqual(str(err.exception),reason)
            self.assertEqual(b,before)
        # Test the actual portable CLI on the nested generic-null case: no
        # proposal frame must leak, and no source/runtime observation claimed.
        b,reason=cases[1]
        p=subprocess.run([sys.executable,"-B","-m","harness","portable","frame"],
                         input=packed(b),env={**os.environ,"PYTHONPATH":"src"},cwd=ROOT,
                         capture_output=True,timeout=8)
        self.assertEqual(p.returncode,3,p.stdout[:200]+p.stderr)
        self.assertEqual(p.stderr,b"")
        self.assertEqual(json.loads(p.stdout),{"schema":1,"status":"unverified",
                         "reason":reason,"original_written":False})

    def test_fixed_nested_json_boundary_wide_and_split_replay(self):
        b,edits=self.nested_json_batch(64,value="x"*4068)
        self.assertEqual(len(self.nested_json_expected(b,edits)["p.json"]),262145)
        with self.assertRaisesRegex(ValueError,"bounded bytes required"):
            run("frame",b)
        b["policy"]["shapes"]["short"]={"object":{"box":{"object":{"data":{"const":"y"*4067}}}}}
        b["policy"]["rules"][-1]["shape"]="short"
        edits[-1]["value"]={"box":{"data":"y"*4067}}
        expected=self.nested_json_expected(b,edits)
        self.assertEqual(len(expected["p.json"]),262144)
        self.assert_json_batch_replay(b,edits,expected)
        b,edits=self.nested_json_batch(64,split=True)
        expected=self.nested_json_expected(b,edits)
        self.assertEqual(list(map(len,expected.values())),[131969,131969])
        self.assert_json_batch_replay(b,edits,expected)
        # Wide closed objects below portable wire and renderer budgets, one
        # file and split. Every 1057-node value is uniquely constrained.
        names="0123456789abcdefghijklmnopqrstuv"
        child={"object":{k:{"const":0} for k in names}}
        value={k:{j:0 for j in names} for k in names}
        for split,sizes in ((False,[152305]),(True,[76153,76153])):
            b,edits=self.json_batch(24,value=0,split=split)
            b["policy"]["shapes"]["value"]={"object":{k:copy.deepcopy(child) for k in names}}
            for e in edits:
                e["value"]=value
            expected=self.nested_json_expected(b,edits)
            self.assertEqual(list(map(len,expected.values())),sizes)
            self.assert_json_batch_replay(b,edits,expected)

    def test_nested_flexible_descendants_and_shrinking_rules_preserved(self):
        for rescue,size in ((False,258082),(True,257955)):
            if rescue:
                b,edits=self.nested_json_batch(63,value="x"*4068,padding=True,rescue=True)
            else:
                b,edits=self.nested_json_batch(64,value="x"*4068)
                b["policy"]["shapes"]["flex"]={"object":{"box":{"object":{"data":"string"}}}}
                b["policy"]["rules"][-1]["shape"]="flex"
                edits[-1]["value"]={"box":{"data":"short"}}
            expected=self.nested_json_expected(b,edits)
            self.assertEqual(len(expected["p.json"]),size)
            self.assert_json_batch_replay(b,edits,expected)
            b["policy"]["rules"].reverse();edits.reverse()
            for i,e in enumerate(edits,1):
                e["id"]=f"r{i}"
            self.assert_json_batch_replay(b,edits,expected)

    def test_nested_fixed_typed_empty_and_pending_intent_guard(self):
        b,edits=self.json_batch(1,value=0)
        b["policy"]["shapes"]["value"]={"object":{
            "truth":{"const":True},"number":{"const":1},"nil":{"const":None},
            "unicode":{"const":"é"},"empty":{"object":{}},
            "nested":{"object":{"list_name":{"const":"line\n"},"type_null":"null"}}}}
        edits[0]["value"]={"unicode":"é","truth":True,
            "nested":{"type_null":None,"list_name":"line\n"},"nil":None,"number":1,"empty":{}}
        expected=self.nested_json_expected(b,edits)
        self.assertEqual(len(expected["p.json"]),121)
        self.assert_json_batch_replay(b,edits,expected)
        d=bound(b);bad=copy.deepcopy(edits);bad[0]["value"]["truth"]=1
        with self.assertRaisesRegex(ValueError,"violates closed shape"):
            run("propose",{**d,"action":{"action":"propose","edits":bad}})
        with self.assertRaisesRegex(ValueError,"stale or missing"):
            run("propose",{**d,"base_digest":"0"*64,"action":{"action":"propose","edits":edits}})
        b,_=self.nested_json_batch(64)
        b["contract"]["open_items"]=[{"id":"size","question":"May this exact owner policy be revised?",
                                      "searched":["req"],"options":["Keep","Revise"],"material":True}]
        before=copy.deepcopy(b);r=run("frame",b)
        self.assertEqual(r["status"],"needs_decision")
        self.assertEqual(r["reason"],"May this exact owner policy be revised? (Keep / Revise)")
        self.assertTrue({"messages","candidate","diagnostic_patch","policy_receipt"}.isdisjoint(r))
        self.assertFalse(r["original_written"]);self.assertFalse(r["project_execution"])
        self.assertEqual(r["observed_checks"],0);self.assertEqual(b,before)

    def test_required_integer_overflow_refused_before_model_frame(self):
        def check(bundle, reason):
            before=copy.deepcopy(bundle)
            # All paths compile the addressed policy before assembling or
            # accepting a proposal. Fake pins ensure the feasibility error,
            # rather than a later stale-digest or action/patch error, is seen.
            pins={k:"0"*64 for k in ("base_digest","contract_digest","policy_digest")}
            for kind,extra in (("frame",{}),("propose",{**pins,"action":action(0)}),
                               ("inspect",{**pins,"patch":""})):
                with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,reason):
                    run(kind,{**bundle,**extra})
            p=subprocess.run([sys.executable,"-B","-m","harness","portable","frame"],
                             input=packed(bundle),env={**os.environ,"PYTHONPATH":"src"},
                             cwd=ROOT,capture_output=True,timeout=8)
            self.assertEqual(p.returncode,3,p.stdout+p.stderr)
            refusal=json.loads(p.stdout)
            self.assertEqual(refusal["status"],"unverified")
            self.assertIn(reason,refusal["reason"])
            self.assertFalse(refusal["original_written"])
            self.assertTrue({"messages","candidate","diagnostic_patch","policy_receipt"}.isdisjoint(refusal))
            self.assertEqual(bundle,before)

        for fmt,values,reason in (
                ("toml",(-(1<<63)-1,1<<63),"TOML integer out of bounds"),
                ("json",(-(1<<4096),1<<4096),"integer limit exceeded")):
            for v in values:
                for op in ("add","replace"):
                    with self.subTest(fmt=fmt,sign=v>0,op=op):
                        b=base(fmt);p=b["policy"]
                        p["shapes"]["flag"]={"const":v}
                        if op=="add":p["rules"][0].update(op="add",path=["prefs","extra"])
                        check(b,reason)
                if fmt=="json":
                    with self.subTest(nested=True,sign=v>0):
                        b=base();p=b["policy"]
                        p["rules"][0].update(op="add",path=["prefs","extra"])
                        p["shapes"]["flag"]={"object":{"nested":{"object":{"limit":{"const":v}}},"variable":"integer"}}
                        check(b,reason)
        # Same named JSON-valid / TOML-invalid shape must be checked separately
        # for each addressed format, independent of rule ordering.
        b=base();t=base("toml");p=b["policy"]
        b["files"].update(t["files"])
        for k in ("read_paths","edit_paths"):b["contract"]["scope"][k]+=["prefs.toml"]
        p["files"].update(t["policy"]["files"])
        p["shapes"]["flag"]={"const":1<<63}
        p["rules"]+=t["policy"]["rules"]
        for order in ("json first","toml first"):
            with self.subTest(order=order):check(b,"TOML integer out of bounds")
            p["rules"].reverse()

    def test_required_integer_boundaries_render_and_replay(self):
        def check(bundle,value,literal):
            before=copy.deepcopy(bundle);initial=snapshot(bundle);d=bound(bundle)
            rule=bundle["policy"]["rules"][0];path=rule["file"]
            old=initial.files[path]
            if rule["op"]=="replace":expected=old.data.replace(b"false",literal,1)
            elif path.endswith(".json"):
                expected=old.data.replace(b'false }',b'false, "extra": '+literal+b' }',1)
            else:expected=old.data+b"extra = "+literal+b"\n"
            r=run("propose",{**d,"action":action(value),"include_rollback":True})
            candidate=ws.apply_patch(initial,r["diagnostic_patch"])
            self.assertEqual(candidate.files[path],ws.FileEntry(expected,old.mode))
            self.assertEqual(ws.apply_patch(candidate,r["rollback_patch"]),initial)
            self.assertEqual(run("inspect",{**d,"patch":r["diagnostic_patch"]})["policy_receipt"],r["policy_receipt"])
            self.assertTrue(r["policy_receipt"]["rollback_replay_verified"])
            self.assertEqual(r["observed_checks"],0)
            self.assertFalse(r["original_written"]);self.assertFalse(r["project_execution"])
            self.assertEqual(bundle,before)

        for fmt,values in (("toml",(-(1<<63),(1<<63)-1)),("json",(-((1<<4096)-1),(1<<4096)-1))):
            for v in values:
                for op in ("add","replace"):
                    for exact in (True,False):
                        with self.subTest(fmt=fmt,sign=v>0,op=op,exact=exact):
                            b=base(fmt);p=b["policy"]
                            p["shapes"]["flag"]={"const":v} if exact else "integer"
                            if op=="add":p["rules"][0].update(op="add",path=["prefs","extra"])
                            check(b,v,packed(v))
        b=base();p=b["policy"];v=(1<<4096)-1
        p["rules"][0].update(op="add",path=["prefs","extra"])
        p["shapes"]["flag"]={"object":{"nested":{"object":{"limit":{"const":v}}},"variable":"integer"}}
        value={"nested":{"limit":v},"variable":-1}
        check(b,value,json.dumps(value,sort_keys=True,separators=(",",":")).encode())

    def test_integer_feasibility_uses_addressed_formats_and_preserves_unused_shapes(self):
        b=base();t=base("toml");p=b["policy"]
        b["files"].update(t["files"])
        for k in ("read_paths","edit_paths"):b["contract"]["scope"][k]+=["prefs.toml"]
        p["files"].update(t["policy"]["files"])
        v=1<<63
        p["shapes"]["number"]={"const":v}
        p["rules"][0]["shape"]="number"
        p["rules"]+=t["policy"]["rules"]
        initial=snapshot(b);small=run("frame",b)
        # Grammar-valid but unused shapes are not render constraints. They still
        # retain their exact policy identity, including nested constants.
        p["shapes"].update(spare={"const":1<<4096},
                           nested={"object":{"x":{"const":-(1<<4096)}}})
        before=copy.deepcopy(b);full=run("frame",b)
        self.assertEqual(full["messages"],small["messages"])
        self.assertEqual(full["base"],small["base"])
        self.assertEqual(full["contract"],small["contract"])
        self.assertNotEqual(full["policy_digest"],small["policy_digest"])
        canonical=json.dumps(p,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()
        self.assertEqual(full["policy_digest"],hashlib.sha256(b"weak-harness-structured-policy-v1\0"+canonical).hexdigest())
        d={**b,"base_digest":full["base"],"contract_digest":full["contract"],"policy_digest":full["policy_digest"]}
        edits={"action":"propose","edits":[{"id":"r1","value":v},{"id":"r2","value":True}]}
        with self.assertRaisesRegex(ValueError,"stale or missing"):
            run("propose",{**d,"policy_digest":small["policy_digest"],"action":edits})
        r=run("propose",{**d,"action":edits,"include_rollback":True})
        candidate=ws.apply_patch(initial,r["diagnostic_patch"])
        for path,literal in (("prefs.json",packed(v)),("prefs.toml",b"true")):
            old=initial.files[path]
            self.assertEqual(candidate.files[path],ws.FileEntry(old.data.replace(b"false",literal,1),old.mode))
        self.assertEqual(ws.apply_patch(candidate,r["rollback_patch"]),initial)
        self.assertEqual(run("inspect",{**d,"patch":r["diagnostic_patch"]})["policy_receipt"],r["policy_receipt"])
        self.assertEqual(b,before)
        for malformed in ("invalid-shape",{"const":[]},{"object":{"x":{"bad":True}}}):
            broken=copy.deepcopy(b);broken["policy"]["shapes"]["spare"]=malformed
            with self.subTest(malformed=malformed),self.assertRaises(ValueError):run("frame",broken)
        # Conversely, a shared exact integer in both codecs' ranges is usable
        # in both rules, with its original shape identity intact.
        p["shapes"]["number"]={"const":(1<<63)-1}
        p["rules"][1]["shape"]="number"
        d=bound(b);value=(1<<63)-1
        edits={"action":"propose","edits":[{"id":"r1","value":value},{"id":"r2","value":value}]}
        r=run("propose",{**d,"action":edits,"include_rollback":True})
        candidate=ws.apply_patch(initial,r["diagnostic_patch"])
        for path in ("prefs.json","prefs.toml"):
            old=initial.files[path]
            self.assertEqual(candidate.files[path],ws.FileEntry(old.data.replace(b"false",packed(value),1),old.mode))
        self.assertEqual(ws.apply_patch(candidate,r["rollback_patch"]),initial)

    def test_real_cli_toml_horizontal_table_whitespace(self):
        def cli(kind,b,rc=0):
            p=subprocess.run([sys.executable,"-B","-m","harness","portable",kind],input=packed(b),
                             env={**os.environ,"PYTHONPATH":"src"},cwd=ROOT,capture_output=True,timeout=8)
            self.assertEqual(p.returncode,rc,p.stdout+p.stderr)
            return json.loads(p.stdout)
        for header in (b'[tool.labels]', b'[ tool . labels ]', b'\t[ tool\t.\tlabels\t]'):
            with self.subTest(header=header):
                raw=b'# keep\r\n'+header+b' # keep header\r\nactive = false # switch\r\n[other]\r\nn=0xA_B'
                b=base("toml")
                b["files"]["prefs.toml"]=dict(base64=base64.b64encode(raw).decode(),mode=0o640)
                b["files"]["read.txt"]=dict(base64=base64.b64encode(b"untouched\n").decode(),mode=0o444)
                b["contract"]["scope"]["read_paths"].append("read.txt")
                b["policy"]["rules"][0]["path"]=["tool","labels","active"]
                b["policy"]["rules"].append(dict(file="prefs.toml",path=["tool","labels","extra"],op="add",shape="flag"))
                initial=snapshot(b)
                f=cli("frame",b)
                self.assertEqual(f,run("frame",b))
                self.assertEqual((f["status"],f["observed_checks"]),("unverified",0))
                pinned={**b,"base_digest":f["base"],"contract_digest":f["contract"],"policy_digest":f["policy_digest"]}
                edits=[{"id":"r1","value":True},{"id":"r2","value":False}]
                r=cli("propose",{**pinned,"action":{"action":"propose","edits":edits},"include_rollback":True})
                i=cli("inspect",{**pinned,"patch":r["diagnostic_patch"],"include_rollback":True})
                expected=raw.replace(b'false # switch\r\n',b'true # switch\r\nextra = false\r\n')
                changed=ws.apply_patch(initial,r["diagnostic_patch"])
                self.assertEqual(changed.files["prefs.toml"],ws.FileEntry(expected,0o640))
                self.assertEqual(changed.files["read.txt"],initial.files["read.txt"])
                self.assertEqual(ws.apply_patch(changed,r["rollback_patch"]),initial)
                self.assertEqual(i["policy_receipt"],r["policy_receipt"])
                self.assertEqual(i["rollback_patch"],r["rollback_patch"])
                self.assertEqual((i["status"],i["observed_checks"]),("unverified",0))
                self.assertFalse(i["project_execution"]);self.assertFalse(i["original_written"])
                self.assertEqual(snapshot(b),initial)

                # An implicit parent is still not addressable. Same spelling
                # with whitespace is just syntax, not a new write permission.
                illegal=copy.deepcopy(b)
                illegal["policy"]["rules"][1]["path"]=["tool","extra"]
                self.assertEqual(cli("frame",illegal,3)["status"],"unverified")
                # Rewriting a header to a semantically identical spelling is
                # not part of the policy; exact byte replay must reject it.
                alt=b'[ tool . labels ]' if header==b'[tool.labels]' else b'[tool.labels]'
                edited=ws.Snapshot({**changed.files,"prefs.toml":ws.FileEntry(expected.replace(header,alt),0o640)},changed.editable)
                self.assertEqual(cli("inspect",{**pinned,"patch":ws.patch(initial,edited)},3)["status"],"unverified")

    def test_real_cli_json_and_toml(self):
        def cli(kind,b):
            p=subprocess.run([sys.executable,"-B","-m","harness","portable",kind],input=packed(b),
                             env={**os.environ,"PYTHONPATH":"src"},cwd=ROOT,capture_output=True,timeout=8)
            self.assertEqual(p.returncode,0,p.stdout+p.stderr);return json.loads(p.stdout)
        for label,b in (("JSON",base()),("nonempty TOML",base("toml")),("empty existing TOML",toml_add())):
            with self.subTest(cli=label):
                f=cli("frame",b)
                b.update(base_digest=f["base"],contract_digest=f["contract"],policy_digest=f["policy_digest"])
                r=cli("propose",{**b,"action":action(True),"include_rollback":True})
                i=cli("inspect",{**b,"patch":r["diagnostic_patch"],"include_rollback":True})
                self.assertEqual(i["policy_receipt"],r["policy_receipt"])
                self.assertEqual(i["policy_receipt"]["status"],"within_policy")
                self.assertEqual((i["status"],i["observed_checks"]),("unverified",0))
                self.assertFalse(i["project_execution"]);self.assertFalse(i["original_written"])
                if label=="empty existing TOML":
                    self.assertEqual(r["diagnostic_patch"],"--- a/prefs.toml\n+++ b/prefs.toml\n@@ -0,0 +1 @@\n+active = true\n")
                    self.assertEqual(r["rollback_patch"],"--- a/prefs.toml\n+++ b/prefs.toml\n@@ -1 +0,0 @@\n-active = true\n")
                    self.assertEqual(i["rollback_patch"],r["rollback_patch"])
