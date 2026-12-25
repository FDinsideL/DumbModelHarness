"""Synthetic prospective tests. No benchmark submissions, upstream imports or host execution."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from harness import anchors, engine, regions, workspace

def fixture(raw, extra=None):
    tree = workspace.Snapshot({"x.py":workspace.FileEntry(raw,0o644),**(extra or {})},frozenset({"x.py"}))
    spans = engine._spans(tree,tree.editable,0,"x.py")
    return tree,spans,set(spans)

def change(key,old,new):
    return {"span":key,"old":old,"new":new}

def detail(tree,spans,shown,edits):
    with unittest.TestCase().assertRaises(anchors.AnchorError) as err:
        anchors.apply(tree,spans,shown,edits)
    d=err.exception.detail
    assert len(json.dumps(d,ensure_ascii=True,separators=(",",":"))) <=512
    return d

class RegionDiagnosticTests(unittest.TestCase):
    def test_gap_free_cross_chunk_literal_only_and_patch_replay(self):
        for eol in ("\n","\r\n"):
            b=eol.encode()
            seamleft="left = '한'".encode()+b
            prefix=b"#"+b"."*(1599-len(seamleft)-len(b))+b
            raw=prefix+seamleft+b"right = 42"+b+b"untouched = True"+b
            t,s,shown=fixture(raw)
            self.assertEqual(len(s),2)
            whole,issued=regions.coalesce(s,shown,0,full_visibility=True)
            self.assertEqual(issued,{"v0:r1"})
            old="left = '한'"+eol+"right = 42"
            new="left = '후'"+eol+"right = 43"
            prior=t.digest
            got=anchors.apply(t,whole,issued,[change("v0:r1",old,new)])
            self.assertEqual(got.files["x.py"].data,prefix+new.encode()+b+b"untouched = True"+b)
            self.assertEqual(workspace.apply_patch(t,workspace.patch(t,got)).digest,got.digest)
            self.assertEqual(t.digest,prior)
            self.assertEqual(detail(t,s,shown,[change("v0:s1",old,new)])["count"],0)

    def test_never_create_new_region_from_unproven_authority(self):
        src=b"#"+b"."*1598+b"\nend = 2\n"
        t,spans,shown=fixture(src)
        first,last=spans.values()
        k1,k2=spans
        for a,b,visible,full in (
            (first,last,shown,False),(first,last,{k1},True),
            (first,replace(last,path="other.py"),shown,True),
            (first,replace(last,write=False),shown,True),
            (first,replace(last,start=last.start+1,old=last.old[1:]),shown,True),
            (replace(first,start=1,old=first.old[1:]),last,shown,True),
            (first,replace(last,eof=False),shown,True),
            (replace(first,eof=True),last,shown,True),
            (replace(first,old=first.old[:-1]+b"\r"),replace(last,old=b"\n"+last.old[1:]),shown,True),
            (replace(first,old=first.old[:-1]+b"x"),last,shown,True),
        ):
            cells={k1:a,k2:b}
            new,seen=regions.coalesce(cells,visible,0,full_visibility=full)
            self.assertIs(new,cells)
            self.assertIs(seen,visible)
        # A hidden sibling is neither searched nor reproduced as context.
        ti,si,vi=fixture(b'x = "VISIBLE"\n',{"private.py":workspace.FileEntry(b"DO_NOT_SURFACE",0o600)})
        d=detail(ti,si,{"v0:s1"},[change("v0:s1","DO_NOT_SURFACE","bad")])
        self.assertEqual(d["count"],0)
        self.assertNotIn("DO_NOT_SURFACE",json.dumps(d))
        for key in ("v0:s2","SECRET-USER-LABEL"):
            d=detail(ti,si,vi,[change(key,"DO_NOT_SURFACE","secret-replacement")])
            self.assertEqual(set(d),{"reason","edit","applied"})
        new,_=regions.coalesce(si,vi,0,full_visibility=True)
        self.assertIs(new,si)

    def test_disjoint_earlier_edit_then_ambiguous_overlapping_positions(self):
        raw=b"key=0\naaa\n"
        t,s,shown=fixture(raw)
        a=[change("v0:s1","key=0","key=1"),change("v0:s1","aa","XX-UNSHARED")]
        d=detail(t,s,shown,a)
        self.assertEqual((d["reason"],d["edit"],d["count"],d["at"],d["span"],d["applied"]),
                         ("anchor_ambiguous",2,2,[6,7],"v0:s1",False))
        self.assertNotIn("XX-UNSHARED",json.dumps(d))
        self.assertEqual(t.files["x.py"].data,raw)
        for lo,text in d.get("context",[]):
            self.assertEqual(raw[lo:lo+len(text.encode())],text.encode())
        with self.subTest(context="identical excerpts, distinct hit positions"):
            self.assertEqual(d["context"],[[0,raw.decode()]])
        # Later overlap reports the offending action, not earliest file coordinate.
        d=detail(t,s,shown,[change("v0:s1","aaa","yyy"),change("v0:s1","\naaa","?")])
        self.assertEqual((d["reason"],d["edit"]),("anchors_overlap",2))
        d=detail(t,s,shown,[change("v0:s1","aaa","yyy"),change("v0:s1","key","key")])
        self.assertEqual((d["reason"],d["edit"]),("anchor_no_change",2))

    def test_zero_match_head_hint_is_not_an_edit_or_a_location_guess(self):
        raw=b"start\r\n  literal head\r\nactual middle\r\nend"
        t,s,shown=fixture(raw)
        d=detail(t,s,shown,[change("v0:s1","  literal head\r\nwrong tail", "CANDIDATE-SECRET")])
        self.assertEqual((d["count"],d["at"],d["head_at"]),(0,[],[7]))
        self.assertNotIn("wrong tail",json.dumps(d))
        self.assertNotIn("CANDIDATE-SECRET",json.dumps(d))
        self.assertNotIn("head_at",detail(t,s,shown,[change("v0:s1","literal head\r\nwrong tail","x")]))
        self.assertNotIn("context",detail(t,s,shown,[change("v0:s1","no such text","x")]))
        changed=workspace.Snapshot({"x.py":workspace.FileEntry(b"X"+raw[1:],0o644)},t.editable)
        self.assertEqual(set(detail(changed,s,shown,[change("v0:s1","start","end")])),
                         {"reason","edit","applied"})

    def test_multiline_heads_at_generated_later_span_start(self):
        head = "  표지 = '눈'".encode()
        for sep in (b"\n", b"\r\n", b"\r"):
            with self.subTest(sep=sep):
                first = head+sep
                prefix = first+b"#"+b"."*(1599-len(first)-len(sep))+sep
                row = first+b"actual"+sep
                raw = prefix+row*3
                t,s,_ = fixture(raw)
                key = "v0:s2"
                self.assertEqual((len(prefix),s[key].start,s[key].old),(1600,1600,row*3))
                before = t.digest
                d = detail(t,s,{key},[change(key,(first+b"wrong tail").decode(),"NEVER_ECHO")])
                self.assertEqual((d["reason"],d["count"],d["at"],d["applied"],d["head_at"]),
                                 ("anchor_not_found",0,[],False,[0,len(row)]))
                self.assertNotIn("wrong tail",json.dumps(d))
                self.assertNotIn("NEVER_ECHO",json.dumps(d))
                self.assertTrue(d.get("context"))
                for pos,text in d["context"]:
                    part = text.encode()
                    self.assertEqual(s[key].old[pos:pos+len(part)],part)
                self.assertEqual(d["context"],[[0,s[key].old[:len(row)+24].decode()]])
                self.assertEqual((t.digest,t.files["x.py"].data),(before,raw))

    def test_multiline_heads_require_exact_physical_seams(self):
        head = b"head"
        row = head+b"\r\nactual\r\n"
        for prefix,visible,suffix,sep,expected in (
            (b"mid-line ",row*2,b"",b"\r\n",[len(row)]),
            (b"prior\r",b"\n"+row,b"",b"\r\n",[1]),
            (b"",row+head+b"\rmore\r",b"",b"\r",[len(row)]),
            (b"prior\n",head+b"\r",b"\nactual",b"\r",[]),
            (b"prior\r",head+b"\r",b"actual",b"\r",[0]),
        ):
            with self.subTest(prefix=prefix,visible=visible,suffix=suffix,sep=sep):
                raw = prefix+visible+suffix
                t,_,_ = fixture(raw)
                key = "v0:s1"
                s = {key:engine.Span("x.py",len(prefix),len(prefix)+len(visible),
                                     visible,True,not suffix)}
                before = t.digest
                d = detail(t,s,{key},[change(key,(head+sep+b"wrong tail").decode(),"x")])
                self.assertEqual((d["reason"],d["count"],d["at"],d["applied"]),
                                 ("anchor_not_found",0,[],False))
                self.assertEqual(d.get("head_at",[]),expected)
                for pos,text in d.get("context",[]):
                    part = text.encode()
                    self.assertEqual(visible[pos:pos+len(part)],part)
                self.assertEqual((t.digest,t.files["x.py"].data),(before,raw))

    def test_bounded_match_listing_and_valid_byte_context(self):
        # Deliberately repetitive source crossing UTF-8/control boundaries.
        raw=("🧊\t\x01"*44+"가가가"*45).encode()
        t,s,shown=fixture(raw)
        d=detail(t,s,shown,[change("v0:s1","가가","X")])
        self.assertEqual((d["count"],len(d["at"])),(134,2))
        for start,text in d.get("context",[]):
            sub=text.encode()
            self.assertEqual(raw[start:start+len(sub)],sub)
        def byte_map(rows):
            covered={}
            for start,text in rows:
                for i,value in enumerate(text.encode(),start):
                    self.assertEqual(covered.setdefault(i,value),value)
            return covered
        with self.subTest(context="multibyte overlapping source windows"):
            previous=[[232,raw[232:288].decode()],[238,raw[238:291].decode()]]
            self.assertEqual(d["at"],[264,267])
            self.assertEqual(d["context"],[[232,raw[232:291].decode()]])
            self.assertEqual(byte_map(d["context"]),byte_map(previous))
        many=b"a"*1589+b"\n"+(b"a"*1589+b"\n")*9
        t,s,shown=fixture(many)
        ss,v=regions.coalesce(s,shown,1,full_visibility=True)
        d=detail(t,ss,v,[change("v1:r1","aa","x")])
        self.assertEqual((d["count"],d["at"]),(15880,[0,1]))
        self.assertLessEqual(len(d.get("context",[])),2)
        with self.subTest(context="repetitive overlapping source windows"):
            previous=[[0,many[:24].decode()],[0,many[:25].decode()]]
            self.assertEqual(d["context"],[[0,many[:25].decode()]])
            self.assertEqual(byte_map(d["context"]),byte_map(previous))
        # Touching and separated physical intervals remain separate; no gap
        # is copied merely to make a compact diagnostic.
        for offset in (56,108):
            with self.subTest(context="disjoint",offset=offset):
                raw=b"needle"+b"x"*(offset-6)+b"needle\n"
                t,s,shown=fixture(raw)
                d=detail(t,s,shown,[change("v0:s1","needle","x")])
                self.assertEqual(d["at"],[0,offset])
                self.assertEqual(d["context"],[[0,raw[:24].decode()],
                                                 [offset-32,raw[offset-32:offset+24].decode()]])
        # Defensive checks on the diagnostic presentation itself. A mismatch
        # or invalid UTF-8 must not fabricate a contiguous source interval.
        for contexts in ([[0,"abc"],[1,"XX"]], [[0,"é"],[1,"x"]],
                         [[0,"abc"],[3,"def"]], [[0,"one"]], [[0,"\ud800"],[0,"x"]]):
            with self.subTest(context="unchanged nonmergeable",rows=contexts):
                d=anchors.AnchorError("anchor_ambiguous",1,context=contexts).detail
                self.assertEqual(d["context"],contexts)
        # The pre-existing cap prunes before coalescing: never bring back a
        # snippet previously dropped, even if the two original intervals overlap.
        retained=[0,"😀"*24]
        for contexts,expected in (([retained,[4,"😀"*24]],[retained]),
                                  ([[0,"😀"*55],[4,"😀"*55]],None)):
            with self.subTest(context="prune before merge",kept=expected is not None):
                d=anchors.AnchorError("anchor_ambiguous",1,span="v0:s1",count=2,at=(0,4),context=contexts).detail
                self.assertEqual(d.get("context"),expected)
                self.assertLessEqual(len(json.dumps(d,ensure_ascii=True,separators=(",",":"))),512)


    @unittest.skipUnless(workspace.capture_capability().available,"secure live capture unavailable")
    def test_native_propose_only_region_and_structured_rejection(self):
        root=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            tmp=Path(temp);repo=tmp/"project";repo.mkdir()
            boundary=b"left = 2\r\n"
            src=b"#"+b"."*(1597-len(boundary))+b"\r\n"+boundary+b"right = 22\r\n"
            subject=repo/"csvjson.py";subject.write_bytes(src)
            def request(command,*opts):
                r=subprocess.run([sys.executable,"-B","-m","harness",command,"--repo",str(repo),
                                  "--contract",str(root/"examples/csvjson/contract.json"),"--all",*map(str,opts)],
                                 cwd=tmp,capture_output=True,timeout=8,
                                 env={"PYTHONPATH":str(root/"src"),"PATH":os.defpath})
                return r.returncode,json.loads(r.stdout)
            rc,f=request("frame")
            self.assertEqual(rc,0,f)
            self.assertEqual(f["shown"],["v0:r1"])
            policy=f["messages"][0]["content"]
            self.assertIn('"action":"propose"',policy)
            self.assertNotIn('"action":"read"',policy)
            self.assertNotIn('"action":"decline"',policy)
            act=tmp/"wire.json"
            opts=["--action",act,"--base-digest",f["base"],"--contract-digest",f["contract"]]
            def propose(*ed):
                act.write_text(json.dumps({"action":"propose","edits":ed}))
                return request("propose",*opts)
            cross=change("v0:r1","left = 2\r\nright = 22","left = 3\r\nright = 23")
            rc,c=propose(cross)
            self.assertEqual(rc,0,c)
            got=workspace.apply_patch(workspace.capture(repo,["csvjson.py"],["csvjson.py"]),c["diagnostic_patch"])
            self.assertEqual(got.files["csvjson.py"].data,src.replace(cross["old"].encode(),cross["new"].encode()))
            rc,fail=propose(cross,change("v0:r1","2","NEVER_ECHO_SUBMITTED_TEXT"))
            self.assertNotEqual(rc,0,fail)
            d=fail["edit_diagnostic"]
            self.assertEqual((d["reason"],d["span"],d["edit"],d["count"],d["applied"]),
                             ("anchor_ambiguous","v0:r1",2,3,False))
            self.assertNotIn("NEVER_ECHO_SUBMITTED_TEXT",json.dumps(fail))
            self.assertNotIn("diagnostic_patch",fail)
            self.assertEqual(subject.read_bytes(),src)
