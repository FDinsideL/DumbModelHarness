"""Owner-region display is presentation only, including reissued exact anchors."""
import hashlib,json,unittest
from harness import engine,workspace as ws
from harness.contract import Contract

PATH="neutral.py"
HEAD=b"# protected heading\n"
BODY=b"def transform(x):\n    return x + 1\n"
TAIL=b"# protected tail\n"
RAW=HEAD+BODY+TAIL
def h(b):return hashlib.sha256(b).hexdigest()
def fixture(raw=RAW,a=len(HEAD),b=len(HEAD)+len(BODY),op="replace",extra=False,owner=True):
    files={PATH:ws.FileEntry(raw,0o644)}
    if extra:files["extra.py"]=ws.FileEntry(b"# read only\n",0o644)
    s=ws.Snapshot(files,frozenset({PATH}))
    d=json.loads(Contract.from_request("Change the selected existing calculation only; surrounding bytes unchanged.",
        read_paths=sorted(files),edit_paths=[PATH]).canonical_json())
    if owner:d["scope"]["edit_regions"]=[{"path":PATH,"start":a,"stop":b,"source_sha256":h(raw),"mode":0o644,"operation":op,"source_id":"request"}]
    return s,Contract.from_dict(d)
def display(s,c,**opts):
    args={"all_spans":True,"anchored":True,"proposal_only":True,"line_ranges":False};args.update(opts)
    r=engine.diagnostic(s,c,(),**args)
    vals=json.loads(r["messages"][1]["content"].splitlines()[1])["spans"]
    return r,vals
def propose(s,c,edits,**opts):
    args={"all_spans":True,"anchored":True,"proposal_only":True,"line_ranges":False,
          "expected_base":s.digest,"expected_contract":c.digest};args.update(opts)
    return engine.diagnostic(s,c,(),action=json.dumps({"action":"propose","edits":edits}),**args)

class OwnerRegionLabel(unittest.TestCase):
    def test_full_label_exact_source_and_aligned_lines(self):
        s,c=fixture();r,parts=display(s,c)
        self.assertEqual(r["shown"],["v0:r1"])
        header,raw=parts["v0:r1"].split("\n",1)
        a,b=len(HEAD),len(HEAD)+len(BODY)
        self.assertIn(f"owner replace only current UTF-8 bytes {a}:{b} (local lines 2..3 inclusive)",header)
        self.assertIn("all other bytes must remain identical; old may quote unchanged context",header)
        self.assertEqual(raw.encode(),RAW)
        self.assertNotIn("; editable;",header)
    def test_no_new_default_labels(self):
        s,c=fixture()
        for opts in ({"all_spans":False},{"line_ranges":True},{"anchored":False},{"proposal_only":False}):
            with self.subTest(opts=opts):
                self.assertNotIn("owner replace only current UTF-8 bytes",json.dumps(engine.diagnostic(s,c,(),**{**{"all_spans":True,"anchored":True,"proposal_only":True,"line_ranges":False},**opts})["messages"]))
    def test_unsupported_scope_modes_keep_legacy_label(self):
        u=[fixture(owner=False),fixture(a=0,b=len(RAW)),fixture(a=len(HEAD)+1),fixture(b=len(HEAD)+len(BODY)-1),
           fixture(a=len(HEAD),b=len(HEAD),op="insert"),fixture(op="delete"),fixture(extra=True)]
        for raw,head,body in [(RAW.replace(b"\n",b"\r\n"),HEAD.replace(b"\n",b"\r\n"),BODY.replace(b"\n",b"\r\n")),
                              (RAW.replace(b"\n",b"\r"),HEAD.replace(b"\n",b"\r"),BODY.replace(b"\n",b"\r"))]:
            u.append(fixture(raw,len(head),len(head)+len(body)))
        for s,c in u:
            with self.subTest(c=c.digest):
                self.assertNotIn("owner replace only current UTF-8 bytes",json.dumps(display(s,c)[1]))
    def test_partial_read_and_lost_current_alignment(self):
        head=b"# longer protected prefix with many lines\n"*50
        raw=head+BODY+TAIL;s,c=fixture(raw,len(head),len(head)+len(BODY))
        frame=engine.diagnostic(s,c,(),anchored=True,proposal_only=True)
        self.assertNotIn("owner replace only current UTF-8 bytes",json.dumps(frame["messages"]))
        self.assertTrue(frame.get("unissued_spans"))
        s,c=fixture()
        cur=ws.Snapshot({PATH:ws.FileEntry(HEAD+BODY.rstrip(b"\n")+TAIL,0o644)},s.editable)
        grant=ws.enforce_regions(s,cur,c)
        spans,shown=engine.external_view(cur,c.edit_paths,PATH,(),1,all_spans=True,anchored=True)
        f=engine.make_frame(c,spans,shown,anchored=True,proposal_only=True,owner_regions=grant,owner_full_label=True)
        self.assertNotIn("owner replace only current UTF-8 bytes",json.dumps(f.messages()))
    def test_eof_no_newline_line_boundary(self):
        raw=HEAD+BODY.rstrip(b"\n");s,c=fixture(raw,len(HEAD),len(raw));r,parts=display(s,c)
        self.assertIn("local lines 2..3 inclusive",parts["v0:r1"].split("\n",1)[0])
        self.assertEqual(parts["v0:r1"].split("\n",1)[1].encode(),raw)
    def test_unicode_byte_not_character_offsets(self):
        head="# é 한글\n".encode();raw=head+BODY+TAIL;s,c=fixture(raw,len(head),len(head)+len(BODY))
        x=display(s,c)[1]["v0:r1"].split("\n",1)[0]
        self.assertIn(f"bytes {len(head)}:{len(head)+len(BODY)} (local lines 2..3 inclusive)",x)
    def test_context_anchor_unchanged_and_scope_rejections(self):
        s,c=fixture()
        prev=HEAD+BODY;new=prev.replace(b"x + 1",b"x + 22")
        result=propose(s,c,[{"span":"v0:r1","old":prev.decode(),"new":new.decode()}])
        patched=ws.apply_patch(s,result["diagnostic_patch"])
        self.assertEqual(patched.files[PATH].data,RAW.replace(b"x + 1",b"x + 22"))
        self.assertEqual(patched.files[PATH].mode,0o644)
        self.assertEqual(ws.apply_patch(patched,ws.patch(patched,s)),s)
        with self.assertRaisesRegex(ws.ScopeDenied,"protected_bytes_changed"):
            propose(s,c,[{"span":"v0:r1","old":HEAD.decode(),"new":"# changed protected heading\n"}])
        with self.assertRaisesRegex(ValueError,"stale"):
            propose(s,c,[{"span":"v0:r1","old":"x + 1","new":"x + 2"}],expected_base="0"*64)
        with self.assertRaisesRegex(ValueError,"stale"):
            propose(s,c,[{"span":"v0:r1","old":"x + 1","new":"x + 2"}],expected_contract="0"*64)
        with self.assertRaisesRegex(ValueError,"anchors_overlap"):
            propose(s,c,[{"span":"v0:r1","old":"return x + 1","new":"return x + 2"},{"span":"v0:r1","old":"x + 1","new":"x + 3"}])
        self.assertEqual(s.files[PATH].data,RAW)

if __name__=="__main__":unittest.main()
