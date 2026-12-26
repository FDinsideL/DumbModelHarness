"""Owner-region display is presentation only, including reissued exact anchors."""
import hashlib,json,unittest
from harness import engine,line_edits as le,workspace as ws
from harness.contract import Contract

PATH="neutral.py"
HEAD=b"# protected heading\n"
BODY=b"def transform(x):\n    return x + 1\n"
TAIL=b"# protected tail\n"
RAW=HEAD+BODY+TAIL
EDITABLE="editable; changes limited to owner_edit_regions, never entire span by default"
GAP="read-only context; outside owner_edit_regions; no editable bytes in this span"
def gap_rows(sep=b"\n"):
    rows=[]
    for i in range(48):
        prefix=f"row {i:02d} \u00e9 ".encode()
        rows.append(prefix+b"x"*(100-len(prefix)-len(sep))+sep)
    return rows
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
        # No scope-label change for pathwide, full-file and actual read-only context.
        raw=b"".join(gap_rows())
        for owner,anchored in ((False,False),(False,True),(True,True)):
            s,c=fixture(raw,0,len(raw),owner=owner)
            _,parts=display(s,c,anchored=anchored)
            self.assertTrue(all(GAP not in text for text in parts.values()))
            self.assertTrue(all("; editable" in text for text in parts.values()))
            self.assertTrue(all((EDITABLE in text)==owner for text in parts.values()))
        s,c=fixture(raw,2000,2100,extra=True)
        _,parts=display(s,c)
        actual_readonly=[text for text in parts.values() if text.startswith("extra.py ")]
        self.assertEqual(actual_readonly,["extra.py bytes 0:12; read-only\n# read only\n"])
        s,c=fixture(raw,0,len(raw))
        full=engine.diagnostic(s,c,(),all_spans=True,anchored=True,proposal_only=True,line_ranges=True)
        self.assertIn("v0:r1",full["shown"])
        self.assertEqual(full["messages"][1]["content"].count(EDITABLE),len(full["shown"]))
        self.assertNotIn(GAP,full["messages"][1]["content"])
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
        self.assertEqual(len(GAP.encode()),len(EDITABLE.encode()))
        # Fixed 100-byte physical rows, 16 per native chunk, with a positive gap
        # before and after the one fully authorized row.
        for sep in (b"\n",b"\r\n"):
            raw=b"".join(gap_rows(sep))
            s,c=fixture(raw,2000,2100)
            reads=("v0:s2","v0:s3")
            spans,shown=engine.external_view(s,c.edit_paths,None,reads,0)
            self.assertEqual([(v.start,v.stop) for v in spans.values()],
                             [(0,1600),(1600,3200),(3200,4800)])
            for numbered in (False,True):
                with self.subTest(sep=sep,numbered=numbered):
                    result=engine.diagnostic(s,c,reads,anchored=True,proposal_only=True,line_ranges=numbered)
                    self.assertEqual(result["shown"],sorted(shown))
                    user=result["messages"][1]["content"]
                    self.assertEqual(user.count(GAP),2)
                    self.assertEqual(user.count(EDITABLE),1)
                    self.assertEqual(len(user.encode()),len(user.replace(GAP,EDITABLE).encode()))
                    issued=engine.range_views(s,c,s.digest,spans,shown) if numbered else {}
                    self.assertEqual(result.get("line_view_ids",[]),sorted(issued))
                    if not numbered:
                        parts=json.loads(user.splitlines()[1])["spans"]
                    for key,v in spans.items():
                        expected=EDITABLE if key=="v0:s2" else GAP
                        name=f"{v.path} bytes {v.start}:{v.stop}; {expected}"+(
                            "; EOF" if v.eof else "; final separator protected")
                        if numbered:
                            view=next(w for w in issued.values() if w.start==v.start)
                            eol="LF" if sep==b"\n" else "CRLF"
                            name+=f"; EOL={eol}:16; span={key} view={view.id}"
                            exact=name+"\n"+le.render_view(view,include_path=False)
                            self.assertIn(f'[SOURCE DATA "{key}"; {len(exact.encode())} UTF-8 bytes]\n'+exact,user)
                        else:
                            self.assertEqual(parts[key],name+"\n"+v.old.decode())
        # Half-open physical chunks touching a closed owner interval remain
        # unchanged labels. An insertion at the shared seam remains visible.
        raw=b"".join(gap_rows())
        for a,b,op,writable in ((1600,1700,"replace",{"v0:s1","v0:s2"}),
                                (3100,3200,"replace",{"v0:s2","v0:s3"}),
                                (1600,1600,"insert",{"v0:s1","v0:s2"})):
            with self.subTest(a=a,b=b,op=op):
                s,c=fixture(raw,a,b,op)
                r=engine.diagnostic(s,c,("v0:s2","v0:s3"),anchored=True,proposal_only=True)
                parts=json.loads(r["messages"][1]["content"].splitlines()[1])["spans"]
                self.assertEqual({k for k,t in parts.items() if EDITABLE in t},writable)
                self.assertEqual({k for k,t in parts.items() if GAP in t},set(parts)-writable)
        # Reissued current geometry must not use the stale original stop.
        s,c=fixture(raw,2000,2100)
        cur=ws.Snapshot({PATH:ws.FileEntry(raw[:2000]+raw[2000:2100]*17+raw[2100:],0o644)},s.editable)
        grants=ws.enforce_regions(s,cur,c)
        self.assertEqual((grants[0]["original_stop"],grants[0]["current_stop"]),(2100,3700))
        spans,shown=engine.external_view(cur,c.edit_paths,PATH,("v1:s2","v1:s3"),1)
        for key in ("v1:s1","v1:s2","v1:s3"):
            self.assertIn(key,shown)
        f=engine.make_frame(c,spans,shown,anchored=True,proposal_only=True,owner_regions=grants)
        parts=json.loads(f.messages()[1]["content"].splitlines()[1])["spans"]
        self.assertIn(GAP,parts["v1:s1"])
        self.assertIn(EDITABLE,parts["v1:s3"])
        self.assertNotIn(GAP,parts["v1:s3"])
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
        # Same existing literal and numbered proposals still apply or deny
        # solely by the exact owner scope, not the presentation label.
        for sep in (b"\n",b"\r\n"):
            rows=gap_rows(sep);raw=b"".join(rows)
            s,c=fixture(raw,2000,2100)
            reads=("v0:s2","v0:s3")
            for numbered in (False,True):
                def edit(i):
                    old=rows[i][:-len(sep)]
                    new=old.replace(b"x",b"y",1)
                    chunk=i//16
                    if numbered:
                        view=le.issue(s,c,s.digest,PATH,chunk*1600,(chunk+1)*1600)
                        return {"view":view.id,"first":i%16+1,"last":i%16+1,"new_lines":[new.decode()]}
                    return {"span":f"v0:s{chunk+1}","old":old.decode(),"new":new.decode()}
                def call(i):
                    return engine.diagnostic(s,c,reads,anchored=True,proposal_only=True,line_ranges=numbered,
                        expected_base=s.digest,expected_contract=c.digest,
                        action=json.dumps({"action":"propose","edits":[edit(i)]}))
                with self.subTest(sep=sep,numbered=numbered):
                    result=call(20)
                    draft=ws.apply_patch(s,result["diagnostic_patch"])
                    self.assertEqual(draft.files[PATH],ws.FileEntry(raw[:2000]+rows[20].replace(b"x",b"y",1)+raw[2100:],0o644))
                    self.assertEqual(result["observed_checks"],0)
                    self.assertEqual(ws.apply_patch(draft,ws.patch(draft,s)),s)
                    for i in (0,40):
                        with self.assertRaisesRegex(ws.ScopeDenied,"protected_bytes_changed"):
                            call(i)
                    self.assertEqual(s.files[PATH],ws.FileEntry(raw,0o644))

if __name__=="__main__":unittest.main()
