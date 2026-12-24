"""Owner-region display is presentation only, including reissued exact anchors."""
import hashlib,json,unittest
from harness import anchors,engine,model,workspace as ws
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

def visible(messages):
    return json.loads(messages[1]["content"].split("\n",1)[0])["visible_cases"]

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
        self.assertEqual(visible(r["messages"])["owner_edit_regions"]["shown_replace_text"],{"v0:r1":BODY.decode()})
    def test_no_new_default_labels(self):
        s,c=fixture()
        for opts in ({"all_spans":False},{"line_ranges":True},{"anchored":False},{"proposal_only":False}):
            with self.subTest(opts=opts):
                messages=json.dumps(engine.diagnostic(s,c,(),**{**{"all_spans":True,"anchored":True,"proposal_only":True,"line_ranges":False},**opts})["messages"])
                self.assertNotIn("owner replace only current UTF-8 bytes",messages)
                self.assertNotIn("shown_replace_text",messages)
    def test_unsupported_scope_modes_keep_legacy_label(self):
        u=[fixture(owner=False),fixture(a=0,b=len(RAW)),fixture(a=len(HEAD)+1),fixture(b=len(HEAD)+len(BODY)-1),
           fixture(a=len(HEAD),b=len(HEAD),op="insert"),fixture(op="delete"),fixture(extra=True)]
        for raw,head,body in [(RAW.replace(b"\n",b"\r\n"),HEAD.replace(b"\n",b"\r\n"),BODY.replace(b"\n",b"\r\n")),
                              (RAW.replace(b"\n",b"\r"),HEAD.replace(b"\n",b"\r"),BODY.replace(b"\n",b"\r"))]:
            u.append(fixture(raw,len(head),len(head)+len(body)))
        for s,c in u:
            with self.subTest(c=c.digest):
                r,parts=display(s,c)
                self.assertNotIn("owner replace only current UTF-8 bytes",json.dumps(parts))
                self.assertNotIn("shown_replace_text",json.dumps(r["messages"]))
    def test_partial_read_and_lost_current_alignment(self):
        head=b"# longer protected prefix with many lines\n"*50
        raw=head+BODY+TAIL;s,c=fixture(raw,len(head),len(head)+len(BODY))
        frame=engine.diagnostic(s,c,(),anchored=True,proposal_only=True)
        self.assertNotIn("owner replace only current UTF-8 bytes",json.dumps(frame["messages"]))
        self.assertNotIn("shown_replace_text",json.dumps(frame["messages"]))
        self.assertTrue(frame.get("unissued_spans"))
        s,c=fixture()
        cur=ws.Snapshot({PATH:ws.FileEntry(HEAD+BODY.rstrip(b"\n")+TAIL,0o644)},s.editable)
        grant=ws.enforce_regions(s,cur,c)
        spans,shown=engine.external_view(cur,c.edit_paths,PATH,(),1,all_spans=True,anchored=True)
        f=engine.make_frame(c,spans,shown,anchored=True,proposal_only=True,owner_regions=grant,owner_full_label=True)
        self.assertNotIn("owner replace only current UTF-8 bytes",json.dumps(f.messages()))
        self.assertNotIn("shown_replace_text",json.dumps(f.messages()))
    def test_eof_no_newline_line_boundary(self):
        raw=HEAD+BODY.rstrip(b"\n");s,c=fixture(raw,len(HEAD),len(raw));r,parts=display(s,c)
        self.assertIn("local lines 2..3 inclusive",parts["v0:r1"].split("\n",1)[0])
        self.assertEqual(parts["v0:r1"].split("\n",1)[1].encode(),raw)
        self.assertEqual(visible(r["messages"])["owner_edit_regions"]["shown_replace_text"],{"v0:r1":BODY.rstrip(b"\n").decode()})
    def test_unicode_byte_not_character_offsets(self):
        head="# é 한글\n".encode();raw=head+BODY+TAIL;s,c=fixture(raw,len(head),len(head)+len(BODY))
        x=display(s,c)[1]["v0:r1"].split("\n",1)[0]
        self.assertIn(f"bytes {len(head)}:{len(head)+len(BODY)} (local lines 2..3 inclusive)",x)

    def test_literal_excerpt_uses_current_validated_bytes(self):
        head="# é 한글\n".encode();body='def value():\n\treturn "한글\\\\a"\n'.encode()
        raw=head+body+TAIL;s,c=fixture(raw,len(head),len(head)+len(body))
        r,parts=display(s,c)
        self.assertEqual(visible(r["messages"])["owner_edit_regions"]["shown_replace_text"],{"v0:r1":body.decode()})
        self.assertEqual(parts["v0:r1"].split("\n",1)[1].encode(),raw)
        new_body=body.replace("한글".encode(),"더 긴 단어".encode())
        cur=ws.Snapshot({PATH:ws.FileEntry(head+new_body+TAIL,0o644)},s.editable)
        owner=ws.enforce_regions(s,cur,c)
        spans,shown=engine.external_view(cur,c.edit_paths,PATH,(),1,all_spans=True,anchored=True)
        f=engine.make_frame(c,spans,shown,anchored=True,proposal_only=True,owner_regions=owner,owner_full_label=True)
        reg=visible(f.messages())["owner_edit_regions"]
        self.assertEqual(reg["shown_replace_text"],{"v1:r1":new_body.decode()})
        self.assertEqual(reg["grants"][0]["current_stop"],len(head)+len(new_body))
        self.assertNotIn(body.decode(),reg["shown_replace_text"].values())
        with self.assertRaisesRegex(ws.ScopeDenied,"stale_original_pin"):
            engine.diagnostic(cur,c,(),all_spans=True,anchored=True,proposal_only=True)
        with self.assertRaisesRegex(ws.ScopeDenied,"invalid_original_boundary"):
            bad_s,bad_c=fixture(raw,head.index("é".encode())+1,len(head)+len(body))
            display(bad_s,bad_c)

    def test_excerpt_does_not_disclose_unshown_grant(self):
        head=b"# protected prefix long enough for an unissued source window\n"*50
        body=b"# ONLY_IN_UNSHOWN_OWNER_SLICE\n"+BODY
        s,c=fixture(head+body+TAIL,len(head),len(head)+len(body))
        frame=engine.diagnostic(s,c,(),anchored=True,proposal_only=True)
        msg=json.dumps(frame["messages"])
        self.assertTrue(frame["unissued_spans"])
        self.assertNotIn("ONLY_IN_UNSHOWN_OWNER_SLICE",msg)
        self.assertNotIn("shown_replace_text",msg)

    def test_excerpt_budget_at_actual_full_message_boundary(self):
        s,c=fixture();grant=ws.enforce_regions(s,s,c)
        spans,shown=engine.external_view(s,c.edit_paths,PATH,(),0,all_spans=True,anchored=True)
        def frame(n):
            return engine.make_frame(c,spans,shown,{"padding":"x"*n},anchored=True,proposal_only=True,owner_regions=grant,owner_full_label=True)
        def stock(f):
            first,second=map(json.loads,f.messages()[1]["content"].split("\n"))
            first["visible_cases"]["owner_edit_regions"].pop("shown_replace_text",None)
            return model.compose_frame(first["intent"],first["visible_cases"],second["spans"],second["witness"],anchored=True,proposal_only=True)
        f=frame(0);delta=f.prompt_bytes-stock(f).prompt_bytes
        self.assertGreater(delta,0)
        n=model.DEFAULT_INPUT_BYTE_LIMIT-f.prompt_bytes
        for filler,has_excerpt in ((n,True),(n+1,False),(n+delta,False)):
            with self.subTest(filler=filler):
                checked=frame(filler)
                self.assertEqual(checked.prompt_bytes,sum(len(m["content"].encode()) for m in checked.messages()))
                self.assertEqual("shown_replace_text" in visible(checked.messages())["owner_edit_regions"],has_excerpt)
                self.assertLessEqual(checked.prompt_bytes,model.DEFAULT_INPUT_BYTE_LIMIT)
                if not has_excerpt:self.assertEqual(checked,stock(checked))
        self.assertEqual(frame(n).prompt_bytes,model.DEFAULT_INPUT_BYTE_LIMIT)
        self.assertEqual(frame(n+delta).prompt_bytes,model.DEFAULT_INPUT_BYTE_LIMIT)
        with self.assertRaisesRegex(model.ModelError,"input byte limit exceeded"):
            frame(n+delta+1)

    def test_serialized_excerpt_bound_not_raw_size_or_truncation(self):
        # Use separate stdlib JSON sizing: the field overhead and escaping count too.
        compact=lambda x:json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
        overhead=lambda b:len(compact({"grants":[],"shown_replace_text":{"v0:r1":b.decode()}}))-len(compact({"grants":[]}))
        seed='# 한글 "quote" \\\t\n'.encode()
        width=anchors.MAX_ANCHOR_BYTES
        self.assertEqual(width,4000)
        for cost in (width,width+1):
            body=seed[:-1]+b"x"*(cost-overhead(seed))+b"\n"
            self.assertEqual(overhead(body),cost)
            self.assertLess(len(body),width)
            s,c=fixture(HEAD+body+TAIL,len(HEAD),len(HEAD)+len(body))
            r,parts=display(s,c)
            first,second=map(json.loads,r["messages"][1]["content"].split("\n"))
            grants=first["visible_cases"]["owner_edit_regions"]
            actual=grants.pop("shown_replace_text",None)
            self.assertEqual(actual,{"v0:r1":body.decode()} if cost==width else None)
            self.assertEqual(parts["v0:r1"].split("\n",1)[1].encode(),HEAD+body+TAIL)
            stock=model.compose_frame(first["intent"],first["visible_cases"],second["spans"],second["witness"],anchored=True,proposal_only=True)
            actual_bytes=sum(len(m["content"].encode()) for m in r["messages"])
            self.assertEqual(actual_bytes-stock.prompt_bytes,width if cost==width else 0)
            if actual is None:self.assertEqual(r["messages"],stock.messages())
        # Small raw control text can expand above the cap; large grants also remain fully readable once.
        for body,options in ((b"\x01"*800+b"\n",{}),(b"# chosen text\n"*1400,{"large_view":True})):
            self.assertGreater(overhead(body),width)
            s,c=fixture(HEAD+body+TAIL,len(HEAD),len(HEAD)+len(body));r,parts=display(s,c,**options)
            self.assertNotIn("shown_replace_text",visible(r["messages"])["owner_edit_regions"])
            self.assertEqual(parts["v0:r1"].split("\n",1)[1].encode(),HEAD+body+TAIL)

    def test_named_anchor_limit_preserves_existing_byte_grammar(self):
        for old,allowed in (("x"*4000,True),("x"*4001,False),("é"*2000,True),("é"*2000+"x",False)):
            action={"action":"propose","edits":[{"span":"v0:r1","old":old,"new":"other"}]}
            if allowed:self.assertEqual(anchors.parse_action(json.dumps(action)),action)
            else:
                with self.assertRaises(model.ModelError): anchors.parse_action(json.dumps(action))

    def test_same_looking_protected_rows_are_not_new_anchor_grants(self):
        left='same = "한글"\n'.encode();right=b"end = 2\n"
        head=HEAD+left;body=left+b"# unique writable context\n"+right;tail=right+TAIL
        raw=head+body+tail;s,c=fixture(raw,len(head),len(head)+len(body))
        r,parts=display(s,c)
        self.assertEqual(visible(r["messages"])["owner_edit_regions"]["shown_replace_text"],{"v0:r1":body.decode()})
        self.assertEqual(parts["v0:r1"].split("\n",1)[1].encode(),raw)
        for old,new in ((left,b"same = 'changed'\n"),(right,b"end = 3\n")):
            with self.subTest(old=old),self.assertRaisesRegex(model.ModelError,"anchor_ambiguous"):
                propose(s,c,[{"span":"v0:r1","old":old.decode(),"new":new.decode()}])
        changed=body.replace(left,b"same = 'changed'\n").replace(right,b"end = 3\n")
        # Both first and last authorized rows change. Quoted protected context must stay identical.
        point=propose(s,c,[{"span":"v0:r1","old":(head+body+tail).decode(),"new":(head+changed+tail).decode()}])
        patched=ws.apply_patch(s,point["diagnostic_patch"])
        self.assertEqual(patched.files[PATH],ws.FileEntry(head+changed+tail,0o644))
        self.assertEqual(ws.apply_patch(patched,ws.patch(patched,s)),s)
        for old,new in ((head,head.replace(left,b"same = 'changed'\n")),(tail,tail.replace(right,b"end = 3\n"))):
            with self.subTest(old=old),self.assertRaisesRegex(ws.ScopeDenied,"protected_bytes_changed"):
                propose(s,c,[{"span":"v0:r1","old":old.decode(),"new":new.decode()}])
        self.assertEqual(s.files[PATH].data,raw)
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
