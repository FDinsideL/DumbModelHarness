"""Neutral proposal/controller disclosure tests; metadata is not authorization."""
from hashlib import sha256
import json, unittest
from unittest.mock import patch

from harness import anchors, engine, line_edits, model, range_packet, repair, verify, workspace as ws
from harness.contract import Contract


def fixture(n=3, rows=5, sep=b'\n', scoped=False, *, section='x'*72, comment=''):
    paths=['pkg/section_'+section+f'/m{i:02d}.py' for i in range(n)]
    files={}
    for i,path in enumerate(paths):
        lines=[]
        for j in range(rows):
            mark=(f'# window-{i:02d}-{j:02d}'+comment).encode()
            lines.append(mark+b'.'*(1600-len(mark)-len(sep))+sep)
        files[path]=ws.FileEntry(b''.join(lines),0o640 if i==0 else 0o600)
    b=ws.Snapshot(files,frozenset(paths[:1]))
    d=json.loads(Contract.from_request('Change only the requested marker',read_paths=paths,edit_paths=paths[:1]).canonical_json())
    d['cases']=[dict(id='change',kind='change',argv=['python',paths[0],'change'],stdout='new\n',exit_code=0,source_id='request'),dict(id='keep',kind='preserve',argv=['python',paths[0],'keep'],stdout='stable\n',exit_code=0,source_id='request')]
    if scoped:
        raw=files[paths[0]].data
        d['scope']['edit_regions']=[dict(path=paths[0],start=0,stop=len(b'# window-00-00'),operation='replace',mode=files[paths[0]].mode,source_sha256=sha256(raw).hexdigest(),source_id='request')]
    return b,Contract.from_dict(d)


def required_entry_fixture(*, single=False, intent=None):
    if intent is None:
        intent=("Update the client protocol default and keep the legacy reference." if single
                else "Update both protocol defaults and keep the legacy reference.")
    guide,client,server="a_reference.py","b_client.py","c_server.py"
    files={guide:ws.FileEntry(b"# reference\nLEGACY_PROTOCOL = 1\n",0o444),
           client:ws.FileEntry("# client café\r\nDEFAULT_PROTOCOL = 1\r\n".encode(),0o640)}
    if not single:
        files[server]=ws.FileEntry(b"# server\nDEFAULT_PROTOCOL = 1",0o600)
    b=ws.Snapshot(files,frozenset(p for p in files if p!=guide))
    d=json.loads(Contract.from_request(intent,read_paths=list(files),edit_paths=sorted(b.editable)).canonical_json())
    d["cases"]=[dict(id="keep",kind="preserve",argv=["python",guide],stdout="1\n",exit_code=0,source_id="request")]
    d["cases"] += [dict(id=f"change-{i}",kind="change",argv=["python",p],stdout="2\n",exit_code=0,source_id="request")
                   for i,p in enumerate(sorted(b.editable))]
    return b,d


def frame(b,c,reads=(),**opts):
    return engine.diagnostic(b,c,reads,proposal_only=True,anchored=True,**opts)


def action(b,c,edits,reads=(),**opts):
    return frame(b,c,reads,action=json.dumps({'action':'propose','edits':edits}),expected_base=b.digest,expected_contract=c.digest,**opts)


def anchor(key,old,new):
    return dict(span=key,old=old,new=new)


def catalog(spans,shown):
    return {k:dict(path=s.path,start=s.start,stop=s.stop,path_editable=s.write,eof=s.eof) for k,s in spans.items() if k not in shown}


# Rebuild the exact previous presentation, without altering source selection
# or any admission function. This is a role-byte control, not a tokenizer.
def with_repeated_path(make):
    render=line_edits.render_view
    with patch.object(line_edits,'render_view',side_effect=lambda v,**kw:render(v)):
        return make()


class ProposalCatalogTests(unittest.TestCase):
    def _assert_path_only(self,current,legacy,spans,views,*,context_span=None):
        self.assertEqual({k:v for k,v in current.items() if k!='messages'},
                         {k:v for k,v in legacy.items() if k!='messages'})
        self.assertEqual(current['messages'][0],legacy['messages'][0])
        old=legacy['messages'][1]['content'].encode()
        rebuilt=old
        expected=0
        seen_context=False
        for v in views.values():
            key,=(k for k,s in spans.items() if (s.path,s.start,s.stop)==(v.path,v.start,v.stop))
            prefix=f'[SOURCE DATA "{key}"; '.encode()
            size_at=rebuilt.index(prefix)+len(prefix)
            delim=b' UTF-8 bytes]\n'
            size_end=rebuilt.index(delim,size_at)
            old_size=int(rebuilt[size_at:size_end])
            body_at=size_end+len(delim)
            body=rebuilt[body_at:body_at+old_size]
            # Only remove the path from the adjacent duplicate bracket label.
            original=f'; span={key} view={v.id}\n[{v.id} {v.path} relative lines; N| is display only]'.encode()
            compact=f'; span={key} view={v.id}\n[{v.id} relative lines; N| is display only]'.encode()
            self.assertEqual(body.count(original),1)
            access='editable'
            if key==context_span:
                seen_context=True
                access='read-only context; outside owner_edit_regions; no editable bytes in this span'
            self.assertIn(f'{v.path} bytes {v.start}:{v.stop}; {access}'.encode(),body)
            self.assertIn(line_edits.render_view(v).encode(),body)
            new_body=body.replace(original,compact,1)
            self.assertEqual(old_size-len(new_body),len(v.path.encode())+1)
            new_size=str(len(new_body)).encode()
            expected+=len(v.path.encode())+1+size_end-size_at-len(new_size)
            rebuilt=rebuilt[:size_at]+new_size+delim+new_body+rebuilt[body_at+old_size:]
        self.assertTrue(context_span is None or seen_context)
        self.assertEqual(current['messages'][1]['content'].encode(),rebuilt)
        self.assertEqual(len(old)-len(rebuilt),expected)
        return expected

    def test_large_catalog_not_in_proposal_prompt_or_budget(self):
        b,c=fixture(30,20)
        spans,shown=engine.external_view(b,c.edit_paths,c.edit_paths[0],[],0,anchored=True)
        self.assertEqual(len(spans),600)
        r=frame(b,c)
        self.assertEqual(r['unissued_spans'],catalog(spans,shown))
        msg=r['messages'][1]['content']
        intent,work=map(json.loads,msg.split('\n'))
        self.assertEqual(set(work['spans']),shown)
        self.assertTrue(all(p in intent['visible_cases']['owner_scope']['editable'] or p in intent['visible_cases']['owner_scope']['read_only'] for p in b.files))
        self.assertNotIn('window-00-01',msg)
        self.assertNotIn('not issued for this proposal',msg)
        packet=model.LocalAdapter('http://127.0.0.1:1','neutral')._body(
            engine.make_frame(c,spans,shown,anchored=True,proposal_only=True),128)
        self.assertEqual(packet['messages'],r['messages'])
        self.assertNotIn('unissued_spans',json.dumps(packet))
        p=action(b,c,[anchor('v0:s1','# window-00-00','# selected')])
        after=ws.apply_patch(b,p['diagnostic_patch'])
        path=c.edit_paths[0]
        self.assertEqual(after.files[path],ws.FileEntry(b.files[path].data.replace(b'# window-00-00',b'# selected'),0o640))
        self.assertEqual({k:v for k,v in after.files.items() if k!=path},{k:v for k,v in b.files.items() if k!=path})
        self.assertNotIn('unissued_spans',p)
        self.assertNotIn('messages',p)
        self.assertEqual(p['observed_checks'],0)

    def test_controller_reissues_exact_id_and_limited_view(self):
        b,c=fixture()
        r=frame(b,c)
        key='v0:s2'
        self.assertTrue(r['unissued_spans'][key]['path_editable'])
        denied=anchor(key,'# window-00-01','# chosen')
        with self.assertRaisesRegex(anchors.AnchorError,'span_not_issued'):
            action(b,c,[denied])
        read=frame(b,c,[key],line_ranges=True)
        self.assertNotIn(key,read['unissued_spans'])
        self.assertEqual(read['shown'],['v0:s1',key])
        self.assertIn('# window-00-01',read['messages'][1]['content'])
        self.assertNotIn('# window-00-02',read['messages'][1]['content'])
        self.assertEqual(ws.apply_patch(b,action(b,c,[denied],[key],line_ranges=True)['diagnostic_patch']).files[c.edit_paths[0]].data,b.files[c.edit_paths[0]].data.replace(b'# window-00-01',b'# chosen'))
        ro='v0:s6'
        self.assertFalse(r['unissued_spans'][ro]['path_editable'])
        self.assertIn('# window-01-00',frame(b,c,[ro])['messages'][1]['content'])
        with self.assertRaisesRegex(anchors.AnchorError,'span_not_issued'):
            action(b,c,[anchor(ro,'# window-01-00','# forbidden')],[ro])
        for reads in [[key,key],[key,'v0:s3','v0:s4'],['v0:s99']]:
            with self.assertRaises(ValueError):frame(b,c,reads)
        with self.assertRaisesRegex(ValueError,'stale base'):
            frame(b,c,action=json.dumps({'action':'propose','edits':[denied]}),expected_base='0'*64,expected_contract=c.digest)
        with self.assertRaisesRegex(anchors.AnchorError,'overlap'):
            action(b,c,[denied,denied],[key])

        # A case-free proposal retains its initial read-only guide and adds
        # the one complete writable target if the existing frame cap permits.
        guide,target='a-guide.py','z-settings.py'
        raw=b'# keep header\nrate = 1\n# keep footer\n'
        files={guide:ws.FileEntry(b'# owner reference\n',0o444),target:ws.FileEntry(raw,0o640)}
        b=ws.Snapshot(files,frozenset({target}))
        c=Contract.from_request('Change rate to 2; keep all other bytes unchanged.',read_paths=[guide,target],edit_paths=[target])
        spans,initial=engine.external_view(b,c.edit_paths,None,(),0,anchored=True)
        self.assertEqual(initial,{'v0:s1'})  # IDs retain their original ordering
        self.assertEqual((spans['v0:s1'].path,spans['v0:s2'].path),(guide,target))
        for scoped in (False,True):
            d=json.loads(c.canonical_json())
            if scoped:
                begin=raw.index(b'rate = 1')
                d['scope']['edit_regions']=[dict(path=target,start=begin,stop=begin+8,operation='replace',mode=0o640,source_sha256=sha256(raw).hexdigest(),source_id='request')]
            contract=Contract.from_dict(d)
            grants=ws.enforce_regions(b,b,contract)
            for anchored,ranged in ((True,False),(False,False),(True,True)):
                with self.subTest(scoped=scoped,anchored=anchored,ranged=ranged):
                    opts=dict(anchored=anchored,proposal_only=True,line_ranges=ranged)
                    r=engine.diagnostic(b,contract,(),**opts)
                    self.assertEqual(r['shown'],['v0:s1','v0:s2'])
                    self.assertNotIn('unissued_spans',r)
                    self.assertEqual(r,engine.diagnostic(b,contract,['v0:s2'],**opts))
                    issued=engine.range_views(b,contract,b.digest,spans,{'v0:s1','v0:s2'}) if ranged else {}
                    expected=engine.make_frame(contract,spans,{'v0:s1','v0:s2'},anchored=anchored,proposal_only=True,issued=issued,owner_regions=grants)
                    self.assertEqual(r['messages'],expected.messages())
                    if ranged:
                        view,=issued.values()
                        edits=[dict(view=view.id,first=2,last=2,new_lines=['rate = 2'])]
                    elif anchored:
                        edits=[anchor('v0:s2','rate = 1','rate = 2')]
                    else:
                        edits=[dict(span='v0:s2',replacement=raw.decode().replace('rate = 1','rate = 2'))]
                    p=engine.diagnostic(b,contract,(),action=json.dumps({'action':'propose','edits':edits}),expected_base=r['base'],expected_contract=r['contract'],**opts)
                    after=ws.apply_patch(b,p['diagnostic_patch'])
                    self.assertEqual((p['status'],p['observed_checks'],p['original_written']),('unverified',0,False))
                    self.assertEqual(after.files[target],ws.FileEntry(raw.replace(b'rate = 1',b'rate = 2'),0o640))
                    self.assertEqual(after.files[guide],b.files[guide])
                    self.assertEqual(ws.apply_patch(after,ws.patch(after,b)),b)
            if scoped:
                with self.assertRaises(ws.ScopeDenied):
                    action(b,contract,[anchor('v0:s2','# keep header','# changed')],['v0:s2'])
        self.assertEqual(frame(b,c,['v0:s2'])['shown'],['v0:s1','v0:s2'])
        self.assertEqual(frame(b,c,['v0:s1'])['shown'],['v0:s1'])
        self.assertEqual(frame(b,c,all_spans=True)['shown'],['v0:s1','v0:s2'])
        self.assertEqual(engine.diagnostic(b,c,(),anchored=True)['shown'],['v0:s1'])
        with self.assertRaisesRegex(anchors.AnchorError,'span_not_issued'):
            action(b,c,[anchor('v0:s1','# owner reference','# changed')],['v0:s2'])
        with self.assertRaisesRegex(anchors.AnchorError,'span_not_issued'):
            action(b,c,[anchor('v0:s2','rate = 1','rate = 2')],['v0:s1'])
        d=json.loads(c.canonical_json())
        d['cases']=[dict(id='keep',kind='preserve',argv=['python',guide],stdout='',exit_code=0,source_id='request')]
        self.assertEqual(frame(b,Contract.from_dict(d))['shown'],['v0:s1'])
        # No newly selected partial or ambiguous writable target.
        for data in (b'',b'# pad\n'*400,b'#'+b'x'*4100+b'\n'+raw):
            with self.subTest(target_bytes=len(data)):
                other=ws.Snapshot({**files,target:ws.FileEntry(data,0o640)},b.editable)
                self.assertEqual(frame(other,c)['shown'],['v0:s1'])
        extra='b-alternative.py'
        multi=ws.Snapshot({**files,extra:ws.FileEntry(raw,0o644)},frozenset({extra,target}))
        both=Contract.from_request(c.intent,read_paths=list(multi.files),edit_paths=[extra,target])
        self.assertEqual(frame(multi,both)['shown'],['v0:s1'])
        # The added default view is charged normally. Exactly at the cap
        # both views fit; one byte over preserves the prior read-only frame.
        short=Contract.from_request('x',read_paths=[guide,target],edit_paths=[target])
        full=engine.make_frame(short,spans,{'v0:s1','v0:s2'},anchored=True,proposal_only=True)
        count=65536-full.prompt_bytes+1
        for overflow in (0,1):
            with self.subTest(frame_cap_overflow=overflow):
                cap=Contract.from_request('x'*(count+overflow),read_paths=[guide,target],edit_paths=[target])
                r=frame(b,cap)
                if not overflow:
                    self.assertEqual(r,frame(b,cap,['v0:s2']))
                    self.assertEqual(sum(len(m['content'].encode()) for m in r['messages']),65536)
                else:
                    stock=engine.make_frame(cap,spans,{'v0:s1'},anchored=True,proposal_only=True)
                    self.assertEqual(r['messages'],stock.messages())
                    self.assertEqual(r['shown'],['v0:s1'])
                    self.assertEqual(r['unissued_spans'],catalog(spans,{'v0:s1'}))
                    with self.assertRaisesRegex(model.ModelError,'input byte limit'):
                        frame(b,cap,['v0:s2'])
                    with self.assertRaisesRegex(anchors.AnchorError,'span_not_issued'):
                        action(b,cap,[anchor('v0:s2','rate = 1','rate = 2')])
        self.assertEqual(b.files,files)

    def test_required_change_entries_default_matches_explicit_complete_views(self):
        old,new="DEFAULT_PROTOCOL = 1","DEFAULT_PROTOCOL = 2"
        for single in (True,False):
            b,d=required_entry_fixture(single=single)
            for reverse in (False,True):
                c=Contract.from_dict({**d,"cases":d["cases"][:1]+(d["cases"][:0:-1] if reverse else d["cases"][1:])})
                reads=[f"v0:s{i+2}" for i in range(len(b.editable))]
                for anchored,numbered in ((True,False),(False,False),(True,True)):
                    with self.subTest(single=single,reverse=reverse,anchored=anchored,numbered=numbered):
                        opts=dict(proposal_only=True,anchored=anchored,line_ranges=numbered)
                        r=engine.diagnostic(b,c,(),**opts)
                        self.assertEqual(r,engine.diagnostic(b,c,reads,**opts))
                        self.assertEqual(r["shown"],["v0:s1",*reads])
                        self.assertNotIn("unissued_spans",r)
                        paths=sorted(b.editable)
                        if numbered:
                            views=[line_edits.issue(b,c,b.digest,p,0,len(b.files[p].data)) for p in paths]
                            self.assertEqual(set(r["line_view_ids"]),{v.id for v in views})
                            edits=[dict(view=v.id,first=2,last=2,new_lines=[new]) for v in views]
                        elif anchored:
                            edits=[anchor(k,old,new) for k in reads]
                        else:
                            edits=[dict(span=k,replacement=b.files[p].data.decode().replace(old,new)) for k,p in zip(reads,paths)]
                        submit=dict(action=json.dumps(dict(action="propose",edits=edits)),expected_base=b.digest,expected_contract=c.digest)
                        p=engine.diagnostic(b,c,(),**opts,**submit)
                        self.assertEqual(p,engine.diagnostic(b,c,reads,**opts,**submit))
                        self.assertEqual((p["status"],p["observed_checks"],p["original_written"]),("unverified",0,False))
                        after=ws.apply_patch(b,p["diagnostic_patch"])
                        expected=ws.Snapshot({p:ws.FileEntry(e.data.replace(old.encode(),new.encode()),e.mode) if p in b.editable else e
                                              for p,e in b.files.items()},b.editable)
                        self.assertEqual(after,expected)
                        self.assertEqual(ws.apply_patch(after,ws.patch(after,b)),b)
                        self.assertEqual(b.files["a_reference.py"].mode,0o444)
                if not single:
                    # An explicit single read must not silently issue the second.
                    self.assertEqual(frame(b,c,["v0:s2"])["shown"],["v0:s1","v0:s2"])
                    self.assertEqual(frame(b,c,all_spans=True)["shown"],["v0:s1","v0:s2","v0:s3"])

    def test_required_change_entries_default_all_or_prior_selection(self):
        b,d=required_entry_fixture();c=Contract.from_dict(d)
        guide,client,server=sorted(b.files)
        keep,ca,cb=d["cases"]
        declarations=(
            [keep],[],[keep,ca],[keep,ca,{**cb,"required":False}],
            [keep,ca,{**cb,"argv":["python",guide,"other"]}],
        )
        for cases in declarations:
            ct=Contract.from_dict({**d,"cases":cases})
            self.assertEqual(frame(b,ct),frame(b,ct,["v0:s1"]))
        for raw in (b"",b"\xff",b"# binary marker\0\n",b"#"+b"x"*1598+b"\n"+b.files[client].data,
                    b"#"+b"x"*4100+b"\n"+b.files[client].data):
            t=ws.Snapshot({**b.files,client:ws.FileEntry(raw,b.files[client].mode)},b.editable)
            self.assertEqual(frame(t,c),frame(t,c,["v0:s1"]))
        regions=[dict(path=p,start=0,stop=len(b.files[p].data),operation="replace",mode=b.files[p].mode,
                      source_sha256=b.files[p].digest,source_id="request") for p in (client,server)]
        full=Contract.from_dict({**d,"scope":{**d["scope"],"edit_regions":regions}})
        self.assertEqual(frame(b,full),frame(b,full,["v0:s2","v0:s3"]))
        partial=[{**regions[0],"start":b.files[client].data.index(b"DEFAULT_PROTOCOL")},regions[1]]
        ct=Contract.from_dict({**d,"scope":{**d["scope"],"edit_regions":partial}})
        self.assertEqual(frame(b,ct),frame(b,ct,["v0:s1"]))
        with self.assertRaises(ws.ScopeDenied):
            action(b,ct,[anchor("v0:s2","# client café","# changed outside"),anchor("v0:s3","DEFAULT_PROTOCOL = 1","DEFAULT_PROTOCOL = 2")],["v0:s2","v0:s3"])
        with self.assertRaises(anchors.AnchorError):
            action(b,c,[anchor("v0:s2","DEFAULT_PROTOCOL = 1","DEFAULT_PROTOCOL = 2"),
                        anchor("v0:s1","LEGACY_PROTOCOL = 1","LEGACY_PROTOCOL = 2")])
        # Compute the exact existing complete frame cap, without inventing a
        # new byte limit or falling back to a partially selected target.
        _,short=required_entry_fixture(intent="x");sc=Contract.from_dict(short)
        count=65536-sum(len(m["content"].encode()) for m in frame(b,sc,["v0:s2","v0:s3"])["messages"])+1
        for overflow in (0,1):
            _,bound=required_entry_fixture(intent="x"*(count+overflow));bc=Contract.from_dict(bound)
            r=frame(b,bc)
            if not overflow:
                self.assertEqual(r,frame(b,bc,["v0:s2","v0:s3"]))
                self.assertEqual(sum(len(m["content"].encode()) for m in r["messages"]),65536)
            else:
                self.assertEqual(r,frame(b,bc,["v0:s1"]))
                with self.assertRaisesRegex(model.ModelError,"input byte limit"):
                    frame(b,bc,["v0:s2","v0:s3"])

        # An already-writable default completes both required direct change
        # targets and their one distinct required read-only guide, independent
        # of case order, using exactly the ordinary explicit read surface.
        for cases in ([ca,keep,cb],[ca,cb,keep],[cb,keep,ca],[cb,ca,keep]):
            ct=Contract.from_dict({**d,"cases":cases})
            first=cases[0]["argv"][1]
            spans,shown=engine.external_view(b,ct.edit_paths,first,(),0,anchored=True)
            self.assertEqual(shown,{"v0:s1"})
            targets=[k for k,s in spans.items() if s.write]
            guide_key,=(k for k,s in spans.items() if not s.write)
            old,new="DEFAULT_PROTOCOL = 1","DEFAULT_PROTOCOL = 2"
            for anchored,numbered in ((True,False),(False,False),(True,True)):
                with self.subTest(first=first,order=[x["id"] for x in cases],anchored=anchored,numbered=numbered):
                    opts=dict(proposal_only=True,anchored=anchored,line_ranges=numbered)
                    f=engine.diagnostic(b,ct,(),**opts)
                    self.assertEqual(f,engine.diagnostic(b,ct,["v0:s2","v0:s3"],**opts))
                    self.assertEqual(f["shown"],["v0:s1","v0:s2","v0:s3"])
                    self.assertEqual(engine.diagnostic(b,ct,["v0:s2"],**opts)["shown"],["v0:s1","v0:s2"])
                    if numbered:
                        views=[line_edits.issue(b,ct,b.digest,spans[k].path,0,len(spans[k].old)) for k in targets]
                        self.assertEqual(set(f["line_view_ids"]),{v.id for v in views})
                        edits=[dict(view=v.id,first=2,last=2,new_lines=[new]) for v in views]
                    elif anchored:
                        edits=[anchor(k,old,new) for k in targets]
                    else:
                        edits=[dict(span=k,replacement=spans[k].old.decode().replace(old,new)) for k in targets]
                    submit=dict(action=json.dumps(dict(action="propose",edits=edits)),expected_base=b.digest,expected_contract=ct.digest)
                    proposed=engine.diagnostic(b,ct,(),**opts,**submit)
                    self.assertEqual(proposed,engine.diagnostic(b,ct,["v0:s2","v0:s3"],**opts,**submit))
                    self.assertEqual((proposed["status"],proposed["observed_checks"],proposed["original_written"]),("unverified",0,False))
                    after=ws.apply_patch(b,proposed["diagnostic_patch"])
                    expected=ws.Snapshot({p:ws.FileEntry(e.data.replace(old.encode(),new.encode()),e.mode) if p in b.editable else e
                                          for p,e in b.files.items()},b.editable)
                    self.assertEqual(after,expected)
                    self.assertEqual(after.files[guide],b.files[guide])
                    self.assertEqual(ws.apply_patch(after,ws.patch(after,b)),b)
            with self.assertRaisesRegex(anchors.AnchorError,"span_not_issued"):
                action(b,ct,[anchor(guide_key,"LEGACY_PROTOCOL = 1","LEGACY_PROTOCOL = 2")])
        # The new branch is opt-in to a complete match and cannot infer a
        # guide from optional cases or from other captured read-only files.
        order=[ca,keep,cb]
        ct=Contract.from_dict({**d,"cases":order})
        self.assertEqual(frame(b,ct,all_spans=True)["shown"],["v0:s1","v0:s2","v0:s3"])
        self.assertEqual(engine.diagnostic(b,ct,(),anchored=True)["shown"],["v0:s1"])
        self.assertEqual(frame(b,ct,observation={"id":ca["id"]},symbol_leads=False),
                         frame(b,ct,["v0:s1"],observation={"id":ca["id"]},symbol_leads=False))
        for cases in ([ca,cb],[ca,{**keep,"required":False},cb],
                      [ca,{**keep,"argv":["python",client,"preserve"]},cb]):
            target_only=Contract.from_dict({**d,"cases":cases})
            self.assertEqual(frame(b,target_only),frame(b,target_only,["v0:s3"]))
            self.assertEqual(frame(b,target_only)["shown"],["v0:s1","v0:s3"])
        same_guide=Contract.from_dict({**d,"cases":order+[{**keep,"id":"keep-other","argv":["python",guide,"other"]}]})
        self.assertEqual(frame(b,same_guide),frame(b,same_guide,["v0:s2","v0:s3"]))
        extra="d_reference.py"
        extra_base=ws.Snapshot({**b.files,extra:ws.FileEntry(b"# other reference\n",0o444)},b.editable)
        extra_doc={**d,"scope":{**d["scope"],"read_paths":[*d["scope"]["read_paths"],extra]}}
        extra_case={**keep,"id":"keep-other","argv":["python",extra]}
        for required in (False,True):
            two_guides=Contract.from_dict({**extra_doc,"cases":order+[{**extra_case,"required":required}]})
            reads=["v0:s1"] if required else ["v0:s2","v0:s3"]
            self.assertEqual(frame(extra_base,two_guides),frame(extra_base,two_guides,reads))
        uncoupled=Contract.from_dict({**d,"cases":[ca,keep,{**cb,"required":False}]})
        self.assertEqual(frame(b,uncoupled),frame(b,uncoupled,["v0:s1"]))
        # Whole-file grants are accepted; partial grants, incomplete selected
        # targets/guides, and duplicate geometry do not add any automatic read.
        full=Contract.from_dict({**d,"cases":order,"scope":{**d["scope"],"edit_regions":regions}})
        self.assertEqual(frame(b,full),frame(b,full,["v0:s2","v0:s3"]))
        narrowed=Contract.from_dict({**d,"cases":order,"scope":{**d["scope"],"edit_regions":partial}})
        self.assertEqual(frame(b,narrowed),frame(b,narrowed,["v0:s1"]))
        for path in (guide,server):
            for raw in (b"",b"\xff",b"# binary\0\n",b"#"+b"x"*1598+b"\n# tail\n",
                        b"#"+b"x"*4100+b"\n# tail\n"):
                with self.subTest(incomplete=path,bytes=len(raw)):
                    bad=ws.Snapshot({**b.files,path:ws.FileEntry(raw,b.files[path].mode)},b.editable)
                    self.assertEqual(frame(bad,ct),frame(bad,ct,["v0:s1"]))
        partial_first=ws.Snapshot({**b.files,client:ws.FileEntry(b"#"+b"x"*1598+b"\n"+b.files[client].data,b.files[client].mode)},b.editable)
        self.assertEqual(frame(partial_first,ct),frame(partial_first,ct,["v0:s1"]))
        spans,shown=engine.external_view(b,ct.edit_paths,client,(),0,anchored=True)
        with patch.object(engine,"external_view",return_value=({**spans,"v0:s4":spans["v0:s3"]},shown)):
            self.assertEqual(frame(b,ct)["shown"],["v0:s1"])
        one,one_doc=required_entry_fixture(single=True)
        one_ct=Contract.from_dict({**one_doc,"cases":one_doc["cases"][::-1]})
        self.assertEqual(frame(one,one_ct),frame(one,one_ct,["v0:s1"]))
        case_free=ws.Snapshot({p:b.files[p] for p in b.editable},b.editable)
        no_cases=Contract.from_request("Only the current explicit grants.",read_paths=sorted(b.editable),edit_paths=sorted(b.editable))
        self.assertEqual(frame(case_free,no_cases),frame(case_free,no_cases,["v0:s1"]))
        # Charge the exact complete cover, not a target-only partial fallback.
        short=Contract.from_dict({**json.loads(sc.canonical_json()),"cases":order})
        both_reads=["v0:s2","v0:s3"]
        count=65536-sum(len(m["content"].encode()) for m in frame(b,short,both_reads)["messages"])+1
        def bounded(n):
            intent="x"*n
            return Contract.from_dict({**json.loads(short.canonical_json()),"intent":intent,
                                       "sources":[{"id":"request","origin":"owner","text":intent}]})
        exact=bounded(count)
        self.assertEqual(frame(b,exact),frame(b,exact,both_reads))
        self.assertEqual(sum(len(m["content"].encode()) for m in frame(b,exact)["messages"]),65536)
        excess=bounded(count+1)
        self.assertEqual(frame(b,excess),frame(b,excess,["v0:s1"]))
        with self.assertRaisesRegex(model.ModelError,"input byte limit"):
            frame(b,excess,both_reads)
        one_count=65536-sum(len(m["content"].encode()) for m in frame(b,short,["v0:s1"])["messages"])+1
        too_large=bounded(one_count+1)
        for reads in ((),["v0:s1"]):
            with self.assertRaisesRegex(model.ModelError,"input byte limit"):
                frame(b,too_large,reads)
        # Do not reinterpret any other rendering error as optional context.
        class OtherModelError(model.ModelError):
            pass
        for exc in (model.ModelError("other frame error"),
                    OtherModelError("input byte limit exceeded; narrow the view, not the contract")):
            with patch.object(engine,"make_frame",side_effect=exc) as mocked:
                with self.assertRaises(type(exc)):
                    frame(b,ct)
                self.assertEqual(mocked.call_count,1)

    def test_scope_and_numbered_crlf_stay_exact(self):
        b,c=fixture(3,5,b'\r\n',True)
        spans,shown=engine.external_view(b,c.edit_paths,c.edit_paths[0],['v0:s2'],0)
        r=frame(b,c,['v0:s2'],line_ranges=True)
        self.assertEqual(r['unissued_spans'],catalog(spans,shown))
        self.assertIn('owner_edit_regions',r['messages'][1]['content'])
        views=engine.range_views(b,c,b.digest,spans,shown)
        self.assertEqual(set(r['line_view_ids']),set(views))
        grant,=ws.enforce_regions(b,b,c)
        self.assertEqual((spans['v0:s2'].path,spans['v0:s2'].start,spans['v0:s2'].stop),
                         (grant['path'],1600,3200))
        self.assertLess(grant['current_stop'],spans['v0:s2'].start)
        self.assertEqual({v.start for v in views.values()},{0,1600})
        self.assertEqual(r['messages'][1]['content'].count('; EOL=CRLF:1;'),2)
        self._assert_path_only(r,with_repeated_path(lambda:frame(b,c,['v0:s2'],line_ranges=True)),
                               spans,views,context_span='v0:s2')
        for v in views.values():
            self.assertIn(line_edits.render_view(v,include_path=False),r['messages'][1]['content'])
        denied=anchor('v0:s2','# window-00-01','# bad')
        with self.assertRaises(ws.ScopeDenied):action(b,c,[denied],['v0:s2'],line_ranges=True)
        p=action(b,c,[anchor('v0:s1','# window-00-00','# legal')],line_ranges=True)
        after=ws.apply_patch(b,p['diagnostic_patch'])
        self.assertEqual(after.files[c.edit_paths[0]].data,b.files[c.edit_paths[0]].data.replace(b'# window-00-00',b'# legal'))
        self.assertEqual(after.files[c.edit_paths[0]].data.count(b'\r\n'),5)

        # UTF-8 path and row bytes, and sparse/standalone rendering unchanged.
        b,c=fixture(2,2,b'\r\n',section='목록',comment=' café')
        path=c.edit_paths[0]
        spans,shown=engine.external_view(b,c.edit_paths,path,['v0:s2'],0)
        views=engine.range_views(b,c,b.digest,spans,shown)
        make=lambda:frame(b,c,['v0:s2'],line_ranges=True)
        self._assert_path_only(make(),with_repeated_path(make),spans,views)
        v=next(v for v in views.values() if v.start==0)
        standalone=line_edits.render_view(v)
        self.assertTrue(standalone.startswith(f'[{v.id} {path} relative lines; N| is display only]\n'))
        self.assertIn('café',standalone)
        sparse=range_packet.render(b,b,c,[[path,1,1]])
        self.assertIn(standalone,sparse['messages'][1]['content'])

        # Equal byte lengths and logical rows, but different final-row edits.
        target,guide='a-notes.txt','z-reference.txt'
        cases=(
            (b'alpha\r\nbeta','CRLF:1,EOF:1',[['CRLF',1],['EOF',1]],1,
             ['alpha','beta','gamma'],b'alpha\r\nbeta\r\ngamma'),
            (b'alpha\nbeta\n','LF:2',[['LF',2]],2,
             ['beta','gamma'],b'alpha\nbeta\ngamma\n'),
        )
        for raw,eol,runs,first,rows,expected in cases:
            with self.subTest(eol=eol):
                files={target:ws.FileEntry(raw,0o640),guide:ws.FileEntry(b'GUIDE_ONLY_SENTINEL\r\n',0o444)}
                b=ws.Snapshot(files,frozenset({target}))
                c=Contract.from_request('Append gamma after beta.',read_paths=[target,guide],edit_paths=[target])
                view=line_edits.issue(b,c,b.digest,target,0,len(raw))
                r=frame(b,c,line_ranges=True)
                self.assertEqual(len(raw),11)
                self.assertEqual(r['line_view_ids'],[view.id])
                msg=r['messages'][1]['content']
                self.assertIn('; EOL='+eol+'; span=',msg)
                self.assertIn('1|alpha\n2|beta',msg)
                self.assertEqual(msg.count('; EOL='),1)
                self.assertNotIn('GUIDE_ONLY_SENTINEL',msg)
                guide_key,=(k for k,s in r['unissued_spans'].items() if s['path']==guide)
                shown=frame(b,c,[guide_key],line_ranges=True)['messages'][1]['content']
                self.assertIn('GUIDE_ONLY_SENTINEL',shown)
                self.assertEqual(shown.count('; EOL='),1)
                ordinary=frame(b,c)
                self.assertNotIn('; EOL=',ordinary['messages'][1]['content'])
                self.assertNotIn('EOL=SEP:count',ordinary['messages'][0]['content'])
                sparse=range_packet.render(b,b,c,[[target,1,2]])
                self.assertEqual(sparse['windows'][0]['terminators'],runs)
                self.assertNotIn('; EOL=',sparse['messages'][1]['content'])
                self.assertEqual(line_edits.render_view(view),
                                 f'[{view.id} {target} relative lines; N| is display only]\n1|alpha\n2|beta')
                if first==1:
                    with self.assertRaisesRegex(ValueError,'line-count change needs one observed'):
                        action(b,c,[dict(view=view.id,first=2,last=2,new_lines=['beta','gamma'])],line_ranges=True)
                proposed=action(b,c,[dict(view=view.id,first=first,last=2,new_lines=rows)],line_ranges=True)
                self.assertEqual((proposed['status'],proposed['observed_checks'],proposed['original_written']),
                                 ('unverified',0,False))
                after=ws.apply_patch(b,proposed['diagnostic_patch'])
                self.assertEqual(after.files[target],ws.FileEntry(expected,0o640))
                self.assertEqual(after.files[guide],files[guide])
                self.assertEqual(ws.apply_patch(after,ws.patch(after,b)),b)
                self.assertEqual(b.files,files)

        raw='café\rA\nB\r\nC'.encode()
        b=ws.Snapshot({target:ws.FileEntry(raw,0o640)},frozenset({target}))
        short=Contract.from_request('x',read_paths=[target],edit_paths=[target])
        r=frame(b,short,line_ranges=True)
        self.assertIn('; EOL=CR:1,LF:1,CRLF:1,EOF:1;',r['messages'][1]['content'])
        # The extra metadata is charged to the existing cap, not silently dropped.
        count=65536-sum(len(m['content'].encode()) for m in r['messages'])+1
        for overflow in (0,1):
            bounded=Contract.from_request('x'*(count+overflow),read_paths=[target],edit_paths=[target])
            if not overflow:
                fitted=frame(b,bounded,line_ranges=True)
                self.assertEqual(sum(len(m['content'].encode()) for m in fitted['messages']),65536)
                self.assertIn('; EOL=CR:1,LF:1,CRLF:1,EOF:1;',fitted['messages'][1]['content'])
            else:
                with self.assertRaisesRegex(model.ModelError,'input byte limit'):
                    frame(b,bounded,line_ranges=True)

    def test_all_view_and_read_enabled_surface_unchanged(self):
        # The read-enabled catalog must still carry every current span ID and
        # geometry, including those with no issued source. Shorten only its
        # repeated label, never enlarge the role-content cap or drop metadata.
        large, contract = fixture(20, 20)
        spans, shown = engine.external_view(large, contract.edit_paths, contract.edit_paths[0], [], 0)
        for anchored, expected_bytes in ((False, 62553), (True, 63266)):
            with self.subTest(anchored=anchored):
                result = engine.diagnostic(large, contract, [], anchored=anchored)
                self.assertEqual(sum(len(m['content'].encode()) for m in result['messages']), expected_bytes)
                self.assertEqual(set(result['shown']), shown)
                _, work = result['messages'][1]['content'].split('\n', 1)
                display = json.loads(work)['spans']
                self.assertEqual(set(display), set(spans))
                for key, span in spans.items():
                    label = f"{span.path} bytes {span.start}:{span.stop}; " + ('editable' if span.write else 'read-only')
                    if anchored and span.write:
                        label += '; EOF' if span.eof else '; final separator protected'
                    self.assertEqual(display[key], label + ('\n' + span.old.decode() if key in shown else '; read to see'))
        with self.assertRaisesRegex(model.ModelError, 'input byte limit exceeded'):
            engine.diagnostic(large, contract, [], anchored=True, line_ranges=True)
        bigger, bigger_contract = fixture(30, 20)
        with self.assertRaisesRegex(model.ModelError, 'input byte limit exceeded'):
            engine.diagnostic(bigger, bigger_contract, [])
        b,c=fixture(1,2)
        legacy=engine.diagnostic(b,c,[],anchored=True)
        self.assertNotIn('unissued_spans',legacy)
        self.assertIn('read to see',legacy['messages'][1]['content'])
        # Explicit native legacy proposal-only mode shares the projection, not the
        # read-enabled portable schema.
        proposal=engine.diagnostic(b,c,[],proposal_only=True)
        self.assertEqual(proposal['unissued_spans'],frame(b,c)['unissued_spans'])
        self.assertEqual(set(json.loads(proposal['messages'][1]['content'].split('\n')[1])['spans']),{'v0:s1'})
        for ranged in (False,True):
            make=lambda:frame(b,c,all_spans=True,line_ranges=ranged)
            r=make()
            self.assertNotIn('unissued_spans',r)
            self.assertNotIn('read to see',r['messages'][1]['content'])
            if ranged:
                self.assertIn('v0:r1',r['shown'])
                spans,shown=engine.external_view(b,c.edit_paths,c.edit_paths[0],[],0,all_spans=True)
                self._assert_path_only(r,with_repeated_path(make),spans,engine.range_views(b,c,b.digest,spans,shown))
                self.assertEqual(r['messages'][1]['content'].count('; EOL=LF:1'),len(spans))
                self.assertEqual(r['messages'][1]['content'].count('; EOL='),len(spans))
        # Inconsistent issued overlay on a hidden span still rejects.
        spans,shown=engine.external_view(b,c.edit_paths,c.edit_paths[0],[],0)
        v=line_edits.issue(b,c,b.digest,c.edit_paths[0],1600,3200)
        with self.assertRaisesRegex(ValueError,'undisclosed'):
            engine.make_frame(c,spans,shown,anchored=True,proposal_only=True,issued={v.id:v})

        # Ten complete 1600-byte windows, beneath the ordinary 16 KiB cap.
        # Each ASCII path is 91 bytes; the source-section byte count keeps its
        # decimal width, so the exact role-content saving is 10 * (91 + 1).
        # The separator note is 141 bytes and each single-LF view adds 10 bytes.
        b,c=fixture(1,10)
        make=lambda:frame(b,c,all_spans=True,line_ranges=True)
        current=make();legacy=with_repeated_path(make)
        spans,shown=engine.external_view(b,c.edit_paths,c.edit_paths[0],[],0,all_spans=True)
        views=engine.range_views(b,c,b.digest,spans,shown)
        self.assertEqual(len(views),10)
        self.assertEqual(len(c.edit_paths[0].encode()),91)
        self.assertEqual(sum(len(m['content'].encode()) for m in legacy['messages']),21286)
        self.assertEqual(self._assert_path_only(current,legacy,spans,views),920)
        self.assertEqual(sum(len(m['content'].encode()) for m in current['messages']),20366)
        assembled=engine.make_frame(c,spans,shown,anchored=True,proposal_only=True,issued=views)
        self.assertEqual(assembled.messages(),current['messages'])
        self.assertEqual(assembled.prompt_bytes,sum(len(m['content'].encode()) for m in current['messages']))

    def test_repair_catalog_rebound(self):
        b,c=fixture(3,5)
        prior=action(b,c,[anchor('v0:s1','# window-00-00','# wrong')])['diagnostic_patch']
        bad=ws.apply_patch(b,prior)
        class Runner:
            def run(self,t,case,env,*,fresh):
                return verify.Observation(0,b'stable\n' if case.kind=='preserve' else b'new\n' if b'# right' in t.files[c.edit_paths[0]].data else b'old\n',b'')
        r=engine.check(b,prior,c,'neutral',Runner())
        make=lambda:repair.frame_after_failure(b,c,prior,r,anchored=True,line_ranges=True)
        f=make()
        spans,shown=repair._visible(bad,c,(),False,False)
        views=engine.range_views(bad,c,b.digest,spans,shown)
        self._assert_path_only(f,with_repeated_path(make),spans,views)
        self.assertEqual(f['candidate'],bad.digest)
        self.assertEqual(f['unissued_spans'],catalog(spans,shown))
        self.assertTrue(all(k.startswith('v1:') for k in f['unissued_spans']))
        key=next(iter(shown))
        act=json.dumps({'action':'propose','edits':[anchor(key,'# wrong','# right')]})
        p=repair.compose(b,c,prior,[],act,b.digest,c.digest,bad.digest,anchored=True,line_ranges=True)
        self.assertEqual(engine.check(b,p['diagnostic_patch'],c,'neutral',Runner())['status'],'observed_checks_passed')
        v,=views.values()
        row=v.data.decode().rstrip('\n').replace('# wrong','# right')
        ranged=json.dumps({'action':'propose','edits':[dict(view=v.id,first=1,last=1,new_lines=[row])]})
        q=repair.compose(b,c,prior,[],ranged,b.digest,c.digest,bad.digest,anchored=True,line_ranges=True)
        self.assertEqual(q,p)
        final=ws.apply_patch(b,q['diagnostic_patch'])
        self.assertEqual(ws.apply_patch(final,ws.patch(final,b)),b)
        with self.assertRaisesRegex(ValueError,'stale prior candidate'):
            repair.compose(b,c,prior,[],act,b.digest,c.digest,'0'*64,anchored=True,line_ranges=True)
        key=next(iter(f['unissued_spans']))
        a=json.dumps({'action':'propose','edits':[anchor(key,'# window-00-01','# forbidden')]})
        with self.assertRaisesRegex(anchors.AnchorError,'span_not_issued'):
            repair.compose(b,c,prior,[],a,b.digest,c.digest,bad.digest,anchored=True,line_ranges=True)
