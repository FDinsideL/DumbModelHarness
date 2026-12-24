"""Prospective neutral tests: complete file aliases must never replace local IDs."""
import json,unittest
from hashlib import sha256
from harness import workspace as ws,engine,anchors,line_edits as le,repair,verify,delivery
from harness.contract import Contract

def fixture(sep=b"\n",mode=0o640,owner=None,extra=False):
    left=b"limit = 1"+sep;right=b"right = 2"+sep
    prefix=b"#"+b"."*(1599-len(left)-len(sep)-1)+sep
    raw=prefix+left+right+b"limit = 1"+sep+b"last = True"
    files={'toy.py':ws.FileEntry(raw,mode)}
    if extra:files['read.py']=ws.FileEntry(b'# hidden',0o600)
    base=ws.Snapshot(files,frozenset({'toy.py'}))
    d=json.loads(Contract.from_request('Modify selected arithmetic while keeping everything else unchanged',read_paths=sorted(files),edit_paths=['toy.py']).canonical_json())
    if owner is not None:
        start,stop,op=owner(raw)
        d['scope']['edit_regions']=[dict(path='toy.py',start=start,stop=stop,mode=mode,source_sha256=sha256(raw).hexdigest(),operation=op,source_id='request')]
    d['cases']=[dict(id='change',kind='change',argv=['python','toy.py','change'],stdout='7\n',exit_code=0,source_id='request'),dict(id='same',kind='preserve',argv=['python','toy.py','same'],stdout='1\n',exit_code=0,source_id='request')]
    return base,Contract.from_dict(d),raw,left,right

def view(b,c,**kwargs):
    return engine.diagnostic(b,c,[],all_spans=True,anchored=True,line_ranges=True,**kwargs)
def edit(b,c,edits,**kwargs):
    return view(b,c,action=json.dumps({'action':'propose','edits':edits}),expected_base=b.digest,expected_contract=c.digest,**kwargs)
def anchor(key,old,new):
    return dict(span=key,old=old.decode(),new=new.decode())
def apply(b,proposal):
    return ws.apply_patch(b,proposal['diagnostic_patch'])
def raw_tree(raw,owner=None):
    b,c,_,_,_=fixture(owner=owner);b=ws.Snapshot({'toy.py':ws.FileEntry(raw,0o640)},frozenset({'toy.py'}));return b,c

class CompleteLineAliasTests(unittest.TestCase):
    def test_native_frame_exact_bounds_once_and_contiguous_substitution(self):
        for sep in (b'\n',b'\r\n',b'\r'):
            with self.subTest(sep=sep):
                b,c,raw,l,r=fixture(sep)
                s,shown=engine.external_view(b,c.edit_paths,'toy.py',[],0,all_spans=True)
                self.assertEqual(len(s),2);ids=list(s)
                old=l+r.rstrip(sep);new=old.replace(b'right = 2',b'right = 7').replace(b'limit = 1',b'limit = 9')
                self.assertEqual(len(old.splitlines()),2)
                with self.assertRaisesRegex(anchors.AnchorError,'anchor_not_found'):
                    anchors.apply(b,s,shown,[anchor(ids[0],old,new)])
                f=view(b,c);w=le.issue(b,c,b.digest,'toy.py',0,len(raw))
                self.assertEqual(set(f['shown']),set(s)|{'v0:r1'})
                self.assertEqual(set(f['line_view_ids']),{v.id for v in engine.range_views(b,c,b.digest,s,shown).values()}|{w.id})
                text=f['messages'][1]['content']
                self.assertEqual(text.count('#'+'.'*(raw.index(sep)-1)),1)
                self.assertEqual(text.count('right = 2'),1)
                p=edit(b,c,[anchor('v0:r1',old,new)])
                result=apply(b,p)
                self.assertEqual(result.files['toy.py'],ws.FileEntry(raw.replace(old,new),0o640))
                # Same cross-seam edit using the whole view's absolute rows.
                rg=dict(view=w.id,first=2,last=3,new_lines=['limit = 9','right = 7'])
                self.assertEqual(apply(b,edit(b,c,[rg])),result)
                self.assertEqual(b.files['toy.py'].data,raw)

    def test_duplicate_local_anchor_and_range_preserved(self):
        b,c,raw,l,r=fixture()
        # Existing 11:06 regression: identical anchor in disjoint chunks.
        p=edit(b,c,[anchor('v0:s1',b'limit = 1',b'limit = 9')])
        self.assertEqual(apply(b,p).files['toy.py'].data,raw.replace(b'limit = 1',b'limit = 9',1))
        with self.assertRaisesRegex(anchors.AnchorError,'anchor_ambiguous'):
            edit(b,c,[anchor('v0:r1',b'limit = 1',b'limit = 9')])
        s,shown=engine.external_view(b,c.edit_paths,'toy.py',[],0,all_spans=True)
        local=next(v for v in engine.range_views(b,c,b.digest,s,shown).values() if v.start==0)
        self.assertEqual(apply(b,edit(b,c,[dict(view=local.id,first=2,last=2,new_lines=['limit = 9'])])),apply(b,p))

    def test_overlap_and_stale_labels_fail_closed(self):
        b,c,raw,l,r=fixture()
        with self.assertRaisesRegex(anchors.AnchorError,'anchors_overlap'):
            edit(b,c,[anchor('v0:r1',l+r.rstrip(),l+r.rstrip().replace(b'2',b'7')),anchor('v0:s2',b'right = 2',b'right = 8')])
        s,shown=engine.external_view(b,c.edit_paths,'toy.py',[],0,all_spans=True)
        local=next(v for v in engine.range_views(b,c,b.digest,s,shown).values() if v.start>0)
        w=le.issue(b,c,b.digest,'toy.py',0,len(raw))
        with self.assertRaisesRegex(ValueError,'overlapping range edits'):
            edit(b,c,[dict(view=w.id,first=2,last=3,new_lines=['limit = 9','right = 7']),dict(view=local.id,first=1,last=1,new_lines=['right = 8'])])
        with self.assertRaisesRegex(ValueError,'stale base'):
            view(b,c,action=json.dumps({'action':'propose','edits':[anchor('v0:s1',b'limit = 1',b'limit = 9')]}),expected_base='0'*64,expected_contract=c.digest)
        p=edit(b,c,[anchor('v0:s1',b'limit = 1',b'limit = 9')]);draft=apply(b,p)
        with self.assertRaisesRegex(anchors.AnchorError,'span_not_issued'):
            repair.compose(b,c,p['diagnostic_patch'],[],json.dumps({'action':'propose','edits':[anchor('v0:r1',b'right = 2',b'right = 7')]}),b.digest,c.digest,draft.digest,all_spans=True,anchored=True,line_ranges=True)
        with self.assertRaisesRegex(ValueError,'unknown_view|range view was not issued'):
            repair.compose(b,c,p['diagnostic_patch'],[],json.dumps({'action':'propose','edits':[dict(view=w.id,first=2,last=3,new_lines=['limit = 9','right = 7'])]}),b.digest,c.digest,draft.digest,all_spans=True,anchored=True,line_ranges=True)

    def test_no_grant_widening_and_exact_limits(self):
        for b,c in [
            fixture(extra=True)[:2],
            fixture(owner=lambda raw:(raw.index(b'right = 2'),raw.index(b'right = 2')+9,'replace'))[:2],
            fixture(owner=lambda raw:(0,len(raw),'delete'))[:2],
            raw_tree(b'# comment\n'*201),
            raw_tree(b'#'+b'x'*1498+b'\n'+(b'#'+b'x'*1498+b'\n')*5),
            raw_tree(b'small = True\n'),
        ]:
            frame=view(b,c)
            self.assertNotIn('v0:r1',frame['shown'])
        b,c,raw,l,r=fixture()
        partial=engine.diagnostic(b,c,[],anchored=True,line_ranges=True)
        self.assertEqual(partial['shown'],['v0:s1'])
        with self.assertRaisesRegex(anchors.AnchorError,'span_not_issued'):
            engine.diagnostic(b,c,[],anchored=True,line_ranges=True,action=json.dumps({'action':'propose','edits':[anchor('v0:r1',b'right = 2',b'right = 7')]}),expected_base=b.digest,expected_contract=c.digest)
        b,c,raw,l,r=fixture(owner=lambda raw:(0,len(raw),'replace'))
        self.assertIn('v0:r1',view(b,c)['shown'])
        b,c,raw,l,r=fixture(owner=lambda raw:(raw.index(b'right = 2'),raw.index(b'right = 2')+9,'replace'))
        with self.assertRaises(ws.ScopeDenied):
            edit(b,c,[anchor('v0:s1',b'limit = 1',b'limit = 9')])
        with self.assertRaises(anchors.AnchorError):
            edit(b,c,[anchor('v0:r1',b'right = 2',b'right = 7')])

        # Owning the editable text before/after a partial seam does not permit
        # absorbing its protected newline. A proper owner subrange cannot
        # acquire the complete alias as a way around this restriction.
        for sep, token, key, fused, changed in (
            (b'\n', b'limit = 1', 'v0:s1', b'limit = 1\r', b'limit = 9'),
            (b'\r', b'right = 2', 'v0:s2', b'\nright = 2', b'right = 9'),
        ):
            with self.subTest(sep=sep):
                b,c,raw,l,r=fixture(sep,owner=lambda raw:(raw.index(token),raw.index(token)+len(token),'replace'))
                self.assertNotIn('v0:r1',view(b,c)['shown'])
                with self.assertRaisesRegex(anchors.AnchorError,'protected_line_ending'):
                    edit(b,c,[anchor(key,token,fused)])
                self.assertEqual(apply(b,edit(b,c,[anchor(key,token,changed)])).files['toy.py'].data,
                                 raw.replace(token,changed,1))
                self.assertEqual(b.files['toy.py'].data,raw)

    def test_cap_edges_and_disjoint_atomic_multi_edit(self):
        def sized(total,rows):
            q,r=divmod(total,rows)
            return b"".join(b"#"+b"x"*(q+(i<r)-2)+b"\n" for i in range(rows))
        for total,rows,ok in [(8192,200,True),(8193,200,False),(8192,201,False)]:
            with self.subTest(total=total,rows=rows):
                b,c=raw_tree(sized(total,rows))
                self.assertEqual('v0:r1' in view(b,c)['shown'],ok)
        b,c,raw,l,r=fixture()
        local=anchor('v0:s1',b'limit = 1',b'limit = 9')
        # Complete anchor may coexist with a local disjoint edit; a duplicate must reject.
        global_=anchor('v0:r1',b'last = True',b'last = False')
        self.assertEqual(apply(b,edit(b,c,[local,global_])).files['toy.py'].data,raw.replace(b'limit = 1',b'limit = 9',1).replace(b'last = True',b'last = False'))
        with self.assertRaisesRegex(ValueError,'anchors_overlap'):
            edit(b,c,[global_,global_])
        w=le.issue(b,c,b.digest,'toy.py',0,len(raw))
        dup=dict(view=w.id,first=5,last=5,new_lines=['last = False'])
        with self.assertRaisesRegex(ValueError,'overlapping range edits'):
            edit(b,c,[dup,dup])

    def test_alias_explicit_order_survives_lexicographic_labels(self):
        b,c=raw_tree((b"#"+b"x"*799+b"\n")*10)
        frame=view(b,c)
        text=frame['messages'][1]['content']
        self.assertIn('v0:r1',frame['shown'])
        self.assertEqual(len(frame['shown']),11)
        self.assertIn('join chunks in byte-offset order, not display order',text)
        self.assertIn('whole row = chunk whole-file start + local row - 1',text)
        self.assertLess(text.index('[SOURCE DATA "v0:s10"'),text.index('[SOURCE DATA "v0:s2"'))
        self.assertEqual(text.count('complete-file rows'),10)

    def test_bound_repair_frame_and_replay(self):
        b,c,raw,l,r=fixture(owner=lambda raw:(0,len(raw),'replace'))
        prior=edit(b,c,[anchor('v0:s1',b'limit = 1',b'limit = 9')])
        draft=apply(b,prior)
        class NeutralRunner:
            def run(self,t,case,env,*,fresh):
                return verify.Observation(0,b'1\n' if case.kind=='preserve' else b'7\n' if b'right = 7' in t.files['toy.py'].data else b'2\n',b'')
        runner=NeutralRunner()
        failed=engine.check(b,prior['diagnostic_patch'],c,'neutral',runner)
        self.assertEqual(failed['reason'],'candidate_checks')
        framed=repair.frame_after_failure(b,c,prior['diagnostic_patch'],failed,all_spans=True,anchored=True,line_ranges=True,function_leads=True)
        self.assertIn('v1:r1',framed['shown'])
        w=le.issue(draft,c,b.digest,'toy.py',0,len(draft.files['toy.py'].data))
        self.assertIn(w.id,framed['line_view_ids'])
        for action in ([anchor('v1:r1',b'limit = 9\nright = 2',b'limit = 9\nright = 7')],[dict(view=w.id,first=2,last=3,new_lines=['limit = 9','right = 7'])]):
            result=repair.compose(b,c,prior['diagnostic_patch'],[],json.dumps({'action':'propose','edits':action}),b.digest,c.digest,draft.digest,all_spans=True,anchored=True,line_ranges=True)
            self.assertEqual(apply(b,result).files['toy.py'].data,raw.replace(b'limit = 1',b'limit = 9',1).replace(b'right = 2',b'right = 7'))
            final=delivery.validate_delivery(engine.check(b,result['diagnostic_patch'],c,'neutral',runner),b,c,'neutral')
            self.assertEqual(final['status'],'observed_checks_passed')
