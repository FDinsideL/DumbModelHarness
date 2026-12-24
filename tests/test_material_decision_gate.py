"""Neutral explicit material-decision parity, no inference of natural-language intent."""
import base64,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from harness import engine,repair,portable,structured,diff_packet,range_packet,workspace as w
from harness.contract import Contract,OpenItem,Source,Case
ROOT=Path(__file__).resolve().parents[1]
QUESTION='Does three include the first attempt?'
ANSWER='최초 시도를 포함해 총 세 번. Store two additional retries.'
INTENT='Set retries to three.'
RAW=b'retries = 1\n'
OLD='prefs.py'
MATERIAL=OpenItem('retry-count',QUESTION,('request',),('three total','three additional'))
def contract(path=OLD):
    c=Contract.from_request(INTENT,read_paths=[path],edit_paths=[path])
    if path.endswith('.py'):
        c=c.revise(cases=[Case('attempts','change',('python',path),'request',stdout='3\n',exit_code=0)])
    return c.revise(open_items=[MATERIAL])
def tree(c):
    p=c.read_paths[0];return w.Snapshot({p:w.FileEntry(RAW,0o644)},frozenset([p]))
def ready(c):return c.revise(sources=[Source('answer','owner',ANSWER),Source('untrusted','model','guess extra four')],open_items=[])
def wire(d):return json.dumps(d,ensure_ascii=True,separators=(',',':')).encode()
def bundle(c,schema):
    p=c.read_paths[0];b={'schema':schema,'contract':json.loads(c.canonical_json()),'files':{p:{'mode':420,'base64':base64.b64encode(RAW).decode()}}}
    if schema==2:
        b['policy']={'version':1,'files':{p:'toml'},'shapes':{'retry':{'const':2}},'rules':[{'file':p,'path':['retries'],'op':'replace','shape':'retry'}]}
    return b
def action(span='v0:s1',old='retries = 1',new='retries = 2'):
    return {'action':'propose','edits':[{'span':span,'old':old,'new':new}]}
def diff(base,new):
    p=next(iter(base.editable));return w.patch(base,w.edit_exact(base,p,base.files[p].digest,base.files[p].data,new))
class DecisionTests(unittest.TestCase):
    def pending(self,r,c,b):
        self.assertEqual(r['status'],'needs_decision');self.assertEqual(r['reason'],c.next_question())
        self.assertEqual(r['contract'],c.digest);self.assertEqual(r['base'],b.digest);self.assertEqual(r['observed_checks'],0);self.assertFalse(r['original_written'])
        for k in ('messages','frame','diagnostic_patch','patch','candidate','policy_receipt','verification','hunk_receipt','range_receipt'):
            self.assertNotIn(k,r)
    def test_direct_plain_frame_proposal_and_repair(self):
        c=contract();b=tree(c);self.assertEqual(c.change_obligations,())
        self.pending(engine.diagnostic(b,c,[],all_spans=True,anchored=True),c,b)
        self.pending(engine.diagnostic(b,c,[],all_spans=True,anchored=True,action=wire(action()).decode(),expected_base=b.digest,expected_contract=c.digest),c,b)
        prior=diff(b,b'retries = 3\n');current=w.apply_patch(b,prior)
        spans,shown=repair._visible(current,ready(c),[],True,True)
        reply=wire(action(next(iter(shown)),'retries = 3','retries = 2')).decode()
        self.pending(repair.compose(b,c,prior,[],reply,b.digest,c.digest,current.digest,all_spans=True,anchored=True),c,b)
        self.assertIsNone(repair.frame_after_failure(b,c,prior,{'status':'no_verified_patch','reason':'candidate_checks'}))
        self.assertEqual(b.files[OLD].data,RAW)
        r=ready(c);f=engine.diagnostic(b,r,[],all_spans=True,anchored=True)
        self.assertEqual(f['reason'],'diagnostic_frame')
        result=engine.diagnostic(b,r,[],all_spans=True,anchored=True,action=wire(action(f['shown'][0])).decode(),expected_base=b.digest,expected_contract=r.digest)
        self.assertEqual(result['status'],'unverified');self.assertEqual(w.apply_patch(b,result['diagnostic_patch']).files[OLD].data,b'retries = 2\n')
        second=repair.compose(b,r,prior,[],reply,b.digest,r.digest,current.digest,all_spans=True,anchored=True)
        self.assertEqual(w.apply_patch(b,second['diagnostic_patch']).files[OLD].data,b'retries = 2\n')
    def test_portable_direct_and_structured_proposal(self):
        for schema,p in ((1,OLD),(2,'prefs.toml')):
            c=contract(p);b=tree(c);x=bundle(c,schema)
            with self.subTest(schema=schema):
                self.pending(portable.request('frame',wire(x)),c,b)
                y={**x,'action':{'action':'propose','edits':[{'span':'v0:s1','replacement':'retries = 2\n'}] if schema==1 else [{'id':'r1','value':2}]},'base_digest':b.digest,'contract_digest':c.digest}
                self.pending(portable.request('propose',wire(y)),c,b)
                if schema==2:
                    self.pending(structured.request('frame',x,b,c),c,b)
                    self.pending(structured.request('propose',y,b,c),c,b)
                r=ready(c);q=bundle(r,schema);frame=portable.request('frame',wire(q))
                proposal={**y,**q,'base_digest':b.digest,'contract_digest':r.digest}
                if schema==2:proposal['policy_digest']=frame['policy_digest']
                result=portable.request('propose',wire(proposal))
                self.assertEqual(w.apply_patch(b,result['diagnostic_patch']).files[p].data,b'retries = 2\n')
                inspect={**x,'base_digest':b.digest,'contract_digest':c.digest,'patch':result['diagnostic_patch']}
                if schema==2:inspect['policy_digest']=frame['policy_digest']
                self.assertEqual(portable.request('inspect',wire(inspect))['status'],'unverified')
    def test_new_full_diff_and_range_guard_and_exact_answer(self):
        c=contract();b=tree(c)
        for render in (lambda:diff_packet.render(b,b,c,[OLD]),lambda:range_packet.render(b,b,c,[[OLD,1,1]]),
                       lambda:diff_packet.submit(b,b,c,[OLD],'not-issued',diff(b,b'retries = 2\n').encode()),
                       lambda:range_packet.submit(b,b,c,[[OLD,1,1]],'not-issued','{}')):
            with self.assertRaises(ValueError):render()
        r=ready(c)
        f=diff_packet.render(b,b,r,[OLD]);head=f['messages'][1]['content'].split('Additional owner facts:\n',1)[1].splitlines()[0]
        self.assertEqual(json.loads(head),{'answer':ANSWER});self.assertNotIn('guess extra four',f['messages'][1]['content'])
        self.assertTrue(f['messages'][1]['content'].endswith(RAW.decode()))
        self.assertEqual(f['prompt_bytes'],sum(len(m['content'].encode()) for m in f['messages']))
        o=diff_packet.submit(b,b,r,[OLD],f['frame_digest'],diff(b,b'retries = 2\n').encode())
        self.assertEqual(w.apply_patch(b,o['diagnostic_patch']).files[OLD].data,b'retries = 2\n')
        rf=range_packet.render(b,b,r,[[OLD,1,1]])
        act={'action':'propose','edits':[{'view':rf['view_ids'][0],'first':1,'last':1,'new_lines':['retries = 2']}]}
        rr=range_packet.submit(b,b,r,[[OLD,1,1]],rf['frame_digest'],wire(act).decode())
        self.assertEqual(w.apply_patch(b,rr['diagnostic_patch']).files[OLD].data,b'retries = 2\n')
    def test_nonmaterial_ordinary_legacy_does_not_pause(self):
        r=ready(contract()).revise(open_items=[OpenItem('later','Optional wording?',('request',),material=False)])
        self.assertIsNone(r.next_question());self.assertEqual(engine.diagnostic(tree(r),r,[],all_spans=True)['reason'],'diagnostic_frame')
        b=tree(r)
        spec=json.loads(r.canonical_json())
        spec['scope']['edit_regions']=[dict(path=OLD,start=RAW.index(b'1'),stop=RAW.index(b'1')+1,
                                           source_sha256=b.files[OLD].digest,mode=0o644,operation='replace',source_id='request')]
        r=Contract.from_dict(spec)
        resolved=r.revise(open_items=[])
        for packet,paths in ((diff_packet,[OLD]),(range_packet,[[OLD,1,1]])):
            with self.subTest(packet=packet.__name__):
                prior=packet.render(b,b,resolved,paths)
                f=packet.render(b,b,r,paths)
                self.assertNotEqual(f['frame_digest'],prior['frame_digest'])
                self.assertEqual(f['prompt_bytes'],prior['prompt_bytes'])
                self.assertNotIn('Optional wording?',f['messages'][1]['content'])
                self.assertNotIn('guess extra four',f['messages'][1]['content'])
                if packet is diff_packet:
                    legal=diff(b,b'retries = 2\n').encode()
                    outside=diff(b,b'attempts = 2\n').encode()
                    self.assertEqual(f['messages'],prior['messages'])
                else:
                    def proposal(row):
                        return wire({'action':'propose','edits':[{'view':f['view_ids'][0],
                                     'first':1,'last':1,'new_lines':[row]}]}).decode()
                    legal=proposal('retries = 2')
                    outside=proposal('attempts = 2')
                    self.assertNotEqual(f['view_ids'],prior['view_ids'])
                out=packet.submit(b,b,r,paths,f['frame_digest'],legal)
                changed=w.apply_patch(b,out['diagnostic_patch'])
                self.assertEqual(changed.files[OLD],w.FileEntry(b'retries = 2\n',0o644))
                self.assertEqual(w.apply_patch(changed,w.patch(changed,b)),b)
                with self.assertRaises(w.ScopeDenied):
                    packet.submit(b,b,r,paths,f['frame_digest'],outside)
                with self.assertRaisesRegex(ValueError,'stale or mismatched'):
                    packet.submit(b,b,r,paths,prior['frame_digest'],legal)
                mixed=r.revise(open_items=[*r.open_items,MATERIAL])
                missing=r.revise(change_obligations=['request'],cases=[])
                measured=r.revise(change_obligations=['request'])
                self.assertEqual(mixed.next_question(),contract().next_question())
                self.assertIsNotNone(missing.next_question());self.assertIsNone(measured.next_question())
                for pending,reason in ((mixed,'resolve owner decisions'),(missing,'resolve owner decisions'),
                                       (measured,'material changes need a measured frame')):
                    with self.assertRaisesRegex(ValueError,reason):
                        packet.render(b,b,pending,paths)
                    with self.assertRaisesRegex(ValueError,reason):
                        packet.submit(b,b,pending,paths,f['frame_digest'],legal)
        self.assertEqual(b.files[OLD],w.FileEntry(RAW,0o644))
    def cli(self,cmd,input=None):
        q=subprocess.run([sys.executable,'-B','-m','harness',*cmd],cwd=ROOT,env={**os.environ,'PYTHONPATH':str(ROOT/'src')},input=input,capture_output=True,timeout=10)
        self.assertEqual(q.stderr,b'');return q.returncode,json.loads(q.stdout)
    def test_real_portable_cli_exit4(self):
        for schema,p in ((1,OLD),(2,'prefs.toml')):
            c=contract(p);b=tree(c);x=bundle(c,schema)
            for op in ('frame','propose'):
                rc,r=self.cli(['portable',op],wire(x));self.assertEqual(rc,4);self.pending(r,c,b)
            rc,r=self.cli(['portable','frame'],wire(bundle(ready(c),schema)));self.assertEqual(rc,0);self.assertIn('messages',r)
    @unittest.skipUnless(w.capture_capability().available,'requires local fixture capture only')
    def test_all_real_native_cli_routes_pending_and_read_only(self):
        c=contract();b=tree(c);r=ready(c)
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);repo=p/'source';repo.mkdir();(repo/OLD).write_bytes(RAW)
            source=repo/OLD;source.chmod(0o644);con=p/'contract.json';con.write_text(c.canonical_json());act=p/'action';act.write_bytes(wire(action()))
            prior=p/'prior.diff';prior.write_text(diff(b,b'retries = 2\n'));cur=w.apply_patch(b,prior.read_text())
            pin=['--base-digest',b.digest,'--contract-digest',c.digest]
            paths=lambda cmd:[cmd,'--repo',str(repo),'--contract',str(con)]
            routes=[
                ['frame'],['frame','--all','--line-ranges'],['frame','--window',OLD,'1','1'],
                ['frame','--python-wasi',str(p/'not-installed'),'--call-functions'],
                ['diff-frame','--file',OLD],['propose','--action',str(act),*pin],
                ['propose','--action',str(act),*pin,'--window',OLD,'1','1','--frame-digest','not-issued'],
                ['propose','--action',str(act),*pin,'--from-patch',str(prior),'--candidate-digest',cur.digest],
                ['import-diff','--file',OLD,'--frame-digest','not-issued','--action',str(prior)],
                ['frame','--out',str(p/'should-not-exist')],
                ['run'],['check','--patch',str(prior)],['capture'],
            ]
            for cmd,*args in routes:
                with self.subTest(route=cmd,args=args):
                    code,res=self.cli(paths(cmd)+args);self.assertEqual(code,4);self.pending(res,c,b)
                    self.assertEqual(source.read_bytes(),RAW);self.assertFalse((p/'should-not-exist').exists())
            # Only static read/inspection; no project command launched.
            rc,q=self.cli(paths('find')+['--literal','retries']);self.assertEqual(rc,0);self.assertIn('retries',q['context'])
            rc,q=self.cli(paths('inspect')+['--patch',str(prior)]);self.assertEqual(rc,0);self.assertEqual(q['reason'],'patch_applies_in_memory_only')
            for approved in (r,r.revise(open_items=[OpenItem('later','Optional wording?',('request',),material=False)])):
                con.write_text(approved.canonical_json())
                for cmd,args in [('frame',[]),('frame',['--window',OLD,'1','1']),('diff-frame',['--file',OLD])]:
                    rc,q=self.cli(paths(cmd)+args);self.assertEqual(rc,0);self.assertIn('messages',q)
                    self.assertEqual(q['contract'],approved.digest);self.assertEqual(q['observed_checks'],0)
                    self.assertNotIn('Optional wording?',q['messages'][1]['content'])
            self.assertEqual(source.read_bytes(),RAW)
if __name__=='__main__':unittest.main()
