"""External stateless CLI interface. Only optional test runs a preexisting first-party fixture under WASI."""
from pathlib import Path
import json, os, subprocess, sys, tempfile, unittest
from harness import workspace as ws
from harness.contract import Contract, load_contract

SRC=Path(__file__).resolve().parents[1]
class RangeCLI(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.d=Path(self.tmp.name);self.repo=self.d/'repo';self.repo.mkdir()
        self.cpath=self.d/'contract.json';self.out=self.d/'action.json'
    def cli(self,op,*args,rc=0):
        r=subprocess.run([sys.executable,'-B','-m','harness',op,'--repo',str(self.repo),'--contract',str(self.cpath),*map(str,args)],
            cwd=self.d,env={'PYTHONPATH':str(SRC/'src'),'PATH':os.defpath},capture_output=True,timeout=158)
        self.assertEqual(r.returncode,rc,(r.stdout+r.stderr)[-3500:])
        return json.loads(r.stdout)
    def fixture(self):
        p=self.repo/'schedule.py';p.write_bytes('# café\r\nprint("été")\r\nprint("été")'.encode())
        (self.repo/'readonly.py').write_text('VISIBLE ONLY\n')
        (self.repo/'outside.txt').write_text('NEVER VISIBLE\n')
        self.cpath.write_text(Contract.from_request('Change only the second greeting',
            read_paths=['schedule.py','readonly.py'],edit_paths=['schedule.py']).canonical_json())
        return p
    def test_scoped_range_proposal_against_static_current_view(self):
        p=self.fixture();raw=p.read_bytes();f=self.cli('frame','--all','--line-ranges')
        view,=f['line_view_ids'];shown=json.dumps(f['messages'],ensure_ascii=False)
        self.assertIn(view,shown);self.assertIn('3|print(',shown);self.assertNotIn('NEVER VISIBLE',shown)
        pins=('--base-digest',f['base'],'--contract-digest',f['contract'])
        def act(**updates):
            row={'view':view,'first':3,'last':3,'new_lines':['print("modifié")'],**updates}
            self.out.write_text(json.dumps({'action':'propose','edits':[row]}))
        def submit(*extra,rc=0):
            return self.cli('propose','--all',*pins,'--action',self.out,*extra,rc=rc)
        act();r=submit('--line-ranges')
        self.assertEqual((r['status'],r['observed_checks'],r['original_written']),('unverified',0,False))
        c=load_contract(self.cpath);base=ws.capture(self.repo,c.read_paths,c.edit_paths)
        target=ws.apply_patch(base,r['diagnostic_patch'])
        self.assertEqual(target.files['schedule.py'].data,b'\r\n'.join(raw.split(b'\r\n')[:2])+b'\r\n'+'print("modifié")'.encode())
        self.assertEqual(target.files['readonly.py'],base.files['readonly.py'])
        for extra in [(),('--line-ranges','--legacy-spans')]:
            self.assertNotIn('diagnostic_patch',submit(*extra,rc=3))
        for upd in [{'first':50,'last':50},{'view':'r:'+'0'*24},{'new_lines':['X\nY']}]:
            act(**upd);self.assertNotIn('diagnostic_patch',submit('--line-ranges',rc=3))
        act();self.assertEqual(p.read_bytes(),raw);p.write_bytes(raw+b'#dirty')
        self.assertIn('stale',submit('--line-ranges',rc=3)['reason'])
        self.assertEqual(p.read_bytes(),raw+b'#dirty')
    def test_native_labels_and_admission_feedback(self):
        p=self.fixture();raw=p.read_bytes()
        inputs={x.name:(x.read_bytes(),x.stat().st_mode) for x in self.repo.iterdir()}
        f=self.cli('frame','--all','--line-ranges')
        view,=f['line_view_ids']
        user=f['messages'][1]['content']
        span='v0:s2'
        self.assertIn(f'; span={span} view={view}\n[{view} schedule.py relative lines;',user)
        self.assertEqual(user.count('span='),1)
        self.assertEqual(user.count('view='),1)
        self.assertNotIn('span=',self.cli('frame','--all')['messages'][1]['content'])
        self.assertNotIn('span=',self.cli('frame','--all','--legacy-spans')['messages'][1]['content'])
        args=['--all','--line-ranges','--base-digest',f['base'],'--contract-digest',f['contract'],'--action',self.out]
        row={'view':view,'first':3,'last':3,'new_lines':['print("modifié")']}
        anchor={'span':span,'old':'# café','new':'# bonjour'}
        def submit(edit,reason=None):
            self.out.write_text(json.dumps({'action':'propose','edits':[edit]}))
            r=self.cli('propose',*args,rc=3 if reason else 0)
            if reason:
                self.assertIn(reason,r['reason'])
                self.assertNotIn('diagnostic_patch',r)
            else:
                self.assertEqual((r['status'],r['observed_checks'],r['original_written']),('unverified',0,False))
                self.assertIn('diagnostic_patch',r)
            return r
        submit(row)
        submit(anchor)
        submit({**row,'view':span},'view requires the issued view= ID')
        submit({**anchor,'span':view},'span requires the issued span= ID')
        submit({**row,'view':'r:'+'0'*24},'range view was not issued in this frame')
        denied=submit({**anchor,'span':'v0:s999'},'span_not_issued_or_not_editable')
        self.assertEqual(denied,{'schema':1,'status':'unverified',
            'reason':'span_not_issued_or_not_editable','edit_diagnostic':{
                'reason':'span_not_issued_or_not_editable','applied':False,'edit':1,
                'issued_writable_span':span},'original_written':False})
        submit({**row,'first':0},'first and last must be one-based')
        submit({**row,'first':2,'last':1},'first and last must be one-based')
        submit({**row,'first':4,'last':4},'range not contained in the issued view')
        submit({**row,'new_lines':[]},'new_lines must be an array')
        submit({**row,'new_lines':['bad\nrow']},'new_lines must contain UTF-8 line contents')
        # Reframe after changing fixture; original view must not authorize the changed revision.
        p.write_bytes(raw+b'\n# unrelated new line')
        new=self.cli('frame','--all','--line-ranges')
        self.assertNotEqual(view,new['line_view_ids'][0])
        args[3]=new['base']
        submit(row,'range view was not issued in this frame')
        p.write_bytes(raw)
        self.assertEqual(inputs,{x.name:(x.read_bytes(),x.stat().st_mode) for x in self.repo.iterdir()})

    def test_long_file_same_source_issued_in_practical_editable_chunks(self):
        p=self.fixture();rows=['# line '+str(i)+' '+('A'*61) for i in range(145)]
        raw=('\n'.join(rows)+'\n').encode();self.assertGreater(len(raw),8192);p.write_bytes(raw)
        (self.repo/'readonly.py').unlink()
        c=Contract.from_request('Update a single label',read_paths=['schedule.py'],edit_paths=['schedule.py'])
        self.cpath.write_text(c.canonical_json())
        f=self.cli('frame','--all','--line-ranges');self.assertGreater(len(f['line_view_ids']),1)
        shown=f['messages'][1]['content'];self.assertIn(rows[0],shown);self.assertIn(rows[-1],shown)
        self.assertEqual(p.read_bytes(),raw)
    def test_find_does_not_grant_a_line_edit(self):
        self.fixture();r=self.cli('find','--literal','print(')
        self.assertEqual(r['observed_checks'],0);self.assertNotIn('line_view_ids',r)
        self.assertNotIn('line_view_ids',self.cli('frame','--all'))
    @unittest.skipUnless(os.getenv('HARNESS_WASI_TEST_DIR'),'explicit pinned WASI for first-party CSV fixture required')
    def test_live_scripted_native_field_feedback_then_verified_candidate(self):
        from harness import engine,model
        from harness.python_wasi import PythonWasiRunner
        import re
        sample=SRC/'examples'/'csvjson';p=self.repo/'csvjson.py'
        p.write_bytes((sample/'project'/'csvjson.py').read_bytes());p.chmod(0o640)
        c=load_contract(sample/'contract.json')
        base=ws.capture(self.repo,c.read_paths,c.edit_paths)
        expected=(SRC/'bench'/'smoke'/'patches'/'reference.diff').read_text()
        class Fixture:
            def __init__(self): self.frames=[]
            def count_input(self,frame,**kw): return 100  # synthetic count: no actual model/tokenizer
            def generate(self,frame,*args,**kw):
                text=frame.messages()[1]['content'];self.frames.append(text)
                span,view=re.search(r'; span=(v[0-9]+:s[0-9]+) view=(r:[0-9a-f]{24})',text).groups()
                if len(self.frames)==1:
                    # Deliberately put the span ID in the view field. The exact wire
                    # is rejected by the same finished-action decoder as LocalAdapter.
                    edit={'view':span,'first':1,'last':1,'new_lines':['NOT TO BE APPLIED']}
                    reply={'action':'propose','edits':[edit]}
                else:
                    assert '"reason":"view_field"' in text and '"applied":false' in text
                    assert 'view requires the issued view= ID' in text
                    assert 'NOT TO BE APPLIED' not in text
                    reply=json.loads((sample/'anchor-action.json').read_text())
                    assert view in text
                return model._finished_text(json.dumps(reply),model.Usage(source='scripted'),anchored=frame.anchored,allow_ranges=frame.allow_ranges,allow_find=frame.allow_find)
        adapter=Fixture()
        with PythonWasiRunner(os.environ['HARNESS_WASI_TEST_DIR']) as runner:
            decision=engine.run(base,c,runner.environment,runner,adapter,anchored=True,line_ranges=True)
        self.assertEqual((decision['status'],decision['calls'],decision['patch']),('observed_checks_passed',2,expected))
        self.assertFalse(decision['original_written'])
        self.assertEqual(ws.drift(self.repo,base),())
        self.assertEqual(p.stat().st_mode & 0o777,0o640)

    @unittest.skipUnless(os.getenv('HARNESS_WASI_TEST_DIR'),'explicit pinned WASI for first-party CSV fixture required')
    def test_observed_repair_current_view_and_real_separate_check(self):
        rt=Path(os.environ['HARNESS_WASI_TEST_DIR']).resolve();opts=['--python-wasi',rt]
        sample=SRC/'examples'/'csvjson';text=(sample/'project'/'csvjson.py').read_bytes()
        p=self.repo/'csvjson.py';p.write_bytes(text)
        obj=json.loads((sample/'contract.json').read_bytes());obj['change_obligations']=['example']
        self.cpath.write_text(json.dumps(obj));prior=SRC/'bench'/'smoke'/'patches'/'wrong-key-order.diff'
        orig=self.cli('frame','--all','--line-ranges',*opts)
        wrong=self.cli('check','--all','--line-ranges','--repair-frame','--patch',prior,*opts,rc=1)
        rf=wrong['repair_frame'];v,=rf['line_view_ids'];ov,=orig['line_view_ids'];self.assertNotEqual(v,ov)
        rendered='\n'.join(m['content'] for m in rf['messages'])
        c=load_contract(self.cpath);base=ws.capture(self.repo,c.read_paths,c.edit_paths)
        before=ws.apply_patch(base,prior.read_text());rows=before.files['csvjson.py'].data.decode().splitlines()
        row=next(i for i,x in enumerate(rows,1) if 'keys = sorted(' in x)
        self.assertIn(f'{row}|'+rows[row-1],rendered)
        new='        keys = args.columns.split(",")'
        args=['--all','--line-ranges','--base-digest',rf['base'],'--contract-digest',rf['contract'],
              '--candidate-digest',rf['candidate'],'--from-patch',prior,'--action',self.out]
        def write(k):
            self.out.write_text(json.dumps({'action':'propose','edits':[{'view':k,'first':row,'last':row,'new_lines':[new]}]}))
        write(ov);self.assertNotIn('diagnostic_patch',self.cli('propose',*args,rc=3))
        write(v);final=self.cli('propose',*args)
        self.assertEqual(final['observed_checks'],0)
        merged=self.d/'fixed.diff';merged.write_text(final['diagnostic_patch'])
        ref=ws.apply_patch(base,(SRC/'bench'/'smoke'/'patches'/'reference.diff').read_text())
        self.assertEqual(ws.apply_patch(base,merged.read_text()).digest,ref.digest)
        ok=self.cli('check','--patch',merged,*opts)
        self.assertEqual(ok['reason'],'fresh_patch_replay');self.assertEqual(ok['candidate'],ref.digest)
        self.assertEqual(p.read_bytes(),text);self.assertFalse(ok['original_written'])
