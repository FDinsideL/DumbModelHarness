"""Bound owner-specified change/preserve pairs; no additional comparator or guest privileges."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from harness import engine as E, preservation as P, verify as V, workspace as W
from harness.contract import Case, Contract, Permission, Source

PATH = 'stock.py'
INTENT = 'Mark counts above one as ready and keep count one waiting.'
CHANGE = Case('two','change',('python',PATH),'threshold',stdin='2',stdout='ready\n',exit_code=0)
GUARD = Case('one','preserve',('python',PATH),'threshold',stdin='1',capture=('stdout','exit_code'))
def spec(guard=GUARD):
    return Contract(INTENT,Permission((PATH,),(PATH,)),(Source('threshold','owner',INTENT),),
                    cases=(CHANGE,guard),change_obligations=('threshold',),
                    preserve_contrasts=(('threshold','one'),))

def source(condition):
    return ('import sys\nn = int(sys.stdin.read())\nprint("ready" if '+condition+' else "wait")\n').encode()
def snap(raw):
    return W.Snapshot({PATH:W.FileEntry(raw,0o644)},frozenset({PATH}))
BASE, BAD, GOOD = map(snap, map(source, ('n > 2','n >= 1','n > 1')))
env='synthetic'

class Recorder:
    def __init__(self):
        self.events=[]
        self.epoch=b'wait\n'
        self.final_regression=False
    def run(self,snapshot,case,environment,*,fresh):
        if not fresh: raise AssertionError("not fresh")
        t=snapshot.digest
        self.events.append((t,case.id))
        if t==BASE.digest:
            out=self.epoch if case.id=='one' else b'wait\n'
        else:
            later=self.final_regression and self.events.count((t,'one'))>2
            out=b'ready\n' if case.id=='two' or t==BAD.digest or later else b'wait\n'
        return V.Observation(0,out,b'')


class ReceiptFlow(unittest.TestCase):
    def test_optin_disk_bind_and_negative_schemas(self):
        c=spec(); r=Recorder()
        def save(doc, file):
            file.write_text(json.dumps(doc))
            return doc['preservation']['digest']
        with TemporaryDirectory() as td:
            f=Path(td)/'reference.json'
            doc=P.capture(BASE,c,env,r,functions=False)
            pin=save(doc,f)
            self.assertEqual(r.events,[(BASE.digest,'one')]*2)
            payload,_=P.read_pin(f,pin);P.bind(payload,BASE,c,env,r,functions=False)
            self.assertEqual(set(r.preservation_keys),{'one'})
            for k,v in [('obligation_policy',[]),('obligation_policy','invalid'),('other_field','0'*64)]:
                fake=json.loads(json.dumps(doc))
                raw=fake['preservation'];raw['binding'][k]=v
                raw['digest']=V._hash({key:val for key,val in raw.items() if key!='digest'})
                with self.assertRaisesRegex(ValueError,'invalid preservation binding'):
                    P.read_pin(f,save(fake,f))
            fake=json.loads(json.dumps(doc))
            raw=fake['preservation'];raw['binding']['obligation_policy']='0'*64
            raw['digest']=V._hash({key:val for key,val in raw.items() if key!='digest'})
            newpin=save(fake,f)
            with self.assertRaisesRegex(ValueError,'independently'):
                P.read_pin(f,pin)
            p,_=P.read_pin(f,newpin)
            with self.assertRaisesRegex(ValueError,'stale'):
                P.bind(p,BASE,c,env,r,functions=False)
    def test_missing_unstable_or_incorrect_original_does_not_run_candidate(self):
        for mode in ['missing','epoch','old-not-expected']:
            r=Recorder();c=spec()
            if mode=='epoch':
                payload=P.capture(BASE,c,env,r,functions=False)['preservation']
                P.bind(payload,BASE,c,env,r,functions=False);r.epoch=b'changed\n'
            if mode=='old-not-expected':
                c=spec(replace(GUARD,capture=(),stdout='different\n',exit_code=0))
            out=E.check(BASE,W.patch(BASE,GOOD),c,env,r)
            self.assertEqual(out['status'],'unverified')
            self.assertNotIn('patch',out)
            self.assertTrue(all(t==BASE.digest for t,_ in r.events))
            row=next(z for z in out['verification']['cases'] if z['id']=='one')
            self.assertEqual(row['verdict'],'UNKNOWN')
            self.assertIn({'missing':'missing preservation receipt','epoch':'pinned preservation receipt',
                           'old-not-expected':'does not satisfy preservation expectation'}[mode],row['reason'])
    def test_final_replay_catches_broken_guard(self):
        c=spec();r=Recorder();raw=P.capture(BASE,c,env,r,functions=False)['preservation']
        P.bind(raw,BASE,c,env,r,functions=False);r.final_regression=True
        out=E.check(BASE,W.patch(BASE,GOOD),c,env,r)
        self.assertEqual((out['status'],out['reason']),('no_verified_patch','fresh_patch_replay'))
        self.assertEqual(out['verification']['first_difference']['id'],'one')
        self.assertEqual(r.events.count((GOOD.digest,'one')),4)
        self.assertNotIn('patch',out)


@unittest.skipUnless(os.getenv('HARNESS_WASI_TEST_DIR'),'explicit pinned WASI required')
class RealCLI(unittest.TestCase):
    def test_capture_external_pin_and_measurement_without_scope_expansion(self):
        runtime=os.environ['HARNESS_WASI_TEST_DIR'];root=Path(__file__).resolve().parents[1]
        with TemporaryDirectory() as tmp:
            home=Path(tmp); repo=home/'repo';repo.mkdir()
            source_file=repo/PATH; source_file.write_bytes(BASE.files[PATH].data)
            cfg=home/'owner.json';cfg.write_text(spec().canonical_json())
            saved=home/'captured.json';diff=home/'candidate.diff'
            def cli(verb,*extra,rc):
                p=subprocess.run([sys.executable,'-B','-m','harness',verb,'--repo',str(repo),
                                  '--contract',str(cfg),'--python-wasi',runtime,*map(str,extra)],
                                 cwd=home,env={'PATH':os.defpath,'PYTHONPATH':str(root/'src'),
                                               'PYTHONDONTWRITEBYTECODE':'1'},capture_output=True,timeout=180)
                self.assertEqual(p.returncode,rc,p.stderr.decode()+p.stdout.decode())
                return json.loads(p.stdout)
            ref=cli('capture',rc=0);saved.write_text(json.dumps(ref))
            self.assertEqual(ref['execution']['observations'],2)
            for proposed, rc in [(BAD,1),(GOOD,0)]:
                diff.write_text(W.patch(BASE,proposed))
                out=cli('check','--patch',diff,'--preservation',saved,ref['preservation']['digest'],rc=rc)
                self.assertFalse(out['original_written']); self.assertEqual(source_file.read_bytes(),BASE.files[PATH].data)
                self.assertEqual(out['execution']['observations'],12 if rc==1 else 20)
                self.assertEqual(out['preservation_digest'],ref['preservation']['digest'])
                self.assertEqual(out['verification']['cases'][0]['verdict'],'PASS')
                row=out['verification']['cases'][1]
                self.assertEqual((row['id'],row['verdict']),('one','FAIL' if rc else 'PASS'))
                self.assertTrue(row['base_observation'] and row['candidate_observation'])
                if rc: self.assertNotIn('patch',out)
                else: self.assertEqual((out['reason'],out['patch']),('fresh_patch_replay',diff.read_text()))
