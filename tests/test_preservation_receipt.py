"""Protocol fault injection, NOT a real runtime behavior benchmark."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import json,unittest
from harness import engine,model,preservation as P,verify as V,workspace as W
from harness.contract import load_contract
from test_engine import ROOT, Recorded


class TwoEpochs(unittest.TestCase):
    def setUp(self):
        self.old=load_contract(ROOT/'examples/csvjson/contract.json')
        self.clauses=tuple(replace(c,capture=('stdout',)) if c.kind=='preserve' else c for c in self.old.cases)
        self.new=self.old.revise(cases=self.clauses)
        self.b=W.capture(ROOT/'examples/csvjson/project',self.old.read_paths,self.old.edit_paths)
        self.patch=(ROOT/'bench/smoke/patches/reference.diff').read_text()
        self.a=W.apply_patch(self.b,self.patch)
    def runner(self,epoch,candidate_exit=0):
        class Fixture(Recorded):
            def run(r,snap,case,env,*,fresh):
                if case.kind=='preserve':
                    r.events.append((snap.digest,case.id))
                    return V.Observation(candidate_exit if snap.digest!=self.b.digest else 0, epoch, b'')
                return super().run(snap,case,env,fresh=fresh)
        return Fixture(self.b.digest,self.a.digest)
    def test_independent_epoch_rejects_without_solving_candidate(self):
        early=self.runner(b'frozen output not exported')
        report=P.capture(self.b,self.new,'synthetic',early,functions=False)
        block=report['preservation']
        self.assertEqual(len(early.events),4)
        self.assertNotIn('frozen output',json.dumps(report))
        # Legacy differential uses a fresh stable reference for THIS invocation.
        l=engine.check(self.b,self.patch,self.old,'synthetic',self.runner(b'changed epoch'))
        self.assertEqual(l['status'],'observed_checks_passed')
        later=self.runner(b'changed epoch')
        P.bind(block,self.b,self.new,'synthetic',later,functions=False)
        out=engine.check(self.b,self.patch,self.new,'synthetic',later)
        self.assertEqual(out['status'],'unverified')
        self.assertNotIn('patch',out)
        self.assertTrue(all(tree==self.b.digest for tree,_ in later.events))
        self.assertTrue(any('pinned' in r['reason'] for r in out['verification']['cases']))
    def test_stdout_only_is_not_an_assertion_about_candidate_exit_status(self):
        r=self.runner(b'normal base',candidate_exit=7)
        rec=P.capture(self.b,self.new,'synthetic',r,functions=False)['preservation']
        P.bind(rec,self.b,self.new,'synthetic',r,functions=False)
        out=engine.check(self.b,self.patch,self.new,'synthetic',r)
        self.assertEqual(out['status'],'observed_checks_passed')
        preserved=[c for c in out['verification']['cases'] if c['kind']=='preserve']
        self.assertTrue(all(tuple(c['compared_facets'])==('stdout',) and c['observed_exit_code']==7 for c in preserved))
        rc=self.old.revise(cases=tuple(replace(c,capture=('stdout','exit_code')) if c.kind=='preserve' else c for c in self.old.cases))
        rec=P.capture(self.b,rc,'synthetic',r,functions=False)['preservation']
        P.bind(rec,self.b,rc,'synthetic',r,functions=False)
        out=engine.check(self.b,self.patch,rc,'synthetic',r)
        self.assertEqual(out['status'],'no_verified_patch')
    def test_pin_report_bytes_are_not_an_authentication_mechanism(self):
        report=P.capture(self.b,self.new,'synthetic',self.runner(b'x'),functions=False)
        block=report['preservation'];pin=block['digest']
        with TemporaryDirectory() as d:
            f=Path(d)/'report.json';f.write_text(json.dumps(report))
            self.assertEqual(P.read_pin(f,pin)[0],block)
            block['rows']['plain']='0'*64
            block['digest']=V._hash({k:v for k,v in block.items() if k!='digest'})
            f.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError,'independently'):P.read_pin(f,pin)
            self.assertEqual(P.read_pin(f,block['digest'])[0],block)
            r=self.runner(b'x');P.bind(block,self.b,self.new,'synthetic',r,functions=False)
            actual=engine.check(self.b,self.patch,self.new,'synthetic',r)
            self.assertEqual(actual['status'],'unverified')
            self.assertNotIn('patch',actual)
