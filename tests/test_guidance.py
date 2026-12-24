"""The original and candidate cause leads to point to current source, not an imagined fix."""
import json
from pathlib import Path
import unittest
from harness import engine,workspace as w,verify as v,repair,guidance
from harness.contract import load_contract
ROOT=Path(__file__).resolve().parents[1]/"examples/package_labels"

@unittest.skipUnless(w.capture_capability().available,"descriptor snapshot unavailable")
class Guidance(unittest.TestCase):
    def setUp(self):
        self.c=load_contract(ROOT/"contract.json")
        self.b=w.capture(ROOT/"project", self.c.read_paths, self.c.edit_paths)
        self.bad=(ROOT/"wrong.diff").read_text()
    def scripted(self,mode="normal"):
        base=self.b
        class Recorded:
            def run(_,tree,case,env,*,fresh):
                if mode=="unknown":raise v.RunUnavailable("no observation")
                values={"space":" a " if tree==base else "a","tab":"\tb\t" if tree==base else "b","accent":"é té"}
                return v.Observation(0,(json.dumps({"return":values[case.id]},ensure_ascii=False)+"\n").encode(),b"")
        return Recorded()
    def test_baseline_measured_and_failing_candidate_rebound_to_its_own_tree(self):
        f=engine.observe_frame(self.b,self.c,'recorded',self.scripted(),all_spans=True)
        self.assertEqual((f['status'],f['reason'],f['baseline_state'],f['observed_checks']),('unverified','observed_original_frame','needs_change',3))
        self.assertNotIn('patch',f)
        self.assertEqual(f['witness']['id'],'space')
        entry,helper=f['source_leads']['locations']
        self.assertEqual([(x['path'],x['writable']) for x in (entry,helper)],[('labels/report.py',False),('labels/formatting.py',True)])
        self.assertEqual(set(f['source_leads']['preserve_case_ids']),{'tab','accent'})
        result=engine.check(self.b,self.bad,self.c,'recorded',self.scripted()); self.assertEqual(result['status'],'no_verified_patch')
        fail=repair.frame_after_failure(self.b,self.c,self.bad,result,all_spans=True,anchored=True,function_leads=True)
        self.assertEqual(fail['witness']['id'],'tab')
        self.assertEqual(fail['candidate'],w.apply_patch(self.b,self.bad).digest)
        self.assertTrue(all(row['issued'].startswith('v1:') for row in fail['source_leads']['locations']))
        self.assertNotIn('source_leads',repair.frame_after_failure(self.b,self.c,self.bad,result,all_spans=True,anchored=True))
    def test_incomplete_view_live_charges_each_new_issued_read_once(self):
        spans=engine._spans(self.b,self.c.edit_paths,0,'labels/report.py')
        first={next(iter(spans))}; witness={'id':'space','kind':'change','reason':'stdout','expected':'a','actual':' a '}
        _,shown,used,lead=guidance.guided(self.b,self.c,witness,spans,first,spare_reads=0)
        self.assertEqual(used,0); self.assertEqual(shown,first); self.assertEqual(len(lead['locations']),1)
        self.assertNotIn('formatting.py',json.dumps(lead))
        _,shown,used,lead=guidance.guided(self.b,self.c,witness,spans,first,spare_reads=1)
        self.assertEqual(used,1);self.assertEqual(len(shown),2); self.assertEqual(len(lead['locations']),2)
        self.assertEqual(guidance.guided(self.b,self.c,witness,spans,shown,spare_reads=1)[2],0)
    def test_unknown_has_no_frame_or_leads(self):
        f=engine.observe_frame(self.b,self.c,'recorded',self.scripted("unknown"),all_spans=True)
        self.assertEqual(f['reason'],'original_frame_unavailable');self.assertNotIn('messages',f);self.assertNotIn('source_leads',f)
