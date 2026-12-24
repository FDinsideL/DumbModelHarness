"""Explicit coverage in a real model-facing frame, no subject code or inference."""
from pathlib import Path
import json
import unittest
from harness import engine, repair, workspace as w
from harness.contract import Contract,Source,Case
from harness.verify import Observation

def case(i,src,want,kind='change'):
    return Case(i,kind,('python','cli.py','entry'),src,stdin=i,stdout=want,exit_code=0)
def setup():
    c=Contract.from_request('Translate west and east.',read_paths=['cli.py'],edit_paths=['cli.py'])
    c=c.revise(sources=[Source('west','owner','Handle west.'),Source('east','repo','Handle east.',locator='external:1',approved_by='request')],change_obligations=['west','east'],
               cases=[case('w','west','W'),case('e','east','E'),case('p','request','P','preserve')])
    b=w.Snapshot({'cli.py':w.FileEntry(b'v=0\n',0o640)},frozenset({'cli.py'}))
    return c,b
class Samples:
    def __init__(self,base,old_green=False):self.base=base;self.count=0;self.old_green=old_green
    def run(self,t,c,e,*,fresh):
        assert fresh;self.count+=1
        p=c.id=='p' or (c.id=='w' and t.digest!=self.base) or (self.old_green and c.id=='e')
        return Observation(0,c.stdout.encode() if p else b'?',b'')
class Feedback(unittest.TestCase):
    def test_measured_two_dimension_original_and_repair(self):
        c,b=setup();r=Samples(b.digest)
        f=engine.observe_frame(b,c,'test',r,all_spans=True,anchored=True)
        self.assertEqual([i['first_failed_case'] for i in f['witness']['confirmed_change_evidence']],['w','e'])
        self.assertIn('Handle east.',f['messages'][1]['content'])
        draft=w.edit_exact(b,'cli.py',b.files['cli.py'].digest,b'v=0',b'v=1');patch=w.patch(b,draft)
        q=engine.check(b,patch,c,'test',r);self.assertEqual(q['status'],'no_verified_patch');rf=repair.frame_after_failure(b,c,patch,q,all_spans=True,anchored=True)
        self.assertEqual(rf['witness']['id'],'e');self.assertEqual([i['first_failed_case'] for i in rf['witness']['confirmed_change_evidence']],[None,'e'])
    def test_static_is_not_coverage_or_runtime(self):
        c,b=setup();f=engine.diagnostic(b,c,(),all_spans=True)
        self.assertEqual(f['reason'],'material_changes_need_a_measured_frame');self.assertNotIn('messages',f)
        g=engine.observe_frame(b,c,'test',Samples(b.digest,True));self.assertIn('east',g['question']);self.assertNotIn('messages',g)
if __name__=='__main__':unittest.main()
