import json
from pathlib import Path
import unittest
from harness import workspace as w,engine,guidance
from harness.contract import load_contract
from harness.verify import Observation
HERE=Path(__file__).resolve().parents[1]

@unittest.skipUnless(w.capture_capability().available,"Linux descriptor input")
class CompatView(unittest.TestCase):
    def test_larger_explicit_view_byte_complete_and_reissuable(self):
        c=load_contract(HERE/'examples/csvjson/contract.json')
        b=w.capture(HERE/'examples/csvjson/project',c.read_paths,c.edit_paths)
        name=next(iter(b.files));f=b.files[name];data=(b'# existing line with explanatory comment\n'*550)+f.data
        b=w.Snapshot({name:w.FileEntry(data,0o644)},frozenset([name]))
        with self.assertRaises(ValueError):engine.diagnostic(b,c,[],all_spans=True)
        v=engine.diagnostic(b,c,[],all_spans=True,anchored=True,large_view=True)
        self.assertEqual(v['shown'],['v0:r1']);spans,shown=engine.external_view(b,c.edit_paths,name,[],0,all_spans=True,anchored=True,large_view=True)
        self.assertEqual(spans['v0:r1'].old,data)
        old='import argparse'
        self.assertIn(old.encode(),data)
        a=json.dumps({'action':'propose','edits':[{'span':'v0:r1','old':old,'new':old+' # literal'}]})
        r=engine.diagnostic(b,c,[],all_spans=True,anchored=True,action=a,expected_base=b.digest,expected_contract=c.digest,large_view=True)
        self.assertEqual(w.apply_patch(b,r['diagnostic_patch']).files[name].data,data.replace(old.encode(),(old+' # literal').encode()))
        oversize=w.Snapshot({name:w.FileEntry(b'# a\n'*8193,0o644)},frozenset([name]))
        with self.assertRaises(ValueError):engine.diagnostic(oversize,c,[],all_spans=True,large_view=True)
    def test_charged_initial_select_is_explicit_and_reissuable(self):
        root=HERE/'examples/package_labels';c=load_contract(root/'contract.json');b=w.capture(root/'project',c.read_paths,c.edit_paths)
        class R:
            def run(_,snap,case,env,*,fresh):
                v=json.loads(case.stdin)['args'][0]
                return Observation(0,json.dumps({'return':v.lower()},ensure_ascii=False).encode(),b'')
        f=engine.observe_frame(b,c,"synthetic",R())
        self.assertEqual(len(f['reads_for_proposal']),1)
        sp,shown=engine.external_view(b,c.edit_paths,c.cases[0].argv[1],f['reads_for_proposal'],0,anchored=True)
        self.assertEqual(shown,set(f['shown']))
        self.assertTrue(all(h['issued'] in shown for h in f['source_leads']['locations']))
