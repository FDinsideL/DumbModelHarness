"""Deterministic range wire/geometry tests, using only inert text and first-party fixtures."""
from dataclasses import replace
import json
import re
import unittest
from harness import anchors,engine,line_edits as le,model,workspace as w
from test_engine import EngineTests as Fixture

setup_fixture = Fixture.setUp
del Fixture

class Ranges(unittest.TestCase):
    setUp = setup_fixture

    def data(self,data):
        b=w.Snapshot({'csvjson.py':w.FileEntry(data,0o640),'note.txt':w.FileEntry(b'other',0o644)},frozenset({'csvjson.py'}))
        return b,le.issue(b,self.contract,b.digest,'csvjson.py',0,len(data))
    def apply(self,b,v,lo,hi,rows):
        a={'view':v.id,'first':lo,'last':hi,'new_lines':rows}
        return le.apply(b,self.contract,b.digest,{v.id:v},[a])
    def test_duplicate_lines_only_selected_occurrence_and_preserve_eol(self):
        for sep in (b'\n',b'\r\n',b'\r'):
            for eof in (b'',sep):
                b,v=self.data(sep.join([b'same',b'same',b'tail'])+eof)
                self.assertIn('2|same',le.render_view(v));e=self.apply(b,v,2,2,['x','y'])
                self.assertEqual(e.files['csvjson.py'].data,sep.join([b'same',b'x',b'y',b'tail'])+eof)
                self.assertEqual(w.apply_patch(b,w.patch(b,e)).digest,e.digest)
    def test_mixed_endings_and_terminal_ambiguity(self):
        b,v=self.data(b'A\rB\nC\r\nD')
        self.assertEqual(self.apply(b,v,1,4,['z','a','b','c']).files['csvjson.py'].data,b'z\ra\nb\r\nc')
        for lo,hi,rows in [(1,4,['x']), (4,4,['']), (2,2,[''])]:
            with self.assertRaises(ValueError):self.apply(b,v,lo,hi,rows)
    def test_reject_changed_context_even_for_identical_selected_text(self):
        b,v=self.data(b'A\nB\n');ed=[{'view':v.id,'first':1,'last':1,'new_lines':['Z']}]
        current=w.Snapshot({**b.files,'note.txt':w.FileEntry(b'new',0o644)},b.editable)
        for tree,c,base,vs in ((current,self.contract,b.digest,{v.id:v}),(b,self.contract,'0'*64,{v.id:v}),
                 (b,replace(self.contract,scope=replace(self.contract.scope,read_paths=self.contract.read_paths+('note.txt',))),b.digest,{v.id:v}),(b,self.contract,b.digest,{}),
                 (b,self.contract,b.digest,{v.id:replace(v,data=b'Z\nB\n')})):
            with self.assertRaises(ValueError):le.apply(tree,c,base,vs,ed)
        with self.assertRaises(ValueError):le.issue(b,self.contract,b.digest,'note.txt',0,5)
    def test_partial_view_refuses_crlf_seam_or_outside_lines(self):
        b,v=self.data(b'A\r\nB\r\nC');q=le.issue(b,self.contract,b.digest,v.path,3,6)
        self.assertEqual(q.data,b'B\r\n')
        self.assertEqual(self.apply(b,q,1,1,['D']).files[v.path].data,b'A\r\nD\r\nC')
        for a,z in ((2,3),(0,2),(4,6),(-1,3)):
            with self.assertRaises(ValueError):le.issue(b,self.contract,b.digest,v.path,a,z)
        with self.assertRaises(ValueError):self.apply(b,q,2,2,['outside'])
    def test_budget_overlaps_invalid_rows_and_no_mutation(self):
        b,v=self.data(b'a\nb\nc\n');orig=b.digest
        for rows in ([],['Z\r'],['Z\n'],['\0'],['X'*24000],['a']):
            with self.assertRaises(ValueError):self.apply(b,v,1,1,rows)
        good={'view':v.id,'first':1,'last':2,'new_lines':['d']}
        for other in (dict(good,first=2,last=3),dict(good,first=True),{'span':'x','old':'a','new':'c'}):
            with self.assertRaises(ValueError):le.apply(b,self.contract,b.digest,{v.id:v},[good,other])
        self.assertEqual(b.digest,orig)
    def test_native_completed_reply_requires_issued_range_surface(self):
        text=json.dumps({'action':'propose','edits':[{'view':'r:'+'a'*24,'first':1,'last':1,'new_lines':['new']}]})
        for only in (False,True):
            with self.assertRaises(model.ModelActionError):model._finished_text(text,model.Usage(),anchored=True,proposal_only=only)
            self.assertEqual(model._finished_text(text,model.Usage(),anchored=True,proposal_only=only,allow_ranges=True).action,json.loads(text))

    def test_live_native_right_view_exact_edit_existing_verifier(self):
        class Adapter:
            def count_input(self,frame,**kw):return 150
            def generate(self,frame,*args,**kw):
                self.frame=frame
                display=frame.messages()[1]["content"];assert '\n10|    parser.parse_args()\n11|' in display;k=re.search(r'\[(r:[0-9a-f]{24}) ',display)[1]
                a={'action':'propose','edits':[
                  {'view':k,'first':10,'last':10,'new_lines':['    parser.add_argument("--columns")','    args = parser.parse_args()']},
                  {'view':k,'first':12,'last':12,'new_lines':['    if args.columns is not None:','        keys = args.columns.split(",")',
                  '        rows = [{key: row[key] for key in keys} for row in rows]','    print(json.dumps(rows, ensure_ascii=False))']}]}
                return model._finished_text(json.dumps(a),model.Usage(source="synthetic"),anchored=frame.anchored,allow_ranges=frame.allow_ranges)
        a=Adapter();r=engine.run(self.base,self.contract,'synthetic',self.runner,a,anchored=True,line_ranges=True)
        self.assertEqual((r['calls'],r['status'],r['patch']),(1,'observed_checks_passed',self.diff))
        self.assertEqual(a.frame.prompt_bytes,sum(len(m['content'].encode()) for m in a.frame.messages()))
