"""Exact, opt-in public mismatch display. Simulated rows below are not runtime evidence."""
from dataclasses import replace
import json,unittest

from harness import verify as V
from harness.contract import Source
from harness.text_difference import first_difference
from test_obligations_verify import A,B,K,native,obs,snap,Stub

ENV="python-wasi:sha256:"+"a"*64

class TextWindow(unittest.TestCase):
    def test_late_whitespace(self):
        e=b'x'*97+b'\r\n'+b'y'*23+b'  tail\tend\n'
        a=e[:122]+b'\ttail\tend\n'
        self.assertEqual(V._short(a),V._short(e))
        d=first_difference(e,a)
        self.assertEqual((d["byte_offset"],d["line_number"],d["line_byte_offset"]),(122,2,23))
        self.assertIn(r'\u0020\u0020',d["expected_excerpt"]); self.assertIn(r'\ttail',d["actual_excerpt"])
        self.assertFalse(d["expected_eof"] or d["actual_eof"])
        for k,raw in [('expected',e),('actual',a)]:
            start=d[k+'_start_byte'];snippet=json.loads(d[k+'_excerpt']).encode()
            self.assertEqual(raw[start:start+len(snippet)],snippet)
            self.assertLessEqual(len(snippet),31)
    def test_eof_multibyte_crlf(self):
        e='A\r\né𐍈'.encode(); a='A\r\nê𐍈'.encode()
        d=first_difference(e,a)
        self.assertEqual((d["byte_offset"],d["line_number"],d["line_byte_offset"]),(4,2,1))
        self.assertIn("é",d["expected_excerpt"]); self.assertIn("ê",d["actual_excerpt"])
        d=first_difference(e,a[:3]); self.assertTrue(d['actual_eof']);self.assertFalse(d['expected_eof'])
        d=first_difference(b'',b'\n'); self.assertTrue(d['expected_eof']);self.assertEqual(d['expected_excerpt'],'""')
        d=first_difference(b'a\r\n',b'a\n')
        self.assertEqual(d["byte_offset"],1); self.assertIn(r'\r\n',d['expected_excerpt'])
        x='😀'*11;d=first_difference((x+'é'+x).encode(),(x+'ê'+x).encode())
        self.assertEqual((d['byte_offset'],d['expected_start_byte']),(45,32))
        self.assertEqual(json.loads(d['actual_excerpt']).encode(),(x+'ê'+x).encode()[32:58])
    def test_omit_nonpointwise_binary_truncated_or_unavailable(self):
        for b in (b'\xff',b'x\0',b'\x1b[2J',b'\x7f',b'a'*8193,'\u202e'.encode()):
            self.assertIsNone(first_difference(b,b'x'));self.assertIsNone(first_difference(b'y',b))
        self.assertIsNone(first_difference(b'same',b'same'))
        self.assertIsNone(first_difference(b'a',bytearray(b'b')))
    def test_public_permission_filters_legacy_and_ordinary_streams(self):
        c=native();self.assertEqual(V.public_text_case_ids(c),{'left','right'})
        c2=replace(c,cases=(A,replace(B,compare='ordered_json',stdout='{}'),K));self.assertEqual(V.public_text_case_ids(c2),{'left'})
        repo=replace(c,sources=c.sources+(Source('repo','repo','approved spec',locator='file.md',approved_by='direction'),),
                     cases=(replace(A,source_id='repo'),B,K),change_obligations=('repo','reverse'))
        self.assertEqual(V.public_text_case_ids(repo),{'left','right'})
        test=replace(A,stdout=None,stderr='hello\n')
        _,row=V._baseline_case(Stub(snap(b'base'),{'left':obs('','different')},{}),snap(b'base'),test,ENV,public_text=True)
        self.assertEqual((row.reason,row.text_difference['byte_offset']),('stderr',0))
        for case, observation in ((replace(A,required=False),obs('x')), (K,obs('x')),
                                 (replace(A,compare='ordered_json',stdout='{}'),obs('[]')),
                                 (A,V.Observation(1,b'other',b''))):
            self.assertIsNone(V._compare(case,observation,V._expected(case),public_text=True).text_difference)
        selected={'left'};base=snap(b'base')
        def measured(selection,env=ENV):
            r=Stub(base,{'left':obs('old'),'right':obs('old'),'keep':obs('ok\n')},{})
            if selection is not None:r.public_text_cases=selection
            return V.baseline(base,c,env,r).to_dict(),r.calls
        both,calls=measured(selected)
        self.assertIn('text_difference',both['cases'][0]);self.assertIn('text_difference',both['first_difference'])
        self.assertNotIn('text_difference',both['cases'][1]);self.assertNotIn('text_difference',both['cases'][2])
        for selection,env in [(None,ENV),({'unknown'},ENV),('left',ENV),(selected,'unqualified')]:
            normal,observed=measured(selection,env)
            self.assertNotIn('text_difference',json.dumps(normal));self.assertEqual(calls,observed)
        r=Stub(base,{'left':V.RunUnavailable('output cap'),'right':obs('x'),'keep':obs('ok\n')},{})
        r.public_text_cases=selected
        report=V.baseline(base,c,ENV,r).to_dict()
        self.assertEqual(report['verdict'],'UNKNOWN');self.assertNotIn('text_difference',json.dumps(report))

