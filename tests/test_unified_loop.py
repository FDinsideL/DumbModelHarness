"""Native, opted-in proposal protocol; first-party simulated behavior, no external model or checkout writes."""
import hashlib,json,time,unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from harness import engine as E,model as M,workspace as W
from harness import syntax_feedback
import test_engine as fx


class Metered(M.ScriptedAdapter):
    """Synthetic token accounting only; use the actual model-boundary text parser."""
    def __init__(self,*responses):
        super().__init__(responses); self.frames=[]
    def count_input(self,frame,**kw):return 100
    def generate(self,frame,max_output,deadline,request_id,**kw):
        self.frames.append(frame)
        return super().generate(frame,max_output,deadline,request_id)


class UnifiedLoop(unittest.TestCase):
    setUp=fx.EngineTests.setUp
    def drive(self,*responses,**kw):
        s=Metered(*responses);self.s=s
        return E.run(self.base,self.contract,'synthetic',self.runner,s,**kw)

    def test_inline_raw_accepted_malformed_coordinates_and_fresh_replay(self):
        raw=self.diff.replace('@@ -7,8 +7,12 @@','@@ -31,1 +36,2 @@')
        got=self.drive(raw,unified_diffs=True)
        self.assertEqual((got['status'],got['calls'],got['patch']),('observed_checks_passed',1,self.diff))
        self.assertEqual(got['attempts'][0]['unified_input']['snapshot'],self.base.digest)
        receipt=got['attempts'][0]['unified_diff']
        self.assertEqual(receipt['mode'],'normalized_hunk_headers')
        self.assertEqual((receipt['raw_sha256'],receipt['cumulative_patch_sha256']),(hashlib.sha256(raw.encode()).hexdigest(),got['patch_sha256']))
        self.assertGreaterEqual(self.runner.events.count((self.good.digest,'columns')),4)
        self.assertEqual(self.s.frames[0].unified_paths,('csvjson.py',))
        self.assertIn('--- a/PATH',self.s.frames[0].messages()[0]['content'])
        self.assertEqual(W.drift(fx.ROOT/'examples/csvjson/project',self.base),())

    def test_off_numbered_or_fenced_never_promoted(self):
        for responses,flags in [
            ((self.diff,self.diff),{}),((self.diff,self.diff),{'anchored':True,'line_ranges':True,'unified_diffs':True}),
            (('diff follows:\n'+self.diff,'```diff\n'+self.diff+'```'),{'unified_diffs':True})]:
            with self.subTest(flags=flags):
                self.runner=fx.Recorded(self.base.digest,self.good.digest)
                got=self.drive(*responses,**flags)
                self.assertNotIn('patch',got);self.assertEqual({d for d,_ in self.runner.events},{self.base.digest})
                self.assertEqual(got['calls'],2)
                if flags.get('line_ranges') or not flags:self.assertEqual(self.s.frames[0].unified_paths,())

    def test_raw_then_json_repair_after_rejected_header(self):
        bad=self.diff.replace('b/csvjson.py','b/nope.py')
        jp=json.dumps({'action':'propose','edits':[{'span':'v0:s1','replacement':self.good.files['csvjson.py'].data.decode()}]})
        got=self.drive(bad,jp,unified_diffs=True)
        self.assertEqual((got['status'],got['calls']),('observed_checks_passed',2))
        self.assertNotIn('unified_diff',got['attempts'][0]);self.assertIn('unified_input',got['attempts'][0])

    def test_invalid_python_diff_discarded_before_next_candidate(self):
        bad='--- a/csvjson.py\n+++ b/csvjson.py\n@@ -10 +10 @@\n-    parser.parse_args()\n+    if True\n'
        got=self.drive(bad,self.diff,unified_diffs=True,syntax_inspector=syntax_feedback.inspect_candidate)
        self.assertEqual((got['status'],got['calls']),('observed_checks_passed',2))
        self.assertEqual(got['attempts'][0]['status'],'repairable_proposal');self.assertEqual(got['attempts'][1]['unified_diff']['current'],self.base.digest)
        self.assertNotIn(got['attempts'][0]['rejected_candidate'],{d for d,_ in self.runner.events})

    def test_path_requires_complete_current_bytes_and_real_edit_rights(self):
        key='p.py'; tree=W.Snapshot({key:W.FileEntry(b'one\ntwo\n',0o644),'ro.py':W.FileEntry(b'hi\n',0o444)},frozenset([key]))
        spans={'one':E.Span(key,0,4,b'one\n',True),'two':E.Span(key,4,8,b'two\n',True,True),'ro':E.Span('ro.py',0,3,b'hi\n',True,True)}
        self.assertFalse(E.full_diff_paths(tree,spans,{'one','ro'}));self.assertEqual(E.full_diff_paths(tree,spans,set(spans)),frozenset([key]))
        self.assertFalse(E.full_diff_paths(tree,spans,set(spans),issued={'view':SimpleNamespace(path=key)}))
        self.assertFalse(E.full_diff_paths(tree,{**spans,'two':E.Span(key,4,8,b'too\n',True)},set(spans)))
        tree=W.Snapshot({key:W.FileEntry(b'#'+b'x'*6000+b'\nprint(1)\n',0o644)},frozenset([key]));sp=E._spans(tree,tree.editable,0,key)
        self.assertFalse(E.full_diff_paths(tree,sp,set(sp)))

    def test_model_content_boundary_for_local_or_scripted(self):
        f=M.compose_frame('fix',[],{},unified_paths=('csvjson.py',))
        for text in [self.diff,'diff --git a/csvjson.py b/csvjson.py\n'+self.diff]:
            a=M.LocalAdapter('http://localhost:9999','m');build={'model':'m','usage':{'prompt_tokens':9,'completion_tokens':2},'choices':[{'finish_reason':'stop','message':{'role':'assistant','content':text}}]}
            with patch.object(a,'_request',side_effect=[{'data':[{'id':'m'}]},build]):
                got=a.generate(f,100,time.monotonic()+5,'r');self.assertEqual(got.action['wire'],text.encode());self.assertEqual(got.usage.output_tokens,2)
        for fail in ['length','content_filter']:
            raw={'choices':[{'finish_reason':fail,'message':{'role':'assistant','content':self.diff}}]}
            with self.assertRaises(M.ModelError):M._decode(raw,allow_unified=True)
        with self.assertRaises(M.ModelActionError):M._finished_text(json.dumps({'action':'unified_diff','wire':self.diff}),M.Usage(),allow_unified=True)
        with self.assertRaises(M.ModelActionError):M._finished_text(self.diff,M.Usage())

@unittest.skipUnless(__import__('os').environ.get('HARNESS_WASI_TEST_DIR'),'requires the explicitly pinned local WASI blobs')
class ActualFirstParty(unittest.TestCase):
    def test_raw_text_via_native_engine_real_original_change_preserve_replay(self):
        import os
        from harness.contract import load_contract
        from harness.python_wasi import PythonWasiRunner
        root=fx.ROOT; contract=load_contract(root/'examples/csvjson/contract.json')
        base=W.capture(root/'examples/csvjson/project',contract.read_paths,contract.edit_paths)
        canonical=(root/'bench/smoke/patches/reference.diff').read_text()
        proposal=canonical.replace('@@ -7,8 +7,12 @@','@@ -88,2 +99,9 @@')
        self.assertNotEqual(proposal,canonical)
        class Counted:
            def __init__(self,r):self.r=r;self.events=[]
            def run(self,snap,case,env,*,fresh):
                self.events.append((snap.digest,case.id,fresh))
                return self.r.run(snap,case,env,fresh=fresh)
        with PythonWasiRunner(os.environ['HARNESS_WASI_TEST_DIR']) as actual:
            runner=Counted(actual);adapter=Metered(proposal)
            decision=E.run(base,contract,actual.environment,runner,adapter,unified_diffs=True)
        self.assertEqual((decision['status'],decision['calls'],decision['patch']),('observed_checks_passed',1,canonical))
        self.assertEqual(decision['attempts'][0]['unified_diff']['cumulative_patch_sha256'],decision['patch_sha256'])
        candidate=W.apply_patch(base,canonical)
        for c in contract.cases:
            self.assertGreaterEqual(runner.events.count((candidate.digest,c.id,True)),4)
        self.assertTrue(all(fresh for _,_,fresh in runner.events))
        self.assertEqual(W.drift(root/'examples/csvjson/project',base),())
