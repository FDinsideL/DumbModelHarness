"""Synthetic control-plane tests. No subject code or model is executed."""
import unittest
from harness import action_feedback as af, anchors, engine, model, workspace as ws
from harness.source_context import find_context
from test_engine import EngineTests as _Fixture
setup_fixture = _Fixture.setUp
del _Fixture

def snapshot(files):
    return ws.Snapshot({p:ws.FileEntry(t.encode(),0o644) for p,t in files.items()},
                       frozenset([next(iter(files))]))

class ContextTests(unittest.TestCase):
    def test_neighborhood_includes_actual_condition_and_else_and_dedupes(self):
        s=snapshot({"m.py":"if plain:\n    return parse(x)\nelse:\n    return parse(y)\n"})
        raw,n=find_context(s,"parse(",remaining=4096)
        self.assertIn("1: if plain:",raw);self.assertEqual(raw.count("3: else:"),1)
        self.assertEqual(raw.count("[FILE m.py]"),1);self.assertIn("2/2 matching",raw)
        self.assertEqual(n,len(raw.encode()))

    def test_utf8_budget_and_oversize_lines(self):
        s=snapshot({"a.py":"z한\n"+"很"*2500+"z\nz\n"})
        for lim in (0,5,80,150,10000):
            t,n=find_context(s,"z",remaining=lim)
            self.assertEqual(n,len(t.encode()));self.assertLessEqual(n,min(lim,4096))
            self.assertNotIn("很",t)
        self.assertIn("2/3 matching",find_context(s,"z",remaining=4096)[0])

    def test_scope_cap_and_explicit_input_types(self):
        s=snapshot({"m.py":"ab\n"*18,"n.py":"outside-view\n"})
        t,n=find_context(s,"a",path="m.py",radius=4,remaining=4096)
        self.assertIn("6/18",t);self.assertNotIn("outside",t);self.assertLessEqual(t.count(": ab"),6)
        for kw in ({"path":"../m.py"},{"path":"absent.py"},{"radius":True},{"remaining":-1}):
            with self.assertRaises(ValueError):find_context(s,"a",**({"remaining":20}|kw))
        for lit in ("", "a\nb", "한"*60):
            with self.assertRaises(ValueError):find_context(s,lit,remaining=200)

    def test_anchor_presence_not_provenance(self):
        s=snapshot({"a.py":"xxxx = after\n","readonly.py":"other"})
        check=lambda a,b:af.file_anchor_facts(s,"a.py",a,b)
        self.assertEqual(check("xx","after"),{"reason":"anchor_ambiguous","count":3})
        self.assertEqual(check("before","after"),{"reason":"anchor_not_found","count":0,"replacement_present":True})
        self.assertFalse(check("before","")["replacement_present"])
        self.assertEqual(check("after","after")["reason"],"anchor_no_change")
        self.assertEqual(check("after","before")["reason"],"anchor_unique")
        for p in ("bad","readonly.py","../a.py"):
            with self.assertRaises(ValueError):af.file_anchor_facts(s,p,"other","after")

    def test_overlap_count_against_position_oracle(self):
        from itertools import product

        def check(data, old):
            count = sum(data.startswith(old, i) for i in range(len(data)))
            reason = "anchor_ambiguous" if count > 1 else "anchor_unique" if count else "anchor_not_found"
            new = b"b" if old != b"b" else b"x"
            expected = {"reason": reason, "count": count}
            if not count:
                expected["replacement_present"] = new in data
            self.assertEqual(af.anchor_facts(data, old, new), expected)
            self.assertEqual(af.anchor_facts(data, old, old),
                             {"reason": "anchor_no_change", "count": count})

        for size in range(6):
            for seq in product(b"ab", repeat=size):
                for length in range(1, 5):
                    for key in product(b"ab", repeat=length):
                        check(bytes(seq), bytes(key))
        # Broken periodic runs exercise fallback through multiple prefix lengths,
        # with overlapping, disjoint and near-matches before/after the break.
        for unit in (b"a", b"aba", b"aabaab", b"\x00\xffa\xff", b"abacaba"):
            for size in (31, 32, 33, 64, 97):
                old = (unit * size)[:size]
                run = unit * (size * 2)
                check(old + b"!" + run + b"!" + old[:-1] + b"!" + run + old, old)

    def test_dense_long_anchor_does_not_repeat_full_search_per_hit(self):
        import sys
        source = b"ab" * 8192
        old = source[:len(source) // 2]
        searches = 0

        def count_calls(frame, event, method):
            nonlocal searches
            if (event == "c_call" and getattr(method, "__self__", None) is source
                    and method.__name__ == "find"):
                searches += 1

        # Count full-needle search calls instead of timing a loaded CI machine.
        previous = sys.getprofile()
        try:
            sys.setprofile(count_calls)
            facts = af.anchor_facts(source, old, b"x")
        finally:
            sys.setprofile(previous)
        self.assertEqual(facts, {"reason": "anchor_ambiguous", "count": 4097})
        self.assertLessEqual(searches, 64)  # Old loop: one per hit plus a miss.

    def test_sparse_long_anchor_does_not_scan_unrelated_tail(self):
        import sys
        cases = (
            (b" " * 34 + b"def process(value):\n    return value + 1\n" * 6000, b" " * 33, 2),
            (b"a" * 101 + b"b" * (262144 - 101), b"a" * 100, 2),
            (b"b" * (262144 - 65537) + b"a" * 65537, b"a" * 65536, 2),
            (b"a" * 1100 + b"b" * (262144 - 1100), b"a" * 100, 1001),
        )

        for source, old, count in cases:
            work = 0
            def trace(frame, event, arg):
                nonlocal work
                if frame.f_globals is af.__dict__:
                    if event == "line":
                        work += 1
                    return trace

            # Measure Python work, not elapsed time: a tiny overlap cluster
            # must not cause a full-file byte-by-byte scan or prefix table.
            previous = sys.gettrace()
            try:
                sys.settrace(trace)
                facts = af.anchor_facts(source, old, b"x")
            finally:
                sys.settrace(previous)
            self.assertEqual(facts, {"reason": "anchor_ambiguous", "count": count})
            self.assertLess(work, 1024)

    def test_writable_anchor_exact_byte_limits_and_argument_types(self):
        s = snapshot({"a.py": "ab" * 131072, "other.py": "do not read"})
        check = lambda old, new: af.file_anchor_facts(s, "a.py", old, new)
        self.assertEqual(check("ab" * 65536, "x"), {"reason": "anchor_ambiguous", "count": 65537})
        self.assertEqual(check("ab" * 131072, ""), {"reason": "anchor_unique", "count": 1})
        with self.assertRaisesRegex(ValueError, "action byte limit"):
            check("é" * 131073, "")
        with self.assertRaisesRegex(ValueError, "action byte limit"):
            check("ab", "é" * 131073)
        class ByteSubclass(bytes):
            pass
        class StrSubclass(str):
            pass
        for args in ((ByteSubclass(b"a"), b"a", b"b"),
                     (b"a", ByteSubclass(b"a"), b"b"),
                     (b"a", b"a", ByteSubclass(b"b")),
                     (bytearray(b"a"), b"a", b"b"), (b"a", b"", b"b"),
                     (b"a", bytearray(b"a"), b"b"), (b"a", b"a", "b")):
            with self.assertRaises(ValueError):
                af.anchor_facts(*args)
        with self.assertRaisesRegex(ValueError, "not a granted writable file"):
            af.file_anchor_facts(s, "other.py", "do not read", "")
        with self.assertRaisesRegex(ValueError, "expected literal text"):
            check(b"ab", "x")
        with self.assertRaisesRegex(ValueError, "expected literal text"):
            check(StrSubclass("ab"), "x")
        with self.assertRaisesRegex(ValueError, "not a granted writable file"):
            af.file_anchor_facts(s, StrSubclass("a.py"), "ab", "x")

    def test_native_anchor_explains_only_current_issued_span(self):
        from test_anchors import edit, fixture
        tree, spans=fixture(b"ready = True\n")
        for old,new,present in (("previous","ready",True),("absent","not present",False)):
            with self.assertRaises(anchors.AnchorError) as err:
                anchors.apply(tree,spans,set(spans),[edit(old,new)])
            self.assertEqual(err.exception.code,"anchor_not_found")
            self.assertIs(err.exception.detail["replacement_present"],present)
            self.assertNotIn("applied_before",err.exception.detail)
            self.assertEqual(tree.files["unit.py"].data,b"ready = True\n")
        with self.assertRaises(anchors.AnchorError) as err:
            anchors.apply(tree,spans,set(),[edit("absent","ready")])
        self.assertNotIn("replacement_present",err.exception.detail)

    def test_only_current_snapshot_and_real_line_boundaries(self):
        old=snapshot({"p.py":"old guard\rhit()\relif second:\r"})
        new=snapshot({"p.py":"current guard\rhit()\relif third:\r"})
        self.assertNotEqual(old.digest,new.digest)
        t,n=find_context(new,"hit",remaining=512)
        self.assertIn("1: current guard\n2: hit()\n3: elif third:",t)
        self.assertNotIn("old",t)

    def test_wire_classifier(self):
        for a in ({"edits":[]},{"action":"propose","edits":[]}):self.assertTrue(af.empty_proposal(a))
        for a in (None,{"edits":[],"unused":1},{"files":{}},{"action":"read","edits":[]}):self.assertFalse(af.empty_proposal(a))
        for flag in (True,False):
            with self.assertRaises(model.ModelActionError) as er:
                model._finished_text('{"action":"propose","edits":[]}',model.Usage(source="simulated"),anchored=flag)
            self.assertEqual(er.exception.edit_diagnostic,{"reason":"empty_proposal","applied":False})

class LoopTests(unittest.TestCase):
    setUp=setup_fixture
    def test_repeat_empty_cost_and_no_subject(self):
        class Mock:
            def __init__(self):self.frames=[]
            def count_input(self,frame,**kw):return 100
            def generate(self,frame,*args,**kw):
                self.frames.append(frame.messages())
                return model._finished_text('{"action":"propose","edits":[]}',model.Usage(source="simulated"),anchored=True)
        adapter=Mock()
        result=engine.run(self.base,self.contract,"synthetic",self.runner,adapter,anchored=True,
                          limits=engine.Limits(calls=3,reads=0))
        self.assertEqual((result["reason"],result["calls"]),("stalled_empty_proposal",2))
        self.assertTrue(result["reserved_tokens"]>200)
        self.assertEqual({p for p,_ in self.runner.events},{self.base.digest})
        self.assertNotIn("patch",result);text=adapter.frames[1][1]["content"]
        self.assertIn("nothing changed or tested",text)
        self.assertNotIn("Or request a current source read",text)

    def test_defined_invalid_is_not_transport_failure(self):
        class Mock:
            calls=0
            def count_input(self,frame,**kw):return 100
            def generate(self,*args,**kw):
                self.calls+=1
                reply="[]" if self.calls==1 else '{"action":"propose","edits":[]}'
                return model._finished_text(reply,model.Usage(source="simulated"),anchored=True)
        result=engine.run(self.base,self.contract,"synthetic",self.runner,Mock(),anchored=True)
        self.assertEqual((result["status"],result["reason"],result["calls"]),
                         ("no_verified_patch","invalid_action_budget",2))
        self.assertEqual({p for p,_ in self.runner.events},{self.base.digest})

    def test_native_find_current_source_then_charged_exhaustion(self):
        class Mock:
            def __init__(self):self.frames=[]
            def count_input(self,frame,**kw):return 111
            def generate(self,frame,*args,**kw):
                self.frames.append(frame)
                reply= ('{"action":"find","literal":"import","radius":0}' if len(self.frames)==1
                        else '{"action":"decline","reason":"done"}')
                return model._finished_text(reply,model.Usage(source="simulated"),anchored=frame.anchored,
                                            proposal_only=frame.proposal_only,allow_find=frame.allow_find)
        import json
        adapter=Mock()
        result=engine.run(self.base,self.contract,"synthetic",self.runner,adapter,anchored=True,
                          limits=engine.Limits(reads=1,find_bytes=360))
        self.assertEqual((result["reason"],result["calls"]),("model_declined",2))
        self.assertTrue(adapter.frames[0].allow_find)
        self.assertIn('"action":"find"',adapter.frames[0].messages()[0]['content'])
        self.assertFalse(adapter.frames[1].allow_find)
        self.assertNotIn('"action":"find"',adapter.frames[1].messages()[0]['content'])
        current=json.loads(adapter.frames[1]._working)
        result_text=current['witness']['source_lookup']
        step=result['attempts'][0]
        self.assertEqual(step['lookup_bytes'],len(result_text.encode()))
        self.assertLessEqual(step['lookup_total_bytes'],360)
        self.assertEqual(step['lookup_snapshot'],self.base.digest)
        self.assertEqual(json.loads(adapter.frames[0]._working)['spans'],current['spans'])
        self.assertEqual({p for p,_ in self.runner.events},{self.base.digest})

    def test_native_does_not_disclose_extra_snapshot_file(self):
        import json
        supplied=ws.Snapshot({**self.base.files,"extra.py":ws.FileEntry(b"unique external bytes",0o644)},self.base.editable)
        class Mock:
            def __init__(self):self.frames=[]
            def count_input(self,frame,**kw):return 111
            def generate(self,frame,*args,**kw):
                self.frames.append(frame)
                reply= ('{"action":"find","literal":"unique","path":"extra.py"}' if len(self.frames)==1
                        else '{"action":"decline","reason":"stop"}')
                return model._finished_text(reply,model.Usage(source="simulated"),allow_find=frame.allow_find)
        rejected=Mock();pre=engine.run(supplied,self.contract,"synthetic",self.runner,rejected,limits=engine.Limits(reads=1))
        self.assertEqual(pre["reason"],"baseline");self.assertEqual(rejected.frames,[])
        adapter=Mock();res=engine.run(self.base,self.contract,"synthetic",self.runner,adapter,limits=engine.Limits(reads=1))
        self.assertEqual(res['reason'],'model_declined')
        self.assertFalse(adapter.frames[1].allow_find)
        self.assertNotIn("unique external bytes",adapter.frames[1]._working)
        self.assertNotIn("lookup_bytes",res['attempts'][0])

    def test_native_grammar_surfaces_match_real_parser(self):
        import json
        for anchored in (False,True):
            for enabled in (False,True):
                args={'anchored':anchored,'allow_find':enabled}
                reply='{"action":"find","literal":"x","path":"a.py","radius":2}'
                if enabled:self.assertEqual(model._finished_text(reply,model.Usage(),**args).action,json.loads(reply))
                else:
                    with self.assertRaises(model.ModelActionError):model._finished_text(reply,model.Usage(),**args)
            for bad in ({"action":"find","literal":""},{"action":"find","literal":"x","radius":True},{"action":"find","literal":"x","code":"something"}):
                with self.assertRaises(model.ModelActionError):
                    model._finished_text(json.dumps(bad),model.Usage(),anchored=anchored,allow_find=True)
            with self.assertRaises(model.ModelActionError):
                model._finished_text('{"action":"find","literal":"x"}',model.Usage(),anchored=anchored,allow_find=True,proposal_only=True)

    def test_repeat_needs_identical_public_disclosure(self):
        fn=af.empty_key
        key=fn("digest",["a"],"evidence",("anchored",True))
        for other in (fn("other",["a"],"evidence",("anchored",True)),fn("digest",["b"],"evidence",("anchored",True)),fn("digest",["a"],"new",("anchored",True)),fn("digest",["a"],"evidence",("anchored",False))):
            self.assertNotEqual(key,other)
