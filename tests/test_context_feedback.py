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
        for frame in adapter.frames:
            self.assertNotIn('"action":"read"',frame[0]["content"])
            self.assertIn('"action":"decline"',frame[0]["content"])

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
        # This single small file is already fully shown: lookup is independent
        # of the impossible request to read an unshown span.
        for frame in adapter.frames:
            self.assertFalse(frame.allow_span_read)
            self.assertNotIn('"action":"read"',frame.messages()[0]['content'])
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

    def test_live_span_read_cue_tracks_actual_ability(self):
        import json
        from harness.contract import Case, Contract
        from harness.verify import Observation
        files = {"pkg/api.py":"from .helpers import helper\ndef clean(x):\n    return helper(x)\n",
                 "pkg/helpers.py":"def helper(x):\n    return x\n",
                 "pkg/notes.py":"# unshown neutral note\n"}
        base = snapshot(files)
        contract = Contract.from_request("Change the returned value; preserve the other case.",
                      read_paths=tuple(files),edit_paths=("pkg/api.py",)).revise(cases=(
                      Case("delta","change",("python","pkg/api.py","clean"),"request",
                           stdin='{"args":["x"],"kwargs":{}}',stdout='{"return":"X"}\n',exit_code=0),
                      Case("guard","preserve",("python","pkg/api.py","clean"),"request",
                           stdin='{"args":["y"],"kwargs":{}}',stdout='{"return":"y"}\n',exit_code=0)))
        class Recorded:
            def __init__(self):self.events=[]
            def run(self,tree,case,env,*,fresh):
                assert env=="synthetic" and fresh
                self.events.append(tree.digest)
                return Observation(0,b'{"return":"x"}\n' if case.kind=="change" else case.stdout.encode(),b"")
        class Mock:
            def __init__(self,*actions):self.actions=iter(actions);self.frames=[]
            def count_input(self,frame,**kw):return 100
            def generate(self,frame,*args,**kw):
                self.frames.append(frame)
                return model._finished_text(json.dumps(next(self.actions)),model.Usage(source="synthetic"),
                                            anchored=frame.anchored,allow_find=frame.allow_find)
        read={"action":"read","span":"v0:s2"};decline={"action":"decline","reason":"done"}
        def drive(reads,*actions,guided=False):
            script=Mock(*actions);runner=Recorded()
            result=engine.run(base,contract,"synthetic",runner,script,anchored=True,function_leads=guided,
                              limits=engine.Limits(calls=3,reads=reads))
            self.assertEqual(set(runner.events),{base.digest})
            self.assertNotIn("patch",result)
            self.assertFalse(result["original_written"])
            return result,script.frames
        def view(frame,available):
            self.assertIs(frame.allow_span_read,available)
            system=frame.messages()[0]["content"]
            self.assertEqual('"action":"read"' in system,available)
            self.assertIn('"action":"propose"',system)
            self.assertIn('"action":"decline"',system)
            self.assertEqual(sum(len(m["content"].encode()) for m in frame.messages()),frame.prompt_bytes)
            d=json.loads(frame._working)["spans"]
            self.assertEqual(set(d),{"v0:s1","v0:s2","v0:s3"})
            self.assertNotIn(files["pkg/notes.py"],d["v0:s3"])
            self.assertTrue(d["v0:s3"].endswith("; read to see" if available else "; not shown"))
            self.assertTrue(d["v0:s1"].endswith(files["pkg/api.py"]))
            return d
        with self.subTest("zero quota and unchanged invalid read handling"):
            result,frames=drive(0,read,read)
            self.assertEqual((result["reason"],result["calls"]),("invalid_or_stale_proposal",2))
            for frame in frames:
                d=view(frame,False)
                self.assertFalse(frame.allow_find)
                self.assertTrue(d["v0:s2"].endswith("; not shown"))
                self.assertNotIn(files["pkg/helpers.py"],d["v0:s2"])
            self.assertEqual(json.loads(frames[1]._working)["witness"]["action_feedback"]["invalid_action"],
                             "read_unavailable_or_duplicate")
        with self.subTest("last ordinary read"):
            result,frames=drive(1,read,decline)
            self.assertEqual((result["reason"],result["calls"]),("model_declined",2))
            before,after=view(frames[0],True),view(frames[1],False)
            self.assertTrue(frames[0].allow_find)
            self.assertFalse(frames[1].allow_find)
            self.assertTrue(before["v0:s2"].endswith("; read to see"))
            self.assertEqual(after["v0:s2"],before["v0:s2"].removesuffix("; read to see")+"\n"+files["pkg/helpers.py"])
            self.assertEqual(before["v0:s1"],after["v0:s1"])
            self.assertEqual(after["v0:s3"],before["v0:s3"].removesuffix("; read to see")+"; not shown")
        with self.subTest("last guided read before first model call"):
            result,frames=drive(1,decline,guided=True)
            self.assertEqual((result["reason"],result["calls"]),("model_declined",1))
            d=view(frames[0],False)
            self.assertFalse(frames[0].allow_find)
            self.assertTrue(d["v0:s2"].endswith(files["pkg/helpers.py"]))
            leads=json.loads(frames[0]._working)["witness"]["source_leads"]["locations"]
            self.assertEqual([(l["symbol"],l["issued"]) for l in leads],[("clean","v0:s1"),("helper","v0:s2")])
        with self.subTest("all shown but lookup remains available after empty proposal"):
            script=Mock({"action":"propose","edits":[]},decline)
            result=engine.run(self.base,self.contract,"synthetic",self.runner,script,anchored=True,
                              limits=engine.Limits(reads=1))
            self.assertEqual((result["reason"],result["calls"]),("model_declined",2))
            for frame in script.frames:
                self.assertFalse(frame.allow_span_read)
                self.assertTrue(frame.allow_find)
                self.assertNotIn('"action":"read"',frame.messages()[0]["content"])
                self.assertIn('"action":"find"',frame.messages()[0]["content"])
            feedback=json.loads(script.frames[1]._working)["witness"]["action_feedback"]["hint"]
            self.assertIn("Or use the offered literal lookup.",feedback)
            self.assertNotIn("Or request a current source read.",feedback)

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


class NoObservedEffectTests(unittest.TestCase):
    """Only in-memory source and scripted verified observations, never subject execution."""
    def setUp(self):
        from harness.contract import Contract, Case
        self.contract = Contract.from_request("Change two values; preserve existing behavior.",
                    read_paths=("toy.py", "notes.txt"), edit_paths=("toy.py",)).revise(cases=(
                    Case("a", "change", ("python", "toy.py"), "request", stdin="a", stdout="A", exit_code=0),
                    Case("b", "change", ("python", "toy.py"), "request", stdin="b", stdout="B", exit_code=0),
                    Case("p", "preserve", ("python", "toy.py"), "request", stdin="p", stdout="P", exit_code=0)))
        self.base = snapshot({"toy.py":"n=0\n", "notes.txt":"READ-ONLY-NOT-DISCLOSED\n"})
        from harness import verify
        class Samples:
            def run(self, tree, case, env, *, fresh):
                assert fresh and env == "synthetic"
                n = int(tree.files["toy.py"].data.decode().split("=")[1])
                if case.kind == "preserve": out = b"regressed" if n == 6 else b"P"
                elif n == 4 or (n in (2,3,5) and case.id == "a"): out = case.stdout.encode()
                else: out = b"different failure" if n == 5 else b"missing"
                return verify.Observation(0,out,b"other stream" if n == 8 and case.kind == "preserve" else b"")
        self.runner = Samples()
        self.reference = verify.baseline(self.base,self.contract,"synthetic",self.runner)

    def tree(self,n):
        if n == 0: return self.base
        return ws.edit_exact(self.base,"toy.py",self.base.files["toy.py"].digest,b"n=0\n",f"n={n}\n".encode())

    def review(self,n):
        from harness import verify
        return verify.verify(self.base,self.tree(n),self.contract,"synthetic",self.runner)

    def feedback(self,n=1,current=0,*,contract=None,env="synthetic",reference=None,retained=None,attempt=None,action=None):
        return af.no_effect_feedback(self.base,self.tree(current),self.tree(n),contract or self.contract,env,
             self.reference if reference is None else reference,
             (self.reference if current == 0 else self.review(current)) if retained is None else retained,
             self.review(n) if attempt is None else attempt,action)

    def test_exact_no_effect_retains_only_preservation_clean_checkpoint(self):
        v = self.feedback()
        self.assertEqual((v["reason"],v["same_required_observations"],v["change_passed"],v["preserve_passed"],v["previous_proposal_not_applied"]),
                         ("no_observed_effect",3,[0,2],[1,1],True))
        v = self.feedback(3,2)
        self.assertEqual((v["change_passed"],v["preserve_passed"]),([1,2],[1,1]))
        for n,current in ((2,0),(5,2),(4,0),(6,0),(0,2),(2,2)):
            with self.subTest(n=n,current=current): self.assertIsNone(self.feedback(n,current))
        self.assertEqual(self.base.files["toy.py"].data,b"n=0\n")

    def test_refuses_unknown_stale_incomplete_fuel_and_malformed_observations(self):
        from dataclasses import replace
        actual=self.review(1); row=actual.cases[0]
        for report in (replace(actual,status="unverified",verdict="UNKNOWN"),
                       replace(actual,binding=self.reference.binding),
                       replace(actual,cases=actual.cases[:-1]),
                       replace(actual,cases=actual.cases[::-1]),
                       replace(actual,cases=(row,row,*actual.cases[2:])),
                       replace(actual,cases=(replace(row,verdict="UNKNOWN"),*actual.cases[1:])),
                       replace(actual,cases=(replace(row,candidate_observation=""),*actual.cases[1:])),
                       replace(actual,cases=(replace(row,base_observation="0"*64),*actual.cases[1:])),
                       replace(actual,cases=(replace(row,reference_facets_digest="1"*64),*actual.cases[1:])),
                       replace(actual,cases=(replace(row,required=1),*actual.cases[1:])),
                       replace(actual,cases=(replace(row,compared_facets=()),*actual.cases[1:])),
                       replace(actual,cases=(replace(row,guest_fuel={}),*actual.cases[1:]))):
            self.assertIsNone(self.feedback(attempt=report))
        fuel=self.contract.revise(cases=(*self.contract.cases[:2],replace(self.contract.cases[2],guest_fuel_cap=100)))
        self.assertIsNone(self.feedback(contract=fuel))
        self.assertIsNone(self.feedback(env="stale"))
        self.assertIsNone(self.feedback(retained=self.review(1)))
        self.assertIsNone(self.feedback(reference=actual))

    def test_rejected_edit_preview_is_utf8_data_with_strict_budget(self):
        import json
        j=lambda v:json.dumps(v,ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(",", ":")).encode()
        witness={"id":"a","kind":"change","expected":"A","actual":"missing"}
        clip={"action":"propose","edits":[{"span":"v0:s1","old":"한"*30,"new":"雪"*30}]}
        v=self.feedback(action=clip);p=v["rejected_edit_preview"]
        self.assertEqual(p,{"span":"v0:s1","old":"한"*21,"new":"雪"*21,"clipped":True})
        esc={"action":"propose","edits":[{"span":"v0:s1","old":"\\"*64,"new":"\t"*64}]}
        for result in (v,self.feedback(action=esc),self.feedback()):
            self.assertLessEqual(len(j(result)),af.MAX_NO_EFFECT_FEEDBACK)
            self.assertLessEqual(len(j({"check":witness,"action_feedback":result}))-len(j(witness)),512)
        self.assertNotIn("rejected_edit_preview",self.feedback(action=esc))
        malformed={"action":"propose","edits":[{"span":"v0:s1","new":"\ud800"}]}
        self.assertNotIn("rejected_edit_preview",self.feedback(action=malformed))
        self.assertNotIn("READ-ONLY",j(v).decode())

    @staticmethod
    def script(*items):
        import json
        class Script:
            def __init__(self): self.items=iter(items);self.frames=[]
            def count_input(self,frame,**kw): return 100
            def generate(self,frame,*args,**kw):
                self.frames.append(json.loads(frame._working))
                n,key=next(self.items)
                return model.Generation(model.parse_action(json.dumps({"action":"propose","edits":[{"span":key,"replacement":f"n={n}\n"}]})),model.Usage(source="synthetic"),"stop")
        return Script()

    def test_opt_in_loop_retains_base_then_partial_checkpoint_and_delivers_only_after_replay(self):
        script=self.script((1,"v0:s1"),(2,"v0:s1"),(3,"v1:s1"),(4,"v1:s1"))
        result=engine.run(self.base,self.contract,"synthetic",self.runner,script,engine.Limits(candidates=4),retain_no_effect=True)
        self.assertEqual((result["reason"],result["calls"],result["original_written"]),("fresh_patch_replay",4,False))
        self.assertEqual(ws.apply_patch(self.base,result["patch"]),self.tree(4))
        self.assertEqual(ws.apply_patch(self.tree(4),ws.patch(self.tree(4),self.base)),self.base)
        for i,n,version in ((1,0,0),(3,2,1)):
            frame=script.frames[i];self.assertIn(f"n={n}\n",frame["spans"][f"v{version}:s1"])
            self.assertEqual(frame["witness"]["action_feedback"]["reason"],"no_observed_effect")
            self.assertEqual(result["attempts"][i-1]["retained_candidate"],self.tree(n).digest)
            self.assertNotIn("READ-ONLY-NOT-DISCLOSED",str(frame))

    def test_opt_in_no_effect_bounded_stop_and_legacy_views_unchanged(self):
        for items,limits,reason,calls in (((1,0),engine.Limits(candidates=1),"budget_exhausted",1),
                                         ((1,7),engine.Limits(candidates=3),"stalled_no_observed_effect",2),
                                         ((1,1),engine.Limits(candidates=3),"repeated_candidate",2)):
            script=self.script(*((n,"v0:s1") for n in items))
            result=engine.run(self.base,self.contract,"synthetic",self.runner,script,limits,retain_no_effect=True)
            self.assertEqual((result["reason"],result["calls"],result["original_written"]),(reason,calls,False))
            self.assertNotIn("patch",result)
        legacy=self.script((1,"v0:s1"),(4,"v1:s1"))
        result=engine.run(self.base,self.contract,"synthetic",self.runner,legacy)
        self.assertEqual(result["reason"],"fresh_patch_replay")
        self.assertIn("n=1\n",legacy.frames[1]["spans"]["v1:s1"])
        self.assertNotIn("action_feedback",legacy.frames[1]["witness"])

    def test_phase_specific_preservation_requires_exact_full_or_selected_candidate_facets(self):
        from dataclasses import replace
        from harness import verify
        original_case = self.contract.cases[2]
        variants = ((original_case,("exit_code","stdout"),("exit_code","stdout","stderr")),
                    (replace(original_case,stdout=None,exit_code=None),(),("exit_code","stdout","stderr")),
                    (replace(original_case,stdout=None,exit_code=None,capture=("stdout",)),("stdout",),("stdout",)))
        for preserve,baseline_fields,final_fields in variants:
            with self.subTest(capture=preserve.capture,baseline=baseline_fields):
                contract=self.contract.revise(cases=(*self.contract.cases[:2],preserve))
                if preserve.capture:
                    self.runner.preservation_functions=False
                    self.runner.preservation_keys={preserve.id:verify.captured_key(self.runner,self.base,preserve,"synthetic",functions=False)}
                reference=verify.baseline(self.base,contract,"synthetic",self.runner)
                attempt=verify.verify(self.base,self.tree(1),contract,"synthetic",self.runner)
                self.assertEqual((reference.cases[2].compared_facets,attempt.cases[2].compared_facets),(baseline_fields,final_fields))
                self.assertEqual((reference.cases[2].verdict,attempt.cases[2].verdict),("PASS","PASS"))
                def matched(candidate,report,ref=reference):
                    return af.no_effect_feedback(self.base,self.base,candidate,contract,"synthetic",ref,ref,report)
                self.assertEqual(matched(self.tree(1),attempt)["preserve_passed"],[1,1])
                # A partial final preservation roster is not sufficient, even
                # with artificially retained matching fingerprints/verdicts.
                bad=replace(attempt,cases=(*attempt.cases[:2],replace(attempt.cases[2],compared_facets=final_fields[:-1])))
                self.assertIsNone(matched(self.tree(1),bad))
                fake_ref=replace(reference,cases=(*reference.cases[:2],replace(reference.cases[2],compared_facets=("stderr",))))
                self.assertIsNone(matched(self.tree(1),attempt,fake_ref))
                regressed=verify.verify(self.base,self.tree(6),contract,"synthetic",self.runner)
                self.assertEqual(regressed.cases[2].verdict,"FAIL")
                self.assertIsNone(matched(self.tree(6),regressed))
                different=verify.verify(self.base,self.tree(8),contract,"synthetic",self.runner)
                if preserve.capture:
                    # The owner-selected stdout check still passes, but the
                    # *full* observation fingerprint differs: no-effect cannot claim equality.
                    self.assertEqual(different.cases[2].verdict,"PASS")
                self.assertIsNone(matched(self.tree(8),different))
        actual=self.review(1)
        missing_change_prefix=replace(actual,cases=(replace(actual.cases[0],compared_facets=("stdout",)),*actual.cases[1:]))
        self.assertIsNone(self.feedback(attempt=missing_change_prefix))

    def test_legacy_necessary_intermediate_edit_remains_available(self):
        from harness import verify
        import json
        final=b"n=4\nhelper=1\n"
        class StagedSamples:
            def run(self,tree,case,env,*,fresh):
                assert fresh and env == "synthetic"
                data=tree.files["toy.py"].data
                out=b"P" if case.kind=="preserve" else case.stdout.encode() if data==final else b"missing"
                return verify.Observation(0,out,b"")
        class Script:
            def __init__(self,*edits):self.edits=iter(edits);self.frames=[]
            def count_input(self,frame,**kw):return 100
            def generate(self,frame,*args,**kw):
                self.frames.append(json.loads(frame._working));view,old,new=next(self.edits)
                action={"action":"propose","edits":[{"span":view,"old":old,"new":new}]}
                return model.Generation(anchors.parse_action(json.dumps(action)),model.Usage(source="synthetic"),"stop")
        first=("v0:s1","n=0","n=0\nhelper=1")
        # Legacy/default workflow permits a necessary intermediate whose behavior
        # changes only after a later edit. Opt-in no-effect retention requires
        # rebuilding such source in the next already-budgeted edit, if feasible.
        legacy=Script(first,("v1:s1","n=0\nhelper=1","n=4\nhelper=1"))
        combined=Script(first,("v0:s1","n=0","n=4\nhelper=1"))
        for adapter,enabled in ((legacy,False),(combined,True)):
            with self.subTest(enabled=enabled):
                result=engine.run(self.base,self.contract,"synthetic",StagedSamples(),adapter,engine.Limits(candidates=2),anchored=True,retain_no_effect=enabled)
                self.assertEqual((result["reason"],result["calls"],result["original_written"]),("fresh_patch_replay",2,False))
                self.assertEqual(ws.apply_patch(self.base,result["patch"]).files["toy.py"].data,final)
                source=adapter.frames[1]["spans"]["v0:s1" if enabled else "v1:s1"]
                self.assertEqual("helper=1" in source,not enabled)
                if enabled:self.assertEqual(adapter.frames[1]["witness"]["action_feedback"]["reason"],"no_observed_effect")
        self.assertEqual(self.base.files["toy.py"].data,b"n=0\n")


class RetainedReadWindowTests(unittest.TestCase):
    """Inert multi-step fixture; no subject or model execution."""
    A, B, R = "a_format.py", "b_parse.py", "notes.txt"
    A0, A1 = b"format_value = 0\n", b"format_value = 100\n"
    B0, B1 = b"parse_value = 0\r\n", b"parse_value = 1\r\n"
    note = b"KEEP-UNISSUED-CONTEXT\n"
    env = "synthetic-window-reissue"

    def tree(self, a=None, b=None, *, editable=None, bmode=0o600):
        return ws.Snapshot({
            self.A:ws.FileEntry(self.A0 if a is None else a,0o640),
            self.B:ws.FileEntry(self.B0 if b is None else b,bmode),
            self.R:ws.FileEntry(self.note,0o644)},
            frozenset((self.A,self.B) if editable is None else editable))

    def contract(self, *, intent=None, functions=False):
        from harness.contract import Contract, Case, Source
        c=Contract.from_request(intent or "Correct formatting and parsing independently; keep existing output.",
                                read_paths=(self.A,self.B,self.R),edit_paths=(self.A,self.B))
        aa=("python",self.A,"format_value") if functions else ("python",self.A)
        bb=("python",self.B,"parse_value") if functions else ("python",self.B)
        inputs=('{"args":[],"kwargs":{}}','{"args":[],"kwargs":{}}','{"args":[1],"kwargs":{}}') if functions else ("format","parse","existing")
        return c.revise(sources=(Source("format","owner","Correct the formatting example."),
                                 Source("parse","owner","Correct the parsing example.")),
            change_obligations=("format","parse"),cases=(
                Case("format-change","change",aa,"format",stdin=inputs[0],stdout="A",exit_code=0),
                Case("parse-change","change",bb,"parse",stdin=inputs[1],stdout="B",exit_code=0),
                Case("keep-existing","preserve",aa,"request",stdin=inputs[2],stdout="P",exit_code=0)))

    def runner(self, states):
        from harness import verify
        table={tree.digest:values for tree,values in states}
        env=self.env
        class Recorded:
            def __init__(self):self.events=[]
            def run(self,tree,case,environment,*,fresh):
                assert fresh and environment==env
                self.events.append((tree.digest,case.id))
                if tree.digest not in table:
                    raise verify.RunUnavailable("unknown inert fixture snapshot")
                index=("format-change","parse-change","keep-existing").index(case.id)
                return verify.Observation(0,table[tree.digest][index].encode(),b"")
        return Recorded()

    @staticmethod
    def key(obj,path):
        return next(k for k,v in obj["spans"].items() if v.startswith(path+" bytes "))

    @classmethod
    def body(cls,obj,path):
        return obj["spans"][cls.key(obj,path)].partition("\n")[2].encode() if "\n" in obj["spans"][cls.key(obj,path)] else None

    @classmethod
    def edit(cls,obj,path,old,new):
        return {"action":"propose","edits":[{"span":cls.key(obj,path),"old":old,"new":new}]}

    @staticmethod
    def script(choose):
        import json
        class Script:
            def __init__(self):self.frames=[];self.actions=[];self.charges=[]
            def count_input(self,frame,**kw):
                assert frame.prompt_bytes==sum(len(x["content"].encode()) for x in frame.messages())
                self.charges.append(frame.prompt_bytes)
                return frame.prompt_bytes
            def generate(self,frame,*args,**kw):
                obj=json.loads(frame._working)
                self.frames.append(frame)
                action=choose(frame,obj,len(self.frames))
                self.actions.append(action)
                if action=={"action":"propose","edits":[]}:
                    return model._finished_text(json.dumps(action),model.Usage(source="synthetic"),
                                                anchored=True,allow_find=frame.allow_find)
                return model.Generation(anchors.parse_action(json.dumps(action),allow_find=frame.allow_find),model.Usage(source="synthetic"),"stop")
        return Script()

    def simple_script(self, last_b=None, new_a="format_value = 100"):
        last_b=self.B0 if last_b is None else last_b
        def choose(frame,obj,n):
            if n==1:
                assert frame.allow_span_read and frame.allow_find and self.body(obj,self.B) is None
                assert obj["spans"][self.key(obj,self.B)].endswith("; read to see")
                return {"action":"read","span":self.key(obj,self.B)}
            if n==2:
                assert self.body(obj,self.B)==last_b and not frame.allow_span_read
                return self.edit(obj,self.A,"format_value = 0",new_a)
            assert n==3 and self.key(obj,self.B)=="v1:s2"
            assert not frame.allow_span_read and not frame.allow_find
            assert '{"action":"read","span":"ID"}' not in frame.messages()[0]["content"]
            if self.body(obj,self.B)==last_b:
                return self.edit(obj,self.B,"parse_value = 0","parse_value = 1")
            assert self.body(obj,self.B) is None and obj["spans"]["v1:s2"].endswith("; not shown")
            return {"action":"decline","reason":"Current B source not shown; no additional read available."}
        return self.script(choose)

    def checked_run(self,base,contract,runner,script,limits,**kw):
        pin=(base.digest,base.files,base.editable,contract.digest)
        result=engine.run(base,contract,self.env,runner,script,limits,anchored=True,**kw)
        self.assertEqual((base.digest,base.files,base.editable,contract.digest),pin)
        self.assertFalse(result["original_written"])
        self.assertEqual([a["input_tokens"] for a in result["attempts"]],script.charges)
        self.assertEqual(result["reserved_tokens"],sum(a["input_tokens"]+a["reserved_output"] for a in result["attempts"]))
        return result

    def test_opt_in_paid_window_completes_and_default_unchanged(self):
        base,partial,final=self.tree(),self.tree(self.A1),self.tree(self.A1,self.B1)
        self.assertEqual((base.digest,partial.digest,final.digest),(
            "e1e1274c699b12c7ff4928468454645ba8cd089de2dbbf37894bda5f07da61e6",
            "e66b8b8aefd60a7becba078c23b5eef9e385953f072e589dbbc3a7ec6c570fa1",
            "74a3c4d6fd5551af7bc1b053c80aa38804e2c515f640dbc10ec860c5e3282dd3"))
        c=self.contract();limits=engine.Limits(calls=6,candidates=3,reads=1,tokens=64000,output=512,seconds=30)
        states=((base,("oldA","oldB","P")),(partial,("A","oldB","P")),(final,("A","B","P")))
        for enabled in (False,True):
            with self.subTest(enabled=enabled):
                runner=self.runner(states);script=self.simple_script()
                q=self.checked_run(base,c,runner,script,limits,retain_read_windows=enabled)
                self.assertEqual(q["calls"],3)
                self.assertEqual(script.actions[0]["span"],"v0:s2")
                self.assertEqual(q["attempts"][1]["candidate"],partial.digest)
                self.assertEqual(q["attempts"][1]["status"],"no_verified_patch")
                self.assertTrue(all(self.note.decode().strip() not in str(f.messages()) for f in script.frames))
                self.assertEqual([a["action"] for a in script.actions],["read","propose","propose" if enabled else "decline"])
                if enabled:
                    self.assertEqual(script.actions[-1]["edits"][0]["span"],"v1:s2")
                    self.assertEqual((q["status"],q["reason"],q["candidate"]),("observed_checks_passed","fresh_patch_replay",final.digest))
                    self.assertEqual(ws.apply_patch(base,q["patch"]),final)
                    self.assertEqual(ws.apply_patch(final,ws.patch(final,base)),base)
                    self.assertEqual(final.files[self.R],base.files[self.R])
                    self.assertTrue(all(final.files[p].mode==base.files[p].mode for p in base.files))
                    for i in ("format-change","parse-change","keep-existing"):
                        self.assertEqual(runner.events.count((final.digest,i)),4)
                else:
                    self.assertEqual((q["status"],q["reason"]),("no_verified_patch","model_declined"))
                    self.assertNotIn("patch",q)
                    self.assertEqual({d for d,_ in runner.events},{base.digest,partial.digest})
                    self.assertTrue(all(runner.events.count((partial.digest,i))==2 for i in ("format-change","parse-change","keep-existing")))
        # A charged literal lookup is not a displayed span or future grant.
        def find_only(frame,obj,n):
            if n==1:
                assert frame.allow_find
                return {"action":"find","literal":"parse_value","path":self.B}
            if n==2:
                assert self.body(obj,self.B) is None and "source_lookup" in obj["witness"]
                return self.edit(obj,self.A,"format_value = 0","format_value = 100")
            assert n==3 and self.body(obj,self.B) is None and not frame.allow_span_read
            return {"action":"decline","reason":"Window was never issued."}
        script=self.script(find_only)
        q=self.checked_run(base,c,self.runner(states),script,limits,retain_read_windows=True)
        self.assertEqual((q["reason"],q["calls"]),("model_declined",3))
        self.assertEqual([a["action"] for a in script.actions],["find","propose","decline"])
        self.assertNotIn("patch",q)

        # The controller already measured the accepted failed revision.
        # An ordinary decline reports that exact existing proof, not the
        # baseline or a more recent discarded proposal.
        from unittest.mock import patch
        from harness import contrasts, verify, delivery
        from harness.syntax_feedback import SyntaxProblem
        c2=c.revise(preserve_contrasts=(("format","keep-existing"),))
        partial_same=self.tree(b"format_value = 101\n")
        partial_new=self.tree(b"format_value = 102\n")
        no_change=self.tree(b"format_value = 9\n")
        unknown=self.tree(b"format_value = 103\n")
        outcomes=((base,("oldA","oldB","P")),(partial,("A","oldB","P")),
                  (partial_same,("A","oldB","P")),(partial_new,("A","other missing","P")),
                  (no_change,("oldA","oldB","P")))
        decline={"action":"decline","reason":"No further supported change."}
        reasons=("model_declined","budget_exhausted","required_check_unknown")
        for label,actions,mode,measured,kept,reason in (
                ("initial",(None,),"normal",(),None,reasons[0]),
                ("simple",(100,None),"normal",(partial,),partial,reasons[0]),
                ("discard-base",(9,None),"no-effect",(no_change,),None,reasons[0]),
                ("discard-syntax",(100,101,None),"syntax",(partial,),partial,reasons[0]),
                ("discard-effect",(100,101,None),"no-effect",(partial,partial_same),partial,reasons[0]),
                ("replace-proof",(100,102,None),"normal",(partial,partial_new),partial_new,reasons[0]),
                ("wrong-pin",(100,None),"wrong-pin",(partial,),None,reasons[0]),
                ("missing-pin",(100,None),"missing-pin",(partial,),None,reasons[0]),
                ("wrong-status",(100,None),"wrong-status",(partial,),None,reasons[0]),
                ("budget",(100,),"budget",(partial,),None,reasons[1]),
                ("unknown",(100,103),"normal",(partial,unknown),None,reasons[2])):
            with self.subTest(decline_proof=label):
                runner=self.runner(outcomes)
                def choose_decline(frame,obj,n):
                    value=actions[n-1]
                    if value is None:
                        if kept is not None:
                            self.assertEqual(self.body(obj,self.A),kept.files[self.A].data)
                        return decline
                    return self.edit(obj,self.A,self.body(obj,self.A).decode().rstrip("\n"),
                                     f"format_value = {value}")
                script=self.script(choose_decline)
                reports=[];make_report=contrasts.report
                def record(v,owner):
                    proof=make_report(v,owner)
                    # Simulate a mismatched serialized report only; do not
                    # change the actual trusted Verification or evaluation.
                    if v.status=="no_verified_patch":
                        if mode=="wrong-pin":proof["binding"]["candidate"]=base.digest
                        if mode=="missing-pin":del proof["binding"]
                        if mode=="wrong-status":proof["status"]="unverified"
                    reports.append(proof)
                    return proof
                def inspect(current,candidate,owner):
                    if candidate==partial_same:
                        return SyntaxProblem(self.A,1,1,"synthetic grammar refusal","synthetic")
                    return None
                options={"retain_no_effect":True} if mode=="no-effect" else {"syntax_inspector":inspect} if mode=="syntax" else {}
                bounded=engine.Limits(calls=6,candidates=1 if mode=="budget" else 3,reads=0,
                                      tokens=64000,output=512)
                with patch.object(contrasts,"report",side_effect=record) as report_calls,patch.object(
                        verify,"verify",wraps=verify.verify) as verified:
                    q=self.checked_run(base,c2,runner,script,bounded,**options)
                self.assertEqual((q["reason"],q["calls"]),(reason,len(actions)))
                self.assertEqual(q["status"],"unverified" if reason==reasons[2] else "no_verified_patch")
                self.assertEqual(len(script.actions),len(actions))
                self.assertEqual(verified.call_count,len(measured))
                self.assertEqual(report_calls.call_count,1+len(measured))
                self.assertEqual(reports[0]["binding"]["candidate"],base.digest)
                self.assertEqual(reports[0]["status"],"needs_change")
                self.assertEqual([v.args[1].digest for v in verified.call_args_list],[t.digest for t in measured])
                for case in c2.cases:
                    self.assertEqual(runner.events.count((base.digest,case.id)),2*(1+len(measured)))
                    for tree in measured:
                        self.assertEqual(runner.events.count((tree.digest,case.id)),1 if tree==unknown else 2)
                self.assertEqual({d for d,_ in runner.events},{base.digest,*[t.digest for t in measured]})
                self.assertFalse({"patch","diagnostic_patch","candidate"}&q.keys())
                if reason==reasons[0]:
                    self.assertEqual(q["detail"],decline["reason"])
                if kept is not None:
                    proof=reports[1+[t.digest for t in measured].index(kept.digest)]
                    self.assertIs(q["verification"],proof)
                    self.assertEqual(q["retained_candidate"],kept.digest)
                    self.assertEqual(proof["binding"],dict(verify._binding(base,kept,c2,self.env)))
                    self.assertEqual((proof["status"],proof["verdict"]),("no_verified_patch","FAIL"))
                    self.assertEqual([(r["id"],r["verdict"]) for r in proof["cases"]],
                                     [("format-change","PASS"),("parse-change","FAIL"),("keep-existing","PASS")])
                    self.assertEqual(proof["coverage"]["preserve_contrasts"],
                                     [{"source_id":"format","case_id":"keep-existing",
                                       "original_state":"pass","candidate_state":"pass"}])
                    self.assertEqual(proof["evidence_id"],verify._hash({k:v for k,v in proof.items() if k!="evidence_id"}))
                    self.assertEqual(delivery.validate_delivery(q,base,c2,self.env),q)
                else:
                    self.assertNotIn("retained_candidate",q)
                    if reason==reasons[2]:
                        self.assertIs(q["verification"],reports[-1]) # existing UNKNOWN stop
                        self.assertEqual(q["verification"]["binding"]["candidate"],unknown.digest)
                    else:self.assertNotIn("verification",q)
                if mode=="syntax":
                    self.assertEqual(q["attempts"][1]["rejected_candidate"],partial_same.digest)
                if mode=="no-effect":
                    rejected=0 if label=="discard-base" else 1
                    self.assertTrue(q["attempts"][rejected]["no_observed_effect"])
                    self.assertEqual(q["attempts"][rejected]["retained_candidate"],
                                     base.digest if label=="discard-base" else partial.digest)
        # Retained source is a new exact view, not a valid old ID. Without
        # actual disclosure even the fresh ID is not an authorized edit.
        fresh=engine._spans(partial,c.edit_paths,1,self.A)
        for key,shown in (("v0:s2",set(fresh)),("v1:s2",{"v1:s1"})):
            with self.assertRaises(anchors.AnchorError) as err:
                engine.apply_wire(partial,c,base.digest,fresh,shown,[{"span":key,"old":"parse_value = 0","new":"parse_value = 1"}],anchored=True,original=base)
            self.assertEqual(err.exception.code,"span_not_issued_or_not_editable")
        old_spans=engine._spans(base,c.edit_paths,0,self.A)
        old_views=engine.range_views(base,c,base.digest,old_spans,{"v0:s2"})
        fresh_views=engine.range_views(partial,c,base.digest,fresh,{"v1:s2"})
        self.assertEqual((len(old_views),len(fresh_views)),(1,1))
        old_id=next(iter(old_views));fresh_id=next(iter(fresh_views))
        self.assertNotEqual(old_id,fresh_id)
        edit={"view":old_id,"first":1,"last":1,"new_lines":["parse_value = 1"]}
        with self.assertRaises(model.NativeEditError) as err:
            engine.apply_wire(partial,c,base.digest,fresh,{"v1:s2"},[edit],
                anchored=True,issued=fresh_views,original=base)
        self.assertEqual(err.exception.detail["reason"],"unknown_view")
        fixed=engine.apply_wire(partial,c,base.digest,fresh,{"v1:s2"},[{**edit,"view":fresh_id}],
            anchored=True,issued=fresh_views,original=base)
        self.assertEqual(fixed,final)

    def test_paid_window_exact_identity_only(self):
        from dataclasses import replace
        from harness.contract import EditRegion
        c=self.contract();base=self.tree();partial=self.tree(self.A1)
        def select(old,new,contract=c,digest=None,shown=None,paid=None,oldg=(),newg=(),old_spans=None,new_spans=None):
            old_spans=engine._spans(old,contract.edit_paths,0,self.A) if old_spans is None else old_spans
            new_spans=engine._spans(new,contract.edit_paths,1,self.A) if new_spans is None else new_spans
            shown={"v0:s1","v0:s2"} if shown is None else shown
            paid={"v0:s2"} if paid is None else paid
            return engine._reissue_paid_windows(old,new,contract,contract.digest if digest is None else digest,
                old_spans,shown,paid,new_spans,oldg,newg)
        self.assertEqual(select(base,partial),{"v1:s2"})
        for current in (self.tree(self.A1,self.B1),self.tree(self.A1,bmode=0o644),self.tree(self.A1,editable=(self.A,)),
                        self.tree(self.A1,self.B0+b"#"+b"x"*1599+b"\n")):
            self.assertEqual(select(base,current),set())
        self.assertEqual(select(base,partial,digest="0"*64),set())
        self.assertEqual(select(base,partial,shown={"v0:s1"},paid={"v0:s2"}),set())
        self.assertEqual(select(base,partial,shown={"v0:s1","v0:s2"},paid={"v0:s1"}),set())
        self.assertEqual(select(base,partial,shown={"v0:s1","v0:s2"},paid=set()),set())
        self.assertEqual(select(base,partial,shown={"v0:s1","v0:s2"},paid={"v0:s2","v0:s3"}),{"v1:s2"})
        # Paid read-only context can be reissued, but remains read-only; old
        # paid source becoming the ordinary new default is not accumulated.
        self.assertEqual(select(base,partial,shown={"v0:s1","v0:s3"},paid={"v0:s3"}),{"v1:s3"})
        self.assertFalse(engine._spans(partial,c.edit_paths,1,self.A)["v1:s3"].write)
        self.assertEqual(select(base,self.tree(a=b"")),set())
        lead=b"# "+b"x"*1593+b"\n";tail=b"parse_value = 0\n"
        old=self.tree(b=lead+tail);shifted=self.tree(self.A1,lead[:-1]+b"x\n"+tail)
        before=engine._spans(old,c.edit_paths,0,self.A);after=engine._spans(shifted,c.edit_paths,1,self.A)
        paid={k for k,v in before.items() if v.path==self.B and v.old==tail}
        self.assertEqual(len(paid),1)
        self.assertEqual(select(old,shifted,shown=paid|{"v0:s1"},paid=paid,old_spans=before,new_spans=after),set())
        # Duplicate geometry cannot become a fresh grant, even if bytes equal.
        fresh=engine._spans(partial,c.edit_paths,1,self.A)
        self.assertEqual(select(base,partial,new_spans={**fresh,"v1:s99":fresh["v1:s2"]}),set())
        # Per-path validated owner mappings: another allowed change only stales
        # its own coordinates; a changed mapped extent cannot be reissued.
        def scoped(snap):
            return c.revise(scope=replace(c.scope,edit_regions=tuple(
                EditRegion(p,0,len(snap.files[p].data),snap.files[p].digest,snap.files[p].mode,"replace","request")
                for p in c.edit_paths)))
        explicit=scoped(base)
        g0=ws.enforce_regions(base,base,explicit);g1=ws.enforce_regions(base,partial,explicit)
        self.assertEqual(select(base,partial,contract=explicit,oldg=g0,newg=g1),{"v1:s2"})
        wide=self.tree(b=lead+tail);grown=self.tree(self.A1,lead+tail+b"# extra\n")
        explicit=scoped(wide);g0=ws.enforce_regions(wide,wide,explicit);g1=ws.enforce_regions(wide,grown,explicit)
        v0=engine._spans(wide,explicit.edit_paths,0,self.A);v1=engine._spans(grown,explicit.edit_paths,1,self.A)
        self.assertEqual(v0["v0:s2"],v1["v1:s2"])
        self.assertEqual(select(wide,grown,contract=explicit,oldg=g0,newg=g1,old_spans=v0,new_spans=v1),set())

    def test_paid_window_real_guidance_and_widen_charge_once(self):
        from unittest.mock import patch
        from harness import guidance
        a0=b"def format_value():\n    return 0\n";a1=a0.replace(b"0",b"100")
        b0=b"def parse_value():\r\n    return 0\r\n";b1=b0.replace(b"0",b"1")
        base,partial,final=self.tree(a0,b0),self.tree(a1,b0),self.tree(a1,b1)
        c=self.contract(functions=True)
        states=((base,("oldA","oldB","P")),(partial,("A","oldB","P")),(final,("A","B","P")))
        def choose(frame,obj,n):
            assert self.body(obj,self.B)==b0 and not frame.allow_span_read
            return self.edit(obj,self.A if n==1 else self.B,"return 0","return 100" if n==1 else "return 1")
        actual=[];original=guidance.guided
        def observed(*args,**kw):
            result=original(*args,**kw);actual.append((kw["spare_reads"],result[2]));return result
        with patch.object(guidance,"guided",side_effect=observed):
            q=self.checked_run(base,c,self.runner(states),self.script(choose),
                engine.Limits(reads=1,tokens=64000,output=512),retain_read_windows=True,function_leads=True)
        self.assertEqual(actual,[(1,1),(0,0)])
        self.assertEqual((q["reason"],q["calls"],q["candidate"]),("fresh_patch_replay",2,final.digest))
        # A second partial with identical unresolved witness uses the existing
        # widening path. Its second span is already paid; keep remaining read.
        a2=self.A1.replace(b"100",b"101")
        base,partial,partial2,final=self.tree(),self.tree(self.A1),self.tree(a2),self.tree(a2,self.B1)
        c=self.contract()
        states=((base,("oldA","oldB","P")),(partial,("A","oldB","P")),
                (partial2,("A","oldB","P")),(final,("A","B","P")))
        def widen_script(frame,obj,n):
            if n==1:return {"action":"read","span":self.key(obj,self.B)}
            if n==2:return self.edit(obj,self.A,"format_value = 0","format_value = 100")
            if n==3:return self.edit(obj,self.A,"format_value = 100","format_value = 101")
            assert n==4 and self.body(obj,self.B)==self.B0 and frame.allow_span_read
            assert self.body(obj,self.R) is None
            # R is an actually unshown third span and one paid read remains.
            return self.edit(obj,self.B,"parse_value = 0","parse_value = 1")
        q=self.checked_run(base,c,self.runner(states),self.script(widen_script),
            engine.Limits(reads=2,candidates=3,tokens=64000,output=512),retain_read_windows=True)
        self.assertEqual((q["reason"],q["calls"],q["candidate"]),("fresh_patch_replay",4,final.digest))

    def test_paid_window_cap_failure_uses_exact_legacy_view_before_call(self):
        from harness import verify, contrasts
        a1=b"format_value = 100 #"+b"x"*1500+b"\n"
        b0=b"parse_value = 0 #"+b"y"*1510+b"\r\n"
        b1=b0.replace(b" = 0",b" = 1")
        base,partial,final=self.tree(b=b0),self.tree(a1,b0),self.tree(a1,b1)
        states=((base,("oldA","oldB","P")),(partial,("A","oldB","P")),(final,("A","B","P")))
        c=self.contract()
        def frame(tree,c,witness,version,ids):
            spans=engine._spans(tree,c.edit_paths,version,self.A)
            return engine.make_frame(c,spans,set(ids),witness,anchored=True,allow_span_read=False)
        witness=engine._witness(verify.baseline(base,c,self.env,self.runner(states)),c)
        size=frame(base,c,witness,0,("v0:s1","v0:s2")).prompt_bytes
        self.assertLess(size,64800)
        c=self.contract(intent=c.intent+"x"*(64800-size))
        witness=engine._witness(verify.baseline(base,c,self.env,self.runner(states)),c)
        self.assertEqual(frame(base,c,witness,0,("v0:s1","v0:s2")).prompt_bytes,64800)
        verdict=verify.verify(base,partial,c,self.env,self.runner(states))
        info=contrasts.report(verdict,c)
        row=info["first_difference"]
        witness=engine._obligation_signal({k:row[k] for k in ("id","kind","reason","expected","actual","text_difference") if k in row},info)
        self.assertLessEqual(frame(partial,c,witness,1,("v1:s1",)).prompt_bytes,65536)
        with self.assertRaisesRegex(model.ModelError,"input byte limit exceeded"):
            frame(partial,c,witness,1,("v1:s1","v1:s2"))
        limits=engine.Limits(calls=6,candidates=3,reads=1,tokens=300000,output=2500)
        frames=[]
        for enabled in (False,True):
            script=self.simple_script(b0,a1[:-1].decode())
            q=self.checked_run(base,c,self.runner(states),script,limits,retain_read_windows=enabled)
            self.assertEqual((q["reason"],q["calls"]),("model_declined",3))
            self.assertNotIn("patch",q)
            frames.append(script.frames)
        self.assertEqual(frames[0],frames[1])

        # Combined boundary: B and a nondefault read-only R were both paid.
        # A second equal-witness partial grows A; ordinary widening overlaps
        # carry B while extra R makes the carried frame exceed the real cap.
        # Exact fallback must restore the legacy B widening charge once,
        # omit R, and reach the adapter only with the fitting legacy view.
        from unittest.mock import patch
        a2=b"format_value = 101 #"+b"x"*1800+b"\n"
        note=b"#"+b"r"*1800+b"\n"
        def with_note(tree):
            return ws.Snapshot({**tree.files,self.R:ws.FileEntry(note,0o644)},tree.editable)
        base,partial,partial2,final=map(with_note,(
            self.tree(),self.tree(self.A1),self.tree(a2),self.tree(a2,self.B1)))
        states=((base,("oldA","oldB","P")),(partial,("A","oldB","P")),
                (partial2,("A","oldB","P")),(final,("A","B","P")))
        def witness_for(tree,contract):
            proof=contrasts.report(verify.verify(base,tree,contract,self.env,self.runner(states)),contract)
            row=proof["first_difference"]
            return engine._obligation_signal({k:row[k] for k in ("id","kind","reason","expected","actual","text_difference") if k in row},proof)
        def widened_frame(tree,contract,version,visible,lookup):
            spans=engine._spans(tree,contract.edit_paths,version,self.A)
            return engine.make_frame(contract,spans,set(visible),witness_for(tree,contract),
                                     anchored=True,allow_find=lookup,allow_span_read=False)
        c=self.contract()
        size=widened_frame(partial,c,1,("v1:s1","v1:s2","v1:s3"),True).prompt_bytes
        self.assertLess(size,64800)
        c=self.contract(intent=c.intent+"x"*(64800-size))
        self.assertEqual(widened_frame(partial,c,1,("v1:s1","v1:s2","v1:s3"),True).prompt_bytes,64800)
        self.assertEqual(witness_for(partial,c),witness_for(partial2,c))
        # The whole carried view overflows; the legacy auto+ordinary widen
        # frame is independently constructed as the exact desired fallback.
        with self.assertRaisesRegex(model.ModelError,"input byte limit exceeded"):
            widened_frame(partial2,c,2,("v2:s1","v2:s2","v2:s3"),True)
        legacy=widened_frame(partial2,c,2,("v2:s1","v2:s2"),False)
        self.assertLessEqual(legacy.prompt_bytes,65536)
        def choose(frame,obj,n):
            if n in (1,2):
                return {"action":"read","span":self.key(obj,self.B if n==1 else self.R)}
            if n==3:return self.edit(obj,self.A,"format_value = 0","format_value = 100")
            if n==4:
                assert self.body(obj,self.B)==self.B0 and self.body(obj,self.R)==note and frame.allow_find
                return self.edit(obj,self.A,"format_value = 100",a2[:-1].decode())
            assert n==5 and frame==legacy
            assert self.body(obj,self.B)==self.B0 and self.body(obj,self.R) is None
            assert not frame.allow_span_read and not frame.allow_find
            return self.edit(obj,self.B,"parse_value = 0","parse_value = 1")
        capacity=[];empty_key=af.empty_key
        def observed(digest,shown,evidence,meter):
            if digest==partial2.digest:capacity.append((set(shown),meter[2]))
            return empty_key(digest,shown,evidence,meter)
        script=self.script(choose)
        with patch.object(af,"empty_key",side_effect=observed):
            q=self.checked_run(base,c,self.runner(states),script,
                engine.Limits(calls=6,candidates=3,reads=3,tokens=500000,output=3000),retain_read_windows=True)
        self.assertEqual(capacity,[({"v2:s1","v2:s2","v2:s3"},1),({"v2:s1","v2:s2"},0)])
        self.assertEqual((q["reason"],q["calls"],q["candidate"]),("fresh_patch_replay",5,final.digest))
        self.assertEqual(len(script.charges),5)
        self.assertEqual(script.frames[-1],legacy)

    def test_paid_window_refused_same_revision_and_explicit_cli_opt_in(self):
        from harness import cli
        argv=["run","--repo","example","--contract","contract.json"]
        self.assertFalse(cli._args(argv).retain_read_windows)
        self.assertTrue(cli._args(argv+["--retain-read-windows"]).retain_read_windows)
        base,partial,final=self.tree(),self.tree(self.A1),self.tree(self.A1,self.B1)
        rejected=self.tree(b"format_value = 9\n")
        c=self.contract()
        states=((base,("oldA","oldB","P")),(rejected,("oldA","oldB","P")),(partial,("A","oldB","P")),(final,("A","B","P")))
        def choose(frame,obj,n):
            if n==1:return {"action":"read","span":self.key(obj,self.B)}
            if n==2:return self.edit(obj,self.A,"format_value = 0","format_value = 9")
            if n==3:
                assert self.key(obj,self.B)=="v0:s2" and self.body(obj,self.B)==self.B0
                assert obj["witness"]["action_feedback"]["previous_proposal_not_applied"] is True
                return self.edit(obj,self.A,"format_value = 0","format_value = 100")
            assert n==4 and self.key(obj,self.B)=="v1:s2" and self.body(obj,self.B)==self.B0
            return self.edit(obj,self.B,"parse_value = 0","parse_value = 1")
        from harness.syntax_feedback import SyntaxProblem
        def syntax(current,candidate,contract):
            if candidate.digest==rejected.digest:
                return SyntaxProblem(self.A,1,1,"synthetic grammar refusal","synthetic")
            return None
        for kind in ("no-effect","syntax"):
            with self.subTest(kind=kind):
                runner=self.runner(states);script=self.script(choose)
                options={"retain_no_effect":True} if kind=="no-effect" else {"syntax_inspector":syntax}
                q=self.checked_run(base,c,runner,script,
                    engine.Limits(reads=1,candidates=3,tokens=64000,output=512),retain_read_windows=True,**options)
                self.assertEqual(q["reason"],"fresh_patch_replay")
                if kind=="no-effect":
                    self.assertEqual(q["attempts"][1]["retained_candidate"],base.digest)
                else:
                    self.assertEqual(q["attempts"][1]["rejected_candidate"],rejected.digest)
                    self.assertNotIn(rejected.digest,{d for d,_ in runner.events})
                self.assertEqual(q["candidate"],final.digest)
        # Empty normal-stop on the actual selected new-revision frame:
        # default no B -> decline; opt-in fresh B -> legitimate repair.
        states=((base,("oldA","oldB","P")),(partial,("A","oldB","P")),(final,("A","B","P")))
        for enabled in (False,True):
            with self.subTest(empty_after_partial=enabled):
                def empty_then_repair(frame,obj,n):
                    if n==1:return {"action":"read","span":self.key(obj,self.B)}
                    if n==2:return self.edit(obj,self.A,"format_value = 0","format_value = 100")
                    assert not frame.allow_span_read and not frame.allow_find
                    if n==3:return {"action":"propose","edits":[]}
                    assert n==4
                    hint=obj["witness"]["action_feedback"]["hint"]
                    assert "nothing changed or tested" in hint and "current source read" not in hint and "literal lookup" not in hint
                    if enabled:
                        assert self.body(obj,self.B)==self.B0 and self.key(obj,self.B)=="v1:s2"
                        return self.edit(obj,self.B,"parse_value = 0","parse_value = 1")
                    assert self.body(obj,self.B) is None
                    return {"action":"decline","reason":"B unavailable."}
                q=self.checked_run(base,c,self.runner(states),self.script(empty_then_repair),
                    engine.Limits(reads=1,tokens=64000,output=512),retain_read_windows=enabled)
                self.assertEqual(q["calls"],4)
                self.assertEqual(q["attempts"][2]["action"],af.EMPTY)
                self.assertEqual(q["reason"],"fresh_patch_replay" if enabled else "model_declined")
                if enabled:self.assertEqual(q["candidate"],final.digest)
                else:self.assertNotIn("patch",q)
        # Fully shown one-file current surface: find is genuinely available
        # independently of span-read, for both old and opt-in loop defaults.
        from harness.contract import Contract, Case
        one=ws.Snapshot({self.A:base.files[self.A]},frozenset((self.A,)))
        single=Contract.from_request("Correct formatting; keep existing output.",read_paths=(self.A,),edit_paths=(self.A,)).revise(cases=(
            Case("format-change","change",("python",self.A),"request",stdin="format",stdout="A",exit_code=0),
            Case("keep-existing","preserve",("python",self.A),"request",stdin="existing",stdout="P",exit_code=0)))
        for enabled in (False,True):
            with self.subTest(find_only_empty=enabled):
                def empty_find(frame,obj,n):
                    assert not frame.allow_span_read and frame.allow_find
                    if n==1:return {"action":"propose","edits":[]}
                    assert n==2
                    hint=obj["witness"]["action_feedback"]["hint"]
                    assert "Or use the offered literal lookup." in hint and "current source read" not in hint
                    return {"action":"decline","reason":"Done."}
                q=self.checked_run(one,single,self.runner(((one,("oldA","oldB","P")),)),self.script(empty_find),
                    engine.Limits(reads=1),retain_read_windows=enabled)
                self.assertEqual((q["reason"],q["calls"]),("model_declined",2))
                self.assertNotIn("patch",q)
        # Invalid opt-in type cannot reach any observation or adapter.
        with self.assertRaisesRegex(ValueError,"invalid retain_read_windows"):
            engine.run(base,c,self.env,self.runner(states),retain_read_windows="yes")
