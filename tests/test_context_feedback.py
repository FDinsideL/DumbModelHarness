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
