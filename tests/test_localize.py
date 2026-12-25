"""Prospective in-memory fixtures, not solver submissions. Never import subjects."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch
from harness import localize as loc
from harness import workspace as ws
from harness.contract import Case, Contract, OpenItem, Source

MAIN="pkg/api.py"
TEXT="pkg/text.py"
def setup(files, *, editable=(MAIN,), target="clean", preserves=(), entry=MAIN):
    snap=ws.Snapshot({k:ws.FileEntry(v.encode() if isinstance(v,str) else v,0o644)
                      for k,v in files.items()},frozenset(editable))
    c=Contract.from_request("Fix exactly the stated behavior.\nKeep these examples.", read_paths=list(files),edit_paths=list(editable))
    cases=[Case("delta","change",("python",entry,target),"request",stdin='{"args":["x"],"kwargs":{}}',
                stdout='{"return":"X"}\n',exit_code=0)]
    for i,(p,n) in enumerate(preserves):
        cases.append(Case("guard"+str(i),"preserve",("python",p,n),"request",stdin='{"args":["y"],"kwargs":{}}'))
    return snap,c.revise(cases=cases)
def fail(**more):
    return {"id":"delta","kind":"change","verdict":"FAIL",**more}
def keys(h):
    return [(r["path"],r["symbol"]) for r in h["locations"]]

class LocalizeTests(TestCase):
    def test_owner_target_and_exact_authorized_read_only_dependency_two_hops(self):
        src={MAIN:"\uFEFF# 보존\r\nfrom .text import fold as ix\r\ndef clean(s):\r\n    return ix(s)\r\n",
             TEXT:"raise RuntimeError('do not execute me')\n\ndef fold(value):\n    return _tidy(value)\n\ndef _tidy(value):\n    return value\n",
             "pkg/unrelated.py":"def fold(s):\n    return s\n"}
        snap,c=setup(src,preserves=[(MAIN,"clean"),(TEXT,"fold"),("pkg/unrelated.py","fold")])
        original=snap.digest
        with patch("builtins.open",side_effect=AssertionError("unapproved host read")):
            h=loc.localize(snap,c,fail(path="pkg/unrelated.py",symbol="other",actual="invent a requirement"))
        self.assertEqual(keys(h),[(MAIN,"clean"),(TEXT,"fold"),(TEXT,"_tidy")])
        self.assertEqual([r["writable"] for r in h["locations"]],[True,False,False])
        self.assertEqual([(r["start"],r["end"]) for r in h["locations"]],[(3,4),(3,4),(6,7)])
        self.assertEqual(h["preserve_case_ids"],["guard0","guard1"])
        self.assertEqual(snap.digest,original)
        self.assertNotIn("invent",json.dumps(h));self.assertNotIn("RuntimeError",json.dumps(h))
        self.assertFalse(h["widen"])
        self.assertEqual(3,len(h["locations"]))

    def test_common_static_import_spellings_and_no_guess_on_ambiguous_module(self):
        for prefix,call in [("from . import text as t","t.fold"),("import pkg.text","pkg.text.fold"),
                            ("import pkg.text as t","t.fold"),("from pkg.text import fold","fold")]:
            with self.subTest(prefix=prefix):
                src={MAIN:prefix+"\ndef clean(x):\n    return "+call+"(x)\n",
                     TEXT:"def fold(z): return z\n"}
                s,c=setup(src)
                self.assertEqual(keys(loc.localize(s,c,fail())),[(MAIN,"clean"),(TEXT,"fold")])
        src["pkg/text/__init__.py"]="def fold(z): return 1\n"
        s,c=setup(src)
        h=loc.localize(s,c,fail())
        self.assertTrue(h["widen"]);self.assertEqual(keys(h),[(MAIN,"clean")])

        # A direct subject uses a synthetic module name, not the file's stem.
        for path,prefix,call,decoy in (
                ("math.py","import math","math.floor(1.5)","floor"),
                ("math.py","import math as m","m.floor(1.5)","floor"),
                ("math.py","from math import floor as f","f(1.5)","floor"),
                ("re.py","import re","re.sub('a','b',x)","sub")):
            with self.subTest(path=path,prefix=prefix):
                src=prefix+"\ndef clean(x): return "+call+"\ndef "+decoy+"(x): return x\n"
                s,c=setup({path:src},entry=path,editable=(path,),preserves=[(path,decoy)])
                h=loc.localize(s,c,fail())
                self.assertEqual(keys(h),[(path,"clean")])
                self.assertEqual(h["preserve_case_ids"],[])
                self.assertTrue(h["widen"])

        # Non-direct advisory shapes keep their prior path-based hints. These
        # are not admitted direct function executions.
        path="math.py"
        src={path:"import math\ndef clean(x): return math.floor(1.5)\ndef floor(x): return x\n"}
        full,c=setup(src,entry=path,editable=(path,),preserves=[(path,"floor")])
        frozen,read_only=setup(src,entry=path,editable=(),preserves=[(path,"floor")])
        extra=ws.Snapshot({**full.files,"other.py":ws.FileEntry(b"def unrelated(x): return x\n",0o644)},full.editable)
        for shape,s,scope,writable in (
                ("read-only",frozen,read_only,False),
                ("contract-read-only",full,read_only,False),
                ("snapshot-read-only",frozen,c,False),
                ("extra-snapshot-file",extra,c,True)):
            with self.subTest(shape=shape):
                h=loc.localize(s,scope,fail())
                self.assertEqual(keys(h),[(path,"clean"),(path,"floor")])
                self.assertEqual(h["preserve_case_ids"],["guard0"])
                self.assertEqual([r["writable"] for r in h["locations"]],[writable,writable])
                self.assertFalse(h["widen"])

    def test_unknown_authority_or_ambiguous_entry_do_not_invent_a_location(self):
        s,c=setup({MAIN:"def clean(x): return x\n"})
        for w in (fail(id="forged"),fail(verdict="UNKNOWN"),fail(kind="preserve"),None):
            self.assertIsNone(loc.localize(s,c,w))
        self.assertIsNone(loc.localize(s,c,fail(),visible_paths=set()))
        src=Source("proposal","model","Suggested a location")
        advisory=replace(c.cases[0],required=False,source_id="proposal")
        self.assertIsNone(loc.localize(s,c.revise(sources=(src,),cases=(advisory,)),fail()))
        unresolved=c.revise(open_items=[OpenItem("decision","Which output should change?",["request"])])
        self.assertIsNone(loc.localize(s,unresolved,fail()))
        for ambiguous in ("def clean(x):return x\ndef clean(x):return x\n",
                          "def clean(x): return x\nif opt:\n  clean=other\n",
                          "from somewhere import *\ndef clean(x): return x\n",
                          "def something_else(x): return x\n"):
            s,c=setup({MAIN:ambiguous})
            self.assertIsNone(loc.localize(s,c,fail()))

    def test_shadowed_and_unseen_helpers_never_leak_or_expand_authority(self):
        secret="query_private"
        src={MAIN:"from .text import fold\ndef clean(fold): return fold('x')\n",
             TEXT:"def fold(s):return query_private(s)\ndef query_private(s):return s\n"}
        s,c=setup(src,preserves=[(TEXT,"fold")])
        h=loc.localize(s,c,fail())
        self.assertEqual(keys(h),[(MAIN,"clean")]);self.assertTrue(h["widen"])
        src[MAIN]="from .text import fold\ndef clean(s):return fold(s)\n"
        s,c=setup(src,preserves=[(TEXT,"fold")])
        with patch.object(loc,"_parse",wraps=loc._parse) as scan:
            limited=loc.localize(s,c,fail(),visible_paths=[MAIN])
            self.assertEqual(scan.call_count,1)
        self.assertEqual(keys(limited),[(MAIN,"clean")]);self.assertTrue(limited["widen"])
        self.assertEqual(limited["preserve_case_ids"],[])
        self.assertNotIn(TEXT,json.dumps(limited));self.assertNotIn(secret,json.dumps(limited))
        # If a different file is present in the snapshot but not in the contract,
        # even passing that file as visible cannot authorize it.
        restricted=Contract.from_request(c.intent,read_paths=[MAIN],edit_paths=[MAIN]).revise(cases=c.cases[:1])
        h=loc.localize(s,restricted,fail(),visible_paths=[MAIN,TEXT])
        self.assertEqual(keys(h),[(MAIN,"clean")])
        self.assertEqual(s.editable,{MAIN})

    def test_unhandled_calls_large_syntax_and_cycles_have_bounded_fallback(self):
        for body in ("return pick()(x)","return fs[0](x)"):
            s,c=setup({MAIN:"def clean(x): "+body+"\n"})
            h=loc.localize(s,c,fail());self.assertEqual(keys(h),[(MAIN,"clean")]);self.assertTrue(h["widen"])
        for src in (b"#"+b"x"*33000+b"\n",b"def clean(:\n",b"\x00", b"\xff"):
            s,c=setup({MAIN:src});self.assertIsNone(loc.localize(s,c,fail()))
        s,c=setup({MAIN:"def clean(x):return a(x)+b(x)+extra(x)\ndef a(x):return clean(x)\ndef b(x):return x\ndef extra(x):return x\n"})
        h=loc.localize(s,c,fail())
        self.assertEqual(keys(h),[(MAIN,"clean"),(MAIN,"a"),(MAIN,"b")])
        self.assertTrue(h["widen"])
        self.assertLessEqual(len(json.dumps(h,ensure_ascii=True,separators=(",",":")).encode()),2048)

        # Genuine same-module calls still resolve; unresolved imports at either
        # hop keep the hint incomplete and do not select a same-named decoy.
        for path,src,lead,guards,widen in (
                ("math.py","def clean(x): return floor(x)\ndef floor(x): return x\n","floor",["guard0"],False),
                ("math.py","import math\ndef clean(x): return helper(x)\ndef helper(x): return math.floor(1.5)\ndef floor(x): return x\n",
                 "helper",["guard1"],True),
                ("math.py","import math\ndef clean(x): return floor(x) + math.floor(1.5)\ndef floor(x): return x\n","floor",["guard0"],True),
                ("other.py","import math\ndef clean(x): return math.floor(1.5)\ndef floor(x): return x\n",None,[],True)):
            with self.subTest(path=path,src=src):
                guards_to_check=[(path,"floor")]+([(path,"helper")] if lead=="helper" else [])
                s,c=setup({path:src},entry=path,editable=(path,),preserves=guards_to_check)
                h=loc.localize(s,c,fail())
                self.assertEqual(keys(h),[(path,"clean")]+([(path,lead)] if lead else []))
                self.assertEqual(h["preserve_case_ids"],guards)
                self.assertEqual(h["widen"],widen)

    def test_relevance_selects_exact_lines_not_like_named_decoys(self):
        irrelevant="".join(f"def decoy_{i}(x):\n    return x + {i}\n\n" for i in range(50))
        src={MAIN:irrelevant+"from .text import fold\ndef clean(x):\n    return fold(x)\n",
             TEXT:irrelevant+"def fold(x):\n    return x\n"}
        s,c=setup(src,preserves=[(MAIN,"clean")]);h=loc.localize(s,c,fail())
        ranges=b"".join(b"".join(s.files[r["path"]].data.splitlines(keepends=True)[r["start"]-1:r["end"]])
                       for r in h["locations"])
        self.assertEqual(ranges,b"def clean(x):\n    return fold(x)\ndef fold(x):\n    return x\n")
        self.assertNotIn(b"decoy_",ranges)
        self.assertEqual(h,loc.localize(s,c,fail())) # deterministic across recomputation

    def test_src_package_absolute_and_relative_imports_shared_layout(self):
        api="src/toydemo/api.py";helper="src/toydemo/text.py";init="src/toydemo/__init__.py"
        for form in ("from toydemo.text import fold","from .text import fold"):
            s,c=setup({api:form+"\ndef clean(x): return fold(x)\n",helper:"def fold(x): return x\n",init:""},editable=(api,),entry=api)
            self.assertEqual(keys(loc.localize(s,c,fail())),[(api,"clean"),(helper,"fold")])
        s,c=setup({MAIN:"from .text import TABLE\ndef clean(x):return TABLE[x]\n",
                   TEXT:"TABLE={'x':1}\n"})
        h=loc.localize(s,c,fail());self.assertEqual(keys(h),[(MAIN,"clean")]);self.assertTrue(h["widen"])

    def test_comprehension_writes_do_not_hide_module_entry_or_outer_helper_in_guidance(self):
        from harness import engine, guidance

        for expr in ("[clean for clean in ()]", "{clean for clean in ()}",
                     "{clean: clean for clean in ()}", "(clean for clean in ())"):
            with self.subTest(expr=expr):
                src = {MAIN: "from .text import fold\n" + expr + "\n"
                       "def clean(rows):\n"
                       "    [fold for fold in rows]\n"
                       "    return fold(rows)\n",
                       TEXT: "def fold(rows): return rows\n"}
                snap, c = setup(src, preserves=[(TEXT, "fold")])
                spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                origin = snap.digest
                signal, shown, used, hint = guidance.guided(snap, c, fail(), spans, set(spans))
                self.assertIsNotNone(hint)
                self.assertEqual(keys(hint), [(MAIN, "clean"), (TEXT, "fold")])
                self.assertEqual(hint["preserve_case_ids"], ["guard0"])
                self.assertNotIn("incomplete_static_resolution", hint)
                self.assertEqual([r["writable"] for r in hint["locations"]], [True, False])
                self.assertEqual((shown, used, origin), (set(spans), 0, snap.digest))
                self.assertEqual(signal["source_leads"], hint)

    def test_comprehension_call_and_value_visibility_by_expression_site(self):
        cases = (
            # Outermost iterables see the enclosing scope; inner values do not.
            ("[fold for fold in fold(xs)]", True, False),
            ("{fold for fold in fold(xs)}", True, False),
            ("{fold: fold for fold in fold(xs)}", True, False),
            ("(fold for fold in fold(xs))", True, False),
            ("[fold for fold in xs]", False, False),
            ("[fold(x) for fold, *xs in xs for x in xs]", False, True),
            ("[x for x in xs if fold(x) for fold in xs]", False, True),
            ("[x for fold in xs for x in fold(xs)]", False, True),
            ("[x for x in xs for y in fold(x)]", True, False),
            ("{x: fold(x) for x in xs}", True, False),
            ("{fold(x): x for x in xs}", True, False),
            ("[x for x in xs if fold(x)]", True, False),
            ("[x for x in fold]", False, True),  # Real imported value, not a call.
            ("[[fold for fold in fold(x)] for x in xs]", True, False),
            ("[[fold for fold in fold(x)] for fold, x in xs]", False, True),
            ("([fold for fold in xs], [fold(x) for x in xs])", True, False),
            # A mutation target is evaluated, and isn't a lexical binding.
            ("[0 for xs[fold(0)] in xs]", True, False),
        )
        for expr, helper, widen in cases:
            with self.subTest(expr=expr):
                snap, c = setup({MAIN: "from .text import fold\ndef clean(xs): return " + expr + "\n",
                                 TEXT: "def fold(x): return x\n"}, preserves=[(TEXT, "fold")])
                hint = loc.localize(snap, c, fail())
                self.assertEqual(keys(hint), [(MAIN, "clean")] + ([(TEXT, "fold")] if helper else []))
                self.assertEqual(hint["preserve_case_ids"], ["guard0"] if helper else [])
                self.assertEqual(hint["widen"], widen)

    def test_real_rebindings_remain_conservative_near_comprehensions(self):
        for body in ("for fold in xs: pass", "fold = xs", "[(fold := x) for x in xs]",
                     "[[(fold := y) for y in x] for x in xs]", "global fold\n    fold = xs"):
            with self.subTest(body=body):
                snap, c = setup({MAIN: "from .text import fold\ndef clean(xs):\n    " + body +
                                 "\n    return fold(xs)\n", TEXT: "def fold(x): return x\n"},
                                preserves=[(TEXT, "fold")])
                hint = loc.localize(snap, c, fail())
                self.assertEqual(keys(hint), [(MAIN, "clean")])
                self.assertEqual(hint["preserve_case_ids"], [])
                self.assertTrue(hint["widen"])
        # A nested function with its own nonlocal access is not the authorized
        # body. Its comprehension neither selects another helper nor hides fold.
        snap, c = setup({MAIN: "from .text import fold, other\ndef clean(xs):\n"
                         "    def nested():\n        nonlocal xs\n"
                         "        return [other(xs) for fold in xs]\n    return fold(xs)\n",
                         TEXT: "def fold(x): return x\ndef other(x): return x\n"},
                        preserves=[(TEXT, "fold"), (TEXT, "other")])
        hint = loc.localize(snap, c, fail())
        self.assertEqual(keys(hint), [(MAIN, "clean"), (TEXT, "fold")])
        self.assertEqual(hint["preserve_case_ids"], ["guard0"])
        self.assertFalse(hint["widen"])
        for stmt in ("for clean in (): pass", "[(clean := x) for x in ()]"):
            snap, c = setup({MAIN: "def clean(x): return x\n" + stmt + "\n"})
            self.assertIsNone(loc.localize(snap, c, fail()))

    def test_comprehension_lambda_default_walrus_remains_a_containing_function_binding(self):
        import symtable
        from harness import engine, guidance

        for expr, declaration in (
            ("[lambda f=(fold := selected): f for selected in (fold for fold in xs if fold)]", ""),
            ("{x: (lambda *, f=(fold := x): f) for x in (fold for fold in xs)}", ""),
            ("[lambda f=(lambda g=(fold := x): g): f for x in (fold for fold in xs)]", ""),
            ("[lambda f=(fold := x): f for x in (fold for fold in xs)]", "    global fold\n"),
        ):
            with self.subTest(expr=expr, declaration=declaration):
                source = ("from .text import fold\ndef clean(xs):\n" + declaration
                          + "    callbacks = " + expr + "\n    return fold(xs)\n")
                # Static compiler symbol-table oracle; no subject execution.
                sym = symtable.symtable(source, MAIN, "exec").get_children()[0].lookup("fold")
                self.assertEqual(sym.is_local(), not declaration)
                self.assertEqual(sym.is_declared_global(), bool(declaration))
                self.assertTrue(sym.is_assigned())
                snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\n"},
                                preserves=[(TEXT, "fold")])
                hint = loc.localize(snap, c, fail())
                self.assertEqual(keys(hint), [(MAIN, "clean")])
                self.assertEqual(hint["preserve_case_ids"], [])
                self.assertTrue(hint["widen"])
                spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                _, _, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                self.assertEqual(keys(lead), [(MAIN, "clean")])
                self.assertEqual(lead["preserve_case_ids"], [])
                self.assertTrue(lead["incomplete_static_resolution"])
                self.assertEqual(used, 0)

    def test_comprehension_lambda_defaults_can_rebind_the_module_entry(self):
        import symtable
        from harness import engine, guidance

        for expr, rebound in (
            ("[lambda f=(clean := i): f for i in (clean for clean in candidates if clean)]", True),
            ("(lambda *, f=(clean := i): f for i in (clean for clean in candidates))", True),
            ("[lambda: (clean := i) for i in (clean for clean in candidates)]", False),
        ):
            with self.subTest(expr=expr):
                source = "def clean(xs): return xs\ncallbacks = " + expr + "\n"
                module_syms = symtable.symtable(source, MAIN, "exec")
                # The module symbol is marked explicitly global by the
                # comprehension's outward walrus, not an iteration or body local.
                self.assertEqual(module_syms.lookup("clean").is_declared_global(), rebound)
                snap, c = setup({MAIN: source})
                hint = loc.localize(snap, c, fail())
                spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                _, _, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                if rebound:
                    self.assertIsNone(hint)
                    self.assertIsNone(lead)
                else:
                    self.assertIsNotNone(hint)
                    self.assertIsNotNone(lead)
                    self.assertEqual(keys(hint), [(MAIN, "clean")])
                    self.assertEqual(keys(lead), [(MAIN, "clean")])
                    self.assertFalse(hint["widen"])
                self.assertEqual(used, 0)

    def test_comprehension_lambda_defaults_and_bodies_respect_distinct_scopes(self):
        import symtable

        for expr, tail, helper, widen in (
            # Defaults see the current evaluation scope, not lambda parameters.
            ("[lambda fold=fold(x): fold for x in xs]", "xs", True, False),
            ("{lambda *, f=fold(x): f for x in xs}", "xs", True, False),
            ("[lambda f=fold(x): f for fold, x in xs]", "xs", False, True),
            ("[lambda: fold(x) for x in xs]", "xs", False, False),
            ("[lambda: (fold := x) for x in (fold for fold in xs)]", "fold(xs)", True, False),
            ("[lambda: [(fold := y) for y in xs] for x in xs]", "fold(xs)", True, False),
            ("[lambda f=fold: f for fold in xs]", "xs", False, False),
            ("[(lambda f=fold(x): f) for x in (fold for fold in xs)]", "xs", True, False),
        ):
            with self.subTest(expr=expr):
                source = ("from .text import fold\ndef clean(xs):\n"
                          "    callbacks = " + expr + "\n    return " + tail + "\n")
                # Ensure these controls are valid Python without evaluating them.
                symtable.symtable(source, MAIN, "exec")
                snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\n"},
                                preserves=[(TEXT, "fold")])
                hint = loc.localize(snap, c, fail())
                self.assertEqual(keys(hint), [(MAIN, "clean")] + ([(TEXT, "fold")] if helper else []))
                self.assertEqual(hint["preserve_case_ids"], ["guard0"] if helper else [])
                self.assertEqual(hint["widen"], widen)

    def test_comprehension_nested_definition_headers_keep_genuine_outer_rebindings(self):
        import symtable
        from harness import engine, guidance

        headers = (
            "def nested(f=[(fold := arg) for arg in xs]): return f",
            "async def nested(*, f=[(fold := arg) for arg in xs]): return f",
            "@(fold := xs[0])\n    def nested(): pass",
            "class Nested((fold := xs[0])): pass",
            "class Nested(metaclass=(fold := xs[0])): pass",
            "@(fold := xs[0])\n    class Nested: pass",
        )
        for header in headers:
            # With the harmless comprehension: this is a regression against
            # the exact predecessor. Without it: the same-family old blind spot.
            for prefix in ("    [fold for fold in xs]\n", ""):
                with self.subTest(header=header, prefix=prefix):
                    source = ("from .text import fold\ndef clean(xs):\n" + prefix
                              + "    " + header + "\n    return fold(xs)\n")
                    sym = symtable.symtable(source, MAIN, "exec").get_children()[0].lookup("fold")
                    self.assertTrue(sym.is_local() and sym.is_assigned())
                    snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\n"},
                                    preserves=[(TEXT, "fold")])
                    h = loc.localize(snap, c, fail())
                    self.assertEqual(keys(h), [(MAIN, "clean")])
                    self.assertTrue(h["widen"])
                    self.assertEqual(h["preserve_case_ids"], [])
                    spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                    _, served, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                    self.assertEqual(keys(lead), [(MAIN, "clean")])
                    self.assertTrue(lead["incomplete_static_resolution"])
                    self.assertEqual(lead["preserve_case_ids"], [])
                    self.assertEqual((served, used), (set(spans), 0))

    def test_comprehension_module_definition_headers_are_indexed_without_body_leak(self):
        import symtable
        from harness import engine, guidance

        for declaration, rebound in (
            ("def other(f=[(clean := x) for x in candidates]): pass", True),
            ("async def other(*, f=(clean := None)): pass", True),
            ("@(clean := None)\ndef other(): pass", True),
            ("class Other((clean := None)): pass", True),
            ("class Other(metaclass=(clean := None)): pass", True),
            ("def other(f=[clean for clean in candidates]): pass", False),
            ("def other(): clean = None", False),
            ("class Other: clean = None", False),
        ):
            with self.subTest(declaration=declaration):
                source = ("def clean(xs): return xs\n[clean for clean in candidates]\n"
                          + declaration + "\n")
                symtable.symtable(source, MAIN, "exec")
                snap, c = setup({MAIN: source})
                h = loc.localize(snap, c, fail())
                spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                _, _, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                if rebound:
                    self.assertIsNone(h)
                    self.assertIsNone(lead)
                else:
                    self.assertIsNotNone(h)
                    self.assertIsNotNone(lead)
                    self.assertEqual(keys(h), [(MAIN, "clean")])
                    self.assertEqual(keys(lead), [(MAIN, "clean")])
                    self.assertFalse(h["widen"])
                self.assertEqual(used, 0)

    def test_nested_definition_headers_resolve_only_real_enclosing_calls(self):
        import symtable

        for header, tail, helper, widen in (
            ("def nested(fold=fold(xs)): return fold", "xs", True, False),
            ("async def nested(*, f=fold(xs)): return f", "xs", True, False),
            ("@fold(xs)\n    def nested(): pass", "xs", True, False),
            ("class Nested(fold(xs)): pass", "xs", True, False),
            ("class Nested(metaclass=fold(xs)): pass", "xs", True, False),
            ("@fold(xs)\n    class Nested: pass", "xs", True, False),
            ("def nested(f=[fold for fold in xs]): pass", "fold(xs)", True, False),
            ("def nested(f=[fold(x) for fold, x in xs]): pass", "xs", False, True),
            ("def nested(fold): return fold(xs)", "fold(xs)", True, False),
            ("def nested(): fold = xs", "fold(xs)", True, False),
            ("class Nested: fold = xs", "fold(xs)", True, False),
            ("def nested(): return fold(xs)", "xs", False, False),
            ("class Nested: value = fold(xs)", "xs", False, False),
            ("global fold\n    def nested(f=(fold := xs)): pass", "fold(xs)", False, True),
        ):
            with self.subTest(header=header):
                source = ("from .text import fold\ndef clean(xs):\n    " + header
                          + "\n    return " + tail + "\n")
                symtable.symtable(source, MAIN, "exec")
                snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\n"},
                                preserves=[(TEXT, "fold")])
                h = loc.localize(snap, c, fail())
                self.assertEqual(keys(h), [(MAIN, "clean")] + ([(TEXT, "fold")] if helper else []))
                self.assertEqual(h["preserve_case_ids"], ["guard0"] if helper else [])
                self.assertEqual(h["widen"], widen)

        if hasattr(loc.ast, "TypeAlias"):
            # This host parser supports PEP 695. Generic class bases see the
            # type parameters; defaults and decorators still see outer names.
            for header, helper, widen in (
                ("class Nested[fold](fold(xs)): pass", False, True),
                ("class Nested[T](fold(xs)): pass", True, False),
                ("@fold(xs)\n    class Nested[fold]: pass", True, False),
                ("def nested[fold](x=fold(xs)): pass", True, False),
                ("def nested[T: fold(xs)](): pass", False, False),
            ):
                with self.subTest(generic=header):
                    source = "from .text import fold\ndef clean(xs):\n    " + header + "\n    return xs\n"
                    symtable.symtable(source, MAIN, "exec")
                    snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\n"},
                                    preserves=[(TEXT, "fold")])
                    h = loc.localize(snap, c, fail())
                    self.assertEqual(keys(h), [(MAIN, "clean")] + ([(TEXT, "fold")] if helper else []))
                    self.assertEqual(h["preserve_case_ids"], ["guard0"] if helper else [])
                    self.assertEqual(h["widen"], widen)

    def test_definition_annotations_preserve_possible_bindings_without_guessed_calls(self):
        import symtable
        import sys

        for future in ("", "from __future__ import annotations\n"):
            for header, tail, helper in (
                ("def nested(x: fold(xs)) -> fold(xs): pass", "xs", False),
                ("def nested(x: [fold for fold in xs]): pass", "fold(xs)", True),
                ("def nested(*, x: fold(xs)): pass", "fold(xs)", True),
                ("def nested(*x: fold(xs), **y: fold(xs)): pass", "xs", False),
            ):
                with self.subTest(future=future, header=header):
                    source = (future + "from .text import fold\ndef clean(xs):\n    " + header
                              + "\n    return " + tail + "\n")
                    symtable.symtable(source, MAIN, "exec")
                    snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\n"},
                                    preserves=[(TEXT, "fold")])
                    h = loc.localize(snap, c, fail())
                    self.assertEqual(keys(h), [(MAIN, "clean")] + ([(TEXT, "fold")] if helper else []))
                    self.assertEqual(h["preserve_case_ids"], ["guard0"] if helper else [])
                    self.assertFalse(h["widen"])
        # Eager annotations in the older host grammar can bind enclosing names.
        # Future/deferred annotations do not allow such a named expression.
        if sys.version_info < (3, 14):
            for header in (
                "def nested(x: [(fold := y) for y in xs]): pass",
                "def nested() -> (fold := xs): pass",
                "def nested(*x: (fold := xs)): pass",
                "def nested(**x: (fold := xs)): pass",
            ):
                with self.subTest(eager=header):
                    source = ("from .text import fold\ndef clean(xs):\n    [fold for fold in xs]\n"
                              "    " + header + "\n    return fold(xs)\n")
                    sym = symtable.symtable(source, MAIN, "exec").get_children()[0].lookup("fold")
                    self.assertTrue(sym.is_assigned() and sym.is_local())
                    snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\n"},
                                    preserves=[(TEXT, "fold")])
                    h = loc.localize(snap, c, fail())
                    self.assertEqual(keys(h), [(MAIN, "clean")])
                    self.assertEqual(h["preserve_case_ids"], [])
                    self.assertTrue(h["widen"])

    def test_lazy_type_alias_scope_does_not_leak_bindings_or_call_edges(self):
        import symtable
        from harness import engine, guidance

        # Run regular assignment controls even on Python 3.11, whose parser
        # does not expose PEP 695's TypeAlias node.
        cases = [
            ("box = [fold for fold in xs]", "fold(xs)", True, False),
            ("fold = [x for x in xs]", "fold(xs)", False, True),
        ]
        if hasattr(loc.ast, "TypeAlias"):
            cases += [
                ("type Box[fold] = ([fold for fold in xs], fold(xs))", "xs", False, False),
                ("type Box[fold] = [fold for fold in fold(xs)]", "xs", False, False),
                ("type Box[fold] = [y for y in fold(xs)]", "xs", False, False),
                ("type Box[fold] = ([fold for fold in xs], fold(xs))", "fold(xs)", True, False),
                ("type Box = [fold for fold in xs]", "fold(xs)", True, False),
                ("type Box = fold(xs)", "xs", False, False),
                ("type Box[T: fold(xs)] = T", "xs", False, False),
                ("type fold = [x for x in xs]", "fold(xs)", False, True),
            ]
        for stmt, tail, helper, widen in cases:
            with self.subTest(stmt=stmt, tail=tail):
                source = "from .text import fold\ndef clean(xs):\n    " + stmt + "\n    return " + tail + "\n"
                symtable.symtable(source, MAIN, "exec")
                snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\n"},
                                preserves=[(TEXT, "fold")])
                h = loc.localize(snap, c, fail())
                spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                _, served, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                want = [(MAIN, "clean")] + ([(TEXT, "fold")] if helper else [])
                guards = ["guard0"] if helper else []
                self.assertEqual(keys(h), want)
                self.assertEqual(keys(lead), want)
                self.assertEqual(h["widen"], widen)
                self.assertEqual(lead.get("incomplete_static_resolution", False), widen)
                self.assertEqual(h["preserve_case_ids"], guards)
                self.assertEqual(lead["preserve_case_ids"], guards)
                self.assertEqual((served, used), (set(spans), 0))
        if hasattr(loc.ast, "TypeAlias"):
            for stmt, ambiguous in (
                ("type Box[clean] = ([clean for clean in candidates], clean(candidates))", False),
                ("type clean = [x for x in candidates]", True),
            ):
                with self.subTest(module_alias=stmt):
                    src = "def clean(xs): return xs\n" + stmt + "\n"
                    symtable.symtable(src, MAIN, "exec")
                    snap, c = setup({MAIN: src})
                    h = loc.localize(snap, c, fail())
                    spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                    _, _, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                    if ambiguous:
                        self.assertIsNone(h)
                        self.assertIsNone(lead)
                    else:
                        self.assertIsNotNone(h)
                        self.assertIsNotNone(lead)
                        self.assertEqual(keys(h), [(MAIN, "clean")])
                        self.assertEqual(keys(lead), [(MAIN, "clean")])
                        self.assertFalse(h["widen"])
                    self.assertEqual(used, 0)

    def test_variable_annotation_keeps_target_and_value_not_annotation_call_leads(self):
        import symtable
        from harness import engine, guidance

        cases = (
            ("box: ([fold for fold in xs], fold(xs))", "xs", False, False),
            ("box: [fold for fold in fold(xs)]", "xs", False, False),
            ("box: fold(xs)", "xs", False, False),
            ("box: fold", "xs", False, False),
            ("box: [fold for fold in xs]", "fold(xs)", True, False),
            ("box: other(xs) = fold(xs)", "xs", True, False),
            ("xs[fold(0)]: other(xs)", "xs", True, False),
            ("xs[fold(0)]: other(xs) = fold(xs)", "xs", True, False),
            ("fold: int", "fold(xs)", False, True),
            ("fold: int = xs", "fold(xs)", False, True),
        )
        for future in ("", "from __future__ import annotations\n"):
            for stmt, tail, helper, widen in cases:
                with self.subTest(future=future, stmt=stmt):
                    source = (future + "from .text import fold, other\ndef clean(xs):\n"
                              "    " + stmt + "\n    return " + tail + "\n")
                    table = symtable.symtable(source, MAIN, "exec").get_children()[0]
                    if stmt.startswith("fold:"):
                        self.assertTrue(table.lookup("fold").is_local())
                    snap, c = setup({MAIN: source, TEXT: "def fold(x): return x\ndef other(x): return x\n"},
                                    preserves=[(TEXT, "fold"), (TEXT, "other")])
                    h = loc.localize(snap, c, fail())
                    spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                    _, served, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                    expected = [(MAIN, "clean")] + ([(TEXT, "fold")] if helper else [])
                    guards = ["guard0"] if helper else []
                    self.assertEqual(keys(h), expected)
                    self.assertEqual(keys(lead), expected)
                    self.assertEqual(h["preserve_case_ids"], guards)
                    self.assertEqual(lead["preserve_case_ids"], guards)
                    self.assertEqual(h["widen"], widen)
                    self.assertEqual(lead.get("incomplete_static_resolution", False), widen)
                    self.assertEqual((served, used), (set(spans), 0))

    def test_annotated_assignment_preserves_module_and_function_lexical_bindings(self):
        import symtable
        import sys
        from harness import engine, guidance

        module_cases = [
            ("note: [clean for clean in candidates]", False),
            ("note: [clean for clean in candidates] = []", False),
            ("clean: int", True),  # Preserve the prior conservative ambiguity.
            ("clean: int = None", True),
        ]
        if sys.version_info < (3, 14):
            module_cases += [
                ("note: [(clean := x) for x in candidates]", True),
                ("note: (clean := None)", True),
            ]
        for stmt, ambiguous in module_cases:
            with self.subTest(module=stmt):
                source = "def clean(xs): return xs\n" + stmt + "\n"
                symtable.symtable(source, MAIN, "exec")
                snap, c = setup({MAIN: source})
                h = loc.localize(snap, c, fail())
                spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                _, _, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                if ambiguous:
                    self.assertIsNone(h)
                    self.assertIsNone(lead)
                else:
                    self.assertIsNotNone(h)
                    self.assertIsNotNone(lead)
                    self.assertEqual(keys(h), [(MAIN, "clean")])
                    self.assertEqual(keys(lead), [(MAIN, "clean")])
                    self.assertFalse(h["widen"])
                self.assertEqual(used, 0)

        if sys.version_info < (3, 14):
            # Although a function-local annotation is not evaluated, the old
            # compiler can mark a walrus name local. Never invent an external
            # helper merely because that assignment would not run.
            for annotation in ("(fold := xs)", "[(fold := item) for item in xs]",
                               "lambda f=(fold := xs): f"):
                for prefix in ("    [fold for fold in xs]\n", ""):
                    with self.subTest(local=annotation, prefix=prefix):
                        src = ("from .text import fold\ndef clean(xs):\n" + prefix
                               + "    box: " + annotation + "\n    return fold(xs)\n")
                        sym = symtable.symtable(src, MAIN, "exec").get_children()[0].lookup("fold")
                        self.assertTrue(sym.is_local() and sym.is_assigned())
                        snap, c = setup({MAIN: src, TEXT: "def fold(x): return x\n"},
                                        preserves=[(TEXT, "fold")])
                        h = loc.localize(snap, c, fail())
                        self.assertEqual(keys(h), [(MAIN, "clean")])
                        self.assertTrue(h["widen"])
                        self.assertEqual(h["preserve_case_ids"], [])

    def test_captured_package_initializer_conflicts_block_only_ambiguous_dotted_from_leads(self):
        from harness import engine, guidance

        for folder, origin in (("pkg", "pkg"), ("src/pkg", "pkg"), ("pkg/sub", "pkg.sub")):
            api, helper, init = (folder + "/" + filename for filename in ("api.py", "helper.py", "__init__.py"))
            for import_ in ("from " + origin + " import helper as h", "from . import helper as h"):
                cases = (
                    ("helper = None\n", False),
                    ("def helper(x): return x\n", False),
                    ("from elsewhere import value as helper\n", False),
                    ("if condition:\n    helper = None\n", False),
                    ("helper: int\n", False),
                    ("helper = 1\nhelper = 2\n", False),
                    ("[(helper := x) for x in ()]\n", False),
                    ("from somewhere import *\n", False),
                    ("if condition:\n    from somewhere import *\n", False),
                    ("class Other:\n    global helper\n    helper = None\n", False),
                    ("@decorator\ndef unrelated(): pass\n", False),
                    ("def __getattr__(name): return None\n", False),
                    ("__path__ = []\n", False),
                    ("globals()['helper'] = None\n", False),
                    ("def broken(:\n", False),
                    (b"\xff", False),
                    (b"#" + b"x" * 32768, False),
                    ("", True),
                    ("\ufeff# inert\n", True),
                    ('"""package"""\npass\nVERSION = 1\n', True),
                    ("[helper for helper in ()]\n", True),
                    ("def unrelated(): return unknown()\n", True),
                    ("import " + origin + ".helper as helper\n", True),
                )
                for initializer, resolves in cases:
                    with self.subTest(folder=folder, import_=import_, initializer=repr(initializer)[:80]):
                        snap, c = setup({api: import_ + "\ndef clean(x): return h.fold(x)\n",
                                         helper: "def fold(x): return x\n", init: initializer},
                                        entry=api, editable=(api,), preserves=[(helper, "fold")])
                        before = snap.digest
                        hint = loc.localize(snap, c, fail())
                        want = [(api, "clean")] + ([(helper, "fold")] if resolves else [])
                        self.assertEqual(keys(hint), want)
                        self.assertEqual(hint["widen"], not resolves)
                        self.assertEqual(hint["preserve_case_ids"], ["guard0"] if resolves else [])
                        self.assertEqual([r["writable"] for r in hint["locations"]], [True, False] if resolves else [True])
                        spans = engine._spans(snap, c.edit_paths, 0, api)
                        _, served, spent, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                        self.assertEqual(keys(lead), want)
                        self.assertEqual(lead.get("incomplete_static_resolution", False), not resolves)
                        self.assertEqual(lead["preserve_case_ids"], ["guard0"] if resolves else [])
                        self.assertEqual((served, spent, snap.digest), (set(spans), 0, before))

    def test_initializer_check_preserves_direct_module_or_true_initializer_callable(self):
        init = "pkg/__init__.py"
        helper = "pkg/helper.py"
        for prefix, call in (
            ("import pkg.helper as h", "h.fold(x)"),
            ("import pkg.helper", "pkg.helper.fold(x)"),
            ("from pkg.helper import fold as f", "f(x)"),
            ("from .helper import fold", "fold(x)"),
        ):
            for initializer in ("helper = None\n", b"\xff"):
                with self.subTest(prefix=prefix, initializer=initializer):
                    src = {MAIN: prefix + "\ndef clean(x): return " + call + "\n",
                           helper: "def fold(x): return x\n", init: initializer}
                    snap, c = setup(src, preserves=[(helper, "fold")])
                    with patch.object(loc, "_parse", wraps=loc._parse) as scan:
                        h = loc.localize(snap, c, fail())
                    self.assertEqual(keys(h), [(MAIN, "clean"), (helper, "fold")])
                    self.assertEqual(h["preserve_case_ids"], ["guard0"])
                    self.assertFalse(h["widen"])
                    self.assertEqual([r.args[0] for r in scan.call_args_list],
                                     [snap.files[MAIN].data, snap.files[helper].data])

        for prefix in ("from pkg import helper as h", "from . import helper as h"):
            with self.subTest(direct_initializer_callable=prefix):
                src = {MAIN: prefix + "\ndef clean(x): return h(x)\n",
                       helper: "def fold(x): return x\n",
                       init: "def helper(x): return x\n"}
                snap, c = setup(src, preserves=[(helper, "fold"), (init, "helper")])
                with patch.object(loc, "_parse", wraps=loc._parse) as scan:
                    h = loc.localize(snap, c, fail())
                self.assertEqual(keys(h), [(MAIN, "clean"), (init, "helper")])
                self.assertEqual(h["preserve_case_ids"], ["guard1"])
                self.assertFalse(h["widen"])
                self.assertEqual([r.args[0] for r in scan.call_args_list],
                                 [snap.files[MAIN].data, snap.files[init].data])

        # A genuine direct call retains its lead even when another call to that
        # same symbol has an ambiguous package attribute.
        for expression in ("direct(x) + h.fold(x)", "h.fold(x) + direct(x)"):
            src = {MAIN: "from pkg import helper as h\nfrom pkg.helper import fold as direct\n"
                   "def clean(x): return " + expression + "\n",
                   helper: "def fold(x): return x\n", init: "helper = None\n"}
            snap, c = setup(src, preserves=[(helper, "fold")])
            h = loc.localize(snap, c, fail())
            self.assertEqual(keys(h), [(MAIN, "clean"), (helper, "fold")])
            self.assertEqual(h["preserve_case_ids"], ["guard0"])
            self.assertTrue(h["widen"])

    def test_captured_hidden_ambiguous_or_absent_parent_initializers_do_not_expand_scope(self):
        helper, init = "pkg/helper.py", "pkg/__init__.py"
        src = {MAIN: "from pkg import helper as h\ndef clean(x): return h.fold(x)\n",
               helper: "def fold(x): return x\n", init: "helper = 'unseen content'\n"}
        snap, c = setup(src, preserves=[(helper, "fold")])
        restricted = Contract.from_request(c.intent, read_paths=[MAIN, helper], edit_paths=[MAIN]).revise(cases=c.cases)
        for scope, visible in ((c, [MAIN, helper]), (restricted, [MAIN, helper, init])):
            with self.subTest(visible=visible, scope=scope.read_paths):
                with patch.object(loc, "_parse", wraps=loc._parse) as scan:
                    h = loc.localize(snap, scope, fail(), visible_paths=visible)
                self.assertEqual([r.args[0] for r in scan.call_args_list], [snap.files[MAIN].data])
                self.assertEqual(keys(h), [(MAIN, "clean")])
                self.assertTrue(h["widen"])
                self.assertEqual(h["preserve_case_ids"], [])
                self.assertNotIn(init, json.dumps(h))
                self.assertNotIn("unseen content", json.dumps(h))

        # A not-captured initializer is different from a captured hidden one.
        absent = ws.Snapshot({p: e for p, e in snap.files.items() if p != init}, snap.editable)
        for scope in (c, restricted):
            h = loc.localize(absent, scope, fail())
            self.assertEqual(keys(h), [(MAIN, "clean"), (helper, "fold")])
            self.assertFalse(h["widen"])
        for extra in ("pkg.py", "pkg/helper/__init__.py"):
            conflict, contract = setup({**src, init: "", extra: "def fold(x): return x\n"})
            with patch.object(loc, "_parse", wraps=loc._parse) as scan:
                h = loc.localize(conflict, contract, fail())
            self.assertEqual(keys(h), [(MAIN, "clean")])
            self.assertTrue(h["widen"])
            self.assertEqual(scan.call_count, 1)

        # When the selected sibling itself is a package, inspect its *parent*.
        sub = "pkg/helper/__init__.py"
        for initializer, resolves in (("helper = None\n", False), ("", True)):
            snap, c = setup({MAIN: src[MAIN], sub: src[helper], init: initializer})
            h = loc.localize(snap, c, fail())
            self.assertEqual(keys(h), [(MAIN, "clean")] + ([(sub, "fold")] if resolves else []))
            self.assertEqual(h["widen"], not resolves)

    def test_initializer_resolution_uses_one_shared_parse_cache_and_path_byte_caps(self):
        init, helper, other = "pkg/__init__.py", "pkg/helper.py", "pkg/other.py"

        # An initializer already parsed for a direct callable is reused for the
        # dotted lead. Repeated calls must not add another parse or lead.
        src = {MAIN: "from pkg import factory, helper as h\n"
                     "def clean(x): return factory(x) + h.fold(x) + h.fold(x)\n",
               init: "def factory(x): return x\n",
               helper: "def fold(x): return x\n"}
        snap, c = setup(src, preserves=[(init, "factory"), (helper, "fold")])
        with patch.object(loc, "_parse", wraps=loc._parse) as scan:
            h = loc.localize(snap, c, fail())
        self.assertEqual(keys(h), [(MAIN, "clean"), (init, "factory"), (helper, "fold")])
        self.assertEqual(h["preserve_case_ids"], ["guard0", "guard1"])
        self.assertFalse(h["widen"])
        self.assertEqual([r.args[0] for r in scan.call_args_list], [snap.files[p].data for p in (MAIN, init, helper)])

        # Inspection consumes the existing third path allowance, rather than
        # granting a fourth parse or guessing the uninspected sibling.
        src = {MAIN: "from pkg.other import step\nfrom pkg import helper as h\n"
                     "def clean(x): return step(x) + h.fold(x) + h.fold(x)\n",
               other: "def step(x): return x\n", init: "", helper: "def fold(x): return x\n"}
        snap, c = setup(src, preserves=[(other, "step"), (helper, "fold")])
        with patch.object(loc, "_parse", wraps=loc._parse) as scan:
            h = loc.localize(snap, c, fail())
        self.assertEqual(keys(h), [(MAIN, "clean"), (other, "step")])
        self.assertEqual(h["preserve_case_ids"], ["guard0"])
        self.assertTrue(h["widen"])
        self.assertEqual([r.args[0] for r in scan.call_args_list], [snap.files[p].data for p in (MAIN, other, init)])

        # A previously reached direct symbol does not make a later ambiguous
        # alias certain when the initializer's inspection budget is exhausted.
        src = {MAIN: "from pkg.helper import fold as direct\nfrom pkg.other import step\n"
                     "from pkg import helper as h\ndef clean(x): return direct(x) + step(x) + h.fold(x)\n",
               helper: "def fold(x): return x\n", other: "def step(x): return x\n",
               init: "helper = None\n"}
        snap, c = setup(src, preserves=[(helper, "fold"), (other, "step")])
        with patch.object(loc, "_parse", wraps=loc._parse) as scan:
            h = loc.localize(snap, c, fail())
        self.assertEqual(keys(h), [(MAIN, "clean"), (helper, "fold"), (other, "step")])
        self.assertEqual(h["preserve_case_ids"], ["guard0", "guard1"])
        self.assertTrue(h["widen"])
        self.assertEqual([r.args[0] for r in scan.call_args_list], [snap.files[p].data for p in (MAIN, helper, other)])

        def padded(source, size):
            return source + b"#" + b"x" * (size - len(source) - 1)
        for over in (0, 1):
            src = {MAIN: padded(b"from pkg import helper as h\ndef clean(x): return h.fold(x)\n", 22000),
                   init: padded(b"pass\n", 22000),
                   helper: padded(b"def fold(x): return x\n", loc._MAX_TOTAL - 44000 + over)}
            snap, c = setup(src, preserves=[(helper, "fold")])
            with patch.object(loc, "_parse", wraps=loc._parse) as scan:
                h = loc.localize(snap, c, fail())
            self.assertEqual(keys(h), [(MAIN, "clean")] + ([] if over else [(helper, "fold")]))
            self.assertEqual(h["preserve_case_ids"], [] if over else ["guard0"])
            self.assertEqual(h["widen"], bool(over))
            expected = (MAIN, init) if over else (MAIN, init, helper)
            self.assertEqual([r.args[0] for r in scan.call_args_list], [src[p] for p in expected])
            self.assertLessEqual(sum(len(r.args[0]) for r in scan.call_args_list), loc._MAX_TOTAL)

    def test_captured_context_invalid_initializer_withholds_dotted_lead(self):
        from harness import engine, guidance

        # ast.parse alone permits these context-invalid shapes. No subject
        # compiler or behavior execution is needed to withhold the advisory.
        bad = (
            "return None\n",
            "break\n",
            "continue\n",
            "nonlocal helper\n",
            "pass\nfrom __future__ import annotations\n",
            "from __future__ import no_such_feature\n",
            "if flag:\n    from __future__ import annotations\n",
            "def unrelated():\n    from __future__ import annotations\n",
            "def unrelated(x, x): pass\n",
            "def unrelated(x, /, x): pass\n",
            "def unrelated(*x, x=1): pass\n",
            "def unrelated(x, **x): pass\n",
            "def unrelated(): nonlocal another\n",
            "def unrelated(): break\n",
            "yield 1\n",
            "yield from ()\n",
            "await another\n",
            "value = (item for item in (await another))\n",
            "def unrelated(): return [(yield item) for item in ()]\n",
            "async for x in (): pass\n",
            "async with other: pass\n",
            "for item in ():\n    pass\nelse:\n    break\n",
            "for item in ():\n    def unrelated(): continue\n",
            "def unrelated(): return another(x=1, x=2)\n",
            "from .. import unrelated\n",
        )
        for folder in ("pkg", "src/pkg"):
            api, helper, init = [folder + "/" + n for n in ("api.py", "helper.py", "__init__.py")]
            for initializer in bad:
                with self.subTest(folder=folder, initializer=initializer):
                    src = {api: "from pkg import helper as h\ndef clean(x): return h.fold(x)\n",
                           helper: "def fold(x): return x\n", init: initializer}
                    snap, c = setup(src, entry=api, editable=(api,), preserves=[(helper, "fold")])
                    # Establish this is an accepted bounded AST, not an
                    # ordinary tokenization/parse rejection.
                    self.assertIsNotNone(loc._parse(snap.files[init].data))
                    with patch.object(loc, "_parse", wraps=loc._parse) as scan:
                        h = loc.localize(snap, c, fail())
                    self.assertEqual(keys(h), [(api, "clean")])
                    self.assertTrue(h["widen"])
                    self.assertEqual(h["preserve_case_ids"], [])
                    self.assertEqual([r.args[0] for r in scan.call_args_list],
                                     [snap.files[p].data for p in (api, init)])
                    spans = engine._spans(snap, c.edit_paths, 0, api)
                    _, _, used, lead = guidance.guided(snap, c, fail(), spans, set(spans))
                    self.assertEqual(keys(lead), [(api, "clean")])
                    self.assertTrue(lead["incomplete_static_resolution"])
                    self.assertEqual(lead["preserve_case_ids"], [])
                    self.assertEqual(used, 0)

    def test_initializer_context_check_keeps_valid_uncommon_nested_scopes(self):
        helper, init = "pkg/helper.py", "pkg/__init__.py"
        # These are valid distinctive context shapes; their unrelated bodies
        # must not become call leads or cause blanket compiler-grammar refusal.
        good = (
            '"""docstring"""\nfrom __future__ import annotations\nfrom __future__ import division\npass\n',
            "from . import unrelated\n",
            "for item in ():\n    break\n",
            "while False:\n    continue\n",
            "for item in ():\n    for other in ():\n        pass\n    else:\n        break\n",
            "def unrelated(x, /, y=0, *args, z=1, **kwargs):\n    return unknown(x)\n",
            "def unrelated(xs):\n    for x in xs:\n        if x: break\n        continue\n    else:\n        return None\n    return x\n",
            "def unrelated():\n    x = 1\n    def nested():\n        nonlocal x\n        return x\n    return nested()\n",
            "def unrelated():\n    x = 1\n    class Nested:\n        nonlocal x\n        x = 2\n    return x\n",
            "def unrelated(): yield from ()\n",
            "async def unrelated(): return await fetch()\n",
            "async def unrelated(xs): return [await fetch(x) for x in xs]\n",
            "def unrelated(xs): return (await fetch(x) for x in xs)\n",
            "def unrelated(xs): return [x for x in (yield xs)]\n",
            "def unrelated(): return lambda: (yield 1)\n",
            "def unrelated(a,b): return unknown(**a, **b)\n",
        )
        for initializer in good:
            with self.subTest(initializer=initializer):
                snap, c = setup({MAIN: "from pkg import helper as h\ndef clean(x): return h.fold(x)\n",
                                 helper: "def fold(x): return x\n", init: initializer},
                                preserves=[(helper, "fold")])
                h = loc.localize(snap, c, fail())
                self.assertEqual(keys(h), [(MAIN, "clean"), (helper, "fold")])
                self.assertEqual(h["preserve_case_ids"], ["guard0"])
                self.assertFalse(h["widen"])

        # A nested package's parent depth can make a relative level legitimate.
        api, helper, init = "pkg/sub/api.py", "pkg/sub/helper.py", "pkg/sub/__init__.py"
        snap, c = setup({api: "from . import helper as h\ndef clean(x): return h.fold(x)\n",
                         helper: "def fold(x): return x\n", init: "from .. import unrelated\n"},
                        entry=api, editable=(api,))
        h = loc.localize(snap, c, fail())
        self.assertEqual(keys(h), [(api, "clean"), (helper, "fold")])
        self.assertFalse(h["widen"])

    def test_initializer_context_validation_is_lazy_cached_and_not_direct_import_policy(self):
        self.assertTrue(hasattr(loc, "_initializer_context_ok"), "no cached initializer context check")
        helper, init = "pkg/helper.py", "pkg/__init__.py"
        src = {MAIN: "from pkg import helper as h\nfrom . import helper as other\n"
                     "def clean(x): return h.fold(x) + other.fold(x) + h.fold(x)\n",
               helper: "def fold(x): return x\n", init: ""}
        snap, c = setup(src, preserves=[(helper, "fold")])
        with (patch.object(loc, "_parse", wraps=loc._parse) as parsed,
              patch.object(loc, "_initializer_context_ok", wraps=loc._initializer_context_ok) as checked):
            hint = loc.localize(snap, c, fail())
        self.assertEqual(keys(hint), [(MAIN, "clean"), (helper, "fold")])
        self.assertEqual(hint["preserve_case_ids"], ["guard0"])
        self.assertFalse(hint["widen"])
        self.assertEqual(parsed.call_count, 3)
        self.assertEqual(checked.call_count, 1)

        src[init] = "return None\n"
        snap, c = setup(src)
        with (patch.object(loc, "_parse", wraps=loc._parse) as parsed,
              patch.object(loc, "_initializer_context_ok", wraps=loc._initializer_context_ok) as checked):
            hint = loc.localize(snap, c, fail(), visible_paths=[MAIN, helper])
        self.assertEqual(keys(hint), [(MAIN, "clean")])
        self.assertTrue(hint["widen"])
        self.assertEqual(parsed.call_count, 1)
        self.assertEqual(checked.call_count, 0)

        # This check is not a broader admission policy for direct imports.
        for prefix, expression, selected in (
            ("from pkg.helper import fold", "fold(x)", (helper, "fold")),
            ("from pkg import actual", "actual(x)", (init, "actual")),
        ):
            src = {MAIN: prefix + "\ndef clean(x): return " + expression + "\n",
                   helper: "def fold(x): return x\n",
                   init: "def actual(x): return x\nreturn None\n"}
            snap, c = setup(src, preserves=[selected])
            with (patch.object(loc, "_parse", wraps=loc._parse) as parsed,
                  patch.object(loc, "_initializer_context_ok", wraps=loc._initializer_context_ok) as checked):
                hint = loc.localize(snap, c, fail())
            self.assertEqual(keys(hint), [(MAIN, "clean"), selected])
            self.assertEqual(hint["preserve_case_ids"], ["guard0"])
            self.assertFalse(hint["widen"])
            self.assertEqual(checked.call_count, 0)
            self.assertEqual(parsed.call_count, 2)


class AdvisoryOwnerRegionTests(TestCase):
    @staticmethod
    def grant(snap, path, start, stop, operation="replace", *, digest=None, mode=None):
        from harness.contract import EditRegion
        entry = snap.files[path]
        return EditRegion(path, start, stop, entry.digest if digest is None else digest,
                          entry.mode if mode is None else mode, operation, "request")

    @staticmethod
    def scoped(c, *regions):
        return c.revise(scope=replace(c.scope, edit_regions=tuple(regions)))

    def assert_hints(self, snap, legacy, scoped, labels, *, visible=None,
                     shown_paths=None, spare=0, guided_labels=None, opened=0):
        from harness import engine, guidance

        def nonlabels(hint):
            return {**hint, "locations": [{k: v for k, v in row.items() if k != "writable"}
                                          for row in hint["locations"]]}

        before = (snap.digest, legacy.digest, scoped.digest)
        expected = loc.localize(snap, legacy, fail(), visible_paths=visible)
        actual = loc.localize(snap, scoped, fail(), visible_paths=visible)
        self.assertIsNotNone(expected)
        self.assertIsNotNone(actual)
        self.assertEqual(nonlabels(actual), nonlabels(expected))
        self.assertEqual([r["writable"] for r in actual["locations"]], labels)
        spans = engine._spans(snap, scoped.edit_paths, 0, MAIN)
        shown = {i for i, span in spans.items() if shown_paths is None or span.path in shown_paths}
        signal0, served0, used0, hint0 = guidance.guided(snap, legacy, fail(), spans, shown, spare_reads=spare)
        signal, served, used, hint = guidance.guided(snap, scoped, fail(), spans, shown, spare_reads=spare)
        self.assertIsNotNone(hint0)
        self.assertIsNotNone(hint)
        self.assertEqual(nonlabels(hint), nonlabels(hint0))
        self.assertEqual([r["writable"] for r in hint["locations"]],
                         labels if guided_labels is None else guided_labels)
        self.assertEqual((served, used), (served0, used0))
        self.assertEqual(used, opened)
        self.assertEqual(signal, {**fail(), "source_leads": hint})
        self.assertEqual(signal0, {**fail(), "source_leads": hint0})
        self.assertLessEqual(len(json.dumps(hint, ensure_ascii=True, separators=(",", ":")).encode()), 2048)
        self.assertEqual((snap.digest, legacy.digest, scoped.digest), before)
        return actual

    def test_explicit_grant_labels_complete_physical_extents(self):
        # Whole reported lines include their physical terminators and any BOM.
        # The label says extent is granted, not that every edit operation is legal.
        for eol in (b"\n", b"\r\n", b"\r"):
            for tail in (b"", eol):
                first = b"\xef\xbb\xbfdef clean(x):" + eol + "    return fold('한')".encode() + eol
                raw = first + eol + b"def fold(x):" + eol + b"    return x" + tail
                snap, legacy = setup({MAIN: raw}, preserves=[(MAIN, "fold")])
                stop = len(first)
                cases = [(0, stop, "replace", [True, False]),
                         (stop, len(raw), "replace", [False, True]),
                         (3, stop, "replace", [False, False]),
                         (0, stop-len(eol), "replace", [False, False]),
                         (0, len(raw), "replace", [True, True]),
                         (len(raw), len(raw), "insert", [False, False]),
                         (0, stop, "delete", [True, False])]
                if tail:
                    cases.append((stop, len(raw)-len(tail), "replace", [False, False]))
                for a, z, operation, labels in cases:
                    with self.subTest(eol=eol, tail=bool(tail), start=a, stop=z, operation=operation):
                        c = self.scoped(legacy, self.grant(snap, MAIN, a, z, operation))
                        self.assertEqual(len(ws.enforce_regions(snap, snap, c)), 1)
                        if eol == b"\r":
                            # CR-only tokenizer admission differs between runtimes.
                            # The unchanged path-wide policy decides only this lexical
                            # prerequisite; either outcome has strict assertions.
                            legacy_hint = loc.localize(snap, legacy, fail())
                            if legacy_hint is None:
                                from harness import engine, guidance
                                before = (snap.digest, legacy.digest, c.digest)
                                spans = engine._spans(snap, c.edit_paths, 0, MAIN)
                                shown = set(spans)
                                for policy in (legacy, c):
                                    self.assertIsNone(loc.localize(snap, policy, fail()))
                                    self.assertEqual(guidance.guided(snap, policy, fail(), spans, shown),
                                                     (fail(), shown, 0, None))
                                self.assertEqual((snap.digest, legacy.digest, c.digest), before)
                                continue
                            self.assertEqual(legacy_hint, {
                                "basis": "static leads, not an execution trace",
                                "locations": [
                                    {"path": MAIN, "symbol": "clean", "start": 1, "end": 2,
                                     "basis": "authorized case target", "writable": True},
                                    {"path": MAIN, "symbol": "fold", "start": 4, "end": 5,
                                     "basis": "possible local call", "writable": True},
                                ],
                                "preserve_case_ids": ["guard0"], "widen": False,
                            })
                        h = self.assert_hints(snap, legacy, c, labels)
                        self.assertEqual(keys(h), [(MAIN, "clean"), (MAIN, "fold")])
                        self.assertEqual(h["preserve_case_ids"], ["guard0"])

    def test_explicit_grant_rejects_unproven_boundaries_and_pins(self):
        prefix = "# 한\r\n".encode()
        raw = prefix + "def clean(x):\r\n    return fold('한')\r\n\r\ndef fold(x): return x\r\n".encode()
        snap, legacy = setup({MAIN: raw}, preserves=[(MAIN, "fold")])
        # These invalid starting offsets precede both definitions, with stop at
        # EOF: containment alone would falsely label both complete lines writable.
        invalid = (self.grant(snap, MAIN, prefix.index("한".encode())+1, len(raw)),
                   self.grant(snap, MAIN, prefix.index(b"\r\n")+1, len(raw)),
                   self.grant(snap, MAIN, raw.index("한".encode(), len(prefix))+1, len(raw)),
                   self.grant(snap, MAIN, 0, raw.index(b"\r\n", len(prefix))+1),
                   self.grant(snap, MAIN, 0, len(raw)+1),
                   self.grant(snap, MAIN, 0, len(raw), digest="0"*64),
                   self.grant(snap, MAIN, 0, len(raw), mode=0o600))
        for region in invalid:
            with self.subTest(region=region):
                c = self.scoped(legacy, region)
                with self.assertRaises(ws.ScopeDenied):
                    ws.enforce_regions(snap, snap, c)
                self.assert_hints(snap, legacy, c, [False, False])

    def test_explicit_grant_proof_is_local_to_the_reported_current_file(self):
        hidden = "pkg/other.py"
        src = {MAIN: b"from .text import fold\ndef clean(x): return fold(x)\n",
               TEXT: b"def fold(x): return x\n", hidden: b"def hidden(x): return x + 1\n"}
        base, legacy = setup(src, editable=tuple(src), preserves=[(TEXT, "fold")])
        c = self.scoped(legacy, *(self.grant(base, p, 0, len(raw)) for p, raw in src.items()))
        # A legitimate edit of another region does not stale the unaffected file's
        # exact pin. Without the original, the changed file itself stays unproven.
        for path, changed, labels in ((hidden, src[hidden].replace(b"+ 1", b"+ 2"), [True, True]),
                                      (TEXT, src[TEXT].replace(b"return x", b"return x + 1"), [True, False]),
                                      (MAIN, src[MAIN].replace(b"fold(x)", b"fold(x) "), [False, True])):
            with self.subTest(changed=path):
                current = ws.Snapshot({**base.files, path: ws.FileEntry(changed, 0o644)}, base.editable)
                self.assertEqual(len(ws.enforce_regions(base, current, c)), 3)
                with self.assertRaises(ws.ScopeDenied):
                    ws.enforce_regions(current, current, c)
                with patch.object(loc, "_parse", wraps=loc._parse) as scan:
                    h = loc.localize(current, c, fail(), visible_paths=(MAIN, TEXT))
                self.assertEqual([call.args[0] for call in scan.call_args_list],
                                 [current.files[MAIN].data, current.files[TEXT].data])
                self.assertEqual([r["writable"] for r in h["locations"]], labels)
                self.assert_hints(current, legacy, c, labels, visible=(MAIN, TEXT), shown_paths=(MAIN, TEXT))

    def test_partial_advisory_false_preserves_real_operations_and_read_budget(self):
        src = {MAIN: b"from .text import fold\ndef clean(x): return fold(x)\n",
               TEXT: b"def fold(x): return x\n"}
        base, legacy = setup(src, preserves=[(TEXT, "fold")])
        raw = src[MAIN]
        start = raw.index(b"fold(x)") + len(b"fold(")
        for operation, stop, replacement in (("replace", start+1, b"y"),
                                             ("insert", start, b" "), ("delete", start+1, b"")):
            with self.subTest(operation=operation):
                c = self.scoped(legacy, self.grant(base, MAIN, start, stop, operation))
                changed = raw[:start] + replacement + raw[stop:]
                good = ws.Snapshot({**base.files, MAIN: ws.FileEntry(changed, 0o644)}, base.editable)
                self.assertEqual(len(ws.enforce_regions(base, good, c)), 1)
                protected = ws.Snapshot({**base.files, MAIN: ws.FileEntry(
                    changed.replace(b"def clean", b"def other"), 0o644)}, base.editable)
                with self.assertRaises(ws.ScopeDenied):
                    ws.enforce_regions(base, protected, c)
                self.assert_hints(base, legacy, c, [False, False], shown_paths=(MAIN,),
                                  guided_labels=[False], opened=0)
                self.assert_hints(base, legacy, c, [False, False], shown_paths=(MAIN,),
                                  spare=1, guided_labels=[False, False], opened=1)


class AdvisoryOwnerRegionOptimizationTests(TestCase):
    def test_byte_physical_offsets_match_prior_regex_and_eof(self):
        import random
        import re

        # Normalize the previous helper's explicit EOF case to an end sentinel.
        def reference(raw):
            offsets = [0] + [m.end() for m in re.finditer(b"\\r\\n|\\r|\\n", raw)]
            if offsets[-1] < len(raw):
                offsets.append(len(raw))
            return offsets

        samples = [b"", b"\r", b"\n", b"\r\n", b"\xef\xbb\xbf", b"x\r\n\r\n"]
        for i in range(256):
            byte = bytes((i,))
            samples.extend((byte, b"\r"+byte+b"\n", b"\n"+byte+b"\r", byte+b"\r\n"+byte))
        rng = random.Random(104)
        alphabet = ("x", "한", "é", "🟦", "\ufeff", "\r", "\n", "\r\n", "\v", "\f", "\x85", "")
        for _ in range(256):
            samples.append("".join(rng.choice(alphabet) for _ in range(rng.randrange(51))).encode())
        for raw in samples:
            self.assertEqual(loc._physical_line_offsets(raw), reference(raw), raw[:40])

    def test_local_grant_proof_cache_is_lazy_file_scoped_and_call_local(self):
        hidden = "pkg/unused.py"
        first = b"def clean(x): return a(x)\n"
        raw = first + b"def a(x): return b(x)\ndef b(x): return x\n"
        other = b"def unused(x): return x + 1\n"
        base, legacy = setup({MAIN: raw, hidden: other}, editable=(MAIN, hidden), preserves=[(MAIN, "b")])
        grant = AdvisoryOwnerRegionTests.grant
        scoped = AdvisoryOwnerRegionTests.scoped
        c = scoped(legacy, grant(base, MAIN, 0, len(first)), grant(base, hidden, 0, len(other)))
        original_digest = ws.FileEntry.digest.fget

        def check(snap, policy, expected, digests, tables):
            hashed = []
            def counted(entry):
                hashed.append(entry.data)
                return original_digest(entry)
            with (patch.object(ws.FileEntry, "digest", property(counted)),
                  patch.object(loc, "_physical_line_offsets", wraps=loc._physical_line_offsets) as split):
                hint = loc.localize(snap, policy, fail())
            self.assertIsNotNone(hint)
            self.assertEqual([row["writable"] for row in hint["locations"]], expected)
            self.assertEqual(hashed, digests)
            self.assertEqual([call.args[0] for call in split.call_args_list], tables)
            return hint

        # Path-wide labels never build a proof or byte table. Three scoped
        # locations in one file hash/split once, even with another edited grant.
        check(base, legacy, [True, True, True], [], [])
        check(base, c, [True, False, False], [raw], [raw])
        changed_other = ws.Snapshot({**base.files, hidden: ws.FileEntry(other.replace(b"+ 1", b"+ 2"), 0o644)}, base.editable)
        self.assertEqual(len(ws.enforce_regions(base, changed_other, c)), 2)
        check(changed_other, c, [True, False, False], [raw], [raw])
        changed_raw = raw.replace(b"return a(x)", b"return a(x) ", 1)
        changed_main = ws.Snapshot({**base.files, MAIN: ws.FileEntry(changed_raw, 0o644)}, base.editable)
        self.assertEqual(len(ws.enforce_regions(base, changed_main, c)), 2)
        check(changed_main, c, [False, False, False], [changed_raw], [])
        check(base, c, [True, False, False], [raw], [raw])

        # A reported read-only lead must not acquire a proof table or digest.
        main = b"from .text import fold\ndef clean(x): return fold(x)\n"
        s, legacy = setup({MAIN: main, TEXT: b"def fold(x): return x\n"})
        c = scoped(legacy, grant(s, MAIN, 0, len(main)))
        check(s, c, [True, False], [main], [main])
