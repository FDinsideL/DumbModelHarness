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
