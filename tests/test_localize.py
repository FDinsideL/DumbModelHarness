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
