"""First-party package fixture only. It is never imported by host Python."""
import os
import unittest
from dataclasses import replace
from pathlib import Path

from harness.contract import Case,Contract,Permission,Source
from harness.workspace import Snapshot,FileEntry
from harness.package_wasi import PythonPackageRunner,validate_package_profile,inspect_package_candidate
from harness.verify import RunUnavailable

ENTRY="src/numcase/api.py";DEP="src/numcase/_rates.py";INIT="src/numcase/__init__.py"
FILES={INIT:b'"""First-party fixture."""\nfrom .api import price\n__all__=["price"]\n',
       DEP:b'import math\ndef rate(x): return math.floor(x)+2\n',
       ENTRY:b'from numcase._rates import rate\ndef price(x):\n if x<0:raise ValueError("negative")\n return rate(x)*2\n'}
def snap(files):
    return Snapshot({n:FileEntry(v,0o644) for n,v in files.items()},frozenset({DEP}))
def makecase(id,x,expected,kind="change"):
    return Case(id,kind,("python",ENTRY,"price"),"owner",stdin='{"args":['+x+'],"kwargs":{}}',
                stdout=expected,stderr="",exit_code=0)
CASES=(makecase("positive","5",'{"return":14}\n'),makecase("negative","-1",'{"raises":"ValueError"}\n',"preserve"))
SPEC=Contract("Change one rate",Permission(tuple(FILES),(DEP,)),(Source("owner","owner","Change one rate"),),CASES)

class PackageStatic(unittest.TestCase):
    def test_scope_modes_limits(self):
        b=snap(FILES)
        validate_package_profile(b,SPEC)
        with self.assertRaises(RunUnavailable):inspect_package_candidate(b,snap({**FILES,INIT:b""}),SPEC)
        with self.assertRaises(RunUnavailable):validate_package_profile(snap({**FILES,DEP:b" "*65537}),SPEC)
        with self.assertRaises(RunUnavailable):validate_package_profile(snap({n:t for n,t in FILES.items() if n!=INIT}),SPEC)
        with self.assertRaises(RunUnavailable):validate_package_profile(b,replace(SPEC,scope=Permission(tuple(FILES),(INIT,))))
        for rows in [(CASES[0],),(CASES[0],replace(CASES[1],required=False)),
                     (replace(CASES[0],exit_code=None),CASES[1]),
                     tuple(replace(CASES[1],id=f"p{i}") for i in range(8))+(CASES[0],)]:
            with self.assertRaises(RunUnavailable):validate_package_profile(b,replace(SPEC,cases=rows))
        from harness._package_protocol import layout
        for paths in [("a.py","b.py"),("x/__init__.py","y/api.py"),("x/__init__.py","x/../bad.py"),
                      ("x/__init__.py","x/m.so"),("json/__init__.py","json/a.py")]:
            with self.subTest(paths=paths),self.assertRaises(ValueError):layout(paths)

@unittest.skipUnless(os.getenv("HARNESS_WASI_TEST_DIR"),"explicit pinned local WASI artifacts required")
class PackageLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=PythonPackageRunner(os.environ["HARNESS_WASI_TEST_DIR"],SPEC).__enter__()
        cls.tmp=Path(cls.r._tmp.name)
    @classmethod
    def tearDownClass(cls):
        cls.r.finish()
        if cls.tmp.exists():raise AssertionError("scratch not removed")
    def take(self,files=FILES,case=CASES[0]):
        return self.r.run(snap(files),case,self.r.environment).stdout
    def test_true_import_from_existing_package_and_dependency_changes(self):
        self.assertEqual(self.take(),CASES[0].stdout.encode())
        self.assertEqual(self.take(case=CASES[1]),CASES[1].stdout.encode())
        self.assertEqual(self.take({**FILES,DEP:b'def rate(x):return x+3\n'}),b'{"return":16}\n')
        self.assertEqual(self.take(),CASES[0].stdout.encode())
    def test_snapshot_byte_boundary_distinct_from_model_context(self):
        remain=65536-sum(map(len,FILES.values()))
        files={**FILES,DEP:FILES[DEP]+b"#"+b"x"*(remain-2)+b"\n"}
        self.assertEqual(sum(map(len,files.values())),65536)
        self.assertEqual(self.take(files),b'{"return":14}\n')
        with self.assertRaisesRegex(RunUnavailable,"64 KiB"):
            self.take({**files,DEP:files[DEP]+b"\n"})
    def test_unqualified_graph_and_inits_refused(self):
        for changed in [
            {DEP:b'from .api import price\ndef rate(x):return price(x)\n'},  # cycle
            {DEP:b'from .not_captured import score\ndef rate(x):return score(x)\n'},
            {DEP:b'from ..outside import value\ndef rate(x):return value\n'},
            {INIT:b'print("non-inert")\n'},
            {DEP:b'import pathlib\ndef rate(x):return x\n'},  # not qualified stdlib
            {DEP:b'def rate(x):\n from math import floor\n return floor(x)\n'},
            {DEP:b'def rate(x): return open("fixture.txt")\n'},
            {DEP:b'def rate(x): return rate(x)\n'},  # recursion is not a supported user error
            {DEP:b'def rate(x):\n while True: pass\n'},
            {DEP:b'def rate(x): return "x"*8000\n'},
            {DEP:b'def rate(x): raise MemoryError()\n'},
            {DEP:b"def syntax_bad(:\n"},
        ]:
            with self.subTest(change=changed),self.assertRaises(RunUnavailable):
                self.take({**FILES,**changed})
        self.assertEqual(self.take(),b'{"return":14}\n')
    def test_cold_state_and_fresh_authorized_requests_only(self):
        files={**FILES,DEP:b'state=[]\ndef rate(x):\n state.append(x)\n return len(state)\n'}
        self.assertEqual([self.take(files),self.take(files)],[b'{"return":2}\n']*2)
        for fresh,env in ((False,self.r.environment),(True,"other")):
            with self.assertRaises(RunUnavailable):self.r.run(snap(FILES),CASES[0],env,fresh=fresh)
        with self.assertRaises(RunUnavailable):self.take(case=replace(CASES[0],stdin='{"args":[0],"kwargs":{}}'))
        with self.assertRaises(RunUnavailable):self.take(case=replace(CASES[0],argv=("python",DEP,"rate")))
