"""Capability checks use only authored fixtures. No network, downloaded tests or model code."""
import os
from dataclasses import replace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from harness.contract import Case, Contract, EditRegion, Permission, Source
from harness.execution import validate_profile
from harness.function_wasi import validate_function_profile
from harness.python_wasi import PythonWasiRunner
from harness.verify import RunUnavailable, verify
from harness.workspace import FileEntry, ScopeDenied, Snapshot

NAME="rows.py"
def snap(code):
    return Snapshot({NAME:FileEntry(code.encode(),0o644)},frozenset({NAME}))
def case(args=(),stdin=""):
    return SimpleNamespace(argv=("python",NAME,*args),stdin=stdin)

class WasiPreflight(unittest.TestCase):
    def test_direct_profile_requires_exact_owner_read_and_edit_scope(self):
        b=snap("# inert source\n")
        intent="Change only the selected script behavior."
        c=Contract(intent,Permission((NAME,),(NAME,)),(Source("owner","owner",intent),),(
            Case("change","change",("python",NAME),"owner",stdin="change",stdout="new\n",exit_code=0),
            Case("keep","preserve",("python",NAME),"owner",stdin="keep",stdout="same\n",exit_code=0)))
        self.assertIsNone(validate_profile(b,c))
        change,keep=c.cases
        for cases,reason in (((change,),"2..8 cases"),
                             ((change,replace(keep,required=False)),"both change and preservation"),
                             ((replace(change,exit_code=None),keep),"explicit exit code"),
                             ((replace(change,stdout=None),keep),"expected stream"),
                             ((change,replace(keep,exit_code=256)),"ordinary status")):
            with self.subTest(cases=cases),self.assertRaisesRegex(ValueError,reason):
                validate_profile(b,replace(c,cases=cases))
        # All these contracts permit evidence for the captured script, but
        # disagree with its actual read/edit snapshot in different ways.
        for scope in (Permission((NAME,"other.py"),(NAME,)),
                      Permission((NAME,),()),
                      Permission((NAME,"other.py"),("other.py",)),
                      Permission((NAME,"other.py"),(NAME,"other.py"))):
            with self.subTest(scope=scope),self.assertRaisesRegex(ValueError,"captured scope must match owner"):
                validate_profile(b,replace(c,scope=scope))
        for invalid in (Snapshot(b.files,frozenset()),
                        Snapshot({**b.files,"other.py":FileEntry(b"# untouched",0o600)},b.editable)):
            with self.subTest(captured=tuple(invalid.files)),self.assertRaisesRegex(ValueError,"exactly one editable captured"):
                validate_profile(invalid,c)
        # Explicit owner intervals still check the original pin and exact
        # snapshot scope before any other profile checks.
        region=EditRegion(NAME,0,1,b.files[NAME].digest,b.files[NAME].mode,"replace","owner")
        scoped=replace(c,scope=Permission((NAME,),(NAME,),(region,)))
        self.assertIsNone(validate_profile(b,scoped))
        with self.assertRaisesRegex(ScopeDenied,"owner_region_stale_original_pin"):
            validate_profile(snap("# changed inert source\n"),scoped)
        scoped_extra=replace(scoped,scope=Permission((NAME,"other.py"),(NAME,),(region,)))
        with self.assertRaisesRegex(ScopeDenied,"owner_region_snapshot_scope_or_mode_changed"):
            validate_profile(b,scoped_extra)
        self.assertEqual(b.files[NAME].data,b"# inert source\n")

    def test_function_profile_keeps_its_own_scope_diagnostics(self):
        path="pkg/rows.py"
        b=Snapshot({path:FileEntry(b"def label(x): return x\n",0o644)},frozenset({path}))
        intent="Change one public function result."
        c=Contract(intent,Permission((path,),(path,)),(Source("owner","owner",intent),),(
            Case("change","change",("python",path,"label"),"owner",stdin='{"args":[1],"kwargs":{}}',
                 stdout='{"return":2}\n',exit_code=0,compare="ordered_json"),
            Case("keep","preserve",("python",path,"label"),"owner",stdin='{"args":[3],"kwargs":{}}',
                 stdout='{"return":3}\n',exit_code=0,compare="ordered_json")))
        self.assertIsNone(validate_profile(b,c,functions=True))
        self.assertIsNone(validate_function_profile(b,c))
        with self.assertRaisesRegex(ValueError,"ASCII .py script at project root"):
            validate_profile(b,c)
        for scope in (Permission((path,"other.py"),(path,)),Permission((path,),())):
            bad=replace(c,scope=scope)
            for check in (lambda:validate_profile(b,bad,functions=True),lambda:validate_function_profile(b,bad)):
                with self.subTest(scope=scope),self.assertRaisesRegex(RunUnavailable,"function profile requires exactly one selected editable Python module"):
                    check()
        invalid=replace(c,cases=(replace(c.cases[0],argv=("python",path,"_private")),c.cases[1]))
        with self.assertRaisesRegex(RunUnavailable,"owner-listed public symbol"):
            validate_profile(b,invalid,functions=True)

    def test_no_implicit_runtime_and_no_fallback(self):
        for d in ["relative",None]:
            with self.assertRaises(RunUnavailable):
                with PythonWasiRunner(d):
                    self.fail("no fallback")
    def test_absent_artifact_and_private_stage_cleanup(self):
        with tempfile.TemporaryDirectory() as t:
            r=PythonWasiRunner(t)
            with self.assertRaises(RunUnavailable):
                with r: self.fail("missing pin cannot run")
            self.assertIsNone(r._tmp)
    def test_wrong_size_refused(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t)/"wasmtime-51.0.0-py3-none-manylinux1_x86_64.whl").write_bytes(b"not an archive")
            with self.assertRaisesRegex(RunUnavailable,"wrong size|unavailable"):
                with PythonWasiRunner(t): self.fail("wrong bytes cannot run")

@unittest.skipUnless(os.environ.get("HARNESS_WASI_TEST_DIR"),"opt in with absolute path to the two pinned local archives")
class WasiLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=PythonWasiRunner(os.environ["HARNESS_WASI_TEST_DIR"]).__enter__()
        cls.private=Path(cls.r._tmp.name)
    @classmethod
    def tearDownClass(cls):
        cls.r.finish()
        if cls.private.exists(): raise AssertionError("staged source/runtime was not removed")
    def take(self,src, args=(),stdin=""):
        return self.r.run(snap(src),case(args,stdin),self.r.environment,fresh=True)
    def test_exact_stdin_argv_and_streams_and_normal_cli_exit(self):
        r=self.take("import sys\nsys.stdout.buffer.write(sys.stdin.buffer.read());print(sys.argv[1],file=sys.stderr);sys.exit(2)",
                    ("hello","ignored"),"A\r\n한글\n")
        self.assertEqual((r.exit_code,r.stdout,r.stderr),(2,"A\r\n한글\n".encode(),b"hello\n"))
    def test_recreates_mutable_modules_and_denies_writes(self):
        src="""import sys
assert not hasattr(sys,'previous_case')
sys.previous_case = True
for path in ('/app/rows.py','/app/write','/python/lib/attempt'):
    try:
        open(path,'ab').close()
    except OSError:
        pass
    else:
        raise RuntimeError('wrote into read-only mount')
print('fresh')
"""
        for _ in range(2): self.assertEqual(self.take(src).stdout,b"fresh\n")
    def test_data_modules_not_dynamic_code_compilation(self):
        src="""from math import ceil as _ceil
import bisect,binascii,struct,re
class Sample:
    def _round(self,value): return _ceil(value)
print(binascii.hexlify(struct.pack('>H',259)).decode(),re.compile('a+').fullmatch('aaaa') is not None,Sample()._round(1.1))
"""
        self.assertEqual(self.take(src).stdout,b'0103 True 2\n')
        with self.assertRaisesRegex(RunUnavailable,"dynamic loading"):
            self.take("compile('pass','demo','exec')")
    def test_outside_profile_never_silent(self):
        for src in ("try:\n import fcntl\nexcept ImportError: pass","from .peer import x","import socket",
                    "__import__('math')","from sys import *"):
            with self.subTest(src=src),self.assertRaises(RunUnavailable):
                self.take(src)
    def test_env_fresh_and_scope(self):
        for env,fresh in [("wrong",True),(self.r.environment,False)]:
            with self.assertRaises(RunUnavailable):
                self.r.run(snap("pass"),case(),env,fresh=fresh)
        snap2=Snapshot({"rows.py":FileEntry(b"",0o644),"else.py":FileEntry(b"",0o644)},frozenset({"rows.py"}))
        with self.assertRaises(RunUnavailable):
            self.r.run(snap2,case(),self.r.environment)
    def test_caps_are_not_successful_outputs(self):
        for src,why in (("while True: pass","fuel|trap"),("print('a'*10000)","cap"),
                        ("import sys; print('a'*10000,file=sys.stderr)","cap")):
            with self.subTest(src=src),self.assertRaisesRegex(RunUnavailable,why): self.take(src)
        self.assertEqual(self.take("try: bytearray(150<<20)\nexcept MemoryError: print('bounded')").stdout,b"bounded\n")
        self.assertEqual(self.take("print('recovery')").stdout,b"recovery\n")
    def test_independent_comparator_change_and_regression(self):
        base="import csv,json,sys\nrows=list(csv.DictReader(sys.stdin))\nprint(json.dumps(rows,separators=(',',':')))\n"
        fix=base.replace("print(json", "if len(sys.argv)>1: rows=[{k:r[k] for k in sys.argv[1].split(',')} for r in rows]\nprint(json")
        text='left,right\na,6\n"b,c",7\n'
        intent="Preserve CSV defaults; allow right,left output."
        expected='[{"right":"6","left":"a"},{"right":"7","left":"b,c"}]\n'
        c=Contract(intent,Permission((NAME,),(NAME,)),(Source("owner","owner",intent),),(
            Case("default","preserve",("python",NAME),"owner",stdin=text),
            Case("ordered","change",("python",NAME,"right,left"),"owner",stdin=text,
                 stdout=expected,stderr="",exit_code=0)))
        good=verify(snap(base),snap(fix),c,self.r.environment,self.r)
        self.assertEqual(good.verdict,"PASS",good)
        bad=verify(snap(base),snap(fix.replace("if len(sys.argv)>1:",'if not sys.argv[1:]: rows=[]\nif len(sys.argv)>1:')),
                   c,self.r.environment,self.r)
        self.assertEqual(bad.verdict,"FAIL",bad)
        self.assertEqual(bad.first_difference.id,"default")

if __name__=="__main__": unittest.main()
