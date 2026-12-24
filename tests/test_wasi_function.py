"""Deliberately small, local, first-party inputs. No public repository source under test here."""
import os
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from harness import _function_protocol as p
from harness.contract import Contract,Case,Permission,Source
from harness.function_wasi import PythonFunctionRunner,validate_function_profile
from harness.verify import RunUnavailable,verify
from harness.workspace import Snapshot,FileEntry

PATH="pkg/json.py"
SOURCE="""import re
def trim(s,*,mark='!'):
    return re.sub(r'^ +| +$', '', s) + mark
def echo(x): return x
def number(x): raise ValueError('validation')
"""
def snap(s):return Snapshot({PATH:FileEntry(s.encode(),0o644)},frozenset({PATH}))
def c(id,fn,args,expected,kind="change"):
    return Case(id,kind,("python",PATH,fn),"owner",stdin=args,stdout=expected,
                stderr="",exit_code=0,compare="ordered_json")
CASES=(
  c("trim","trim",'{"args":[" A "],"kwargs":{"mark":"?"}}','{"return":"A?"}\n'),
  c("keep","echo",'{"args":[{"array":[1,true,null]}],"kwargs":{}}','{"return":{"array":[1,true,null]}}\n',"preserve"),
  c("invalid","number",'{"args":[0],"kwargs":{}}','{"raises":"ValueError"}\n',"preserve"))
CONTRACT=Contract("Trim and keep existing data behavior",Permission((PATH,),(PATH,)),
                  (Source("owner","owner","Trim and keep existing data behavior"),),CASES)

class FunctionStatic(unittest.TestCase):
    def test_strict_json(self):
        for text in (b'{"a":1,"a":2}',b'{"x":NaN}',b'[1e999]', b'"\\ud800"',b'[9223372036854775808]',b'['*16+b'1'+b']'*16):
            with self.subTest(text=text),self.assertRaises(ValueError):p.strict(text,16000)
        for bad in ([],{"kwargs":{}},{"args":[],"kwargs":{},"expected":1},{"args":[],"kwargs":{"a.b":1}}):
            with self.assertRaises(ValueError):p.check_input(bad)
        for bad in ({"return":2,"raises":"ValueError"},{"raises":"MemoryError"},{"raises":None}):
            with self.assertRaises(ValueError):p.check_output(bad)
    def test_static_scope_and_explicit_contract(self):
        for target in ("_private","a.b","x()","def","λ"):
            bad=replace(CONTRACT,cases=(replace(CASES[0],argv=("python",PATH,target)),))
            with self.assertRaises(RunUnavailable):validate_function_profile(snap(SOURCE),bad)
        ok=replace(CASES[0],required=False,source_id="idea")
        unapproved=replace(CONTRACT,sources=CONTRACT.sources+(Source("idea","model","only a proposal"),),cases=(ok,))
        with self.assertRaisesRegex(RunUnavailable,"owner-authorized"):validate_function_profile(snap(SOURCE),unapproved)

@unittest.skipUnless(os.environ.get("HARNESS_WASI_TEST_DIR"),"opt-in requires the two pinned local archives")
class FunctionLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=PythonFunctionRunner(os.environ["HARNESS_WASI_TEST_DIR"],CONTRACT).__enter__()
        cls.tmp=Path(cls.r._tmp.name)
    @classmethod
    def tearDownClass(cls):
        cls.r.finish()
        if cls.tmp.exists(): raise AssertionError("worker scratch not cleaned")
    def observe(self,s=SOURCE,c=CASES[0]):
        return self.r.run(snap(s),c,self.r.environment)
    def test_real_module_not_same_name_stdlib_and_typed_results(self):
        for q in CASES:
            observation=self.observe(c=q)
            self.assertEqual((observation.stdout.decode(),observation.exit_code,observation.stderr),(q.stdout,0,b""))
        self.assertEqual(self.r.environment[:19],"python-wasi:sha256:")
    def test_real_red_green_and_regression(self):
        base=snap(SOURCE.replace("re.sub(r'^ +| +$', '', s)","s"))
        good=verify(base,snap(SOURCE),CONTRACT,self.r.environment,self.r)
        self.assertEqual(good.verdict,"PASS",good)
        bad=verify(base,snap(SOURCE.replace("def echo(x): return x","def echo(x): return None")),CONTRACT,self.r.environment,self.r)
        self.assertEqual((bad.verdict,bad.first_difference.id),("FAIL","keep"))
    def test_inert_exact_main_demo_is_never_evaluated(self):
        full='def trim(s,*,mark): return "safe"\n'
        demo='if __name__ == "__main__":\n print(1/0)\n'
        self.assertEqual(self.observe(full+demo).stdout,b'{"return":"safe"}\n')
        for source in (full+'print("noise")\n',full+'__name__="__main__"\n'+demo,
                       full+demo+'else: pass\n',full+demo+'x=1\n',
                       full+demo.replace('==','!='),full+'from re import search as __name__\n'+demo,
                       full+'def helper(x=print(1)): return x\n'+demo):
            with self.subTest(source=source),self.assertRaises(RunUnavailable):
                self.observe(source)
    def test_rejects_noisy_side_effects_and_raw_success_shapes(self):
        for source in ("def trim(s,*,mark): print('{\"return\":\"A?\"}')",
                       "def trim(s,*,mark): return open('/tmp/foo')",
                       "def trim(s,*,mark): raise SystemExit(0)",
                       "def trim(s,*,mark): return (1,2)",
                       "def trim(s,*,mark): return float('nan')",
                       "def trim(s,*,mark): raise RuntimeError('ValueError')",
                       "class Custom(ValueError): pass\ndef trim(s,*,mark): raise Custom('x')",
                       "def trim(s,*,mark): return 'x'*10000",
                       "def trim(s,*,mark): return bytearray(150<<20)",
                       "def trim(s,*,mark): while_not_used=0\n while True: pass".replace("while_not_used=0","\n while_not_used=0"),
                       "from . import x\ndef trim(s,*,mark): return x",
                       "def trim(s,*,mark): return 3\ntrim=3",
                       "def other(s,*,mark): return s"):
            with self.subTest(source=source),self.assertRaises(RunUnavailable):
                self.observe(source)
    def test_no_transfer_even_if_module_mutates_its_own_state(self):
        s="n=0\ndef trim(s,*,mark):\n global n\n n+=1\n return n"
        for i in range(2): self.assertEqual(self.observe(s).stdout,b'{"return":1}\n')
    def test_binding_refuses_changed_symbol_or_fixture(self):
        for c0 in (replace(CASES[0],argv=("python",PATH,"echo")),replace(CASES[0],stdin='{"args":[],"kwargs":{}}')):
            with self.assertRaisesRegex(RunUnavailable,"owner contract"):self.observe(c=c0)

if __name__=="__main__":unittest.main()
