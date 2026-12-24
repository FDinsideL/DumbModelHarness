"""Opt-in single-module compatibility profile. First-party sources only."""
import os
import subprocess
import sys
import unittest
from pathlib import Path

from harness.contract import Case, Contract, Permission, Source
from harness.function_wasi import PythonFunctionRunner
from harness.syntax_feedback import inspect_candidate
from harness.verify import RunUnavailable
from harness.workspace import Snapshot, FileEntry

P="cost.py"
BODY="""class Amount(object):
 def __init__(self,v): self.v=v
 def __repr__(self): return "Amount"
 def increase(self): return self.v+1
def marked(v): return Amount(v).increase()
"""
CASES=(Case("positive","change",("python",P,"marked"),"owner",stdin='{"args":[5],"kwargs":{}}',
             stdout='{"return":6}\n',exit_code=0),
       Case("negative","preserve",("python",P,"marked"),"owner",stdin='{"args":[-1],"kwargs":{}}'))
SPEC=Contract("Check cost",Permission((P,),(P,)),(Source("owner","owner","Check cost"),),CASES)
def tree(s):return Snapshot({P:FileEntry(s.encode(),0o644)},frozenset({P}))
BAD=[
    "object=1\n"+BODY,
    "from math import sqrt as object\n"+BODY,
    "def object(): pass\n"+BODY,
    "def alias(object): return 1\n"+BODY,
    "def alias():\n global object\n return 1\n"+BODY,
    "def alias(ｏｂｊｅｃｔ): return 1\n"+BODY,
    BODY.replace("class Amount(object):","class Amount(object, A):"),
    BODY.replace("class Amount(object):","class Amount(object,metaclass=M):"),
    BODY.replace("class Amount(object):","@dec\nclass Amount(object):"),
    BODY.replace("class Amount(object):","class Amount(object()):"),
    BODY+"def extra(): return object\n",
    BODY.replace("def increase(self): return self.v+1","def increase(self): return open('not-a-capability')"),
    BODY.replace("def increase(self): return self.v+1","def __getattr__(self,n): return 1"),
]

class LegacyPreflight(unittest.TestCase):
    def test_preflight_agrees_on_narrow_grammar(self):
        old=tree(BODY)
        self.assertIsNone(inspect_candidate(old,tree(BODY.replace("self.v+1","self.v+2")),SPEC,functions=True))
        for s in BAD:
            with self.subTest(s=s.splitlines()[0]),self.assertRaises(RunUnavailable):
                inspect_candidate(old,tree(s),SPEC,functions=True)
    def test_package_rule_does_not_inherit_single_module_exception(self):
        # Run only trusted AST checker in isolated host python, never subject source.
        script="""import sys
sys.path.insert(0,sys.argv[1])
from _function_wasi_worker import eligible
from _python_wasi_worker import Unsupported
s=sys.stdin.buffer.read()
try: eligible(s,"marked")
except Unsupported: pass
else: raise SystemExit(1)
eligible(s,"marked",legacy_bases=True)
"""
        src=Path(__file__).resolve().parents[1]/"src"/"harness"
        got=subprocess.run([sys.executable,"-IBS","-c",script,str(src)],cwd="/",env={},input=BODY.encode(),timeout=4)
        self.assertEqual(got.returncode,0)

@unittest.skipUnless(os.getenv("HARNESS_WASI_TEST_DIR"),"qualified local runtime archives required")
class LegacyGuest(unittest.TestCase):
    def test_actual_class_plain_result_and_negative_qualification(self):
        with PythonFunctionRunner(os.environ["HARNESS_WASI_TEST_DIR"],SPEC) as r:
            def observe(src,c=CASES[0]):
                return r.run(tree(src),c,r.environment).stdout
            self.assertEqual(observe(BODY),b'{"return":6}\n')
            self.assertEqual(observe(BODY,CASES[1]),b'{"return":0}\n')
            for src in BAD+[BODY.replace("return Amount(v).increase()","return Amount(v)")]:
                with self.subTest(src=src.splitlines()[0]),self.assertRaises(RunUnavailable):observe(src)
            self.assertEqual(observe(BODY),b'{"return":6}\n')
