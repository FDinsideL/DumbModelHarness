"""Benign fixed first-party cases only; use interpreter inside pinned WASI for every subject."""
import ast,json,os,unittest
from pathlib import Path
from dataclasses import replace
from harness import _function_protocol as f, package_acceptance, package_wasi, function_wasi
from harness.verify import RunUnavailable
from test_wasi_function import CONTRACT as FC, CASES as FR, snap as fsnap
from test_package_wasi import SPEC as PC, CASES as PR, snap as psnap, FILES, DEP

class Scope(unittest.TestCase):
 def test_only_new_builtin_name(self):
  self.assertEqual(f.EXCEPTIONS,{'ValueError','TypeError','KeyError','IndexError','ZeroDivisionError','OverflowError','AttributeError'})
  got={'raises':'AttributeError'};self.assertEqual(f.check_output(got),got)
  for bad in [{'raises':'RuntimeError'},{'raises':'AttributeError','msg':'unused'},{'raises':'builtins.AttributeError'}]:
   with self.assertRaises(ValueError):f.check_output(bad)
 def test_guest_allowlist_is_compared_by_type_identity(self):
  # Inspect trusted driver source without executing an upstream project.
  src=Path(function_wasi.__file__).with_name('_function_wasi_worker.py').read_text()
  template=next(n.value.value for n in ast.parse(src).body if isinstance(n,ast.Assign)
                and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='DRIVER_TEMPLATE')
  limit=next(n for n in ast.walk(ast.parse(template)) if isinstance(n,ast.For)
             and isinstance(n.iter,ast.Name) and n.iter.id=='OK')
  self.assertEqual(len(limit.body),1); branch=limit.body[0]
  self.assertIsInstance(branch,ast.If);self.assertEqual(len(branch.test.ops),1)
  self.assertIsInstance(branch.test.ops[0],ast.Is);self.assertIsInstance(branch.body[0],ast.Break)
  self.assertIsInstance(limit.orelse[0],ast.Raise)
 def test_function_and_package_profiles_are_versioned(self):
  self.assertEqual(function_wasi.PROFILE,'public-function-json/exact-attribute-error-v2');self.assertEqual(package_wasi.PROFILE,'closed-flat-package/2')

@unittest.skipUnless(os.getenv('HARNESS_WASI_TEST_DIR'),'requires pinned native WASI')
class Native(unittest.TestCase):
 def test_function_outcomes_and_exact_identity(self):
  arg='def trim(s,*,mark): '
  tests=[(arg+'return 8',b'{"return":8}\n'),(arg+'raise ValueError("ordinary")',b'{"raises":"ValueError"}\n'),(arg+'return s.nonexistent_strength',b'{"raises":"AttributeError"}\n'),(arg+'raise RuntimeError()',None),('class Local(AttributeError): pass\n'+arg+'raise Local()',None),('class AttributeError(Exception): pass\n'+arg+'raise AttributeError()',None),('def other(s,*,mark): return 0',None)]
  with function_wasi.PythonFunctionRunner(os.environ['HARNESS_WASI_TEST_DIR'],FC) as r:
   for source,want in tests:
    with self.subTest(source=source):
     if want is None:
      with self.assertRaises(RunUnavailable):r.run(fsnap(source),FR[0],r.environment)
     else:self.assertEqual(r.run(fsnap(source),FR[0],r.environment).stdout,want)
   with self.assertRaises(RunUnavailable):r.run(fsnap(arg+'return 8'),FR[0],'python-wasi:sha256:'+('0'*64))
 def test_package_identity_exact_error_and_other_outcomes(self):
  private=replace(PC,cases=tuple(replace(c,id='hidden'+str(i),stdin=c.stdin.replace('5','9').replace('-1','-4')) for i,c in enumerate(PR)))
  predicted=package_acceptance.expected_environments(PC,private)
  with package_wasi.PythonPackageRunner(os.environ['HARNESS_WASI_TEST_DIR'],PC) as r:
   self.assertEqual(r.environment,predicted.public);self.assertNotEqual(r.environment,predicted.private)
   def observe(src):return r.run(psnap({**FILES,DEP:src}),PR[0],r.environment).stdout
   self.assertEqual(observe(b'def rate(x):return x+2\n'),b'{"return":14}\n')
   self.assertEqual(observe(b'def rate(x):raise ValueError("existing")\n'),b'{"raises":"ValueError"}\n')
   self.assertEqual(observe(b'def rate(x):return x.missing_ledger_name\n'),b'{"raises":"AttributeError"}\n')
   with self.assertRaises(RunUnavailable):observe(b'def rate(x):raise RuntimeError("remains unknown")\n')
   with self.assertRaises(RunUnavailable):observe(b'def missing(x):return 1\n')
