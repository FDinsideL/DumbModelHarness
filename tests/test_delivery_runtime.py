"""Opt-in real WASI delivery faults; runs only these test-authored .py fixtures.

Set HARNESS_TEST_WASI_DIR to the prepared pinned archive directory to run.
No dependencies downloaded and no host-Python fallback.
"""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = os.environ.get("HARNESS_TEST_WASI_DIR")
SOURCE = b'import sys\nprint("old" if sys.argv[1:] else "keep")\n# pending user edit\n'
DIFF = '--- a/one.py\n+++ b/one.py\n@@ -1,3 +1,3 @@\n import sys\n-print("old" if sys.argv[1:] else "keep")\n+print("new" if sys.argv[1:] else "keep")\n # pending user edit\n'

@unittest.skipUnless(RUNTIME and Path(RUNTIME).is_absolute(), "set explicit prepared HARNESS_TEST_WASI_DIR")
class RuntimeDeliveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.repo = self.home/'repo'
        self.repo.mkdir()
        self.source = self.repo/'one.py'
        self.source.write_bytes(SOURCE)
        self.source.chmod(0o640)
        (self.repo/'untracked.txt').write_bytes(b'leave intact')
        self.original = self.identity()
        self.out = self.home/'out'
        self.diff = self.home/'candidate.diff'
        self.diff.write_text(DIFF)
        self.contract = self.home/'contract.json'
        intent = 'Print new with an argument and keep the old behavior without an argument.'
        self.contract.write_text(json.dumps({
            'version':1,'intent':intent,'sources':[{'id':'owner','origin':'owner','text':intent}],
            'scope':{'read_paths':['one.py'],'edit_paths':['one.py']},
            'cases':[{'id':'arg','source_id':'owner','kind':'change','argv':['python','one.py','x'],
                      'exit_code':0,'stdout':'new\n','stderr':''},
                     {'id':'unchanged','source_id':'owner','kind':'preserve','argv':['python','one.py']}]}
        ))
    def identity(self):
        return {p.name:(stat.S_IMODE(p.stat().st_mode),p.read_bytes()) for p in self.repo.iterdir()}
    def tearDown(self):
        self.assertEqual(self.identity(),self.original)
    def cli(self, instrumentation):
        code = ('import os,sys,runpy\nfrom pathlib import Path\nfrom harness import artifacts,engine,workspace\n'
                + instrumentation + "\nrunpy.run_module('harness',run_name='__main__')")
        return subprocess.run([sys.executable,'-B','-c',code,'check','--python-wasi',RUNTIME,
                               '--repo',str(self.repo),'--contract',str(self.contract),
                               '--patch',str(self.diff),'--out',str(self.out)],
                              env={'PYTHONPATH':str(ROOT/'src'),'PATH':os.defpath,'PYTHONDONTWRITEBYTECODE':'1'},
                              cwd=self.home,capture_output=True,timeout=180)
    def test_death_after_writing_verified_patch_leaves_no_final_result(self):
        # Inject only at output, after the actual guest, checks, replay and worker shutdown.
        run = self.cli("""
put = artifacts._put
def stop(child, name, data):
    put(child, name, data)
    if name == "patch.diff": os._exit(73)
artifacts._put = stop
""")
        self.assertEqual(run.returncode,73,run)
        self.assertEqual(run.stdout,b'')
        self.assertFalse(self.out.exists())
        orphans=list(self.home.glob('.weak-harness-stage-*'))
        self.assertEqual(len(orphans),1)
        self.assertEqual(stat.S_IMODE(orphans[0].stat().st_mode),0o700)
        self.assertEqual({p.name for p in orphans[0].iterdir()},{'patch.diff'})
        self.assertEqual((orphans[0]/'patch.diff').read_text(),DIFF)
    def test_owner_contract_revision_after_real_checks_removes_stale_success(self):
        # Simulate a concurrent owner changing *only the contract*, never the source.
        run = self.cli("""
import json
real=workspace.drift
def revise(root,base):
    path=Path(sys.argv[sys.argv.index('--contract')+1])
    doc=json.loads(path.read_bytes())
    doc['sources'][0]['text'] += ' Now use a different output.'
    doc['intent']=doc['sources'][0]['text']
    path.write_text(json.dumps(doc))
    return real(root,base)
workspace.drift=revise
real_check=engine.check
def require_true_observation(*a,**kw):
    got=real_check(*a,**kw)
    assert got['status']=='observed_checks_passed',got
    assert got['verification']['binding']['environment'].startswith('python-wasi:sha256:'),got
    return got
engine.check=require_true_observation
""")
        self.assertEqual(run.returncode,3,run)
        report=json.loads(run.stdout)
        self.assertEqual((report['status'],report['reason']),('unverified','contract_changed_since_capture'))
        self.assertFalse(report['current_verified_result'])
        self.assertEqual({p.name for p in self.out.iterdir()},{'report.json'})
        self.assertEqual(json.loads((self.out/'report.json').read_bytes()),report)
        self.assertFalse(set(report) & {'verification','patch','patch_sha256','candidate','attempts'})
    def test_actual_worker_death_after_last_observation_cannot_publish_success(self):
        # A previous worker once printed plausible output and aborted on teardown.
        # Kill *only this test's own child* after engine.check's real PASS.
        run = self.cli("""
real=engine.check
def interrupt(base,patch,contract,env,observed,**kw):
    r=real(base,patch,contract,env,observed,**kw)
    assert r['status']=='observed_checks_passed',r
    assert observed.completed >= 8
    child=observed.runner._p
    child.kill()
    child.wait(timeout=5)
    assert child.returncode != 0
    return r
engine.check=interrupt
""")
        self.assertEqual(run.returncode,3,run)
        report=json.loads(run.stdout)
        self.assertEqual(report['status'],'unverified')
        self.assertNotIn('patch',report)
        self.assertFalse(self.out.exists())
