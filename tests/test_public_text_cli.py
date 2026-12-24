"""Native opt-in feedback: a truncated common prefix must not hide the actual difference."""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from harness.contract import Case, Contract, Permission, Source
from harness import workspace as w
P='demo.py'; INTENT='Show the public target text; keep the ordinary row.'
def tree(tag):
    source=('import sys\nvalue = sys.stdin.read()\nprint(("x"*180 + '+repr(tag)+') if value == "target" else "unchanged")\n').encode()
    return w.Snapshot({P:w.FileEntry(source,0o644)},frozenset({P}))
@unittest.skipUnless(os.environ.get('HARNESS_WASI_TEST_DIR'),'explicit pinned WASI required')
class PublicTextCLI(unittest.TestCase):
    def test_public_first_difference_in_effective_native_frame_and_repair(self):
        c=Contract(INTENT,Permission((P,),(P,)),(Source('active','owner',INTENT),),cases=(
            Case('target','change',('python',P),'active',stdin='target',stdout='x'*180+' right\n',exit_code=0),
            Case('existing','preserve',('python',P),'active',stdin='keep',stdout='unchanged\n',exit_code=0)),
            change_obligations=('active',))
        base,bad=tree('wrong'),tree('  near');root=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp);repo=d/'repo';repo.mkdir();(repo/P).write_bytes(base.files[P].data)
            cfg=d/'contract.json';cfg.write_text(c.canonical_json());patch=d/'bad.diff';patch.write_text(w.patch(base,bad))
            def run(verb,*args,rc):
                cmd=[sys.executable,'-B','-m','harness',verb,'--repo',str(repo),'--contract',str(cfg),'--python-wasi',os.environ['HARNESS_WASI_TEST_DIR'],*map(str,args)]
                z=subprocess.run(cmd,cwd=d,env={'PATH':os.defpath,'PYTHONPATH':str(root/'src')},capture_output=True,timeout=150)
                self.assertEqual(z.returncode,rc,z.stderr.decode()+z.stdout.decode());return json.loads(z.stdout)
            frame=run('frame','--public-text-case','target',rc=0)
            self.assertEqual(frame['witness']['text_difference']['byte_offset'],180)
            self.assertIn('text_difference',json.dumps(frame['messages']))
            self.assertEqual(frame['execution']['observations'],4)
            badout=run('check','--repair-frame','--patch',patch,'--public-text-case','target',rc=1)
            self.assertEqual(badout['repair_frame']['witness']['text_difference']['byte_offset'],181)
            self.assertIn('text_difference',json.dumps(badout['repair_frame']['messages']))
            self.assertEqual(badout['execution']['observations'],12)
            self.assertNotIn('patch',badout);self.assertEqual((repo/P).read_bytes(),base.files[P].data)
            self.assertEqual(run('check','--patch',patch,'--public-text-case','target',rc=3)['status'],'unverified')
            self.assertEqual(run('frame','--public-text-case','existing',rc=3)['status'],'unverified')
if __name__=='__main__':unittest.main()
