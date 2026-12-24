"""Real static CLI operations through a private generated checkout; never execute subject code."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json, os, subprocess, sys, unittest
from harness import workspace
from harness.contract import Contract

class FindCLI(unittest.TestCase):
    def test_bound_original_and_candidate_and_failures(self):
        with TemporaryDirectory() as td:
            d=Path(td); root=d/'repo';root.mkdir()
            body=b"if signed:\n    return read_num(value)\nelse:\n    return decimal(value)\n"
            (root/'code.py').write_bytes(body);(root/'secret.py').write_text('PRIVATE-NOT-GRANTED\n')
            c=Contract.from_request('Fix selected values',read_paths=['code.py'],edit_paths=['code.py'])
            cp=d/'contract.json';cp.write_text(c.canonical_json());base=workspace.capture(root,c.read_paths,c.edit_paths)
            env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]/'src'),PYTHONDONTWRITEBYTECODE='1')
            def invoke(*args,rc=0):
                p=subprocess.run([sys.executable,'-B','-m','harness','find','--repo',str(root),'--contract',str(cp),*args],
                                 cwd=d,env=env,capture_output=True,text=True,timeout=15)
                self.assertEqual(p.returncode,rc,p.stdout+p.stderr);return json.loads(p.stdout)
            out=invoke('--literal','read_num(')
            self.assertEqual(out['reason'],'literal_source_lookup');self.assertEqual(out['base'],base.digest)
            self.assertIn('if signed:',out['context']);self.assertIn('else:',out['context'])
            self.assertNotIn('PRIVATE',json.dumps(out)); self.assertEqual(out['display_bytes'],len(out['context'].encode()))
            self.assertFalse(out['original_written']);self.assertEqual(out['observed_checks'],0)
            tiny=invoke('--literal','read_num','--remaining-bytes','5');self.assertLessEqual(tiny['display_bytes'],5)
            pair=['--base-digest',base.digest,'--contract-digest',c.digest]
            self.assertEqual(invoke('--literal','read_num',*pair)['context'],out['context'])
            bad=invoke('--literal','read_num','--path','secret.py',rc=3);self.assertNotIn('context',bad)
            self.assertNotIn('PRIVATE',json.dumps(bad))
            draft=workspace.edit_exact(base,'code.py',base.files['code.py'].digest,b'if signed:',b'if signed or offset:')
            patch=d/'candidate.diff';patch.write_text(workspace.patch(base,draft))
            args=['--from-patch',str(patch),'--candidate-digest',draft.digest]
            view=invoke('--literal','read_num',*pair,*args);self.assertIn('if signed or offset:',view['context'])
            self.assertEqual(view['candidate'],draft.digest)
            self.assertNotIn('context',invoke('--literal','read_num',*args,rc=3))
            self.assertNotIn('context',invoke('--literal','read_num',*pair,'--from-patch',str(patch),'--candidate-digest','0'*64,rc=3))
            self.assertEqual((root/'code.py').read_bytes(),body)
            (root/'code.py').write_bytes(body+b'\n')
            self.assertNotIn('context',invoke('--literal','read_num',*pair,rc=3))
