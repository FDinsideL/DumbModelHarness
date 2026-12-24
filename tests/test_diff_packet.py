"""Stateless native opt-in; all assertions use unrelated inert input."""
import contextlib,io,json,tempfile,unittest
from pathlib import Path
from harness import cli,workspace as w
class NativeWire(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.repo=self.root/'subject';self.repo.mkdir()
  self.orig=b'one\r\nred\r\nlast\r\n';(self.repo/'a.py').write_bytes(self.orig);(self.repo/'guard.py').write_bytes(b'guard\n')
  c={'version':1,'intent':'Replace the middle line, preserving the rest.','scope':{'read_paths':['a.py','guard.py'],'edit_paths':['a.py']},
   'sources':[{'id':'user','origin':'owner','text':'Replace the middle line, preserving the rest.'}],
   'cases':[{'id':i,'kind':k,'source_id':'user','required':True,'argv':['python','a.py'],'stdin':i,'exit_code':0,'stdout':'yes\n','stderr':''} for i,k in [('new','change'),('keep','preserve')]]}
  self.c=self.root/'contract.json';self.c.write_text(json.dumps(c));self.common=['--repo',str(self.repo),'--contract',str(self.c),'--file','a.py']
  self.raw=self.root/'action';self.raw.write_bytes(b'--- a/a.py\n+++ b/a.py\n@@ -18,4 +29,6 @@\n one\r\n-red\r\n+blue\r\n last\r\n')
 def cmd(self,*args):
  out=io.StringIO()
  with contextlib.redirect_stdout(out):rc=cli.main(list(args))
  return rc,json.loads(out.getvalue())
 def test_bound_disclosure_and_replay(self):
  rc,f=self.cmd('diff-frame',*self.common);self.assertEqual(rc,0);self.assertIn(self.orig.decode(),f['messages'][1]['content'])
  rc,r=self.cmd('import-diff',*self.common,'--frame-digest',f['frame_digest'],'--action',str(self.raw));self.assertEqual((rc,r['status'],r['observed_checks']),(0,'unverified',0));self.assertNotIn('patch',r)
  b=w.capture(self.repo,['a.py','guard.py'],['a.py']);n=w.apply_patch(b,r['diagnostic_patch'])
  self.assertEqual(n.files['a.py'].data,b'one\r\nblue\r\nlast\r\n');self.assertEqual(w.apply_patch(n,w.patch(n,b)).digest,b.digest)
  self.assertEqual(r['hunk_receipt']['mode'],'normalized_hunk_headers')
  self.assertEqual((self.repo/'a.py').read_bytes(),self.orig)
  tmp=self.root/'temp.diff';tmp.write_bytes(r['diagnostic_patch'].encode());prior=['--from-patch',str(tmp),'--candidate-digest',r['candidate']]
  rc,f2=self.cmd('diff-frame',*self.common,*prior);self.assertEqual(rc,0);self.assertNotEqual(f['frame_digest'],f2['frame_digest'])
  self.assertEqual(self.cmd('import-diff',*self.common,*prior,'--frame-digest',f['frame_digest'],'--action',str(self.raw))[0],3)
 def test_ungranted_and_changed_source(self):
  f=self.cmd('diff-frame',*self.common)[1];self.assertEqual(self.cmd('diff-frame',*self.common,'--file','guard.py')[0],3)
  (self.repo/'a.py').write_bytes(b'owner changed this\n')
  rc,x=self.cmd('import-diff',*self.common,'--frame-digest',f['frame_digest'],'--action',str(self.raw));self.assertEqual(rc,3);self.assertNotIn('diagnostic_patch',x)
 def test_material_obligations_require_measurement(self):
  q=json.loads(self.c.read_bytes());q['change_obligations']=['user'];self.c.write_text(json.dumps(q))
  rc,r=self.cmd('diff-frame',*self.common);self.assertEqual(rc,3);self.assertNotIn('messages',r)
if __name__=='__main__':unittest.main()
