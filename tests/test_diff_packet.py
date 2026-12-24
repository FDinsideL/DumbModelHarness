"""Stateless native opt-in; all assertions use unrelated inert input."""
import contextlib,io,json,tempfile,unittest
from pathlib import Path
from hashlib import sha256
from harness import cli,diff_packet,workspace as w
from harness.contract import Contract,EditRegion,Permission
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

class DirectDiffPacket(unittest.TestCase):
    def setUp(self):
        self.base=w.Snapshot({
            'a.py':w.FileEntry(b'red\r\n',0o640),
            'guide.py':w.FileEntry(b'guide\n',0o444),
            'other.py':w.FileEntry(b'other\n',0o755),
        },frozenset({'a.py','other.py'}))
        self.contract=Contract.from_request('Change the selected line, preserving all other source.',
                                            read_paths=['a.py','guide.py','other.py'],
                                            edit_paths=['a.py','other.py'])
        self.current=w.Snapshot({**self.base.files,
                                 'a.py':w.FileEntry(b'blue\r\n',0o640),
                                 'other.py':w.FileEntry(b'updated\n',0o755)},self.base.editable)
        self.paths=['a.py']
        self.action=b'--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-blue\r\n+green\r\n'

    def test_protected_current_input_refused_before_disclosure(self):
        frame=diff_packet.render(self.base,self.current,self.contract,self.paths)
        for path,entry in [
            ('guide.py',w.FileEntry(b'changed guide\n',0o444)),
            ('guide.py',w.FileEntry(b'guide\n',0o644)),
            ('a.py',w.FileEntry(b'blue\r\n',0o755)),
            ('other.py',w.FileEntry(b'updated\n',0o644)),
        ]:
            with self.subTest(path=path,entry=entry):
                drift=w.Snapshot({**self.current.files,path:entry},self.current.editable)
                with self.assertRaisesRegex(ValueError,'protected input changed'):
                    diff_packet.render(self.base,drift,self.contract,self.paths)
                with self.assertRaisesRegex(ValueError,'protected input changed'):
                    diff_packet.submit(self.base,drift,self.contract,self.paths,frame['frame_digest'],self.action)

    def test_valid_initial_and_retained_frame_bytes_and_replay(self):
        # Exact legacy frame and role digests for these fixed immutable inputs.
        cases=[
            (self.base,'9a91b01e3fd9adc6e4c0dede2772ae4bac66f86db3671f38dde2a13329e345c3',
             '1143cb145f8150991cc1abb3e877550c4b9887a5bcdacaf45dd62e902f2ccba2',733),
            (self.current,'4c5083d3fc40a0c660d7d80078b8b6d55d17d65659e2da27b2c35e7a6fb598a3',
             '535f54b17ad769babb4978d7b153c807f599b1ceb51bead2b0ea05c5e49239ea',734),
        ]
        for current,pin,user_hash,cost in cases:
            with self.subTest(current=current.digest):
                frame=diff_packet.render(self.base,current,self.contract,self.paths)
                self.assertEqual(frame['frame_digest'],pin)
                self.assertEqual(frame['prompt_bytes'],cost)
                self.assertEqual([sha256(m['content'].encode()).hexdigest() for m in frame['messages']],
                                 ['b05e7696c03dd510c2f8279924d89be44432fd10922868d1dc1a786c0a71b479',user_hash])
                self.assertEqual(frame['files'],[dict(path='a.py',bytes=len(current.files['a.py'].data),
                                                      mode=0o640,sha256=current.files['a.py'].digest)])
        report=diff_packet.submit(self.base,self.current,self.contract,self.paths,frame['frame_digest'],self.action)
        changed=w.apply_patch(self.base,report['diagnostic_patch'])
        self.assertEqual(changed.files['a.py'],w.FileEntry(b'green\r\n',0o640))
        self.assertEqual(changed.files['other.py'],self.current.files['other.py'])
        self.assertEqual(changed.files['guide.py'],self.base.files['guide.py'])
        self.assertEqual(changed.digest,report['candidate'])
        self.assertEqual(w.apply_patch(changed,w.patch(changed,self.base)),self.base)
        self.assertEqual(w.apply_patch(changed,w.patch(changed,self.current)),self.current)

    def test_owner_regions_keep_current_authority_and_protection(self):
        regions=tuple(EditRegion(p,0,n,self.base.files[p].digest,self.base.files[p].mode,'replace','request')
                      for p,n in [('a.py',3),('other.py',5)])
        contract=self.contract.revise(scope=Permission(self.contract.read_paths,self.contract.edit_paths,regions))
        frame=diff_packet.render(self.base,self.current,contract,self.paths)
        self.assertIn('"current_stop":4',frame['messages'][1]['content'])
        self.assertIn('"original_stop":3',frame['messages'][1]['content'])
        result=diff_packet.submit(self.base,self.current,contract,self.paths,frame['frame_digest'],self.action)
        changed=w.apply_patch(self.base,result['diagnostic_patch'])
        self.assertEqual(changed.files['a.py'],w.FileEntry(b'green\r\n',0o640))
        self.assertEqual(changed.files['other.py'],self.current.files['other.py'])
        self.assertEqual(w.apply_patch(changed,w.patch(changed,self.base)),self.base)
        bad=w.Snapshot({**self.current.files,'a.py':w.FileEntry(b'blue\n',0o640)},self.current.editable)
        with self.assertRaisesRegex(w.ScopeDenied,'owner_region_protected_bytes_changed'):
            diff_packet.render(self.base,bad,contract,self.paths)
        bad=w.Snapshot({**self.current.files,'guide.py':w.FileEntry(b'guide\n',0o640)},self.current.editable)
        with self.assertRaisesRegex(w.ScopeDenied,'owner_region_snapshot_scope_or_mode_changed'):
            diff_packet.render(self.base,bad,contract,self.paths)

if __name__=='__main__':unittest.main()
