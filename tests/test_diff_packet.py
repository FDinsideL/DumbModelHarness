"""Stateless native opt-in; all assertions use unrelated inert input."""
import contextlib,io,json,tempfile,unittest
from pathlib import Path
from dataclasses import replace
from hashlib import sha256
from unittest.mock import patch
from harness import cli,diff_packet,range_packet,engine,workspace as w
from harness.contract import Contract,EditRegion,Permission,Source,Case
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
 def test_both_static_cli_routes_declare_cases_on_fresh_retained_and_repin(self):
  original=json.loads(self.c.read_bytes());base=w.capture(self.repo,['a.py','guard.py'],['a.py'])
  prefix='Declared public cases (expected behavior; not observations): '
  def projected(f):
   self.assertEqual((f['status'],f['observed_checks'],f['original_written']),('unverified',0,False))
   text=f['messages'][1]['content'];self.assertEqual(text.count(prefix),1)
   return json.loads(text.split(prefix,1)[1].split('\n',1)[0])
  commands=[('diff-frame','import-diff',self.common),('frame','propose',['--repo',str(self.repo),'--contract',str(self.c),'--window','a.py','1','3','--window','guard.py','1','1'])]
  for frame_cmd,submit_cmd,common in commands:
   with self.subTest(route=frame_cmd):
    self.c.write_text(json.dumps(original));rc,f=self.cmd(frame_cmd,*common);self.assertEqual(rc,0,f)
    self.assertEqual(projected(f)[0]['stdout'],'yes\n')
    if submit_cmd=='propose':self.raw.write_text(json.dumps({'action':'propose','edits':[{'view':f['view_ids'][0],'first':2,'last':2,'new_lines':['blue']}]}))
    else:self.raw.write_bytes(b'--- a/a.py\n+++ b/a.py\n@@ -2 +2 @@\n-red\r\n+blue\r\n')
    def submit(frame,pin=None,extra=()):
     pins=['--base-digest',frame['base'],'--contract-digest',frame['contract']] if submit_cmd=='propose' else []
     return self.cmd(submit_cmd,*common,*extra,*pins,'--frame-digest',pin or frame['frame_digest'],'--action',str(self.raw))
    rc,r=submit(f);self.assertEqual(rc,0,r);self.assertEqual(r['observed_checks'],0);self.assertFalse(r['original_written'])
    current=w.apply_patch(base,r['diagnostic_patch']);self.assertEqual(current.files['a.py'].data,b'one\r\nblue\r\nlast\r\n')
    prior=self.root/'retained-cases.diff';prior.write_bytes(r['diagnostic_patch'].encode());extra=['--from-patch',str(prior),'--candidate-digest',current.digest]
    rc,retained=self.cmd(frame_cmd,*common,*extra);self.assertEqual(rc,0,retained);self.assertEqual(projected(retained),projected(f))
    changed=json.loads(json.dumps(original));changed['cases'][0]['stdout']='no\n';self.c.write_text(json.dumps(changed))
    rc,other=self.cmd(frame_cmd,*common);self.assertEqual(rc,0,other);self.assertEqual(projected(other)[0]['stdout'],'no\n');self.assertNotEqual(other['frame_digest'],f['frame_digest'])
    rc,g=self.cmd(frame_cmd,*common,*extra);self.assertEqual(rc,0,g);self.assertEqual(projected(g),projected(other));self.assertNotEqual(g['frame_digest'],retained['frame_digest'])
    if submit_cmd=='propose':self.raw.write_text(json.dumps({'action':'propose','edits':[{'view':g['view_ids'][0],'first':2,'last':2,'new_lines':['green']}]}))
    else:self.raw.write_bytes(b'--- a/a.py\n+++ b/a.py\n@@ -2 +2 @@\n-blue\r\n+green\r\n')
    rc,denied=submit(g,retained['frame_digest'],extra);self.assertEqual(rc,3,denied);self.assertNotIn('diagnostic_patch',denied)
    rc,final=submit(g,extra=extra);self.assertEqual(rc,0,final);self.assertEqual(final['observed_checks'],0);self.assertFalse(final['original_written'])
    candidate=w.apply_patch(base,final['diagnostic_patch']);self.assertEqual(candidate.files['a.py'].data,b'one\r\ngreen\r\nlast\r\n')
    self.assertEqual(w.apply_patch(candidate,w.patch(candidate,current)),current);self.assertEqual(w.apply_patch(candidate,w.patch(candidate,base)),base)
    self.assertEqual(w.capture(self.repo,['a.py','guard.py'],['a.py']),base)
 def test_material_obligations_require_measurement(self):
  q=json.loads(self.c.read_bytes());q['change_obligations']=['user'];self.c.write_text(json.dumps(q))
  rc,r=self.cmd('diff-frame',*self.common);self.assertEqual(rc,3);self.assertNotIn('messages',r)

 def test_explicit_readonly_context_cli_retained_and_bound(self):
  guide='format=blue\r\nstyle=new\r\nlabel=규칙'.encode('utf8')
  (self.repo/'guard.py').write_bytes(guide);(self.repo/'b.py').write_bytes(b'style=old\n')
  contract=json.loads(self.c.read_bytes());contract['scope']['read_paths'].append('b.py');contract['scope']['edit_paths'].append('b.py')
  self.c.write_text(json.dumps(contract));base=w.capture(self.repo,['a.py','b.py','guard.py'],['a.py','b.py'])
  common=['--repo',str(self.repo),'--contract',str(self.c)]
  a=[*common,'--file','a.py','--context-file','guard.py']
  rc,f=self.cmd('diff-frame',*a);self.assertEqual(rc,0,f)
  self.assertEqual(f['status'],'unverified');self.assertEqual(f['source_bytes'],len(self.orig)+len(guide))
  self.assertEqual(f['context_files'],[dict(path='guard.py',bytes=len(guide),mode=base.files['guard.py'].mode,
                                          sha256=sha256(guide).hexdigest(),role='read_only')])
  self.assertTrue(f['messages'][1]['content'].endswith(guide.decode()))
  rc,x=self.cmd('import-diff',*common,'--file','a.py','--frame-digest',f['frame_digest'],'--action',str(self.raw))
  self.assertEqual(rc,3,x);self.assertNotIn('diagnostic_patch',x)
  rc,r=self.cmd('import-diff',*a,'--frame-digest',f['frame_digest'],'--action',str(self.raw))
  self.assertEqual(rc,0,r);self.assertEqual((r['observed_checks'],r['original_written']),(0,False))
  cur=w.apply_patch(base,r['diagnostic_patch']);self.assertEqual(cur.files['a.py'].data,b'one\r\nblue\r\nlast\r\n')
  prior=self.root/'retained.diff';prior.write_bytes(r['diagnostic_patch'].encode())
  b=[*common,'--file','b.py','--context-file','guard.py','--from-patch',str(prior),'--candidate-digest',r['candidate']]
  rc,g=self.cmd('diff-frame',*b);self.assertEqual(rc,0,g);self.assertEqual(g['context_files'],f['context_files'])
  self.raw.write_bytes(b'--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-style=old\n+style=new\n')
  rc,x=self.cmd('import-diff',*b,'--frame-digest',f['frame_digest'],'--action',str(self.raw))
  self.assertEqual(rc,3,x);self.assertNotIn('diagnostic_patch',x)
  rc,r2=self.cmd('import-diff',*b,'--frame-digest',g['frame_digest'],'--action',str(self.raw))
  self.assertEqual(rc,0,r2);self.assertEqual((r2['observed_checks'],r2['original_written']),(0,False))
  final=w.apply_patch(base,r2['diagnostic_patch']);self.assertEqual(final.files['b.py'].data,b'style=new\n')
  self.assertEqual(final.files['a.py'],cur.files['a.py']);self.assertEqual(final.files['guard.py'],base.files['guard.py'])
  self.assertEqual(w.apply_patch(final,w.patch(final,cur)),cur);self.assertEqual(w.apply_patch(final,w.patch(final,base)),base)
  self.assertEqual(w.capture(self.repo,['a.py','b.py','guard.py'],['a.py','b.py']),base)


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


class ExplicitReadOnlyContext(unittest.TestCase):
    def setUp(self):
        self.a=b'color=red\r\nstable=A\r\n'
        self.b=b'style=old\nstable=B\n'
        self.guide='format=blue\r\nstyle=new\r\nlabel=규칙'.encode('utf8')
        self.base=w.Snapshot({'a.txt':w.FileEntry(self.a,0o640),'b.txt':w.FileEntry(self.b,0o755),
                              'guide.txt':w.FileEntry(self.guide,0o444),'note.txt':w.FileEntry(b'note\n',0o400)},
                             frozenset(('a.txt','b.txt')))
        self.contract=Contract.from_request('Use the guide to change color and style.',
                  read_paths=list(self.base.files),edit_paths=sorted(self.base.editable))
        self.a_patch=b'--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-color=red\r\n+color=blue\r\n'
        self.b_patch=b'--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-style=old\n+style=new\n'
        self.guide_patch=b'--- a/guide.txt\n+++ b/guide.txt\n@@ -1 +1 @@\n-format=blue\r\n+format=red\r\n'

    def test_explicit_context_frame_and_retained_cumulative(self):
        base,c=self.base,self.contract
        legacy=diff_packet.render(base,base,c,['a.txt'])
        self.assertEqual(legacy,diff_packet.render(base,base,c,['a.txt'],context_paths=[]))
        self.assertNotIn('context_files',legacy)
        self.assertNotIn(self.guide.decode(),legacy['messages'][1]['content'])
        f=diff_packet.render(base,base,c,['a.txt'],context_paths=['guide.txt'])
        self.assertEqual(f['files'],legacy['files'])
        self.assertEqual(f['context_files'],[dict(path='guide.txt',bytes=len(self.guide),mode=0o444,
                         sha256=sha256(self.guide).hexdigest(),role='read_only')])
        self.assertIn('READ-ONLY CONTEXT FILE "guide.txt"',f['messages'][1]['content'])
        self.assertTrue(f['messages'][1]['content'].endswith(self.guide.decode()))
        self.assertEqual(f['source_bytes'],len(self.a)+len(self.guide))
        self.assertEqual(f['prompt_bytes'],sum(len(x['content'].encode()) for x in f['messages']))
        self.assertNotEqual(f['frame_digest'],legacy['frame_digest'])
        r=diff_packet.submit(base,base,c,['a.txt'],f['frame_digest'],self.a_patch,context_paths=['guide.txt'])
        cur=w.apply_patch(base,r['diagnostic_patch'])
        self.assertEqual(cur.files['a.txt'],w.FileEntry(b'color=blue\r\nstable=A\r\n',0o640))
        self.assertEqual(cur.files['b.txt'],base.files['b.txt'])
        self.assertEqual(cur.files['guide.txt'],base.files['guide.txt'])
        f2=diff_packet.render(base,cur,c,['b.txt'],context_paths=['guide.txt'])
        self.assertNotEqual(f2['frame_digest'],f['frame_digest'])
        self.assertEqual(f2['context_files'],f['context_files'])
        r2=diff_packet.submit(base,cur,c,['b.txt'],f2['frame_digest'],self.b_patch,context_paths=['guide.txt'])
        final=w.apply_patch(base,r2['diagnostic_patch'])
        self.assertEqual(final.files['a.txt'],cur.files['a.txt'])
        self.assertEqual(final.files['b.txt'],w.FileEntry(b'style=new\nstable=B\n',0o755))
        for p in ('guide.txt','note.txt'):
            self.assertEqual(final.files[p],base.files[p])
        self.assertEqual(final.digest,r2['candidate'])
        self.assertEqual(w.apply_patch(final,w.patch(final,cur)),cur)
        self.assertEqual(w.apply_patch(final,w.patch(final,base)),base)
        for report in (r,r2):
            self.assertEqual(report['hunk_receipt']['observed_checks'],0)
            self.assertFalse(report['hunk_receipt']['original_written'])
        self.assertEqual(r2['hunk_receipt']['file_modes'],{'b.txt':0o755})

    def test_context_selection_pin_and_edit_scope(self):
        base,c=self.base,self.contract
        for paths in (['guide.txt','guide.txt'],['a.txt'],['b.txt'],['outside.txt'],[[]]):
            with self.subTest(paths=paths):
                with self.assertRaisesRegex(ValueError,'distinct owner read-only context paths required'):
                    diff_packet.render(base,base,c,['a.txt'],context_paths=paths)
        with self.assertRaisesRegex(ValueError,'distinct fully authorized writable paths required'):
            diff_packet.render(base,base,c,[],context_paths=['guide.txt'])
        with self.assertRaisesRegex(ValueError,'distinct fully authorized writable paths required'):
            diff_packet.render(base,base,c,['guide.txt'])
        contexts=['guide.txt','note.txt']
        f=diff_packet.render(base,base,c,['a.txt'],context_paths=contexts)
        reversed_frame=diff_packet.render(base,base,c,['a.txt'],context_paths=list(reversed(contexts)))
        self.assertEqual([x['path'] for x in reversed_frame['context_files']],list(reversed(contexts)))
        self.assertNotEqual(f['frame_digest'],reversed_frame['frame_digest'])
        for changed in ([],['guide.txt'],list(reversed(contexts))):
            with self.assertRaisesRegex(ValueError,'stale or mismatched full-file frame digest'):
                diff_packet.submit(base,base,c,['a.txt'],f['frame_digest'],self.a_patch,context_paths=changed)
        for patch in (self.guide_patch,self.b_patch):
            with self.assertRaisesRegex(w.WorkspaceError,'ungranted or repeated file'):
                diff_packet.submit(base,base,c,['a.txt'],f['frame_digest'],patch,context_paths=contexts)
        for entry in (w.FileEntry(self.guide+b'!',0o444),w.FileEntry(self.guide,0o644)):
            drift=w.Snapshot({**base.files,'guide.txt':entry},base.editable)
            with self.assertRaisesRegex(ValueError,'protected input changed'):
                diff_packet.render(base,drift,c,['a.txt'],context_paths=contexts)
            with self.assertRaisesRegex(ValueError,'protected input changed'):
                diff_packet.submit(base,drift,c,['a.txt'],f['frame_digest'],self.a_patch,context_paths=contexts)

    def test_combined_context_existing_exact_caps(self):
        parts={'a.txt':w.FileEntry(b'x\n',0o644),**{f'g{i}.txt':w.FileEntry(b'x\n',0o444) for i in range(8)}}
        base=w.Snapshot(parts,frozenset(('a.txt',)))
        c=Contract.from_request('Bound complete display.',read_paths=list(parts),edit_paths=['a.txt'])
        contexts=list(parts)[1:]
        exact=diff_packet.render(base,base,c,['a.txt'],context_paths=contexts[:7])
        self.assertEqual(len(exact['files'])+len(exact['context_files']),8)
        with self.assertRaisesRegex(ValueError,'complete file selection limit exceeded'):
            diff_packet.render(base,base,c,['a.txt'],context_paths=contexts)
        guide=(b'x'*4095+b'\n')*7+b'x'*4093+b'\n'
        for extra in (b'',b'x'):
            parts={'a.txt':w.FileEntry(b'x\n',0o644),'g.txt':w.FileEntry(guide+extra,0o444)}
            s=w.Snapshot(parts,frozenset(('a.txt',)))
            c=Contract.from_request('Bound complete display.',read_paths=list(parts),edit_paths=['a.txt'])
            if extra:
                with self.assertRaisesRegex(ValueError,'complete source display limit exceeded'):
                    diff_packet.render(s,s,c,['a.txt'],context_paths=['g.txt'])
            else:
                self.assertEqual(diff_packet.render(s,s,c,['a.txt'],context_paths=['g.txt'])['source_bytes'],32768)
        parts={'a.txt':w.FileEntry(b'x\n',0o644),'g.txt':w.FileEntry(b'guide\n',0o444)}
        s=w.Snapshot(parts,frozenset(('a.txt',)))
        def context(intent):
            return Contract.from_request(intent,read_paths=list(parts),edit_paths=['a.txt'])
        small=diff_packet.render(s,s,context('x'),['a.txt'],context_paths=['g.txt'])
        n=diff_packet.MAX_FRAME-small['prompt_bytes']+1
        full=context('x'*n)
        f=diff_packet.render(s,s,full,['a.txt'],context_paths=['g.txt'])
        self.assertEqual(f['prompt_bytes'],65536)
        over=context('x'*(n+1))
        with self.assertRaisesRegex(ValueError,'complete model frame exceeds byte limit'):
            diff_packet.render(s,s,over,['a.txt'],context_paths=['g.txt'])
        with self.assertRaisesRegex(ValueError,'complete model frame exceeds byte limit'):
            diff_packet.submit(s,s,over,['a.txt'],f['frame_digest'],b'--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-x\n+y\n',context_paths=['g.txt'])


class StaticPublicCaseProjection(unittest.TestCase):
    """Identical declared public cases, without a runner or private case input."""
    PREFIX='Declared public cases (expected behavior; not observations): '
    LEGACY={
        'none.fresh.diff': ('e6b16296ac03d8a1e69ec037e035f2c52271219558c50c0937a52eab194a77b0','77ac8ea561f1dea252aa9330cd6093c6faa80c3aa048360fc6368d301b99392f',1150,40,[]),
        'none.fresh.sparse': ('b79aadeb3df9eaad55bd0832e6d357613b107381e6cfd9e57430ebe92373bd49','6251673fe2d895bd6c139fea0b045f481439cb7bc5bcfa7a3db87a4fa2e25282',2230,56,['r:eac6de32360eef415de4fab4']),
        'none.retained.diff': ('8ec25852b994cdca86b1f3dc3a571f64fcf10a2425e79416a60a7622b68b991f','72c31a3580d8949e529f0968108b67e7a2f86fd1f5f64a11d16dd275fd4a9cfc',1151,41,[]),
        'none.retained.sparse': ('45577ee0a7b89f1c2646bcaf97be61e0c4c84a6b7c522e8cb797464ff9f2daf6','0d7000a59980701e7c1dece4e9725becf60401b86f287db466e4971d9a09f3ac',2231,57,['r:3cba7e179fb018f36e2ae2a4']),
        'want2.fresh.diff': ('8b2c5388cefc6902fc6f05106f3d7c1ea08dc6021c68491d2c2aab3e6161536f','77ac8ea561f1dea252aa9330cd6093c6faa80c3aa048360fc6368d301b99392f',1150,40,[]),
        'want2.fresh.sparse': ('a88354f112fde0df3519d4b4e7748fff4b4be515cdd35ab7b75eab7f7a10e4c7','3c1a123f5c6402707983fe6da5eac9d62f0493a3de8391acb5f33ec500420db8',2230,56,['r:e544fa4171d4d90fac32d176']),
        'want2.retained.diff': ('55745e2204be35c5a3baeadf239136596a2878d921dcd7d425e7044219f85f39','72c31a3580d8949e529f0968108b67e7a2f86fd1f5f64a11d16dd275fd4a9cfc',1151,41,[]),
        'want2.retained.sparse': ('35e6807b0674523a3671d15d0b0a5f738982bc0a748bacdcc1d3fb8c6e3eaf98','2e306001b21c06adb246ab1dfdf7aca8b7c6a6916fe92d59338f5448c43479d5',2231,57,['r:cacc9a62780e56f70260ede0']),
        'want3.fresh.diff': ('52226e34bc0afdd1225d49118b897078e61cd1fb711ddeff3092dbe200d84179','77ac8ea561f1dea252aa9330cd6093c6faa80c3aa048360fc6368d301b99392f',1150,40,[]),
        'want3.fresh.sparse': ('d1dc0b0fde10920b57813d9a2e7722091fdf03a8cbe96e55410a6b1cc3e52873','707ad1ba6b920ef86b1d80bdb16b9b24165ddcd07fbdc6649c4d9ed90c6c04f1',2230,56,['r:114c107b76add188437da059']),
        'want3.retained.diff': ('6f4b8b5b6b8fbb413f9f0a65da4ed0370a711976ad826ca7a4e3b40db0742d1a','72c31a3580d8949e529f0968108b67e7a2f86fd1f5f64a11d16dd275fd4a9cfc',1151,41,[]),
        'want3.retained.sparse': ('eb678bb292d4016d729131c1cc5b72ffaf9285704fd6bb94dffdc249649664f1','14d2b28dcea33b6c644711bf4b9b1bcae8380023f37b7bd77d516b32fc594ef2',2231,57,['r:6ab684b3bf542ceda10e9b5b']),
    }

    def setUp(self):
        P='a.py';G='guide.py';intent='Change only selected value; keep surrounding source.'
        raw='# prefix 설정\r\nvalue = red\r\n# suffix\r\n'.encode();a=raw.index(b'red')
        self.base=w.Snapshot({P:w.FileEntry(raw,0o640),G:w.FileEntry(b'guide read only\n',0o444)},frozenset({P}))
        self.current=w.Snapshot({**self.base.files,P:w.FileEntry(raw.replace(b'red',b'blue',1),0o640)},self.base.editable)
        region=EditRegion(P,a,a+3,self.base.files[P].digest,self.base.files[P].mode,'replace','request')
        scope=Permission((P,G),(P,),(region,))
        sources=(Source('request','owner',intent),Source('extra','owner','보존: leave comments unchanged.'),
                 Source('repo-evidence','repo','REPO_SOURCE_NOT_SHOWN',locator='guide.py:1',approved_by='request'),
                 Source('advisory','model','MODEL_SOURCE_NOT_SHOWN'))
        cases=(Case('wanted','change',('python',P),'request',stdin='한글 😀\n',stdout='{"z":2,"a":true}\n',stderr='',exit_code=0,compare='ordered_json'),
               Case('capture','preserve',('python',P),'request',stdin='capture',capture=('stdout','exit_code'),allow_error=True,compare='ordered_json'),
               Case('fuel','preserve',('python',P),'extra',stdin='fuel',stdout='steady\n',exit_code=0,guest_fuel_cap=1234),
               Case('approved','preserve',('python',P),'repo-evidence',stdin='approved',stdout='repo expectation\n',exit_code=0),
               Case('optional','change',('python',P),'advisory',stdin='advisory',stdout='optional expectation\n',required=False))
        self.contracts={'none':Contract(intent,scope,sources),'want2':Contract(intent,scope,sources,cases),
                        'want3':Contract(intent,scope,sources,(replace(cases[0],stdout='{"z":3,"a":true}\n'),*cases[1:]))}
        self.routes=(('sparse',range_packet,[(P,1,3),(G,1,1)],'Explicit current source windows'),
                     ('diff',diff_packet,[P],'Complete authorized file source'))
        self.states=(('fresh',self.base),('retained',self.current))

    def explicit_expected(self,value):
        def row(id,kind,stdin,stdout=None,stderr=None,exit_code=None,compare='exact',required=True,**extra):
            return dict(id=id,kind=kind,argv=['python','a.py'],stdin=stdin,stdout=stdout,stderr=stderr,
                        exit_code=exit_code,compare=compare,required=required,**extra)
        return [row('wanted','change','한글 😀\n',stdout='{"z":'+str(value)+',"a":true}\n',stderr='',exit_code=0,compare='ordered_json'),
                row('capture','preserve','capture',compare='ordered_json',capture=['exit_code','stdout'],allow_error=True,
                    source_of_expected='independently pinned original observations'),
                row('fuel','preserve','fuel',stdout='steady\n',exit_code=0,guest_fuel_cap=1234),
                row('approved','preserve','approved',stdout='repo expectation\n',exit_code=0),
                row('optional','change','advisory',stdout='optional expectation\n',required=False)]

    def action(self,route,frame,state):
        if route=='sparse':return json.dumps({'action':'propose','edits':[{'view':frame['view_ids'][0],'first':2,'last':2,'new_lines':['value = green']}]})
        old=b'red' if state=='fresh' else b'blue'
        return b'--- a/a.py\n+++ b/a.py\n@@ -2 +2 @@\n-value = '+old+b'\r\n+value = green\r\n'

    def test_explicit_cases_fresh_retained_same_projection_and_exact_legacy_source(self):
        for key,value in [('want2',2),('want3',3)]:
            c=self.contracts[key];expected=self.explicit_expected(value)
            # Compare to explicit fixture semantics as well as the shared
            # existing projection, including capture selectors, fuel and optional cases.
            self.assertEqual(json.loads(json.dumps(engine._visible_cases(c))),expected)
            for state,current in self.states:
                for route,mod,selection,source_header in self.routes:
                    with self.subTest(key=key,state=state,route=route):
                        old_pin,old_user,old_cost,old_source,old_views=self.LEGACY[f'{key}.{state}.{route}']
                        f=mod.render(self.base,current,c,selection);text=f['messages'][1]['content']
                        self.assertEqual(text.count(self.PREFIX),1);line=self.PREFIX+text.split(self.PREFIX,1)[1].split('\n',1)[0]+'\n'
                        self.assertEqual(json.loads(line[len(self.PREFIX):]),expected)
                        self.assertLess(text.index(line),text.index(source_header))
                        self.assertNotIn('REPO_SOURCE_NOT_SHOWN',text);self.assertNotIn('MODEL_SOURCE_NOT_SHOWN',text)
                        self.assertEqual(sha256(text.replace(line,'',1).encode()).hexdigest(),old_user)
                        self.assertEqual(f['prompt_bytes'],old_cost+len(line.encode()))
                        self.assertEqual(f['prompt_bytes'],sum(len(m['content'].encode()) for m in f['messages']))
                        self.assertEqual(f['source_bytes'],old_source);self.assertEqual(f.get('view_ids',[]),old_views)
                        self.assertNotEqual(f['frame_digest'],old_pin)
                        action=self.action(route,f,state)
                        with self.assertRaisesRegex(ValueError,'stale or mismatched'):
                            mod.submit(self.base,current,c,selection,old_pin,action)
                        result=mod.submit(self.base,current,c,selection,f['frame_digest'],action)
                        candidate=w.apply_patch(self.base,result['diagnostic_patch'])
                        self.assertEqual(candidate.files['a.py'].data,self.base.files['a.py'].data.replace(b'red',b'green',1))
                        self.assertEqual(candidate.files['guide.py'],self.base.files['guide.py'])
                        self.assertEqual(w.apply_patch(candidate,w.patch(candidate,current)),current)
                        self.assertEqual(w.apply_patch(candidate,w.patch(candidate,self.base)),self.base)

    def test_no_case_legacy_frame_bytes_fresh_and_retained_both_routes(self):
        c=self.contracts['none']
        for state,current in self.states:
            for route,mod,selection,_ in self.routes:
                with self.subTest(state=state,route=route):
                    pin,user,cost,source,views=self.LEGACY[f'none.{state}.{route}']
                    f=mod.render(self.base,current,c,selection)
                    self.assertNotIn(self.PREFIX,f['messages'][1]['content'])
                    self.assertEqual((f['frame_digest'],sha256(f['messages'][1]['content'].encode()).hexdigest(),f['prompt_bytes'],f['source_bytes'],f.get('view_ids',[])),(pin,user,cost,source,views))

        # Exact pre-optimization frame pins at the 16-window limit. Count
        # real Snapshot digest getter calls by identity, not elapsed time.
        target,guide='a.txt','guide.txt'
        raw=b''.join(f'row {n:02d}\r\n'.encode() for n in range(1,17))
        base=w.Snapshot({target:w.FileEntry(raw,0o640),guide:w.FileEntry(b'reference\n',0o444)},frozenset({target}))
        current=w.Snapshot({**base.files,target:w.FileEntry(raw.replace(b'row 01',b'new 01',1),0o640)},base.editable)
        c=Contract.from_request('Change the selected rows, preserving the reference.',read_paths=[target,guide],edit_paths=[target])
        windows=[(target,n,n) for n in range(1,17)]
        getter=w.Snapshot.digest.fget
        calls=[]
        def counted(tree):
            calls.append(tree)
            return getter(tree)
        for state,cur,pin,user,view_pin,base_calls in (
                ('fresh',base,'daad4617580e3613ec1ef06cf884663e59d5141f1599721cab82fa7d6b1f5c35',
                 '03cc03a4cbb9d15a6b30727e257bdce62f06cb07a17d66bd8144f00a7a689701',
                 '98fd6cb0ccd1ae86e32dfeb9964aca53b2f5666d4d2000bc8b9a7f566cfcf2a8',18),
                ('retained',current,'1f6880433a9d39808de39372b923112fb5ddf8a8ba4537149638ff18ecab91a4',
                 '3e4a0942741725027c37225fc37e2ae97679ee77f53db1cf14177627fcdec716',
                 'b12500a12b74620608c4bcf46c8f266cd22cbcb03d288abd50f0195f31597acf',1)):
            with self.subTest(state=state,windows=16):
                calls.clear()
                with patch.object(w.Snapshot,'digest',property(counted)):
                    f=range_packet.render(base,cur,c,windows)
                self.assertEqual(len(calls),18)
                self.assertEqual(sum(tree is base for tree in calls),base_calls)
                self.assertEqual(sum(tree is cur for tree in calls),18 if cur is base else 17)
                self.assertEqual((f['frame_digest'],sha256(f['messages'][1]['content'].encode()).hexdigest(),
                                  f['prompt_bytes'],f['source_bytes']),(pin,user,7549,128))
                self.assertEqual(len(f['view_ids']),16)
                self.assertEqual(sha256(json.dumps(f['view_ids'],separators=(',',':')).encode()).hexdigest(),view_pin)
                self.assertEqual(f['view_ids'],[row['view_id'] for row in f['windows']])

        for selected,reason,count in (
                ([(guide,1,1)],'no writable range views issued',0),
                ([(guide,1,1),('missing.txt',1,1)],'invalid window path or physical row range',0),
                ([(target,1,1),(target,1,1)],'overlapping or repeated windows',2)):
            with self.subTest(early_refusal=reason):
                calls.clear()
                with patch.object(w.Snapshot,'digest',property(counted)):
                    with self.assertRaisesRegex(ValueError,reason):
                        range_packet.render(base,base,c,selected)
                self.assertEqual(len(calls),count)

    def test_case_stdout_counts_exact_frame_limit_both_routes_and_replay(self):
        initial=replace(self.contracts['none'],cases=(Case('bound','change',('python','a.py'),'request',stdout='x'),))
        for state,current in self.states:
            for route,mod,selection,_ in self.routes:
                with self.subTest(state=state,route=route):
                    f=mod.render(self.base,current,initial,selection)
                    count=mod.MAX_FRAME-f['prompt_bytes']+1
                    full=replace(initial,cases=(replace(initial.cases[0],stdout='x'*count),))
                    cap=mod.render(self.base,current,full,selection)
                    self.assertEqual(cap['prompt_bytes'],65536)
                    self.assertEqual(cap['prompt_bytes'],sum(len(m['content'].encode()) for m in cap['messages']))
                    # The last byte comes from the declared case, not source.
                    self.assertEqual(json.loads(cap['messages'][1]['content'].split(self.PREFIX,1)[1].split('\n',1)[0])[0]['stdout'],'x'*count)
                    action=self.action(route,cap,state)
                    r=mod.submit(self.base,current,full,selection,cap['frame_digest'],action)
                    candidate=w.apply_patch(self.base,r['diagnostic_patch'])
                    self.assertEqual(w.apply_patch(candidate,w.patch(candidate,current)),current)
                    self.assertEqual(w.apply_patch(candidate,w.patch(candidate,self.base)),self.base)
                    overflow=replace(full,cases=(replace(full.cases[0],stdout='x'*(count+1)),))
                    with self.assertRaisesRegex(ValueError,'frame exceeds byte limit'):mod.render(self.base,current,overflow,selection)
                    with self.assertRaisesRegex(ValueError,'frame exceeds byte limit'):mod.submit(self.base,current,overflow,selection,cap['frame_digest'],action)

if __name__=='__main__':unittest.main()
