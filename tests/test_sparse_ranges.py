"""Sparse native CLI only: inert data, never a model, guest or subject interpreter."""
import contextlib
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import cli, line_edits as le, range_packet, workspace as w
from harness.contract import Contract
from harness.model import NativeEditError


def sha(data):
    return hashlib.sha256(data).hexdigest()


class NativeSparseRangeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / 'subject'
        self.repo.mkdir()
        self.paths = ['alpha.py', 'beta.py', 'guard.py']
        self.edits = self.paths[:2]
        self.contents = {}
        self.physical = {}
        self.modes = {'alpha.py': 0o640, 'beta.py': 0o750, 'guard.py': 0o444}
        for p in self.edits:
            # Distinct large context and two duplicate local values. Alpha has
            # mixed CRLF/LF; beta's final line is deliberately unterminated.
            tag = p[0]
            rows = []
            for i in range(1, 431):
                body = f'# {tag} row {i:04d} unrelated source {i * 13:06d} exact protected padding'.encode()
                if i in (101, 301):
                    body = ('setting = "한글"' if p == 'alpha.py' else 'setting = "雪"').encode()
                if i == 401:
                    body = b'# OMITTED-SENTINEL'
                sep = b'\r\n' if p == 'alpha.py' and i % 2 else b'\n'
                if p == 'beta.py' and i == 430:
                    sep = b''
                rows.append((body, sep))
            self.physical[p] = rows
            self.contents[p] = b''.join(b+s for b,s in rows)
        self.physical['guard.py'] = [(b'# hidden guard',b'\n'),('# 보호된 문맥'.encode(),b'\r\n')]
        self.contents['guard.py'] = b''.join(b+s for b,s in self.physical['guard.py'])
        for p, content in self.contents.items():
            f = self.repo / p
            f.write_bytes(content)
            os.chmod(f,self.modes[p])
        self.intent = 'Replace only the specific two displayed settings; preserve every other byte.'
        self.contract = self.root / 'contract.json'
        self.contract.write_text(json.dumps({
            'version':1, 'intent':self.intent,
            'scope':{'read_paths':self.paths,'edit_paths':self.edits},
            'sources':[{'id':'owner','origin':'owner','text':self.intent}],
            'cases':[{'id':i,'kind':k,'source_id':'owner','required':True,'argv':['python','alpha.py'],
                      'stdin':i,'exit_code':0,'stdout':'yes\n','stderr':''}
                     for i,k in [('new','change'),('keep','preserve')]],
        }))
        self.common = ['--repo',str(self.repo),'--contract',str(self.contract)]
        self.windows = [('alpha.py',99,103),('beta.py',299,303),('guard.py',2,2)]
        self.base = w.capture(self.repo,self.paths,self.edits)
        self.action = self.root / 'action.json'
        self.assertGreater(sum(len(self.contents[p]) for p in self.edits),32768)
        self.assertLess(sum(map(len,self.contents.values())),131072)

    def cmd(self, *args):
        stream=io.StringIO()
        # Invoking the native public CLI, not any subject or adapter. If an
        # accidental measured branch is reached, fail rather than run a guest.
        with contextlib.redirect_stdout(stream), patch(
                'harness.python_wasi.PythonWasiRunner',side_effect=AssertionError('unexpected VM invocation')):
            rc=cli.main(list(args))
        out=json.loads(stream.getvalue())
        return rc,out

    @staticmethod
    def args_for(windows):
        return [x for p,first,last in windows for x in ('--window',p,str(first),str(last))]

    def frame(self, windows=None, *extra):
        return self.cmd('frame',*self.common,*self.args_for(self.windows if windows is None else windows),*extra)

    def propose(self, frame, edits, *, windows=None, extra=(), digest=None):
        self.action.write_text(json.dumps({'action':'propose','edits':edits},ensure_ascii=False))
        return self.cmd('propose',*self.common,*self.args_for(self.windows if windows is None else windows),
                        '--base-digest',frame['base'],'--contract-digest',frame['contract'],
                        '--frame-digest',frame['frame_digest'] if digest is None else digest,
                        '--action',str(self.action),*extra)

    def unchanged(self):
        self.assertEqual(w.capture(self.repo,self.paths,self.edits),self.base)
        for p in self.paths:
            self.assertEqual((self.repo/p).read_bytes(),self.contents[p])
            self.assertEqual(stat.S_IMODE((self.repo/p).stat().st_mode),self.modes[p])

    def deny(self, rc, report):
        self.assertEqual(rc,3,report)
        self.assertEqual(report['status'],'unverified')
        self.assertNotIn('diagnostic_patch',report)
        self.assertNotIn('patch',report)

    def assert_frame(self, frame):
        self.assertEqual((frame['status'],frame['reason'],frame['observed_checks']),('unverified','sparse_range_frame',0))
        self.assertFalse(frame['original_written'])
        self.assertEqual(frame['candidate'],self.base.digest)
        self.assertEqual(frame['prompt_bytes'],sum(len(x['content'].encode('utf8')) for x in frame['messages']))
        self.assertEqual(len(frame['windows']),3)
        self.assertEqual(frame['view_ids'],[m['view_id'] for m in frame['windows'] if m['writable']])
        self.assertEqual(len(frame['view_ids']),2)
        text=frame['messages'][1]['content']
        self.assertNotIn('OMITTED-SENTINEL',text)
        self.assertNotIn('# hidden guard',text)
        terminators={'LF':b'\n','CRLF':b'\r\n','CR':b'\r','EOF':b''}
        total=0
        for item,(path,first,last) in zip(frame['windows'],self.windows):
            expected=self.physical[path][first-1:last]
            prior=b''.join(body+end for body,end in self.physical[path][:first-1])
            expected_raw=b''.join(body+end for body,end in expected)
            total+=len(expected_raw)
            self.assertEqual((item['path'],item['first'],item['last']),(path,first,last))
            self.assertEqual((item['start'],item['stop'],item['bytes']),(len(prior),len(prior)+len(expected_raw),len(expected_raw)))
            self.assertEqual((item['sha256'],item['file_sha256'],item['mode']),(sha(expected_raw),sha(self.contents[path]),self.modes[path]))
            self.assertEqual(item['writable'],path in self.edits)
            if path not in self.edits:
                self.assertIsNone(item['view_id'])
            # Numbered logical rows + independently declared exact terminators
            # must reconstruct raw source, including Unicode and mixed CRLF.
            header='[WINDOW '+json.dumps(item,ensure_ascii=True,separators=(',',':'),sort_keys=True)+']\n'
            self.assertEqual(text.count(header),1)
            block=text.split(header,1)[1].split('\n')
            row_text=block[1:1+len(expected)]
            endings=[terminators[label] for label,n in item['terminators'] for _ in range(n)]
            self.assertEqual(len(row_text),len(endings))
            rebuilt=[]
            for i,(line,end) in enumerate(zip(row_text,endings),1):
                self.assertTrue(line.startswith(f'{i}|'))
                rebuilt.append(line[len(f'{i}|'):].encode()+end)
            self.assertEqual(b''.join(rebuilt),expected_raw)
        self.assertEqual(frame['source_bytes'],total)
        self.assertLess(frame['source_bytes'],1000)
        self.assertNotIn('allowed_paths',frame)
        self.assertNotIn('unified_paths',frame)

    def legal(self, f, rows=('setting = "새 값"','setting = "新值"')):
        return [dict(view=v,first=3,last=3,new_lines=[row]) for v,row in zip(f['view_ids'],rows)]

    def test_add_before_and_after_retains_selected_rows_inside_owner_grants(self):
        intent='Add # note before alpha row 101 and after beta row 301. Keep every existing byte.'
        grants=[]; expected=dict(self.base.files)
        for p,n,before in [('alpha.py',101,True),('beta.py',301,False)]:
            physical=self.physical[p]
            pos=sum(len(body)+len(end) for body,end in physical[:n-1])
            body,end=physical[n-1]
            if not before:
                pos+=len(body)+len(end)
            raw=self.contents[p]
            grants.append(dict(path=p,start=pos,stop=pos,source_sha256=sha(raw),
                               mode=self.modes[p],operation='insert',source_id='owner'))
            expected[p]=w.FileEntry(raw[:pos]+b'# note'+end+raw[pos:],self.modes[p])
        self.contract.write_text(json.dumps({'version':1,'intent':intent,
            'scope':{'read_paths':self.paths,'edit_paths':self.edits,'edit_regions':grants},
            'sources':[{'id':'owner','origin':'owner','text':intent}]}))
        rc,f=self.frame();self.assertEqual(rc,0,f)
        policy=f['messages'][0]['content']; source=f['messages'][1]['content']
        self.assertIn('To insert, set first=last; keep the exact row first to add after, or last to add before.',policy)
        self.assertIn('For deletion, include and keep an adjacent row when compatible.',policy)
        self.assertIn('a nonempty array, one string per physical row ("" for blank); no CR/LF/NUL or N| labels.',policy)
        # Each writable window's third relative row; copy from the actual issued display.
        edits=[]
        for v,before in zip(f['view_ids'],(True,False)):
            row=source.split('['+v+' ',1)[1].splitlines()[3]
            self.assertTrue(row.startswith('3|'))
            original=row[2:]
            edits.append(dict(view=v,first=3,last=3,
                              new_lines=['# note',original] if before else [original,'# note']))
        rc,r=self.propose(f,edits);self.assertEqual(rc,0,r)
        self.assertEqual((r['status'],r['observed_checks'],r['original_written']),('unverified',0,False))
        changed=w.apply_patch(self.base,r['diagnostic_patch'])
        self.assertEqual(changed,w.Snapshot(expected,self.base.editable))
        inverse=w.patch(changed,self.base)
        self.assertEqual(sha(inverse.encode()),r['inverse_sha256'])
        self.assertEqual(w.apply_patch(changed,inverse),self.base)
        # Retaining the old row does not authorize the other side of its boundary.
        self.deny(*self.propose(f,[dict(edits[0],new_lines=edits[0]['new_lines'][::-1]),edits[1]]))
        self.unchanged()

    def row_bounds(self, path, first, last):
        rows=self.physical[path]
        start=sum(len(body)+len(end) for body,end in rows[:first-1])
        return start,start+sum(len(body)+len(end) for body,end in rows[first-1:last])

    def grant_rows(self, grants):
        # Both editable files must have an explicit owner grant. Coordinates
        # are independently derived from the original physical fixture rows.
        doc=json.loads(self.contract.read_bytes())
        rows=[]
        for p,start,stop,operation in grants:
            rows.append(dict(path=p,start=start,stop=stop,source_sha256=sha(self.contents[p]),
                             mode=self.modes[p],operation=operation,source_id='owner'))
        doc['scope']['edit_regions']=rows
        self.contract.write_text(json.dumps(doc))
        return cli.load_contract(self.contract)

    def test_disjoint_only_and_mixed_owner_windows_are_read_context(self):
        a,b=self.row_bounds('alpha.py',101,101)
        c,d=self.row_bounds('beta.py',301,301)
        contract=self.grant_rows([('alpha.py',a,b,'replace'),('beta.py',c,d,'replace')])
        far=[('alpha.py',20,20),('guard.py',2,2)]
        rc,r=self.frame(far)
        self.deny(rc,r);self.assertIn('no writable range views issued',r['reason'])
        self.assertNotIn('messages',r);self.assertNotIn('view_ids',r)
        windows=[far[0],('alpha.py',100,102),('beta.py',301,301),far[1]]
        rc,f=self.frame(windows);self.assertEqual(rc,0,f)
        self.assertEqual([x['writable'] for x in f['windows']],[False,True,True,False])
        self.assertEqual(f['view_ids'],[f['windows'][i]['view_id'] for i in (1,2)])
        for i in (0,3):
            item=f['windows'][i];path,first,last=windows[i]
            begin,end=self.row_bounds(path,first,last)
            self.assertIsNone(item['view_id'])
            self.assertEqual((item['start'],item['stop'],item['sha256']),
                             (begin,end,sha(self.contents[path][begin:end])))
            text=f['messages'][1]['content']
            header='[WINDOW '+json.dumps(item,ensure_ascii=True,separators=(',',':'),sort_keys=True)+']\n'
            self.assertIn(header+'[read-only context; no edit view ID]\n1|'+self.physical[path][first-1][0].decode(),text)
        # Even a correctly shaped ID for the now-disjoint source is not issued.
        start,stop=self.row_bounds('alpha.py',20,20)
        disjoint_id=le.issue(self.base,contract,self.base.digest,'alpha.py',start,stop).id
        self.assertNotIn(disjoint_id,f['view_ids'])
        self.deny(*self.propose(f,[dict(view=disjoint_id,first=1,last=1,new_lines=['# forbidden'])],windows=windows))
        # A mixed window still displays protected neighbors. Final interval
        # enforcement must reject modifying those bytes through a valid ID.
        ID=f['view_ids'][0]
        rc,r=self.propose(f,[dict(view=ID,first=1,last=1,new_lines=['# forbidden'])],windows=windows)
        self.deny(rc,r);self.assertIn('owner_region_protected_bytes_changed',r['reason'])
        rc,r=self.propose(f,[dict(view=ID,first=2,last=2,new_lines=['setting = "new"'])],windows=windows)
        self.assertEqual(rc,0,r)
        changed=w.apply_patch(self.base,r['diagnostic_patch'])
        self.assertEqual(changed.files['alpha.py'].data,
                         self.contents['alpha.py'][:a]+b'setting = "new"'+self.physical['alpha.py'][100][1]+self.contents['alpha.py'][b:])
        self.assertEqual(changed.files['beta.py'],self.base.files['beta.py'])
        self.assertEqual(changed.files['guard.py'],self.base.files['guard.py'])
        self.assertEqual(w.apply_patch(changed,w.patch(changed,self.base)),self.base)
        # Owner path-only contracts retain their previous writable surface.
        doc=json.loads(self.contract.read_bytes());del doc['scope']['edit_regions'];self.contract.write_text(json.dumps(doc))
        rc,legacy=self.frame(windows);self.assertEqual(rc,0,legacy)
        self.assertEqual([x['writable'] for x in legacy['windows']],[True,True,True,False])
        self.unchanged()

    def test_owner_windows_touch_nonempty_and_insertion_boundaries(self):
        a,b=self.row_bounds('alpha.py',101,101)
        c,d=self.row_bounds('beta.py',301,301)
        self.grant_rows([('alpha.py',a,b,'replace'),('beta.py',c,d,'replace')])
        windows=[('alpha.py',n,n) for n in range(99,104)]
        rc,f=self.frame(windows);self.assertEqual(rc,0,f)
        self.assertEqual([x['writable'] for x in f['windows']],[False,True,True,True,False])
        self.assertEqual((f['windows'][1]['stop'],f['windows'][3]['start']),(a,b))
        for idx in (1,3):
            rc,r=self.propose(f,[dict(view=f['windows'][idx]['view_id'],first=1,last=1,
                                      new_lines=['# protected neighbor'])],windows=windows)
            self.deny(rc,r);self.assertIn('owner_region_protected_bytes_changed',r['reason'])
        for boundary,left,right in ((c,300,301),(d,301,302)):
            with self.subTest(insertion_point=boundary):
                self.grant_rows([('alpha.py',a,b,'replace'),('beta.py',boundary,boundary,'insert')])
                windows=[('beta.py',n,n) for n in (left-1,left,right,right+1)]
                rc,f=self.frame(windows);self.assertEqual(rc,0,f)
                self.assertEqual([x['writable'] for x in f['windows']],[False,True,True,False])
                self.assertEqual((f['windows'][1]['stop'],f['windows'][2]['start']),(boundary,boundary))
                # Both touching sides can legally insert at the same point
                # while retaining the original selected LF-terminated row.
                for i,n in ((1,left),(2,right)):
                    original=self.physical['beta.py'][n-1][0].decode()
                    replacement=[original,'# note'] if i==1 else ['# note',original]
                    rc,r=self.propose(f,[dict(view=f['windows'][i]['view_id'],first=1,last=1,
                                              new_lines=replacement)],windows=windows)
                    self.assertEqual(rc,0,r)
                    changed=w.apply_patch(self.base,r['diagnostic_patch'])
                    self.assertEqual(changed.files['beta.py'].data,
                                     self.contents['beta.py'][:boundary]+b'# note\n'+self.contents['beta.py'][boundary:])
                    self.assertEqual(w.apply_patch(changed,w.patch(changed,self.base)),self.base)
                self.unchanged()

    def test_retained_owner_windows_use_current_not_original_stop(self):
        a,b=self.row_bounds('alpha.py',101,101)
        for first,last,replacement,windows,writable,selected in (
                (301,301,['# inserted one','# inserted two','# inserted three'],
                 [300,301,303,304,305],[True,True,True,True,False],303),
                (300,302,['# short replacement'],
                 [299,300,301,302,303],[True,True,True,False,False],300)):
            with self.subTest(first=first,last=last):
                c,d=self.row_bounds('beta.py',first,last)
                self.grant_rows([('alpha.py',a,b,'replace'),('beta.py',c,d,'replace')])
                initial=[('beta.py',first,last)]
                rc,f=self.frame(initial);self.assertEqual(rc,0,f)
                rc,r=self.propose(f,[dict(view=f['view_ids'][0],first=1,last=last-first+1,new_lines=replacement)],windows=initial)
                self.assertEqual(rc,0,r)
                current=w.apply_patch(self.base,r['diagnostic_patch'])
                expected=b''.join(row.encode()+b'\n' for row in replacement)
                self.assertEqual(current.files['beta.py'].data,self.contents['beta.py'][:c]+expected+self.contents['beta.py'][d:])
                retained=self.root/'retained-owner.diff';retained.write_bytes(r['diagnostic_patch'].encode())
                extra=['--from-patch',str(retained),'--candidate-digest',current.digest]
                refreshed=[('beta.py',n,n) for n in windows]
                rc,g=self.frame(refreshed,*extra);self.assertEqual(rc,0,g)
                self.assertEqual([x['writable'] for x in g['windows']],writable)
                self.assertEqual(g['candidate'],current.digest)
                self.assertNotEqual(g['frame_digest'],f['frame_digest'])
                self.assertFalse(set(f['view_ids'])&set(g['view_ids']))
                row=g['windows'][windows.index(selected)]
                self.assertTrue(row['writable'])
                text='# refined retained source'
                if first==last:
                    # Positive overlap occurs *beyond* the original owner stop.
                    self.assertGreater(row['start'],d)
                rc,last_result=self.propose(g,[dict(view=row['view_id'],first=1,last=1,new_lines=[text])],
                                             windows=refreshed,extra=extra)
                self.assertEqual(rc,0,last_result)
                final=w.apply_patch(self.base,last_result['diagnostic_patch'])
                raw=current.files['beta.py'].data
                self.assertEqual(final.files['beta.py'].data,raw[:row['start']]+text.encode()+b'\n'+raw[row['stop']:])
                self.assertEqual(w.apply_patch(final,w.patch(final,current)),current)
                self.assertEqual(w.apply_patch(final,w.patch(final,self.base)),self.base)
                self.unchanged()

    def test_actual_two_file_frame_reconstructs_bytes_and_roundtrip(self):
        rc,f=self.frame()
        self.assertEqual(rc,0,f)
        self.assert_frame(f)
        self.assertEqual(self.frame()[1]['frame_digest'],f['frame_digest'])
        rc,r=self.propose(f,self.legal(f))
        self.assertEqual((rc,r['status'],r['reason'],r['observed_checks']),(0,'unverified','diagnostic_proposal_only',0),r)
        self.assertFalse(r['original_written'])
        self.assertNotIn('patch',r)
        self.assertEqual(r['previous_candidate'],self.base.digest)
        self.assertEqual(sha(r['diagnostic_patch'].encode()),r['diagnostic_patch_sha256'])
        changed=w.apply_patch(self.base,r['diagnostic_patch'])
        self.assertEqual(changed.digest,r['candidate'])
        for p,absolute,row in [('alpha.py',101,'setting = "새 값"'),('beta.py',301,'setting = "新值"')]:
            expectation=list(self.physical[p]);expectation[absolute-1]=(row.encode(),expectation[absolute-1][1])
            self.assertEqual(changed.files[p].data,b''.join(b+s for b,s in expectation))
            self.assertEqual(changed.files[p].mode,self.modes[p])
        self.assertEqual(changed.files['guard.py'],self.base.files['guard.py'])
        inv=w.patch(changed,self.base)
        self.assertEqual(sha(inv.encode()),r['inverse_sha256'])
        self.assertEqual(w.apply_patch(changed,inv),self.base)
        self.assertEqual(r['range_receipt']['local_inverse_sha256'],r['inverse_sha256'])
        self.unchanged()

        # Exact old full-report pins from the released implementation, not
        # merely patch equality or elapsed time. Exercise the fresh identity
        # branch, distinct equal snapshots, retained edits and canonical caps.
        def snapshot(files):
            return w.Snapshot({p:w.FileEntry(raw,0o444 if p=='guide.txt' else 0o640) for p,raw in files.items()},
                              frozenset(p for p in files if p!='guide.txt'))
        def basic(raw):
            return snapshot({'a.txt':raw,'b.txt':b'old\n','guide.txt':b'reference\n'})
        def contract(base):
            return Contract.from_request('Edit selected data; preserve all other source.',
                                         read_paths=sorted(base.files),edit_paths=sorted(base.editable))
        def wire(f,row):
            return json.dumps({'action':'propose','edits':[dict(view=v,first=1,last=1,new_lines=[row])
                                                          for v in f['view_ids']]})
        base=basic(b'head\r\nred\r\nlast\r\n')
        eof=basic(b'head\r\nred')
        equal=w.Snapshot(dict(base.files),base.editable)
        self.assertEqual(equal,base);self.assertIsNot(equal,base)
        retained=w.Snapshot({**base.files,'b.txt':w.FileEntry(b'prior\n',0o640)},base.editable)
        before=b'# independently authored fixed neutral rows\n'*210+b'flag = "before"\n'+b'# untouched bytes follow\n'*150
        repetitive=snapshot({**{f'p{i}.txt':before for i in range(5)},'guide.txt':b'reference\n'})
        long=b'# '+b'x'*7697+b'\n'
        near=snapshot({**{f'p{i}.txt':long for i in range(3)},'guide.txt':b'reference\n'})
        cases=[
            ('fresh-crlf',base,base,[('a.txt',2,2)],'green',b'head\r\ngreen\r\nlast\r\n',
             'c2e44406b0c5345dcee7ff589826447428f269262032def4160cb0e6127f7cfa',
             'e9a041e83e75e86762d5f24cb9f0df59129cfe56e047f163c106b39d835b2808',68,2),
            ('fresh-eof',eof,eof,[('a.txt',2,2)],'green',b'head\r\ngreen',
             '536241540446941409f4930e71b2cb014946935a978af0a29df16ab8eeb41691',
             'fa9c058a710e8578025943fc68e9ebfe4102e86987d4e41c6c48cdd7c0d52b6a',115,2),
            ('equal-distinct',base,equal,[('a.txt',2,2)],'green',b'head\r\ngreen\r\nlast\r\n',
             'c2e44406b0c5345dcee7ff589826447428f269262032def4160cb0e6127f7cfa',
             'e9a041e83e75e86762d5f24cb9f0df59129cfe56e047f163c106b39d835b2808',68,4),
            ('retained',base,retained,[('a.txt',2,2)],'green',b'head\r\ngreen\r\nlast\r\n',
             'f2c9cb540d11dc92aff012fc02ea3a5ba51e79c66236ad947c8f516994def4c5',
             '2f52751a6d4a0295d3ffe4acb230a1e58939be8c1afcc6fce4cef6f3990cfd82',116,4),
            ('repetitive',repetitive,repetitive,[(f'p{i}.txt',211,211) for i in range(5)],
             'flag = "after"',before.replace(b'flag = "before"',b'flag = "after"'),
             'd28e881159b26d61f44387ef5344d2aa073a2dff969ebc225379813b9d9d9402',
             '8e98257d1136b1c9195ebe627d8c6ebe354f431cb5c474b65b851c80766b0335',1460,2),
            ('near-cap',near,near,[(f'p{i}.txt',1,1) for i in range(3)],'# shorter',b'# shorter\n',
             '5c46a1f3cceb13d665cc93de35a006afbe75823fe7bf41f601eb365ccc26ae23',
             '7740f0bffad5bf28f336be1c3663d480f1e65cb41ae91f8d8ae8f6e4e352ee32',23250,2),
        ]
        for name,b,cur,windows,row,desired,pin,report_sha,size,count in cases:
            with self.subTest(reuse=name):
                old_b,old_cur=dict(b.files),dict(cur.files)
                c=contract(b);selected=windows+[('guide.txt',1,1)]
                f=range_packet.render(b,cur,c,selected)
                self.assertEqual(f['frame_digest'],pin)
                expected=w.Snapshot({**cur.files,**{p:w.FileEntry(desired,cur.files[p].mode)
                                    for p,_,_ in windows}},cur.editable)
                patches=[w.patch(b,expected),w.patch(cur,expected),w.patch(expected,b),w.patch(expected,cur)]
                self.assertEqual(len(patches[0].encode()),size)
                with patch.object(w,'patch',wraps=w.patch) as generate,patch.object(w,'apply_patch',wraps=w.apply_patch) as replay:
                    r=range_packet.submit(b,cur,c,selected,pin,wire(f,row),native_labels=True)
                self.assertEqual((generate.call_count,replay.call_count),(count,4))
                draft=generate.call_args_list[0].args[1]
                self.assertEqual(draft,expected)
                gen_pairs=[(b,draft),(draft,b)] if count==2 else [(b,draft),(cur,draft),(draft,b),(draft,cur)]
                for call,(a,z) in zip(generate.call_args_list,gen_pairs):
                    self.assertIs(call.args[0],a);self.assertIs(call.args[1],z)
                # All four strict forward/inverse checks still run in order,
                # even when the same canonical text can be reused.
                for call,source,diff in zip(replay.call_args_list,[b,cur,draft,draft],patches):
                    self.assertIs(call.args[0],source);self.assertEqual(call.args[1],diff)
                self.assertEqual(sha(json.dumps(r,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode('ascii')),report_sha)
                self.assertEqual(r['diagnostic_patch'],patches[0])
                rr=r['range_receipt']
                self.assertEqual([rr[k] for k in ('cumulative_patch_sha256','local_patch_sha256','inverse_sha256','local_inverse_sha256')],
                                 [sha(text.encode()) for text in patches])
                self.assertEqual(w.apply_patch(b,patches[0]),expected)
                self.assertEqual(w.apply_patch(cur,patches[1]),expected)
                self.assertEqual(w.apply_patch(expected,patches[2]),b)
                self.assertEqual(w.apply_patch(expected,patches[3]),cur)
                self.assertEqual(dict(b.files),old_b);self.assertEqual(dict(cur.files),old_cur)

        # The cap still refuses all output before any replay. The requested
        # four existing oversized rows have no compact canonical alternative.
        over=snapshot({f'p{i}.txt':long for i in range(4)})
        selected=[(p,1,1) for p in sorted(over.files)]
        c=contract(over);f=range_packet.render(over,over,c,selected)
        with patch.object(w,'patch',wraps=w.patch) as generate,patch.object(w,'apply_patch',wraps=w.apply_patch) as replay:
            with self.assertRaisesRegex(ValueError,'^canonical range patch or inverse exceeds byte limit$'):
                range_packet.submit(over,over,c,selected,f['frame_digest'],wire(f,'# shorter'))
        self.assertEqual(generate.call_count,2);replay.assert_not_called()
        self.assertEqual(over,snapshot({f'p{i}.txt':long for i in range(4)}))

        c=contract(base);selected=[('a.txt',2,2),('guide.txt',1,1)]
        f=range_packet.render(base,base,c,selected)
        for pin,action,error,message in (
                ('0'*64,wire(f,'green'),ValueError,'stale or mismatched sparse range frame digest'),
                (f['frame_digest'],wire(f,'red'),ValueError,'range_no_change'),
                (f['frame_digest'],json.dumps({'action':'propose','edits':[dict(view=f['view_ids'][0],
                 first=1,last=1,new_lines=[])]}),NativeEditError,'new_lines must be an array of 1..200 replacement lines')):
            with self.subTest(refusal=message):
                with patch.object(w,'patch',wraps=w.patch) as generate,patch.object(w,'apply_patch',wraps=w.apply_patch) as replay:
                    with self.assertRaises(error) as exc:
                        range_packet.submit(base,base,c,selected,pin,action,native_labels=True)
                self.assertIs(type(exc.exception),error);self.assertEqual(str(exc.exception),message)
                generate.assert_not_called();replay.assert_not_called()
        self.assertEqual(base,basic(b'head\r\nred\r\nlast\r\n'))

    def test_refresh_retained_candidate_invalidates_all_prior_view_authority(self):
        rc,f=self.frame();self.assertEqual(rc,0)
        rc,first=self.propose(f,self.legal(f));self.assertEqual(rc,0,first)
        retained=self.root/'retained.diff';retained.write_bytes(first['diagnostic_patch'].encode())
        current=w.apply_patch(self.base,first['diagnostic_patch'])
        prev=['--from-patch',str(retained),'--candidate-digest',current.digest]
        rc,f2=self.frame(None,*prev);self.assertEqual(rc,0,f2)
        self.assertEqual(f2['candidate'],current.digest)
        self.assertNotEqual(f['frame_digest'],f2['frame_digest'])
        self.assertFalse(set(f['view_ids'])&set(f2['view_ids']))
        self.assertIn('setting = "새 값"',f2['messages'][1]['content'])
        for kw in ({'extra':prev,'digest':f['frame_digest']},
                   {'extra':prev,'windows':[('alpha.py',98,103),*self.windows[1:]]}):
            self.deny(*self.propose(f2,self.legal(f2),**kw))
        self.deny(*self.propose(f2,self.legal(f),extra=prev))
        self.deny(*self.frame(None,'--from-patch',str(retained),'--candidate-digest','0'*64))
        self.deny(*self.frame(None,'--from-patch',str(retained)))
        rc,second=self.propose(f2,self.legal(f2,('setting = "third-a"','setting = "third-b"')),extra=prev)
        self.assertEqual(rc,0,second)
        self.assertEqual(second['previous_candidate'],current.digest)
        final=w.apply_patch(self.base,second['diagnostic_patch'])
        self.assertEqual(final.digest,second['candidate'])
        self.assertEqual(w.apply_patch(final,w.patch(final,current)),current)
        self.assertEqual(sha(w.patch(final,current).encode()),second['range_receipt']['local_inverse_sha256'])
        self.assertEqual(w.apply_patch(final,w.patch(final,self.base)),self.base)
        self.assertEqual(sha(w.patch(final,self.base).encode()),second['inverse_sha256'])
        self.unchanged()

    def test_atomic_rejection_unissued_overlap_bad_second_and_readonly(self):
        rc,f=self.frame();self.assertEqual(rc,0)
        ok=self.legal(f)
        denied=[ok[:1]+[dict(ok[1],view='r:'+'0'*24)],
                ok[:1]+[dict(ok[1],last=6)],
                ok+[dict(ok[0],new_lines=['setting = "other"'])],
                ok[:1]+[dict(ok[1],new_lines=['setting = "one"\nsetting = "two"'])],
                [dict(ok[0],first=1,last=2,new_lines=['mixed separator row-count change'])],
                ok[:1]+[dict(ok[1],new_lines=[])],
                ok[:1]+[dict(ok[1],new_lines=['setting = "雪"'])]]
        for index,action in enumerate(denied):
            with self.subTest(index=index):
                self.deny(*self.propose(f,action))
                self.unchanged()
        self.deny(*self.propose(f,ok,windows=[('alpha.py',99,103),('guard.py',2,2)]))
        self.unchanged()

        # Use the same full issued windows with narrower, explicit owner grants.
        # Form guidance must not change which ranges, rows or bytes are admitted.
        c=self.grant_rows([(p,*self.row_bounds(p,n,n),'replace') for p,n in
                           [('alpha.py',101),('beta.py',301)]])
        rc,f=self.frame();self.assertEqual(rc,0,f)
        ok=self.legal(f)
        edit=ok[0]
        hints={
            'view_field':'view requires the issued view= ID (r:...), not a span= ID',
            'range_bounds':'first and last must be one-based inclusive integers, 1 <= first <= last <= 200',
            'range_rows':'new_lines must be an array of 1..200 replacement lines',
        }
        invalid='invalid range or rows'
        cases=[
            ([dict(edit,view='NEVER_ECHO_SUBMITTED_TEXT')],invalid,'view_field',ValueError),
            ([dict(edit,view=1)],invalid,'view_field',ValueError),
            ([dict(edit,first=True)],invalid,'range_bounds',ValueError),
            ([dict(edit,first=4,last=3)],invalid,'range_bounds',ValueError),
            ([dict(edit,last=201)],invalid,'range_bounds',ValueError),
            ([dict(edit,new_lines=[])],invalid,'range_rows',ValueError),
            ([dict(edit,new_lines='NEVER_ECHO_SUBMITTED_TEXT')],invalid,'range_rows',ValueError),
            ([dict(edit,new_lines=['']*201)],invalid,'range_rows',ValueError),
            ([{k:v for k,v in edit.items() if k!='last'}],'use only view,first,last,new_lines',None,ValueError),
            ([dict(edit,extra='NEVER_ECHO_SUBMITTED_TEXT')],'use only view,first,last,new_lines',None,ValueError),
            *[([dict(edit,new_lines=[x])],'new_lines must contain UTF-8 line contents, no separators',None,ValueError)
              for x in (1,'NEVER_ECHO_SUBMITTED_TEXT\nother','\r','\0')],
            ([dict(edit,view='r:'+'0'*24)],'range view was not issued in this frame',None,ValueError),
            ([dict(edit,last=6)],'range not contained in the issued view',None,ValueError),
            ([dict(edit,first=1,last=1)],'owner_region_protected_bytes_changed',None,w.ScopeDenied),
            ([edit,dict(edit,new_lines=['other'])],'overlapping range edits',None,ValueError),
            ([dict(edit,new_lines=[self.physical['alpha.py'][100][0].decode()])],'range_no_change',None,ValueError),
            ([], 'expected 1..16 range edits',None,ValueError),
        ]
        def action(edits):
            return json.dumps({'action':'propose','edits':edits},ensure_ascii=False)
        for index,(edits,reason,detail,legacy_type) in enumerate(cases):
            with self.subTest(scoped_case=index):
                with self.assertRaises(legacy_type) as legacy:
                    range_packet.submit(self.base,self.base,c,self.windows,f['frame_digest'],action(edits))
                self.assertIs(type(legacy.exception),legacy_type)
                self.assertEqual(str(legacy.exception),reason)
                out=self.root/('denied-'+str(index))
                with patch.object(le,'apply',wraps=le.apply) as apply:
                    rc,r=self.propose(f,edits,extra=('--out',str(out)))
                apply.assert_called_once()
                self.assertIs(apply.call_args.kwargs['native_labels'],True)
                self.deny(rc,r)
                expected=dict(schema=1,status='unverified',reason=reason,original_written=False)
                if detail:
                    expected['edit_diagnostic']=dict(reason=detail,hint=hints[detail],applied=False)
                self.assertEqual(r,expected)
                self.assertNotIn('NEVER_ECHO_SUBMITTED_TEXT',json.dumps(r))
                self.assertFalse(out.exists())
                self.unchanged()

        # A stale frame and an oversized action still refuse before line application.
        for opts,edits,reason in ((dict(digest='0'*64),ok,'stale or mismatched sparse range frame digest'),
                                  ({},[dict(edit,new_lines=['x'*24000])],'bounded regular file required')):
            with patch.object(le,'apply',wraps=le.apply) as apply:
                rc,r=self.propose(f,edits,**opts)
            apply.assert_not_called()
            self.deny(rc,r)
            self.assertEqual(r,dict(schema=1,status='unverified',reason=reason,original_written=False))
            self.unchanged()

        # A blank row is valid (not an empty replacement array). The CLI's
        # successful artifact and exact receipt remain identical to the API.
        edits=[dict(edit,new_lines=['']),ok[1]]
        legacy=range_packet.submit(self.base,self.base,c,self.windows,f['frame_digest'],action(edits))
        with patch.object(le,'apply',wraps=le.apply) as apply:
            rc,r=self.propose(f,edits)
        apply.assert_called_once()
        self.assertIs(apply.call_args.kwargs['native_labels'],True)
        self.assertEqual((rc,r['status'],r['reason'],r['observed_checks'],r['original_written']),
                         (0,'unverified','diagnostic_proposal_only',0,False))
        self.assertNotIn('edit_diagnostic',r)
        self.assertEqual({k:r[k] for k in legacy},legacy)
        changed=w.apply_patch(self.base,r['diagnostic_patch'])
        for p,n,new in [('alpha.py',101,''),('beta.py',301,ok[1]['new_lines'][0])]:
            a,b=self.row_bounds(p,n,n)
            self.assertEqual(changed.files[p].data,self.contents[p][:a]+new.encode()+self.physical[p][n-1][1]+self.contents[p][b:])
            self.assertEqual(changed.files[p].mode,self.modes[p])
        self.assertEqual(changed.files['guard.py'],self.base.files['guard.py'])
        inv=w.patch(changed,self.base)
        self.assertEqual(sha(inv.encode()),r['inverse_sha256'])
        self.assertEqual(w.apply_patch(changed,inv),self.base)
        self.unchanged()

    def test_window_caps_scope_mode_and_measured_mode_exclusions(self):
        invalid=[
            [('ungranted.py',1,1)],
            [('alpha.py',0,1)],
            [('alpha.py',5,3)],
            [('alpha.py','１',2)],
            [('alpha.py',431,431)],
            [('alpha.py',1,201)],
            [('alpha.py',1,150)],  # byte limit even when ≤200 rows
            [('alpha.py',1,20),('alpha.py',20,25)],
            [('alpha.py',1,20),('alpha.py',1,20)],
            [('alpha.py',i,i) for i in range(1,18)],
            [(p,a,a+109) for p in self.edits for a in (1,111,221)]  # each within view cap; aggregate >32 KiB
        ]
        for windows in invalid:
            with self.subTest(windows=windows):
                rc,out=self.frame(windows);self.deny(rc,out);self.assertNotIn('messages',out)
        for extras in (['--read','v0:s1'],['--all'],['--large-view','--all'],['--legacy-spans'],
                       ['--python-wasi',str(self.root/'no-runtime')],['--call-functions']):
            with self.subTest(extras=extras):
                rc,out=self.frame(None,*extras);self.deny(rc,out);self.assertNotIn('messages',out)
        rc,f=self.frame();self.assertEqual(rc,0)
        self.action.write_text(json.dumps({'action':'propose','edits':self.legal(f)}))
        self.deny(*self.cmd('propose',*self.common,*self.args_for(self.windows),'--base-digest',f['base'],'--contract-digest',f['contract'],'--action',str(self.action)))
        # Existing offline CLI remains an ordinary non-verified frame.
        rc,old=self.cmd('frame',*self.common,'--line-ranges')
        self.assertEqual((rc,old['status'],old['reason'],old['observed_checks']),(0,'unverified','diagnostic_frame',0))
        self.assertNotIn('frame_digest',old)
        self.unchanged()

    def test_malformed_duplicate_raw_diff_and_oversized_action_denied(self):
        rc,f=self.frame();self.assertEqual(rc,0,f)
        common=['propose',*self.common,*self.args_for(self.windows),'--base-digest',f['base'],
                '--contract-digest',f['contract'],'--frame-digest',f['frame_digest'],'--action',str(self.action)]
        good=json.dumps({'action':'propose','edits':self.legal(f)}).encode()
        cases=[b'{"action":"propose","action":"propose","edits":[]}',good[:-1],
               b'--- a/alpha.py\n+++ b/alpha.py\n@@ -1 +1 @@\n-x\n+y\n',
               b'{"action":"propose","edits":[]}',
               b'{"action":"propose","edits":[]}'+b' '*24000,b'\xff',
               json.dumps({'action':'propose','edits':[dict(self.legal(f)[0],first=True)]}).encode()]
        for i,raw in enumerate(cases):
            with self.subTest(i=i):
                self.action.write_bytes(raw)
                rc,r=self.cmd(*common)
                self.deny(rc,r)
                self.assertNotIn('Traceback',r['reason'])
                self.unchanged()

    def test_repetitive_context_compacts_local_edits_but_keeps_canonical_cap(self):
        repo=self.root/'repetitive'
        repo.mkdir()
        files=[f'p{i}.py' for i in range(5)]
        before=b'# independently authored fixed neutral rows\n'*210+b'flag = "before"\n'+b'# untouched bytes follow\n'*150
        after=before.replace(b'flag = "before"',b'flag = "after"')
        for name in files:
            (repo/name).write_bytes(before)
            os.chmod(repo/name,0o644)
        intent='Change the one visible neutral setting per file.'
        cp=self.root/'repetitive.json'
        cp.write_text(json.dumps({'version':1,'intent':intent,'scope':{'read_paths':files,'edit_paths':files},
                                 'sources':[{'id':'owner','origin':'owner','text':intent}]}))
        original=w.capture(repo,files,files)
        would_be=w.Snapshot({p:w.FileEntry(after,0o644) for p in files},original.editable)
        # Positional canonicalization avoids needless expansion for these
        # equal-row-count replacements, without widening the output cap.
        self.assertLessEqual(len(w.patch(original,would_be).encode()),24000)
        self.assertLessEqual(len(w.patch(would_be,original).encode()),24000)
        flags=['--repo',str(repo),'--contract',str(cp),*self.args_for([(p,211,211) for p in files])]
        rc,f=self.cmd('frame',*flags)
        self.assertEqual(rc,0,f);self.assertEqual(f['source_bytes'],80)
        self.action.write_text(json.dumps({'action':'propose','edits':[{'view':v,'first':1,'last':1,'new_lines':['flag = "after"']} for v in f['view_ids']]}))
        rc,r=self.cmd('propose',*flags,'--frame-digest',f['frame_digest'],'--base-digest',f['base'],
                      '--contract-digest',f['contract'],'--action',str(self.action))
        self.assertEqual(rc,0,r)
        self.assertEqual((r['status'],r['observed_checks']),('unverified',0))
        self.assertEqual(w.apply_patch(original,r['diagnostic_patch']),would_be)
        self.assertEqual(w.apply_patch(would_be,w.patch(would_be,original)),original)
        self.assertEqual(w.capture(repo,files,files),original)

        # Four genuinely long removed rows cannot fit in the canonical diff,
        # even though all source windows and the small action do fit.
        long_row=b'# '+b'x'*6997+b'\n'
        for p in files[:4]:
            (repo/p).write_bytes(long_row)
        original=w.capture(repo,files,files)
        would_be=w.Snapshot({**original.files,**{p:w.FileEntry(b'# shorter\n',0o644) for p in files[:4]}},original.editable)
        self.assertGreater(len(w.patch(original,would_be).encode()),24000)
        self.assertGreater(len(w.patch(would_be,original).encode()),24000)
        flags=['--repo',str(repo),'--contract',str(cp),*self.args_for([(p,1,1) for p in files[:4]])]
        rc,f=self.cmd('frame',*flags)
        self.assertEqual(rc,0,f);self.assertEqual(f['source_bytes'],28000)
        self.action.write_text(json.dumps({'action':'propose','edits':[{'view':v,'first':1,'last':1,'new_lines':['# shorter']} for v in f['view_ids']]}))
        rc,r=self.cmd('propose',*flags,'--frame-digest',f['frame_digest'],'--base-digest',f['base'],
                      '--contract-digest',f['contract'],'--action',str(self.action))
        self.deny(rc,r)
        self.assertEqual(r,dict(schema=1,status='unverified',reason='canonical range patch or inverse exceeds byte limit',original_written=False))
        self.assertEqual(w.capture(repo,files,files),original)

    def test_serialized_frame_cap_counts_labels_and_terminators_not_only_raw_source(self):
        repo=self.root/'label-heavy'
        repo.mkdir()
        name='rows.py'
        raw=b''.join('abcdé'.encode()+(b'\r\n' if i%2 else b'\n') for i in range(3200))
        self.assertLess(len(raw),32768)
        (repo/name).write_bytes(raw)
        intent='An inert source display limit check.'
        cp=self.root/'frame-size.json'
        cp.write_text(json.dumps({'version':1,'intent':intent,'scope':{'read_paths':[name],'edit_paths':[name]},
                                 'sources':[{'id':'owner','origin':'owner','text':intent}]}))
        windows=[(name,start,start+199) for start in range(1,3201,200)]
        rc,r=self.cmd('frame','--repo',str(repo),'--contract',str(cp),*self.args_for(windows))
        self.deny(rc,r)
        self.assertIn('range frame exceeds byte limit',r['reason'])
        self.assertNotIn('messages',r)
        self.assertEqual((repo/name).read_bytes(),raw)

    def test_explicit_unterminated_final_row_remains_unterminated(self):
        windows=[('beta.py',429,430),('guard.py',2,2)]
        rc,f=self.frame(windows)
        self.assertEqual(rc,0,f)
        self.assertEqual(f['windows'][0]['terminators'],[['LF',1],['EOF',1]])
        view=f['view_ids'][0]
        rc,r=self.propose(f,[dict(view=view,first=2,last=2,new_lines=['replacement EOF'])],windows=windows)
        self.assertEqual(rc,0,r)
        c=w.apply_patch(self.base,r['diagnostic_patch'])
        wanted=self.contents['beta.py'][:-len(self.physical['beta.py'][-1][0])]+b'replacement EOF'
        self.assertEqual(c.files['beta.py'].data,wanted)
        self.assertFalse(wanted.endswith((b'\r',b'\n')))
        self.assertEqual(w.apply_patch(c,w.patch(c,self.base)),self.base)
        self.deny(*self.propose(f,[dict(view=view,first=2,last=2,new_lines=['first','extra'])],windows=windows))
        self.unchanged()

    def test_full_scope_drift_outside_disclosed_window_invalidates_replay(self):
        rc,f=self.frame();self.assertEqual(rc,0)
        # Drift in a never-shown readonly byte; complete snapshot binding, not
        # just window digest, must prevent the old grant from being reused.
        p=self.repo/'guard.py'
        try:
            os.chmod(p,0o644);p.write_bytes(self.contents['guard.py'].replace(b'hidden',b'changed'));os.chmod(p,0o444)
            self.deny(*self.propose(f,self.legal(f)))
            rc,g=self.frame();self.assertEqual(rc,0)
            self.assertNotEqual(f['base'],g['base'])
            self.assertNotEqual(f['frame_digest'],g['frame_digest'])
            self.assertFalse(set(f['view_ids'])&set(g['view_ids']))
        finally:
            os.chmod(p,0o644);p.write_bytes(self.contents['guard.py']);os.chmod(p,0o444)
        self.unchanged()

    def test_scope_drift_while_later_path_is_read_withholds_diagnostic_patch(self):
        rc, frame = self.frame()
        self.assertEqual(rc, 0)
        original_drift, original_read = w.drift, w._read_at
        owner_edit = self.contents["alpha.py"].replace(b"# OMITTED-SENTINEL", b"# OWNER-EDIT")
        triggered = False
        untracked = self.repo / "untracked.txt"
        untracked.write_bytes(b"unrelated owner state")

        def user_edits_earlier_file(fd, name, mount):
            nonlocal triggered
            if name == "beta.py" and not triggered:
                triggered = True
                (self.repo / "alpha.py").write_bytes(owner_edit)
            return original_read(fd, name, mount)

        def drift_with_owner_edit(root, base):
            with patch.object(w, "_read_at", user_edits_earlier_file):
                return original_drift(root, base)

        result_dir = self.root / "result"
        with patch.object(w, "drift", drift_with_owner_edit):
            rc, report = self.propose(frame, self.legal(frame), extra=("--out", str(result_dir)))
        self.assertTrue(triggered)
        self.deny(rc, report)
        self.assertEqual(report["reason"], "source_changed_since_capture")
        self.assertEqual(report["source_drift"], ["alpha.py"])
        self.assertEqual({f.name for f in result_dir.iterdir()}, {"report.json"})
        self.assertEqual(json.loads((result_dir / "report.json").read_bytes()), report)
        for path in self.paths:
            self.assertEqual((self.repo / path).read_bytes(),
                             owner_edit if path == "alpha.py" else self.contents[path])
            self.assertEqual(stat.S_IMODE((self.repo / path).stat().st_mode), self.modes[path])
        self.assertEqual(untracked.read_bytes(), b"unrelated owner state")


if __name__=='__main__':
    unittest.main()
