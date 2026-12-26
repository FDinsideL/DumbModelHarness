"""Transport-only tests: immutable synthetic source bytes, no project import or runtime."""
from hashlib import sha1, sha256
import json
import unittest
from unittest.mock import patch
from harness import diff_packet, unified as u, workspace as w
from harness.contract import Contract

class NativeUnified(unittest.TestCase):
    def setup(self, text=b'one\ntwo\nthree\n', second=b'x\ny\n'):
        self.c=Contract.from_request('Change selected lines.',read_paths=['a.py','b.py','note'],edit_paths=['a.py','b.py'])
        self.b=w.Snapshot({'a.py':w.FileEntry(text,0o640),'b.py':w.FileEntry(second,0o600),'note':w.FileEntry(b'read only\n',0o444)},frozenset(self.c.edit_paths))
    def setUp(self):self.setup()
    def submit(self,s,*,cur=None,grant=None,pin=None):
        cur=cur or self.b;return u.propose(self.b,cur,self.c,s,expected_current=pin or cur.digest,allowed_paths=grant if grant is not None else self.b.editable)
    def diff(self,rows,p='a.py'):return (f'--- a/{p}\n+++ b/{p}\n').encode()+rows
    def test_canonical_and_offset_repair_hashes(self):
        expected=w.Snapshot({**self.b.files,'a.py':w.FileEntry(b'one\nnew\nthree\n',0o640)},self.b.editable);canonical=w.patch(self.b,expected)
        raw=self.diff(b'@@ -18,3 +15,1 @@ user-supplied heading\n-two\n+new');fixed=self.diff(b'@@ -2,1 +2,1 @@ user-supplied heading\n-two\n+new\n')
        for data in [canonical.encode(),raw]:
            c,patch,r=self.submit(data);self.assertEqual(patch,canonical);self.assertEqual(c,expected);self.assertEqual(w.apply_patch(self.b,patch),expected)
            self.assertEqual(r['inverse_sha256'],sha256(w.patch(c,self.b).encode()).hexdigest());self.assertEqual(r['observed_checks'],0)
            if data==raw:
                self.assertEqual(r['normalized_sha256'],sha256(fixed).hexdigest());self.assertEqual((r['mode'],r['transport_lf_added'],r['changed_headers'][0]['old_first']),('normalized_hunk_headers',True,2))
            else:self.assertEqual((r['mode'],r['changed_headers'],r['transport_lf_added']),('exact_coordinates',[],False))
    def test_scoped_current_relative_multi_file_cumulative_reverse(self):
        d=self.diff(b'@@ -1 +1 @@\n-one\n+ONE\n');cur,_,_=self.submit(d)
        inp=self.diff(b'@@ -5 +9 @@\n-two\n+z\n+zz\n')+self.diff(b'@@ -4 +3 @@\n-x\n+X\n',p='b.py')
        c,p,r=self.submit(inp,cur=cur);self.assertEqual(c.files['a.py'],w.FileEntry(b'ONE\nz\nzz\nthree\n',0o640));self.assertEqual(c.files['b.py'].data,b'X\ny\n');self.assertEqual(w.apply_patch(self.b,p),c);self.assertEqual(r['cumulative_inverse_sha256'],sha256(w.patch(c,self.b).encode()).hexdigest())
        with self.assertRaises(ValueError):self.submit(inp,cur=cur,pin=self.b.digest)
        with self.assertRaises(ValueError):self.submit(self.diff(b'@@ -4 +3 @@\n-ONE\n+one\n'),cur=cur)
    def test_crlf_and_no_terminal_lf(self):
        self.setup('첫\r\nlast'.encode());r=self.diff('@@ -50,8 +50,7 @@\n 첫\r\n-last\n\\ No newline at end of file\n+끝\n\\ No newline at end of file'.encode());out,_,_=self.submit(r);self.assertEqual(out.files['a.py'].data,'첫\r\n끝'.encode())
        with self.assertRaises(ValueError):self.submit(self.diff(b'@@ -1 +1 @@\n-last\n+new\n'))

        # The complete pre-optimization receipts (including malformed-header
        # repair, LF transport and CRLF/EOF) are pinned for all three object
        # relationships. Count generation and strict replay independently.
        base=self.b
        equal=w.Snapshot(dict(base.files),base.editable)
        self.assertIsNot(equal,base);self.assertEqual(equal,base)
        retained=w.Snapshot({**base.files,'b.py':w.FileEntry(b'X\ny\n',0o600)},base.editable)
        local='--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n 첫\r\n-last\n\\ No newline at end of file\n+끝\n\\ No newline at end of file\n'
        extra='--- a/b.py\n+++ b/b.py\n@@ -1,2 +1,2 @@\n-x\n+X\n y\n'
        fresh_pin='3736f2d0fa808872ed96da8e38c2f25ab69f113eaaa941ff100e2b96f368c040'
        fresh_report='4e501d514bd4819e86c1639132e925bf4fbe9d8fb2c9489e476ea9e084ec57f1'
        fresh_receipt='9ac554f1b30acc954e2fe662ce5484b36b034d6b3e30c8c7ed785900a56c29e8'
        def pin(value):
            return sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
        for name,cur,count,frame_pin,report_pin,receipt_pin,cumulative in (
                ('fresh',base,2,fresh_pin,fresh_report,fresh_receipt,local),
                ('equal-distinct',equal,3,fresh_pin,fresh_report,fresh_receipt,local),
                ('retained',retained,4,'8a8cf28834414eb64c8b4af7e6d44eb58b6debd3ea61342c09ac5eb77d7e181e',
                 '2f9301c122c4c765bddf4a8a786738bd74c5574ab5a937188d875344df697aaf',
                 'ca0fbd6e845e0e6c6b5dc3d99402e4449044987b0041d3add47fc0087b54d872',local+extra)):
            with self.subTest(snapshot=name):
                frame=diff_packet.render(base,cur,self.c,['a.py'])
                self.assertEqual(frame['frame_digest'],frame_pin)
                with patch.object(w,'patch',wraps=w.patch) as generate,patch.object(w,'apply_patch',wraps=w.apply_patch) as replay:
                    report=diff_packet.submit(base,cur,self.c,['a.py'],frame_pin,r)
                self.assertEqual((generate.call_count,replay.call_count),(count,4))
                self.assertEqual((pin(report),pin(report['hunk_receipt'])),(report_pin,receipt_pin))
                self.assertEqual(report['diagnostic_patch'],cumulative)
                candidate=generate.call_args_list[0].args[1]
                self.assertEqual(candidate,w.Snapshot({**cur.files,'a.py':w.FileEntry('첫\r\n끝'.encode(),0o640)},cur.editable))
                pairs=[(cur,candidate)]
                if base is not cur:pairs.append((base,candidate))
                pairs.append((candidate,cur))
                if base.digest!=cur.digest:pairs.append((candidate,base))
                for generated,(src,dst) in zip(generate.call_args_list,pairs):
                    self.assertIs(generated.args[0],src);self.assertIs(generated.args[1],dst)
                inverse=w.patch(candidate,cur);original_inverse=w.patch(candidate,base)
                for checked,(src,body) in zip(replay.call_args_list,
                        [(cur,local),(base,cumulative),(candidate,inverse),(candidate,original_inverse)]):
                    self.assertIs(checked.args[0],src);self.assertEqual(checked.args[1],body)
                self.assertEqual(w.apply_patch(base,cumulative),candidate)
                self.assertEqual(w.apply_patch(candidate,original_inverse),base)
                self.assertEqual(w.apply_patch(candidate,inverse),cur)
                self.assertEqual(base.files['a.py'].data,'첫\r\nlast'.encode())
                self.assertEqual(base.files['note'],w.FileEntry(b'read only\n',0o444))
        with patch.object(w,'patch',wraps=w.patch) as generate,patch.object(w,'apply_patch',wraps=w.apply_patch) as replay:
            with self.assertRaisesRegex(ValueError,'stale or mismatched full-file frame digest'):
                diff_packet.submit(base,base,self.c,['a.py'],'0'*64,r)
            with self.assertRaises(ValueError):
                self.submit(r,grant=frozenset({'b.py'}))
            self.assertEqual((generate.call_count,replay.call_count),(0,0))
    def test_at_cap_body_records_preserve_physical_bytes(self):
        # The LF delimiter is excluded from MAX_LINE; CR in CRLF is included.
        # Headerlike body text and multibyte contents still count as raw bytes.
        for sep in (b'\n', b'\r\n', b''):
            for size in (u.MAX_LINE-1, u.MAX_LINE):
                prefix=b'-- '+('눈'.encode())
                old=prefix+b'x'*(size-len(prefix)-int(sep==b'\r\n'))+sep
                new=b'++ '+old[3:]
                self.assertTrue(u.supports_path('a.py',old))
                def record(marker, row):
                    return marker+row if row.endswith(b'\n') else marker+row+b'\n\\ No newline at end of file\n'
                neighbor=b'top'+(sep or b'\n')
                changed=b'TOP'+(sep or b'\n')
                for before, expected, records in (
                    (old,new,record(b'-',old)+record(b'+',new)),
                    (neighbor+old,changed+old,record(b'-',neighbor)+record(b'+',changed)+record(b' ',old)),
                ):
                    self.setup(before)
                    count=1 if before==old else 2
                    for recover in (False,True):
                        with self.subTest(sep=sep,size=size,context=count==2,recover=recover):
                            start=99 if recover else 1
                            header=f'@@ -{start},{count} +{start},{count} @@\n'.encode()
                            raw=self.diff(header+records)
                            self.assertLess(len(raw),u.MAX_WIRE)
                            c,p,r=self.submit(raw)
                            self.assertEqual(c.files['a.py'],w.FileEntry(expected,0o640))
                            self.assertEqual(c.files['b.py'],self.b.files['b.py'])
                            self.assertEqual(c.files['note'],self.b.files['note'])
                            self.assertEqual(w.apply_patch(self.b,p),c)
                            self.assertEqual(w.apply_patch(c,w.patch(c,self.b)),self.b)
                            self.assertEqual(self.b.files['a.py'].data,before)
                            self.assertEqual(r['mode'],'normalized_hunk_headers' if recover else 'exact_coordinates')
                            self.assertEqual(r['raw_sha256'],sha256(raw).hexdigest())
                            self.assertEqual(r['observed_checks'],0)
                            with self.assertRaises(ValueError):self.submit(raw,grant=frozenset({'b.py'}))

    def test_marker_overhead_does_not_expand_body_metadata_or_wire_limits(self):
        self.setup(b'one\n')
        header=b'@@ -1 +1 @@'
        good=b'-one\n+new\n'
        # Hunk metadata has no extra marker allowance, even at exact geometry.
        at_cap=header+b' '+b'h'*(u.MAX_LINE-len(header)-1)
        self.assertEqual(self.submit(self.diff(at_cap+b'\n'+good))[0].files['a.py'].data,b'new\n')
        with self.assertRaisesRegex(ValueError,'unsupported line geometry'):
            self.submit(self.diff(at_cap+b'h\n'+good))
        # Both file header markers are structural, not hunk body markers.
        long_name=b'x'*(u.MAX_LINE-5)
        for first,second in ((b'--- a/'+long_name,b'+++ b/a.py'),
                             (b'--- a/a.py',b'+++ b/'+long_name)):
            with self.assertRaisesRegex(ValueError,'unsupported line geometry'):
                self.submit(first+b'\n'+second+b'\n'+header+b'\n'+good)
        for sep in (b'\n',b'\r\n',b''):
            over=b'x'*(u.MAX_LINE+1-int(sep==b'\r\n'))+sep
            self.assertFalse(u.supports_path('a.py',over))
            record=over if sep else over+b'\n\\ No newline at end of file\n'
            with self.assertRaisesRegex(ValueError,'unsupported line geometry'):
                self.submit(self.diff(header+b'\n-one\n+'+record))
            # An untouched unsupported source line is still ineligible even
            # when no submitted record itself exceeds the body size limit.
            self.setup(b'one\n'+over)
            with self.assertRaisesRegex(ValueError,'unsupported source geometry'):
                self.submit(self.diff(header+b'\n'+good))
            self.setup(b'one\n')

        old=b'x'*u.MAX_LINE+b'\n'
        new=b'y'*u.MAX_LINE+b'\n'
        self.setup(old)
        records=b'-'+old+b'+'+new
        room=u.MAX_WIRE-len(self.diff(header+b'\n'+records))
        heading=header+b' '+b'h'*(room-1)
        self.assertLess(len(heading),u.MAX_LINE)
        raw=self.diff(heading+b'\n'+records)
        self.assertEqual(len(raw),u.MAX_WIRE)
        self.assertEqual(self.submit(raw)[0].files['a.py'].data,new)
        with self.assertRaisesRegex(ValueError,'oversized unified action'):
            self.submit(self.diff(heading+b'h\n'+records))
        # A one-byte transport repair must still fit inside MAX_WIRE.
        shorter=raw[:-1]
        self.assertTrue(self.submit(shorter)[2]['transport_lf_added'])
        self.assertEqual(len(shorter),u.MAX_WIRE-1)
        with self.assertRaisesRegex(ValueError,'unified input limit'):
            self.submit(self.diff(heading+b'h\n'+records[:-1]))

    def test_ambiguous_overlap_reorder_and_full_new_present(self):
        self.setup(b'A\nA\nA\nZ\n');cases=[b'@@ -99,2 +99 @@\n-A\n-A\n+B\n',b'@@ -3 +3 @@\n-Z\n+one\n@@ -3 +3 @@\n-Z\n+two\n',b'@@ -3 +3 @@\n-Z\n+A\n',b'@@ -3 +3 @@\n-Z\n+one\n@@ -3,4 +3 @@\n-A\n-A\n-A\n+B\n',b'@@ -99,0 +99 @@\n+new\n']
        for x in cases:
            with self.subTest(raw=x),self.assertRaises(ValueError):self.submit(self.diff(x))
    def test_malformed_unauthorized_overlong_and_limits(self):
        valid=b'@@ -3 +2 @@\n-one\n+q\n';wire=self.diff(valid)
        for bad in [wire+b'***\n',self.diff(valid,'note'),self.diff(valid,'../x'),b'index 111..222\n'+wire,wire + self.diff(valid),self.diff(valid+b'+'+b'x'*8193+b'\n'),self.diff(valid.replace(b'+q',b'+n\0q')),wire+b' '*24000]:
            with self.subTest(bad=bad[:90]),self.assertRaises(ValueError):self.submit(bad)
        with self.assertRaises(ValueError):self.submit(wire,grant=frozenset({'b.py'}))
        for text in [b'a\rb',b'\0',b'\xff',b'x'*8193]:
            self.assertFalse(u.supports_path('a.py',text))
        self.assertTrue(u.supports_path('a.py',b'a\r\nb'))
    def test_no_semantic_normalization_or_partial_old(self):
        for old in [b' one',b'no',b'one\n-wrong neighbor',b'on']:
            with self.assertRaises(ValueError):self.submit(self.diff(b'@@ -50 +50 @@\n-'+old+b'\n+new\n'))
    def test_headerlike_rows_without_boundary_and_bad_modes(self):
        self.setup(b'-- literal\n');n,_,_=self.submit(self.diff(b'@@ -3 +3 @@\n--- literal\n+++ literal replacement\n'));self.assertEqual(n.files['a.py'].data,b'++ literal replacement\n')
        with self.assertRaises(ValueError):self.submit(b'diff --git a/a.py b/a.py\nold mode 100644\nnew mode 100755\n'+self.diff(b'@@ -3 +3 @@\n--- literal\n+new\n'))
    def test_entirely_strict_can_choose_duplicate_or_zero_old_but_recovery_cannot(self):
        self.setup(b'R\nR\nZ\n')
        for d, expected in [(b'@@ -2 +2 @@\n-R\n+T\n',b'R\nT\nZ\n'),(b'@@ -1,0 +2 @@\n+X\n',b'R\nX\nR\nZ\n')]:
            n,_,r=self.submit(self.diff(d));self.assertEqual(n.files['a.py'].data,expected);self.assertEqual(r['mode'],'exact_coordinates')
            with self.assertRaises(ValueError):self.submit(self.diff(d+b'@@ -30 +30 @@\n-Z\n+Y\n'))
        self.setup(b'');n,_,r=self.submit(self.diff(b'@@ -0,0 +1 @@\n+first\n'));self.assertEqual(n.files['a.py'].data,b'first\n')
    def test_deletions_and_physical_coordinate_updates(self):
        self.setup(b'a\nb\nc\nd\ne\n');n,_,r=self.submit(self.diff(b'@@ -9 +9 @@\n-a\n+x\n+y\n@@ -9 +9 @@\n-d\n'))
        self.assertEqual(n.files['a.py'].data,b'x\ny\nb\nc\ne\n');self.assertEqual(r['changed_headers'][1]['exact'],[4,1,4,0])

    def test_git_index_body_and_receipt(self):
        def oid(data):return sha1(b'blob '+str(len(data)).encode()+b'\0'+data, usedforsecurity=False).hexdigest()
        before,after=b'one\ntwo\nthree\n',b'one\nnew\nthree\n'
        old,new=oid(before),oid(after)
        body=self.diff(b'@@ -1,3 +1,3 @@\n one\n-two\n+new\n three\n')
        for size in (7,40):
            row=f'index {old[:size]}..{new[:size]} 100644\n'.encode()
            raw=b'diff --git a/a.py b/a.py\n'+row+body
            c,p,r=self.submit(raw)
            self.assertEqual(c.files['a.py'],w.FileEntry(after,0o640))
            self.assertEqual(w.apply_patch(self.b,p),c);self.assertEqual(w.apply_patch(c,w.patch(c,self.b)),self.b)
            self.assertEqual(r['normalized_sha256'],sha256(raw).hexdigest())
            self.assertEqual(r['git_index'],[dict(path='a.py',patch_row=2,declared=[old[:size],new[:size],'100644'],
                computed_blob_sha1=[old,new],file_mode=0o640,metadata_sha256=sha256(row).hexdigest())])
        self.assertNotIn('git_index',self.submit(body)[2])

    def test_git_index_rejects_invalid_metadata_even_on_recovery(self):
        def oid(data):return sha1(b'blob '+str(len(data)).encode()+b'\0'+data, usedforsecurity=False).hexdigest()
        old,new=oid(b'one\ntwo\nthree\n'),oid(b'one\nnew\nthree\n')
        g=b'diff --git a/a.py b/a.py\n'
        good=f'index {old}..{new} 100644\n'.encode()
        for h in (b'@@ -1,3 +1,3 @@',b'@@ -9,4 +9,4 @@'):
            body=self.diff(h+b'\n one\n-two\n+new\n three\n')
            for bad in (f'index {new}..{new}\n'.encode(),f'index {old}..{old}\n'.encode(),
                        good.replace(b'100644',b'100755'),good*2,b'index '+b'a'*64+b'..'+b'b'*64+b'\n'):
                with self.subTest(raw=bad),self.assertRaises(ValueError):self.submit(g+bad+body)
            with self.assertRaises(ValueError):self.submit(good+body)
            with self.assertRaises(ValueError):self.submit(g+good+body,grant=frozenset({'b.py'}))
