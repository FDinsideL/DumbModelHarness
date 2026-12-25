"""Portable source edits: actual bytes are part of the contract."""
import json
import random
import tomllib
import unittest

from harness.structured_render import decode, render, source_info, MAX_BYTES, MAX_DEPTH


class TestStructuredRendering(unittest.TestCase):
    def test_json_preserves_escapes_crlf_key_order_and_integer_spelling(self):
        before = ('{\r\n  "b": -0,\r\n  "a" : {\r\n    "keep": "\\u2603",\r\n'
                  '    "count": 1\r\n  },\r\n  "tail": [1,2, 3]\r\n}').encode()
        after = render(before,'json',[(('a','added'),'add',True),(('a','count'),'replace',4)])
        self.assertEqual(after,before.replace(b'"count": 1',b'"count": 4,\r\n    "added": true'))
        self.assertEqual(decode(after,'json')['a'],{'keep':'☃','count':4,'added':True})

    def test_empty_object_nested_insert_and_type_aware_noop(self):
        self.assertEqual(render(b'{"a":{}}','json',[(('a','n'),'add',1)]),b'{"a":{"n": 1}}')
        self.assertEqual(render(b'{"x":true}','json',[(('x',),'replace',1)]),b'{"x":1}')
        with self.assertRaises(ValueError):
            render(b'{"x":{"z":2,"a":1}}','json',[(('x',),'replace',{'a':1,'z':2})])
        self.assertEqual(render(b'{\n}\n','json',[(('n',),'add',0)]),b'{\n  "n": 0\n}\n')

    def test_deterministic_add_order_and_quoted_keys(self):
        raw=b'{"x":[true]}\n'
        changes=[(('/til~de',),'add',{'emoji':'🐧'}),(('new"key',),'add',[3,None])]
        output=render(raw,'json',changes)
        self.assertEqual(output,render(raw,'json',changes[::-1]))
        self.assertEqual(decode(output,'json'),{'x':[True],'/til~de':{'emoji':'🐧'},'new"key':[3,None]})

    def test_rejects_ambiguous_or_unsupported_edits(self):
        raw=b'{"a":{"b":1},"arr":[{"b":1}]}'
        cases=[
            [(('a','c'),'replace',0)],[(('a','b'),'add',0)],[(('a','b'),'remove',0)],
            [(('a',),'replace',False),(('a','b'),'replace',42)],
            [(('a','b'),'replace',2),(('a','b'),'replace',3)],
            [(('arr','0','b'),'replace',7)],[((), 'replace',{})],
            [(('a','b'),'replace',float('inf'))],[(('a','b'),'replace',{1:'x'})],
            [(('x',),'add',b'bytes')],[],[(('x',),'add','\ud800')],
        ]
        cyc=[];cyc.append(cyc);cases.append([(('x',),'add',cyc)])
        for changes in cases:
            with self.subTest(changes=repr(changes)),self.assertRaises(ValueError):
                render(raw,'json',changes)

    def test_malformed_json_duplicated_even_in_array_and_depth(self):
        for raw in [b'{}!',b'{"x": 1,}',b'{"x":01}',b'{"n":1e900}',b'{"a": NaN}',
                    b'{"x":1,"\\u0078":2}',b'{"x":[{"a":1,"a":2}]}',b'[]',b'{"x":"\\ud800"}',
                    b'{"x":'+b'['*48+b'0'+b']'*48+b'}',b' '*(MAX_BYTES+1)]:
            with self.subTest(raw=raw[:20]),self.assertRaises(ValueError): decode(raw,'json')

    def test_toml_comment_crlf_nested_table_and_final_eol(self):
        raw=('## user note\r\n[tool.mypy] # configuration\r\n'
             "name  =  'α#beta'   # keep\r\n  enabled = false # disabled\r\n"
             '\r\n# next table comment\r\n[other]\r\nname="leave"').encode()
        changes=[(('tool','mypy','added'),'add',0),(('tool','mypy','enabled'),'replace',True),
                 (('other','name'),'replace','δ#e')]
        expected=raw.replace(b'false # disabled\r\n',b'true # disabled\r\nadded = 0\r\n').replace(b'"leave"','"δ#e"'.encode())
        self.assertEqual(render(raw,'toml',changes),expected)

        # Preserve lexically identical siblings and comments, even when the
        # selected value is not a plain decimal and the prefix is UTF-8/CRLF.
        numbers = [(b'+1_000',1000),(b'-8_765',-8765),(b'0xCa_FE',0xCAFE),
                   (b'0o7_5_5',0o755),(b'0b10_01',0b1001),(b'0x0_0',0),
                   (b'+1_2.3_4e-0_2',0.1234),(b'1e+0_2',100.0),
                   (b'-0.0_4',-0.04),(b'2.0_0E-1_0',2e-10)]
        for literal,value in numbers:
            with self.subTest(literal=literal):
                before=('# 눈\r\n[limits]\r\n').encode()+(
                    b'selected  = '+literal+b'  # edit here\r\n'
                    b'copy = '+literal+b' # exact sibling\r\n'
                    b'active = false # switch\r\n')
                parsed=decode(before,'toml')['limits']
                self.assertEqual(type(parsed['selected']),type(value))
                self.assertEqual(parsed['selected'],value)
                changes=[(('limits','selected'),'replace',42),(('limits','active'),'replace',True)]
                expected=before.replace(b'selected  = '+literal+b'  #',b'selected  = 42  #').replace(
                    b'active = false',b'active = true')
                self.assertEqual(render(before,'toml',changes),expected)
                with self.assertRaisesRegex(ValueError,'no-op edit'):
                    render(before,'toml',[(('limits','selected'),'replace',value)])

    def test_toml_horizontal_table_whitespace_preserves_exact_bytes(self):
        # Each spelling denotes the same logical table, not a different path.
        for header in (b'[tool.labels]', b'[ tool.labels]', b'[tool.labels ]',
                       b'[tool .labels]', b'[tool. labels]', b'[tool . labels]',
                       b'[\ttool\t.\tlabels\t]', b' \t[ tool \t. labels ]\t'):
            with self.subTest(header=header):
                raw = ('# keep 설정\r\n').encode() + (
                    header + b' # exact header\r\n'
                    b'quota = 0xCA_FE # keep numeric spelling\r\n'
                    b'active \t= false # selected\r\n'
                    b'\r\n# next table\r\n[ other ]\r\nx=1')
                expected = raw.replace(b'false # selected\r\n',
                                       b'true # selected\r\nadded = 7\r\n')
                tree, tables = source_info(raw, 'toml')
                self.assertEqual(tree, tomllib.loads(raw.decode()))
                self.assertEqual(tables, {(), ('tool', 'labels'), ('other',)})
                edits = [(('tool','labels','active'),'replace',True),
                         (('tool','labels','added'),'add',7)]
                self.assertEqual(render(raw, 'toml', edits), expected)
                self.assertEqual(decode(expected, 'toml'), tomllib.loads(expected.decode()))
                with self.assertRaisesRegex(ValueError, 'addressable'):
                    render(raw, 'toml', [(('tool','implicit'),'add',1)])

        # Multiple explicit tables, insertion positions, EOF and legal bare keys.
        raw = b'[ a ]\r\n[ a . b_0 \t. 9-z ] # empty nested table'
        expected = (b'root = true\r\n[ a ]\r\nx = 2\r\n'
                    b'[ a . b_0 \t. 9-z ] # empty nested table\r\ny = 3')
        self.assertEqual(render(raw,'toml',[(('root',),'add',True),
                         (('a','x'),'add',2),(('a','b_0','9-z','y'),'add',3)]),expected)

    def test_toml_horizontal_table_whitespace_keeps_bounds_and_rejections(self):
        for raw in (
                b'[a.b]\nx=1\n[ a . b ]\ny=2\n',
                b'[ a\t.b ]\nx=1\n[a.b]\ny=2\n',
                b'[ a . b ]\nx=1\nx=2\n',
                b'x=1\n[ x . y ]\n',
                b'[ a . b ]\nx=1\n[ a ]\nb=7',
                b'[ a..b ]\n', b'[ a . ]\n', b'[ . a ]\n', b'[ a b ]\n',
                b'[\t]\n', b'[ a\n . b ]\n', b'[ a \r.b ]\n',
                b'[ a\x0b.b ]\n', b'[ a\x0c.b ]\n', b'[ a\x00.b ]\n',
                '[ a\u00a0.b ]\n'.encode(), '[ a .\u2003b ]\n'.encode(),
                b'[ a . "b" ]\n', b'[[ a . b ]]\n', b'[ a . b ]\nx . y=1\n',
                b'[ a . b ]\nx=[1]\n', b'[ a . b ]\nx={y=1}\n',
                b'[ a . b ]\nx="""a\nb"""\n', b'[ a . b ]\nx=01\n'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                decode(raw,'toml')

        def at_depth(n):
            return b'[ ' + b' .\t'.join([b'k'] * n) + b' ]'
        self.assertIn(('k',)*MAX_DEPTH, source_info(at_depth(MAX_DEPTH),'toml')[1])
        with self.assertRaisesRegex(ValueError,'over-deep table'):
            decode(at_depth(MAX_DEPTH+1),'toml')
        with self.assertRaisesRegex(ValueError,'over-deep assignment'):
            decode(at_depth(MAX_DEPTH)+b'\nx=1','toml')

        # At the existing byte cap, exact replacement works without whitespace
        # normalization. Malformed near-cap header or an extra byte fails closed.
        raw=b'[a'+b' '*(MAX_BYTES-len(b'[a]\nx=1'))+b']\nx=1'
        self.assertEqual(len(raw),MAX_BYTES)
        self.assertEqual(render(raw,'toml',[(('a','x'),'replace',2)]),raw[:-1]+b'2')
        for invalid in (raw+b' ', raw.replace(b']',b'.')):
            with self.subTest(length=len(invalid)),self.assertRaises(ValueError):
                decode(invalid,'toml')

    def test_toml_new_global_with_pragma_and_eof(self):
        self.assertEqual(render(b'#:schema hello\n[a]\nx=1','toml',[(('note',),'add','ok')]),b'#:schema hello\nnote = "ok"\n[a]\nx=1')
        self.assertEqual(render(b'[x]\na=1','toml',[(('x','b'),'add',False)]),b'[x]\na=1\nb = false')
        self.assertEqual(render(b'','toml',[(('a',),'add','z')]),b'a = "z"\n')
        self.assertEqual(render(b'# no trailing LF','toml',[(('a',),'add',1)]),b'# no trailing LF\na = 1')

    def test_toml_unsupported_forms_fail_closed(self):
        raws=[b'[a]\na=[1]\n',b'[[a]]\nname=1',b'[a]\na={b=1}',b'x="a"\nx="b"',
              b'x.y=1',b'"quoted key" = 2',b'x=nan',b'x=1979-05-27',b'x="""a\nb"""',
              b'[a]\n[a]',b'[x.y]\nx=1\n[x]\ny=7']
        for raw in raws:
            with self.subTest(raw=raw),self.assertRaises(ValueError): decode(raw,'toml')
        for changes in [[(('a','z'),'add',[])],[(('a',),'replace',7)],[(('a','z'),'add',1<<63)],
                        [(('a','dot.key'),'add',False)],[(('a','z'),'add',float('nan'))]]:
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                render(b'[a]\nb=7','toml',changes)

        # Malformed separators, signs, prefixes and digits are never guessed.
        invalid=[b'1__0',b'1_',b'_1',b'01',b'0_1',b'01.0',b'1_.0',b'1._0',
                 b'.1',b'1.',b'1e',b'1e_2',b'1e2_',b'1e+_2',b'1_e2',
                 b'0x',b'0x_FF',b'0xF_',b'0xFG',b'0xF__F',b'+0x1',b'-0o7',
                 b'+0b1',b'0XFF',b'0o8',b'0b2',b'+inf',b'-nan']
        for literal in invalid:
            with self.subTest(invalid_numeric=literal),self.assertRaises(ValueError):
                decode(b'x = '+literal+b' # keep\n','toml')
        with self.assertRaisesRegex(ValueError,'finite numbers only'):
            decode(b'x=1e3_09\n','toml')
        # The token cap counts the original underscores and radix prefix,
        # independent of the parsed value. Long valid-looking input is bounded.
        at_cap=b'0x'+b'0_'*616+b'1'
        self.assertEqual(len(at_cap),1235)
        self.assertEqual(decode(b'x='+at_cap,'toml')['x'],1)
        for literal in (at_cap+b'0',b'0b'+b'0_'*8000+b'1'):
            with self.subTest(token_length=len(literal)),self.assertRaisesRegex(ValueError,'numeric token limit'):
                decode(b'x='+literal,'toml')
        # Input integer guard and representable output integer cap are distinct.
        with self.assertRaisesRegex(ValueError,'integer limit exceeded'):
            decode(b'x=0x'+b'f'*1025,'toml')
        with self.assertRaisesRegex(ValueError,'TOML integer out of bounds'):
            render(b'x=0xFF\n','toml',[(('x',),'replace',1<<63)])
        for literal in (b'1_000',b'0xFF',b'0o755',b'0b1010',b'1.0_0'):
            with self.subTest(json_numeric=literal),self.assertRaises(ValueError):
                decode(b'{"x":'+literal+b'}','json')

    def test_seeded_semantic_and_byte_preservation(self):
        rng=random.Random(719)
        for i in range(80):
            start=json.dumps({'keep':['나',str(i)],'nested':{'n':i}},indent=2).encode()
            n=rng.randint(100,998);edits=[(('nested','n'),'replace',n),(('nested','z'),'add',-n)]
            self.assertEqual(render(start,'json',edits),start.replace(f'"n": {i}'.encode(),f'"n": {n},\n    "z": {-n}'.encode()))

    def test_bounded_many_siblings_and_noops(self):
        out=render(b'{}','json',[((str(n),),'add',True) for n in range(128)])
        self.assertEqual(len(decode(out,'json')),128)
        with self.assertRaises(ValueError):
            render(b'{}','json',[((str(n),),'add',True) for n in range(129)])
        with self.assertRaises(ValueError):
            render(b'x = false','toml',[(('x',),'replace',False)])
        with self.assertRaises(ValueError):
            render(b'x = false','toml',[(('absent',),'replace',True)])
        with self.assertRaises(ValueError):
            decode(b'x = '+b'9'*10000,'toml')
        with self.assertRaises(ValueError):
            decode(b'{"x":'+b'9'*10000+b'}','json')

    def test_multi_table_and_malicious_value_budget(self):
        for fmt,raw in [('json',b'{}'),('toml',b'')]:
            with self.assertRaises(ValueError): render(raw,fmt,[(('x',),'add','X'*(MAX_BYTES+1))])
        raw=b'[a]\n[a.b]\nx=1\n'
        self.assertEqual(render(raw,'toml',[(('a','n'),'add',1),(('a','b','x'),'replace',2)]),
                         b'[a]\nn = 1\n[a.b]\nx=2\n')

if __name__=='__main__':
    unittest.main()
