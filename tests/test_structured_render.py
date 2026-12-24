"""Portable source edits: actual bytes are part of the contract."""
import json
import random
import unittest

from harness.structured_render import decode, render, MAX_BYTES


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
