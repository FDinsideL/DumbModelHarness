"""Bounded, data-only source edits. No host access, process or model calls.

Paths are tuples of *object keys*, never indices. The portable TOML subset is
explicit bare-key tables with single-line scalar assignments; other TOML is
rejected, not reserialized. New sibling keys are emitted in lexical order.
"""
import copy
import json
import math
import re

MAX_BYTES = 256 * 1024
MAX_DEPTH = 40
MAX_EDITS = 128
MAX_NODES = 32768
_BARE = re.compile(r'[A-Za-z0-9_-]+\Z')
_WS = re.compile(r'[ \t\r\n]*')
_HEADER = re.compile(r'[ \t]*\[([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)\][ \t]*(?:#.*)?\Z')
_SPACED_HEADER = re.compile(r'[ \t]*\[[ \t]*([A-Za-z0-9_-]+(?:[ \t]*\.[ \t]*[A-Za-z0-9_-]+)*)[ \t]*\][ \t]*(?:#.*)?\Z')
_ASSIGN = re.compile(r'[ \t]*([A-Za-z0-9_-]+)[ \t]*=[ \t]*')
# Numeric tokens are ASCII and cannot contain whitespace or comments.
_NUM_TOKEN = re.compile(r'[0-9+-][^ \t#]*')
_MAX_TOML_NUM_TOKEN = 1235
_DIGITS = r'[0-9](?:[0-9]|_[0-9])*'
_SCALAR = re.compile(
    r'''"(?:[^"\\]|\\.)*"|'[^']*'|true|false|'''
    r'0x[0-9A-Fa-f](?:[0-9A-Fa-f]|_[0-9A-Fa-f])*|'
    r'0o[0-7](?:[0-7]|_[0-7])*|'
    r'0b[01](?:[01]|_[01])*|'
    rf'[+-]?(?:0|[1-9](?:[0-9]|_[0-9])*)(?:\.{_DIGITS})?(?:[eE][+-]?{_DIGITS})?')
_TAIL = re.compile(r'[ \t]*(?:#.*)?\Z')


def _fail(msg):
    raise ValueError(msg)


def _string(v):
    if len(v) > MAX_BYTES:
        _fail('string too large')
    v.encode('utf-8')  # lone surrogate escapes cannot form portable values


def _dump(v, *, keys=False):
    return json.dumps(v, ensure_ascii=False, allow_nan=False, sort_keys=keys,
                      separators=(',', ':'))


def _guard(v, depth, counter):
    counter[0] += 1
    if depth > MAX_DEPTH or counter[0] > MAX_NODES:
        _fail('value nesting or node limit exceeded')
    if type(v) is str:
        _string(v)
        counter[1] += len(v)
    elif type(v) in (dict, list):
        if len(v) > MAX_NODES - counter[0]:
            _fail('value node limit exceeded')
        if type(v) is dict:
            for k, item in v.items():
                if type(k) is not str: _fail('object keys must be strings')
                _string(k)
                counter[1] += len(k)
                _guard(item, depth+1, counter)
        else:
            for item in v:
                _guard(item, depth+1, counter)
    elif type(v) is int:
        if v.bit_length() > 4096: _fail('integer limit exceeded')
    elif type(v) is float:
        if not math.isfinite(v): _fail('finite numbers only')
    elif v is not None and type(v) is not bool:
        _fail('non-JSON value')
    if counter[1] > MAX_BYTES: _fail('value byte budget exceeded')


def _json(s):
    """Scan once; retain source offsets only for addressable object members."""
    def integer(token):
        if len(token)>1235: _fail('integer limit exceeded')
        return int(token)
    decoder = json.JSONDecoder(parse_int=integer, parse_constant=lambda _: _fail('nonfinite JSON'))
    spans, groups, count = {}, {}, 0
    def ws(i):
        return _WS.match(s,i).end()
    def parse(i, path, depth):
        nonlocal count
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES: _fail('JSON nesting or node limit exceeded')
        if i >= len(s): _fail('missing JSON value')
        start = i
        if s[i] == '{':
            i=ws(i+1); obj={}; first=last=None; colon=': '
            if i<len(s) and s[i]!='}':
                while True:
                    if i>=len(s) or s[i]!='"': _fail('object key expected')
                    k, end=decoder.raw_decode(s,i); _string(k)
                    if k in obj: _fail('duplicate JSON key')
                    sep=ws(end)
                    if s[sep:sep+1]!=':': _fail('colon expected')
                    j=ws(sep+1)
                    if first is None:
                        first=i
                        colon=':' if j==sep+1 else ': '
                    child=None if path is None else path+(k,)
                    obj[k],i=parse(j,child,depth+1); last=i
                    i=ws(i)
                    if s[i:i+1]=='}': break
                    if s[i:i+1]!=',': _fail('object delimiter expected')
                    i=ws(i+1)
            if s[i:i+1]!='}': _fail('unclosed object')
            if path is not None: groups[path]=(start,i,first,last,colon)
            v=obj; i+=1
        elif s[i] == '[':
            i=ws(i+1); v=[]
            if i<len(s) and s[i]!=']':
                while True:
                    item,i=parse(i,None,depth+1);v.append(item);i=ws(i)
                    if s[i:i+1]==']': break
                    if s[i:i+1]!=',': _fail('array delimiter expected')
                    i=ws(i+1)
            if s[i:i+1]!=']': _fail('unclosed array')
            i+=1
        else:
            v,i=decoder.raw_decode(s,i)
            if type(v) is str: _string(v)
            elif type(v) is float and not math.isfinite(v): _fail('nonfinite JSON')
            elif type(v) is int and v.bit_length()>4096: _fail('integer limit exceeded')
        if path is not None: spans[path]=(start,i)
        return v,i
    tree,end=parse(ws(0),(),0)
    if ws(end)!=len(s) or type(tree) is not dict: _fail('expected one JSON object')
    return tree, spans, groups


def _toml(s):
    try:
        import tomllib
    except ImportError:
        _fail('TOML requires Python 3.11+ tomllib')
    # Lex the supported shape *before* asking tomllib to parse values.
    spans={}; groups={():None}; current=(); pos=0; count=0
    for body in s.split('\n'):
        start=pos; pos+=len(body)+(pos+len(body)<len(s))
        if body.endswith('\r'): body=body[:-1]
        trimmed=body.lstrip(' \t')
        if not trimmed or trimmed.startswith('#'): continue
        count+=1
        if count>MAX_NODES: _fail('too many TOML entries')
        if trimmed.startswith('['):
            header=_HEADER.fullmatch(body)
            if header:
                current=tuple(header[1].split('.'))
            else:
                # The relaxed grammar only adds horizontal whitespace inside
                # brackets; avoid a second scan of impossible header spellings.
                close=trimmed.find(']')
                if close<0 or (trimmed.find(' ',1,close)<0 and trimmed.find('\t',1,close)<0):
                    _fail('unsupported TOML table, key or assignment')
                header=_SPACED_HEADER.fullmatch(body)
                if not header: _fail('unsupported TOML table, key or assignment')
                current=tuple(part.strip(' \t') for part in header[1].split('.'))
            if groups[()] is None: groups[()]=start
            if len(current)>MAX_DEPTH or current in groups: _fail('duplicate or over-deep table')
            groups[current]=pos
            continue
        m=_ASSIGN.match(body)
        if not m: _fail('unsupported TOML table, key or assignment')
        # Bound the numeric scan before the digit/underscore grammar runs.
        # Radix alternatives precede decimal; the complete tail must still match.
        token=_NUM_TOKEN.match(body,m.end())
        if token and token.end()-token.start()>_MAX_TOML_NUM_TOKEN:
            _fail('TOML numeric token limit exceeded')
        val=_SCALAR.match(body,m.end())
        if not val or not _TAIL.fullmatch(body,val.end()): _fail('only simple single-line TOML scalars are supported')
        if body[val.start():val.start()+1] not in ('"', "'") and val.end()-val.start()>_MAX_TOML_NUM_TOKEN:
            _fail('TOML numeric token limit exceeded')
        p=current+(m[1],)
        if len(p)>MAX_DEPTH or p in spans: _fail('duplicate or over-deep assignment')
        spans[p]=(start+val.start(),start+val.end());groups[current]=pos
    if groups[()] is None: groups[()]=len(s)
    tree=tomllib.loads(s)
    _guard(tree,0,[0,0])
    return tree,spans,groups


def _parse(raw,fmt):
    if type(raw) is not bytes or len(raw)>MAX_BYTES: _fail('bounded bytes required')
    s=raw.decode('utf-8')
    if fmt=='json': info=_json(s)
    elif fmt=='toml': info=_toml(s)
    else: _fail('format must be json or toml')
    return (s,*info)


def decode(raw: bytes, fmt: str) -> dict:
    return _parse(raw,fmt)[1]


def source_info(raw: bytes, fmt: str, *, numeric_paths=None):
    """Return content and addressable parents; optionally project selected numeric text."""
    s, tree, spans, groups = _parse(raw,fmt)
    addressable = frozenset(groups)
    if numeric_paths is None:
        return tree, addressable
    numbers = {}
    for path in numeric_paths:
        if path[:-1] not in groups or path not in spans:
            continue
        value = tree
        for key in path:
            if type(value) is not dict or key not in value:
                break
            value = value[key]
        else:
            if type(value) in (int, float):
                a,b = spans[path]
                token = s[a:b]
                if token != _dump(value):
                    numbers[path] = token
    return tree, addressable, numbers


def _literal(v,fmt):
    if fmt=='toml':
        if type(v) not in (str,bool,int,float): _fail('TOML edits require a scalar')
        if type(v) is int and not -(1<<63)<=v<(1<<63): _fail('TOML integer out of bounds')
        # JSON uses a compatible subset of TOML basic string escapes except DEL.
        return _dump(v).replace(chr(127),r'\u007f')
    return _dump(v, keys=True)


def validate_integer_value(v: int, fmt: str):
    """Check an exact integer against the same value/literal guards as render."""
    _guard(v, 0, [0, 0])
    if fmt == 'toml':
        _literal(v, fmt)


def render(raw: bytes, fmt: str, changes: list) -> bytes:
    s,tree,spans,groups=_parse(raw,fmt)
    if type(changes) is not list or not 1<=len(changes)<=MAX_EDITS: _fail('expected 1..128 edits')
    paths=set(); planned=[]; cost=[0,0]
    for change in changes:
        if type(change) is not tuple or len(change)!=3: _fail('expected (path, op, value)')
        p,op,v=change
        if (type(p) is not tuple or not 1<=len(p)<=MAX_DEPTH or
            any(type(k) is not str or len(k)>1024 for k in p)): _fail('invalid object-key path')
        for k in p: _string(k)
        if p in paths: _fail('duplicate edit path')
        paths.add(p)
        if op not in ('add','replace'): _fail('unsupported operation')
        if p[:-1] not in groups: _fail('parent must be an existing addressable object/table')
        if fmt=='toml' and not _BARE.fullmatch(p[-1]): _fail('only bare TOML keys supported')
        parent=tree
        for k in p[:-1]: parent=parent[k]
        if (p[-1] in parent)!=(op=='replace'): _fail('stale add/replace')
        if op=='replace' and p not in spans: _fail('cannot replace a table')
        _guard(v,len(p),cost)
        if op=='replace' and _dump(parent[p[-1]],keys=True)==_dump(v,keys=True): _fail('no-op edit')
        planned.append((p,op,v))
    if any(p[:i] in paths for p in paths for i in range(1,len(p))): _fail('overlapping edit paths')
    wanted=copy.deepcopy(tree); updates=[]; additions={}
    for p,op,v in sorted(planned, key=lambda c:c[0]):
        cur=wanted
        for k in p[:-1]: cur=cur[k]
        cur[p[-1]]=v
        lit=_literal(v,fmt)
        if op=='replace': updates.append((*spans[p],lit))
        else: additions.setdefault(p[:-1],[]).append((p[-1],lit))
    for pp,items in additions.items():
        if fmt=='json':
            start,close,first,last,colon=groups[pp]
            pos=last if last is not None else start+1
            leading=s[start+1:(first if first is not None else close)]
            if '\n' in leading:
                nl='\r\n' if '\r\n' in leading else '\n'
                indent=leading.rsplit('\n',1)[1]+('  ' if first is None else '')
                pad=nl+indent; delim=','+pad
            else:
                pad=''; delim=', ' if colon==': ' else ','
            lead=delim if last is not None else pad
            rendered=[_dump(k)+colon+lit for k,lit in items]
            if len(lead)+len(delim)*(len(rendered)-1)+sum(map(len,rendered))>MAX_BYTES:
                _fail('candidate byte budget exceeded')
            chunk=lead+delim.join(rendered)
        else:
            pos=groups[pp]
            nl='\r\n' if '\r\n' in s else '\n'
            prefix=nl if pos and s[pos-1:pos]!='\n' else ''
            end='' if pos==len(s) and s and not s.endswith('\n') else nl
            chunk=prefix+nl.join(k+' = '+lit for k,lit in items)+end
        updates.append((pos,pos,chunk))
    pieces=[]; offset=0; budget=0
    for a,b,repl in sorted(updates, key=lambda x:(x[0],x[1])):
        if a<offset: _fail('overlapping byte edits')
        budget+=a-offset+len(repl)
        if budget>MAX_BYTES: _fail('candidate byte budget exceeded')
        pieces.extend((s[offset:a],repl)); offset=b
    pieces.append(s[offset:]);out=''.join(pieces).encode()
    # Treat the reparse as an independent structural invariant, including
    # type distinctions (Python's True==1 is not sufficient for this purpose).
    out_value=decode(out,fmt)
    if _dump(wanted,keys=True)!=_dump(out_value,keys=True): _fail('candidate failed semantic replay')
    return out
