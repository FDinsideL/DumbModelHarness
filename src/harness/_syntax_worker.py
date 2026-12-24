"""Private, current-platform grammar check. No project imports, eval, exec or source execution."""
import base64
import hashlib
import json
import re
import resource
import sys
import warnings
from pathlib import Path


class Unknown(Exception): pass
def check(v,reason):
    if not v: raise Unknown(reason)

# Import trusted static policy functions only, after resource limits and isolated startup.
def read_source(data):
    s=base64.b64decode(data,validate=True)
    check(len(s)<=256*1024 and b"\x00" not in s,"source bounds or encoding")
    text=s.decode("utf-8-sig")
    for header in text.split("\n",2)[:2]:
        enc=re.match(r"^[ \t\f]*\#.*?coding[:=][ \t]*([-\w.]+)",header)
        check(not enc or enc[1].lower() in {"utf-8","utf8","utf_8"},"source encoding outside profile")
    return s,text

# Deliberately bound reasons: never relay model-controlled identifiers, source lines or
# SyntaxError.text. Only small fixed parser phrases/punctuation are allowed.
def public_reason(error):
    m=error.msg
    resource_msgs=("too many","exceeds the limit","maximum recursion","recursion depth","out of memory","integer string conversion")
    if any(x in m.lower() for x in resource_msgs):
        raise Unknown("parser complexity limit")
    if isinstance(error,TabError): return "TabError: inconsistent tabs and spaces"
    if isinstance(error,IndentationError):
        if m.startswith("expected an indented block"):return "IndentationError: expected an indented block"
        if m=="unexpected indent": return "IndentationError: unexpected indent"
        if m.startswith("unindent does not match"): return "IndentationError: unindent does not match an outer indentation level"
        return "IndentationError: invalid indentation"
    allow={"invalid syntax","invalid decimal literal","invalid hexadecimal literal","unexpected EOF while parsing",
           "unexpected character after line continuation character","'return' outside function",
           "'break' outside loop","'continue' not properly in loop","cannot assign to literal",
           "positional argument follows keyword argument","non-default argument follows default argument",
           "expected ':'","expected 'except' or 'finally' block","cannot assign to function call"}
    if m in allow or re.fullmatch(r"'[\(\[\{]' was never closed|unmatched '[\)\]\}]'",m):
        return "SyntaxError: "+m
    if m.startswith("invalid syntax."):return "SyntaxError: invalid syntax"
    if m.startswith("unterminated string literal"):return "SyntaxError: unterminated string literal"
    if m.startswith("closing parenthesis"):return "SyntaxError: mismatched delimiters"
    return "SyntaxError: rejected by host Python grammar"

def core(targets,s0,s1):
    from _python_wasi_worker import supported,Unsupported, DENIED_NAMES
    from _function_wasi_worker import eligible, NO_NAMES, NO_ATTR
    b,old=read_source(s0);c,new=read_source(s1)
    def qualify(s):
        if targets:
            for t in targets:eligible(s,t,legacy_bases=True)
        else:
            supported(s)
    try:
        compile(old,"<captured>","exec",dont_inherit=True,optimize=0)
        qualify(b)
    except (SyntaxError,Unsupported):
        raise Unknown("previous candidate not supported by this parser/profile") from None
    try:
        compile(new,"<captured>","exec",dont_inherit=True,optimize=0)
    except SyntaxError as err:
        why=public_reason(err)
        # Invalid Python has no authoritative AST. Never say a changed import or
        # changed known policy-sensitive source is syntax-only. Keeping raw lines
        # may abstain on harmless comments/strings; that is intentional.
        names=set(DENIED_NAMES)|{"import","from","__name__","modules","meta_path","path_hooks",
                                "path_importer_cache","getmodule","settrace","setprofile","load_module"}
        if targets: names.update(NO_NAMES|NO_ATTR)
        keys=re.compile(r"\b(?:"+"|".join(map(re.escape,sorted(names)))+r"|__[A-Za-z0-9_]+__)\b")
        def sensitive(t):
            return [line for line in t.splitlines() if keys.search(line)]
        check(sensitive(old)==sensitive(new),"ambiguous syntax and scope changes")
        for target in targets:
            pat=r"(?m)^def[ \t]+"+re.escape(target)+r"[ \t]*\("
            check(len(re.findall(pat,new))==1,"missing or ambiguous declared function")
        check(type(err.lineno) is int and type(err.offset) is int and err.lineno>0 and err.offset>0,
              "parser provided no precise location")
        return ["syntax",err.lineno,err.offset,why]
    try:
        qualify(c)
    except Unsupported:
        raise Unknown("candidate outside the supported static execution profile") from None
    return ["ready"]

def main():
    # No guest, package loading, caches, working tree or model endpoint.
    resource.setrlimit(resource.RLIMIT_AS,(192<<20,192<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(1,2))
    resource.setrlimit(resource.RLIMIT_FSIZE,(0,0))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_NOFILE,(32,32))
    warnings.simplefilter("ignore")
    src=sys.stdin.buffer.read(710001)
    h=hashlib.sha256(src).hexdigest()
    try:
        check(len(src)<=710000,"worker request bounds")
        targets,s0,s1=json.loads(src)
        check(type(targets) is list and len(targets)<=8 and
              all(type(t) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}",t) for t in targets),
              "invalid symbol scope")
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        result=core(targets,s0,s1)
    except Unknown as e:result=["unavailable",str(e)]
    except (ValueError,TypeError,RecursionError,MemoryError,UnicodeError,OSError):
        result=["unavailable","parser profile, input, or resource limit"]
    data=json.dumps([h,*result],ensure_ascii=True,separators=(",",":")).encode("ascii")
    if len(data)>1024:raise SystemExit(2)
    sys.stdout.buffer.write(data)
if __name__=="__main__":main()
