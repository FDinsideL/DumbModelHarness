"""Trusted host worker for the optional function profile; imported harness files, never project files."""
import ast
import base64
import io
import re
import secrets
import sys
import tokenize
import unicodedata
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))  # -I excludes even this trusted package path
from _python_wasi_worker import Unsupported,observe,require,serve,supported
import _function_protocol as protocol

# Fixed guest driver. Source is a separate unchanged read-only file. The only substitutions
# are tagged literals and one validated identifier in a static import statement.
SINGLE_LOADER="""spec=importlib.util.spec_from_file_location('_wasi_subject',SOURCE)
 subject=importlib.util.module_from_spec(spec)
 sys.modules['_wasi_subject']=subject
 spec.loader.exec_module(subject)
 from _wasi_subject import SYMBOL as target"""
DRIVER_TEMPLATE=r'''import sys,json,importlib.util,math
from builtins import type as T
from types import FunctionType as F
OK=(ValueError,TypeError,KeyError,IndexError,ZeroDivisionError,OverflowError,AttributeError)
OUT=sys.stdout; ERR=sys.stderr
LOAD=json.loads; DUMP=json.dumps; FINITE=math.isfinite
data=LOAD(sys.stdin.read())
caller_args,caller_kwargs=data['args'],data['kwargs']
observe_arguments=data.get('observe')=='caller-arguments'
class SideEffect(BaseException): pass
class Sink:
 was_used=False
 def write(self,*unused): self.was_used=True; raise SideEffect
 def read(self,*unused): self.was_used=True; raise SideEffect
 @property
 def buffer(self): self.was_used=True; raise SideEffect
 def flush(self): pass
block=Sink()
def check(x,depth=0):
 global budget
 budget-=1
 if budget<0 or depth>12: raise SideEffect
 t=T(x)
 if t is str:
  if len(x.encode('utf-8'))>6980: raise SideEffect
 elif t is int:
  if not -(1<<63)<=x<(1<<63): raise SideEffect
 elif t is float:
  if not FINITE(x): raise SideEffect
 elif t is bool or x is None: pass
 elif t is list:
  for item in x: check(item,depth+1)
 elif t is dict:
  for k,v in x.items():
   if T(k) is not str: raise SideEffect
   check(k,depth+1); check(v,depth+1)
 else: raise SideEffect
budget=1024
try:
 sys.stdin=sys.stdout=sys.stderr=block
 LOADER
 if T(target) is not F or target.__module__!=MODLITERAL or target.__name__!=SYMLITERAL: raise SideEffect
 try:
  ret=target(*caller_args,**caller_kwargs)
 except BaseException as e:
  for permitted in OK:
   if T(e) is permitted: break
  else: raise SideEffect
  tag={'raises':T(e).__name__}
 else:
  if not observe_arguments: check(ret)
  tag={'return':ret}
 if observe_arguments:
  tag['arguments_after']={'args':caller_args,'kwargs':caller_kwargs}
  # One budget for the whole emitted packet, including its outer list and ticket.
  budget=1022
  check(tag,1)
 if block.was_used: raise SideEffect
 emitted=DUMP([TICKET,tag],ensure_ascii=True,separators=(',',':'),allow_nan=False)
 if len(emitted)>7100: raise SideEffect
except BaseException:
 sys.stdout=OUT; sys.stderr=ERR
 raise SystemExit(88) from None
sys.stdout=OUT;sys.stderr=ERR
OUT.write(emitted+'\n');OUT.flush()
'''
DRIVER=DRIVER_TEMPLATE.replace("LOADER",SINGLE_LOADER).replace("MODLITERAL","'_wasi_subject'")
NO_MODULES={"sys","io","typing"} # conservative profile of simple public data functions, not an OS sandbox
NO_NAMES={"print","open","input","help","__builtins__","exit","quit","type","object"}
NO_ATTR={"stdout","stderr","stdin","sys","os","builtins","modules","open","write","read",
         "load_module","exec_module","exit","system","popen","fileno","traceback"}

def _inert_main_prints(tree):
    # Only the exact *last* guard in an otherwise inert module prefix qualifies.
    # The pinned import loader sets the name to '_wasi_subject'. Nothing in this
    # prefix can call project code or bind the __name__ global before the test.
    guard=tree.body[-1] if tree.body else None
    if not isinstance(guard,ast.If) or guard.orelse: return set()
    cmp=guard.test
    if not (isinstance(cmp,ast.Compare) and isinstance(cmp.left,ast.Name) and cmp.left.id=="__name__"
        and len(cmp.ops)==1 and isinstance(cmp.ops[0],ast.Eq) and len(cmp.comparators)==1
        and isinstance(cmp.comparators[0],ast.Constant) and cmp.comparators[0].value=="__main__"):
        return set()
    # Annotations in pinned 3.14 are deferred (including its future-annotations
    # mode). Defaults/decorators/type parameters are evaluated or may bind code.
    for st in tree.body[:-1]:
        if isinstance(st,ast.Expr) and isinstance(st.value,ast.Constant) and isinstance(st.value.value,str):
            continue
        if isinstance(st,(ast.Import,ast.ImportFrom)):
            if any((a.asname or a.name.split(".")[0])=="__name__" for a in st.names):return set()
            continue  # same verified stdlib whitelist is still applied globally
        if isinstance(st,ast.FunctionDef) and not st.decorator_list and st.name!="__name__" and not getattr(st,"type_params",()):
            defaults=[*st.args.defaults,*(x for x in st.args.kw_defaults if x is not None)]
            if all(isinstance(d,ast.Constant) for d in defaults):continue
        return set()
    return {id(n.func) for st in guard.body for n in ast.walk(st) if isinstance(n,ast.Call)
            and isinstance(n.func,ast.Name) and n.func.id=="print"}

def _legacy_bases(tree,src):
    """A syntactic compatibility exception, not a new Python/OS capability.

    Only the old spelling of Python's implicit base is admitted. No arbitrary
    value lookup named object may occur elsewhere, including identifiers whose
    binding sites are stored as strings (e.g. aliases, parameters or def names).
    The class itself must be an ordinary inert sequence of method definitions.
    """
    legal=set()
    for c in tree.body:
        if not (isinstance(c,ast.ClassDef) and len(c.bases)==1 and isinstance(c.bases[0],ast.Name)
                and c.bases[0].id=="object" and not c.keywords and not c.decorator_list
                and not getattr(c,"type_params",())): continue
        def inert(st):
            if isinstance(st,ast.Expr) and isinstance(st.value,ast.Constant) and isinstance(st.value.value,str):return True
            if isinstance(st,ast.Pass):return True
            if not isinstance(st,ast.FunctionDef) or st.decorator_list or getattr(st,"type_params",()):return False
            if st.name.startswith("__") and st.name not in {"__init__","__repr__"}:return False
            return all(isinstance(d,ast.Constant) for d in (*st.args.defaults,*(d for d in st.args.kw_defaults if d is not None)))
        if all(inert(st) for st in c.body):legal.add(id(c.bases[0]))
    if not legal: return legal
    tokens=(unicodedata.normalize("NFKC",t.string) for t in tokenize.tokenize(io.BytesIO(src).readline)
            if t.type==tokenize.NAME)
    words=list(tokens)
    require(words.count("object")==len(legal) and "__builtins__" not in words,
            "legacy class requires the unshadowed builtin object only at its base positions")
    return legal

def eligible(src,sym,*,local_import=None,legacy_bases=False):
    supported(src,local_import=local_import)
    tree=ast.parse(src.decode("utf-8-sig"))
    # A missing target is not a synthetic AttributeError that can satisfy an exception contract.
    matches=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==sym]
    if sym is not None:
        require(len(matches)==1 and not matches[0].decorator_list,"expected one undecorated public top-level function")
    dormant=_inert_main_prints(tree)
    bases=_legacy_bases(tree,src) if legacy_bases else set()
    for node in ast.walk(tree):
        if isinstance(node,(ast.Import,ast.ImportFrom)):
            mods=[a.name for a in node.names] if isinstance(node,ast.Import) else [node.module]
            require(not any(m in NO_MODULES for m in mods),"function profile forbids direct runtime/stream imports")
            require(not any(a.name in NO_ATTR for a in node.names),"function profile forbids ambient capabilities")
        if isinstance(node,ast.Name):
            require(node.id not in NO_NAMES or id(node) in dormant or id(node) in bases,
                    "function profile requires data-only code without I/O/reflection")
        if isinstance(node,ast.Attribute):
            require(not node.attr.startswith("__") and node.attr not in NO_ATTR,
                    "function profile requires data-only code without stream or runtime access")

def function_case(ctx,dest,job,*,measure_fuel=False):
    caseid,path,src64,public,inputs=job
    require(protocol.source_path(path) and protocol.symbol(public),"invalid function target")
    src=base64.b64decode(src64,validate=True)
    eligible(src,public,legacy_bases=True)
    data=protocol.dumps(inputs)
    protocol.check_input(protocol.strict(data,protocol.MAX_INPUT))
    ticket=secrets.token_hex(24)
    slots={"SOURCE":repr("/app/"+path),"SYMBOL":public,"SYMLITERAL":repr(public),"TICKET":repr(ticket)}
    driver=re.sub(r"\b(SOURCE|SYMBOL|SYMLITERAL|TICKET)\b",lambda m:slots[m[0]],DRIVER).encode()
    observed=observe(ctx,dest,path,src,[],data,driver=driver,measure_fuel=measure_fuel)
    result=function_result(*observed[:3],ticket,inputs=inputs)
    return (*result,observed[3]) if measure_fuel else result

def function_result(rc,out,err,ticket,*,inputs=None):
    require(rc==0 and not err,"no isolated function result (exception, side effect, or unsupported value)")
    try:
        packet=protocol.strict(out,protocol.MAX_RESULT+100)
        require(type(packet) is list and len(packet)==2 and packet[0]==ticket,"missing trusted driver framing")
        result=protocol.check_output(packet[1],inputs=inputs)
        clean=protocol.dumps(result)+b"\n"
        require(protocol.dumps(packet)+b"\n"==out and len(clean)<=protocol.MAX_RESULT,
                "unexpected output or oversize function result")
    except (ValueError,RecursionError) as e:
        raise Unsupported("invalid function output/protocol") from e
    return 0,clean,b""

def canary(ctx,dest):
    # A stdlib-name collision must still load this exact module; test both results and known errors.
    src=b"class Amount(object):\n def __init__(self,x): self.x=x\ndef add(x,*,k):\n if k==0: raise AttributeError()\n if k<0: raise ValueError('no')\n return Amount(x).x+k\n"
    for k,out in ((2,b'{"return":5}\n'),(-1,b'{"raises":"ValueError"}\n'),(0,b'{"raises":"AttributeError"}\n')):
        got=function_case(ctx,dest,["startup","pkg/textwrap.py",base64.b64encode(src).decode(),
                         "add",{"args":[3],"kwargs":{"k":k}}])
        require(got==(0,out,b""),"function capability selfcheck failed")
    mutation=b"def touch(items):\n items.append(3)\n"
    got=function_case(ctx,dest,["startup","pkg/textwrap.py",base64.b64encode(mutation).decode(),
                         "touch",{"args":[[2]],"kwargs":{},"observe":"caller-arguments"}])
    require(got==(0,b'{"return":null,"arguments_after":{"args":[[2,3]],"kwargs":{}}}\n',b""),
            "function argument observation selfcheck failed")

if __name__=="__main__":
    serve(function_case=function_case,function_canary=canary)
