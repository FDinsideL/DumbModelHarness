"""Trusted package worker; subject ASTs inspected, never evaluated in the host."""
import ast
import base64
import re
import secrets
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import _function_protocol as f
import _package_protocol as p
from _function_wasi_worker import eligible, DRIVER_TEMPLATE, function_result
from _python_wasi_worker import Unsupported,require,digest,observe,serve

# Populate only the fixed package object, using its real file and name. No
# project path is added to sys.path. CPython resolves peer bytes via pkg.__path__.
LOADER="""if ROOT in sys.modules or importlib.util.find_spec(ROOT) is not None: raise SideEffect
 spec=importlib.util.spec_from_file_location(ROOT,INIT,submodule_search_locations=[PKGDIR])
 pkg=importlib.util.module_from_spec(spec)
 sys.modules[ROOT]=pkg
 spec.loader.exec_module(pkg)
 from QUAL import SYMBOL as target
 if sys.modules[MODLITERAL].__file__!=TARGET or pkg.__file__!=INIT: raise SideEffect"""

def check_package(sources,path,symbol):
    prefix,root,mods=p.layout(tuple(sources))
    require(path in sources and path!=mods["__init__"] and f.symbol(symbol),"invalid package entry")
    require(all(type(v) is bytes for v in sources.values()) and sum(map(len,sources.values()))<=p.MAX_TOTAL,
            "package source cap")
    edges={m:set() for m in mods}
    for m,q in mods.items():
        raw=sources[q]
        try:
            tree=ast.parse(raw.decode("utf-8-sig"))
        except (UnicodeError,SyntaxError,ValueError,RecursionError) as exc:
            raise Unsupported("package source outside supported parser profile") from exc
        def literal(x):
            return (isinstance(x,ast.Constant) and type(x.value) in (str,int,float,bool,type(None)) or
                    isinstance(x,(ast.Tuple,ast.List)) and all(literal(a) for a in x.elts))
        def bind(name):
            return p.ident(name,True) and name not in {"__init__"}
        def local(node):
            if not isinstance(node,ast.ImportFrom):return False
            owned=node.level>0 or (node.module or "").split(".")[0]==root
            if not owned:return False
            target=(node.module if node.level else (node.module or "")[len(root)+1:])
            require(node.level in (0,1) and target in mods and target!="__init__"
                    and all(bind(a.name) and bind(a.asname or a.name) for a in node.names),
                    "package import must name a contained sibling and its symbols")
            edges[m].add(target)
            return True
        for st in tree.body:
            if isinstance(st,ast.Expr) and isinstance(st.value,ast.Constant) and isinstance(st.value.value,str):continue
            if isinstance(st,ast.Pass):continue
            if isinstance(st,(ast.Import,ast.ImportFrom)):
                require(all(bind(a.asname or a.name.split(".")[0]) for a in st.names),
                        "invalid imported name")
                if m=="__init__":require(local(st) or isinstance(st,ast.ImportFrom) and
                       st.module=="__future__" and not st.level and all(a.name=="annotations" for a in st.names),
                       "package initializer permits only explicit local reexports")
                continue
            if (isinstance(st,ast.Assign) and all(isinstance(t,ast.Name) and
                    (bind(t.id) or t.id in {"__all__","__version__"}) for t in st.targets) and literal(st.value)):continue
            if m!="__init__" and isinstance(st,ast.FunctionDef):
                require(bind(st.name) and not st.decorator_list and not getattr(st,"type_params",())
                        and all(literal(v) for v in (*st.args.defaults,*[x for x in st.args.kw_defaults if x is not None])),
                        "unsupported package definition/decorator/default")
                continue
            raise Unsupported("package top level requires inert declarations")
        for st in ast.walk(tree):
            if isinstance(st,(ast.Import,ast.ImportFrom)):
                require(st in tree.body,"package imports must be explicit unconditional top-level imports")
            if isinstance(st,ast.Name) and st.id.startswith("__"):
                require(st.id in {"__all__","__version__"} and isinstance(st.ctx,ast.Store),
                        "package dunder/runtime state outside profile")
        eligible(raw,symbol if q==path else None,local_import=local)
    seen=set()
    def visit(m,stack):
        require(m not in stack,"cyclic package dependency")
        if m not in seen:
            for n in edges[m]:visit(n,stack|{m})
            seen.add(m)
    for m in mods:visit(m,set())
    return prefix,root,mods

def package_case(ctx,dest,job,*,measure_fuel=False):
    _,path,rows,public,inputs=job
    require(type(rows) is list and 2<=len(rows)<=p.MAX_FILES,"package manifest count")
    sources={}
    for name,sha,encoded in rows:
        require(name not in sources and type(encoded) is str and len(encoded)<=(p.MAX_TOTAL*4//3+4),"package source entry")
        raw=base64.b64decode(encoded,validate=True)
        require(digest(raw)==sha,"package source checksum mismatch")
        sources[name]=raw
    prefix,root,mods=check_package(sources,path,public)
    full=root+"."+path.rsplit("/",1)[1][:-3]
    data=f.dumps(inputs)
    f.check_input(f.strict(data,f.MAX_INPUT))
    ticket=secrets.token_hex(24)
    slots={"ROOT":repr(root),"INIT":repr("/app/"+mods["__init__"]),"PKGDIR":repr("/app/"+prefix),
           "QUAL":full,"SYMBOL":public,"MODLITERAL":repr(full),"TARGET":repr("/app/"+path),
           "SYMLITERAL":repr(public),"TICKET":repr(ticket)}
    src=re.sub(r"\b("+"|".join(slots)+r")\b",lambda m:slots[m[0]],DRIVER_TEMPLATE.replace("LOADER",LOADER)).encode()
    observed=observe(ctx,dest,path,sources[path],[],data,driver=src,measure_fuel=measure_fuel,
                       extra_sources=tuple((n,b) for n,b in sorted(sources.items()) if n!=path))
    result=function_result(*observed[:3],ticket,inputs=inputs)
    return (*result,observed[3]) if measure_fuel else result

def canary(ctx,dest):
    sample={"pkgcanary/__init__.py":b"",'pkgcanary/helper.py':b'K=4\n',
            "pkgcanary/main.py":b'from .helper import K\ndef add(x):\n if x is None: raise AttributeError()\n return x+K\n'}
    rows=[[n,digest(v),base64.b64encode(v).decode()] for n,v in sample.items()]
    require(package_case(ctx,dest,["canary","pkgcanary/main.py",rows,"add",{"args":[3],"kwargs":{}}])
            ==(0,b'{"return":7}\n',b""),"package import startup qualification failed")
    require(package_case(ctx,dest,["canary","pkgcanary/main.py",rows,"add",{"args":[None],"kwargs":{}}])
            ==(0,b'{"raises":"AttributeError"}\n',b""),"package exception startup qualification failed")
    sample["pkgcanary/main.py"]=b"from .helper import K\ndef add(x):\n x.append(K)\n"
    rows=[[n,digest(v),base64.b64encode(v).decode()] for n,v in sample.items()]
    require(package_case(ctx,dest,["canary","pkgcanary/main.py",rows,"add",
                         {"args":[[3]],"kwargs":{},"observe":"caller-arguments"}])
            ==(0,b'{"return":null,"arguments_after":{"args":[[3,4]],"kwargs":{}}}\n',b""),
            "package argument observation selfcheck failed")

if __name__=="__main__":
    serve(function_case=package_case,function_canary=canary)
