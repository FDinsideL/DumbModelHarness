"""Pure shape validation shared by trusted host parent and bounded package worker."""
import keyword
import re
import sys

MAX_FILES=8
MAX_TOTAL=64*1024  # source transport/execution budget, separate from model-view budget

def ident(s,private=False):
    return (type(s) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}",s)
            and not s.startswith("__") and not keyword.iskeyword(s)
            and (private or not s.startswith("_")))

def layout(paths):
    if not 2<=len(paths)<=MAX_FILES or len(set(paths))!=len(paths):
        raise ValueError("expected 2..8 distinct package sources")
    prefix=None
    modules={}
    for p in paths:
        if type(p) is not str or len(p)>150: raise ValueError("invalid package path")
        bits=p.split("/")
        if not (len(bits)==2 or (len(bits)==3 and bits[0]=="src")) or not bits[-1].endswith(".py"):
            raise ValueError("expected flat pkg/*.py or src/pkg/*.py")
        root,bare=bits[-2],bits[-1][:-3]
        if not ident(root) or root in sys.stdlib_module_names or (bare!="__init__" and not ident(bare,True)):
            raise ValueError("invalid module name or standard-library package collision")
        current="/".join(bits[:-1])
        if prefix is not None and current!=prefix: raise ValueError("expected one package root")
        prefix=current
        modules[bare]=p
    if "__init__" not in modules: raise ValueError("owner must capture exact package __init__.py")
    return prefix,prefix.split("/")[-1],modules
