"""Bounded data-only wire grammar shared by the trusted function adapter and host worker."""
import json
import keyword
import math
import re

MAX_INPUT=16_384
MAX_RESULT=7_000  # leaves room for the private framing ticket in an 8KiB guest stream
EXCEPTIONS={"ValueError","TypeError","KeyError","IndexError","ZeroDivisionError","OverflowError","AttributeError"}

def strict(raw,cap):
    if not isinstance(raw,bytes) or len(raw)>cap:
        raise ValueError("function JSON byte budget")
    def pairs(ps):
        d={}
        for k,v in ps:
            if k in d: raise ValueError("duplicate function JSON key")
            d[k]=v
        return d
    def no(x): raise ValueError("nonfinite JSON number")
    try:
        q=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=no)
    except (UnicodeError,RecursionError) as exc:
        raise ValueError("invalid function JSON") from exc
    remaining=1024
    def walk(x,lev):
        nonlocal remaining
        remaining-=1
        if lev>12 or remaining<0:raise ValueError("function JSON exceeds structural budget")
        t=type(x)
        if t is dict:
            for k,v in x.items(): walk(k,lev+1);walk(v,lev+1)
        elif t is list:
            for v in x: walk(v,lev+1)
        elif t is str:
            try: x.encode("utf-8")
            except UnicodeError as exc: raise ValueError("non-Unicode scalar in JSON") from exc
        elif t is int and not -(1<<63)<=x<1<<63: raise ValueError("function integer outside int64")
        elif t is float and not math.isfinite(x):raise ValueError("nonfinite function float")
    walk(q,0)
    return q

def dumps(x):
    return json.dumps(x,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")
def symbol(x):
    return (type(x) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}",x)
            and not keyword.iskeyword(x))
def source_path(p):
    if type(p) is not str or len(p)>256:return False
    parts=p.split("/")
    return (len(parts)<=7 and parts[-1].endswith(".py") and
            all(symbol(x) for x in parts[:-1]+[parts[-1][:-3]]))
OBSERVE_ARGUMENTS = "caller-arguments"

def check_input(x):
    if (type(x) is not dict or set(x) not in ({"args","kwargs"},{"args","kwargs","observe"})
         or ("observe" in x and x["observe"] != OBSERVE_ARGUMENTS)
         or type(x["args"]) is not list or type(x["kwargs"]) is not dict
         or len(x["args"])+len(x["kwargs"])>32 or any(not symbol(k) for k in x["kwargs"])):
        raise ValueError("expected {args:array,kwargs:object} of bounded data")
    return x

def observes_arguments(inputs):
    return inputs is not None and check_input(inputs).get("observe") == OBSERVE_ARGUMENTS

def invocation(inputs):
    # Observation is not a different call; only exact role collision keys drop it.
    x=check_input(inputs)
    return {"args":x["args"],"kwargs":x["kwargs"]}

def observation_profile(cases,legacy):
    return legacy+"/caller-arguments-v1" if any(
        observes_arguments(strict(c.stdin.encode(),MAX_INPUT)) for c in cases) else legacy

def check_output(x, *, inputs=None):
    extra=["arguments_after"] if observes_arguments(inputs) else []
    if (type(x) is not dict or
        (list(x)!=["return"]+extra and not(list(x)==["raises"]+extra
         and type(x["raises"]) is str and x["raises"] in EXCEPTIONS))):
        raise ValueError("expected tagged return or named ordinary exception"
                         + (" with selected argument observation" if extra else ""))
    if extra:
        after=x["arguments_after"]
        if (type(after) is not dict or list(after)!=["args","kwargs"]
             or type(after["args"]) is not list or type(after["kwargs"]) is not dict
             or len(after["args"])!=len(inputs["args"])
             or list(after["kwargs"])!=list(inputs["kwargs"])):
            raise ValueError("argument observation does not match caller slots")
    return x
