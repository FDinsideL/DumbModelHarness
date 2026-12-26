"""Replace only complete physical lines inside a host-issued, revision-bound view.

The caller is trusted to offer exactly the views actually displayed. IDs are lookup
keys, not bearer capabilities: we rebuild/compare their binding before use.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from . import workspace as ws
from .model import NativeEditError

MAX_VIEW_BYTES=8192
MAX_LINES=200
MAX_REPLACEMENT_BYTES=24000
_ID=re.compile(r"r:[0-9a-f]{24}\Z")
_SEP=re.compile(br"\r\n|\r|\n")

@dataclass(frozen=True,slots=True)
class View:
    id: str
    path: str
    start: int
    stop: int
    data: bytes

def _lines(data):
    # (byte start, content end, stop, original terminator); no phantom EOF row.
    pos=0
    for sep in _SEP.finditer(data):
        yield pos,sep.start(),sep.end(),sep.group()
        pos=sep.end()
    if pos<len(data):
        yield pos,len(data),len(data),b""

def terminator_runs(rows):
    """Compact physical separator runs, in exact row order."""
    labels = {b'\n':'LF', b'\r\n':'CRLF', b'\r':'CR', b'':'EOF'}
    result=[]
    for _,_,_,end in rows:
        x=labels[end]
        if result and result[-1][0]==x:
            result[-1][1]+=1
        else:
            result.append([x,1])
    return result


def _boundary(data,i):
    return i==0 or i==len(data) or (data[i-1] in (10,13) and data[i-1:i+1]!=b"\r\n")

def issue(tree,contract,base_digest,path,start,stop):
    if (type(base_digest) is not str or not re.fullmatch(r"[0-9a-f]{64}",base_digest)
            or type(path) is not str or path not in tree.editable or path not in contract.edit_paths
            or path not in contract.read_paths):
        raise ValueError("range view not authorized")
    data=tree.files[path].data
    if (type(start) is not int or type(stop) is not int or
            not 0<=start<stop<=len(data) or stop-start>MAX_VIEW_BYTES or
            not _boundary(data,start) or not _boundary(data,stop)):
        raise ValueError("range must be a bounded interval of complete physical lines")
    raw=data[start:stop]
    raw.decode("utf-8")
    if b"\0" in raw or sum(1 for _ in _lines(raw))>MAX_LINES:
        raise ValueError("range view unsupported")
    identity=["line-view-v1",base_digest,contract.digest,tree.digest,path,start,stop,sha256(raw).hexdigest()]
    vid="r:"+sha256(json.dumps(identity,ensure_ascii=True,separators=(",",":")).encode()).hexdigest()[:24]
    return View(vid,path,start,stop,raw)

def render_view(view, *, include_path=True):
    # Omit the path only when the caller emits the exact same path in its
    # adjacent source label. Keep the bracketed view ID and numbering cue.
    label=f"{view.id} {view.path}" if include_path else view.id
    rows=[f"[{label} relative lines; N| is display only]"]
    for i,(a,b,_,_) in enumerate(_lines(view.data),1):
        rows.append(f"{i}|"+view.data[a:b].decode("utf-8"))
    return "\n".join(rows)

def is_range(edits):
    return type(edits) is list and any(type(r) is dict and "view" in r for r in edits)

def _field_error(native_labels, code, legacy):
    return NativeEditError(code) if native_labels else ValueError(legacy)

def validate(edits,*,native_labels=False):
    if type(edits) is not list or not 1<=len(edits)<=16:
        raise ValueError("expected 1..16 range edits")
    size=0
    for r in edits:
        if type(r) is not dict or set(r)!={"view","first","last","new_lines"}:
            raise _field_error(native_labels, "range_fields", "use only view,first,last,new_lines")
        key,lo,hi,rows=(r[k] for k in ("view","first","last","new_lines"))
        if type(key) is not str or not _ID.fullmatch(key):
            raise _field_error(native_labels, "view_field", "invalid range or rows")
        if type(lo) is not int or type(hi) is not int or not 1<=lo<=hi<=MAX_LINES:
            raise _field_error(native_labels, "range_bounds", "invalid range or rows")
        if type(rows) is not list or not 1<=len(rows)<=MAX_LINES:
            raise _field_error(native_labels, "range_rows", "invalid range or rows")
        for row in rows:
            if type(row) is not str or any(c in row for c in "\r\n\0"):
                raise _field_error(native_labels, "row_contents", "new_lines must contain UTF-8 line contents, no separators")
            size+=len(row.encode())
        if size>MAX_REPLACEMENT_BYTES:
            raise ValueError("range replacement byte cap")

def _replace(records,rows):
    ends=[r[3] for r in records]
    if len(ends)==len(rows):
        return b"".join(t.encode()+sep for t,sep in zip(rows,ends))
    kinds=set(ends)-{b""}
    if len(kinds)!=1:
        raise ValueError("line-count change needs one observed unambiguous separator")
    sep=kinds.pop()
    return sep.join(t.encode() for t in rows)+ends[-1]

def apply(tree,contract,base_digest,issued,edits,*,native_labels=False,original=None):
    scoped = getattr(getattr(contract,"scope",None),"edit_regions",None) is not None
    if scoped:
        original = tree if original is None and tree.digest == base_digest else original
        if not isinstance(original,ws.Snapshot) or original.digest != base_digest:
            raise ws.ScopeDenied("owner_region_requires_exact_original_snapshot")
        ws.enforce_regions(original,tree,contract)
    validate(edits,native_labels=native_labels)
    groups={};total=0;verified={};row_delta={}
    for r in edits:
        k=r["view"]
        if k not in issued:
            raise _field_error(native_labels, "unknown_view", "range view was not issued in this frame")
        v=issued[k]
        if k not in verified:
            if type(v) is not View or v.id!=k or v!=issue(tree,contract,base_digest,v.path,v.start,v.stop):
                raise _field_error(native_labels, "stale_view", "stale or unbound range view")
            verified[k]=list(_lines(v.data))
        lines=verified[k]
        if r["last"]>len(lines):
            raise _field_error(native_labels, "view_bounds", "range not contained in the issued view")
        selected=lines[r["first"]-1:r["last"]];a=v.start+selected[0][0];b=v.start+selected[-1][2]
        new=_replace(selected,r["new_lines"]);total+=len(new)
        if total>MAX_REPLACEMENT_BYTES:
            raise ValueError("range replacement byte cap")
        if tree.files[v.path].data[a:b]==new:
            raise ValueError("range_no_change")
        row_delta[v.path]=row_delta.get(v.path,0)+len(r["new_lines"])-len(selected)
        g=groups.setdefault(v.path,[])
        if any(a<j and i<b for i,j,_ in g):
            raise ValueError("overlapping range edits")
        g.append((a,b,new))
    draft=tree
    for path,cuts in groups.items():
        f=tree.files[path];t=f.data
        for a,b,new in sorted(cuts,reverse=True):
            t=t[:a]+new+t[b:]
        # An empty content row at unterminated EOF could otherwise implicitly
        # remove the last real row/alter final newline when rendered.
        def final_sep(data):
            return b"\r\n" if data.endswith(b"\r\n") else data[-1:] if data.endswith((b"\r",b"\n")) else b""
        if sum(1 for _ in _lines(t)) != sum(1 for _ in _lines(f.data))+row_delta[path]:
            raise ValueError("range would merge physical lines at a separator seam")
        if final_sep(t)!=final_sep(f.data):
            raise ValueError("range would change the file's final line terminator")
        draft=ws.edit_exact(draft,path,f.digest,f.data,t)
    if scoped:
        ws.enforce_regions(original,draft,contract)
    return draft
