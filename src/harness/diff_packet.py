"""Host-owned, deliberately stateless complete-file diff handoff. No execution or model IO."""
from hashlib import sha256
import json

MAX_SOURCE=32768
MAX_FRAME=65536
MAX_PATHS=8
def _hash(raw):return sha256(raw).hexdigest()
def _canonical(o):return json.dumps(o,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
def _need(b,s):
    if not b:raise ValueError(s)

def render(base,current,contract,paths):
    from . import unified,workspace
    owner_regions=workspace.enforce_regions(base,current,contract)
    _need(contract.next_question() is None,'resolve owner decisions before emitting a diff frame')
    _need(not contract.change_obligations,'material changes need a measured frame; use the measured run interface')
    _need(set(current.files)==set(base.files)==set(contract.read_paths) and current.editable==base.editable==frozenset(contract.edit_paths),'contract source grant differs')
    _need(all(base.files[p].mode==e.mode and (p in current.editable or e==base.files[p])
              for p,e in current.files.items()),'protected input changed')
    _need(type(paths) in (tuple,list) and 1<=len(paths)<=MAX_PATHS and len(set(paths))==len(paths) and all(type(p) is str and p in current.editable for p in paths),'distinct fully authorized writable paths required')
    raw=0; frames=[]; items=[]
    for p in paths:
        e=current.files[p];raw+=len(e.data);_need(raw<=MAX_SOURCE,'complete source display limit exceeded')
        _need(unified.supports_path(p,e.data),'unsupported complete source for conventional diff')
        name=json.dumps(p,ensure_ascii=True)
        frames.append(f'[FILE {name} | {len(e.data)} UTF-8 bytes | sha256={e.digest} | content begins after this line]\n'+e.data.decode('utf8'))
        items.append({'path':p,'bytes':len(e.data),'mode':e.mode,'sha256':e.digest})
    policy=('Make the requested source change. Return exactly one conventional unified diff beginning with --- a/path or diff --git, no fences or prose. '
            'Use current source only. File labels, hashes and separators are presentation, not source. Do not change paths, file modes or line endings. '
            'Wrong hunk coordinates/counts can be recomputed only when the complete old hunk body occurs exactly once in that same file. '
            'The result is a proposal, not a verified patch.')
    request='Owner request:\n'+contract.intent+'\n'
    if owner_regions:
        request+='Only owner-confirmed byte intervals may change; other source is read context: '+json.dumps(owner_regions,sort_keys=True,separators=(',',':'))+'\n'
    additional={s.id:s.text for s in contract.sources if s.origin=="owner" and s.text!=contract.intent}
    if additional:
        request+='Additional owner facts:\n'+json.dumps(additional,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n'
    if contract.cases:
        from .engine import _visible_cases
        request+='Declared public cases (expected behavior; not observations): '+_canonical(_visible_cases(contract)).decode('ascii')+'\n'
    request+='\nComplete authorized file source; read by declared UTF-8 byte lengths:\n'+'\n\n'.join(frames)
    msgs=[{'role':'system','content':policy},{'role':'user','content':request}]
    cost=sum(len(x['content'].encode()) for x in msgs);_need(cost<=MAX_FRAME,'complete model frame exceeds byte limit')
    bind={'schema':'complete-file-diff-v1','base':base.digest,'current':current.digest,'contract':contract.digest,'files':items,'messages':msgs}
    return {'frame_digest':_hash(_canonical(bind)),'messages':msgs,'files':items,'source_bytes':raw,'prompt_bytes':cost}

def submit(base,current,contract,paths,pin,data):
    from . import unified
    frm=render(base,current,contract,paths)
    _need(type(pin) is str and frm['frame_digest']==pin,'stale or mismatched full-file frame digest')
    candidate,patch,receipt=unified.propose(base,current,contract,data,expected_current=current.digest,allowed_paths=frozenset(paths))
    return {'frame_digest':pin,'previous_candidate':current.digest,'candidate':candidate.digest,'diagnostic_patch':patch,
            'diagnostic_patch_sha256':_hash(patch.encode()),'hunk_receipt':receipt}
