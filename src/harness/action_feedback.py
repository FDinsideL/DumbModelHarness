"""Finite, source-bound feedback for action wires. Never proposes or applies an edit."""
from .workspace import Snapshot

EMPTY = "empty_proposal"

def empty_proposal(action):
    """Recognize only these two complete declared forms, not malformed/provider data."""
    return type(action) is dict and (
        action == {"edits": []} or action == {"action": "propose", "edits": []})

def empty_hint(*, anchored, can_read, external=False):
    fields = "path,old,new" if external else "span,old,new" if anchored else "span,replacement"
    head = "0 edits; nothing changed or tested. Supply at least 1 edit with " + fields + "."
    return head + (" Or request a current source read." if can_read else "")

def empty_key(snapshot_digest, issued, evidence, capabilities):
    """Pure prior-state comparison; caller supplies stable public-evidence/action identities."""
    return snapshot_digest, tuple(sorted(issued)), evidence, capabilities

def anchor_facts(current, old, new):
    """Count overlapping literal old occurrences. Never infer that a patch already ran."""
    if type(current) is not bytes or type(old) is not bytes or type(new) is not bytes or not old:
        raise ValueError("nonempty old bytes required")
    if len(old)>262144 or len(new)>262144:
        raise ValueError("action byte limit")
    def hits(needle):
        n, pos = 0, 0
        while True:
            i = current.find(needle,pos)
            if i < 0:
                return n
            n += 1
            pos = i + 1
    n = hits(old)
    if old == new:
        return {"reason":"anchor_no_change","count":n}
    if n == 0:
        return {"reason":"anchor_not_found","count":0,"replacement_present":bool(new and new in current)}
    return {"reason":"anchor_unique" if n == 1 else "anchor_ambiguous","count":n}

def file_anchor_facts(snapshot, path, old, new):
    """For exact-file external proposals: no source echo and no access outside writable grant."""
    if not isinstance(snapshot,Snapshot) or type(path) is not str or path not in snapshot.editable:
        raise ValueError("not a granted writable file")
    if type(old) is not str or type(new) is not str:
        raise ValueError("expected literal text")
    return anchor_facts(snapshot.files[path].data,old.encode(),new.encode())
