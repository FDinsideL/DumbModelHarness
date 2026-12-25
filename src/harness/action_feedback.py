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

def _periodic_end(data, needle, end, step):
    """Extend a confirmed periodic run by whole periods, not individual hits."""
    block = needle[-step:]
    # Grow checked blocks, bounded by the needle size. A failing block is
    # refined by halving, so we never scan the unrelated tail in Python.
    while data.startswith(block, end):
        end += len(block)
        if len(block) * 2 <= len(needle):
            block *= 2
    while len(block) > step:
        block = block[:len(block) // 2]
        if data.startswith(block, end):
            end += len(block)
    return end


def _overlapping_count(data, needle):
    size = len(needle)
    if size == 1:
        return data.count(needle)
    if size <= 32:
        # The original cheap native search loop for bounded short needles.
        n, pos = 0, 0
        while True:
            hit = data.find(needle, pos)
            if hit < 0:
                return n
            n += 1
            pos = hit + 1

    pos = data.find(needle)
    if pos < 0:
        return 0
    count = 1
    while True:
        hit = data.find(needle, pos + 1)
        if hit < 0:
            return count
        count += 1
        step = hit - pos
        pos = hit
        if step <= size // 2 and hit + size + step <= len(data):
            # Consecutive tightly overlapping hits establish a periodic run.
            # There are no hits between them, so continuing that same period
            # cannot hide intervening hits. After the run breaks, the next
            # hit must be > size/2 away (the periodicity/Fine-Wilf lemma).
            end = _periodic_end(data, needle, hit + size, step)
            count += (end - hit - size) // step
            pos = end - size


def anchor_facts(current, old, new):
    """Count overlapping literal old occurrences. Never infer that a patch already ran."""
    if type(current) is not bytes or type(old) is not bytes or type(new) is not bytes or not old:
        raise ValueError("nonempty old bytes required")
    if len(old)>262144 or len(new)>262144:
        raise ValueError("action byte limit")
    n = _overlapping_count(current, old)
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
