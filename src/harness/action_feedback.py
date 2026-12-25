"""Finite, source-bound feedback for action wires. Never proposes or applies an edit."""
import json
from .workspace import Snapshot

EMPTY = "empty_proposal"

def empty_proposal(action):
    """Recognize only these two complete declared forms, not malformed/provider data."""
    return type(action) is dict and (
        action == {"edits": []} or action == {"action": "propose", "edits": []})

def empty_hint(*, anchored, can_read, external=False, can_find=False):
    fields = "path,old,new" if external else "span,old,new" if anchored else "span,replacement"
    head = "0 edits; nothing changed or tested. Supply at least 1 edit with " + fields + "."
    return head + (" Or request a current source read." if can_read else
                   " Or use the offered literal lookup." if can_find else "")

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


MAX_NO_EFFECT_FEEDBACK = 480  # existing check/action_feedback wrapper adds 29 UTF-8 bytes

def no_effect_feedback(base, current, candidate, contract, environment, reference, retained, attempt, action=None):
    """Only compare live, bound known failures; equality is not behavioral proof.

    The caller has already admitted and independently checked the candidate.
    This cannot authorize edits, grade a candidate or authenticate a receipt.
    """
    from .contract import CAPTURE_FACETS, Contract
    from .verify import CaseResult, Verification
    if (type(base) is not Snapshot or type(current) is not Snapshot or type(candidate) is not Snapshot
            or type(contract) is not Contract or type(environment) is not str or not environment
            or any(type(v) is not Verification or type(v.status) is not str or type(v.verdict) is not str
                   for v in (reference, retained, attempt))
            or current.digest == candidate.digest or candidate.digest == base.digest):
        return None
    if (reference.status, reference.verdict) != ("needs_change", "FAIL") or (
            attempt.status, attempt.verdict) != ("no_verified_patch", "FAIL"):
        return None
    original = current.digest == base.digest
    if (original and retained is not reference or not original and
            (retained.status, retained.verdict) != ("no_verified_patch", "FAIL")):
        return None
    reports = ((base, reference), (current, retained), (candidate, attempt))
    roster = tuple((c.id, c.kind, c.required) for c in contract.cases)
    if any(c.guest_fuel_cap is not None for c in contract.cases):
        return None
    for tree, report in reports:
        if (type(report.binding) is not tuple or not report.matches(base, tree, contract, environment)
                or type(report.cases) is not tuple or any(type(r) is not CaseResult or type(r.required) is not bool
                    or type(r.id) is not str or type(r.kind) is not str or type(r.verdict) is not str for r in report.cases)
                or tuple((r.id, r.kind, r.required) for r in report.cases) != roster):
            return None
    def fingerprint(value):
        return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)
    def phase_facets(case, row, original_phase):
        # Baseline ordinary preservation checks only explicitly expected fields;
        # fresh candidate preservation checks the complete captured reference.
        # An owner-selected capture is exact in both phases. A failed change
        # comparison may stop at its first mismatching expected field.
        checked = row.compared_facets
        if type(checked) is not tuple or any(type(f) is not str for f in checked):
            return False
        declared = tuple(f for f in CAPTURE_FACETS if getattr(case, f) is not None)
        if case.kind == "preserve":
            expected = case.capture or (declared if original_phase else CAPTURE_FACETS)
            return row.verdict == "PASS" and checked == expected
        return checked == declared if row.verdict == "PASS" else bool(checked) and checked == declared[:len(checked)]
    pairs = []
    for case, before, kept, rejected in zip(contract.cases, reference.cases, retained.cases, attempt.cases):
        if not before.required:
            continue
        if any(r.verdict not in ("PASS", "FAIL") or r.guest_fuel is not None
                or not fingerprint(r.reference_facets_digest) or not fingerprint(r.base_observation)
                for r in (before, kept, rejected)):
            return None
        if not (phase_facets(case, before, True) and phase_facets(case, kept, original)
                and phase_facets(case, rejected, False)):
            return None
        # Only a preservation-clean checkpoint is eligible; a new failure or
        # changed full observation (even when the verdict is unchanged) is not.
        if (before.kind == "preserve" and any(r.verdict != "PASS" for r in (before, kept, rejected))
                or before.base_observation != kept.base_observation or before.base_observation != rejected.base_observation
                or kept.verdict != rejected.verdict
                or (not original or case.kind == "change") and kept.compared_facets != rejected.compared_facets):
            return None
        prior = kept.base_observation if original else kept.candidate_observation
        if not fingerprint(prior) or not fingerprint(rejected.candidate_observation) or prior != rejected.candidate_observation:
            return None
        pairs.append(kept)
    if (not any(r.kind == "change" and r.verdict == "FAIL" for r in pairs)
            or not reference.same_reference(retained) or not reference.same_reference(attempt)):
        return None
    counts = {k: [sum(r.kind == k and r.verdict == "PASS" for r in pairs),
                   sum(r.kind == k for r in pairs)] for k in ("change", "preserve")}
    feedback = {"reason":"no_observed_effect", "same_required_observations":len(pairs),
                "change_passed":counts["change"], "preserve_passed":counts["preserve"],
                "previous_proposal_not_applied":True,
                "hint":"Required observations unchanged. Use retained current source and failure witness; do not repeat this edit."}
    # Optional bounded preview of an already-admitted edit. It is proposal data,
    # never a new edit grant. No lookup, undisplayed source or candidate fix.
    if type(action) is dict and action.get("action") == "propose" and type(action.get("edits")) is list and action["edits"]:
        record = action["edits"][0]
        if type(record) is dict:
            preview = {}
            if type(record.get("span")) is str and 0 < len(record["span"]) <= 64:
                preview["span"] = record["span"]
                for key in ("old", "new", "replacement"):
                    if type(record.get(key)) is str:
                        try: raw = record[key].encode("utf8")
                        except UnicodeError: return feedback
                        preview[key] = raw[:64].decode("utf8", errors="ignore")
                        if len(raw) > 64:
                            preview["clipped"] = True
            elif (type(record.get("view")) is str and 0 < len(record["view"]) <= 64
                  and type(record.get("first")) is int and type(record.get("last")) is int
                  and 1 <= record["first"] <= record["last"] <= 200):
                preview = {"view":record["view"], "first":record["first"], "last":record["last"]}
            if preview:
                projected = {**feedback, "rejected_edit_preview":preview}
                try:
                    size = len(json.dumps(projected, ensure_ascii=False, allow_nan=False, sort_keys=True,
                                          separators=(",", ":")).encode("utf8"))
                except UnicodeError:
                    return feedback
                if size <= MAX_NO_EFFECT_FEEDBACK:
                    feedback = projected
    return feedback
