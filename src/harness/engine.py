"""Deterministic orchestration. No repository code is executed by this module."""
from dataclasses import asdict, dataclass, is_dataclass
from hashlib import sha256
import json
import time
import uuid

from . import anchors, regions, contrasts, action_feedback as af
from . import line_edits as le
from .source_context import find_context, MAX_BYTES as FIND_MAX
from . import model as wire
from . import verify as ver
from . import workspace as ws


@dataclass(frozen=True)
class Limits:
    calls: int = 8
    candidates: int = 3
    reads: int = 2
    tokens: int = 16000
    output: int = 1000
    seconds: float = 120.0
    find_bytes: int = 8192  # cumulative UTF-8 search result bytes, including labels


def _answer(status, reason, base, contract, env, **extra):
    return {"schema": 1, "status": status, "reason": reason, "base": base.digest,
            "contract": contract.digest, "environment": env, "performance": "not_measured",
            "original_written": False, **extra}


def _pre(base, contract, env, runner):
    q = contract.next_question()
    if q:
        return _answer("needs_decision", str(q), base, contract, env), None
    result = ver.baseline(base, contract, env, runner)
    if result.status != "needs_change":
        extra = {"question":result.reason} if (getattr(contract,"change_obligations",()) and result.reason.startswith("Which input and expected output or status demonstrate change ")) else {}
        return _answer(result.status, "baseline", base, contract, env, verification=contrasts.report(result,contract), **extra), result
    return None, result


def _obligation_signal(witness, proof):
    """List only observed, owner-linked checks. Missing evidence is not a model assertion."""
    if witness is None:
        return None
    declared=proof.get("coverage",{}).get("change_obligations",())
    if not declared:
        return witness
    rows={r["id"]:r for r in proof["cases"]}
    compact=[]
    for o in declared:
        phase=o["candidate_state"]
        if phase=="not_measured":
            failed=list(o["original_fail_case_ids"])
        else:
            failed=[i for i in o["required_case_ids"] if rows[i]["verdict"]=="FAIL"]
        entry={"source":o["source_id"],"stage":"original" if phase=="not_measured" else "candidate",
               "first_failed_case":failed[0] if failed else None}
        if failed and failed[0]!=witness["id"]:
            rec=rows[failed[0]];entry.update(expected=rec["expected"][:180],actual=rec["actual"][:180])
        compact.append(entry)
    # A primary preservation witness does not erase other observed regressions.
    # Only explicitly required public cases in the live proof are eligible.
    regressions=([r for r in proof["cases"] if r["required"] and r["kind"]=="preserve"
                  and r["verdict"]=="FAIL" and r["id"]!=witness["id"]]
                 if len(declared)>=2 else [])
    # At most seven additional regressions (native contract cap is eight).
    # Clipped public display only; the authoritative verification is untouched.
    preservation=[{"id":r["id"],"reason":r["reason"][:80],
                   "expected":r["expected"][:180],"actual":r["actual"][:180]}
                  for r in regressions[:7]]
    paired=proof.get("coverage",{}).get("preserve_contrasts")
    return {**witness,"confirmed_change_evidence":compact,
            **({"additional_preservation_failures":preservation} if preservation else {}),
            **({"additional_preservation_failures_truncated":True} if len(regressions)>7 else {}),
            **({"preserve_contrasts":paired} if paired else {})}


def _witness(verification,contract=None):
    row=verification.first_difference
    if row is None:
        return None
    witness={k:getattr(row,k) for k in ("id","kind","reason","expected","actual")}
    if getattr(row,"text_difference",None): witness["text_difference"]=row.text_difference
    return _obligation_signal(witness,contrasts.report(verification,contract)) if verification.obligations else witness


def _final(base, candidate, contract, env, runner, patch_text, reference):
    # Do not promote an intermediate pass. Use actual delivered bytes, not the mutable proposal.
    replay = ws.apply_patch(base, patch_text)
    ws.enforce_regions(base,replay,contract)
    if replay.digest != candidate.digest:
        return _answer("unverified", "patch_replay_mismatch", base, contract, env)
    proof = ver.verify(base, replay, contract, env, runner)
    if proof.status == "already_satisfied" or (proof.status == "observed_checks_passed" and not reference.same_reference(proof)):
        return _answer("unverified","preservation_reference_changed_on_replay",base,contract,env)
    extra = {"candidate": replay.digest, "verification": contrasts.report(proof,contract),
             "baseline_witness": _witness(reference,contract)}
    if proof.status == "observed_checks_passed":
        extra.update(patch=patch_text, patch_sha256=sha256(patch_text.encode()).hexdigest())
    return _answer(proof.status, "fresh_patch_replay", base, contract, env, **extra)


def check(base, patch_text, contract, env, runner, *, syntax_inspector=None):
    candidate = ws.apply_patch(base, patch_text)
    ws.enforce_regions(base,candidate,contract)
    pre, reference = _pre(base, contract, env, runner)
    if pre:
        # An unnecessary diff is never presented as verified.
        if pre["status"] == "already_satisfied" and candidate.digest != base.digest:
            pre["reason"] = "already_satisfied_patch_not_needed"
        return pre
    if syntax_inspector is not None:
        try:
            problem = syntax_inspector(base,candidate,contract)
        except ver.RunUnavailable as exc:
            return _answer("unverified","syntax_inspection_unavailable",base,contract,env,detail=str(exc)[:240],
                           observed_candidate_cases=0)
        if problem is not None:
            return _answer("repairable_proposal","candidate_syntax_error",base,contract,env,
                           syntax=problem.to_dict(),rejected_candidate=candidate.digest,
                           observed_candidate_cases=0,retry_from_previous_view=True,baseline_witness=_witness(reference,contract))
    result = ver.verify(base, candidate, contract, env, runner)
    if result.status == "already_satisfied" or (result.status in ("observed_checks_passed","no_verified_patch") and not reference.same_reference(result)):
        return _answer("unverified","baseline_reference_changed",base,contract,env)
    if result.status != "observed_checks_passed":
        return _answer(result.status, "candidate_checks", base, contract, env,
                       candidate=candidate.digest, verification=contrasts.report(result,contract),baseline_witness=_witness(reference,contract))
    return _final(base, candidate, contract, env, runner, patch_text, reference)


@dataclass(frozen=True)
class Span:
    path: str
    start: int
    stop: int
    old: bytes
    write: bool
    eof: bool = False


def _spans(tree, edit_paths, version, first_path):
    spans = {}
    for path in sorted(tree.files, key=lambda p: (p != first_path, p)):
        data = tree.files[path].data
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        # Chunk without splitting UTF-8 or granting edits to clipped spans.
        cursor = 0
        window = 0
        for line in data.splitlines(keepends=True):
            if cursor > window and cursor - window + len(line) > 1600:
                key = f"v{version}:s{len(spans)+1}"
                spans[key] = Span(path, window, cursor, data[window:cursor], path in edit_paths, cursor==len(data))
                window = cursor
            cursor += len(line)
            if cursor - window > 4000:  # no clipped/partially seen writable span
                window = cursor
        if cursor > window:
            key = f"v{version}:s{len(spans)+1}"
            spans[key] = Span(path, window, cursor, data[window:cursor], path in edit_paths, cursor==len(data))
        if len(spans) > 1024:
            raise ValueError("project exceeds prototype span limit")
    return spans


def shown_spans(tree,spans,reads,*,all_spans=False,large_view=False):
    if not spans:
        raise ValueError("no text spans")
    if all_spans:
        cap=32768 if large_view else 16384
        if reads or len(spans)>(32 if large_view else 16) or sum(len(f.data) for f in tree.files.values())>cap:
            raise ValueError(f"--all requires at most {32 if large_view else 16} spans and {cap} source bytes; do not mix with --read")
        # Some oversized or non-text records cannot be issued as spans. Never
        # label partial disclosure as complete, even when input bytes fit.
        for name,entry in tree.files.items():
            parts=[s for s in spans.values() if s.path==name]
            if b"".join(s.old for s in parts)!=entry.data:
                raise ValueError("--all cannot show every captured byte")
        return set(spans)
    if len(reads)>2 or len(set(reads))!=len(reads) or any(k not in spans for k in reads):
        raise ValueError("unknown or unavailable text span")
    return {next(iter(spans)),*reads}


def external_view(tree, edit_paths, first, reads, version, *, all_spans=False, anchored=False,large_view=False):
    """Both frame and propose rebuild the exact same authorized, immutable view."""
    spans = _spans(tree, edit_paths, version, first)
    shown = shown_spans(tree, spans, reads, all_spans=all_spans,large_view=large_view)
    if anchored and all_spans:
        return regions.coalesce(spans, shown, version, full_visibility=True,large_view=large_view)
    return spans, shown


def _edits(tree, spans, shown, edits):
    grouped = {}
    seen = set()
    for edit in edits:
        key = edit["span"]
        if key in seen or key not in shown or key not in spans or not spans[key].write:
            raise ValueError("span_not_issued_or_not_editable")
        seen.add(key)
        s = spans[key]
        blob = tree.files[s.path].data
        if blob[s.start:s.stop] != s.old:
            raise ValueError("stale_span")
        grouped.setdefault(s.path, []).append((s.start, s.stop, edit["replacement"].encode("utf-8")))
    draft = tree
    for path, replacements in grouped.items():
        old = tree.files[path].data
        data = old
        previous = len(old)
        for start, stop, new in sorted(replacements, reverse=True):
            if stop > previous:
                raise ValueError("overlapping_spans")
            data = data[:start]+new+data[stop:]
            previous = start
        if data != old:
            draft = ws.edit_exact(draft, path, sha256(old).hexdigest(), old, data)
    return draft


def _visible_cases(contract):
    fields = ("id", "kind", "argv", "stdin", "stdout", "stderr", "exit_code", "compare", "required")
    return [{**{field:getattr(c,field) for field in fields},**(
        {"capture":list(c.capture),"allow_error":c.allow_error,
         "source_of_expected":"independently pinned original observations"} if getattr(c,"capture",()) else {}
    ),**({"guest_fuel_cap":c.guest_fuel_cap} if getattr(c,"guest_fuel_cap",None) is not None else {})} for c in contract.cases]


def range_views(tree,contract,base_digest,spans,shown):
    issued={}
    for key in sorted(shown):
        s=spans[key]
        if not s.write or s.path not in contract.edit_paths:
            continue
        # Not all legacy spans are eligible numbered views (oversized/partial line).
        try: view=le.issue(tree,contract,base_digest,s.path,s.start,s.stop)
        except ValueError: continue
        if view.data!=s.old or view.id in issued:
            raise ValueError("stale or duplicate range geometry")
        issued[view.id]=view
    return issued


def complete_line_views(tree,original,contract,spans,shown,version,*,anchored,line_ranges,all_spans,large_view=False):
    """Keep old chunk grants; offer one alias only for complete bounded files.

    This is a presentation convenience, not new scope. Frame and proposal
    reconstruct the same alias from exact original/current snapshots.
    """
    issued=range_views(tree,contract,original.digest,spans,shown) if anchored and line_ranges else {}
    if (not all_spans or not anchored or not line_ranges or len(spans)<2 or set(spans)!=shown
            or len(tree.files)!=1 or tree.editable!=frozenset(tree.files)
            or set(contract.read_paths)!=set(tree.files) or set(contract.edit_paths)!=set(tree.files)
            or len(issued)!=len(spans)):
        return spans,shown,issued,None
    path=next(iter(tree.files)); raw=tree.files[path].data
    grants=ws.enforce_regions(original,tree,contract)
    if grants and (len(grants)!=1 or grants[0]["operation"]!="replace"
                   or grants[0]["original_start"]!=0 or grants[0]["current_start"]!=0
                   or grants[0]["original_stop"]!=len(original.files[path].data)
                   or grants[0]["current_stop"]!=len(raw)):
        return spans,shown,issued,None
    # The existing line-view validator supplies the unchanged byte, row,
    # separator, UTF-8 and NUL bounds; no cap is duplicated or enlarged.
    try: whole=le.issue(tree,contract,original.digest,path,0,len(raw))
    except ValueError: return spans,shown,issued,None
    joined,labels=regions.coalesce(spans,shown,version,full_visibility=True,large_view=large_view)
    if len(joined)!=1 or joined is spans:
        return spans,shown,issued,None
    key=next(iter(joined))
    if joined[key].old!=whole.data or whole.id in issued or key in spans:
        raise ValueError("inconsistent complete file view")
    return {**spans,**joined},shown|labels,{**issued,whole.id:whole},key


def apply_wire(tree,contract,base_digest,spans,shown,edits,*,anchored,issued=None,original=None):
    scoped=getattr(getattr(contract,"scope",None),"edit_regions",None) is not None
    if scoped:
        original=tree if original is None and tree.digest==base_digest else original
        if not isinstance(original,ws.Snapshot) or original.digest!=base_digest:
            raise ws.ScopeDenied("owner_region_requires_exact_original_snapshot")
        ws.enforce_regions(original,tree,contract)
    if le.is_range(edits):
        if not anchored or not issued:
            raise ValueError("no writable line view issued")
        # Caller supplies only the actually rendered set; views are revalidated on apply.
        return le.apply(tree,contract,base_digest,issued,edits,native_labels=True,original=original)
    draft=(anchors.apply if anchored else _edits)(tree,spans,shown,edits)
    if scoped:
        ws.enforce_regions(original,draft,contract)
    return draft


def full_diff_paths(current, spans, shown, *, issued=None):
    """Grant only contiguous, fully displayed, byte-exact current writable files.
    Numbered views are logical displays, not raw-file unified-diff grants. Neither
    evidence nor a preview can enlarge this set, even if their text happens to match.
    """
    blocked={v.path for v in (issued or {}).values()}
    by_path={}
    for key in shown:
        span=spans.get(key)
        if span is None or not span.write or span.path not in current.editable or span.path in blocked:
            continue
        by_path.setdefault(span.path,[]).append(span)
    from .unified import supports_path
    allowed=set()
    for path,parts in by_path.items():
        raw=current.files[path].data
        if not raw or not supports_path(path,raw):continue
        offset=0
        for span in sorted(parts,key=lambda s:s.start):
            if span.start!=offset or not offset<span.stop<=len(raw) or raw[offset:span.stop]!=span.old:
                break
            offset=span.stop
        else:
            if offset==len(raw):allowed.add(path)
    return frozenset(allowed)


def _owner_full_label(contract, spans, shown, owner_regions):
    # The already-validated current grant is presentation metadata only.
    # Keep anchors over the whole visible span: unchanged protected context
    # may be needed to make an old-text match unique.
    if (len(spans)!=1 or set(spans)!=shown or len(owner_regions)!=1
            or len(contract.read_paths)!=1 or len(contract.edit_paths)!=1):
        return None
    span=next(iter(spans.values())); grant=owner_regions[0]; raw=span.old
    if (not span.write or span.start!=0 or not span.eof or span.stop!=len(raw)
            or span.path!=grant["path"] or span.path!=contract.read_paths[0]
            or span.path!=contract.edit_paths[0] or grant["operation"]!="replace"
            or b"\r" in raw):
        return None
    a,b=grant["current_start"],grant["current_stop"]
    if (not 0<=a<b<=len(raw) or (a==0 and b==len(raw))
            or (a and raw[a-1:a]!=b"\n") or (b<len(raw) and raw[b-1:b]!=b"\n")):
        return None
    first=raw[:a].count(b"\n")+1
    last=raw[:b].count(b"\n")+(raw[b-1:b]!=b"\n")
    return (f"full source readable; owner replace only current UTF-8 bytes {a}:{b} "
            f"(local lines {first}..{last} inclusive); all other bytes must remain identical; "
            "old may quote unchanged context")


def make_frame(contract, spans, shown, evidence=None, *, anchored=False, proposal_only=False,allow_find=False,issued=None,unified_tree=None,owner_regions=(),complete_alias=None,owner_full_label=False,allow_span_read=True):
    if q:=contract.next_question():
        raise ValueError(q)  # internal frame builder; callers return needs_decision first
    if bool(getattr(getattr(contract,"scope",None),"edit_regions",None)) != bool(owner_regions):
        raise ValueError("owner regions must be validated before rendering")
    display = {}; projected = {}
    for v in (issued or {}).values():projected[v.path,v.start,v.stop]=v
    emitted=set()
    if complete_alias is not None:
        # Full alias is rendered as metadata only. The old numbered spans still
        # contain the source once, and still serve their own IDs/row numbering.
        full=spans[complete_alias]
        view=projected.get((full.path,full.start,full.stop))
        parts=[s for k,s in spans.items() if k!=complete_alias]
        if (not anchored or complete_alias not in shown or view is None or view.data!=full.old
                or not full.eof or full.start or not full.write or set(spans)!=shown
                or any(s.path!=full.path or not s.write for s in parts)
                or b"".join(s.old for s in sorted(parts,key=lambda s:s.start))!=full.old):
            raise ValueError("inconsistent complete view rendering")
    owner_label=(_owner_full_label(contract,spans,shown,owner_regions)
                 if owner_full_label and anchored and proposal_only and not issued and complete_alias is None else None)
    grants_by_path = {r["path"]: r for r in owner_regions}
    for key, s in spans.items():
        if owner_label is not None:
            name=f"{s.path} bytes {s.start}:{s.stop}; "+owner_label
        else:
            access = "editable" if s.write else "read-only"
            if owner_regions and s.write:
                grant = grants_by_path.get(s.path)
                # Presentation only: keep issued IDs and boundary-touching spans.
                if (grant is not None and s.start <= grant["current_stop"]
                        and grant["current_start"] <= s.stop):
                    access += "; changes limited to owner_edit_regions, never entire span by default"
                else:
                    access = "read-only context; outside owner_edit_regions; no editable bytes in this span"
            name = f"{s.path} bytes {s.start}:{s.stop}; " + access
        if anchored and s.write:
            name += "; EOF" if s.eof else "; final separator protected"
        v=projected.get((s.path,s.start,s.stop))
        if v is not None:
            if not anchored or not s.write or key not in shown or s.old!=v.data:
                raise ValueError("undisclosed or inconsistent range view")
            emitted.add(v.id)
            if complete_alias is not None:
                if key==complete_alias:
                    count=sum(1 for _ in le._lines(v.data))
                    display[key]=name+f"; span={key} view={v.id}; complete-file alias (rows 1..{count}). Only for cross-chunk edits: join chunks in byte-offset order, not display order. For numbered edits, whole row = chunk whole-file start + local row - 1. For local edits use the original chunk."
                    continue
                begin=1+sum(1 for _ in le._lines(full.old[:s.start]))
                end=begin+sum(1 for _ in le._lines(v.data))-1
                name+=f"; complete-file rows {begin}..{end} respectively"
            name += "; EOL="+",".join(f"{kind}:{count}" for kind,count in le.terminator_runs(le._lines(v.data)))
            display[key]=name+f"; span={key} view={v.id}\n"+le.render_view(v,include_path=False)
            continue
        if proposal_only and key not in shown:
            continue
        display[key] = name + ("\n"+s.old.decode() if key in shown else ("; read to see" if allow_span_read else "; not shown"))
    if emitted != set(issued or {}):raise ValueError("unrendered range view")
    # Carry owner decisions verbatim; no generated summary is an oracle.
    owner_sources = {s.id:s.text for s in contract.sources if s.origin == "owner" and s.text != contract.intent}
    visible = {"cases":_visible_cases(contract), "additional_owner_sources":owner_sources}
    if owner_regions:
        visible["owner_edit_regions"] = {"coordinates":"original and current UTF-8 byte intervals; only the labeled operation is authorized; keep all other bytes unchanged",
                                         "grants":list(owner_regions)}
    declarations = getattr(contract,"change_obligations",())
    if declarations:
        sources={s.id:s for s in contract.sources}
        visible["confirmed_change_obligations"]=[
            {"id":i,"required_cases":[c.id for c in contract.cases if c.source_id==i and c.required and c.kind=="change"],
             **({"approved_repo_fact":sources[i].text,"approved_by":sources[i].approved_by} if sources[i].origin=="repo" else {})}
            for i in declarations]
    if getattr(contract,"preserve_contrasts",()):
        visible["paired_preserve_cases"]=dict(contract.preserve_contrasts)
    if len(contract.read_paths)>1:
        visible["owner_scope"]={"read_only":[p for p in contract.read_paths if p not in contract.edit_paths],
                                "editable":list(contract.edit_paths)}
    return wire.compose_frame(contract.intent, visible, display, evidence, anchored=anchored, proposal_only=proposal_only, allow_find=allow_find, allow_ranges=bool(issued),unified_paths=tuple(sorted(full_diff_paths(unified_tree,spans,shown,issued=issued)&set(contract.edit_paths))) if unified_tree is not None else (),allow_span_read=allow_span_read)


def unissued_catalog(spans, shown):
    """Controller metadata only: geometry, not source disclosure or edit grants."""
    catalog = {key: {"path": s.path, "start": s.start, "stop": s.stop,
                     "path_editable": s.write, "eof": s.eof}
               for key, s in spans.items() if key not in shown}
    return {"unissued_spans": catalog} if catalog else {}


def diagnostic(base, contract, reads, *, anchored=False, all_spans=False, action=None, expected_base=None, expected_contract=None, proposal_only=False, observation=None,large_view=False,symbol_leads=True,line_ranges=False):
    """Offline exchange. Caller explicitly requests a diagnostic, never a verification."""
    if q:=contract.next_question():
        return _answer("needs_decision",q,base,contract,"not_executed",observed_checks=0)
    if getattr(contract,"change_obligations",()):
        if action is None and observation is None:
            return _answer("unverified","material_changes_need_a_measured_frame",base,contract,"not_executed",observed_checks=0)
    owner_regions=ws.enforce_regions(base,base,contract)
    if len(reads)>2 or len(set(reads)) != len(reads):
        raise ValueError("at most two distinct extra read IDs")
    if action is not None and (expected_base != base.digest or expected_contract != contract.digest):
        raise ValueError("stale base or contract identifier")
    first = next((c.argv[1] for c in contract.cases if len(c.argv)>1), None)
    spans,shown = external_view(base,contract.edit_paths,first,reads,0,all_spans=all_spans,anchored=anchored and not line_ranges,large_view=large_view)
    evidence,leads=None,None
    if observation is not None:
        if action is not None:
            raise ValueError("observed initial frames cannot directly apply proposals")
        evidence=observation
        if symbol_leads:
            from .guidance import guided
            evidence,shown,_,leads=guided(base,contract,observation,spans,shown,spare_reads=0 if all_spans else max(0,2-len(reads)))
    spans,shown,issued,alias=complete_line_views(base,base,contract,spans,shown,0,anchored=anchored,line_ranges=line_ranges,all_spans=all_spans,large_view=large_view)
    def render(visible, views):
        return make_frame(contract,spans,visible,evidence,anchored=anchored,proposal_only=proposal_only,owner_regions=owner_regions,complete_alias=alias,owner_full_label=all_spans and not line_ranges,**({"issued":views} if views else {}))
    frame = None
    selected=[]
    # Retain the default read-only context. Select only already authorized,
    # complete writable spans within the existing two-extra-view budget.
    if (proposal_only and observation is None and not reads
            and not all_spans and 1<=len(contract.edit_paths)<=2
            and set(base.files)==set(contract.read_paths)
            and base.editable==frozenset(contract.edit_paths)
            and not any(spans[key].write for key in shown)):
        if not contract.cases and len(contract.edit_paths)==1:
            # Preserve the existing case-free, single-target behavior.
            writable=[key for key,span in spans.items() if span.write and span.start==0 and span.eof]
            if len(writable)==1:
                selected=writable
        elif contract.cases and not getattr(contract,"change_obligations",()):
            # Required change cases identify entry paths, not inferred edit
            # authority. Only a complete match with the owner's edit set
            # makes this default unambiguous. Partial grants remain explicit.
            targets={c.argv[1] for c in contract.cases if c.required and c.kind=="change"}
            if targets==base.editable and all(
                    r["operation"]=="replace"
                    and r["original_start"]==r["current_start"]==0
                    and r["original_stop"]==r["current_stop"]==len(base.files[r["path"]].data)
                    for r in owner_regions):
                complete={key:span.path for key,span in spans.items()
                          if span.path in targets and span.write and span.start==0 and span.eof
                          and span.stop==len(base.files[span.path].data)
                          and span.old==base.files[span.path].data and b"\0" not in span.old}
                if len(complete)==len(targets) and set(complete.values())==targets:
                    selected=list(complete)
    elif (proposal_only and observation is None and not reads and not all_spans
          and len(contract.edit_paths)==2 and contract.cases and not getattr(contract,"change_obligations",())
          and set(base.files)==set(contract.read_paths)
          and base.editable==frozenset(contract.edit_paths)
          and len(shown)==1 and spans[next(iter(shown))].write):
        # The initial writable target is already shown. Complete the same
        # two owner-authorized targets, plus at most one separate required
        # preservation entry, without substituting a partial automatic view.
        targets={c.argv[1] for c in contract.cases if c.required and c.kind=="change"}
        guides={c.argv[1] for c in contract.cases
                if c.required and c.kind=="preserve" and c.argv[1] not in base.editable}
        if targets==base.editable and len(guides)<=1 and all(
                r["operation"]=="replace"
                and r["original_start"]==r["current_start"]==0
                and r["original_stop"]==r["current_stop"]==len(base.files[r["path"]].data)
                for r in owner_regions):
            wanted=targets|guides
            complete={key:span.path for key,span in spans.items()
                      if span.path in wanted and span.write==(span.path in targets)
                      and span.start==0 and span.eof
                      and span.stop==len(base.files[span.path].data)
                      and span.old==base.files[span.path].data and b"\0" not in span.old}
            if len(complete)==len(wanted) and set(complete.values())==wanted and shown<=set(complete):
                selected=[key for key in complete if key not in shown]
    if selected:
        extra=shown|set(selected)
        views=range_views(base,contract,base.digest,spans,extra) if anchored and line_ranges else {}
        try:
            frame=render(extra,views)
        except wire.ModelError as exc:
            if type(exc) is not wire.ModelError or exc.args!=("input byte limit exceeded; narrow the view, not the contract",):
                raise
        else:
            shown,issued=extra,views
    if frame is None:
        frame=render(shown,issued)
    result = _answer("unverified","diagnostic_frame",base,contract,"not_executed",observed_checks=0)
    if observation is not None:
        result["reads_for_proposal"]=[] if all_spans else sorted(shown-{next(iter(spans))})
    if leads: result["source_leads"]=leads
    if action is None:
        return {**result, "messages":frame.messages(), "shown":sorted(shown),**({"line_view_ids":sorted(issued)} if issued else {}),
                **(unissued_catalog(spans,shown) if proposal_only else {})}
    proposal = anchors.parse_action(action,**({"allow_ranges":True} if issued else {})) if anchored else wire.parse_action(action)
    if proposal["action"] != "propose":
        raise ValueError("expected a propose action")
    draft = apply_wire(base,contract,base.digest,spans,shown,proposal["edits"],anchored=anchored,issued=issued) if issued else (anchors.apply if anchored else _edits)(base,spans,shown,proposal["edits"])
    ws.enforce_regions(base,draft,contract)
    if draft.digest == base.digest:
        raise ValueError("proposal produces no change")
    diff = ws.patch(base,draft)
    if ws.apply_patch(base,diff).digest != draft.digest:
        raise ValueError("diagnostic replay mismatch")
    return {**result,"reason":"diagnostic_proposal_only","candidate":draft.digest,
            "diagnostic_patch":diff,"diagnostic_patch_sha256":sha256(diff.encode()).hexdigest()}


def observe_frame(base, contract, env, runner, reads=(), *, all_spans=False, anchored=True,large_view=False,symbol_leads=True,line_ranges=False):
    """The qualified parent measures unchanged source. A frame never verifies a patch."""
    original=ver.baseline(base,contract,env,runner)
    summary=contrasts.report(original,contract)
    if original.status!="needs_change":
        extra={"question":original.reason} if (getattr(contract,"change_obligations",()) and original.reason.startswith("Which input and expected output or status demonstrate change ")) else {}
        return _answer("unverified","original_frame_unavailable",base,contract,env,
                       baseline_state=original.status,verification=summary,**extra)
    row=_witness(original,contract)
    result=diagnostic(base,contract,reads,all_spans=all_spans,anchored=anchored,
                      proposal_only=True,observation=row,large_view=large_view,symbol_leads=symbol_leads,line_ranges=line_ranges)
    result.update(reason="observed_original_frame",environment=env,
                  baseline_state=original.status,verification=summary,witness=row,
                  observed_checks=len([c for c in summary["cases"] if c["verdict"] in ("PASS","FAIL")]))
    return result


class _DeadlineRunner:
    def __init__(self, runner, deadline):
        self.runner, self.deadline = runner, deadline
        self.public_text_cases = getattr(runner,"public_text_cases",frozenset())
        self.preservation_keys = getattr(runner,"preservation_keys",None)
        self.preservation_functions = getattr(runner,"preservation_functions",False)

    def run(self, *args, **kwargs):
        if time.monotonic() >= self.deadline:
            raise ver.RunUnavailable("run deadline before observation")
        result = self.runner.run(*args, **kwargs)
        # A real backend MUST enforce its own process limits too. Never accept a late receipt.
        if time.monotonic() >= self.deadline:
            raise ver.RunUnavailable("run deadline during observation")
        return result


def _reissue_paid_windows(previous, current, contract, previous_contract, old_spans, shown, paid,
                          new_spans, old_regions, new_regions):
    """Select only exact previously served and charged nondefault current windows."""
    if (contract.digest != previous_contract or set(previous.files) != set(contract.read_paths)
            or previous.files.keys() != current.files.keys()
            or previous.editable != current.editable or current.editable != frozenset(contract.edit_paths)):
        return set()
    old_default = next(iter(old_spans), None)
    new_default = next(iter(new_spans), None)
    if new_default is None:
        return set()
    def geometry(spans):
        result = {}
        for key, span in spans.items():
            at = (span.path, span.start, span.stop)
            result[at] = None if at in result else key
        return result
    before, after = geometry(old_spans), geometry(new_spans)
    old_grants = {r["path"]: r for r in old_regions}
    new_grants = {r["path"]: r for r in new_regions}
    scoped = contract.scope.edit_regions is not None
    result = set()
    for key in (paid & shown) - {old_default}:
        span = old_spans.get(key)
        if span is None:
            continue
        at = (span.path, span.start, span.stop)
        fresh = after.get(at)
        if before.get(at) != key or fresh is None or fresh == new_default or new_spans[fresh] != span:
            continue
        p = span.path
        if (p not in contract.read_paths or p not in previous.files or p not in current.files
                or span.write != (p in current.editable and p in contract.edit_paths)):
            continue
        old, new = previous.files[p], current.files[p]
        if (old.mode != new.mode or not 0 <= span.start < span.stop <= min(len(old.data),len(new.data))
                or old.data[span.start:span.stop] != span.old or new.data[span.start:span.stop] != span.old
                or span.eof != (span.stop == len(old.data)) or span.eof != (span.stop == len(new.data))):
            continue
        if (old_grants.get(p) != new_grants.get(p)
                or (scoped and span.write and p not in new_grants)):
            continue
        result.add(fresh)
    return result


def run(base, contract, env, runner, adapter=None, limits=Limits(), *, anchored=False, syntax_inspector=None, function_leads=False,line_ranges=False,unified_diffs=False,retain_no_effect=False,retain_read_windows=False):
    if type(retain_no_effect) is not bool:raise ValueError("invalid retain_no_effect flag")
    if type(retain_read_windows) is not bool:raise ValueError("invalid retain_read_windows flag")
    if type(unified_diffs) is not bool:raise ValueError("invalid unified diffs flag")
    if type(line_ranges) is not bool or (line_ranges and not anchored):raise ValueError("line ranges require anchored mode")
    if min(limits.calls,limits.candidates,limits.tokens,limits.output,limits.seconds) <= 0 or limits.reads < 0 or type(limits.find_bytes) is not int or limits.find_bytes < 0:
        raise ValueError("invalid limits")
    deadline = time.monotonic() + limits.seconds
    work_deadline = deadline - min(limits.seconds*.1, 10.)
    runner = _DeadlineRunner(runner, deadline)
    pre, reference = _pre(base, contract, env, runner)
    if pre:
        return pre
    if adapter is None:
        return _answer("unverified", "no_explicit_model_adapter", base, contract, env)
    current = base
    retained_failure = None
    retained_review, no_effect_at = reference, None
    tested = {base.digest}
    version = 0
    shown, witnesses, journal = set(), {}, []
    # Opt-in state: only windows charged and displayed in the last real frame.
    paid, carry = set(), set()
    deferred_read = next_catalog = None
    calls = reserved = reads = invalid = syntax_retries = 0
    previous_passes = set()
    widened = False
    def compact(row):
        return {k:row[k] for k in ("id","kind","reason","expected","actual","text_difference") if k in row} if row else None
    evidence = _witness(reference,contract)
    feedback = None
    prior_empty = None
    find_charge, pending_find = 0, None
    run_tag = uuid.uuid4().hex[:16]
    first = next((c.argv[1] for c in contract.cases if len(c.argv)>1), None)
    def finish(status, reason, **extra):
        return _answer(status, reason, base, contract, env, calls=calls,
                       reserved_tokens=reserved, attempts=journal, **extra)
    while calls < limits.calls and len(tested)-1 < limits.candidates and time.monotonic() < work_deadline:
        spans = next_catalog if next_catalog is not None else _spans(current, contract.edit_paths, version, first)
        next_catalog = None
        if not spans:
            return finish("no_verified_patch","no_visible_text_spans")
        if not shown:
            shown.add(next(iter(spans)))
        try:
            def prepare_view(visible, spent):
                # Pure frame construction: guidance/read charges commit only
                # to the exact rendered view sent to the adapter.
                signal=evidence
                opened_keys=set()
                if function_leads and evidence:
                    from .guidance import guided
                    initial=set(visible) if retain_read_windows else None
                    signal,visible,opened,_=guided(current,contract,evidence,spans,visible,spare_reads=max(0,limits.reads-spent))
                    spent+=opened
                    if retain_read_windows:
                        opened_keys=visible-initial
                        if len(opened_keys)!=opened or not initial<=visible<=set(spans):
                            raise ValueError("source read accounting mismatch")
                # Do not include recovery wording or countdown in this evidence/surface identity.
                lookup = spent < limits.reads and limits.find_bytes-find_charge >= 128
                if pending_find is not None:
                    if pending_find[0] != current.digest:
                        raise ValueError("stale search result")
                    signal = {"check":signal,"source_lookup":pending_find[1]}
                span_read = spent < limits.reads and bool(set(spans) - visible)
                readable = span_read or lookup
                key = af.empty_key(current.digest, visible, ver._hash(signal),
                                   (anchored, readable, limits.reads-spent, limits.find_bytes-find_charge))
                if feedback is not None:signal={"check":signal,"action_feedback":feedback}
                views=range_views(current,contract,base.digest,spans,visible) if line_ranges else {}
                grants=ws.enforce_regions(base,current,contract)
                rendered=make_frame(contract, spans, visible, signal, anchored=anchored, allow_find=lookup, issued=views,unified_tree=current if unified_diffs else None,owner_regions=grants,allow_span_read=span_read)
                return rendered,visible,spent,lookup,readable,key,views,grants,opened_keys
            reused=carry
            if carry:
                try:
                    prepared=prepare_view(shown|carry,reads)
                except wire.ModelError as exc:
                    if type(exc) is not wire.ModelError or exc.args!=("input byte limit exceeded; narrow the view, not the contract",):
                        raise
                    # Only deterministic local byte-cap failure, before any
                    # tokenizer/provider request: reconstruct the legacy view.
                    reused=set()
                    fallback=set(shown)
                    spent=reads
                    if deferred_read is not None:
                        fallback.add(deferred_read)
                        spent+=1
                        paid.add(deferred_read)
                    prepared=prepare_view(fallback,spent)
            else:
                prepared=prepare_view(shown,reads)
            frame,shown,reads,allow_find,can_read,surface_key,issued,owner_regions,opened_keys=prepared
            if retain_read_windows:
                paid.update(reused|opened_keys)
                frame_contract=contract.digest
            carry=set()
            deferred_read=None
            unified_snapshot = current.digest if frame.unified_paths else None
            pending_find = None  # one next-frame emission, never replay stale source
            input_tokens = adapter.count_input(frame, deadline=work_deadline, max_output=limits.output)
        except Exception as exc:
            return finish("unverified", "frame_or_tokenizer_unavailable", detail=wire.preflight_error_detail(exc))
        if type(input_tokens) is not int or input_tokens < 1:
            return finish("unverified","strict_input_token_count_unavailable")
        budget = min(limits.output, limits.tokens-reserved-input_tokens)
        if budget < 1:
            return finish("no_verified_patch","token_budget")
        calls += 1
        # Reserve before IO; provider usage is informational, never assume failed requests were free.
        reserved += input_tokens + budget
        log = {"call":calls,"input_tokens":input_tokens,"reserved_output":budget}
        journal.append(log)
        try:
            out = adapter.generate(frame,budget,work_deadline,f"{run_tag}-{calls}",max_input=input_tokens)
            if is_dataclass(getattr(out,"usage",None)):
                log["usage"] = asdict(out.usage)
            elif isinstance(getattr(out,"usage",None), dict):
                log["usage"] = out.usage
            # The public adapter seam must enforce normal completion for every
            # action, not only raw unified diffs or LocalAdapter's HTTP decoder.
            completion = getattr(out,"finish_reason",None)
            if type(completion) is not str or completion != "stop":
                log.update(completion="not_normal_stop",applied=False)
                return finish("unverified","model_response_unavailable",detail="model did not finish normally")
            a = out.action
        except Exception as exc:
            # Transport failure or truncated/unknown charge is never an excuse to retry a request blindly.
            if is_dataclass(getattr(exc, "usage", None)):
                log["usage"] = asdict(exc.usage)
            action_error = getattr(wire,"ModelActionError",None)
            detail = getattr(exc,"edit_diagnostic",None)
            if (action_error is not None and isinstance(exc,action_error) and type(detail) is dict
                    and detail.get("reason")==af.EMPTY):
                log.update(action=af.EMPTY,applied=False)
                if prior_empty == surface_key:
                    return finish("no_verified_patch","stalled_empty_proposal",retained_candidate=current.digest)
                if invalid == 0:
                    prior_empty = surface_key
                    invalid += 1
                    feedback = {"invalid_action":af.EMPTY,"applied":False,
                                "hint":af.empty_hint(anchored=anchored,can_read=frame.allow_span_read,can_find=allow_find)}
                    continue
            if action_error is not None and isinstance(exc,action_error) and invalid == 0:
                invalid += 1
                feedback = {"invalid_action":("Emit one legal JSON action or the single raw diff offered in the current frame. No edits applied." if frame.unified_paths else "Emit exactly one legal JSON action using the current span IDs. No edits applied.")}
                detail = getattr(exc,"edit_diagnostic",None)
                if detail is not None:
                    feedback["edit_diagnostic"] = detail
                    if frame.allow_ranges and type(detail) is dict and type(detail.get("reason")) is str and detail["reason"] in wire.NativeEditError._messages:
                        feedback = {"invalid_action":"Use the labeled IDs and fields from this current frame. No edits applied.",
                                    "edit_diagnostic":wire.NativeEditError(detail["reason"]).detail}
                continue
            if action_error is not None and isinstance(exc,action_error):
                return finish("no_verified_patch","invalid_action_budget", retained_candidate=current.digest)
            return finish("unverified","model_response_unavailable", detail=str(exc)[:180] if isinstance(exc,wire.ModelError) else type(exc).__name__)
        if time.monotonic() > deadline:
            return finish("no_verified_patch","time_budget")
        try:
            kind = a["action"]
            log["action"] = kind
            if kind == "find":
                if not allow_find:
                    raise ValueError("lookup budget unavailable")
                reads += 1  # even a denied path consumes the request
                read_view = ws.Snapshot({p:current.files[p] for p in contract.read_paths},frozenset())
                text, charged = find_context(read_view,a["literal"],path=a.get("path"),
                                             remaining=min(FIND_MAX,limits.find_bytes-find_charge),
                                             radius=a.get("radius",2))
                if not text:
                    raise ValueError("insufficient search output allowance")
                find_charge += charged
                log.update(lookup_bytes=charged,lookup_total_bytes=find_charge,lookup_snapshot=current.digest)
                pending_find = (current.digest,text)
                feedback = None
                continue
            if kind == "decline":
                if retained_failure is not None:
                    pin = current.digest
                    if retained_failure.get("binding") == {**dict(reference.binding),"candidate":pin}:
                        return finish("no_verified_patch","model_declined",detail=a["reason"],
                                      retained_candidate=pin,verification=retained_failure)
                return finish("no_verified_patch","model_declined",detail=a["reason"])
            if kind == "read":
                key = a["span"]
                if key in shown or key not in spans or reads >= limits.reads:
                    raise ValueError("read_unavailable_or_duplicate")
                shown.add(key); reads += 1
                if retain_read_windows:
                    paid.add(key)
                continue
            if kind == "unified_diff":
                if not unified_diffs or not frame.unified_paths or out.finish_reason!="stop" or type(a.get("wire")) is not bytes:
                    raise ValueError("unissued or unfinished unified diff")
                from . import unified
                allowed=frozenset(frame.unified_paths)
                log["unified_input"]={"sha256":sha256(a["wire"]).hexdigest(),"bytes":len(a["wire"]),
                                      "snapshot":unified_snapshot}
                candidate,_,audit=unified.propose(base,current,contract,a["wire"],
                                                  expected_current=unified_snapshot,allowed_paths=allowed)
                log["unified_diff"]=audit
            elif kind=="propose":
                candidate = apply_wire(current,contract,base.digest,spans,shown,a["edits"],anchored=anchored,issued=issued,original=base)
            else:
                raise ValueError("unsupported_action")
            candidate_regions=ws.enforce_regions(base,candidate,contract)
        except (ValueError, KeyError, TypeError) as exc:
            invalid += 1
            if invalid > 1:
                return finish("no_verified_patch","invalid_or_stale_proposal")
            feedback = {"invalid_action":str(exc)[:100], "hint":"Use exact unified-diff headers, matching current hunk lines, and only allowed full paths." if a.get("action")=="unified_diff" else "Match a unique literal in the current writable span; keep boundaries unchanged." if anchored else "Use only current displayed editable spans once each.", "applied":False}
            if isinstance(exc,ws.ScopeDenied) and getattr(getattr(contract,"scope",None),"edit_regions",None):
                feedback = {"invalid_action":str(exc),"applied":False,"hint":"Use only the existing owner_edit_regions and operation; retain every other byte."}
            elif isinstance(exc,wire.NativeEditError):
                feedback = {"invalid_action":str(exc), "applied":False, "edit_diagnostic":exc.detail}
            elif isinstance(exc,anchors.AnchorError):
                feedback["edit_diagnostic"] = exc.detail
            continue
        if candidate.digest in tested:
            return finish("no_verified_patch","repeated_candidate")
        tested.add(candidate.digest)
        if syntax_inspector is not None:
            try:
                problem = syntax_inspector(current,candidate,contract)
            except ver.RunUnavailable as exc:
                return finish("unverified","syntax_inspection_unavailable",detail=str(exc)[:240])
            if problem is not None:
                log.update(status="repairable_proposal",syntax=problem.to_dict(),rejected_candidate=candidate.digest)
                if syntax_retries >= 1:
                    return finish("no_verified_patch","syntax_repair_budget",retained_candidate=current.digest)
                syntax_retries += 1
                feedback = {"syntax":problem.to_dict(),"location_in":"discarded proposal",
                            "retained_candidate":current.digest,"previous_proposal_not_applied":True,
                            "rejected_edit_preview":[({"view":rec["view"],"first":rec["first"],"last":rec["last"],"row_count":len(rec["new_lines"])} if "view" in rec else {k:v[:180] for k,v in rec.items()})
                                                     for rec in a.get("edits",[])[:2]]}
                continue
        verdict = ver.verify(base,candidate,contract,env,runner)
        info = contrasts.report(verdict,contract)
        log.update(candidate=candidate.digest,status=verdict.status)
        if verdict.status in ("observed_checks_passed","no_verified_patch") and not reference.same_reference(verdict):
            return finish("unverified","baseline_reference_changed",verification=info)
        if verdict.status == "observed_checks_passed":
            if time.monotonic() > deadline:
                return finish("no_verified_patch","time_budget")
            result = _final(base,candidate,contract,env,runner,ws.patch(base,candidate),reference)
            if time.monotonic() >= deadline:
                return finish("unverified","final_replay_exceeded_deadline")
            result.update(calls=calls,reserved_tokens=reserved,attempts=journal)
            return result
        if verdict.status != "no_verified_patch" or any(
                row["required"] and row["verdict"] == "UNKNOWN" for row in info.get("cases",[])):

            return finish("unverified","required_check_unknown",verification=info)
        failed = [r for r in info.get("cases",[]) if r["required"] and r["verdict"] == "FAIL"]
        row = next((r for r in failed if r["kind"] == "preserve"), None)
        feedback = None
        evidence = _obligation_signal(compact(row or info.get("first_difference")),info) or {"status":"required check failed"}
        if retain_no_effect:
            signal = af.no_effect_feedback(base,current,candidate,contract,env,reference,retained_review,verdict,a)
            if signal is not None:
                log.update(no_observed_effect=True,rejected_candidate=candidate.digest,retained_candidate=current.digest)
                if no_effect_at == current.digest:
                    return finish("no_verified_patch","stalled_no_observed_effect",retained_candidate=current.digest,verification=info)
                no_effect_at = current.digest
                feedback = signal
                # The attempt already consumed its normal call/candidate budget.
                # Keep exact current source, version and disclosed IDs; no edit is promoted.
                continue
        fingerprint = json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False)
        passed = {row["id"] for row in info.get("cases",[]) if row["verdict"]=="PASS" and row["required"]}
        if passed - previous_passes:
            witnesses.clear()
        previous_passes |= passed
        witnesses[fingerprint] = witnesses.get(fingerprint,0)+1
        if witnesses[fingerprint] >= 2 and widened:
            return finish("no_verified_patch","stalled_same_witness",verification=info)
        if retain_read_windows:
            if paid & shown and calls < limits.calls and len(tested)-1 < limits.candidates and time.monotonic() < work_deadline:
                next_catalog=_spans(candidate,contract.edit_paths,version+1,first)
                carry=_reissue_paid_windows(current,candidate,contract,frame_contract,spans,shown,paid,
                                            next_catalog,owner_regions,candidate_regions)
            paid=set()
        current, version, shown = candidate, version+1, set()
        # Retain only the already serialized known failure that was promoted.
        # A discarded proposal or baseline is not the current candidate's proof.
        retained_failure = info if failed and info.get("status")=="no_verified_patch" and info.get("verdict")=="FAIL" else None
        if retain_no_effect:
            retained_review, no_effect_at = verdict, None
        if witnesses[fingerprint] >= 2:
            widened = True
            next_spans = list(next_catalog if next_catalog is not None else _spans(current,contract.edit_paths,version,first))[:2]
            shown.update(next_spans[:1])
            if len(next_spans) == 2 and reads < limits.reads:
                if retain_read_windows and next_spans[1] in carry:
                    # Already paid: charge this ordinary widening read only
                    # if the exact legacy view is selected after byte-cap refusal.
                    deferred_read=next_spans[1]
                else:
                    shown.add(next_spans[1])
                    reads += 1
                    if retain_read_windows:
                        paid.add(next_spans[1])
    return finish("no_verified_patch","time_budget" if time.monotonic() >= work_deadline else "budget_exhausted",last_witness=evidence)
