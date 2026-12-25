"""Stateless handoff for model clients outside the metered run API; no execution."""
from hashlib import sha256

from . import engine, workspace, model, anchors


def _visible(candidate,contract,reads,all_spans,anchored,large_view=False):
    return engine.external_view(candidate,contract.edit_paths,contract.cases[0].argv[1],reads,1,
                                all_spans=all_spans,anchored=anchored,large_view=large_view)


def frame_after_failure(base,contract,prior,live_report,reads=(),*,all_spans=False,anchored=False,function_leads=False,large_view=False,line_ranges=False):
    # Called only with the program's live runner result, never a user-supplied report.
    if contract.next_question() or live_report.get("status")!="no_verified_patch" or live_report.get("reason")!="candidate_checks":
        return None
    candidate=workspace.apply_patch(base,prior)
    owner_regions=workspace.enforce_regions(base,candidate,contract)
    proof=live_report["verification"]
    if (proof.get("verdict")!="FAIL" or proof["binding"]["candidate"]!=candidate.digest
        or proof["binding"]["base"]!=base.digest or proof["binding"]["contract"]!=contract.digest
        or any(r["required"] and r["verdict"]=="UNKNOWN" for r in proof["cases"])):
        return None
    fail=[r for r in proof["cases"] if r["required"] and r["verdict"]=="FAIL"]
    if not fail:
        return None
    row=next((r for r in fail if r["kind"]=="preserve"),fail[0])
    witness=engine._obligation_signal({k:row[k] for k in ("id","kind","reason","expected","actual","text_difference") if k in row},proof)
    spans,shown=_visible(candidate,contract,reads,all_spans,anchored and not line_ranges,large_view)
    signal=witness; leads=None
    if function_leads:
        from .guidance import guided
        signal,shown,_,leads=guided(candidate,contract,witness,spans,shown,spare_reads=0 if all_spans else max(0,2-len(reads)))
    spans,shown,issued,alias=engine.complete_line_views(candidate,base,contract,spans,shown,1,anchored=anchored,line_ranges=line_ranges,all_spans=all_spans,large_view=large_view)
    f=engine.make_frame(contract,spans,shown,signal,anchored=anchored,proposal_only=True,owner_regions=owner_regions,complete_alias=alias,owner_full_label=all_spans and not line_ranges,**({"issued":issued} if issued else {}))
    return {**({"line_view_ids":sorted(issued)} if issued else {}),**({"reads_for_proposal":[] if all_spans else sorted(shown-{next(iter(spans))})} if function_leads else {}),**({"source_leads":leads} if leads else {}),"base":base.digest,"contract":contract.digest,"candidate":candidate.digest,
            "environment":proof["binding"]["environment"],"evidence_id":proof["evidence_id"],
            "shown":sorted(shown),"witness":witness,"messages":f.messages(),**engine.unissued_catalog(spans,shown)}


def compose(base,contract,prior,reads,action,expected_base,expected_contract,expected_candidate,*,all_spans=False,anchored=False,large_view=False,line_ranges=False):
    if q:=contract.next_question():
        return engine._answer("needs_decision",q,base,contract,"not_executed",observed_checks=0)
    if base.digest!=expected_base or contract.digest!=expected_contract:
        raise ValueError("stale base or contract while composing repair")
    candidate=workspace.apply_patch(base,prior)
    owner_regions=workspace.enforce_regions(base,candidate,contract)
    if candidate.digest!=expected_candidate:
        raise ValueError("stale prior candidate digest")
    if not contract.cases:
        raise ValueError("retained repair proposal requires at least one declared case")
    spans,shown=_visible(candidate,contract,reads,all_spans,anchored and not line_ranges,large_view)
    spans,shown,issued,alias=engine.complete_line_views(candidate,base,contract,spans,shown,1,anchored=anchored,line_ranges=line_ranges,all_spans=all_spans,large_view=large_view)
    reply=anchors.parse_action(action,**({"allow_ranges":True} if issued else {})) if anchored else model.parse_action(action)
    if reply["action"]!="propose":
        raise ValueError("repair requires exactly one propose action")
    final=engine.apply_wire(candidate,contract,base.digest,spans,shown,reply["edits"],anchored=anchored,issued=issued,original=base) if issued else (anchors.apply if anchored else engine._edits)(candidate,spans,shown,reply["edits"])
    workspace.enforce_regions(base,final,contract)
    if final.digest in {base.digest,candidate.digest}:
        raise ValueError("repeated/unchanged or reverted candidate")
    patch=workspace.patch(base,final)
    if workspace.apply_patch(base,patch).digest!=final.digest:
        raise ValueError("repair replay mismatch")
    return engine._answer("unverified","diagnostic_proposal_only",base,contract,"not_executed",
                          previous_candidate=candidate.digest,candidate=final.digest,observed_checks=0,
                          diagnostic_patch=patch,diagnostic_patch_sha256=sha256(patch.encode()).hexdigest())
