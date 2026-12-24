"""Route verified public counterexamples to authorized source locations, not inferred fixes."""
import json
from .localize import localize, _MAX_OUTPUT


def _other_failed_targets(contract,witness):
    """Only explicit, observed-case pointers from the host's obligation witness."""
    declared=set(contract.change_obligations)
    if len(declared)<2:return []
    cases={c.id:c for c in contract.cases}
    first=cases.get(witness["id"])
    seen={tuple(first.argv)} if first else set()
    rows=[(r.get("first_failed_case"),"change",r.get("source"))
          for r in witness.get("confirmed_change_evidence",()) if isinstance(r,dict)]
    rows.extend((r.get("id"),"preserve",None) for r in witness.get("additional_preservation_failures",()) if isinstance(r,dict))
    result=[]
    for id_,kind,source in rows:
        c=cases.get(id_) if isinstance(id_,str) else None
        if (c is None or not c.required or c.kind!=kind or
                (kind=="change" and (source!=c.source_id or source not in declared)) or tuple(c.argv) in seen):
            continue
        seen.add(tuple(c.argv))
        result.append({"id":c.id,"kind":kind,"verdict":"FAIL"})
    return result


def _combined(snapshot,contract,witness,others,spans,shown,spare_reads):
    # Use one static projection for both routes. Observed targets precede call leads.
    targets=[];possible=[];incomplete=False
    for observation in [witness,*others]:
        meta=localize(snapshot,contract,observation,visible_paths=set(contract.read_paths))
        if not meta:
            incomplete=True
            continue
        targets.append(meta["locations"][0])
        possible.extend(meta["locations"][1:])
        incomplete |= meta.get("widen") is True
    initial=set(shown)
    bounds={}
    limit=8 if others else 3
    approved={s.id for s in contract.sources if s.origin=="owner" or
              (s.origin=="repo" and s.approved_by is not None)}

    def hint_for(leads,omitted):
        # The localizer's truncated guard list is not the final projection.
        names={(loc["path"],loc["symbol"]) for loc in leads}
        guards=[c.id for c in contract.cases if c.required and c.kind=="preserve"
                and c.source_id in approved and len(c.argv)==3 and c.argv[0]=="python"
                and (c.argv[1],c.argv[2]) in names]
        # The definition's start span is not necessarily its whole source.
        # Check the exact current bytes in the final/prospective served union.
        covered={}; paths={p for p,_ in names}
        for key in initial|{loc["issued"] for loc in leads}:
            span=spans.get(key)
            if span is None or span.path not in paths:continue
            raw=snapshot.files[span.path].data
            if 0<=span.start<span.stop<=len(raw) and span.old==raw[span.start:span.stop]:
                covered.setdefault(span.path,[]).append((span.start,span.stop))
        projected=[]
        for loc in leads:
            cursor,stop=bounds[loc["path"],loc["start"],loc["end"]]
            for lo,hi in sorted(covered.get(loc["path"],())):
                if lo>cursor:break
                cursor=max(cursor,hi)
                if cursor>=stop:break
            projected.append(loc if cursor>=stop else {**loc,"definition_complete":False})
        hint={"basis":"static call sites, not an execution trace",
              "locations":projected,"preserve_case_ids":guards[:4]}
        if omitted or len(guards)>4:hint["incomplete_static_resolution"]=True
        return hint

    def fits(hint):
        return len(json.dumps(hint,ensure_ascii=True,separators=(",",":")))<=_MAX_OUTPUT

    eligible=[];seen=set()
    for loc in [*targets,*possible]:
        identity=(loc["path"],loc["symbol"],loc["start"],loc["end"])
        if identity in seen:continue
        seen.add(identity)
        path=loc["path"];entry=snapshot.files.get(path)
        lines=entry.data.splitlines(keepends=True) if entry is not None else ()
        if not 1<=loc["start"]<=loc["end"]<=len(lines):
            incomplete=True;continue
        i=sum(len(x) for x in lines[:loc["start"]-1])
        keys=[k for k,v in spans.items() if v.path==path and v.start<=i<v.stop]
        if len(keys)!=1:
            incomplete=True;continue
        bounds[path,loc["start"],loc["end"]]=(i,sum(len(x) for x in lines[:loc["end"]]))
        eligible.append({**loc,"issued":keys[0]})

    def select(bounded):
        leads=[];served=set(initial);omitted=incomplete or bounded
        for loc in eligible:
            key=loc["issued"]
            if len(leads)>=limit or (key not in served and len(served-initial)>=spare_reads):
                omitted=True;continue
            proposed=[*leads,loc]
            if bounded and not fits(hint_for(proposed,True)):
                omitted=True;continue
            leads=proposed;served.add(key)
        return leads,served,omitted

    # Keep a complete hint without reserving an unnecessary incomplete marker.
    # Only if the real final metadata is too large, select again with the marker
    # included and charge reads solely for retained leads in priority order.
    leads,served,omitted=select(False)
    if not leads:return witness,initial,0,None
    hint=hint_for(leads,omitted)
    if not fits(hint):
        leads,served,omitted=select(True)
        if not leads:return witness,initial,0,None
        hint=hint_for(leads,omitted)
    return {**witness,"source_leads":hint},served,len(served-initial),hint


def guided(snapshot, contract, witness, spans, shown, *, spare_reads=0):
    """No new edit authority. A live loop pays for newly opened spans from its read budget.

    A stateless client has no additional reads: only disclose labels for locations
    already in the view that it can reissue for propose. A null signal keeps legacy UX.
    """
    if not isinstance(witness,dict) or not isinstance(witness.get("id"),str):
        return witness, set(shown), 0, None
    others=_other_failed_targets(contract,witness)
    return _combined(snapshot,contract,witness,others,spans,shown,spare_reads)
