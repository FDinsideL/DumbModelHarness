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
    # Ask the same existing static detector, never additional execution or an
    # oracle. Prioritize all observed case targets before possible call leads.
    targets=[];possible=[];preserve=set();incomplete=False
    for observation in [witness,*others]:
        meta=localize(snapshot,contract,observation,visible_paths=set(contract.read_paths))
        if not meta:
            incomplete=True
            continue
        targets.append(meta["locations"][0])
        possible.extend(meta["locations"][1:])
        preserve.update(meta.get("preserve_case_ids",()))
        incomplete |= meta.get("widen") is True
    served=set(shown);opened=0;leads=[];seen=set()
    def hint_for(values,marked):
        names={(r["path"],r["symbol"]) for r in values}
        guards=[c.id for c in contract.cases if c.id in preserve and
                len(c.argv)==3 and (c.argv[1],c.argv[2]) in names]
        hint={"basis":"static call sites, not an execution trace",
              "locations":values,"preserve_case_ids":guards[:4]}
        if marked or len(guards)>4:hint["incomplete_static_resolution"]=True
        return hint
    for loc in [*targets,*possible]:
        identity=(loc["path"],loc["symbol"],loc["start"],loc["end"])
        if identity in seen:continue
        seen.add(identity)
        path=loc["path"];lines=snapshot.files[path].data.splitlines(keepends=True)
        if not 1<=loc["start"]<=loc["end"]<=len(lines):
            incomplete=True;continue
        i=sum(len(x) for x in lines[:loc["start"]-1])
        keys=[k for k,v in spans.items() if v.path==path and v.start<=i<v.stop]
        if len(keys)!=1 or (keys[0] not in served and opened>=spare_reads):
            incomplete=True;continue
        key=keys[0];new=[*leads,{**loc,"issued":key}]
        # Existing overall metadata cap and original charged-read limit; no
        # location name or source emitted for a span not actually issued.
        if len(new)>8 or len(json.dumps(hint_for(new,True),ensure_ascii=True,separators=(",",":")))>_MAX_OUTPUT:
            incomplete=True;continue
        if key not in served:
            served.add(key);opened+=1
        leads=new
    if not leads:return witness,set(shown),0,None
    hint=hint_for(leads,incomplete)
    return {**witness,"source_leads":hint},served,opened,hint


def guided(snapshot, contract, witness, spans, shown, *, spare_reads=0):
    """No new edit authority. A live loop pays for newly opened spans from its read budget.

    A stateless client has no additional reads: only disclose labels for locations
    already in the view that it can reissue for propose. A null signal keeps legacy UX.
    """
    if not isinstance(witness,dict) or not isinstance(witness.get("id"),str):
        return witness, set(shown), 0, None
    others=_other_failed_targets(contract,witness)
    if others:
        return _combined(snapshot,contract,witness,others,spans,shown,spare_reads)
    # authorized by owner, but never render unseen symbol names or source bytes.
    meta=localize(snapshot,contract,witness,visible_paths=set(contract.read_paths))
    if not meta: return witness,set(shown),0,None
    served=set(shown); opened=0; leads=[]
    for loc in meta.get("locations",())[:3]:
        path=loc["path"]
        lines=snapshot.files[path].data.splitlines(keepends=True)
        if not 1<=loc["start"]<=loc["end"]<=len(lines): continue
        i=sum(len(x) for x in lines[:loc["start"]-1])
        options=[k for k,s in spans.items() if s.path==path and s.start<=i<s.stop]
        if len(options)!=1: continue
        key=options[0]
        if key not in served:
            if opened>=spare_reads: continue
            served.add(key); opened+=1
        leads.append({**loc,"issued":key})
    if not leads: return witness,served,opened,None
    hint={"basis":"static call sites, not an execution trace","locations":leads,
          "preserve_case_ids":meta.get("preserve_case_ids",[])[:4]}
    if meta.get("widen") is True:hint["incomplete_static_resolution"]=True
    # The witness and the unchanged owner contract stay as separate exact fields.
    return {**witness,"source_leads":hint},served,opened,hint
