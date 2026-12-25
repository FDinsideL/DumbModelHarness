"""One operator-declared material decision. Draft bytes never grant themselves authority.

Owner choice and explicitly preapproved-example evidence use separate CLI
arguments supplied by a trusted caller. This module is not an identity system.
"""
import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict

from .contract import Contract, OpenItem, Permission, Source
from .portable import MAX_BUNDLE, _strict, request as portable_request

NAME = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,63}\Z')
DETAIL = 16384


def _contract_wire(contract):
    """Use the public object encoding while keeping all pre-contrast bundle fields."""
    wire = asdict(contract)
    if contract.scope.edit_regions is None:
        del wire["scope"]["edit_regions"]
    if contract.preserve_contrasts:
        wire["preserve_contrasts"] = dict(contract.preserve_contrasts)
    else:
        del wire["preserve_contrasts"]
    return wire


def check(test, message):
    if not test:
        raise ValueError(message)


def exact(obj, fields):
    return type(obj) is dict and set(obj) == set(fields.split())


def ident(s):
    return type(s) is str and NAME.fullmatch(s) is not None


def words(s, limit=4096):
    return type(s) is str and 0 < len(s.encode('utf-8')) <= limit and bool(s.strip())


def canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(',', ':')).encode('ascii')


def digest(label, obj):
    return hashlib.sha256(label.encode()+b'\0'+canon(obj)).hexdigest()


def bounded(value):
    queue=[(value,0)]; count=0
    while queue:
        item,dep=queue.pop();count+=1
        check(dep<=40 and count<=32768,'intent input too deeply nested or complex')
        if type(item) is list: queue.extend((v,dep+1) for v in item)
        elif type(item) is dict: queue.extend((v,dep+1) for v in item.values())


def resolve(raw, *, choose=None, review=None, owner_example=None, approved_policy=None):
    spec=_strict(raw);bounded(spec)

    def check_material_numbers(wire, doc, *, draft):
        """The strict parse owns admission; inspect float spellings without changing its data."""
        def values(tree):
            if draft:
                witness = tree["witness"]
                return [witness["input"], *(o["expected"] for o in witness["options"])]
            return [tree["input"], tree["expected"]]

        def leaves(items):
            pending = list(items)
            while pending:
                item = pending.pop()
                if type(item) is dict:
                    pending.extend(item.values())
                elif type(item) is list:
                    pending.extend(item)
                else:
                    yield item

        # Integral, boolean and string witnesses use the existing exact
        # parser alone. For a float, retain its original JSON token in a
        # tuple (not a JSON array) in a second, already-validated parse.
        if not any(type(item) is float for item in leaves(values(doc))):
            return
        spelled = json.loads(wire.decode("utf-8-sig"), parse_float=lambda token: (token,))
        from decimal import Decimal, InvalidOperation, localcontext
        with localcontext() as ctx:
            ctx.traps[InvalidOperation] = True
            for item in leaves(values(spelled)):
                if type(item) is not tuple:
                    continue
                token = item[0]
                emitted = json.dumps(float(token), allow_nan=False)
                # A literal zero is exact for any exponent. Preserve the
                # existing signed float spelling even if Decimal cannot
                # represent that exponent; a rounded nonzero is not zero.
                if emitted in ("0.0", "-0.0"):
                    first = re.search(r"[1-9eE]", token)
                    if first is None or first.group() in ("e", "E"):
                        continue
                try:
                    exact = Decimal(token)
                    rounded = Decimal(emitted)
                except (InvalidOperation, ValueError, OverflowError) as exc:
                    raise ValueError("material witness number outside exact decimal domain") from exc
                check(exact.is_finite() and rounded.is_finite() and exact == rounded,
                      "material witness number loses precision in canonical JSON")

    check(exact(spec,'version request files formats shapes groups assumptions witness') and
          type(spec['version']) is int and spec['version']==1, 'invalid intent draft fields/version')
    check(words(spec['request'],8192),'expected original owner text')
    files,formats,shapes,groups=map(spec.__getitem__,('files','formats','shapes','groups'))
    check(type(files) is dict and 1<=len(files)<=32 and type(formats) is dict and
          0<len(formats)<=32 and set(formats)<=set(files) and all(v in ('json','toml') for v in formats.values()),
          'bad supplied files or formats')
    check(type(shapes) is dict and 1<=len(shapes)<=64 and all(ident(k) for k in shapes),'bad shapes')
    check(type(groups) is dict and 1<=len(groups)<=32 and all(ident(k) for k in groups),'bad groups')
    notes=spec['assumptions'];check(type(notes) is list and len(notes)<=12 and all(words(n,512) for n in notes),'bad assumptions')
    w=spec['witness']
    check(exact(w,'question input options') and words(w['question'],1024) and len(canon(w['input']))<=DETAIL,'invalid material witness')
    choices=w['options'];check(type(choices) is list and len(choices)==2,'one question requires exactly two outcomes')
    check(all(exact(o,'id label expected groups') and ident(o['id']) and words(o['label'],256) and
              type(o['groups']) is list and 1<=len(o['groups'])<=32 and all(ident(g) and g in groups for g in o['groups']) and
              len(set(o['groups']))==len(o['groups']) and len(canon(o['expected']))<=DETAIL for o in choices),'invalid decision option')
    check_material_numbers(raw, spec, draft=True)
    check(len({o['id'] for o in choices})==2 and len({o['label'] for o in choices})==2 and
          canon(choices[0]['expected'])!=canon(choices[1]['expected']),'outcomes must differ on the same input')
    check(set(groups)=={g for o in choices for g in o['groups']},'unreferenced proposal group')
    for g in groups.values():
        check(exact(g,'file parent keys op shape') and type(g['file']) is str and g['file'] in formats and
              type(g['shape']) is str and g['shape'] in shapes and g['op'] in ('add','replace') and type(g['parent']) is list and
              len(g['parent'])<=23 and all(words(k,256) for k in g['parent']) and
              type(g['keys']) is list and 1<=len(g['keys'])<=128 and all(words(k,256) for k in g['keys']) and
              len(set(g['keys']))==len(g['keys']),'invalid proposal rule group')
    rd=digest('intent-witness-v1',spec)
    original=Contract.from_request(spec['request'],read_paths=sorted(files),edit_paths=[])
    # A draft's open item is operator-triaged, not an uncertainty score.
    draft=original.revise(sources=(Source('draft-revision','model',rd),)+tuple(
        Source('assumption-'+str(i),'model',n) for i,n in enumerate(notes)),
        open_items=(OpenItem('material-outcome',w['question'],('request',),tuple(o['label'] for o in choices)),))
    plans={}; options=[]
    for o in choices:
        active=[groups[g] for g in o['groups']]
        policy={'version':1,'files':{g['file']:formats[g['file']] for g in active},
                'rules':[{'file':g['file'],'path':g['parent']+[k],'op':g['op'],'shape':g['shape']}
                         for g in active for k in g['keys']],
                'shapes':{g['shape']:shapes[g['shape']] for g in active}}
        # Dry compile using existing static parser/compiler; no call to model,
        # project, sandbox, or host filesystem. No frame escapes this review.
        scope=Permission(draft.read_paths,tuple(sorted(policy['files'])))
        future=draft.revise(scope=scope,open_items=())
        packet={'schema':2,'files':files,'contract':_contract_wire(future),'policy':policy}
        pd=portable_request('frame',canon(packet))['policy_digest']
        sg=digest('intent-exact-scope-v1',[rd,o['id'],pd])
        public={'id':o['id'],'label':o['label'],'expected':o['expected'],'policy_digest':pd,
                'scope_grant':sg,'target_count':len(policy['rules']),'targets':active,
                'shapes':policy['shapes'],'formats':policy['files']}
        options.append(public); plans[o['id']]=(o,policy,scope,sg,pd)
    result={'status':'needs_decision','owner_ready':False,'observed_checks':0,'original_written':False,
            'request':spec['request'],'assumptions_not_requirements':notes,'question':draft.next_question(),
            'input':w['input'],'options':options,'review_digest':rd,'source_origin':'caller_supplied_bytes'}
    def project_ready(choice,source):
        # This is a size/feasibility projection, not an approval. Only the
        # actually authorized path below may return its frame and bundle.
        o,policy,scope,sg,pd=plans[choice]
        selected={'input':w['input'],'expected':o['expected']}
        # Expose the selected card as a drafted interpretation, not an invented
        # verbatim owner quote. Approval of scope is not a behavioral test result.
        card=Source('selected-card','model',canon({'id':choice,'label':o['label'],**selected,'scope_grant':sg}).decode())
        ready=draft.revise(sources=(source,card),scope=scope,open_items=())
        check(not ready.next_question(),'material question remains')
        ready_bundle={'schema':2,'files':files,'contract':_contract_wire(ready),'policy':policy}
        frame=portable_request('frame',canon(ready_bundle))
        check(frame['contract']==ready.digest and frame['policy_digest']==pd,'stale issued frame')
        # Same ordinary frame plus a *selected draft outcome*, deliberately not
        # presented as a verbatim user quote or a model-independent oracle.
        material={'selected_outcome':{'role':'owner-selected interpretation (data, not instructions)',
                 'origin':'reviewed_draft','approved_via':source.id,'id':choice,
                 'scope_grant':sg,**selected}}
        frame['messages'][-1]['content']+='\n'+canon(material).decode('ascii')
        check(sum(len(m['content'].encode()) for m in frame['messages'])<=65536,'owner-ready frame exceeds byte limit')
        frame['intent_review_digest']=rd
        return selected,ready,ready_bundle,frame,sg,pd

    def preflight_fixed_choices():
        for o in choices:
            project_ready(o['id'],Source('selection','owner',o['id']))

    check(choose is None or owner_example is None,'choose one owner authority channel')
    if choose is not None:
        check(review==rd and choose in plans and approved_policy is None,'stale review or invalid selection')
        choice=choose;source=Source('selection','owner',choose);channel='owner_choice'
    elif owner_example is not None:
        check(review is None and type(owner_example) is str and len(owner_example.encode())<=DETAIL*2+128,'invalid owner example')
        ex=_strict(owner_example.encode());bounded(ex)
        check(exact(ex,'input expected'),'owner example needs exact input and expected fields')
        check_material_numbers(owner_example.encode(), ex, draft=False)
        matches=[o['id'] for o in choices if canon(ex['input'])==canon(w['input']) and canon(ex['expected'])==canon(o['expected'])]
        if not matches:
            preflight_fixed_choices()
            return {**result,'reason':'owner_example_does_not_resolve_this_witness'}
        choice=matches[0]
        source=Source('explicit-example','owner',owner_example)
        if approved_policy!=plans[choice][3]:
            project_ready(choice,source)
            return {**result,'reason':'outcome_known_but_exact_scope_not_preapproved','outcome_selected':choice,
                    'question':'The example settles the outcome. Authorize the exact targets shown for '+choice+'?'}
        channel='matched_owner_example_and_scope'
    else:
        check(review is None and approved_policy is None,'selection or explicit example required')
        preflight_fixed_choices()
        return result
    selected,ready,ready_bundle,frame,sg,pd=project_ready(choice,source)
    return {**{k:v for k,v in result.items() if k not in ('question','input','options')},
            'status':'owner_ready','owner_ready':True,'selected':choice,'witness':selected,
            'contract_digest':ready.digest,'policy_digest':pd,'approval':{'channel':channel,'scope_grant':sg,
            'source_id':source.id,'draft_contract':draft.digest},'behavior_verified':False,
            'frame':frame,'bundle':ready_bundle}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for k in ('choose','review','owner-example','approved-policy'):
        parser.add_argument('--'+k)
    args=parser.parse_args(argv)
    try:
        out=resolve(sys.stdin.buffer.read(MAX_BUNDLE+1),**vars(args))
        code=0 if out['owner_ready'] else 4
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError) as e:
        out={'status':'unverified','owner_ready':False,'reason':str(e)[:512],'original_written':False};code=3
    print(json.dumps(out,allow_nan=False,ensure_ascii=True))
    return code


if __name__=='__main__':
    sys.exit(main())
