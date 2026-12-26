"""V2 owner-scoped edits. Pure bounded data; this module does not execute a project.

Caller is responsible for providing the owner's policy through a trusted channel.
Digests identify data; they are not signatures or proof of approval.
"""
import hashlib
import json
import re

from . import workspace as ws
from . import structured_render as codec
from .structured_frame import make_frame

NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
TYPES = {"string": str, "integer": int, "boolean": bool, "null": type(None)}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def keys(obj, allowed):
    return type(obj) is dict and set(obj) == set(allowed)


def hashed(data):
    return hashlib.sha256(data).hexdigest()


def bounded_key(s):
    return type(s) is str and 0 < len(s.encode("utf-8")) <= 256


def primitive(v):
    return type(v) in (int, bool, type(None), str)


def validate_shape(shape, depth=0):
    require(depth <= 8, "policy shape nesting limit")
    if type(shape) is str:
        require(shape in TYPES, "unknown shape type")
    elif keys(shape, ["const"]):
        require(primitive(shape["const"]), "const must be a supported scalar")
    elif keys(shape, ["object"]):
        fields = shape["object"]
        require(type(fields) is dict and len(fields) <= 32 and all(map(bounded_key, fields)),
                "invalid closed object shape")
        for child in fields.values():
            validate_shape(child, depth+1)
    else:
        raise ValueError("unknown shape; object fields are closed by default")


def validate_required_integers(shape, fmt):
    # Shapes have already passed grammar validation. Every field of a closed
    # object is required; a general integer type is not a singleton constraint.
    if type(shape) is str:
        return
    if "const" in shape:
        if type(shape["const"]) is int:
            codec.validate_integer_value(shape["const"], fmt)
    else:
        for child in shape["object"].values():
            validate_required_integers(child, fmt)


def shape_matches(v, shape):
    if type(shape) is str:
        return type(v) is TYPES[shape]
    if "const" in shape:
        expected = shape["const"]
        return type(v) is type(expected) and v == expected
    fields = shape["object"]
    return keys(v, fields) and all(shape_matches(v[k], child) for k, child in fields.items())


def parent_at(obj, steps):
    for k in steps[:-1]:
        require(type(obj) is dict and k in obj, "policy path has missing or non-object parent")
        obj = obj[k]
    require(type(obj) is dict, "target parent must be an object, not a list or scalar")
    return obj


def compile_policy(policy, base, *, frame_number_text=False):
    require(keys(policy, ("version","files","rules","shapes")) and type(policy["version"]) is int
            and policy["version"] == 1, "expected exact version-1 structured policy")
    formats, shapes, rows = policy["files"], policy["shapes"], policy["rules"]
    require(type(formats) is dict and 1 <= len(formats) <= 32 and set(formats) <= base.editable
            and all(v in ("json","toml") for v in formats.values()), "policy file scope or format invalid")
    require(type(shapes) is dict and 1 <= len(shapes) <= 64
            and all(NAME.fullmatch(k) for k in shapes), "invalid policy shape names")
    for shape in shapes.values():
        validate_shape(shape)
    require(type(rows) is list and 1 <= len(rows) <= 128, "policy requires 1..128 rules")
    # Frame-only preselection is not policy validation. Keep the ordinary
    # validation order and ignore malformed rows here; compile rejects them below.
    requested = {}
    if frame_number_text:
        for row in rows:
            if not keys(row, ("file","path","op","shape")):
                continue
            f, path, op, shape = (row[k] for k in ("file","path","op","shape"))
            if not (type(f) is str and f in formats and op == "replace"
                    and type(shape) is str and shape in shapes and type(path) is list
                    and 1 <= len(path) <= 24):
                continue
            try:
                if not all(map(bounded_key, path)):
                    continue
            except UnicodeError:
                continue
            if formats[f] == "toml" and not all(re.fullmatch(r"[A-Za-z0-9_-]+", k) for k in path):
                continue
            requested.setdefault(f, set()).add(tuple(path))
    sources, source_numbers = {}, {}
    for p,fmt in formats.items():
        if p in requested:
            tree, addressable, numbers = codec.source_info(base.files[p].data, fmt, numeric_paths=requested[p])
            sources[p] = tree, addressable
            source_numbers[p] = numbers
        else:
            sources[p] = codec.source_info(base.files[p].data, fmt)
    rules = []
    occupied = set()
    ancestors = set()
    for i, row in enumerate(rows,1):
        require(keys(row, ("file","path","op","shape")), "invalid policy rule fields")
        f, path, op, shape = (row[k] for k in ("file","path","op","shape"))
        require(type(f) is str and f in formats and op in ("add","replace")
                and type(shape) is str and shape in shapes and type(path) is list
                and 1 <= len(path) <= 24 and all(map(bounded_key,path)), "invalid file/path/op/shape in policy")
        key = (f, *path)
        require(key not in occupied and key not in ancestors and not any(key[:i] in occupied for i in range(2,len(key))),
                "duplicate or overlapping structured paths")
        occupied.add(key)
        ancestors.update(key[:i] for i in range(2,len(key)))
        tree, addressable = sources[f]
        require(tuple(path[:-1]) in addressable, "policy parent must be an addressable existing object or explicit TOML table")
        spec=shapes[shape]
        if formats[f]=="toml":
            require(all(re.fullmatch(r"[A-Za-z0-9_-]+",k) for k in path), "TOML paths require bare keys")
            require(spec!="null" and not (type(spec) is dict and
                    ("object" in spec or spec.get("const",True) is None)), "TOML writes need a supported scalar")
        target = parent_at(tree,path)
        require((path[-1] in target) == (op=="replace"), "policy precondition not met: add absent or replace present")
        r = {"id":f"r{i}", **row}
        if op=="replace":
            old=target[path[-1]]
            require(type(old) not in (list,dict) and not
                    (type(spec) is dict and "object" in spec),
                    "replace requires an existing scalar and a scalar shape; select individual members")
            # Replacements must change the typed value. A scalar singleton
            # that already matches old leaves no admissible proposal.
            require(not ((spec=="null" or keys(spec, ("const",))) and shape_matches(old,spec)),
                    f"r{i}: singleton replacement would be a no-op")
            r["old"] = old
        validate_required_integers(spec, formats[f])
        rules.append(r)
    require(set(formats) == {r["file"] for r in rules}, "each policy file needs a rule")
    canonical = json.dumps(policy, sort_keys=True, ensure_ascii=True, separators=(",",":"), allow_nan=False).encode()
    require(len(canonical) <= 131072, "structured policy exceeds 128 KiB")
    # Preview a complete JSON file only when every addressed rule is fixed.
    # A flexible rule may shrink the file; never preview a partial subset.
    missing = object()

    def singleton(spec):
        if spec == "null":
            return None
        if keys(spec, ("const",)):
            return spec["const"]
        if not keys(spec, ("object",)):
            return missing
        value = {}
        for key, child in spec["object"].items():
            v = singleton(child)
            if v is missing:
                return missing
            value[key] = v
        return value

    fixed = {f: [] for f, fmt in formats.items() if fmt == "json"}
    resolved = {}
    for r in rules:
        f = r["file"]
        if f not in fixed:
            continue
        name = r["shape"]
        if name not in resolved:
            spec = shapes[name]
            resolved[name] = singleton(spec) if type(spec) is dict else missing
        value = resolved[name]
        if value is missing:
            del fixed[f]
        else:
            fixed[f].append((tuple(r["path"]), r["op"], value))
    for f, edits in fixed.items():
        codec.render(base.files[f].data, formats[f], edits)
    digest = hashed(b"weak-harness-structured-policy-v1\0"+canonical)
    if frame_number_text:
        number_text = {}
        for r in rules:
            if r["op"] == "replace" and type(r["old"]) in (int, float):
                token = source_numbers.get(r["file"], {}).get(tuple(r["path"]))
                if token is not None:
                    number_text[r["id"]] = token
        return digest, rules, number_text
    return digest, rules


def prepare(base, policy, rules, values):
    require(set(values)=={r["id"] for r in rules}, "all issued rule IDs required exactly once")
    changes = {f:[] for f in policy["files"]}
    for r in rules:
        v=values[r["id"]]
        require(shape_matches(v,policy["shapes"][r["shape"]]), r["id"]+": value violates closed shape "+r["shape"])
        changes[r["file"]].append((tuple(r["path"]), r["op"], v))
    candidate=base
    for file, edits in changes.items():
        old=base.files[file]
        data=codec.render(old.data,policy["files"][file],edits)
        if old.data == b"" and policy["files"][file] == "toml":
            # An existing empty TOML root has no nonempty anchor. The approved
            # deterministic add can use strict in-memory zero-line insertion
            # without accepting a caller-supplied empty anchor elsewhere.
            require(file in candidate.editable and candidate.files[file]==old and data
                    and all(op=="add" and len(path)==1 for path,op,_ in edits),
                    "empty TOML requires existing editable root additions")
            inserted=ws.Snapshot({**candidate.files,file:ws.FileEntry(data,old.mode)},candidate.editable)
            candidate=ws.apply_patch(candidate,ws.patch(candidate,inserted))
        else:
            candidate=ws.edit_exact(candidate,file,old.digest,old.data,data)
    return candidate


def request(kind, data, base, contract):
    if getattr(contract.scope,"edit_regions",None) is not None:
        raise ValueError("owner byte regions are not supported with structured whole-file rendering")
    if kind in ("frame","propose") and (q:=contract.next_question()):
        return {"schema":2,"status":"needs_decision","reason":q,
                "base":base.digest,"contract":contract.digest,"observed_checks":0,
                "original_written":False,"source_origin":"caller_supplied_bytes",
                "host_tree_attested":False,"project_execution":False}
    policy=data.get("policy")
    if kind == "frame":
        digest,rules,number_text=compile_policy(policy,base,frame_number_text=True)
    else:
        digest,rules=compile_policy(policy,base)
    common={"schema":2,"status":"unverified","base":base.digest,"contract":contract.digest,
            "policy_digest":digest,"original_written":False,"observed_checks":0,"source_origin":"caller_supplied_bytes",
            "host_tree_attested":False,"project_execution":False}
    if kind=="frame":
        owners={s.id:s.text for s in contract.sources if s.origin=="owner" and s.text!=contract.intent}
        from .engine import _visible_cases
        messages=make_frame(contract.intent,owners,_visible_cases(contract),rules,policy["shapes"],
                            old_number_text_by_id=number_text)
        return {**common,"reason":"structured_policy_frame","messages":messages}
    require((data.get("base_digest"),data.get("contract_digest"),data.get("policy_digest"))
            ==(base.digest,contract.digest,digest), "stale or missing base/contract/policy digest")
    if kind=="propose":
        action=data.get("action")
        require(keys(action,("action","edits")) and action["action"]=="propose" and type(action["edits"]) is list
                and len(action["edits"])==len(rules), "expected exactly one value for every issued rule")
        values={}
        for e in action["edits"]:
            require(keys(e,("id","value")) and type(e["id"]) is str and e["id"] not in values,
                    "invalid or duplicate edit id")
            values[e["id"]]=e["value"]
        candidate=prepare(base,policy,rules,values)
    elif kind=="inspect":
        require(type(data.get("patch")) is str,"inspect requires a patch")
        candidate=ws.apply_patch(base,data["patch"])
        docs={f:codec.decode(candidate.files[f].data,fmt) for f,fmt in policy["files"].items()}
        values={}
        for r in rules:
            dest=parent_at(docs[r["file"]],r["path"]);leaf=r["path"][-1]
            require(leaf in dest,"missing required structured target")
            values[r["id"]]=dest[leaf]
        authorized=prepare(base,policy,rules,values)
        require(authorized.digest==candidate.digest,"candidate changes bytes outside the deterministic authorized edit")
    else:
        raise ValueError("unsupported structured operation")
    forward=ws.patch(base,candidate); reverse=ws.patch(candidate,base)
    require(ws.apply_patch(base,forward).digest==candidate.digest and ws.apply_patch(candidate,reverse).digest==base.digest,
            "forward/rollback replay mismatch")
    receipt={"status":"within_policy","base":base.digest,"candidate":candidate.digest,"contract":contract.digest,
             "policy_digest":digest,"changes":[{k:r[k] for k in ("id","file","path","op")} for r in rules],
             "forward_sha256":hashed(forward.encode()),"rollback_sha256":hashed(reverse.encode()),
             "rollback_base":base.digest,"rollback_replay_verified":True}
    result={**common,"reason":"structured_policy_only","candidate":candidate.digest,"policy_receipt":receipt}
    if kind=="propose":
        result.update(diagnostic_patch=forward, diagnostic_patch_sha256=receipt["forward_sha256"])
    else:
        result["submitted_patch_sha256"]=hashed(data["patch"].encode())
    if data.get("include_rollback",False):
        result["rollback_patch"]=reverse
    return result
