"""Static source bundles: no filesystem traversal, command execution or model calls.

The supplied bytes are the baseline. The caller, not this mode, establishes that
the bundle represents their real working tree. No OS or sandbox attestation.
"""
import base64
import binascii
from hashlib import sha256
import json

from .contract import Contract
from . import engine, workspace

MAX_BUNDLE = 4 << 20


def _strict(raw):
    def obj(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate bundle JSON key")
            out[key] = value
        return out
    def nonfinite(value):
        raise ValueError("non-finite bundle JSON value")
    if not isinstance(raw,bytes) or len(raw)>MAX_BUNDLE:
        raise ValueError("bundle exceeds the 4 MiB input limit")
    try:
        return json.loads(raw.decode("utf-8-sig"),object_pairs_hook=obj,parse_constant=nonfinite)
    except (RecursionError, UnicodeError):
        raise ValueError("malformed or over-nested UTF-8 JSON bundle") from None


def request(kind, raw):
    data = _strict(raw)
    allowed = {"schema","contract","files","read","action","base_digest","contract_digest","patch"}
    if type(data) is not dict or type(data.get("schema")) is not int or data["schema"] not in (1,2):
        raise ValueError("expected a version-1 or version-2 source bundle")
    if data["schema"] == 2:
        # Limit deep policy/action data before text serialization, comparison or framing.
        remaining = [(data,0)]
        seen = 0
        while remaining:
            node,depth = remaining.pop()
            seen += 1
            if depth > 64 or seen > 32768:
                raise ValueError("structured bundle is too deeply nested or complex")
            if isinstance(node,dict):
                remaining.extend((v,depth+1) for v in node.values())
            elif isinstance(node,list):
                remaining.extend((v,depth+1) for v in node)
        allowed = {"schema","files","contract","policy"}
        if kind in ("propose","inspect"):
            allowed.update(("base_digest","contract_digest","policy_digest","include_rollback",
                            "action" if kind=="propose" else "patch"))
        if type(data.get("include_rollback",False)) is not bool:
            raise ValueError("include_rollback must be boolean")
    if data.keys()-allowed:
        raise ValueError("unexpected fields for this source bundle and operation")
    contract = Contract.from_dict(data.get("contract"))
    items = data.get("files")
    if type(items) is not dict or set(items) != set(contract.read_paths) or len(items)>workspace.MAX_FILES:
        raise ValueError("bundle files must match the explicit read scope exactly")
    files = {}
    for name, item in items.items():
        if type(item) is not dict or set(item) != {"base64","mode"} or type(item["base64"]) is not str or type(item["mode"]) is not int:
            raise ValueError("each file needs a base64 string and integer mode")
        if len(item["base64"]) > 4*((workspace.MAX_FILE+2)//3):
            raise ValueError("bundled file exceeds byte limit")
        try:
            blob = base64.b64decode(item["base64"],validate=True)
        except (binascii.Error,ValueError):
            raise ValueError("invalid base64 source bytes") from None
        files[name] = workspace.FileEntry(blob,item["mode"])
    base = workspace.Snapshot(files,frozenset(contract.edit_paths))
    workspace.enforce_regions(base,base,contract)
    if kind in ("frame","propose") and (q:=contract.next_question()):
        return {"schema":data["schema"],"status":"needs_decision","reason":q,
                "base":base.digest,"contract":contract.digest,"observed_checks":0,
                "original_written":False,"source_origin":"caller_supplied_bytes",
                "host_tree_attested":False,"project_execution":False}
    if getattr(contract,"change_obligations",()) and kind in ("frame","propose"):
        if kind=="frame":
            raise ValueError("material changes need a native measured frame; portable input is not an observation")
    if data["schema"] == 2:
        from .structured import request as structured_request
        return structured_request(kind,data,base,contract)
    reads = data.get("read",[])
    if type(reads) is not list or any(type(r) is not str for r in reads):
        raise ValueError("read must be a list of span IDs")
    if kind in {"frame","propose"}:
        if kind == "propose":
            if "action" not in data:
                raise ValueError("propose requires action and exact base/contract digests")
            result = engine.diagnostic(base,contract,reads,action=json.dumps(data["action"],ensure_ascii=True),
                       expected_base=data.get("base_digest"),expected_contract=data.get("contract_digest"))
        else:
            result = engine.diagnostic(base,contract,reads)
    elif kind=="inspect":
        # Legacy inspection permits absent pins, but an explicit revision
        # assertion must match independently before replaying any patch.
        if "base_digest" in data and data["base_digest"] != base.digest:
            raise ValueError("stale or malformed base_digest")
        if "contract_digest" in data and data["contract_digest"] != contract.digest:
            raise ValueError("stale or malformed contract_digest")
        if type(data.get("patch")) is not str:
            raise ValueError("inspect requires a patch string")
        draft = workspace.apply_patch(base,data["patch"])
        workspace.enforce_regions(base,draft,contract)
        result = {"schema":1,"status":"unverified","reason":"patch_applies_in_memory_only",
                  "base":base.digest,"contract":contract.digest,"candidate":draft.digest,
                  "patch_sha256":sha256(data["patch"].encode()).hexdigest(),"observed_checks":0,
                  "changed_paths":[p for p in base.files if draft.files[p] != base.files[p]],
                  "original_written":False}
    else:
        raise ValueError("unknown portable operation")
    return {**result,"source_origin":"caller_supplied_bytes","host_tree_attested":False,
            "project_execution":False}
