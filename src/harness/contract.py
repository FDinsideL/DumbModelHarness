"""Owner-controlled inputs for a patch-only run. No model or shell is invoked.

Load manifests from the operator, never from generated edits. Origin labels and
digests track provenance/identity; they do not authenticate the author or prove
that a paraphrase follows from a quote. Baseline observations establish only
observed behavior, and cannot authorize desired behavior changes.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from decimal import Decimal, InvalidOperation, localcontext
import hashlib
import json
import os
import stat
from pathlib import Path
import re
from typing import Literal


MAX_GUEST_FUEL = 3_000_000_000  # exact pinned WASI Store cap


class ContractError(ValueError):
    """Invalid contract or an attempt to promote an advisory assertion."""


def _s(value, label, empty=False):
    if type(value) is not str or (not empty and not value.strip()):
        raise ContractError(f"{label} must be {'a' if empty else 'a nonempty'} string")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ContractError(f"{label} must be valid Unicode") from exc
    return value


def _id(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}", _s(value, "id")):
        raise ContractError(f"invalid id: {value!r}")
    return value


def _seq(value, label):
    if not isinstance(value, (list, tuple)):
        raise ContractError(f"{label} must be an array")
    return tuple(value)


def _file(value):
    _s(value, "file")
    if (any(c in value for c in "\x00\\:*?[]") or any(ord(c) < 32 for c in value)
            or any(p in ("", ".", "..") or p.casefold() == ".git" for p in value.split("/"))):
        raise ContractError(f"expected literal project-relative file: {value!r}")
    return value


def _unique(values, label):
    if len(values) != len(set(values)):
        raise ContractError(f"duplicate {label}")


def _no_duplicates(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ContractError(f"duplicate JSON key: {k!r}")
        result[k] = v
    return result


def _finite(value):
    raise ContractError(f"non-finite JSON constant: {value}")


MAX_CONTRACT_BYTES = 256 * 1024
MAX_JSON_DEPTH = 64


def _decimal_number(value):
    try:
        number = Decimal(value)
    except InvalidOperation as exc:
        raise ContractError("JSON number outside finite Decimal domain") from exc
    if not number.is_finite():
        raise ContractError("JSON number outside finite Decimal domain")
    return number


def _read_json(raw, *, decimal_numbers=False):
    # Bound container nesting before calling the recursive JSON decoder. String
    # contents (including escaped quotes and brackets) do not consume depth.
    depth = 0
    in_string = escaped = False
    for char in raw:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ContractError(f"JSON nesting exceeds {MAX_JSON_DEPTH} levels")
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise ContractError("invalid JSON: unexpected closing delimiter")
    try:
        if decimal_numbers:
            # Decimal construction is exact, but an out-of-domain input can
            # signal InvalidOperation or produce NaN with a disabled caller
            # trap. Keep all such signals local to expectation admission.
            with localcontext():
                return json.loads(raw, object_pairs_hook=_no_duplicates, parse_constant=_finite,
                                  parse_int=_decimal_number, parse_float=_decimal_number)
        return json.loads(raw, object_pairs_hook=_no_duplicates, parse_constant=_finite)
    except ContractError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ContractError(f"invalid JSON: {exc}") from exc


def _obj(cls, d):
    if type(d) is not dict:
        raise ContractError(f"{cls.__name__} must be an object")
    try:
        return cls(**d)
    except TypeError as exc:
        raise ContractError(f"invalid {cls.__name__}: {exc}") from exc


@dataclass(frozen=True, slots=True)
class EditRegion:
    """One owner-confirmed interval in one exact existing original text file."""
    path: str
    start: int
    stop: int
    source_sha256: str
    mode: int
    operation: Literal["replace", "insert", "delete"]
    source_id: str

    def __post_init__(self):
        _file(self.path)
        _id(self.source_id)
        if (type(self.start) is not int or type(self.stop) is not int
                or not 0 <= self.start <= self.stop <= 256 * 1024):
            raise ContractError("edit region needs bounded original byte offsets")
        if (type(self.source_sha256) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", self.source_sha256)
                or type(self.mode) is not int or not 0 <= self.mode <= 0o777):
            raise ContractError("edit region requires original SHA-256 and regular file mode")
        if (self.operation not in ("replace", "insert", "delete")
                or (self.start == self.stop) != (self.operation == "insert")):
            raise ContractError("edit region needs explicit replace, insert, or delete semantics")


@dataclass(frozen=True, slots=True)
class Permission:
    """Exact input/edit files, not globs; edit permission implies read access."""
    read_paths: tuple[str, ...]
    edit_paths: tuple[str, ...]
    edit_regions: tuple[EditRegion, ...] | None = None

    def __post_init__(self):
        for key in ("read_paths", "edit_paths"):
            paths = tuple(_file(p) for p in _seq(getattr(self, key), key))
            _unique(paths, key)
            object.__setattr__(self, key, paths)
        if not set(self.edit_paths) <= set(self.read_paths):
            raise ContractError("edit_paths must be within read_paths")
        if self.edit_regions is not None:
            rows = _seq(self.edit_regions, "edit_regions")
            if not 1 <= len(rows) <= 96:
                raise ContractError("edit_regions needs a nonempty bounded roster")
            regions = tuple(row if isinstance(row, EditRegion) else _obj(EditRegion, row) for row in rows)
            _unique([r.path for r in regions], "edit region path (only one interval per file)")
            if {r.path for r in regions} != set(self.edit_paths):
                raise ContractError("explicitly grant one region for every editable file")
            object.__setattr__(self, "edit_regions", tuple(sorted(regions, key=lambda r: r.path)))


@dataclass(frozen=True, slots=True)
class Source:
    id: str
    origin: Literal["owner", "repo", "run", "model"]
    text: str
    locator: str | None = None
    approved_by: str | None = None

    def __post_init__(self):
        _id(self.id)
        _s(self.text, "source text")
        if self.origin not in ("owner", "repo", "run", "model"):
            raise ContractError("unknown source origin")
        if self.locator is not None:
            _s(self.locator, "source locator")
        if self.origin in ("repo", "run") and self.locator is None:
            raise ContractError("repo/run sources must identify their file, span, or observation")
        if self.approved_by is not None:
            _id(self.approved_by)
            if self.origin != "repo":
                raise ContractError("only a repo specification can carry delegated owner authority")


CAPTURE_FACETS = ("exit_code", "stdout", "stderr")


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    kind: Literal["change", "preserve"]
    argv: tuple[str, ...]
    source_id: str
    stdin: str = ""
    stdout: str | None = None
    stderr: str | None = None
    exit_code: int | None = None
    compare: Literal["exact", "ordered_json"] = "exact"
    required: bool = True
    capture: tuple[str, ...] = ()
    allow_error: bool = False
    guest_fuel_cap: int | None = None

    def __post_init__(self):
        _id(self.id)
        _id(self.source_id)
        args = _seq(self.argv, "argv")
        if len(args) < 2 or args[0] != "python":
            raise ContractError("v0 case argv must start with python and a project .py file")
        for arg in args:
            if "\x00" in _s(arg, "argv item", empty=True):
                raise ContractError("NUL in argv")
        if args[1].startswith("-") or not _file(args[1]).endswith(".py"):
            raise ContractError("argv[1] must be a project .py script, not an interpreter option")
        object.__setattr__(self, "argv", args)
        if self.kind not in ("change", "preserve") or self.compare not in ("exact", "ordered_json"):
            raise ContractError("unknown case kind or comparator")
        _s(self.stdin, "stdin", empty=True)
        for name in ("stdout", "stderr"):
            if getattr(self, name) is not None:
                _s(getattr(self, name), name, empty=True)
        if self.exit_code is not None and type(self.exit_code) is not int:
            raise ContractError("exit_code must be an integer")
        if type(self.required) is not bool:
            raise ContractError("required must be boolean")
        facets = _seq(self.capture, "capture facets")
        if type(self.allow_error) is not bool:
            raise ContractError("allow_error must be boolean")
        if any(type(f) is not str or f not in CAPTURE_FACETS for f in facets):
            raise ContractError("unknown capture facet")
        _unique(facets, "capture facet")
        if self.allow_error and not facets:
            raise ContractError("allow_error requires selected capture facets")
        if facets:
            if self.kind != "preserve" or not self.required:
                raise ContractError("capture requires a required preserve case")
            if any(getattr(self, f) is not None for f in CAPTURE_FACETS):
                raise ContractError("specify inputs and capture facets, not expected outputs")
            if self.compare == "ordered_json" and "stdout" not in facets:
                raise ContractError("ordered_json capture requires the stdout facet")
        object.__setattr__(self, "capture", tuple(f for f in CAPTURE_FACETS if f in facets))
        cap = self.guest_fuel_cap
        if cap is not None and (type(cap) is not int or not 1 <= cap <= MAX_GUEST_FUEL
                or self.kind != "preserve" or not self.required or facets
                or type(self.exit_code) is not int or not 0 <= self.exit_code <= 255
                or (self.stdout is None and self.stderr is None)):
            raise ContractError("guest fuel cap requires an explicit positive integer <= pinned store cap and a required preserve case with ordinary expected status/output, not capture")
        if self.kind == "change" and (self.stdout, self.stderr, self.exit_code) == (None, None, None):
            raise ContractError("change cases need at least one expected output facet")
        if self.compare == "ordered_json" and self.stdout is not None:
            _read_json(self.stdout, decimal_numbers=True)  # Keep the raw stream so object key order survives serialisation.


@dataclass(frozen=True, slots=True)
class OpenItem:
    """A host-triaged, user-visible outcome decision, not an ambiguity score."""
    id: str
    question: str
    searched: tuple[str, ...]
    options: tuple[str, ...] = ()
    material: bool = True

    def __post_init__(self):
        _id(self.id)
        _s(self.question, "open question")
        ids = tuple(_id(i) for i in _seq(self.searched, "searched"))
        opts = tuple(_s(o, "option") for o in _seq(self.options, "options"))
        _unique(ids, "searched source")
        _unique(opts, "option")
        if type(self.material) is not bool:
            raise ContractError("material must be boolean")
        if self.material and not ids:
            raise ContractError("record checked sources before asking a material question")
        if len(opts) == 1:
            raise ContractError("provide alternatives, or leave options empty for a missing input")
        object.__setattr__(self, "searched", ids)
        object.__setattr__(self, "options", opts)


def _obligation_input(case):
    """Compare only exact input bytes, or a bounded function-JSON-shaped envelope.

    The collision check is deliberately conservative even for CLI arguments that
    resemble the function profile. Never normalize the real invocation or run it.
    """
    data = case.stdin
    if len(case.argv) == 3 and len(data) <= 16_384 and data.lstrip().startswith("{"):
        from . import _function_protocol as fn
        if fn.symbol(case.argv[2]):
            try:
                call = fn.check_input(fn.strict(data.encode("utf-8"), fn.MAX_INPUT))
            except ValueError:
                pass
            else:
                return ("function-json", json.dumps(fn.invocation(call), ensure_ascii=True, sort_keys=True,
                                                   separators=(",", ":"), allow_nan=False))
    return ("raw", data)


@dataclass(frozen=True, slots=True)
class Contract:
    intent: str
    scope: Permission
    sources: tuple[Source, ...]
    cases: tuple[Case, ...] = ()
    open_items: tuple[OpenItem, ...] = ()
    version: int = 1
    parent_digest: str | None = None
    change_obligations: tuple[str, ...] = ()
    preserve_contrasts: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        if type(self.version) is not int or self.version != 1:
            raise ContractError("unsupported contract version (expected integer 1)")
        _s(self.intent, "intent")
        if self.parent_digest is not None and not re.fullmatch("[0-9a-f]{64}", _s(self.parent_digest, "parent_digest")):
            raise ContractError("parent_digest must be a lowercase SHA-256 digest")
        if not isinstance(self.scope, Permission):
            raise ContractError("invalid permission scope")
        for key, cls in (("sources", Source), ("cases", Case), ("open_items", OpenItem)):
            vals = _seq(getattr(self, key), key)
            if any(not isinstance(v, cls) for v in vals):
                raise ContractError(f"invalid {key}")
            _unique([v.id for v in vals], key)
            object.__setattr__(self, key, vals)
        ids = _seq(self.change_obligations, "change_obligations")
        if len(ids) > 7:
            raise ContractError("declare at most seven material change obligations")
        ids = tuple(_id(i) for i in ids)
        _unique(ids, "change obligation source id")
        object.__setattr__(self, "change_obligations", ids)
        refs = {s.id: s for s in self.sources}
        for region in self.scope.edit_regions or ():
            source = refs.get(region.source_id)
            if source is None or source.origin != "owner":
                raise ContractError("edit region requires an explicit owner source")
        for i in ids:
            src = refs.get(i)
            if src is None or not (src.origin == "owner" or (src.origin == "repo" and src.approved_by is not None)):
                raise ContractError(f"{i}: a change obligation needs an owner or owner-approved repo source")
        if not any(s.origin == "owner" and s.text == self.intent for s in self.sources):
            raise ContractError("intent must preserve a verbatim owner source")
        for s in self.sources:
            if s.approved_by is not None and (s.approved_by not in refs or refs[s.approved_by].origin != "owner"):
                raise ContractError("repo oracle needs an explicit owner approval reference")
        for c in self.cases:
            if c.argv[1] not in self.read_paths:
                raise ContractError(f"{c.id}: case script is not in read_paths")
            source = refs.get(c.source_id)
            if source is None:
                raise ContractError(f"{c.id}: missing source {c.source_id!r}")
            if c.guest_fuel_cap is not None and source.origin != "owner":
                raise ContractError(f"{c.id}: guest fuel cap needs an explicit owner source")
            if c.capture and not (source.origin == "owner" or
                                  (source.origin == "repo" and source.approved_by is not None)):
                raise ContractError(f"{c.id}: selecting a preservation input requires owner authority")
            if c.required:
                allowed = source.origin == "owner" or (source.origin == "repo" and source.approved_by is not None)
                baseline_only = c.kind == "preserve" and (c.stdout, c.stderr, c.exit_code) == (None, None, None)
                if not allowed and not (baseline_only and source.origin in ("repo", "run")):
                    raise ContractError(f"{c.id}: {source.origin} source cannot authorize this required check")
        if ids:
            # Even relabeling one input with a second comparator/expected value
            # is not a separately tested dimension in this small opt-in profile.
            seen = {}
            for c in self.cases:
                if not (c.required and c.kind == "change" and c.source_id in ids):
                    continue
                key = (c.argv, _obligation_input(c))
                other = seen.setdefault(key, c.source_id)
                if other != c.source_id:
                    raise ContractError(f"{other} and {c.source_id}: distinct obligations require distinct inputs")
        pairs = self.preserve_contrasts
        # Canonical internal tuples remain usable with dataclasses.replace;
        # public JSON is strictly an object, never arbitrary nested lists.
        if type(pairs) is dict:
            if len(pairs) > 3:
                raise ContractError("declare at most three preserve contrasts")
            pairs = tuple(pairs.items())
        if type(pairs) is not tuple or len(pairs) > 3 or any(
                type(pair) is not tuple or len(pair) != 2 for pair in pairs):
            raise ContractError("preserve_contrasts must map up to three change source ids to preserve case ids")
        pairs = tuple(sorted((_id(i), _id(k)) for i,k in pairs))
        _unique([i for i,k in pairs], "contrast change source id")
        _unique([k for i,k in pairs], "contrast preserve case id")
        if pairs:
            cases = {c.id: c for c in self.cases}
            changed = {(c.argv, _obligation_input(c)) for c in self.cases if c.required and c.kind == "change"}
            used = set()
            for i,k in pairs:
                if i not in ids:
                    raise ContractError(f"{i}: preserve contrast must name a declared change obligation")
                c = cases.get(k)
                if c is None or not c.required or c.kind != "preserve":
                    raise ContractError(f"{i}: link {k} to a required preserve case; which approved input stays unchanged?")
                source = refs[c.source_id]
                if not (source.origin == "owner" or (source.origin == "repo" and source.approved_by is not None)):
                    raise ContractError(f"{i}: contrast {k} needs an owner or owner-approved repo source")
                if not c.capture and all(getattr(c,f) is None for f in CAPTURE_FACETS):
                    raise ContractError(f"{i}: contrast {k} needs capture facets or a trusted expected observation")
                key = (c.argv, _obligation_input(c))
                if key in changed or key in used:
                    raise ContractError(f"{i}: contrast {k} needs an input distinct from changes and other contrasts")
                used.add(key)
        object.__setattr__(self, "preserve_contrasts", pairs)
        self.validate_capture_inputs()
        for item in self.open_items:
            if any(k not in refs for k in item.searched):
                raise ContractError(f"{item.id}: unknown searched source")
            if item.material and all(refs[k].origin == "model" for k in item.searched):
                raise ContractError(f"{item.id}: a model guess is not checked project or owner evidence")

    def validate_capture_inputs(self, *, functions=False) -> None:
        """Check exact input identity, not inferred equivalence of arbitrary programs.

        A caller selecting the function profile MUST repeat this check with
        functions=True before setup. JSON is normalized for collision detection
        only; the authoritative invocation and its digest retain the original input.
        """
        if not any(c.capture for c in self.cases):
            return
        if not any(c.kind == "change" and c.required for c in self.cases):
            raise ContractError("captured preservation needs a distinct required owner-authorized change")
        seen = {}
        for c in self.cases:
            data = c.stdin
            if functions:
                if c.capture and "stdout" not in c.capture:
                    raise ContractError(f"{c.id}: function capture needs stdout (the tagged outcome)")
                from . import _function_protocol as fn
                try:
                    call = fn.check_input(fn.strict(data.encode("utf-8"), fn.MAX_INPUT))
                    # Deliberately conservative on object/keyword ordering:
                    # don't freeze a sibling invocation under another role just
                    # because fields were reordered. Execution order is unchanged.
                    data = json.dumps(fn.invocation(call), sort_keys=True, ensure_ascii=True,
                                      separators=(",", ":"), allow_nan=False)
                except ValueError as e:
                    raise ContractError(f"{c.id}: invalid bounded function input: {e}") from e
            key = (c.argv, data)
            earlier = seen.get(key)
            if earlier is not None and (earlier.capture or c.capture):
                raise ContractError(
                    f"{earlier.id} and {c.id}: duplicate or overlapping preservation input; "
                    "choose one role for this invocation")
            seen[key] = c

    @property
    def read_paths(self):
        return self.scope.read_paths

    @property
    def edit_paths(self):
        return self.scope.edit_paths

    @property
    def editable(self):
        return self.scope.edit_paths

    def next_question(self) -> str | None:
        for item in self.open_items:
            if item.material:
                return item.question + (" (" + " / ".join(item.options) + ")" if item.options else "")
        missing = [i for i in self.change_obligations if not any(
            c.required and c.kind == "change" and c.source_id == i for c in self.cases)]
        if missing:
            return ("Missing required change evidence for " + ", ".join(missing) +
                    ". Which approved example gives a distinguishing input and expected outcome?")
        return None

    def canonical_json(self) -> str:
        data = asdict(self)
        if self.scope.edit_regions is None:
            del data["scope"]["edit_regions"]  # preserve all legacy contract hashes
        if not self.change_obligations:
            del data["change_obligations"]  # v0.8 legacy contract receipts remain byte-compatible
        if self.preserve_contrasts:
            data["preserve_contrasts"] = dict(self.preserve_contrasts)
        else:
            del data["preserve_contrasts"]
        for c in data["cases"]:
            if c["guest_fuel_cap"] is None:
                del c["guest_fuel_cap"]
            if not c["capture"]:
                del c["capture"]
            if not c["allow_error"]:
                del c["allow_error"]
        return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()

    def revise(self, *, sources=(), **changes) -> Contract:
        """Append new evidence; replace only the explicitly supplied dimensions."""
        if set(changes) - {"intent", "scope", "cases", "open_items", "change_obligations", "preserve_contrasts"}:
            raise ContractError("invalid revision fields")
        return replace(self, sources=self.sources + _seq(sources, "revision sources"),
                       parent_digest=self.digest, **changes)

    @classmethod
    def from_request(cls, intent: str, *, read_paths, edit_paths) -> Contract:
        """Capture ordinary user text. Never invent a hard test from prose."""
        return cls(intent=intent, scope=Permission(read_paths, edit_paths),
                   sources=(Source("request", "owner", intent),))

    @classmethod
    def from_dict(cls, data) -> Contract:
        if type(data) is not dict:
            raise ContractError("contract must be a JSON object")
        d = dict(data)
        for key in ("version", "scope", "intent", "sources"):
            if key not in d:
                raise ContractError(f"missing contract field: {key}")
        if "preserve_contrasts" in d and type(d["preserve_contrasts"]) is not dict:
            raise ContractError("preserve_contrasts must be a JSON object")
        if type(d["scope"]) is dict and "edit_regions" in d["scope"] and not isinstance(d["scope"]["edit_regions"], (list, tuple)):
            raise ContractError("explicit edit_regions must be a nonempty array")
        d["scope"] = _obj(Permission, d["scope"])
        for row in _seq(d.get("cases", ()), "cases"):
            if type(row) is not dict:
                raise ContractError("Case must be an object")
            if "guest_fuel_cap" in row and type(row["guest_fuel_cap"]) is not int:
                raise ContractError("explicit guest fuel cap must be an integer")
            if "capture" in row and not _seq(row["capture"], "capture facets"):
                raise ContractError("explicit capture must select 1 to 3 facets")
            if "allow_error" in row and "capture" not in row:
                raise ContractError("allow_error is only valid for a captured case")
        for key, obj in (("sources", Source), ("cases", Case), ("open_items", OpenItem)):
            d[key] = tuple(_obj(obj, row) for row in _seq(d.get(key, ()), key))
        return _obj(cls, d)


def _contract_bytes(path) -> bytes:
    """Linux: read only the inode pinned at the operator's chosen path."""
    if not all(hasattr(os, name) for name in ("O_PATH", "O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC")):
        raise ContractError("secure contract loading requires Linux descriptor support")
    path = Path(path)
    if not path.name or ".." in path.parts:
        raise ContractError("use a literal contract file path without parent traversal")
    parts = path.parts[1:] if path.is_absolute() else path.parts
    flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    # A directory renamed during traversal cannot redirect an already open fd.
    fd = os.open("/" if path.is_absolute() else ".", flags | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        leaf = os.open(parts[-1], flags, dir_fd=fd)
    finally:
        os.close(fd)
    try:
        before = os.fstat(leaf)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ContractError("contract must be a single-link regular file, not a link or device")
        if not 0 < before.st_size <= MAX_CONTRACT_BYTES:
            raise ContractError(f"contract file must contain 1..{MAX_CONTRACT_BYTES} bytes")
        # A trusted kernel path to our pinned inode, not a second lookup of the
        # caller's path. Do not open a special file for I/O to learn its type.
        with open(f"/proc/self/fd/{leaf}", "rb") as stream:
            raw = stream.read(MAX_CONTRACT_BYTES + 1)
            after = os.fstat(stream.fileno())
        def identity(st):
            return (st.st_dev, st.st_ino, st.st_size, st.st_mode, st.st_nlink,
                    st.st_mtime_ns, st.st_ctime_ns)
        if identity(before) != identity(after) or len(raw) != before.st_size:
            raise ContractError("contract changed while being read")
        return raw
    finally:
        os.close(leaf)


def load_contract(path) -> Contract:
    """Parse the bounded bytes read once from a trusted, operator-selected file.

    For portability of results this V0 reads Linux regular files via procfs and
    fails closed if descriptor-based loading is unavailable. The caller must not
    load an untrusted model-generated file just because its metadata is valid.
    """
    try:
        raw = _contract_bytes(path)
        return Contract.from_dict(_read_json(raw.decode("utf-8")))
    except ContractError:
        raise
    except UnicodeDecodeError as exc:
        raise ContractError("contract is not valid UTF-8") from exc
    except (OSError, ValueError, TypeError) as exc:
        raise ContractError(f"cannot load contract as a link-free regular file: {exc}") from exc
