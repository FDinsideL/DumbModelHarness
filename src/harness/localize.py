"""Small parent-side location hints for an observed, authorized function case.

No import or execution of subject modules. All reported line numbers are inclusive
and 1-based, against the caller's current immutable snapshot.
"""
import __future__
import ast
import builtins
import io
import json
import re
import tokenize

from ._function_protocol import symbol

_MAX_MODULE = 32_768
_MAX_TOTAL = 65_536
_MAX_PATHS = 3
_MAX_OUTPUT = 2048
_TYPE_ALIAS = getattr(ast, "TypeAlias", None)
_SCOPE = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
if _TYPE_ALIAS is not None:
    _SCOPE += (_TYPE_ALIAS,)
_COMPREHENSION = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _name(s):
    return (type(s) is str and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,63}", s)
            and not s.startswith("__"))


def _module(path):
    if type(path) is not str or len(path) > 256 or not path.endswith(".py"):
        return ""
    parts = path[:-3].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts and all(_name(n) for n in parts) else ""


def _parse(data):
    if type(data) is not bytes or len(data) > _MAX_MODULE or b"\0" in data:
        return None
    try:
        text = data.decode("utf-8-sig")
        if text.count("\n") > 2048:
            return None
        depth = logical = 0
        for i,t in enumerate(tokenize.generate_tokens(io.StringIO(text).readline)):
            if i >= 4096:
                return None
            logical = 0 if t.type == tokenize.NEWLINE else logical+1
            if t.type == tokenize.OP:
                depth += int(t.string in ("[","{","(")) - int(t.string in ("]","}",")"))
            if logical > 192 or not 0 <= depth <= 32:
                return None
        root = ast.parse(text)  # parse text only: never use import machinery or exec
        todo = [(root,0)]; n = 0
        while todo:
            item,d = todo.pop(); n += 1
            if n > 4096 or d > 64:
                return None
            todo.extend((c,d+1) for c in ast.iter_child_nodes(item))
        return root
    except (SyntaxError, ValueError, UnicodeError, tokenize.TokenError, RecursionError, OverflowError):
        return None


def _target_names(target):
    # Attributes and subscriptions can be assigned to, but do not bind their base.
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, (ast.List, ast.Tuple)):
        for item in target.elts:
            yield from _target_names(item)
    elif isinstance(target, ast.Starred):
        yield from _target_names(target.value)


def _annotation_bindings(annotations, scope):
    # No annotation execution assumption: older Python scoping can still make
    # an annotation's store a lexical binding, even for a local annotation.
    for item in _walk(annotations, scope=scope):
        if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
            yield item


def _walk(body, hidden=None, scope=frozenset()):
    """Walk the enclosing lexical body; remember comprehension-local names."""
    todo = list(reversed(body))
    while todo:
        n = todo.pop()
        if scope and isinstance(n, ast.Name) and n.id in scope:
            if hidden is not None:
                hidden.add(n)
            continue
        yield n
        if not n._fields:
            continue
        if isinstance(n, _COMPREHENSION):
            # All targets are lexical locals, even in an earlier filter.
            # Only the outermost iterable is evaluated outside. Other stores
            # such as walrus targets still belong to the containing scope.
            clauses = n.generators
            yield from _walk([clauses[0].iter], hidden, scope)
            inner = scope.union(name for g in clauses for name in _target_names(g.target))
            parts = [n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]
            for i, g in enumerate(clauses):
                if i:
                    parts.append(g.iter)
                parts.append(g.target)
                parts.extend(g.ifs)
            yield from _walk(parts, hidden, inner)
        elif isinstance(n, _SCOPE):
            # Definition headers can evaluate in the containing scope. Never
            # walk a nested body or treat its formal parameters as bindings.
            if type(n) is _TYPE_ALIAS:
                # Alias names bind here; values and type parameters are lazy
                # and have their own annotation scope, not this call graph.
                todo.append(n.name)
            elif isinstance(n, ast.ClassDef):
                todo.extend(reversed(n.decorator_list))
                bases = n.bases + [k.value for k in n.keywords]
                # Generic class bases see their type parameters, unlike the
                # decorators. Do not descend into lazy type parameter bounds.
                params = getattr(n, "type_params", ())
                if params:
                    yield from _walk(bases, hidden, scope.union(p.name for p in params))
                else:
                    todo.extend(reversed(bases))
            else:
                args = n.args
                defaults = args.defaults + [d for d in args.kw_defaults if d is not None]
                todo.extend(reversed(defaults))
                if not isinstance(n, ast.Lambda):
                    todo.extend(reversed(n.decorator_list))
                    # Annotations are deferred by the pinned guest, but older
                    # eager syntax may bind a containing name. Keep potential
                    # bindings only, never speculate on calls from annotations.
                    arguments = args.posonlyargs + args.args + args.kwonlyargs
                    annotations = [a.annotation for a in (*arguments, args.vararg, args.kwarg)
                                   if a is not None and a.annotation is not None]
                    if n.returns is not None:
                        annotations.append(n.returns)
                    if annotations:
                        yield from _annotation_bindings(annotations, scope)
        elif type(n) is ast.AnnAssign:
            # The target and supplied value belong to ordinary evaluation;
            # local variable annotations do not execute and other annotation
            # evaluation modes differ. Keep possible bindings, not call leads.
            todo.append(n.target)
            if n.value is not None:
                todo.append(n.value)
            yield from _annotation_bindings([n.annotation], scope)
        else:
            todo.extend(reversed(list(ast.iter_child_nodes(n))))


def _bound(n):
    if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
        yield n.name
    elif isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)):
        yield n.id
    elif isinstance(n,(ast.Import,ast.ImportFrom)):
        for alias in n.names:
            yield alias.asname or alias.name.split(".")[0]
    elif isinstance(n,(ast.ExceptHandler,ast.MatchAs,ast.MatchStar)) and n.name:
        yield n.name
    elif isinstance(n,ast.MatchMapping) and n.rest:
        yield n.rest


def _from_module(path, stmt):
    if not stmt.level:
        return stmt.module
    package = path.split("/")[:-1]
    if stmt.level > len(package):
        return None
    prefix = package[:len(package)-stmt.level+1]
    return ".".join(prefix + ([stmt.module] if stmt.module else []))


def _index(path,mod):
    # One unambiguous top-level binding. Assignments/rebindings and conditional
    # definitions are not guessed. Aliases describe lexical source only.
    bindings = {}
    initializer = path.endswith("/__init__.py")
    opaque = False
    def add(name, target):
        bindings[name] = None if name in bindings else target
    for s in mod.body:
        if isinstance(s,ast.ImportFrom):
            origin = _from_module(path,s)
            for a in s.names:
                if a.name == "*":
                    return None
                add(a.asname or a.name,("from",origin,a.name) if origin else None)
        elif isinstance(s,ast.Import):
            for a in s.names:
                add(a.asname or a.name.split(".")[0], ("import",a.name,a.asname))
        else:
            target = ("def",s) if isinstance(s,ast.FunctionDef) and not s.decorator_list else None
            for n in _walk([s]):
                if initializer and (
                        isinstance(n, (ast.Call, ast.ClassDef))
                        or isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.decorator_list
                        or isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del))):
                    # Obvious eager effects can mutate a package's attributes
                    # beyond the lexical binding map. Do not claim absence.
                    opaque = True
                for name in _bound(n):
                    if name == "*":
                        return None
                    add(name,target if n is s else None)
    return bindings,opaque


def _initializer_context_ok(mod, package_depth):
    """Reject obvious context-invalid ASTs without compiling subject source.

    This is deliberately not a general compiler-legality or importability test.
    The AST was already parsed under the ordinary localizer node/depth budgets.
    """
    future_prefix = set()
    prefix = True
    for i, stmt in enumerate(mod.body):
        if (i == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)):
            continue
        if isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module == "__future__":
            if not prefix or any(a.name not in __future__.all_feature_names for a in stmt.names):
                return False
            future_prefix.add(stmt)
        else:
            prefix = False

    # (node, current scope, inside loop body, enclosing function count).
    # Function bodies/decorators/defaults are never executed or used as leads
    # by this check. Only context validity, not binding resolution, is assessed.
    todo = [(stmt, "module", False, 0) for stmt in reversed(mod.body)]
    functions = ("function", "async")
    async_expressions = ("async", "generator", "async-comp")
    while todo:
        n, scope, loop, outer = todo.pop()
        if isinstance(n, ast.ImportFrom):
            if n.level == 0 and n.module == "__future__" and n not in future_prefix:
                return False
            if scope == "module" and n.level > package_depth:
                return False
            if scope != "module" and any(a.name == "*" for a in n.names):
                return False
        if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and scope not in functions:
            return False
        if isinstance(n, ast.YieldFrom) and scope == "async":
            return False
        if isinstance(n, ast.Await) and scope not in async_expressions:
            return False
        if isinstance(n, (ast.AsyncFor, ast.AsyncWith)) and scope != "async":
            return False
        if isinstance(n, (ast.Break, ast.Continue)) and not loop:
            return False
        if isinstance(n, ast.Nonlocal) and not outer:
            return False
        if isinstance(n, ast.Call):
            keywords = [k.arg for k in n.keywords if k.arg is not None]
            if len(keywords) != len(set(keywords)):
                return False
        if not n._fields:
            continue

        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = n.args
            names = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                                     args.vararg, args.kwarg) if a is not None]
            if "__debug__" in names or len(names) != len(set(names)):
                return False
            body = {n.body} if isinstance(n, ast.Lambda) else set(n.body)
            inner = "async" if isinstance(n, ast.AsyncFunctionDef) else "function"
        elif isinstance(n, ast.ClassDef):
            body = set(n.body)
            inner = "class"
        else:
            body = None
        if body is not None:
            enclosing = outer + int(scope in functions)
            for child in ast.iter_child_nodes(n):
                todo.append((child, inner, False, enclosing) if child in body
                            else (child, scope, loop, outer))
        elif isinstance(n, _COMPREHENSION):
            # The outer iterable is evaluated in the surrounding scope.
            # An async generator expression can be created even in sync code;
            # do not mistake its deferred inner await for a module-level one.
            clauses = n.generators
            todo.append((clauses[0].iter, scope, loop, outer))
            inner = ("generator" if isinstance(n, ast.GeneratorExp)
                     else "async-comp" if scope in async_expressions else "comp")
            parts = [n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]
            for i, g in enumerate(clauses):
                if i:
                    parts.append(g.iter)
                parts.append(g.target)
                parts.extend(g.ifs)
            todo.extend((child, inner, False, outer) for child in parts)
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.While)):
            body = set(n.body)
            for child in ast.iter_child_nodes(n):
                todo.append((child, scope, loop or child in body, outer))
        else:
            todo.extend((child, scope, loop, outer) for child in ast.iter_child_nodes(n))
    return True


def _chain(n, hidden):
    # Only a direct name or plain dotted name; no getattr/call/subscript/chaining.
    names = []
    while isinstance(n,ast.Attribute) and len(names) < 6 and _name(n.attr):
        names.append(n.attr); n=n.value
    return [n.id,*reversed(names)] if isinstance(n,ast.Name) and n not in hidden and _name(n.id) else []


def _physical_line_offsets(raw):
    """Byte line boundaries: CRLF, CR, LF and an unterminated final line."""
    offsets = [0]
    for part in raw.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(part))
    return offsets


def localize(snapshot,contract,witness,*,visible_paths=None):
    """For trusted callers handling a real FAIL in the public-function profile only.

    witness.id selects a case. Text, expected/actual values, suggested filenames
    and model messages never choose a path. visible_paths restricts fully
    disclosable files; the function never acquires read/write authority.
    """
    if (type(witness) is not dict or type(witness.get("id")) is not str
            or witness.get("verdict","FAIL") != "FAIL" or contract.next_question()):
        return None
    case = next((c for c in contract.cases if c.id == witness["id"]),None)
    approved = {s.id for s in contract.sources if s.origin == "owner" or
                (s.origin == "repo" and s.approved_by is not None)}
    if (case is None or not case.required or case.source_id not in approved or
            witness.get("kind",case.kind) != case.kind or len(case.argv) != 3 or
            case.argv[0] != "python" or not symbol(case.argv[2])):
        return None
    all_allowed = set(contract.read_paths).intersection(snapshot.files)
    allowed = set(all_allowed)
    if visible_paths is not None:
        if (not isinstance(visible_paths,(tuple,list,frozenset,set)) or len(visible_paths)>96
                or not all(type(p) is str for p in visible_paths)):
            return None
        allowed.intersection_update(visible_paths)
    _,path,target = case.argv
    if path not in allowed or not _module(path):
        return None
    paths = {}
    # The exact single-module function scope is loaded as _wasi_subject, not
    # its filename. Keep other advisory scopes and package resolution as before.
    if not (contract.read_paths == contract.edit_paths == (path,)
            and set(snapshot.files) == {path}
            and snapshot.editable == frozenset({path})):
        for p in sorted(all_allowed):
            m = _module(p)
            if m:
                paths[m] = None if m in paths else p
    # src/pkg/*.py is importable as pkg.* in the trusted package profile, not
    # src.pkg.*. Derive this alias from the exact declared package layout only.
    if len(all_allowed) > 1:
        from ._package_protocol import layout
        try:
            prefix,root,modules = layout(tuple(sorted(all_allowed)))
        except ValueError:
            pass
        else:
            if prefix.startswith("src/"):
                for module,p in modules.items():
                    paths[root if module=="__init__" else root+"."+module] = p
    indices = {}; initializer_checks = {}; used = 0
    def index(p):
        nonlocal used
        if p not in allowed:
            return {}
        if p not in indices:
            raw = snapshot.files[p].data
            if len(indices) >= _MAX_PATHS or used+len(raw) > _MAX_TOTAL:
                return {}
            used += len(raw)
            mod = _parse(raw)
            record = _index(p,mod) if mod is not None else None
            indices[p] = (*record, mod if p.endswith("/__init__.py") else None) if record is not None else None
        # Existing callers still see unresolved names as an empty binding map.
        # The cache itself distinguishes an inspected empty initializer from an
        # unavailable or incomplete inspection.
        return indices[p][0] if indices[p] is not None else {}
    def unshadowed_submodule(origin,name,q):
        # Resolve the parent of this exact captured submodule, including src/
        # aliases and sibling packages. No filesystem lookups or new authority.
        folder = q.rsplit("/",2 if q.endswith("/__init__.py") else 1)[0]
        initializer = folder + "/__init__.py"
        if initializer not in snapshot.files:
            return True  # Retain the existing uncaptured-package advisory.
        if initializer not in allowed or paths.get(origin) != initializer:
            return False
        bindings = index(initializer)
        record = indices.get(initializer)
        if (record is None or record[1] or "__getattr__" in bindings
                or "__path__" in bindings):
            return False
        if name in bindings:
            # An explicit, unambiguous import of this very module under this name
            # is not a conflicting attribute. A from-import/re-export is not proof.
            target = bindings[name]
            if not (target and target[0] == "import" and target[2] == name
                    and paths.get(target[1]) == q):
                return False
        if initializer not in initializer_checks:
            # The shortest exact alias reflects src-layout package depth.
            depth = min(module.count(".") + 1 for module, path in paths.items()
                        if path == initializer)
            initializer_checks[initializer] = _initializer_context_ok(record[2], depth)
        return initializer_checks[initializer]
    def definition(p,n):
        b = index(p).get(n)
        return b[1] if b and b[0]=="def" else None

    # Lazy, call-local proof cache: neither a different current snapshot nor a
    # different contract can reuse this file's grant or byte coordinates.
    proof_cache = None
    def fully_writable(p, fn):
        nonlocal proof_cache
        if p not in snapshot.editable or p not in contract.edit_paths:
            return False
        regions = getattr(getattr(contract, "scope", None), "edit_regions", None)
        if regions is None:
            return True
        if proof_cache is None:
            proof_cache = {}
        if p not in proof_cache:
            proof_cache[p] = None
            region = next((r for r in regions if r.path == p), None)
            entry = snapshot.files.get(p)
            if (region is None or entry is None or region.source_sha256 != entry.digest
                    or region.mode != entry.mode):
                return False
            raw = entry.data
            def boundary(i):
                return (0 <= i <= len(raw)
                        and (i == len(raw) or raw[i] & 0xc0 != 0x80)
                        and not (0 < i < len(raw) and raw[i-1:i+1] == b"\r\n"))
            if not boundary(region.start) or not boundary(region.stop):
                return False
            try:
                offsets = _physical_line_offsets(raw)
            except (TypeError, ValueError):
                return False
            proof_cache[p] = (region.start, region.stop, offsets)
        proof = proof_cache[p]
        if proof is None:
            return False
        a, z, offsets = proof
        try:
            if fn.lineno < 1 or fn.end_lineno < fn.lineno or fn.end_lineno >= len(offsets):
                return False
            return a <= offsets[fn.lineno-1] and offsets[fn.end_lineno] <= z
        except (TypeError, ValueError):
            return False

    start = definition(path,target)
    if start is None:
        return None
    todo=[(path,start,"authorized case target")]; seen={(path,target)}; locations=[]; widen=False
    while todo:
        p,fn,basis=todo.pop(0)
        locations.append({"path":p,"symbol":fn.name,"start":fn.lineno,"end":fn.end_lineno,"basis":basis,
                          "writable":fully_writable(p,fn)})
        hidden=set()
        nodes=list(_walk(fn.body,hidden))
        shadow={n.arg for n in ast.iter_child_nodes(fn.args) if isinstance(n,ast.arg)}
        shadow.update(name for n in nodes for name in _bound(n))
        calls = sorted((n for n in nodes if isinstance(n,ast.Call)),key=lambda n:(n.lineno,n.col_offset))
        # An imported value used outside a direct call can matter as much as a
        # helper, e.g. a table or a callback. Do not invent a call edge for it.
        called_names={id(n) for c in calls for n in ast.walk(c.func) if isinstance(n,ast.Name)}
        bindings=index(p)
        if any(isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load) and id(n) not in called_names
               and bindings.get(n.id) and bindings[n.id][0] in ("from","import") for n in nodes):
            widen=True
        for call in calls:
            names=_chain(call.func,hidden)
            if not names:
                widen=True; continue
            leader,*rest=names
            if leader in shadow:
                widen=True; continue
            b=index(p).get(leader)
            if not b:
                widen |= leader in index(p) or (not rest and leader not in vars(builtins))
                continue
            q,n=None,None
            from_parent = None
            if b[0]=="def" and not rest:
                q,n=p,leader
            elif b[0]=="from":
                if not rest:
                    q,n=paths.get(b[1]),b[2]
                elif len(rest)==1:
                    q,n=paths.get(b[1]+"."+b[2]),rest[0]
                    from_parent = (b[1],b[2])
            elif b[0]=="import" and rest:
                module=b[1] if b[2] and len(rest)==1 else ".".join(names[:-1])
                if module==b[1]:
                    q,n=paths.get(module),rest[-1]
            if q not in allowed or not _name(n):
                widen=True; continue
            if (q,n) not in seen and len(seen) >= 3:
                widen=True; continue
            if from_parent is not None and not unshadowed_submodule(*from_parent,q):
                widen=True; continue
            if (q,n) in seen:
                continue
            helper=definition(q,n)
            if helper is None:
                widen=True; continue
            seen.add((q,n)); todo.append((q,helper,"possible local call" if p==q else "possible imported call"))
    guards=[c.id for c in contract.cases if c.required and c.source_id in approved and c.kind=="preserve"
            and len(c.argv)==3 and c.argv[0]=="python" and (c.argv[1],c.argv[2]) in seen]
    hint={"basis":"static leads, not an execution trace","locations":locations,
          "preserve_case_ids":guards[:4],"widen":widen or len(guards)>4}
    # Keep source fully visible in the ordinary frame; never clip a location or
    # owner requirement to fit this advisory suffix.
    if len(json.dumps(hint,ensure_ascii=True,separators=(",",":")))>_MAX_OUTPUT:
        return None
    return hint
