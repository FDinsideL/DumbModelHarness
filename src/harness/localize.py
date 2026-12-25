"""Small parent-side location hints for an observed, authorized function case.

No import or execution of subject modules. All reported line numbers are inclusive
and 1-based, against the caller's current immutable snapshot.
"""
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
    if type(data) is not bytes or not 0 < len(data) <= _MAX_MODULE or b"\0" in data:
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
    def add(name, target):
        bindings[name] = None if name in bindings else target
    for s in mod.body:
        if isinstance(s,ast.ImportFrom):
            origin = _from_module(path,s)
            for a in s.names:
                if a.name == "*":
                    return {}
                add(a.asname or a.name,("from",origin,a.name) if origin else None)
        elif isinstance(s,ast.Import):
            for a in s.names:
                add(a.asname or a.name.split(".")[0], ("import",a.name,a.asname))
        else:
            target = ("def",s) if isinstance(s,ast.FunctionDef) and not s.decorator_list else None
            for n in _walk([s]):
                for name in _bound(n):
                    if name == "*":
                        return {}
                    add(name,target if n is s else None)
    return bindings


def _chain(n, hidden):
    # Only a direct name or plain dotted name; no getattr/call/subscript/chaining.
    names = []
    while isinstance(n,ast.Attribute) and len(names) < 6 and _name(n.attr):
        names.append(n.attr); n=n.value
    return [n.id,*reversed(names)] if isinstance(n,ast.Name) and n not in hidden and _name(n.id) else []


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
    indices = {}; used = 0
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
            indices[p] = _index(p,mod) if mod is not None else {}
        return indices[p]
    def definition(p,n):
        b = index(p).get(n)
        return b[1] if b and b[0]=="def" else None

    start = definition(path,target)
    if start is None:
        return None
    todo=[(path,start,"authorized case target")]; seen={(path,target)}; locations=[]; widen=False
    while todo:
        p,fn,basis=todo.pop(0)
        locations.append({"path":p,"symbol":fn.name,"start":fn.lineno,"end":fn.end_lineno,"basis":basis,
                          "writable":p in snapshot.editable and p in contract.edit_paths})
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
            if b[0]=="def" and not rest:
                q,n=p,leader
            elif b[0]=="from":
                if not rest:
                    q,n=paths.get(b[1]),b[2]
                elif len(rest)==1:
                    q,n=paths.get(b[1]+"."+b[2]),rest[0]
            elif b[0]=="import" and rest:
                module=b[1] if b[2] and len(rest)==1 else ".".join(names[:-1])
                if module==b[1]:
                    q,n=paths.get(module),rest[-1]
            if q not in allowed or not _name(n):
                widen=True; continue
            if (q,n) in seen:
                continue
            if len(seen) >= 3:
                widen=True; continue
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
