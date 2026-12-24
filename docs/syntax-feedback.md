# Bounded diagnostics for a rejected Python proposal

Use `syntax_feedback.inspect_candidate(previous, proposed, contract, functions=...)` only on an in-scope edit. Supply the actual active profile and the **last valid candidate**, not an already rejected patch. The result is one of:

| Result | Meaning | Caller action |
|---|---|---|
| `None` | Current CPython parser and static profile accepted these bytes. | Run the normal independent isolated behavior checks. This is not a behavioral PASS. |
| `SyntaxProblem(path,line,column,reason,parser)` | Previous source passed the same grammar and static profile; the proposal introduced a located compiler error. | Retain the previous candidate, report the bounded diagnostic, and optionally spend another attempt from the existing budget. Never publish or silently repair this draft. |
| `RunUnavailable` | Profile/target/encoding unsupported, baseline unparseable, ambiguous policy-sensitive changes, missing precise coordinates, parse resource limit, worker error or timeout. | UNKNOWN; do not reinterpret this as a syntax repair or as an ordinary CLI failure. |

Only an isolated-mode, bytecode-cache-disabled CPython helper (**-IBS**) reads base and proposal bytes from stdin. It does not import or execute the project, does not compile a file on disk and does not mount the project directory. The helper compiles UTF-8 text **in memory**, including compiler checks the AST front end alone omits (for example a module-level `return`). Neither code object is executed. It reuses the existing read-only static source-policy checks; behavioral testing still requires the normal qualified WASI backend.

The reported line and column are the host CPython diagnostic's 1-based offsets, not guessed byte offsets or an edit span. Only fixed bounded diagnostic phrases are returned (unrecognized messages collapse to a generic grammar rejection). No file contents, raw stderr, quoted identifiers or source excerpts are emitted by the helper. The parser identity includes the actual host CPython version; a failure on that version is not a claim about all Python grammars or the guest's native compiler.

Malformed Python has no complete policy AST. The checker deliberately abstains when an import or another known policy-sensitive source line also changes, when a declared function is absent or ambiguous, or when a complexity limit is encountered. It does **not** certify that a malformed program would be safe once repaired. A fresh proposal must pass full policy and verification again.

Current profile: Linux CPython, ≤256 KiB per source, one selected file, 192 MiB address space, 1s soft/2s hard CPU, 3s wall, no writable files, ≤1 KiB generated response. The worker cannot supply a test receipt or alter either snapshot.
