# Optional function oracle (experimental)

> **Native WASI security hold.** Native function execution is temporarily disabled, including opt-in live tests. The invocation and observations described here are historical. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

This profile checks selected **public functions of a single pure Python module**, not its entire repository or its behavior on native CPython. It requires the same two explicitly supplied local archives, Linux x86-64 host and private resource-limited worker as [the Python WASI CLI profile](python-wasi.md). Do not run unreviewed downloads, install package dependencies, or rewrite upstream source to make a task eligible.

## Invocation contract

Use `check` or `run` with both `--python-wasi /absolute/runtime-dir` and `--call-functions`. The owner-controlled contract owns *every* case target and input. There is no general name lookup tool for the model. Example **case** (define the enclosing owner source and scope separately):

```json
{"id":"trim","kind":"change","argv":["python","pkg/strings.py","trim"],"source_id":"owner","stdin":"{\"args\":[\"  hello  \"],\"kwargs\":{}}","stdout":"{\"return\":\"hello\"}\n","stderr":"","exit_code":0,"compare":"ordered_json"}
```

- Snapshot and edit scope: **one exact module**. The module path can be nested, but each directory and the stem must be an ASCII public identifier. Only an ordinary, undecorated top-level `def` identified in the frozen contract can be called. A case ID binds one module, one public symbol and one exact input. Multiple cases may select different public functions in the same file. Class and method invocation targets, dotted call expressions, attribute traversal, arbitrary expressions and package initialization are unsupported. The narrow [legacy `class Name(object)` declaration exception](legacy-object-base.md) does not add callable targets.
- By default, input is exactly a JSON object with `args` array and `kwargs` object. The combined arity is ≤32; keyword names are public ASCII identifiers. UTF-8 input ≤16 KiB, finite numbers, signed 64-bit integers, ≤12 levels and 1,024 nodes including object keys. Reject duplicate keys, non-scalar Unicode, unsupported types and nonfinite numbers. No coercion of tuple/set/bytes to JSON.
- By default, a completed function produces exactly one normalized UTF-8 line: `{"return":VALUE}\n` or `{"raises":"ValueError"}\n`. Allowed ordinary exceptions are the exact built-in types `ValueError`, `TypeError`, `KeyError`, `IndexError`, `ZeroDivisionError`, `OverflowError`, `AttributeError`; a same-named user exception or subclass does not count. A change must specify a tagged result. Exit status of an observed function protocol run is 0; a real function-raised error is represented in the JSON tag, not a simulated CLI failure.
- The result must fit 7,000 bytes. Missing target, unsupported module/argument/result, unexpected exception or stream, failed import, resource trap, timeout and corrupt/partial protocol yield **UNKNOWN**, not a synthetic successful return or validation error. Preserve cases still compare to actual baseline observations. A new target absent in the baseline is out of this profile.

## Optional caller-argument values

For the specific owner cases where in-place changes matter, add the exact top-level selector `"observe":"caller-arguments"` alongside the existing args/kwargs. The selector is a measurement request, **not** an argument passed to the function. Example decoded stdin and expected stdout (the actual stdout ends in one LF):

```text
stdin:  {"args":[[2,1]],"kwargs":{},"observe":"caller-arguments"}
stdout: {"return":null,"arguments_after":{"args":[[1,2]],"kwargs":{}}}
```

The second object is the ordinary return (or one allowed `raises` tag) plus the caller's argument-slot values after that actual call. This can check both intended in-place updates and unintended changes to input values, including after an ordinary supported exception. Local variable/keyword-map rebinding, shared identity or aliases, default arguments, intermediate effects, other process state or repeated-call behavior are not observed. Keep the return-only default for pure functions; the optional result echoes argument values and may use more output/context. The existing 7,000-byte result, depth/node/type and runtime caps apply to the combined result. Cycles, unsupported values, timeout, malformed actual results or incomplete observations are UNKNOWN; invalid owner selectors or expected-result shapes are rejected at admission, never return-only fallback. Use the selected result form in the owner expectation. Use exact comparison when serialized numeric representation matters (1 versus 1.0); ordered_json compares numeric values, not that representation. The exact input/selector is pinned: several checked facets of one invocation are allowed, but neither extra facets nor changing only the observation selector provides independent evidence or a distinct public/private invocation. No new import or execution permissions.

## Trust boundary and limitations

The original source bytes are mounted at their original relative path under a read-only guest `/app`. They are **never rewritten or executed by native host Python**. A separate fixed guest-only driver loads this path under the reserved synthetic module name `_wasi_subject` using the pinned interpreter's standard loader. It calls a statically selected validated public function; there is no `eval` or free-form dispatch. A checked source called `pkg/json.py` is not silently replaced by the standard library's `json`. Relative/package imports, real parent package initialization and name-dependent logic cannot be claimed as equivalent. Each call gets a fresh interpreter instance; mutable module globals do not leak across cases.

Explicit stdlib imports are restricted to the [CLI profile's list](python-wasi.md), **minus** `sys`, `io` and `typing`. Normal function stdout/stderr, file access and common dynamic import/reflection forms are outside scope. A very narrow exception permits direct builtin `print(...)` calls inside a final exact top-level `if __name__ == "__main__":` demo with no `else`. The entire preceding top-level prefix must be limited to docstrings, approved stdlib imports without any `__name__` binding, or undecorated function definitions with constant defaults/no type parameters and no `__name__` binding. Since the actual import uses the fixed non-main module name, this demo never runs. Nothing is stripped from the captured source, and other source restrictions still apply, even in that block.

Ordinary subject streams are guarded. The driver frames its single result with a fresh per-call ticket. The trusted worker checks the frame, actual exit, exact schema, bounds and empty stderr before sending values to the independent parent verifier. The parent checks the request/result digests and validates the normalized wire value again; it never sends expected values into the guest. A printed JSON-looking string is not taken as a function result. The ticket is framing, **not a signature or a guarantee against a deliberately malicious Python program inside the same interpreter as the driver**. The runtime verifies the observed behavior on the listed inputs only. There is no assertion of package-wide correctness, hidden-case independence, native compatibility or hostile multi-tenant security.

The environment fingerprint covers the CLI worker and limits, function adapter, driver template, protocol implementation, contract identity, and owner-resolved targets/inputs. No new fetching or runtime binaries; the clean-exit and no-native-fallback guarantees of the underlying worker remain. The self-authored canaries remain part of the test source, but cannot qualify the held runtime.

The live runtime tests are intentionally unavailable; leave the native opt-in environment variable unset.
