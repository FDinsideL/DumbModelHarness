# Keep this input working; don't make me guess its current output

> **Native WASI security hold.** Native preservation capture and measured checks are temporarily disabled. The commands and observations below are historical; no new captures or verified patches are available on this pin. Do not reuse old runtime-bound receipts for new verification, execute the old runtime, or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

Tell the harness **what should change** and select one or more **specific inputs that should not change**. For the changed input, give an owner-approved expected result. For each unchanged input, give only its invocation and what to compare. The qualified runner observes the original; you don't transcribe its output. This is optional. Existing contracts without `capture` retain their prior behavior and digest.

### Example: a longest-substring fix

Consider an owner-authored synthetic module named `demo.py` with a public `longest_unique` function. Suppose the requested change is to return 3 for "dvdf" and an existing caller also depends on its behavior for None. This illustrative contract is not a bundled runtime test:

```json
{
  "version": 1,
  "intent": "Fix dvdf but keep what the original function does on None.",
  "scope": {
    "read_paths": ["demo.py"],
    "edit_paths": ["demo.py"]
  },
  "sources": [
    {"id":"request","origin":"owner","text":"Fix dvdf but keep what the original function does on None."},
    {"id":"example","origin":"owner","text":"The longest substring without a repeated character in dvdf has length 3."}
  ],
  "cases": [
    {"id":"repeat","kind":"change","source_id":"example","argv":["python","demo.py","longest_unique"],"stdin":"{\"args\":[\"dvdf\"],\"kwargs\":{}}","stdout":"{\"return\":3}\n","stderr":"","exit_code":0,"compare":"ordered_json"},
    {"id":"keep-none","kind":"preserve","source_id":"request","argv":["python","demo.py","longest_unique"],"stdin":"{\"args\":[null],\"kwargs\":{}}","capture":["stdout"],"compare":"ordered_json"}
  ]
}
```

The preserve case deliberately supplies no expected output: its future qualified baseline would be an actual observation, not a model guess. This is a hypothetical compatibility requirement.

### Capture, then check

These commands require the [qualified local WASI runtime](wasi-functions.md). Keep the trusted contract, reports and separately saved digest outside the project. `weak-harness` is the installed CLI; `python -m harness` is the equivalent module entrypoint.

```sh
weak-harness capture --repo "$REPO" --contract "$CONTRACT" \
  --python-wasi "$RUNTIME" --call-functions > "$PRIVATE_NEW_REPORT"
# A successful capture report names the immutable reference in preservation.digest.
# At capture time, save that digest separately in your trusted run record as ORIGINAL_PIN.
weak-harness check --repo "$REPO" --contract "$CONTRACT" \
  --python-wasi "$RUNTIME" --call-functions --patch "$CANDIDATE_DIFF" \
  --preservation "$PRIVATE_NEW_REPORT" "$ORIGINAL_PIN"
```

Use a **new** private output filename for shell redirection, or `capture ... --out /private/new-directory` and then supply that directory's `report.json`. The CLI's `--out` refuses an existing path. The receipt contains fingerprints of observed facets, not their raw stream values. The digest is an integrity check, **not a signature**. Taking both the receipt and its alleged original digest from the same newly supplied file does not establish approval. A changed contract, base or runtime needs a fresh capture and approval; candidate checks still re-observe the base.

### What is and isn't preserved

**CLI exit status is not included implicitly.** A patch can print the same bytes and start returning exit code 1. A case capturing only `["stdout"]` can still pass on that input; select `["exit_code","stdout"]` to catch this, and add `"stderr"` if it matters. `allow_error` is permission to capture an ordinary **baseline** error, not an instruction to ignore candidate differences. A different, observed candidate outcome on a selected facet is a failure.

* A normal CLI case might be `{"id":"plain","kind":"preserve","source_id":"request","argv":["python","csvjson.py"],"stdin":"a,b\n1,2\n","capture":["exit_code","stdout"]}`. Pair it with a different required, owner-authorized **change** input. Here `stderr` is not promised. Choose 1–3 distinct facets: `exit_code`, `stdout`, `stderr`. Use `exact` for byte equality, or `ordered_json` when stdout should be compared as JSON with object order preserved. A tagged function result lives in `stdout`, so that facet must be selected. Existing WASI limits still apply (one source module, 2–8 cases).
* A required captured case cannot supply any expected fields; it must cite an owner source or a repository specification that the owner explicitly approved. A model suggestion, previous run, or unrelated issue is not permission. An ordinary baseline error (nonzero CLI exit, or a supported tagged function exception) is not a preservation target unless you explicitly add `"allow_error":true` to that case. Include `exit_code` if capturing a nonzero CLI exit. Infrastructure failures, missing results and inconsistent repeats are **unknown**, not capturable errors or passes.
* The same invocation cannot also be a requested change or another preservation target. CLI matching uses literal argv/stdin. In function mode, JSON whitespace, escapes and reordering object keys cannot disguise a collision. This is a conservative **collision check**; it does not reorder the actual input. There is no claim to deduce equivalence between arbitrary program calls such as a default argument and the same value passed explicitly. If the owner says only “preserve old behavior” and a plausible input may be inside the changed behavior, ask about that input before selecting it.
* “Keep integer inputs working” is not an enumerable guarantee. Select concrete representatives such as `0`, `1`, and `-1`, or record the decision as unresolved. Passing covers **only the listed calls and selected facets under this recorded runtime**, not every integer, every input or whole-project correctness.
