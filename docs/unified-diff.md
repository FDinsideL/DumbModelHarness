# Accept a conventional diff without guessing code

> **Native WASI security hold.** Native measured runs and checks are temporarily disabled; those command examples are historical. Static diff-frame/import-diff proposals remain available and unverified. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

When a model writes the correct removed and added lines but miscounts a hunk, the host can repair the line numbers and counts. This is opt-in. Nothing is applied to the input checkout. It does not establish that the proposed behavior is correct.

## Running a model

Add `--unified-diffs` to the normal measured run. Supply your own approved loopback endpoint, model name, qualified runtime and contract. For the included example:

```sh
weak-harness run --repo examples/csvjson/project \
  --contract examples/csvjson/contract.json --python-wasi "$RUNTIME_DIR" \
  --endpoint "$LOCAL_ENDPOINT" --model "$MODEL" --unified-diffs
```

The old JSON actions still work; this also allows **one bare unified diff** with no surrounding explanation or fences. An action has the same model-call and verification constraints as before. The host offers bare diff only for supported writable files whose complete, current raw source was included in its model frame. A search hit, read-only file, preview, stale view, or partial/numbered view is not a full-file grant. If nothing qualifies, use the existing issued-span or range editor.

The live read budget is still bounded; a large editable module may never qualify for a bare diff. This flag does not open extra source automatically.

## Your own model client: proposal only

```sh
weak-harness diff-frame --repo examples/csvjson/project \
  --contract examples/csvjson/contract.json --file csvjson.py > frame.json
# Send frame.json's messages to your approved model; save its raw reply as low.diff.
PIN=$(python3 -c 'import json;print(json.load(open("frame.json"))["frame_digest"])')
weak-harness import-diff --repo examples/csvjson/project \
  --contract examples/csvjson/contract.json --file csvjson.py \
  --frame-digest "$PIN" --action low.diff --out "$NEW_EXTERNAL_OUT"
weak-harness inspect --repo examples/csvjson/project \
  --contract examples/csvjson/contract.json \
  --patch "$NEW_EXTERNAL_OUT/diagnostic-unverified.diff"
```

If an owner-granted read-only sibling is useful, repeat `--context-file guide.md`
on both `diff-frame` and `import-diff` in the same order. Only paths in the
contract's read scope and outside its edit scope can be selected this way.
The frame includes their complete supported UTF-8 bytes, exact path, mode and
hash, with an explicit read-only label; the context selection and bytes are
bound by the frame digest. No context is opened automatically, and only the
separately selected writable `--file` paths can appear in the diff. The existing
8-file, 32 KiB source and 64 KiB prompt limits count both selections together.
Omitting context preserves the existing frame format and binding.

Both import and inspection are static and remain **unverified**. The historical
follow-up used `check --python-wasi` with a qualified runtime to measure behavior;
that follow-up is disabled by the current security hold. Do not run it or replace
it with host execution.

Choose a **new** output directory outside the source tree. The stateless frame requires a resolved contract; if material change obligations require measured original evidence, use the measured run instead. Optional `--from-patch` and `--candidate-digest` start from a retained candidate; use both on frame and import, and present the **new** frame digest. The digest binds exact displayed files, modes, original/current snapshots, contract and message content. It does not prove that a model read them. Import returns an **unverified** cumulative patch and records zero checks. Only the normal measured verifier can export a verified patch.

## What the importer accepts

* A supported UTF-8 text change to an existing file, using ordinary `--- a/path`, `+++ b/path`, and one or more hunks. It does not implement all Git patch formats. No renamed, created, removed or mode-changed files; no paths outside the grant. Source CRLF and missing final newline are preserved as represented, not guessed.
* Optional matching `diff --git a/path b/path` and immediately following `index old..new [100644|100755]` are supported for existing files only. Both IDs must be equal-length lowercase SHA-1 blob prefixes (7–40 hex characters; `git diff --full-index` works). The old prefix must match current bytes and the new prefix must match the resulting bytes, even after numeric-header recovery. The optional Git mode must describe the unchanged owner-executable bit; all original permission bits remain unchanged. Zero IDs, 64-character SHA-256 Git IDs, repeated/stray metadata and all other mode/path operations remain unsupported. Prefix matching is format interoperability, not proof of repository-wide object uniqueness or a security/authority claim. Exact scoped snapshot bytes and SHA-256 receipts still govern. Indexed proposals additionally record the supplied and computed blob IDs and an index-line digest.
* An exact hunk at its declared coordinates is applied first, without rewriting. An intentional insertion or repeated old line is legal when its exact declared coordinates work.
* If that strict pass fails, **every** complete old hunk must be non-empty and exist exactly once in its current file. Overlaps, ambiguous boundaries, missing/already-applied content, stray records and out-of-scope files are rejected. The replacement and context bytes are never synthesized. Uncertain proposals cost a rejection, not a guessed edit.
* The import receipt includes raw, transport, normalized and canonical patch hashes, altered numeric headers, source modes and reproducible forward/inverse patch hashes. A missing last transport delimiter is recorded separately from missing source EOF newline. Text and record limits apply: at most 24,000 raw diff bytes and 32 hunks. The external frame allows at most 8 selected files, 32 KiB of source and 64 KiB of displayed prompt content.

Ordinary Git also offers `git apply --recount`; recounting itself is not new. The distinction here is the issued-view permission check, exact-current-source refusal rules and unchanged independent verification. Historical replay shows that malformed metadata can prevent a runnable proposal. Neither this feature nor a green finite test set guarantees a correct solution or higher model success rates.

## Larger projects: explicit sparse line windows (optional)

If the complete-file diff view exceeds its existing 32 KiB limit, a trusted caller
can request exact physical line windows with the existing static `frame` command.
These are the current file's one-based, inclusive physical rows. Choose them through
ordinary owner-approved source lookup, not through a later/reference implementation.

```sh
weak-harness frame --repo ./project --contract ./contract.json \
  --window pkg/a.py 40 66 --window pkg/b.py 81 99 > frame.json
```

Send the **messages from the returned frame** to a model, not the entire working
tree. A writable window receives a view ID and relative row labels. Choose a
complete visible block; the example IDs below are illustrative:

```json
{"action":"propose","edits":[{"view":"r:<issued-id>","first":2,"last":3,"new_lines":["    return value","    # second line"]}]}
```

Use the exact same ordered windows and the supplied frame/base/contract digests:

```sh
weak-harness propose --repo ./project --contract ./contract.json \
  --window pkg/a.py 40 66 --window pkg/b.py 81 99 \
  --frame-digest FRAME --base-digest BASE --contract-digest CONTRACT \
  --action ./proposal.json
```

To inspect a later retained candidate, give `--from-patch PATCH --candidate-digest
CANDIDATE` to both commands; obtain a fresh frame. Lookup results and omitted or
old views are not edit grants. Read-only windows are context, never writable IDs.
The selected complete row contents and their exact physical terminators are
recorded; the numbers and line-ending metadata themselves are not file content.
Only the existing range replacement action is accepted (not raw diffs or arbitrary
shell commands). Select at least one complete row. `new_lines` must be a
nonempty array of strings, one per replacement physical row: use `["first","second"]`
rather than `["first\nsecond"]`, because the escaped newline decodes to a
separator inside one string. No CR, LF or NUL within an entry, and no copied row
labels. An empty string (`""`) represents a blank row; an empty array (`[]`)
and zero-width insertion are not supported. Change row count only where the
original separators make that unambiguous.

On malformed view IDs, relative index fields or replacement array shape, the
sparse CLI may include an optional `edit_diagnostic` in its exit-3 unverified
report, with a fixed reason (`view_field`, `range_bounds`, or `range_rows`),
hint, and `applied: false`. The report's existing `reason` remains
`invalid range or rows`; this is format guidance, not edit authority.

To add a line next to an existing row, select just that row (`first=last`).
For example, if the view shows `2|    count = 1`, use
`"new_lines":["    count = 1","    total = count"]` to add the second line
**after** it. To add a comment **before** it instead, use
`"new_lines":["    # Starting value","    count = 1"]`. Copy the original
text including whitespace, but not `2|`. Omitting the original replaces it.
To remove rows without an empty array, select them together with an adjacent
retained row and keep that row's exact text in `new_lines`. This is possible only
when the existing view, owner-approved change, separators and EOF permit it.
Otherwise use another supported edit form; no additional edit authority is granted.

There are at most 16 non-overlapping windows, 8 KiB/200 rows per window,
32 KiB of displayed source and 64 KiB of rendered messages **per frame**.
The external caller must charge repeated/extra displays against its own cumulative
budget; the stateless CLI does not track disclosure history or provider tokens.
The action and canonical diagnostic patch/inverse are each bounded to 24,000 bytes.
For equal LF-row-count replacements in every changed file, the host may select a
smaller deterministic positional diff when the legacy output exceeds that limit.
Compact legacy output and exact historical canonical replay remain unchanged.
This is not optimal diff compression; genuinely large edits or other repetitive
source can still exceed the cap. The existing full-source, per-file, runner,
and strict `check` limits are unchanged.

The result is an **unverified diagnostic proposal**, including canonical forward
patch and inverse hash for the host. Canonical diff context can include nearby
owner-authorized source outside the selected window; do not send the returned
patch/inverse to the model as though that text were an issued view. Return current
approved windows and actual public checks instead. Only the ordinary separate
`check` path can make a behavioral verification claim. Original repository
files and modes remain untouched. The frame hash is a consistency binding, not a
signature or proof that a model actually read the view. Pending owner obligations
still need resolution/measurement; this optional diagnostic is not a shortcut.

### Optional literal advice for choosing sparse windows

For a larger file, an exact literal from the owner (for example a named setting) may
be enough to locate a few windows without first copying the search snippets:

    weak-harness find --repo "$REPO" --contract "$CONTRACT" --literal 'selected_setting' --windows
    # The trusted caller reviews the returned advisory windows.
    weak-harness frame --repo "$REPO" --contract "$CONTRACT" --window actual/path.py 83 87

The path and row numbers in the second command are **illustrative**, not inferred
authority. Use the actual selected advice. Verify that the new frame's candidate
and contract match advisory.snapshot and advisory.contract, and that each
selected window's file/hash and byte/row boundaries match. Recalculate advice if
source or contract changes; after a retained candidate use the existing pinned
--from-patch / --candidate-digest lookup and frame flow.

**find --windows** returns only metadata: inclusive physical source rows, half-open
byte offsets, exact source/file SHA-256, mode, owner-scope writable flag, and
matching-row counts. It does not show source text, issue range IDs, run code, or
authorize editing. Read-only windows are context only. Literal matches are not a
semantic diagnosis; repeated terms, unrenderable/overlong rows and truncated
context are explicitly reported. In deterministic path/row order, consider the first
six exact matching rows whose complete physical row (including its terminator, if
any) fits the 8 KiB per-window limit. Overlong matches still count but do not use a
shortlist slot. Use complete rows only (at most 8 KiB/200 lines per suggested window,
32 KiB total). The compact advisory JSON itself is charged to
the existing 4 KiB --remaining-bytes allowance. This is not a cumulative model
budget or token count. Normal text find and existing edit/check routes are
unchanged. For small lookups the metadata can cost more than text; use ordinary find when the actual snippet is more useful. The caller alone chooses which windows become actual views, and must
still observe owner decisions, frame restrictions and disclosure limits.
