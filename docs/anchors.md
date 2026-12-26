# A small edit without copying the whole span

> **Native WASI security hold.** Native measured runs and repair frames are temporarily disabled. Static anchor framing and proposals remain available; measured examples are historical, not current verification. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

For v0.5 live source frames, replace exactly the bytes that need changing:

```json
{"action":"propose","edits":[{"span":"v0:s1","old":"rate = 2","new":"rate = 3"}]}
```

Do not copy the rest of the span, its header, or the newline after the change. The host retains the surrounding bytes and file mode. A string may include multiple lines when needed; quote or escape those characters as JSON. Nothing trims whitespace, normalizes Unicode, guesses a line ending, or appends a newline.

* Use one of the current, displayed **editable** spans. Anchor text must be nonempty and have exactly one byte-exact occurrence in that span (including overlapping occurrences). Add just enough real context to distinguish matches; never use an occurrence number. Other spans do not participate in the search.
* Up to 16 non-overlapping edits can name the same or different spans. They refer to the **same current revision**; one edit cannot target text inserted by another. Any failed edit rejects the whole proposal. Keep the base and contract digests from your frame; repair also requires its prior candidate digest. A stale frame needs refreshing.
* A non-EOF span's terminal LF, CRLF, or CR is visible but is **not editable**, and a cut cannot split a CRLF. Inside a span, a deliberate join or split is allowed; at EOF, a selected final newline can be removed, or a final newline explicitly added. If a desired change genuinely crosses a span seam, this interface cannot express it as a single match. It does not guess or widen your scope. The ordinary patch review path is separate.
* This proposal creates a candidate, not a test pass. Inspect the patch, then use the qualified checker for behavior. No source file is changed. The old live full-span protocol requires explicit `--legacy-spans`; portable schemas 1 and 2 keep their existing protocols.

A reproducible synthetic size check (`tests/test_anchors.py`) changes the last scalar in an 830-byte ASCII span. Compact JSON responses take 964 bytes for whole-span replacement, 87 for an anchored change, and 53 for plain unscoped old/new. The single-line equivalent reverses part of the tradeoff: 77 bytes for whole-span vs. 87 for anchored. These are **response bytes**, not provider tokens, wall time, or model success rates.


## Complete native file (v0.7)

In the native anchored protocol, `frame --all` can issue a single `v0:r1` edit region for one fully visible, writable file. The ordinary disclosure caps (16 original spans, 16,384 bytes) still apply. The host never joins different paths or grants, a gap, or a hidden/read-only range. Partial display, legacy whole-span editing and the portable v1/v2 bundle formats retain their previous addressing. Always use the ID(s) returned by the current frame, not IDs inferred from text. In a failed-candidate repair, obtain the region from the fresh frame and supply the prior candidate digest. All other authorization checks, exact unambiguous matching, non-overlap, CRLF integrity, snapshot binding and external validators still apply.

A successful `propose` only returns a diagnostic diff. A refused anchored edit can carry an `edit_diagnostic` with the offending edit number and exact-match information from its authorized current region. Nothing is automatically rewritten or submitted. A static proposal frame specifies only the proposal wire it actually handles; the interactive model loop can still surface bounded reads and declines. A perfect exact match says nothing about whether the algorithm is correct.

## Partial proposal frames: controller metadata

Native proposal-only frames (including measured initial and failed-candidate
repair frames) put only issued source spans in `messages`. When additional text
spans exist, the frame also returns `unissued_spans`, a controller-only mapping
from current span ID to `path`, UTF-8 byte `start`/`stop`, `path_editable`, and
`eof`. This describes available windows, not source text or authority to edit
them. Send only `messages` to the proposing model; do not append the catalog.
Clients previously parsing hidden span labels from proposal messages should
use this field instead. The field is absent when all spans are issued.

The controller may reissue the frame with up to the existing two extra
`--read ID` selections, keeping the same base/contract (and retained candidate
for repair), and must repeat the resulting view when proposing.
`reads_for_proposal` still lists already-issued extra selections for measured
frames, not the unissued catalog. Existing read budgets, scope and all
snapshot/repair bindings apply; path-level editability does not override any
owner byte-region restriction. Interactive read-enabled runs and portable
read-enabled frames keep their existing catalogs in the model messages.

For an ordinary initial proposal without explicit reads or `--all`, a first
read-only view may be retained with the one or two complete writable views
identified by required change cases. This applies only when those direct case
entry paths exactly match the owner's editable paths, every target is already
a complete captured span, and any byte-region grants cover full-file
replacement. A missing or partial target (or a frame that would exceed the
existing cap) keeps the prior default selection; there is no partial automatic
selection. The selected frame and proposal are identical to repeating the
corresponding existing explicit reads. No case grants edit permission, no test
runs, and the additional displayed bytes count normally.

If the first view is already writable, the same initial proposal may complete
exactly two authorized full targets when the required change entry paths match
both. It also includes a distinct read-only entry path named by a required
preservation case, if there is exactly one such path and it is a complete
captured span. If there is none, only the two targets are considered. Optional
cases do not select extra context. Both targets and any required guide must fit
the existing two extra reads and exact frame cap together; an ambiguous,
unsupported, missing or partial target or guide retains the exact prior default.
Declared byte-region grants must authorize full-file replacement of both
targets. Explicit reads, other default selections, case-free selection and
observed/repair/live behavior stay unchanged.

The unchanged 65,536-byte frame cap counts model message content, **not** the
entire controller JSON. In a neutral 600-span control with 1,600 source bytes
issued, the model message content was 5,545 UTF-8 bytes; the complete CLI
controller response was 140,437 bytes, including 599 unissued span records.
The controller response can therefore be considerably larger than the model
frame. Never forward that JSON verbatim to a model. These measurements are
byte counts for separating disclosure metadata, not provider-token savings,
whole-transport compression, inference cost, or task-success evidence.

For a fully visible single-file anchored `--all` proposal (without numbered ranges), a proper nonempty LF-line-aligned owner replace interval may show its current UTF-8 bytes and local lines explicitly in the source header. The surrounding source remains readable context, not edit authority; an exact old anchor may quote unchanged context. Repair labels use the already validated current owner interval. This is presentation only: identifiers, anchor matching, owner-region enforcement and legacy modes are unchanged. It is not evidence of improved model success.

## Reissue already-paid unchanged source (opt-in, metered run)

For the live metered model loop only, a controller may opt in using
`engine.run(..., retain_read_windows=True)` or `run --retain-read-windows`
when the execution profile is qualified. The native execution hold above
still applies; this flag does not enable a held runtime or a fallback.
Default runs and stateless frame/propose/repair addressing are unchanged.

After an admitted, known-failed candidate advances the current revision,
reissue only a nondefault window already actually displayed and paid for
by the existing read quota. Its current path, absolute bytes, exact contents,
mode, editable flag, EOF and owner-region mapping must match; use the fresh
current IDs. Changed/shifted windows, hidden metadata, search hits, the
ordinary first-window display and prior discarded proposals do not create
a carry grant. Actual scope and fresh final verification remain unchanged.

An unchanged reissue does not open a new source window or charge a second
read for it. All newly opened windows retain the ordinary read charges,
and all current frame bytes (including reissued bytes) count toward the
normal input/token budget. If the new reissue would exceed the existing
frame byte cap, retain the exact legacy disclosure for that call before
any tokenizer or model request; no retry after an uncertain request.
There is no measured model-success, inference-cost or provider-token
improvement claim from a scripted host test.
