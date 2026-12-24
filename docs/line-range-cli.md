# Replacing displayed lines (opt-in, native CLI)

> **Native WASI security hold.** Native measured runs and repair frames are temporarily disabled. Static numbered framing/proposals remain available; the measured workflow below is historical. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

Use `frame --line-ranges` and `propose --line-ranges` with the same repository, owner contract, disclosure flags, and frame digests. Eligible shown writable spans have a source label with the path, byte interval, `span=…` and `view=r:…`, immediately followed by `[r:… relative lines; N| is display only]` and numbered rows. The adjacent path is not repeated; both IDs and row contents are unchanged. The first number is **1 in that view**, not necessarily the first line in the file. The unchanged ordinary anchored edit is still available. Read-only text, read/search results, and unshown spans are not line edit grants.

For example, if the host-issued view shows row 4 you want to replace, the JSON action is:
```json
{"action":"propose","edits":[{"view":"r:<copy ID from the view>","first":4,"last":4,"new_lines":["    return item.strip()"]}]}
```
Supply line contents without numbers or separators; indexes are inclusive. Replace at least one existing row with at least one row. Pure insertion/deletion, mixed anchor/range actions and edits that require guessing newline conventions are not supported by this action; use a suitable explicit anchor or an independent unified diff. No fuzzy application, and no writing the checkout.

`frame --all --line-ranges` only for files within ordinary disclosure limits. On a measured failure, `check --patch prior.diff --repair-frame --line-ranges` can issue fresh views. Use those rather than the original IDs: `propose --from-patch prior.diff --candidate-digest CANDIDATE --base-digest BASE --contract-digest CONTRACT --line-ranges --action action.json`, repeating the frame's `--all` or requested `--read` flags. Its `diagnostic_patch` is cumulative against the original; it has not run. Only a separate qualified `check` can verify behavior for the declared cases. With a local adapter, `run --line-ranges` opts in to the same optional action. Legacy-span and portable formats stay unchanged.

The stateless caller chooses disclosure options, the host rederives the matching view from the exact tree and policy, and overlay IDs become stale if the tree or contract changes. IDs are not access tokens or proof that a person/model previously read a message.

With the option on, a fully disclosed file uses the existing smaller source windows instead of coalescing into one possibly oversized span. A single action cannot cross the displayed windows, including an exact anchor; omit the option if a whole-file coalesced anchor is preferable. Individual windows without a complete supported line view (over 8 KiB or 200 rows, for example) only offer ordinary anchors. No partial bytes are silently described as the full project.
