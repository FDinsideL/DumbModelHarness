# v0.2: exact structured edits

Use this when the owner or an authoritative project specification already says **which settings may change and what their values may contain**. For instance, permitting a Boolean schema declaration need not permit an invented editor tooltip. Do not have the model generate its own policy. An unclear choice is a question for the owner; omit an optional field rather than guessing permission. The runner does not infer permissions or conduct that conversation. This revision trades some setup for a much smaller editing surface. If the entire transformation is already determined and repeats, a deterministic transform may be cheaper than asking a model.

```sh
# From the project root. Standard library; no API key, model or repository program.
python3 -B examples/structured-settings/demo.py
```

The demo exercises the real portable CLI. It obtains a frame, checks a legitimate value, independently inspects the resulting patch, and asserts that a second proposal with an unapproved description is refused. It uses supplied data only and never modifies the source.

## Owner contract and model action

An opt-in portable bundle uses `schema: 2`, the same `contract` and `files` as v1, and an additional `policy`:

```json
{"version":1,"files":{"settings.json":"json"},"shapes":{"flag":{"object":{"type":{"const":"boolean"}}}},"rules":[{"file":"settings.json","path":["features","export"],"op":"add","shape":"flag"}]}
```

- Paths are **lists of literal object keys**. No glob, pointer unescaping, array indices, new files or delete operations. An existing parent mapping is required. `add` inserts an absent member, including an exactly shaped object. `replace` changes an existing scalar to a permitted scalar; it cannot replace an object or array. Duplicate/overlapping paths, missing and no-op edits are refused. All rules must be satisfied in one atomic in-memory proposal. Use the smallest independently testable batch.
- Shapes are `"boolean"`, `"string"`, `"integer"`, `"null"`, `{"const":<one scalar>}`, or `{"object":{<field>:<shape>}}`. All listed object fields are required and all unlisted fields are forbidden, recursively. Booleans are not integers. To allow an approved tooltip, list it explicitly, preferably as exact text. Allowing any `"string"` makes no claim about the accuracy of that prose.
- Limits: 32 structured files; 128 rules total; 64 named shapes; paths up to 24 nonempty keys; 8 levels below the root shape; 32 fields per closed object. Files are bounded to 256 KiB; supported document root is an object. A feature that cannot be represented is refused, not approximated. No network, external refs, schema evaluation, project code or third-party package is needed by the core.
- JSON edits preserve the original bytes outside the selected field additions/value replacements. New sibling members have deterministic formatting/ordering. TOML supports simple bare keys, ordinary explicit `[table]` or `[a.b]` sections, and single-line scalar assignments. Comments/line endings remain. TOML arrays, inline tables, dates, quoted or dotted assignment keys, array tables and multiline values are intentionally unsupported. TOML edits must be representable scalars (not `null` or objects); unsupported input is refused, never normalized into a different document. Python 3.11+.
- Use `portable frame` to obtain the three identifiers: `base`, `contract`, `policy_digest`. The owner/controller retains the policy and source. The model sees compact groups of authorized IDs, plus current typed values in `old_by_id` when replacing. For a numeric target whose source spelling differs from that displayed encoding, `old_number_text_by_id` gives the exact spelling; unlisted numbers match the displayed encoding. This is source data, not an expected output or extra edit authority. It returns only:
  ```json
  {"action":"propose","edits":[{"id":"r1","value":{"type":"boolean"}}]}
  ```
  Call `portable propose` with the initial owner bundle, that action and the three identifiers as `base_digest`, `contract_digest`, `policy_digest`. `portable inspect` takes the same initial bundle and IDs plus `patch`. Neither tool writes source. Use a trusted channel for the owner bundle: hashes identify revisions, not who approved them. A caller may deliberately use the older mode; a v1 request carrying a v2 policy is refused rather than downgraded silently.
- Both successful operations return status **unverified**, `observed_checks: 0`, and a separate `policy_receipt.status: within_policy`. The policy checks structure and authority, not application behavior, quality of prose, or tests. Inspect applies the supplied patch in memory, extracts each requested value, independently renders those changes into the original, and requires an exact candidate-byte match. A correct third-party patch using different whitespace or placement may therefore fail. Use v1 inspect for unbound diagnostics, **not** to bypass an owner's v2 requirement.
- The receipt binds source, candidate, task, policy, exact changed paths, canonical forward diff, and a reverse-diff hash. The reverse patch is replayed **in memory** and must restore the original snapshot. Set `include_rollback:true` on propose or inspect to also receive the reverse diff. There is no automatic apply/rollback to a checkout. A rejected request exits nonzero with no candidate patch; it is not a successful behavioral test.

The optional v2 policy is currently a **portable frame/propose/inspect** protocol. It is not enforced by the legacy span-based live model loop, which does not accept this bundle. General code changes still use the v1 behavior contract; no change to its authorization. Native live sandbox qualification, earlier-than-frontier model uplift, and general cross-platform execution remain separate and unproven.

## Evidence and cost

Measure real input/output token counts and latency under matching task and model conditions. UTF-8 byte counts can describe frame size but are not model token usage or evidence of capability uplift. The bundled static demo checks policy and reversibility, not behavioral correctness.
