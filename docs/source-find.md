# Looking up the current source

`weak-harness find --repo . --contract task.json --literal 'parse_int('` returns exact matching source lines and nearby lines from **only** the files the trusted contract permits reading. `--path` narrows the lookup. It does not run, edit or add source to the writable scope. Standard output says `unverified`; success means only the lookup completed.

During repair, pass `--from-patch candidate.diff --base-digest BASE --contract-digest CONTRACT --candidate-digest CURRENT` together. The command applies the diff in memory, rejects stale bindings, and prints the hash of the exact view searched. To pin an original-only lookup pass the base and contract digests without a patch. The normal source/contract drift check remains in force.

`context` has at most six selected match lines with a bounded neighborhood, subject to `--remaining-bytes` (default 4096). Charge the returned `display_bytes` (the UTF-8 text *including* its labels) and the action each time, even for repeats. Transport envelopes cost additional bytes: one-shot CLI does not maintain a session budget. Colocated text is evidence, not proof of causation or a generated fix. If the necessary condition is out of view or the line does not fit, use an authorized read; do not invent it.

Both `find` and `find --windows` search only whole, valid UTF-8 files. In an all-scope search, an invalid file is skipped even if its prefix contains matches. The text report shows the number skipped; window advice includes `skipped_invalid_utf8_files` when nonzero. Match counts cover only the files searched. Selecting an invalid file with `--path` refuses the lookup instead. A valid UTF-8 file containing NUL still contributes literal matches, but cannot supply an advisory window.
