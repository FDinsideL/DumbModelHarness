# Show the first differing bytes of a public text example

> **Native WASI security hold.** Native measured runs and repair frames are temporarily disabled. The observed text-witness workflow below describes the prior profile. Do not execute the old runtime or bypass the hold. Do not fall back to unsandboxed host execution. [Runtime hold and requalification](python-wasi.md).

A bounded prefix can hide the only important difference. With a measured frame, `check --repair-frame`, or an interactive run, explicitly designate an already-authorized public change example with `--public-text-case CASE_ID`. For an eligible exact UTF-8 stdout/stderr mismatch, look for `text_difference` on its measured row or model-visible witness. Offsets count bytes from zero; line numbers count from one. Whitespace is escaped, so a missing or extra space is visible. Byte offsets are not Unicode character or grapheme counts.

The option must not identify private grader inputs. Ordinary checks and cases not explicitly designated do not surface this extra data. No failing binary stream, capture-only old output, partial observation or semantic JSON comparison becomes a text oracle. This feature changes the display only: it never launches an additional case, changes comparison semantics, suggests a fix, or makes an otherwise failed patch acceptable.
