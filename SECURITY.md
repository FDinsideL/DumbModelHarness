# Security policy

DumbModelHarness is experimental research software. Static proposals are not verified behavioral changes; no production isolation or universal safety is claimed.

## Native execution hold

The pinned Wasmtime 51.0.0 is affected by [GHSA-2w65-gj86-pqc2](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-2w65-gj86-pqc2). The native Python CLI, function and package execution profiles intentionally refuse startup. Do not use old runtime artifacts, bypass the hold, enable native test opt-ins, or fall back to running target source on the host. The container prototype is not a qualified general-purpose fallback. A patched runtime needs a separate, independently reviewed qualification.

## Reporting a vulnerability

Do not open a public issue with exploit details, private data, tokens, owner contracts or confidential source. Use GitHub's private vulnerability reporting (Security tab / Report a vulnerability) if the repository offers it. If it is unavailable, request a private reporting channel through a minimal non-sensitive issue without revealing vulnerability details. Please include affected version, impact, reproducible sanitized details, and relevant platform information in the private report. No response-time or security support guarantee is made at this experimental stage.
