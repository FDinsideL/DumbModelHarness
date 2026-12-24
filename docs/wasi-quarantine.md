# Offline patched-runtime quarantine assembly

**Native execution remains held.** This is a source-only reproducibility tool for one previously reviewed local assembly, not a runtime installer, upstream wheel, release approval, or a new supported platform. Do not run the old Wasmtime 51.0.0 native library, install the input wheel, move a quarantined artifact into use, set native test opt-ins, or fall back to host execution. The old public executable pin remains disabled. See [runtime hold](python-wasi.md).

The exact historical assembly replaces the native library inside the 51.0.0 Python distribution with the **full** 51.0.2 Linux x86-64 C API library. It keeps only 36 exact Python wrapper/typing members from that distribution; the vulnerable old native member is never extracted or loaded. It omits the original distribution metadata, keeps the identical Apache-2.0 WITH LLVM-exception LICENSE from both inputs, and reconstructs the original historical NOTICE and provenance metadata. No wrapper, binary, owner fixture, trace or raw verification receipt is shipped here.

## Required, independently obtained public inputs

The tool has no automatic downloads, package resolution or alternate digest. Supply the following exact regular files; do not install them. The old wheel is **data only**. The official `gh` executable is the one trusted verifier used by the tool, not a Wasmtime component.

| Input | Bytes | SHA-256 |
|---|---:|---|
| [Wasmtime-Py 51.0.0](https://pypi.org/project/wasmtime/51.0.0/#files), `wasmtime-51.0.0-py3-none-manylinux1_x86_64.whl` | 9533374 | `cb4a48bae3de3c0ca99a67e05debbe4bfe48bea7f25ac71ee42fb3fd681ef93c` |
| [Wasmtime 51.0.2](https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.2), `wasmtime-v51.0.2-x86_64-linux-c-api.tar.xz` | 16040652 | `f3ba9833ebf8de262d21e1fa0c3ad584911d4525719d17c4ad912edf3efdfd72` |
| [GitHub CLI 2.108.0](https://github.com/cli/cli/releases/tag/v2.108.0), Linux amd64 `bin/gh` | 41722016 | `2b97bfda7384af0f6015b4dbe90e5179e85d875e0f074d83b29a38c62ac11bba` |
| Exact public build-attestation bundle JSON | 17860 | `8621c945ffe696d859f0c90f81c4426363dbbce08d37653adbbe761eefe9c9c4` |
| Exact historical public Sigstore trusted-root JSONL | 39439 | `b751601b8a079b8cbacff365715fa4f4dd769f90aed105cf517debc3903fcd91` |

The `gh_2.108.0_linux_amd64.tar.gz` publisher archive is pinned at `09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e`; the selected verifier binary was compared against the publisher's asset digest and checksum. The verifier itself has not been independently cryptographically attested. Obtain the public Wasmtime build attestation for the exact C API archive SHA-256 from the publisher's [artifact attestations](https://github.com/bytecodealliance/wasmtime/attestations). The selected bundle uses sorted compact ASCII JSON plus one LF; the trust-root file is the exact historical `gh attestation trusted-root` output. These public trust materials may change or become unavailable. They are not mirrored here; a mismatch or unavailable exact input is a blocker, not permission to trust a different root, bundle, executable, or archive.

The builder verifies pinned bytes before parsing the archives or running the exact verified official tool. It runs `gh attestation verify` with the supplied offline bundle and trust root, fixed repository `bytecodealliance/wasmtime`, exact workflow certificate identity for `publish-artifacts.yml@refs/tags/v51.0.2`, issuer `https://token.actions.githubusercontent.com`, exact source and signer commit `64d947f7a7e9d4f7e57514242653738f63d19dce`, GitHub-hosted runners and SLSA v1 provenance. The prior acquisition review verified the signed certificate fields, including issuer, separately from the CLI's display. Successful process exit **and** the exact independently reviewed result bytes (`d6e9c00d77078cfb810762225b4789dbff43de0c7df1641fff2d1842ec76dd7d`) are required. This is cryptographic build-attestation verification for one official release asset; it is **not** a separately verified immutable release signature or a new security guarantee.

## Reconstruct without installing

The tool requires a trusted Linux x86-64 CPython host with procfs and sealed memfd support. It uses the pinned official offline verifier only, with private fresh configuration and no inherited credentials, and does not launch Wasmtime or any guest. Sealed objects bind the verifier and its validated inputs; this is not a defense against a hostile host or the same privileged user. Unknown hosts or unsupported primitives fail closed, and no wider-platform support is claimed. This new source-only tool's archive assembly has been reproduced in memory; its complete new command with the real verifier has not yet been independently exercised. That and integrated native requalification remain separate work.

Use an explicitly chosen, existing quarantine directory outside the project, owned by your effective user with mode `0700`. The output path must be absolute, without symlink or parent traversal. The tool rechecks that same directory and refuses an existing output. With the above exact input files already locally available:

```sh
python3 -IBS tools/build_wasi_quarantine.py \
  --wheel /path/to/wasmtime-51.0.0-py3-none-manylinux1_x86_64.whl \
  --c-api /path/to/wasmtime-v51.0.2-x86_64-linux-c-api.tar.xz \
  --gh /path/to/pinned/gh \
  --bundle /path/to/exact-public-attestation.json \
  --trusted-root /path/to/exact-historical-trusted-root.jsonl \
  --out /path/to/new-quarantine/wasmtime-wrapper-51.0.0_core-51.0.2-local-derived-x86_64-linux.zip
```

Expected derived ZIP: 30,447,519 bytes, SHA-256 `a8fa374350bd094b5d1d93ea63d232d23282d813401547f2a4c1559ff4c4ccb0`. The selected full library is 29,867,464 bytes, SHA-256 `96045a782800c9ac6e3cfcd1fc7892961e16adde90919922d99c7a6a2c0f6520`. The tool bounds archive reads, reads only exact selected regular entries as data, replaces no existing file, writes a single-link 0600 ZIP and rechecks the exact bytes on the retained created descriptor, its mode/owner and the output path identity. If custody cannot be confirmed, it refuses rather than accepting an equal-byte substituted file. The CPython WASI artifact remains separate and unchanged (`python-3.14.11-wasi_sdk-24.zip`, 14,414,668 bytes, SHA-256 `b14b2a33a64ab8b48cc21ab0fcc87d6164de8b60edb174d75a031ccea5112a81`). It is not assembled or installed here.

The ZIP's internal NOTICE deliberately retains the historical instruction **Do not load this archive** and its prequalification date-independent wording. Editing the NOTICE or provenance would produce a different asset and invalidate the exact identity. Later private first-party qualification on one separately pinned Linux x86-64 host passed an Engine-only ABI gate and bounded neutral CLI/function/package controls. Those observations were made on a different exact source inventory and host context, without real model calls; they do not promote this public checkout, attest arbitrary code security, establish portable native support or prove Luna Low uplift. Runtime enablement requires an independently reviewed integrated release candidate, exact host/profile admission, fresh identity and acceptance/fuel evidence, and a separate decision. **Successful assembly is still quarantine only.**
