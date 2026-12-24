"""Offline, data-only reconstruction of one historical quarantined WASI ZIP.

Not an installed package, native admission, or updater. Never import the wheel,
extract target archives to disk, load Wasmtime, or execute a guest. The only
external command is the separately pinned official offline provenance verifier.
"""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

WHEEL = ("wasmtime-51.0.0-py3-none-manylinux1_x86_64.whl", 9533374,
         "cb4a48bae3de3c0ca99a67e05debbe4bfe48bea7f25ac71ee42fb3fd681ef93c")
CORE = ("wasmtime-v51.0.2-x86_64-linux-c-api.tar.xz", 16040652,
        "f3ba9833ebf8de262d21e1fa0c3ad584911d4525719d17c4ad912edf3efdfd72")
CPYTHON = ("python-3.14.11-wasi_sdk-24.zip", 14414668,
           "b14b2a33a64ab8b48cc21ab0fcc87d6164de8b60edb174d75a031ccea5112a81")
GH = ("gh v2.108.0 Linux amd64", 41722016,
      "2b97bfda7384af0f6015b4dbe90e5179e85d875e0f074d83b29a38c62ac11bba")
BUNDLE = ("official build attestation bundle", 17860,
          "8621c945ffe696d859f0c90f81c4426363dbbce08d37653adbbe761eefe9c9c4")
TRUST = ("historical public Sigstore trusted root", 39439,
         "b751601b8a079b8cbacff365715fa4f4dd769f90aed105cf517debc3903fcd91")
OUTPUT = ("wasmtime-wrapper-51.0.0_core-51.0.2-local-derived-x86_64-linux.zip", 30447519,
          "a8fa374350bd094b5d1d93ea63d232d23282d813401547f2a4c1559ff4c4ccb0")
CORE_COMMIT = "64d947f7a7e9d4f7e57514242653738f63d19dce"
CORE_SAN = "https://github.com/bytecodealliance/wasmtime/.github/workflows/publish-artifacts.yml@refs/tags/v51.0.2"
VERIFICATION = ("exact successful offline verifier result", 26101,
                "d6e9c00d77078cfb810762225b4789dbff43de0c7df1641fff2d1842ec76dd7d")
LIB = "wasmtime/linux-x86_64/_libwasmtime.so"
LIB_PIN = (LIB, 29867464, "96045a782800c9ac6e3cfcd1fc7892961e16adde90919922d99c7a6a2c0f6520")
LICENSE_PIN = ("LICENSE", 12243, "268872b9816f90fd8e85db5a28d33f8150ebb8dd016653fb39ef1f94f2686bc5")
WHEEL_LICENSE = "wasmtime-51.0.0.dist-info/licenses/LICENSE"
CORE_PREFIX = "wasmtime-v51.0.2-x86_64-linux-c-api/"
# An explicit source-only roster, not a general wheel extractor. Never select
# the old library, distribution metadata or any other binary entry.
WRAPPER = tuple("wasmtime/" + n for n in (
    "__init__.py", "_bindings.py", "_config.py", "_engine.py", "_error.py", "_exportable.py",
    "_extern.py", "_ffi.py", "_func.py", "_globals.py", "_instance.py", "_instance_pre.py",
    "_linker.py", "_managed.py", "_memory.py", "_module.py", "_sharedmemory.py", "_slab.py",
    "_store.py", "_table.py", "_tag.py", "_trap.py", "_types.py", "_value.py", "_wasi.py",
    "_wat2wasm.py", "component/__init__.py", "component/_component.py", "component/_enter.py",
    "component/_func.py", "component/_instance.py", "component/_linker.py", "component/_resource_type.py",
    "component/_resources.py", "component/_types.py", "py.typed"))
WRAPPER_BYTES = 546411
WRAPPER_MANIFEST = "5373c3bfeb2cf3e11761309aebe3cf63224683c9894b8252150a4e70f9aaa432"
# Historical assembly metadata is reproduced verbatim so that its ZIP identity
# is not silently changed. This is still a quarantine artifact, not admission.
NOTICE = b"""LOCAL DERIVED RUNTIME - QUARANTINED, NOT A PUBLISHER WHEEL OR INSTALLED PACKAGE
Wasmtime Python wrapper source 51.0.0 (Bytecode Alliance / Wasmtime Project Developers) is
retained byte-for-byte from the official Python distribution. The native library is retained
byte-for-byte from the separate official Wasmtime 51.0.2 full Linux x86-64 C API release.
Local assembly replaces the wheel's 51.0.0 native library with that official 51.0.2 library
and omits PyPI distribution metadata; it neither asserts a new Wasmtime-Py release nor alters
the upstream Python sources or native library. Both original publisher archives are retained.
The identical upstream LICENSE file accompanies this private derived archive; upstream
licensing is Apache-2.0 WITH LLVM-exception. No separate NOTICE file was present in these
two publisher archives. This local notice records the packaging change only.
SLSA build provenance for the exact native release asset passed cryptographic verification.
The separate immutable release-attestation signature remains unverified; native ABI probes,
guest/runtime qualification and independent review are pending. Do not load this archive.
"""


class Refused(ValueError):
    pass


def require(ok, why):
    if not ok:
        raise Refused(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def exact(raw, pin):
    require(len(raw) == pin[1] and sha(raw) == pin[2], "pinned bytes mismatch: " + pin[0])
    return raw


def host_check():
    require(sys.platform == "linux" and platform.machine() == "x86_64"
            and sys.implementation.name == "cpython" and sys.version_info >= (3, 11)
            and hasattr(os, "memfd_create") and hasattr(os, "MFD_ALLOW_SEALING")
            and Path("/proc/self/fd").is_dir(),
            "offline verifier assembly requires Linux x86-64 CPython with memfd and procfs; native execution remains held")


def file_identity(s):
    return (s.st_dev, s.st_ino, s.st_uid, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def read_pinned(path, pin):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == pin[1],
                "pinned regular input missing or wrong size: " + pin[0])
        raw = f.read(pin[1] + 1)
        require(file_identity(before) == file_identity(os.fstat(fd)) == file_identity(Path(path).lstat()),
                "pinned input changed during read: " + pin[0])
    return exact(raw, pin)


@contextmanager
def sealed_fd(raw, executable=False):
    # Bind the exact verified input bytes to the object used by the subprocess.
    # On a host disallowing executable memfds the verifier fails closed.
    import fcntl
    fd = os.memfd_create("wasi-quarantine-input", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(fd), "wb") as stream:
            stream.write(raw)
        os.fchmod(fd, 0o500 if executable else 0o400)
        os.lseek(fd, 0, os.SEEK_SET)
        # Linux x86-64 UAPI constants (linux/fcntl.h); some CPython builds do
        # not export these names. Always require all four kernel seals and
        # read them back. No unsealed or path-based execution fallback.
        add_seals, get_seals, seals = 1033, 1034, 0x000f
        fcntl.fcntl(fd, add_seals, seals)
        require(fcntl.fcntl(fd, get_seals) & seals == seals, "unsealed verifier input")
        yield fd
    finally:
        os.close(fd)


def verifier_args(core_fd, bundle_fd, trust_fd):
    def path(fd):
        return f"/proc/self/fd/{fd}"
    return ["gh", "attestation", "verify", path(core_fd), "--bundle", path(bundle_fd),
            "--custom-trusted-root", path(trust_fd), "--repo", "bytecodealliance/wasmtime",
            "--cert-identity", CORE_SAN, "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
            "--source-ref", "refs/tags/v51.0.2", "--source-digest", CORE_COMMIT,
            "--signer-digest", CORE_COMMIT, "--deny-self-hosted-runners",
            "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json"]


def verify_attestation(core, gh, bundle, trust):
    # This is a fresh cryptographic verification by the exact prior reviewed
    # official verifier, not a caller-supplied success JSON or an asserted hash.
    # Its own executable is pinned to publisher checksums, not independently
    # cryptographically attested. Offline flags plus a fresh config/no credentials.
    for raw, pin in ((core, CORE), (gh, GH), (bundle, BUNDLE), (trust, TRUST)):
        exact(raw, pin)
    with ExitStack() as stack:
        fds = [stack.enter_context(sealed_fd(raw, executable=(i == 0)))
               for i, raw in enumerate((gh, core, bundle, trust))]
        home = stack.enter_context(tempfile.TemporaryDirectory(prefix="wasi-quarantine-verifier-"))
        env = {"HOME": home, "GH_CONFIG_DIR": home, "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1"}
        run = subprocess.run(verifier_args(*fds[1:]), executable=f"/proc/self/fd/{fds[0]}",
                             pass_fds=tuple(fds), cwd="/", env=env, stdin=subprocess.DEVNULL,
                             capture_output=True, timeout=45, check=False)
        require(run.returncode == 0 and run.stderr == b"", "official offline provenance verification failed")
        exact(run.stdout, VERIFICATION)
    # The exact result pin binds the prior reviewed verified statement and
    # certificate fields, including the signed issuer independently checked in
    # the historical evidence (the CLI display alone was not sufficient).


def safe_member(name):
    p = PurePosixPath(name)
    return bool(p.parts and not p.is_absolute() and ".." not in p.parts and p.as_posix() == name
                and "\\" not in name and not any(ord(c) < 32 for c in name))


def wheel_members(raw, allowed, max_total):
    result = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        require(len(infos) <= 256 and len({x.filename for x in infos}) == len(infos), "ambiguous wheel roster")
        for name in allowed:
            require(safe_member(name), "invalid requested wheel member")
            x = z.getinfo(name)
            require(stat.S_ISREG(x.external_attr >> 16) and 0 <= x.file_size <= max_total
                    and not x.flag_bits & 1 and sum(map(len, result.values())) + x.file_size <= max_total,
                    "selected wheel member invalid or too large")
            with z.open(x) as stream:
                content = stream.read(x.file_size + 1)
            require(len(content) == x.file_size, "selected wheel member size mismatch")
            result[name] = content
    return result


def tar_members(raw, selected, max_total=110 << 20):
    # No extract()/extractall(), no path-based disk writes; streaming reads of
    # exact regular members only. The min C API library is never selected.
    result = {}; seen = set(); total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|xz") as t:
        for m in t:
            require(safe_member(m.name) and m.name not in seen and len(seen) < 256
                    and (m.isfile() or m.isdir()) and 0 <= m.size <= max_total,
                    "invalid C API archive member")
            seen.add(m.name); total += m.size
            require(total <= max_total, "C API archive expansion limit")
            if m.name in selected:
                require(m.isfile() and m.size == selected[m.name][1], "selected C API member size/type mismatch")
                with t.extractfile(m) as stream:
                    result[m.name] = exact(stream.read(m.size + 1), selected[m.name])
    require(set(result) == set(selected), "missing selected C API member")
    return result


def member_record(name, raw):
    return {"path": name, "bytes": len(raw), "sha256": sha(raw), "mode": "0o644"}


def provenance(wrapper, native, license_bytes):
    rows = []
    for name, raw in sorted({**wrapper, LIB: native}.items()):
        row = member_record(name, raw)
        if name == LIB:
            source = {"origin": "official Wasmtime full v51.0.2 x86_64-linux C API archive, lib/libwasmtime.so unchanged",
                      "official_c_api_asset_sha256": CORE[2], "verified_build_provenance_result_sha256": VERIFICATION[2]}
        else:
            source = {"origin": "official 51.0.0 wheel unchanged",
                      "official_git_blob_sha1": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
        rows.append({**row, "source": source})
    tree = sha(canonical([{k: v for k, v in r.items() if k != "source"} for r in rows]) + b"\n")
    value = {"schema": "local-derived-wasmtime-runtime-provenance-v1",
             "classification": "private quarantined local assembly; not official PyPI wheel; no installation or qualification",
             "deterministic_zip": {"comments_and_extra_empty": True, "compression": "ZIP_STORED", "dirs_omitted": True,
                                   "mode": "regular 0100644 all members", "order": "lexicographic UTF-8 member paths",
                                   "timestamp": [1980, 1, 1, 0, 0, 0], "unix_creator": 3, "zip64_disabled": True},
             "included_legal_materials": [member_record("LICENSE", license_bytes), member_record("NOTICE.local.txt", NOTICE)],
             "internal_manifest_limit": "This internal manifest deliberately excludes its own hash and archive hash; external exact archive receipt binds both.",
             "loader_members": rows, "loader_tree_sha256": tree,
             "native": {"archive_bytes": CORE[1], "archive_name": CORE[0], "archive_sha256": CORE[2], "commit": CORE_COMMIT,
                        "full_library_bytes": LIB_PIN[1], "full_library_sha256": LIB_PIN[2],
                        "immutable_release_attestation_signature_verified": False, "installed_loader_member": LIB,
                        "original_member": "lib/libwasmtime.so", "publisher": "bytecodealliance/wasmtime", "tag": "v51.0.2",
                        "verified_build_provenance_result_sha256": VERIFICATION[2]},
             "no_native_load_no_guest_no_promotion": True,
             "source_static_preflight_sha256": "9cb23ff37b7f65e1e7eca0f7a395d740e5554ecbf0ce86d0cce50af846e8007e",
             "unchanged_separate_cpython": {"archive_name": CPYTHON[0], "bytes": CPYTHON[1], "not_included": True, "sha256": CPYTHON[2]},
             "wrapper": {"archive_bytes": WHEEL[1], "archive_name": WHEEL[0], "archive_sha256": WHEEL[2],
                         "commit": "8202959f035a131d208b81ef1809e7c6347eee3c", "publisher": "bytecodealliance/wasmtime-py",
                         "tag": "51.0.0", "verified_36_source_receipt_sha256": "38234da02c6fb7134117db1f9d3691ad88f11db5c4027d819d97bdbd3ad469b1"}}
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2) + "\n").encode("ascii")


def stored_zip(contents):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as z:
        for name, raw in sorted(contents.items()):
            require(safe_member(name), "invalid output member")
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED; info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(info, raw)
    return out.getvalue()


def assemble(wheel, core):
    # Purely static; this internal operation alone does not authenticate an
    # attestation or authorize writing a runtime artifact.
    exact(wheel, WHEEL); exact(core, CORE)
    wrapper = wheel_members(wheel, (*WRAPPER, WHEEL_LICENSE), WRAPPER_BYTES + LICENSE_PIN[1])
    license_bytes = exact(wrapper.pop(WHEEL_LICENSE), LICENSE_PIN)
    manifest = {name: {"bytes": len(data), "sha256": sha(data)} for name, data in wrapper.items()}
    require(len(manifest) == 36 and sum(map(len, wrapper.values())) == WRAPPER_BYTES
            and sha(canonical(manifest)) == WRAPPER_MANIFEST, "wrapper source manifest mismatch")
    native = tar_members(core, {CORE_PREFIX + "lib/libwasmtime.so": LIB_PIN, CORE_PREFIX + "LICENSE": LICENSE_PIN})
    require(native[CORE_PREFIX + "LICENSE"] == license_bytes, "publisher licenses differ")
    library = native[CORE_PREFIX + "lib/libwasmtime.so"]
    prov = provenance(wrapper, library, license_bytes)
    exact(prov, ("historical provenance metadata", 15447, "843aa3d9fa549495dfdb1537279289c3bbde45ce9cc9b49a71fbbae9948b83b0"))
    exact(NOTICE, ("historical notice", 1162, "fceefe3c8a551e4b96e72dcd52886d5d82646288b8ca201da89651f9a1cbf816"))
    contents = {**wrapper, LIB: library, "LICENSE": license_bytes, "NOTICE.local.txt": NOTICE, "PROVENANCE.json": prov}
    require(len(contents) == 40, "derived archive member roster changed")
    return exact(stored_zip(contents), OUTPUT)


def require_private_parent(path, fd):
    parent = path.parent
    opened = os.fstat(fd)
    current = parent.lstat()
    require(path.is_absolute() and parent.resolve(strict=True) == parent
            and stat.S_ISDIR(opened.st_mode) and stat.S_IMODE(opened.st_mode) == 0o700
            and opened.st_uid == os.geteuid() and opened.st_nlink > 0
            and (opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid)
                == (current.st_dev, current.st_ino, current.st_mode, current.st_uid),
            "explicit existing owner-private mode-0700 output directory required")


@contextmanager
def private_output_parent(path):
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
            "absolute output path with no symlink or parent traversal required")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require_private_parent(path, fd)
        yield fd
    finally:
        os.close(fd)


def write_new(path, raw, *, parent_fd=None):
    exact(raw, OUTPUT)
    with ExitStack() as stack:
        parent = parent_fd if parent_fd is not None else stack.enter_context(private_output_parent(path))
        require_private_parent(path, parent)
        fd = os.open(path.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        created = None
        try:
            created = os.fstat(fd)
            require(stat.S_ISREG(created.st_mode) and created.st_uid == os.geteuid()
                    and created.st_nlink == 1, "unexpected created output identity")
            os.fchmod(fd, 0o600)
            with os.fdopen(os.dup(fd), "wb") as f:
                f.write(raw); f.flush()
            os.fsync(fd)
            before = os.fstat(fd)
            require((before.st_dev, before.st_ino) == (created.st_dev, created.st_ino)
                    and stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
                    and before.st_uid == os.geteuid() and before.st_nlink == 1
                    and before.st_size == OUTPUT[1], "created output identity or mode changed")
            # Read the retained created inode, never a reopened output pathname.
            with os.fdopen(os.dup(fd), "rb") as f:
                f.seek(0)
                require(f.read(OUTPUT[1] + 1) == raw, "created output bytes mismatch")
            require_private_parent(path, parent)
            current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            require(file_identity(before) == file_identity(os.fstat(fd)) == file_identity(current),
                    "created output changed or path replaced")
        except BaseException:
            # The verified owner-private directory excludes other UIDs. As with
            # the rest of this trusted-host tool, hostile same-UID races are out
            # of scope. Never deliberately unlink a different inode.
            try:
                current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                if created is not None and (created.st_dev, created.st_ino) == (current.st_dev, current.st_ino):
                    os.unlink(path.name, dir_fd=parent)
            except OSError:
                pass
            raise
        finally:
            os.close(fd)


def build(args):
    host_check()
    out = Path(args.out)
    require(out.name == OUTPUT[0], "choose a new exact output filename; no overwrite")
    with private_output_parent(out) as parent:
        try:
            os.stat(out.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused("choose a new exact output filename; no overwrite")
        wheel = read_pinned(args.wheel, WHEEL); core = read_pinned(args.c_api, CORE)
        gh = read_pinned(args.gh, GH); bundle = read_pinned(args.bundle, BUNDLE); trust = read_pinned(args.trusted_root, TRUST)
        verify_attestation(core, gh, bundle, trust)
        write_new(out, assemble(wheel, core), parent_fd=parent)
    return {"status": "quarantine_assembled", "sha256": OUTPUT[2], "bytes": OUTPUT[1],
            "native_execution_available": False, "native_execution_performed": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("wheel", "c-api", "gh", "bundle", "trusted-root", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(build(args), sort_keys=True))
    except (OSError, ValueError, RuntimeError, KeyError, ImportError, zipfile.BadZipFile, tarfile.TarError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        print("Quarantine not assembled; native execution remains held: " + detail, file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
