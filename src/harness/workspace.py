"""Read-only capture, immutable candidate edits, and strict patch replay (Linux).

No API in this module writes to the original, applies a patch to disk, runs git,
or starts project code. An allowlist is an explicit permission to read its
contents; path screening alone cannot identify secrets inside an ordinary file.
"""
from __future__ import annotations

import difflib
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import unicodedata
from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, Mapping


class WorkspaceError(ValueError):
    pass


class ScopeDenied(WorkspaceError):
    pass


class SourceChanged(WorkspaceError):
    pass


class IsolationUnavailable(RuntimeError):
    pass


MAX_FILES = 96
MAX_FILE = 256 * 1024
MAX_TOTAL = 4 * 1024 * 1024
MAX_DIFF = 2 * 1024 * 1024
MAX_TEXT_LINES = 10000
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    f"{prefix}{n}" for prefix in ("COM", "LPT") for n in "123456789¹²³"
}
_PRIVATE = frozenset({"node_modules", "__pycache__", "venv", "credentials",
                     "credentials.json", "secrets", "secrets.json", "id_rsa",
                     "id_ed25519", "id_dsa", "id_ecdsa", "kubeconfig"})
_PRIVATE_SUFFIX = (".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx")
def _dir_flags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@dataclass(frozen=True, slots=True)
class CaptureCapability:
    available: bool
    reason: str
    backend: str = "linux-fd-snapshot"


def capture_capability() -> CaptureCapability:
    """Whether this host has the primitives for our no-links capture, not a sandbox."""
    if not sys.platform.startswith("linux"):
        return CaptureCapability(False, "secure live capture presently requires Linux; in-memory operations are portable")
    if not all(hasattr(os, k) for k in ("O_PATH","O_NOFOLLOW","O_DIRECTORY","O_CLOEXEC")) or (
            os.open not in getattr(os,"supports_dir_fd",())):
        return CaptureCapability(False, "required no-follow descriptor APIs unavailable")
    try:
        fd = os.open("/", _dir_flags())
        try:
            _mount_id(fd)
            os.stat(f"/proc/self/fd/{fd}")
        finally:
            os.close(fd)
    except (OSError, WorkspaceError, ValueError):
        return CaptureCapability(False, "required procfs descriptor and mount identity inaccessible")
    return CaptureCapability(True, "descriptor and mount identity available; capture validates each requested path")
_HUNK = re.compile(r"@@ -(\d{1,8})(?:,(\d{1,8}))? \+(\d{1,8})(?:,(\d{1,8}))? @@\n\Z")
_NO_NL = "\\ No newline at end of file\n"


def _name(name: str) -> str:
    if type(name) is not str or len(name) > 512:
        raise ScopeDenied("invalid relative path")
    parts = name.split("/")
    def safe(p):
        # Preserve exact Unicode spelling. Reject ambiguous separators, controls,
        # leading dots, trailing dots, NT device names, and secret file patterns.
        return (p and len(p.encode("utf-8", errors="replace"))<=128 and
                (p[0] in "_-" or unicodedata.category(p[0])[0] in "LN") and
                all(c in "_.+- " or unicodedata.category(c)[0] in "LMN" for c in p)
                and not p.endswith((".", " ")) and p.split(".",1)[0].upper() not in _RESERVED and
                p.casefold() not in _PRIVATE and not p.casefold().endswith(_PRIVATE_SUFFIX))
    if not all(safe(p) for p in parts):
        raise ScopeDenied("private, unsupported, or non-canonical relative path")
    return name


def _names(paths):
    if isinstance(paths, (str, bytes)):
        raise ScopeDenied("expected a collection of relative paths")
    result = set()
    alias = {}
    for p in paths:
        p = _name(p)
        if p in result or len(result) >= MAX_FILES:
            raise ScopeDenied("duplicate or too many paths")
        prefixes = p.split("/")
        for depth in range(1,len(prefixes)+1):
            spelling = "/".join(prefixes[:depth])
            key = unicodedata.normalize("NFC",spelling.casefold())
            if alias.setdefault(key, spelling) != spelling:
                raise ScopeDenied("ambiguous case or Unicode-normalization path collision")
        result.add(p)
    if any("/".join(p.split("/")[:k]) in result for p in result for k in range(1,len(p.split("/")))):
        raise ScopeDenied("path cannot be both a directory and a regular file")
    return tuple(sorted(result))


@dataclass(frozen=True, slots=True)
class FileEntry:
    data: bytes
    mode: int

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def sha256(self) -> str:
        return self.digest


@dataclass(frozen=True, slots=True)
class Snapshot:
    files: Mapping[str, FileEntry]
    editable: frozenset[str]

    def __post_init__(self):
        entries = dict(self.files)
        keys = _names(entries)
        edits = frozenset(_names(self.editable))
        if not edits.issubset(entries):
            raise ScopeDenied("edit set must be included in read set")
        size = 0
        for key in keys:
            item = entries[key]
            if not isinstance(item, FileEntry) or type(item.data) is not bytes:
                raise WorkspaceError("expected immutable bytes")
            if not 0 <= item.mode <= 0o777 or len(item.data) > MAX_FILE:
                raise WorkspaceError("unsupported file or file mode")
            size += len(item.data)
        if size > MAX_TOTAL:
            raise WorkspaceError("snapshot byte limit")
        object.__setattr__(self, "files", MappingProxyType(entries))
        object.__setattr__(self, "editable", edits)

    @property
    def digest(self) -> str:
        h = hashlib.sha256(b"harness.snapshot.v2\0")
        for name, entry in sorted(self.files.items()):
            h.update(name.encode("utf-8") + b"\0")
            h.update(entry.mode.to_bytes(2, "big"))
            h.update(bytes((int(name in self.editable),)))
            h.update(len(entry.data).to_bytes(8, "big"))
            h.update(hashlib.sha256(entry.data).digest())
        return h.hexdigest()


def enforce_regions(base, candidate, contract):
    """Prove single-interval replacement against ORIGINAL bytes; no diff alignment.

    A path-level contract without explicit regions retains its exact old behavior.
    An opt-in contract grants one explicit operation/interval for every editable
    path. Protected bytes, paths and modes remain invariant, including repairs.
    Return current coordinates for presentation only, never infer authority.
    """
    regions = getattr(getattr(contract, "scope", None), "edit_regions", None)
    if regions is None:
        return ()
    if (not isinstance(base, Snapshot) or not isinstance(candidate, Snapshot)
            or set(base.files) != set(contract.read_paths)
            or base.editable != frozenset(contract.edit_paths)
            or base.files.keys() != candidate.files.keys()
            or base.editable != candidate.editable
            or any(base.files[p].mode != candidate.files[p].mode
                   or (p not in base.editable and base.files[p] != candidate.files[p])
                   for p in base.files)):
        raise ScopeDenied("owner_region_snapshot_scope_or_mode_changed")
    def boundary(raw, i):
        return (0 <= i <= len(raw)
                and (i == len(raw) or raw[i] & 0xc0 != 0x80)
                and not (0 < i < len(raw) and raw[i-1:i+1] == b"\r\n"))
    current = []
    for r in regions:
        original, edited = base.files[r.path], candidate.files[r.path]
        raw, new = original.data, edited.data
        a, b = r.start, r.stop
        if original.digest != r.source_sha256 or original.mode != r.mode:
            raise ScopeDenied("owner_region_stale_original_pin")
        try:
            raw.decode("utf-8"); new.decode("utf-8")
        except UnicodeError:
            raise ScopeDenied("owner_region_requires_utf8_text") from None
        if (b"\0" in raw or b"\0" in new or not boundary(raw,a) or not boundary(raw,b)):
            raise ScopeDenied("owner_region_invalid_original_boundary")
        tail = len(raw) - b
        stop = len(new) - tail
        if (stop < a or not new.startswith(raw[:a]) or not new.endswith(raw[b:])):
            raise ScopeDenied("owner_region_protected_bytes_changed")
        if not boundary(new,a) or not boundary(new,stop):
            raise ScopeDenied("owner_region_invalid_candidate_boundary")
        if new != raw and ((r.operation == "delete") != (a == stop)):
            raise ScopeDenied("owner_region_operation_mismatch")
        current.append({"path":r.path,"operation":r.operation,
                        "original_start":a,"original_stop":b,
                        "current_start":a,"current_stop":stop,
                        "source_sha256":r.source_sha256,"mode":r.mode,
                        "owner_source":r.source_id})
    return tuple(current)


def _rootfd(root):
    # Reject links even in ancestors of the explicitly named root.
    path = Path(root)
    if ".." in path.parts:
        raise ScopeDenied("root with parent traversal")
    path = path.absolute()
    if path == Path("/") or path == Path.home():
        raise ScopeDenied("select a project, not the filesystem or home root")
    fd = os.open("/", _dir_flags())
    try:
        for part in path.parts[1:]:
            child = os.open(part, _dir_flags(), dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise ScopeDenied("cannot establish mount boundary")


def _read_at(rootfd, name, root_mount):
    fd = os.dup(rootfd)
    try:
        parts = name.split("/")
        for part in parts[:-1]:
            child = os.open(part, _dir_flags(), dir_fd=fd)
            os.close(fd)
            fd = child
            if _mount_id(fd) != root_mount:
                raise ScopeDenied("out-of-root mount")
        # O_PATH checks type before opening for I/O (pipes/devices never read).
        pfd = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try:
            s = os.fstat(pfd)
            if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or
                    stat.S_IMODE(s.st_mode) > 0o777 or _mount_id(pfd) != root_mount):
                raise ScopeDenied("only single-link, same-mount regular files")
            if s.st_size > MAX_FILE:
                raise WorkspaceError("file byte limit")
            # Trusted procfs path to pinned descriptor, not a second path lookup.
            with open(f"/proc/self/fd/{pfd}", "rb", buffering=0) as f:
                data = f.read(MAX_FILE + 1)
                end = os.fstat(f.fileno())
            if len(data) > MAX_FILE:
                raise WorkspaceError("file byte limit")
            def identity(st):
                return (st.st_dev, st.st_ino, st.st_size, st.st_mode, st.st_nlink,
                        st.st_mtime_ns, st.st_ctime_ns)
            if identity(s) != identity(end) or len(data) != s.st_size:
                raise SourceChanged("file changed during capture")
            return FileEntry(data, stat.S_IMODE(s.st_mode))
        finally:
            os.close(pfd)
    finally:
        os.close(fd)


def capture(root, read_paths: Iterable[str], edit_paths: Iterable[str] = ()) -> Snapshot:
    """Capture existing allowlisted files. Double-read is *not* an atomic FS snapshot."""
    capability = capture_capability()
    if not capability.available:
        raise WorkspaceError(capability.reason)
    read = _names(read_paths)
    edits = frozenset(_names(edit_paths))
    if not read or not edits.issubset(read):
        raise ScopeDenied("provide read paths including all edit paths")

    def once():
        fd = _rootfd(root)
        try:
            mount = _mount_id(fd)
            result = {}
            size = 0
            for name in read:
                item = _read_at(fd, name, mount)
                size += len(item.data)
                if size > MAX_TOTAL:
                    raise WorkspaceError("snapshot byte limit")
                result[name] = item
            return Snapshot(result, edits)
        finally:
            os.close(fd)

    try:
        baseline = once()
        if once() != baseline:
            raise SourceChanged("workspace changed during capture")
        return baseline
    except OSError as err:
        raise WorkspaceError(f"unreadable or unsupported source ({err.errno})") from err


def drift(root, base: Snapshot) -> tuple[str, ...]:
    """Report changed or unconfirmed captured paths, never unrelated live paths."""
    try:
        current = capture(root, base.files, base.editable)
    except WorkspaceError:
        # A failed complete double-read cannot establish a clean scope.
        # Individual captures are only for more precise drift diagnostics.
        changed = []
        for name, entry in sorted(base.files.items()):
            try:
                item = capture(root, [name]).files[name]
            except WorkspaceError:
                item = None
            if item != entry:
                changed.append(name)
        return tuple(changed) or tuple(sorted(base.files))
    return tuple(name for name, entry in sorted(base.files.items())
                 if current.files[name] != entry)


def _text(data: bytes) -> str:
    if b"\x00" in data:
        raise WorkspaceError("binary changes not supported")
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError as err:
        raise WorkspaceError("changes must be UTF-8") from err
    if s.count("\n") > MAX_TEXT_LINES:
        raise WorkspaceError("text line limit")
    return s


def _lines(text: str) -> list[str]:
    # Only LF delimits a diff line; preserve CRLF and missing final LF exactly.
    bits = text.split("\n")
    return [x + "\n" for x in bits[:-1]] + ([bits[-1]] if bits[-1] else [])


def edit_exact(base: Snapshot, path: str, expected_sha256: str,
               old: bytes, new: bytes) -> Snapshot:
    path = _name(path)
    if path not in base.editable:
        raise ScopeDenied("path not editable")
    item = base.files[path]
    if expected_sha256 != item.digest:
        raise SourceChanged("stale file digest")
    if type(old) is not bytes or not old or type(new) is not bytes or old == new:
        raise WorkspaceError("need a nonempty exact anchor and a real change")
    at = item.data.find(old)
    if at < 0 or item.data.find(old, at + 1) >= 0:
        raise WorkspaceError("expected exactly one anchor, without fuzzy matching")
    if len(item.data) - len(old) + len(new) > MAX_FILE:
        raise WorkspaceError("file byte limit")
    updated = item.data[:at] + new + item.data[at + len(old):]
    for content in (item.data, old, new, updated):
        _text(content)
    return Snapshot({**base.files, path: FileEntry(updated, item.mode)}, base.editable)


def _positional_rows(old, new, name):
    """Equal LF-row counts only; linear positional scan with three context rows."""
    windows = []
    for i, (a, b) in enumerate(zip(old, new)):
        if a == b:
            continue
        lo, hi = max(0, i-3), min(len(old), i+4)
        if windows and lo <= windows[-1][1]:
            windows[-1] = (windows[-1][0], hi)
        else:
            windows.append((lo, hi))
    if not windows:
        return
    yield "--- a/" + name + "\n"
    yield "+++ b/" + name + "\n"
    for lo, hi in windows:
        interval = str(lo+1) if hi-lo == 1 else f"{lo+1},{hi-lo}"
        yield f"@@ -{interval} +{interval} @@\n"
        i = lo
        while i < hi:
            if old[i] == new[i]:
                yield " " + old[i]
                i += 1
            else:
                j = i+1
                while j < hi and old[j] != new[j]:
                    j += 1
                for row in old[i:j]:
                    yield "-" + row
                for row in new[i:j]:
                    yield "+" + row
                i = j


def _render_patch(base, candidate, *, positional=False):
    if base.files.keys() != candidate.files.keys() or base.editable != candidate.editable:
        raise ScopeDenied("added/deleted paths or altered scope unsupported")
    out = []
    size = 0
    for name, old in sorted(base.files.items()):
        new = candidate.files[name]
        if new == old:
            continue
        if name not in base.editable or new.mode != old.mode:
            raise ScopeDenied("path or mode change out of scope")
        before, after = _lines(_text(old.data)), _lines(_text(new.data))
        if positional:
            if len(before) != len(after):
                return None
            rows = _positional_rows(before, after, name)
        else:
            rows = difflib.unified_diff(before, after, "a/" + name, "b/" + name, n=3, lineterm="\n")
        for row in rows:
            if not row.endswith("\n"):
                row += "\n" + _NO_NL
            size += len(row.encode("utf-8"))
            if size > MAX_DIFF:
                if positional:
                    return None
                raise WorkspaceError("patch byte limit")
            out.append(row)
    return "".join(out)


def _preferred_patch(base, candidate, legacy):
    # The existing sparse-range 24,000-byte cap is a selection trigger, not a
    # new admission limit. Legacy must already have fitted MAX_DIFF.
    size = len(legacy.encode("utf-8"))
    if size > 24000:
        compact = _render_patch(base, candidate, positional=True)
        if compact is not None and len(compact.encode("utf-8")) < size:
            return compact
    return legacy


def patch(base: Snapshot, candidate: Snapshot) -> str:
    """Canonical unified diff of captured working files -> candidate, never HEAD."""
    return _preferred_patch(base, candidate, _render_patch(base, candidate))


def apply_patch(base: Snapshot, diff: str) -> Snapshot:
    """Replay our strict unified diff onto immutable bytes; no disk writes/fuzz."""
    if type(diff) is not str or len(diff) > MAX_DIFF or len(diff.encode()) > MAX_DIFF:
        raise WorkspaceError("patch byte limit")
    rows = _lines(diff)
    entries = dict(base.files)
    seen = set()
    i = 0
    while i < len(rows):
        line = rows[i]
        if not line.startswith("--- a/") or not line.endswith("\n"):
            raise WorkspaceError("invalid path header")
        name = _name(line[6:-1])
        if name in seen or name not in base.editable:
            raise ScopeDenied("unexpected patch path")
        if i + 1 >= len(rows) or rows[i + 1] != "+++ b/" + name + "\n":
            raise WorkspaceError("invalid destination header")
        i += 2
        seen.add(name)
        old = _lines(_text(entries[name].data))
        out = []
        pos = 0
        hunks = 0
        while i < len(rows) and rows[i].startswith("@@"):
            m = _HUNK.fullmatch(rows[i])
            if m is None:
                raise WorkspaceError("invalid hunk")
            a, na, b, nb = (int(x) for x in (m[1], m[2] or 1, m[3], m[4] or 1))
            # Unified diff ranges with zero length use the preceding line number.
            start = a if na == 0 else a - 1
            target = b if nb == 0 else b - 1
            if start < pos or start > len(old):
                raise WorkspaceError("out-of-order or invalid hunk")
            out.extend(old[pos:start])
            if len(out) != target:
                raise WorkspaceError("invalid target offset")
            pos = start
            used = wrote = 0
            i += 1
            hunks += 1
            while used < na or wrote < nb:
                if i >= len(rows) or rows[i][0] not in " +-" or not rows[i].endswith("\n"):
                    raise WorkspaceError("invalid hunk body")
                op, body = rows[i][0], rows[i][1:]
                i += 1
                if i < len(rows) and rows[i] == _NO_NL:
                    body = body[:-1]
                    i += 1
                if op in " -":
                    if pos >= len(old) or old[pos] != body:
                        raise SourceChanged("hunk context or old value mismatch")
                    pos += 1
                    used += 1
                if op in " +":
                    out.append(body)
                    wrote += 1
                if used > na or wrote > nb or len(out) > MAX_TEXT_LINES + 1:
                    raise WorkspaceError("hunk exceeds declared size")
        if not hunks:
            raise WorkspaceError("missing hunk")
        out.extend(old[pos:])
        data = "".join(out).encode()
        if len(data) > MAX_FILE:
            raise WorkspaceError("file byte limit")
        entries[name] = FileEntry(data, entries[name].mode)
    candidate = Snapshot(entries, base.editable)
    # Replay only the exact historical legacy form or the exact preferred
    # canonical form. Parsing, coordinates, old text and modes are unchanged.
    legacy = _render_patch(base, candidate)
    if legacy != diff and _preferred_patch(base, candidate, legacy) != diff:
        raise WorkspaceError("noncanonical or no-op patch")
    return candidate


@dataclass(frozen=True, slots=True)
class SandboxProfile:
    available: bool
    reason: str
    backend: str = "rootless-podman"

    def require(self) -> None:
        if not self.available:
            raise IsolationUnavailable(self.reason)


def probe() -> SandboxProfile:
    """Capability reporting only. Never infer enforceable limits from a binary."""
    if shutil.which("podman", path="/usr/local/bin:/usr/bin:/bin") is None:
        return SandboxProfile(False, "local Podman not installed; project execution disabled")
    return SandboxProfile(False, "Podman found; effective image/profile/limits not verified; project execution disabled")
