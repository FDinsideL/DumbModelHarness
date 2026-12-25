"""Publish only complete native CLI reports; never mutate the input checkout.

Qualified Linux directory-fd API only. Portable bundle mode uses stdout instead.
Before publication an uncatchable interruption can leave a private staging
directory under the chosen parent, never a partially visible final result.
A failing parent fsync *after* publication cannot safely roll the result back.
"""
import errno
import json
import os
from pathlib import Path
import secrets
import stat
import sys


def _dirfd(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    if ".." in path.parts:
        raise ValueError("parent traversal not supported for result paths")
    fd = os.open("/", flags)
    try:
        for part in path.absolute().parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _check_outside(fd, repo):
    actual = Path(os.readlink(f"/proc/self/fd/{fd}"))
    if not actual.is_absolute() or str(actual).endswith(" (deleted)") or repo == actual or repo in actual.parents:
        raise ValueError("result directory is inside the input project or no longer available")


def _check_parent(parent, repo):
    _check_outside(parent, repo)
    st = os.fstat(parent)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022:
        raise ValueError("use a private, owned output parent directory")


def _stage_identity(st):
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise ValueError("private output directory required")
    return st.st_dev, st.st_ino, st.st_ctime_ns


def _open_stage(parent, name, repo):
    # mkdir has no returned fd. Observe the new entry in the private, owned
    # parent; this is not protection against an arbitrary same-UID name swap.
    def identity():
        return _stage_identity(os.stat(name, dir_fd=parent, follow_symlinks=False))

    try:
        created = identity()
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"stage cleanup incomplete: {exc}") from exc
    try:
        child = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC, dir_fd=parent)
    except OSError as exc:
        try:
            _check_parent(parent, repo)
            if identity() != created:
                raise ValueError("staging directory changed")
            # Empty only, never unlink contents or search for another stage.
            os.rmdir(name, dir_fd=parent)
        except (OSError, ValueError) as cleanup:
            raise RuntimeError(f"stage cleanup incomplete; open failed: {exc}; cleanup: {cleanup}") from exc
        raise
    try:
        if _stage_identity(os.fstat(child)) != created:
            raise ValueError("staging directory changed")
    except BaseException as exc:
        os.close(child)
        if isinstance(exc, (OSError, ValueError)):
            raise RuntimeError(f"stage cleanup incomplete: {exc}") from exc
        raise
    return child


def _rename_new(parent, stage, dest):
    # os.rename can silently replace *empty directories* on POSIX. Never use
    # a separate existence check as a fallback for atomic no-replace.
    try:
        import ctypes  # native output only; portable mode does not need libffi
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except (AttributeError, ImportError, OSError) as exc:
        raise RuntimeError("atomic no-replace publication unavailable; omit --out") from exc
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(stage), parent, os.fsencode(dest), 1) != 0:  # RENAME_NOREPLACE
        err = ctypes.get_errno()
        if err in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
            raise RuntimeError("atomic no-replace unsupported on this filesystem; omit --out")
        raise OSError(err, os.strerror(err), dest)


def _same_dir(parent, name, fd):
    try:
        return os.path.samestat(os.stat(name, dir_fd=parent, follow_symlinks=False), os.fstat(fd))
    except FileNotFoundError:
        return False


def _put(child, name, buf):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=child), "wb") as out:
        out.write(buf)
        out.flush()
        os.fsync(out.fileno())


def _contents(data):
    report = dict(data)
    patch = report.pop("patch", None)
    diagnostic = report.pop("diagnostic_patch", None)
    files = {}
    if patch is not None and report["status"] == "observed_checks_passed":
        files["patch.diff"] = patch.encode()
    if diagnostic is not None and report.get("reason") == "diagnostic_proposal_only":
        files["diagnostic-unverified.diff"] = diagnostic.encode()
    files["report.json"] = (json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()
    return files


def publish(path, data, repo):
    """Install fresh result atomically; cleanup only our own unpublished stage."""
    prefix = ".weak-harness-stage-"
    if sys.platform != "linux":
        raise RuntimeError("native atomic publication unavailable; use portable mode")
    if not path.name or path.name in (".", "..") or path.name.startswith(prefix):
        raise ValueError("invalid or reserved result directory name")
    files = _contents(data)
    parent = _dirfd(path.parent)
    try:
        _check_parent(parent, repo)
        stage = prefix + secrets.token_hex(16)
        os.mkdir(stage, mode=0o700, dir_fd=parent)
        child = _open_stage(parent, stage, repo)
        try:
            for name, buf in files.items():
                _check_outside(child, repo)
                _put(child, name, buf)
            os.fsync(child)
            _check_outside(child, repo)
            if not _same_dir(parent, stage, child):
                raise ValueError("staging directory changed")
            _rename_new(parent, stage, path.name)
            try:
                os.fsync(parent)
            except OSError as exc:
                raise RuntimeError("complete result published; directory durability unconfirmed; inspect before retry") from exc
        finally:
            try:
                # After rename child addresses the complete public result. Never
                # unlink through that fd unless the staging entry is still ours.
                if _same_dir(parent, stage, child):
                    for name in files:
                        try:
                            os.unlink(name, dir_fd=child)
                        except FileNotFoundError:
                            pass
                    os.rmdir(stage, dir_fd=parent)
            finally:
                os.close(child)
    finally:
        os.close(parent)
