"""Inert host controls only. No real archives, verifier process, or native code."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import warnings
import zipfile

_SPEC = importlib.util.spec_from_file_location(
    "wasi_quarantine_builder_under_test", Path(__file__).resolve().parents[1] / "tools/build_wasi_quarantine.py")
q = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(q)


def pin(name, data):
    return name, len(data), q.sha(data)


def fixture_zip(rows):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, raw, mode in rows:
            i = zipfile.ZipInfo(name); i.create_system = 3; i.external_attr = mode << 16
            z.writestr(i, raw)
    return b.getvalue()


def fixture_tar(rows):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:xz") as t:
        for name, raw, kind in rows:
            i = tarfile.TarInfo(name); i.type = kind; i.size = len(raw)
            if kind == tarfile.SYMTYPE:
                i.linkname = "elsewhere"
            t.addfile(i, io.BytesIO(raw))
    return b.getvalue()


class QuarantineBuilder(unittest.TestCase):
    def test_unsupported_host_refuses_before_inputs(self):
        for platform_name, arch in (("darwin", "x86_64"), ("win32", "x86_64"), ("linux", "aarch64")):
            with self.subTest(platform=platform_name, arch=arch), patch.object(q.sys, "platform", platform_name), \
                    patch.object(q.platform, "machine", return_value=arch), patch.object(q, "read_pinned") as read, \
                    patch.object(q, "verify_attestation") as verify, patch.object(q, "write_new") as write:
                with self.assertRaises(q.Refused):
                    q.build(SimpleNamespace())
                read.assert_not_called(); verify.assert_not_called(); write.assert_not_called()

    def test_pinned_regular_read_wrong_bytes_size_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "in"; p.write_bytes(b"safe"); good = pin("in", b"safe")
            self.assertEqual(q.read_pinned(p, good), b"safe")
            for data in (b"fail", b"longer"):
                p.write_bytes(data)
                with self.assertRaises(q.Refused): q.read_pinned(p, good)
            p.write_bytes(b"safe"); link = p.with_name("linked"); link.symlink_to(p)
            with self.assertRaises(OSError): q.read_pinned(link, good)
            os.link(p, p.with_name("hard"))
            with self.assertRaises(q.Refused): q.read_pinned(p, good)

    def test_wheel_explicit_source_roster_never_opens_old_binary(self):
        mode = stat.S_IFREG | 0o644
        raw = fixture_zip([("wasmtime/a.py", b"# inert", mode), (q.LIB, b"not a library", mode)])
        original = zipfile.ZipFile.open; selected = []
        def spy(z, info, *args, **kwargs):
            selected.append(info.filename)
            self.assertNotEqual(info.filename, q.LIB)
            return original(z, info, *args, **kwargs)
        with patch.object(zipfile.ZipFile, "open", spy):
            self.assertEqual(q.wheel_members(raw, ("wasmtime/a.py",), 100), {"wasmtime/a.py": b"# inert"})
        self.assertEqual(selected, ["wasmtime/a.py"])
        self.assertEqual(len(q.WRAPPER), 36)
        self.assertNotIn(q.LIB, q.WRAPPER)
        self.assertTrue(all(p.endswith((".py", ".typed")) for p in q.WRAPPER))

    def test_wheel_rejects_duplicate_link_traversal_and_bound(self):
        mode = stat.S_IFREG | 0o644
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            dup = fixture_zip([("a.py", b"a", mode), ("a.py", b"b", mode)])
        for raw, names, maximum in ((dup, ("a.py",), 10),
                (fixture_zip([("a.py", b"link", stat.S_IFLNK | 0o777)]), ("a.py",), 10),
                (fixture_zip([("../a.py", b"a", mode)]), ("../a.py",), 10),
                (fixture_zip([("a.py", b"abc", mode)]), ("a.py",), 2)):
            with self.subTest(names=names, maximum=maximum), self.assertRaises(q.Refused):
                q.wheel_members(raw, names, maximum)

    def test_tar_only_exact_full_selected_member(self):
        full = "core/lib/library.so"; mini = "core/min/lib/library.so"
        raw = fixture_tar([(mini, b"inert mini", tarfile.REGTYPE), (full, b"inert full", tarfile.REGTYPE)])
        calls = []; original = tarfile.TarFile.extractfile
        def spy(t, m):
            calls.append(m.name); self.assertEqual(m.name, full)
            return original(t, m)
        with patch.object(tarfile.TarFile, "extractfile", spy):
            self.assertEqual(q.tar_members(raw, {full: pin(full, b"inert full")}), {full: b"inert full"})
        self.assertEqual(calls, [full])

    def test_tar_rejects_link_duplicate_traversal_missing_hash_and_bound(self):
        regular = tarfile.REGTYPE; wanted = {"core/full": pin("full", b"a")}
        options = [([("core/full", b"", tarfile.SYMTYPE)], 10),
                   ([("core/full", b"a", regular), ("core/full", b"a", regular)], 10),
                   ([("../unsafe", b"a", regular)], 10),
                   ([("core/min", b"a", regular)], 10),
                   ([("core/full", b"b", regular)], 10),
                   ([("extra", b"ab", regular), ("core/full", b"a", regular)], 2)]
        for rows, bound in options:
            with self.subTest(bound=bound, kind=rows[0][2]), self.assertRaises(q.Refused):
                q.tar_members(fixture_tar(rows), wanted, bound)

    def test_deterministic_stored_zip_metadata(self):
        raw = q.stored_zip({"z.py": b"# z", "a.py": b"# a"})
        self.assertEqual(raw, q.stored_zip({"a.py": b"# a", "z.py": b"# z"}))
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertEqual(z.namelist(), ["a.py", "z.py"])
            self.assertEqual(z.comment, b"")
            for i in z.infolist():
                self.assertEqual((i.date_time, i.create_system, i.external_attr >> 16, i.compress_type, i.extra, i.comment),
                    ((1980, 1, 1, 0, 0, 0), 3, stat.S_IFREG | 0o644, zipfile.ZIP_STORED, b"", b""))
        with self.assertRaises(q.Refused): q.stored_zip({"../bad": b"inert"})

    def test_real_inert_memfd_is_sealed_readonly(self):
        with q.sealed_fd(b"inert") as fd:
            self.assertEqual(os.pread(fd, 5, 0), b"inert")
            with self.assertRaises(OSError): os.pwrite(fd, b"x", 0)
            with self.assertRaises(OSError): os.ftruncate(fd, 0)
            self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o400)
        with self.assertRaises(OSError): os.fstat(fd)

    def test_mocked_verifier_exact_offline_plan_and_refuses_nonpositive(self):
        inputs = (b"core", b"verifier", b"bundle", b"root"); good = b"signed result"
        pins = {key: pin(key, raw) for key, raw in zip(("CORE", "GH", "BUNDLE", "TRUST"), inputs)}
        pins["VERIFICATION"] = pin("proof", good)
        @contextlib.contextmanager
        def fake_fd(raw, executable=False):
            yield 10 + (1 if raw == b"core" else 0 if raw == b"verifier" else 2 if raw == b"bundle" else 3)
        for rc, stdout, stderr in ((0, good, b""), (1, good, b""), (0, b"tampered", b""), (0, good, b"warning")):
            with self.subTest(rc=rc, stdout=stdout, stderr=stderr), patch.multiple(q, **pins), \
                    patch.object(q, "sealed_fd", side_effect=fake_fd), patch.object(q.subprocess, "run", return_value=
                    subprocess.CompletedProcess([], rc, stdout, stderr)) as run:
                if (rc, stdout, stderr) == (0, good, b""):
                    q.verify_attestation(*inputs)
                else:
                    with self.assertRaises(q.Refused): q.verify_attestation(*inputs)
                arg, kw = run.call_args
                self.assertEqual(arg[0], q.verifier_args(11, 12, 13))
                self.assertEqual(kw["executable"], "/proc/self/fd/10")
                self.assertEqual(kw["pass_fds"], (10, 11, 12, 13))
                self.assertEqual(set(kw["env"]), {"HOME", "GH_CONFIG_DIR", "GH_PROMPT_DISABLED", "GH_NO_UPDATE_NOTIFIER"})
                self.assertEqual(kw["timeout"], 45)
                self.assertIn("--deny-self-hosted-runners", arg[0]); self.assertIn(q.CORE_SAN, arg[0])
                self.assertIn(q.CORE_COMMIT, arg[0]); self.assertIn("https://slsa.dev/provenance/v1", arg[0])

    def test_signature_failure_never_assembles_or_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = SimpleNamespace(wheel=Path("w"), c_api=Path("c"), gh=Path("g"), bundle=Path("b"),
                                   trusted_root=Path("t"), out=Path(tmp) / q.OUTPUT[0])
            with patch.object(q, "host_check"), patch.object(q, "read_pinned", return_value=b"inert"), \
                    patch.object(q, "verify_attestation", side_effect=q.Refused("bad signature")), \
                    patch.object(q, "assemble") as assemble, patch.object(q, "write_new") as write:
                with self.assertRaises(q.Refused): q.build(args)
                assemble.assert_not_called(); write.assert_not_called()
            self.assertFalse(args.out.exists())

    def test_write_new_exact_private_output_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inert.zip"; raw = b"inert bytes"
            with patch.object(q, "OUTPUT", pin(path.name, raw)):
                with self.assertRaises(q.Refused): q.write_new(path, b"wrong")
                self.assertFalse(path.exists())
                q.write_new(path, raw)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                with self.assertRaises(FileExistsError): q.write_new(path, raw)
                self.assertEqual(path.read_bytes(), raw)

    def test_same_byte_foreign_inode_after_fsync_refuses_without_unlinking(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inert.zip"; moved = path.with_name("original"); raw = b"identical inert bytes"
            real_sync = os.fsync
            def substitute(fd):
                real_sync(fd)
                path.rename(moved); path.write_bytes(raw); path.chmod(0o644)
            with patch.object(q, "OUTPUT", pin(path.name, raw)), patch.object(q.os, "fsync", side_effect=substitute):
                with self.assertRaises(q.Refused): q.write_new(path, raw)
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(moved.read_bytes(), raw)
            self.assertNotEqual(path.stat().st_ino, moved.stat().st_ino)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_created_output_mode_or_link_drift_refuses(self):
        for mutation in ("mode", "link"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "inert.zip"; alias = path.with_name("alias"); raw = b"inert bytes"
                real_sync = os.fsync
                def substitute(fd):
                    real_sync(fd)
                    if mutation == "mode": path.chmod(0o644)
                    else: os.link(path, alias)
                with patch.object(q, "OUTPUT", pin(path.name, raw)), patch.object(q.os, "fsync", side_effect=substitute):
                    with self.assertRaises(q.Refused): q.write_new(path, raw)
                self.assertFalse(path.exists())
                if mutation == "link": self.assertEqual(alias.read_bytes(), raw)

    def test_unsuitable_parent_refuses_before_inputs_and_verifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shared = root / "shared"; shared.mkdir(mode=0o755); shared.chmod(0o755)
            private = root / "private"; private.mkdir(mode=0o700); private.chmod(0o700)
            link = root / "link"; link.symlink_to(private, target_is_directory=True)
            for out in (shared / q.OUTPUT[0], link / q.OUTPUT[0], root / "missing" / q.OUTPUT[0], Path(q.OUTPUT[0])):
                with self.subTest(parent=out.parent), patch.object(q, "host_check"), \
                        patch.object(q, "read_pinned") as read, patch.object(q, "verify_attestation") as verify, \
                        patch.object(q, "write_new") as write:
                    with self.assertRaises((q.Refused, OSError)): q.build(SimpleNamespace(out=out))
                    read.assert_not_called(); verify.assert_not_called(); write.assert_not_called()

    def test_output_parent_replaced_during_verification_refuses_both_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); dest = root / "private"; dest.mkdir(mode=0o700); dest.chmod(0o700)
            moved = root / "original"; raw = b"inert bytes"; out = dest / q.OUTPUT[0]
            args = SimpleNamespace(wheel=Path("w"), c_api=Path("c"), gh=Path("g"), bundle=Path("b"),
                                   trusted_root=Path("t"), out=out)
            def substitute(*_):
                dest.rename(moved); dest.mkdir(mode=0o700); dest.chmod(0o700)
            with patch.object(q, "host_check"), patch.object(q, "read_pinned", return_value=b"inert"), \
                    patch.object(q, "verify_attestation", side_effect=substitute), \
                    patch.object(q, "assemble", return_value=raw), patch.object(q, "OUTPUT", pin(out.name, raw)):
                with self.assertRaises(q.Refused): q.build(args)
            self.assertFalse(out.exists()); self.assertFalse((moved / out.name).exists())

    def test_normal_output_retained_fd_and_no_overwrite_before_verifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "inert.zip"; raw = b"inert verified bytes"
            with patch.object(q, "OUTPUT", pin(out.name, raw)), \
                    patch.object(q, "read_pinned", side_effect=AssertionError("do not reopen output path")) as read:
                q.write_new(out, raw)
                st = out.stat()
                self.assertEqual((stat.S_IMODE(st.st_mode), st.st_uid, st.st_nlink), (0o600, os.geteuid(), 1))
                self.assertEqual(out.read_bytes(), raw)
                with self.assertRaises(FileExistsError): q.write_new(out, raw)
                with patch.object(q, "host_check"), patch.object(q, "verify_attestation") as verify:
                    with self.assertRaises(q.Refused): q.build(SimpleNamespace(out=out))
                    verify.assert_not_called()
                read.assert_not_called()
                self.assertEqual(out.stat().st_ino, st.st_ino)
                self.assertEqual(out.read_bytes(), raw)
