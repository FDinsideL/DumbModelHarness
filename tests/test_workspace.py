"""Workspace acceptance tests use only our private tiny fixtures."""
import hashlib
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch as mock_patch

from harness import workspace as w


@unittest.skipUnless(w.capture_capability().available, "secure live snapshot capability unavailable")
class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "app.py").write_bytes(b"# work in progress\nvalue = 1\n")
        (self.root / "notes.txt").write_bytes(b"private local notes\n")
        self.base = w.capture(self.root, ["app.py", "notes.txt"], ["app.py"])

    def change(self):
        return w.edit_exact(self.base, "app.py", self.base.files["app.py"].digest,
                            b"value = 1", b"value = 2")

    def test_exact_edit_replay_and_origin(self):
        candidate = self.change()
        p = w.patch(self.base, candidate)
        self.assertEqual(w.apply_patch(self.base, p), candidate)
        self.assertEqual(w.apply_patch(self.base, "").digest, self.base.digest)
        self.assertIn("-value = 1\n+value = 2\n", p)
        self.assertNotIn("notes.txt", p)
        self.assertNotIn("+# work in progress", p)
        self.assertEqual(w.drift(self.root, self.base), ())
        with self.assertRaises(TypeError):
            candidate.files["x"] = candidate.files["app.py"]
        self.assertFalse(hasattr(w, "apply_to_worktree"))

    @unittest.skipUnless(shutil.which("git"), "git not available for fixture setup")
    def test_real_git_staged_and_untracked_untouched(self):
        # Fixture setup only. The production module never invokes git or project code.
        home = self.root / "isolated-home"
        home.mkdir()
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1"}
        def git(*args):
            return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null",
                                            *args], cwd=self.root, env=env)
        git("init", "-q", "--template=")
        self.root.joinpath("app.py").write_bytes(b"STAGED\n")
        git("add", "--", "app.py")
        self.root.joinpath("app.py").write_bytes(b"DIRTY\nvalue = 1\n")
        index = self.root.joinpath(".git/index").read_bytes()
        refs = self.root.joinpath(".git/HEAD").read_bytes()
        s = w.capture(self.root, ["app.py", "notes.txt"], ["app.py"])
        c = w.edit_exact(s, "app.py", s.files["app.py"].digest, b"value = 1", b"value = 8")
        p = w.patch(s, c)
        self.assertNotIn("STAGED", p)
        self.assertNotIn("+DIRTY", p)
        self.assertEqual(w.apply_patch(s, p), c)
        self.assertEqual(self.root.joinpath(".git/index").read_bytes(), index)
        self.assertEqual(self.root.joinpath(".git/HEAD").read_bytes(), refs)
        self.assertEqual(self.root.joinpath("app.py").read_bytes(), b"DIRTY\nvalue = 1\n")
        self.assertEqual(self.root.joinpath("notes.txt").read_bytes(), b"private local notes\n")

    def test_scope_stale_anchors_and_drift(self):
        f = self.base.files["app.py"]
        self.assertEqual(f.sha256, hashlib.sha256(f.data).hexdigest())
        with self.assertRaises(w.SourceChanged):
            w.edit_exact(self.base, "app.py", "stale", b"1", b"2")
        with self.assertRaises(w.ScopeDenied):
            w.edit_exact(self.base, "notes.txt", f.digest, b"1", b"2")
        with self.assertRaises(w.WorkspaceError):
            w.edit_exact(self.base, "app.py", f.digest, b"x", b"2")
        (self.root / "app.py").write_bytes(b"aaa")
        s = w.capture(self.root, ["app.py"], ["app.py"])
        with self.assertRaises(w.WorkspaceError):
            w.edit_exact(s, "app.py", s.files["app.py"].digest, b"aa", b"b")
        self.assertEqual(w.drift(self.root, self.base), ("app.py",))
        self.assertEqual((self.root / "app.py").read_bytes(), b"aaa")


    def test_drift_unstable_scope_with_recaptured_original_refuses_clean_result(self):
        path = self.root / "app.py"
        original = path.read_bytes()
        real_read = w._read_at
        note_reads = 0
        def changing(fd, name, mount):
            nonlocal note_reads
            if name == "notes.txt":
                note_reads += 1
                if note_reads == 1:
                    path.write_bytes(b"# temporary owner edit\n")
                if note_reads == 2:
                    path.write_bytes(original)
            return real_read(fd, name, mount)
        with mock_patch.object(w, "_read_at", changing):
            # The coherent double-read is unstable, even though individual
            # follow-up reads may see the restored original bytes.
            self.assertEqual(w.drift(self.root, self.base), ("app.py", "notes.txt"))
        self.assertEqual(w.capture(self.root, self.base.files, self.base.editable), self.base)

    def test_drift_reports_unreadable_scope_path_without_unrelated_paths(self):
        (self.root / "notes.txt").unlink()
        (self.root / "untracked.txt").write_bytes(b"unrelated owner file")
        self.assertEqual(w.drift(self.root, self.base), ("notes.txt",))
        self.assertEqual((self.root / "untracked.txt").read_bytes(), b"unrelated owner file")
        self.assertEqual((self.root / "app.py").read_bytes(), self.base.files["app.py"].data)

    def test_file_types_and_secret_paths(self):
        (self.root / "dir").mkdir()
        (self.root / "dirlink").symlink_to(self.root / "dir", target_is_directory=True)
        (self.root / "dir" / "link.py").symlink_to(self.root / "app.py")
        os.mkfifo(self.root / "fifo")
        for p in "../app.py", "/app.py", "dir//x", ".git/config", ".env", "foo.pem", "dirlink/x", "dir/link.py", "fifo", "dir":
            with self.subTest(p=p), self.assertRaises(w.WorkspaceError):
                w.capture(self.root, [p])
        os.link(self.root / "app.py", self.root / "second.py")
        with self.assertRaises(w.ScopeDenied):
            w.capture(self.root, ["second.py"])

    def test_size_missing_and_readonly(self):
        (self.root / "large.txt").write_bytes(b"A" * (w.MAX_FILE + 1))
        for args in ((["absent"], []), (["large.txt"], []), (["app.py"], ["notes.txt"])):
            with self.assertRaises(w.WorkspaceError):
                w.capture(self.root, *args)
        with self.assertRaises(w.WorkspaceError):
            w.apply_patch(self.base, "--- a/notes.txt\n+++ b/notes.txt\n@@ -1 +1 @@\n-x\n+y\n")
        with self.assertRaises(w.WorkspaceError):
            w.apply_patch(self.base, w.patch(self.base, self.change()).replace("-value = 1", "-value = 9"))

    def test_mode_content_drift_and_snapshot_identity(self):
        before = self.base.files["app.py"].mode
        os.chmod(self.root / "app.py", before ^ 0o100)
        self.assertEqual(w.drift(self.root, self.base), ("app.py",))
        s = w.capture(self.root, list(self.base.files), self.base.editable)
        self.assertNotEqual(s.digest, self.base.digest)
        with self.assertRaises(w.ScopeDenied):
            w.patch(self.base, s)

    def test_capture_race_is_not_accepted(self):
        real_read = w._read_at
        calls = 0
        def changing(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                (self.root / "app.py").write_bytes(b"new version\n")
            return real_read(*args)
        with mock_patch.object(w, "_read_at", changing), self.assertRaises(w.SourceChanged):
            w.capture(self.root, ["app.py"])

    def test_roundtrip_newline_and_hunk_cases(self):
        rng = random.Random(9149)
        def run(x, y):
            a = w.Snapshot({"app.py": w.FileEntry(x.encode(), 0o644)}, frozenset(["app.py"]))
            b = w.Snapshot({"app.py": w.FileEntry(y.encode(), 0o644)}, a.editable)
            self.assertEqual(w.apply_patch(a, w.patch(a,b)), b, (x,y))
        for x, y in (("", "x"), ("x", ""), ("a\r\nb", "a\r\nc\r\n"), ("a\n", "a"), ("a", "a\n"),
                     ("same\n" * 30 + "z", "1\n" + "same\n" * 30 + "2"),
                     ("-- a/test\n", "++ b/test\n"), ("a\rb\n", "c\rd\n")):
            run(x, y)
        for _ in range(120):
            make = lambda: "".join(rng.choice(("a\n", "a\n", "b", "\r\n", "가\n", "+++\n", "z\r", "\n"))
                                   for _ in range(rng.randrange(0, 30)))
            run(make(), make())

    def test_sandbox_probe_never_optimistically_enables(self):
        for podman, reason in ((None, "not installed"), ("/usr/bin/podman", "not verified")):
            with mock_patch.object(w.shutil, "which", return_value=podman):
                profile = w.probe()
                self.assertFalse(profile.available)
                self.assertIn(reason, profile.reason)
                with self.assertRaises(w.IsolationUnavailable):
                    profile.require()

    def test_abrupt_worker_exit_never_needs_origin_rollback(self):
        import sys
        child = """import os, sys
sys.path.insert(0, sys.argv[1])
from harness import workspace as w
s=w.capture(sys.argv[2], ['app.py','notes.txt'], ['app.py'])
if sys.argv[3] == 'capture': os._exit(73)
c=w.edit_exact(s,'app.py',s.files['app.py'].digest,b'value = 1',b'value = 2')
if sys.argv[3] == 'edit': os._exit(73)
w.apply_patch(s,w.patch(s,c))
os._exit(73)
"""
        src = Path(w.__file__).resolve().parents[1]
        for stop in ("capture", "edit", "replay"):
            result = subprocess.run([sys.executable, "-I", "-B", "-c", child, str(src),
                                     str(self.root), stop], cwd="/", check=False)
            self.assertEqual(result.returncode, 73)
            self.assertEqual(w.drift(self.root, self.base), ())
            self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["app.py", "notes.txt"])

    @unittest.skipUnless(shutil.which("git"), "git not available as independent syntax check")
    def test_unified_diff_matches_git_on_disposable_copy(self):
        with tempfile.TemporaryDirectory() as other:
            scratch = Path(other)
            name = "설정 파일.py"
            x = "a\r\nb\n" + "unchanged\n" * 20 + "tail no LF"
            y = "A\r\nB\n" + "unchanged\n" * 20 + "changed no LF"
            (scratch / name).write_bytes(x.encode())
            s = w.Snapshot({name: w.FileEntry(x.encode(), 0o644)}, frozenset([name]))
            c = w.edit_exact(s, name, s.files[name].digest, x.encode(), y.encode())
            env = {"PATH": "/usr/bin:/bin", "HOME": other, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CEILING_DIRECTORIES": other}
            # Independent Git parser, only against the disposable copy, not our source.
            subprocess.run(["git", "apply", "--whitespace=nowarn", "-"],
                           cwd=other, env=env, input=w.patch(s,c).encode(), check=True)
            self.assertEqual((scratch / name).read_bytes(), c.files[name].data)
            self.assertEqual(w.drift(self.root, self.base), ())

class PortableWorkspaceTests(unittest.TestCase):
    def test_unicode_in_memory_is_platform_independent(self):
        import unicodedata
        n = "도구/설정 파일.py"
        for name in (n, unicodedata.normalize("NFD", n)):
            with self.subTest(name=name):
                a=w.Snapshot({name:w.FileEntry("기존\r\n끝".encode(),0o644)},frozenset([name]))
                b=w.edit_exact(a,name,a.files[name].sha256,"기존".encode(),"수정".encode())
                diff=w.patch(a,b)
                self.assertIn(name,diff)
                self.assertEqual(w.apply_patch(a,diff),b)
                self.assertNotEqual(a.digest,b.digest)
        file=w.FileEntry(b"x",0o644)
        for keys in ((n,unicodedata.normalize("NFD",n)),("A/x.py","a/y.py"),("a","a/b")):
            with self.assertRaises(w.ScopeDenied):
                w.Snapshot(dict.fromkeys(keys,file),frozenset())
        for key in ("AUX.py","dir/NUL","a/A.py.","x.py ","COM1.txt","..","C:/x","x\\y"):
            with self.assertRaises(w.ScopeDenied):
                w.Snapshot({key:file},frozenset())

        # Independently reconstruct historical LF-delimited difflib output;
        # exact legacy replay remains supported even when new output compacts.
        import difflib
        name="portable.py"
        def snapshot(raw):
            return w.Snapshot({name:w.FileEntry(raw,0o640),"guard":w.FileEntry(b"unchanged",0o444)},frozenset({name}))
        def legacy(x,y,context=3,path=name):
            def rows(raw):
                parts=raw.decode().split("\n")
                return [v+"\n" for v in parts[:-1]]+([parts[-1]] if parts[-1] else [])
            return "".join(row if row.endswith("\n") else row+"\n\\ No newline at end of file\n"
                           for row in difflib.unified_diff(rows(x),rows(y),"a/"+path,"b/"+path,n=context,lineterm="\n"))
        repeated_row=b"# compact repeats\n"
        short=repeated_row*220
        changed=short[:len(short)//2]+b"# added row\n"+short[len(short)//2:]
        for before,after in ((b"a\r\nb",b"z\r\nb"),(short,changed),
                             (short,repeated_row*100+b"# change compact line\n"+repeated_row*119)):
            a,b=snapshot(before),snapshot(after)
            prior=legacy(before,after)
            self.assertLessEqual(len(prior.encode()),24000)
            self.assertEqual(w.patch(a,b),prior)
            self.assertEqual(w.apply_patch(a,prior),b)
        # At exactly the existing trigger, retain even the larger legacy
        # geometry. One byte over may choose a shorter positional form.
        row=b"#"+b"r"*99+b"\n"
        repeated=row*260
        before_rows=[row]*260
        small=b"".join(before_rows[:145])+b"# change\n"+b"".join(before_rows[146:])
        pad=24000-len(legacy(repeated,small).encode())
        self.assertGreaterEqual(pad,0)
        for extra in (0,1):
            updated=b"".join(before_rows[:145])+b"# change"+b"x"*(pad+extra)+b"\n"+b"".join(before_rows[146:])
            prior=legacy(repeated,updated)
            self.assertEqual(len(prior.encode()),24000+extra)
            a,b=snapshot(repeated),snapshot(updated)
            chosen=w.patch(a,b)
            if extra:self.assertLess(len(chosen.encode()),24000)
            else:self.assertEqual(chosen,prior)
            self.assertEqual(w.apply_patch(a,chosen),b)
            self.assertEqual(w.apply_patch(a,prior),b)
        for sep in (b"\n",b"\r\n"):
            with self.subTest(compaction=sep):
                row=b"#"+b"r"*99+sep
                parts=[row]*360+[b"# terminal"]
                other=parts.copy();other[172]=b"# changed center"+sep;other[-1]=b"# changed EOF"
                before,after=b"".join(parts),b"".join(other)
                a,b=snapshot(before),snapshot(after)
                for x,y,xraw,yraw in ((a,b,before,after),(b,a,after,before)):
                    prior=legacy(xraw,yraw)
                    self.assertGreater(len(prior.encode()),24000)
                    chosen=w.patch(x,y)
                    self.assertLess(len(chosen.encode()),24000)
                    self.assertIn("@@ -170,7 +170,7 @@",chosen)
                    self.assertIn("\\ No newline at end of file\n",chosen)
                    self.assertEqual(w.apply_patch(x,prior),y)
                    self.assertEqual(w.apply_patch(x,chosen),y)
                    self.assertEqual(w.patch(x,y),chosen)
                    with self.assertRaisesRegex(w.WorkspaceError,"noncanonical"):
                        w.apply_patch(x,legacy(xraw,yraw,context=0))
                    with self.assertRaisesRegex(w.WorkspaceError,"target offset"):
                        w.apply_patch(x,chosen.replace("@@ -170,7 +170,7 @@","@@ -170,7 +171,7 @@",1))
                    wrong=chosen.replace(" "+row.decode()," # wrong"+sep.decode(),1)
                    self.assertNotEqual(wrong,chosen)
                    with self.assertRaises(w.SourceChanged):
                        w.apply_patch(x,wrong)
                    with mock_patch.object(w,"MAX_DIFF",len(prior.encode())-1):
                        with self.assertRaisesRegex(w.WorkspaceError,"patch byte limit"):
                            w.patch(x,y)
                self.assertEqual(a.files["guard"],b.files["guard"])
                self.assertEqual(a.files[name].mode,b.files[name].mode)
                # Unequal LF-row counts retain historical output, not a
                # positional alternative. The exact old patch still replays.
                repeated=b"".join(parts[:-1])
                inserted=b"".join(parts[:172])+b"# inserted"+sep+b"".join(parts[172:-1])
                prior=legacy(repeated,inserted)
                self.assertGreater(len(prior.encode()),24000)
                self.assertEqual(w.patch(snapshot(repeated),snapshot(inserted)),prior)
                self.assertEqual(w.apply_patch(snapshot(repeated),prior),snapshot(inserted))
                # A mixed batch with any unequal-row-count file also retains
                # the legacy whole patch, not per-file mixed canonical forms.
                extra="z-other.py"
                aa=w.Snapshot({**a.files,extra:w.FileEntry(b"x\n",0o644)},a.editable|{extra})
                bb=w.Snapshot({**b.files,extra:w.FileEntry(b"x\ny\n",0o644)},aa.editable)
                prior=legacy(before,after)+legacy(b"x\n",b"x\ny\n",path=extra)
                self.assertEqual(w.patch(aa,bb),prior)
                self.assertEqual(w.apply_patch(aa,prior),bb)

    def test_unsupported_live_capture_does_not_disable_core_or_open_paths(self):
        for platform_name in ("darwin","win32"):
            with mock_patch.object(w.sys,"platform",platform_name), mock_patch.object(w.os,"open",side_effect=AssertionError("must not read source")):
                cap=w.capture_capability()
                self.assertFalse(cap.available)
                with self.assertRaisesRegex(w.WorkspaceError,"requires Linux"):
                    w.capture("unopened",["x.py"])
                file=w.FileEntry(b"v1",0o744)
                a=w.Snapshot({"x.py":file},frozenset(["x.py"]))
                b=w.edit_exact(a,"x.py",file.sha256,b"v1",b"v2")
                self.assertEqual(w.apply_patch(a,w.patch(a,b)),b)
