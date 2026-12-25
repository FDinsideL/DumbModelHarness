"""Native CLI output commit boundary; own temporary files and trusted fixtures only."""
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import artifacts, workspace

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples" / "csvjson"


def identity(root):
    return {p.name: (stat.S_IMODE(p.stat().st_mode), p.read_bytes())
            for p in root.iterdir()}


@unittest.skipUnless(workspace.capture_capability().available, "Linux native output only")
class AtomicArtifactsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.repo = self.home / "dirty"
        shutil.copytree(EX / "project", self.repo)
        self.source = self.repo / "csvjson.py"
        self.source.write_bytes(self.source.read_bytes() + b"\n# original pending user edit\n")
        (self.repo / "untracked.txt").write_bytes(b"do not touch")
        self.original = identity(self.repo)
        self.dest = self.home / "results"
        self.env = {"PYTHONPATH": str(ROOT / "src"), "PATH": os.defpath,
                    "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}
        opts = ["--repo", str(self.repo), "--contract", str(EX / "contract.json")]
        frame = subprocess.run([sys.executable, "-B", "-m", "harness", "frame", *opts],
                               cwd=self.home, env=self.env, capture_output=True,
                               timeout=20, check=True)
        frame = json.loads(frame.stdout)
        act = self.home / "action.json"
        act.write_text(json.dumps({"action":"propose", "edits":[{
            "span":frame["shown"][0],
            "replacement":self.source.read_text().replace("original pending","new proposed")
        }]}))
        self.args = ["propose", "--legacy-spans", *opts, "--action", str(act),
                     "--base-digest", frame["base"], "--contract-digest", frame["contract"],
                     "--out", str(self.dest)]

    def tearDown(self):
        self.assertEqual(identity(self.repo), self.original)


    def command(self, injection=""):
        # The optional trusted fault injector wraps the production program only
        # in this child process. No test-only switches in the shipped program.
        if injection:
            main = ["-c", "import os,sys,runpy,time\nfrom pathlib import Path\n"
                    "from harness import artifacts as a\n" + injection +
                    "\nrunpy.run_module('harness',run_name='__main__')"]
        else:
            main = ["-m", "harness"]
        return [sys.executable, "-B", *main, *self.args]

    def cli(self, injection=""):
        return subprocess.run(self.command(injection), env=self.env, cwd=self.home,
                              capture_output=True, timeout=20)

    def assert_complete(self):
        self.assertEqual({x.name for x in self.dest.iterdir()},
                         {"diagnostic-unverified.diff", "report.json"})
        report = json.loads((self.dest / "report.json").read_bytes())
        patch = self.dest / "diagnostic-unverified.diff"
        self.assertEqual(hashlib.sha256(patch.read_bytes()).hexdigest(),
                         report["diagnostic_patch_sha256"])
        for f in self.dest.iterdir():
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o700)

    def test_stage_open_error_keeps_original_error_and_retry_leaves_no_new_stage(self):
        old = self.home / ".weak-harness-stage-old"
        old.mkdir(mode=0o700)
        propose = self.args[:-2]
        frame = ["frame", "--all", "--repo", str(self.repo), "--contract", str(EX / "contract.json")]
        for command in (propose, frame):
            for code in (errno.EMFILE, errno.EACCES):
                with self.subTest(command=command[0], errno=code):
                    self.dest = self.home / f"{command[0]}-{code}"
                    self.args = [*command, "--out", str(self.dest)]
                    # Only wrap the artifact module's os; capability probes still
                    # see the unmodified stdlib descriptor APIs.
                    failed = self.cli(f"""
class Fault:
    def __getattr__(self, name):
        return getattr(os, name)
    def open(self, path, flags, *args, **kwargs):
        if path.startswith('.weak-harness-stage-') and flags & os.O_DIRECTORY:
            a.os = os
            raise OSError({code}, 'stage open fault')
        return os.open(path, flags, *args, **kwargs)
a.os = Fault()
""")
                    self.assertEqual(failed.returncode, 3, failed)
                    self.assertEqual(json.loads(failed.stdout)["reason"], f"[Errno {code}] stage open fault")
                    self.assertFalse(self.dest.exists())
                    self.assertEqual(list(self.home.glob(".weak-harness-stage-*")), [old])
                    self.assertEqual(self.cli().returncode, 0)
                    self.assertEqual(list(self.home.glob(".weak-harness-stage-*")), [old])
                    if command is propose:
                        self.assert_complete()
                    else:
                        self.assertEqual({p.name for p in self.dest.iterdir()}, {"report.json"})
                        self.assertFalse(json.loads((self.dest / "report.json").read_bytes())["original_written"])

    def test_uncertain_stage_open_cleanup_never_removes_an_entry(self):
        # Model deterministic changes within our own fixture (not a race test).
        for case in ("empty-replacement", "symlink", "nonempty", "mode", "uid", "parent",
                     "stat-failed", "rmdir-failed", "initial-stat-failed", "opened-replacement"):
            with self.subTest(case=case):
                parent = self.home / case
                parent.mkdir(mode=0o700)
                stage = parent / ".weak-harness-stage-test"
                saved = parent / "saved"
                dest = parent / "output"
                opening_error = OSError(errno.EMFILE, "stage open fault")

                class Fault:
                    failed = False
                    def __getattr__(self, name):
                        return getattr(os, name)

                    def open(self, path, flags, *args, **kwargs):
                        if path != stage.name:
                            return os.open(path, flags, *args, **kwargs)
                        self.failed = True
                        if case in ("empty-replacement", "symlink", "opened-replacement"):
                            stage.rename(saved)
                            if case == "symlink":
                                stage.symlink_to(saved)
                            else:
                                stage.mkdir(mode=0o700)
                            if case == "opened-replacement":
                                return os.open(path, flags, *args, **kwargs)
                        elif case == "nonempty":
                            (stage / "sentinel").write_bytes(b"keep")
                        elif case == "mode":
                            stage.chmod(0o755)
                        elif case == "parent":
                            parent.chmod(0o777)
                        raise opening_error

                    def stat(self, path, **kwargs):
                        st = os.stat(path, **kwargs)
                        if path == stage.name and case == "initial-stat-failed":
                            raise OSError(errno.EIO, "stage stat fault")
                        if self.failed and path == stage.name:
                            if case == "stat-failed":
                                raise OSError(errno.EIO, "stage stat fault")
                            if case == "uid":
                                return SimpleNamespace(st_mode=st.st_mode, st_uid=st.st_uid+1)
                        return st

                    def rmdir(self, path, **kwargs):
                        if case == "rmdir-failed":
                            raise OSError(errno.EACCES, "rmdir fault")
                        return os.rmdir(path, **kwargs)

                with patch.object(artifacts, "os", Fault()), patch.object(artifacts.secrets, "token_hex", return_value="test"):
                    with self.assertRaisesRegex(RuntimeError, "cleanup incomplete") as error:
                        artifacts.publish(dest, {}, self.repo)
                if case not in ("initial-stat-failed", "opened-replacement"):
                    self.assertIs(error.exception.__cause__, opening_error)
                    self.assertIn(str(opening_error), str(error.exception))
                self.assertFalse(dest.exists())
                self.assertTrue(stage.exists())
                if case in ("empty-replacement", "symlink", "opened-replacement"):
                    self.assertTrue(saved.is_dir())
                    self.assertEqual(list(stage.iterdir()), [])
                    self.assertEqual(stage.is_symlink(), case == "symlink")
                elif case == "nonempty":
                    self.assertEqual((stage / "sentinel").read_bytes(), b"keep")

    def test_stage_name_collision_stays_owned_by_first_creator(self):
        stage = self.home / ".weak-harness-stage-existing"
        stage.mkdir(mode=0o700)
        before = stage.stat()
        with patch.object(artifacts.secrets, "token_hex", return_value="existing"):
            with self.assertRaises(FileExistsError):
                artifacts.publish(self.dest, {}, self.repo)
        self.assertTrue(os.path.samestat(stage.stat(), before))
        self.assertEqual(list(stage.iterdir()), [])
        self.assertFalse(self.dest.exists())

    def test_midwrite_error_cleans_stage_and_retry_succeeds(self):
        failed = self.cli("""
real_put = a._put
def inject(fd, name, data):
    real_put(fd, name, data)
    if name == 'diagnostic-unverified.diff':
        raise OSError('synthetic storage failure')
a._put = inject
""")
        self.assertEqual(failed.returncode, 3, failed)
        self.assertIn("synthetic storage failure", json.loads(failed.stdout)["reason"])
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.home.glob(".weak-harness-stage-*")))
        self.assertEqual(self.cli().returncode, 0)
        self.assert_complete()

    def test_abrupt_process_exit_before_commit_never_exposes_partial_result(self):
        stopped = self.cli("""
real_put = a._put
def stop(fd, name, data):
    real_put(fd, name, data)
    if name == 'diagnostic-unverified.diff':
        os._exit(73)
a._put = stop
""")
        self.assertEqual(stopped.returncode, 73, stopped)
        self.assertFalse(self.dest.exists())
        stages = list(self.home.glob(".weak-harness-stage-*"))
        self.assertEqual(len(stages), 1)
        self.assertEqual(stat.S_IMODE(stages[0].stat().st_mode), 0o700)
        self.assertEqual([f.name for f in stages[0].iterdir()], ["diagnostic-unverified.diff"])
        self.assertEqual(self.cli().returncode, 0)
        self.assert_complete()

    def test_late_empty_destination_is_not_replaced(self):
        proc = self.cli("""
real_rename = a._rename_new
def concurrent_owner(parent, stage, dest):
    os.mkdir(dest, 0o700, dir_fd=parent)
    real_rename(parent, stage, dest)
a._rename_new = concurrent_owner
""")
        self.assertEqual(proc.returncode, 3, proc)
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertFalse(list(self.home.glob(".weak-harness-stage-*")))

    def test_two_publishers_exactly_one_commits(self):
        barrier = """
real_rename = a._rename_new
def synchronize(parent, stage, dest):
    Path(f'publish-ready-{os.getpid()}').touch()
    limit = time.monotonic() + 5
    while len(list(Path.cwd().glob('publish-ready-*'))) < 2:
        if time.monotonic() > limit:
            raise RuntimeError('no second publisher reached barrier')
        time.sleep(.01)
    real_rename(parent, stage, dest)
a._rename_new = synchronize
"""
        procs = [subprocess.Popen(self.command(barrier), env=self.env, cwd=self.home,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                 for _ in range(2)]
        try:
            for p in procs:
                p.communicate(timeout=15)
            self.assertEqual(len(list(self.home.glob("publish-ready-*"))), 2)
            self.assertEqual(sorted(p.returncode for p in procs), [0, 3])
            self.assertFalse(list(self.home.glob(".weak-harness-stage-*")))
            self.assert_complete()
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
                    p.communicate()

    def test_power_durability_uncertain_after_successful_rename(self):
        proc = self.cli("""
real_fsync=os.fsync
def fsync(fd):
    if Path(os.readlink(f'/proc/self/fd/{fd}')) == Path.cwd():
        raise OSError('synthetic parent fsync failure')
    real_fsync(fd)
os.fsync=fsync
""")
        self.assertEqual(proc.returncode, 3, proc)
        self.assertIn("complete result published", json.loads(proc.stdout)["reason"])
        self.assertFalse(list(self.home.glob(".weak-harness-stage-*")))
        self.assert_complete()

    def test_no_atomic_support_no_nonatomic_fallback(self):
        proc=self.cli("""
def unavailable(*_):
    raise RuntimeError('atomic publication unavailable')
a._rename_new=unavailable
""")
        self.assertEqual(proc.returncode, 3, proc)
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.home.glob(".weak-harness-stage-*")))
