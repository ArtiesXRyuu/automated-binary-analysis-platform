"""Real Linux process lifecycle probes using only controlled Python children."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.binarylab import _job_guardian as guardian
from src.binarylab._job_guardian import exit_code
from src.binarylab._job_types import Code

ROOT = Path(__file__).resolve().parents[2]
GUARD = """
import os, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from src.binarylab import _job_guardian as guardian
from src.binarylab._job_guardian import exit_code, supervise
from src.binarylab._job_types import JobError
work, mode, duration, owner = Path(sys.argv[2]), sys.argv[3], float(sys.argv[4]), int(sys.argv[5])
if mode == "cleanup-error":
    original_cleanup = guardian._cleanup
    def unconfirmed(child):
        original_cleanup(child)
        raise JobError(guardian.Code.SUPERVISION_FAILED)
    guardian._cleanup = unconfirmed
try:
    sys.exit(supervise([sys.executable, str(work / "probe.py"), mode, sys.argv[1]], work,
                       time.monotonic() + duration, owner, max_log=4096, max_workspace=32768,
                       max_ram=1048576 if mode=="ram" else 104857600))
except JobError as exc:
    sys.exit(exit_code(exc.code))
"""
PROBE = """
import json, os, subprocess, sys, time
from pathlib import Path
mode = sys.argv[1]
if mode in {"nested", "unattended", "retained-output", "cleanup-error"}:
    child = subprocess.Popen([sys.executable, __file__, "leaf", sys.argv[2]], start_new_session=True,
                             stdout=subprocess.DEVNULL if mode=="unattended" else None,
                             stderr=subprocess.DEVNULL if mode=="unattended" else None)
    if mode in {"unattended", "retained-output"}:
        while not Path("tree.json").exists():
            time.sleep(0.005)
    else:
        child.wait()
elif mode == "leaf":
    grand = subprocess.Popen([sys.executable, __file__, "sleep", sys.argv[2]], start_new_session=True)
    Path("tree.tmp").write_text(json.dumps([[os.getpid(),os.getsid(0)],[grand.pid,os.getsid(grand.pid)]]))
    Path("tree.tmp").replace("tree.json")
    time.sleep(60)
elif mode == "sleep" or mode == "ram":
    time.sleep(60)
elif mode == "stdout":
    os.write(1, b"x"*5000)
elif mode == "disk":
    Path("oversize").write_bytes(b"x"*50000)
    time.sleep(60)
elif mode == "sequential":
    for _ in range(4):
        subprocess.run([sys.executable,"-c","import time; time.sleep(0.38)"], check=True)
elif mode == "shared":
    sys.path.insert(0,sys.argv[2])
    from src.binarylab._job_workspace import capture_budget_fd
    from src.binarylab.adapters._transport import collect_output
    capture_budget_fd.set(int(os.environ["BINARYLAB_CAPTURE_FD"]))
    child = subprocess.Popen([sys.executable, "-c", "import os;os.write(1,b'x'*3000)"], stdout=subprocess.PIPE)
    collect_output(child, 4096, 2)
    os.write(1, b"x"*2000)
"""
PARENT = """
import os, subprocess, sys
root, work = sys.argv[1:]
subprocess.Popen([sys.executable, work+"/guard.py", root, work, "nested", "12", str(os.getpid())])
import time
time.sleep(60)
"""
ORPHAN = """
import json, os, subprocess, sys, time
from pathlib import Path
root, work = sys.argv[1:]
sys.path.insert(0, root)
from src.binarylab._job_guardian import _subreaper
_subreaper()
parent = subprocess.Popen([sys.executable, work+"/parent.py", root, work])
deadline=time.monotonic()+5
tree=Path(work)/"tree.json"
while not tree.exists() and time.monotonic()<deadline:
    time.sleep(0.01)
if not tree.exists():
    parent.kill()
    parent.wait()
    raise SystemExit(1)
parent.kill()
parent.wait()
data=json.loads(tree.read_text())
while time.monotonic()<deadline:
    with __import__('contextlib').suppress(ChildProcessError):
        if os.waitpid(-1,os.WNOHANG)[0] and all(not Path(f"/proc/{p}").exists() for p,_ in data):
            if not (Path(work)/"supervisor.active").exists():
                raise SystemExit(0)
    time.sleep(0.02)
raise SystemExit(1)
"""


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux process supervision required")
class SupervisionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        (self.work / "scratch").mkdir()
        for name, body in (("guard", GUARD), ("probe", PROBE), ("parent", PARENT), ("orphan", ORPHAN)):
            (self.work / f"{name}.py").write_text(body, encoding="utf-8")

    def probe(self, mode, seconds=2, *, cleanup_confirmed=True):
        result = subprocess.run([sys.executable, str(self.work / "guard.py"), str(ROOT), str(self.work),
                                 mode, str(seconds), str(os.getpid())], check=False, capture_output=True, timeout=10)
        self.assertEqual((self.work / "supervisor.active").exists(), not cleanup_confirmed,
                         result.stderr.decode(errors="replace"))
        return result.returncode

    def assert_tree_reaped(self):
        entries = json.loads((self.work / "tree.json").read_text())
        self.assertEqual(len(entries), 2)
        for pid, sid in entries:
            self.assertEqual(pid, sid)
            self.assertFalse(Path(f"/proc/{pid}").exists())

    def test_timeout_kills_and_reaps_two_independent_descendant_sessions(self):
        self.assertEqual(self.probe("nested", 1.5), exit_code(Code.JOB_TIMEOUT))
        self.assert_tree_reaped()

    def test_deadline_is_shared_across_sequential_phases(self):
        self.assertEqual(self.probe("sequential", 1), exit_code(Code.JOB_TIMEOUT))

    def test_returning_parent_with_live_descendants_cannot_succeed(self):
        self.assertEqual(self.probe("unattended"), exit_code(Code.SUPERVISION_FAILED))
        self.assert_tree_reaped()

    def test_children_retaining_output_descriptors_obey_the_deadline(self):
        self.assertEqual(self.probe("retained-output", 1.5), exit_code(Code.JOB_TIMEOUT))
        self.assert_tree_reaped()

    def test_failed_cleanup_confirmation_retains_marker(self):
        self.assertEqual(self.probe("cleanup-error", 1.5, cleanup_confirmed=False),
                         exit_code(Code.SUPERVISION_FAILED))
        self.assert_tree_reaped()

    def test_signal_disregards_reused_pids_and_unrelated_ancestry(self):
        target = 204
        parent = 203
        identities = {target: (parent, 20), parent: (1, 10)}
        with (patch.object(guardian.os, "pidfd_open", return_value=7),
              patch.object(guardian.os, "close") as close,
              patch.object(guardian.signal, "pidfd_send_signal") as send,
              patch.object(guardian, "_process", side_effect=identities.get)):
            guardian._send(target, 19, guardian.signal.SIGKILL)
            guardian._send(target, 20, guardian.signal.SIGKILL)
            identities[parent] = (os.getpid(), 21)
            guardian._send(target, 20, guardian.signal.SIGKILL)
            send.assert_not_called()
            identities[parent] = (os.getpid(), 10)
            guardian._send(target, 20, guardian.signal.SIGKILL)
            send.assert_called_once_with(7, guardian.signal.SIGKILL)
            self.assertEqual(close.call_count, 4)

    def test_supervisor_parent_failure_cleans_up_nested_sessions(self):
        result = subprocess.run([sys.executable, str(self.work / "orphan.py"), str(ROOT), str(self.work)],
                                check=False, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assert_tree_reaped()

    def test_rejects_output_flood(self):
        self.assertEqual(self.probe("stdout"), exit_code(Code.LOG_LIMIT))

    def test_shared_capture_budget_spans_nested_and_direct_output(self):
        self.assertEqual(self.probe("shared"), exit_code(Code.LOG_LIMIT))

    def test_rejects_sampled_workspace_overrun(self):
        self.assertEqual(self.probe("disk"), exit_code(Code.WORKSPACE_LIMIT))

    def test_rejects_sampled_process_rss_overrun(self):
        self.assertEqual(self.probe("ram"), exit_code(Code.MEMORY_LIMIT))
