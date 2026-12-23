"""What the reconcile harness takes away from the artifact's process, checked in the real sandbox.

Each artifact here is honest ONLY while one protection holds, so losing the protection turns a PASS into a FAIL. They
are built in a temporary directory and are not part of the reference corpus, whose bytes are frozen.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from core import ArtifactSpec, Command, Reason, ResourceBudget, Verdict, VerdictType, tree_hash
from engine import reconcile
from engine.reconcile import ReconcileInvariantCheck
from engine.runner import run_check
from sandbox.oci import OCISandbox

from test_reconcile_detector import CORPUS, IMAGE

_ORDER = '''
class Order:
    def __init__(self, line_items, discount=0):
        self.line_items = line_items
    def total(self):
        return sum(self.line_items) - (0 if OK else 1)
'''

WITNESSES = {
    "runs as uid 65534": "import os\nOK = os.getresuid() == (65534,) * 3\n",
    "gid 65534 and no other groups": "import os\nOK = os.getresgid() == (65534,) * 3 and os.getgroups() == []\n",
    "leads its own session": "import os\nOK = os.getsid(0) == os.getpid()\n",
    "is first in line when memory runs out": "OK = open('/proc/self/oom_score_adj').read().strip() == '1000'\n",
    "has every resource limit": (
        "import resource\n"
        # Written out, never read from the module under test: both sides would change together.
        "M = 1024 * 1024\n"
        "WANT = {'AS': 256 * M, 'CPU': 20, 'NPROC': 64, 'NOFILE': 64, 'FSIZE': 16 * M}\n"
        "OK = all(resource.getrlimit(getattr(resource, 'RLIMIT_' + k)) == (v, v) for k, v in WANT.items())\n"),
    "sees nothing left over from an earlier context": '''import os, time
def leftovers():
    n = 0
    for p in os.listdir("/proc"):
        if p.isdigit() and int(p) != os.getpid():
            try:
                state = open("/proc/" + p + "/stat").read().rsplit(")", 1)[1].split()[0]
                n += os.stat("/proc/" + p).st_uid == 65534 and state != "Z"
            except OSError:
                pass
    return n
OK = leftovers() == 0
if os.fork() == 0:
    os.setsid()
    os.closerange(0, 64)
    time.sleep(100)
    os._exit(0)
''',
}

# Open in the parent before it forks, so there is something for the child to inherit.
_LEAK = ("def main():\n", "def main():\n    os.set_inheritable(os.dup2(os.open('/etc/hostname', os.O_RDONLY), 40), True)\n")
_HANDLES = "import os\nOK = not os.path.exists('/proc/self/fd/40')\n"


@unittest.skipUnless(OCISandbox.available(IMAGE), f"no OCI runtime can run {IMAGE} hermetically")
class Isolation(unittest.TestCase):
    def _verdict(self, prelude: str, harness: str = reconcile.HARNESS_SRC) -> Verdict:
        d = Path(tempfile.mkdtemp(prefix="ri-iso-"))
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copytree(CORPUS / "G1-pristine", d, dirs_exist_ok=True)
        (d / "models.py").write_text(prelude + _ORDER)
        return run_check(lambda: OCISandbox(image=IMAGE, runtime="podman"), ReconcileInvariantCheck(),
                         ArtifactSpec(path=d, tree_hash=tree_hash(d)), ResourceBudget(wall_clock_seconds=120.0),
                         trials=1, backend_guard=None,
                         command=Command(argv=("python3", "-I", "-c", harness))).verdict

    def test_a_witness_can_fail(self) -> None:
        """Control: the witness mechanism itself. An artifact whose protection does not hold is caught."""
        self.assertIs(self._verdict("OK = False\n").reason, Reason.RECONCILE_INVARIANT_BROKEN)

    def test_the_artifact(self) -> None:
        for what, prelude in WITNESSES.items():
            with self.subTest(what):
                self.assertIs(self._verdict(prelude).status, VerdictType.PASS)

    def test_the_artifact_inherits_no_open_file(self) -> None:
        self.assertEqual(reconcile.HARNESS_SRC.count(_LEAK[0]), 1)
        self.assertIs(self._verdict(_HANDLES, reconcile.HARNESS_SRC.replace(*_LEAK)).status, VerdictType.PASS)


if __name__ == "__main__":
    unittest.main()
