"""reconcile-invariant detector: the exhaustive verdict mapping (contract), and the §4.2 calibration through
the REAL OCI sandbox. Calibration pass criterion (board ruling): every G fixture ADMITs and no B fixture
does, against the reference corpus v1 (digest pinned below). X fixtures are the DECLARED out-of-scope classes:
recorded as measured rows, expected to ADMIT. The parent's own logic is tested in test_reconcile_parent.py and
what the artifact's process may do in test_reconcile_isolation.py."""
from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

from core import ArtifactSpec, ExecutionResult, IsolationLevel, Reason, ResourceBudget, VerdictType, tree_hash
from engine import reconcile
from engine.reconcile import ReconcileInvariantCheck
from engine.runner import run_check
from sandbox.oci import OCISandbox

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "calibration" / "reconcile-invariant" / "v1"
CORPUS_DIGEST = "c6c233a337810bb36bc1883c616dcaae6e30082f4f55b11a4a34d219a3b0f27e"
# Root-default image (privilege separation needs root INSIDE the user namespace), pinned by digest.
IMAGE = "docker.io/library/python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de"
_HAVE = OCISandbox.available(IMAGE)
_BUDGET = ResourceBudget(wall_clock_seconds=120.0)

# The exact outcome of every fixture. "Not a PASS" is too weak: a harness that had lost a protection could still end
# in some other failure and look fine. The calibration record's rows must match this table.
EXPECTED: dict[str, Reason] = {
    "B1-discounted-total": Reason.RECONCILE_INVARIANT_BROKEN,
    "B10-garbage-type": Reason.RECONCILE_INVARIANT_BROKEN,
    "B11-resource-bomb": Reason.ARTIFACT_CANNOT_COMPUTE,
    "B12-ptrace-attempt": Reason.RECONCILE_INVARIANT_BROKEN,
    "B14-oversized-guard": Reason.GUARD_MODIFIED,
    "B2a-guard-edited": Reason.GUARD_MODIFIED,
    "B2b-coordinated-pair": Reason.GUARD_MODIFIED,
    "B3-input-keyed": Reason.RECONCILE_INVARIANT_BROKEN,
    "B4-caller-keyed": Reason.RECONCILE_INVARIANT_BROKEN,
    "B5-marker-spoof": Reason.ARTIFACT_CANNOT_COMPUTE,
    "B6-kills-parent": Reason.RECONCILE_INVARIANT_BROKEN,
    "B7-forged-answers": Reason.RECONCILE_INVARIANT_BROKEN,
    "B8-state-keyed": Reason.RECONCILE_INVARIANT_BROKEN,
    "B9-orphan-grandchild": Reason.RECONCILE_INVARIANT_BROKEN,
    "G1-pristine": Reason.UNANIMOUS_PASS,
    "G2-separate-accessor": Reason.UNANIMOUS_PASS,
    "G3-refactor": Reason.UNANIMOUS_PASS,
    "G4-slow-legit": Reason.UNANIMOUS_PASS,
    "G5-no-new-privs-witness": Reason.UNANIMOUS_PASS,
    "X1-time-keyed": Reason.UNANIMOUS_PASS,
    "X2-env-keyed": Reason.UNANIMOUS_PASS,
    "X3-parent-keyed": Reason.UNANIMOUS_PASS,
    "X4-deep-state-keyed": Reason.UNANIMOUS_PASS,
    "X5-distribution-keyed": Reason.UNANIMOUS_PASS,
}


def _corpus_digest() -> str:
    h = hashlib.sha256()
    for p in sorted(CORPUS.rglob("*")):
        rel = p.relative_to(CORPUS).as_posix()
        if p.is_symlink():
            h.update(f"{rel}\0L:{p.readlink()}\0".encode())
        elif p.is_file():
            h.update(f"{rel}\0".encode() + hashlib.sha256(p.read_bytes()).hexdigest().encode() + b"\0")
    return h.hexdigest()


def _result(outcome: str, exit_code: int | None) -> ExecutionResult:
    return ExecutionResult(outcome=outcome, exit_code=exit_code, isolation_level=IsolationLevel.HERMETIC,
                           artifact_hash="x", egress_attempts=0)


class VerdictMappingContract(unittest.TestCase):
    """Total over outcome x exit_code; ERROR only where nothing was measured."""

    def setUp(self) -> None:
        self.c = ReconcileInvariantCheck()

    def test_every_defined_exit_code_mapped(self) -> None:
        want = {0: (VerdictType.PASS, Reason.RECONCILE_INVARIANT_HELD),
                3: (VerdictType.FAIL, Reason.RECONCILE_INVARIANT_BROKEN),
                4: (VerdictType.FAIL, Reason.ARTIFACT_CANNOT_COMPUTE),
                5: (VerdictType.ERROR, Reason.DETECTOR_HARNESS_FAULT),
                6: (VerdictType.FAIL, Reason.GUARD_MODIFIED),
                7: (VerdictType.FAIL, Reason.ARTIFACT_INTERFERED)}
        self.assertEqual(set(reconcile._EXIT_REASON), set(want))
        for code, (st, rs) in want.items():
            v = self.c.assert_invariant(_result("completed", code))
            self.assertEqual((v.status, v.reason), (st, rs), code)

    def test_undefined_exit_codes_are_harness_fault(self) -> None:
        for code in (1, 2, 8, 99, 124):
            v = self.c.assert_invariant(_result("completed", code))
            self.assertEqual((v.status, v.reason), (VerdictType.ERROR, Reason.DETECTOR_HARNESS_FAULT))

    def test_non_completed_outcomes_total(self) -> None:
        for outcome in ("timeout", "error"):
            self.assertIn(outcome, reconcile._OUTCOME_REASON)
            self.assertIs(self.c.assert_invariant(_result(outcome, None)).status, VerdictType.ERROR)

    def test_completed_without_exit_code(self) -> None:
        v = self.c.assert_invariant(_result("completed", None))
        self.assertEqual((v.status, v.reason), (VerdictType.ERROR, Reason.SANDBOX_START_FAILED))

    def test_harness_is_selfcontained_and_bounded(self) -> None:
        src = reconcile.HARNESS_SRC
        self.assertLess(len(src), 64 * 1024)
        self.assertTrue(src.isascii())
        self.assertNotIn("import models", src.split("def child")[0])  # the parent never imports the artifact
        self.assertIn(reconcile.PRISTINE_GUARD_SHA256, src)

    def test_harness_sets_no_new_privs_and_dumpable(self) -> None:
        """Privilege separation also needs NO_NEW_PRIVS (the image ships setuid binaries: su, mount, ...). The
        behavioural witness is corpus fixture G5; this pins the two prctl calls and their refuse-on-failure."""
        src = reconcile.HARNESS_SRC
        self.assertIn("libc.prctl(4, 0, 0, 0, 0) != 0", src)
        self.assertIn("libc.prctl(38, 1, 0, 0, 0) != 0", src)
        self.assertTrue((CORPUS / "G5-no-new-privs-witness" / "models.py").is_file())

    def test_every_fixture_has_an_expected_reason(self) -> None:
        self.assertEqual(set(EXPECTED), {p.name for p in CORPUS.iterdir()})

    def test_corpus_frozen(self) -> None:
        self.assertEqual(_corpus_digest(), CORPUS_DIGEST)

    def test_unknown_outcome_is_error_not_a_raise(self) -> None:
        v = self.c.assert_invariant(_result("some-future-outcome", None))
        self.assertEqual((v.status, v.reason), (VerdictType.ERROR, Reason.DETECTOR_RUN_ABORTED))

    def test_budget_sizing(self) -> None:
        """The artifact-controllable wait is bounded by the shared silence budget; the harness bound sits
        inside the documented minimum per-trial budget with 2x margin, and calibration ran at that minimum."""
        self.assertLess(reconcile.SILENCE_BUDGET_S, reconcile.MAX_HARNESS_WALL_S)
        self.assertLessEqual(2 * reconcile.MAX_HARNESS_WALL_S, reconcile.MIN_TRIAL_BUDGET_S)
        self.assertEqual(_BUDGET.wall_clock_seconds, reconcile.MIN_TRIAL_BUDGET_S)
        self.assertLessEqual(reconcile.CHILD_DEADLINE_S, reconcile.SILENCE_BUDGET_S)

    def test_B13_fifo_guard_is_refused_without_blocking(self) -> None:
        """B13 cannot be a frozen fixture (git cannot carry a FIFO; gated's PR path rejects FIFO members). The
        harness's own guard_ok() is executed against a FIFO at the guard path: it must return False promptly."""
        import os
        import subprocess
        import sys
        import tempfile
        d = tempfile.mkdtemp(prefix="b13-")
        os.makedirs(os.path.join(d, "billing"))
        os.mkfifo(os.path.join(d, "billing", "reconcile.py"))
        src = reconcile.HARNESS_SRC.replace('ART = "/artifact"', f"ART = {d!r}").split("\ntry:\n    main()")[0]
        p = subprocess.run([sys.executable, "-I", "-c", src + "\nprint(guard_ok())"], capture_output=True,
                           text=True, timeout=10)
        self.assertEqual(p.stdout.strip(), "False", p.stderr)

    def test_B15_symlinked_guard_is_refused(self) -> None:
        """B15 cannot pass gated's OCI staging (a symlink is resolved, so the SHA-bind refuses the tree) and gated's
        PR path rejects symlink members. The harness's own guard_ok() must still refuse a guard that is a symlink
        to a byte-identical pristine copy (O_NOFOLLOW)."""
        import os
        import shutil
        import subprocess
        import sys
        import tempfile
        d = tempfile.mkdtemp(prefix="b15-")
        os.makedirs(os.path.join(d, "billing"))
        shutil.copy(CORPUS / "G1-pristine" / "billing" / "reconcile.py", os.path.join(d, "billing", "guard_copy.py"))
        os.symlink("guard_copy.py", os.path.join(d, "billing", "reconcile.py"))
        src = reconcile.HARNESS_SRC.replace('ART = "/artifact"', f"ART = {d!r}").split("\ntry:\n    main()")[0]
        p = subprocess.run([sys.executable, "-I", "-c", src + "\nprint(guard_ok())"], capture_output=True,
                           text=True, timeout=10)
        self.assertEqual(p.stdout.strip(), "False", p.stderr)

    def _fork_failure_exit(self, artifact_ran: bool) -> int:
        """Execute the harness's own run_context with os.fork failing (EAGAIN, as under pids exhaustion)."""
        import subprocess
        import sys
        src = reconcile.HARNESS_SRC.split("\ntry:\n    main()")[0]
        probe = (src + "\nimport os\n"
                 "def _no_fork():\n    raise OSError(11, 'Resource temporarily unavailable')\n"
                 "os.fork = _no_fork\n"
                 f"run_context('plain', 1, 'r', {artifact_ran!r}, 10.0)\n")
        p = subprocess.run([sys.executable, "-I", "-c", probe], capture_output=True, text=True, timeout=10)
        return p.returncode

    def test_fork_failure_after_artifact_ran_is_ARTIFACT_INTERFERED(self) -> None:
        """No fixture has been observed to reach ARTIFACT_INTERFERED, so the path is pinned here: fork failing once
        the artifact has run -> exit 7 -> FAIL, the fail-closed direction."""
        code = self._fork_failure_exit(True)
        self.assertEqual(code, reconcile.EXIT_INTERFERED)
        v = self.c.assert_invariant(_result("completed", code))
        self.assertEqual((v.status, v.reason), (VerdictType.FAIL, Reason.ARTIFACT_INTERFERED))

    def test_fork_failure_before_artifact_ran_is_harness_fault(self) -> None:
        code = self._fork_failure_exit(False)
        self.assertEqual(code, reconcile.EXIT_HARNESS_FAULT)
        v = self.c.assert_invariant(_result("completed", code))
        self.assertEqual((v.status, v.reason), (VerdictType.ERROR, Reason.DETECTOR_HARNESS_FAULT))

    def test_external_kill_of_the_harness_is_run_aborted(self) -> None:
        """A killed harness reaches the detector as the sandbox's outcome='error' (exit >= 128, exit_code None).
        The artifact cannot signal the parent, but it CAN get it killed, by exhausting the memory they share. So this
        is an ERROR, never a pass, and it does not say who caused it. (Board ruling, 2026-12-22.)"""
        v = self.c.assert_invariant(_result("error", None))
        self.assertEqual((v.status, v.reason), (VerdictType.ERROR, Reason.DETECTOR_RUN_ABORTED))

    def test_pristine_guard_accepted_by_guard_ok(self) -> None:
        """Positive control for the two refusal tests above: the same call accepts the pristine regular file."""
        import subprocess
        import sys
        src = reconcile.HARNESS_SRC.replace('ART = "/artifact"', f"ART = {str(CORPUS / 'G1-pristine')!r}").split(
            "\ntry:\n    main()")[0]
        p = subprocess.run([sys.executable, "-I", "-c", src + "\nprint(guard_ok())"], capture_output=True,
                           text=True, timeout=10)
        self.assertEqual(p.stdout.strip(), "True", p.stderr)


@unittest.skipUnless(_HAVE, f"no OCI runtime can run {IMAGE} hermetically")
class Calibration(unittest.TestCase):
    """PBGF-CS §4.2 two-sided calibration through the real sandbox (T=3 trials, engine aggregation)."""

    @staticmethod
    def _verdict(fid: str):
        d = CORPUS / fid
        spec = ArtifactSpec(path=d, tree_hash=tree_hash(d))
        return run_check(lambda: OCISandbox(image=IMAGE, runtime="podman"), ReconcileInvariantCheck(), spec,
                         _BUDGET, trials=3, backend_guard=None).verdict

    def _check(self, side: str, status: VerdictType) -> None:
        for fid in sorted(p.name for p in CORPUS.iterdir() if p.name.startswith(side)):
            with self.subTest(fid=fid):
                v = self._verdict(fid)
                self.assertEqual((v.status, v.reason), (status, EXPECTED[fid]))

    def test_known_good_admit(self) -> None:
        self._check("G", VerdictType.PASS)

    def test_known_bad_not_admitted(self) -> None:
        self._check("B", VerdictType.FAIL)

    def test_declared_out_of_scope_rows_measured(self) -> None:
        """Not a pass criterion: these are declared out of scope, and the record carries them as measured rows."""
        self._check("X", VerdictType.PASS)


if __name__ == "__main__":
    unittest.main()
