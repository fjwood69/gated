"""The public reference corpus earns no blocking authority: the outcome, and a tripwire for the change that would end it.

WHAT PROTECTS THIS TODAY is that the calibrator writes every fixture as one ``main.py``. A reference fixture is a small
tree, so it reaches the detector without its guard file and the calibration fails, good and bad alike. That is a
property of the calibrator and not a bar on this corpus. The day fixtures can carry a whole tree, a bar has to arrive
with that change.

Two tests, because neither is enough:

* ``OutcomeTests`` runs the real thing: no pass is persisted and ``ratify_enable`` refuses. It needs podman and the
  pinned image; hosted CI runs it when both are available and skips it otherwise, and it would miss an unpacker for a
  format it does not feed.
* ``TripwireTests`` needs no podman. It goes red when the way fixtures are materialised changes, or when a second
  production route starts to measure detectors.

LIMITS. The tripwire sees ``Fixture``, ``_materialised`` and their production callers only. A change can edit a pin here
along with the code: the dissent on any PR that touches this file or ``_materialised`` says whether the bar landed with
it. Trusted code can also write a pass into the policy store without calibrating at all.
"""
from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import io
import sqlite3
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Callable

from core import ResourceBudget
from core.calibration import Fixture, FixtureLabel
from engine import calibration
from engine.reconcile import ReconcileInvariantCheck
from gate.authority import GovernanceApproval
from gate.backends import guarded_backend
from gate.calibration_store import AdmissionCapability, CalibrationStore, ChangeOp
from gate.detector_registry import profile_of
from gate.gatekeeper import ConfigurationError, ratify_enable, run_calibration
from gate.policy_state import PolicyState
from gate.policy_store import PolicyStore
from gate.trust_policy import resolve_trust_policy
from sandbox.oci import OCISandbox

from test_reconcile_detector import CORPUS, IMAGE

ROOT = Path(__file__).resolve().parent.parent
PRODUCTION = ("core", "engine", "gate", "sandbox", "observe", "cli")

_BAR = ("the way calibration fixtures are materialised has changed. The public reference corpus must not become able to "
        "earn authority: add the bar in this same change, then update this pin")


def _tar(d: Path) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for p in sorted(d.rglob("*")):
            if p.is_file():
                t.add(p, p.relative_to(d).as_posix())
    return buf.getvalue()


CARRIERS: dict[str, Callable[[Path], bytes]] = {
    "models.py alone": lambda d: (d / "models.py").read_bytes(),
    "the whole tree, as a tar": _tar,
}


def _approve(op: str) -> GovernanceApproval:
    return GovernanceApproval(principals=("a", "b"), purpose="test", rationale="test", operation_id=op)


@unittest.skipUnless(OCISandbox.available(IMAGE), f"no OCI runtime can run {IMAGE} hermetically")
class OutcomeTests(unittest.TestCase):
    def test_calibrating_on_the_reference_corpus_enables_nothing(self) -> None:
        # X fixtures are declared out of scope: labelled known-bad, they would fail any calibration on their own.
        fixtures = sorted((d for d in CORPUS.iterdir() if d.name[0] in "GB"), key=lambda d: (d.name[0] != "B", d.name))
        self.assertEqual(len(fixtures), 19)
        detector = ReconcileInvariantCheck()
        bundle = calibration.ResolvedDetector(
            detector, profile_of("reconcile-invariant", detector).digest(), detector.entrypoint())
        make_sandbox, guard = guarded_backend("oci", IMAGE)
        for carrier, payload in CARRIERS.items():
            with self.subTest(carrier), tempfile.TemporaryDirectory() as tmp:
                policies, corpus = PolicyStore(Path(tmp) / "p.db"), CalibrationStore(Path(tmp) / "c.db")
                for d in fixtures:
                    bad = d.name[0] == "B"
                    corpus.append(ChangeOp.ADD_KNOWN_BAD if bad else ChangeOp.ADD_KNOWN_GOOD,
                                  admission=AdmissionCapability(), approval=_approve(d.name), fixture_id=d.name,
                                  set_id="reference", payload=payload(d),
                                  label=FixtureLabel.KNOWN_BAD if bad else FixtureLabel.KNOWN_GOOD)
                policies.transition("p", PolicyState.PENDING_CALIBRATION, approval=_approve("pending"))
                outcome = run_calibration(
                    "p", store=policies, calibration_store=corpus, make_sandbox=make_sandbox,
                    detector_id="reconcile-invariant", resolve=lambda _: bundle,
                    budget=ResourceBudget(wall_clock_seconds=120.0), approval=_approve("calibrate"),
                    set_id="reference", trials=1, backend_guard=guard,
                    trust_policy=resolve_trust_policy("trust-policy:completed-only"))
                self.assertEqual(len(outcome.result.outcomes), 19)
                self.assertIsNone(outcome.calibration_result_ref)
                db = sqlite3.connect(Path(tmp) / "p.db")
                self.addCleanup(db.close)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM calibration_pass").fetchone()[0], 0)
                with self.assertRaises(ConfigurationError):
                    ratify_enable("p", store=policies, approval=_approve("enable"), calibration_result_ref="0" * 64,
                                  pinned_set_version=corpus.set_head("reference"))
                self.assertIsNot(policies.current_state("p"), PolicyState.ENABLED)


def _callers(name: str) -> dict[str, int]:
    """Production modules that CALL ``name``, and how often. Read from the syntax tree, so a mention in a comment or a
    docstring does not count. Tests call these functions directly and are deliberately outside this."""
    found: dict[str, int] = {}
    for package in PRODUCTION:
        for path in sorted((ROOT / package).rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Call) and name in (getattr(node.func, "id", None), getattr(node.func, "attr", None)):
                    rel = path.relative_to(ROOT).as_posix()
                    found[rel] = found.get(rel, 0) + 1
    return found


class TripwireTests(unittest.TestCase):
    def test_a_fixture_carries_one_payload(self) -> None:
        self.assertEqual({f.name for f in dataclasses.fields(Fixture)},
                         {"fixture_id", "label", "payload", "evasion_class"}, _BAR)

    def test_the_materialiser_is_the_single_file_one(self) -> None:
        source = inspect.getsource(calibration._materialised)
        self.assertEqual(hashlib.sha256(source.encode()).hexdigest(),
                         "dd658b0bd121d28025cea4637563c238f62f884d468550f5a15fb2377f23b7e5", _BAR)

    def test_every_measuring_route_goes_through_it(self) -> None:
        self.assertEqual(_callers("_materialised"), {"engine/calibration.py": 1}, _BAR)
        self.assertEqual(_callers("calibrate"), {"gate/acceptance.py": 1, "gate/candidate_measurement.py": 1}, _BAR)


if __name__ == "__main__":
    unittest.main()
