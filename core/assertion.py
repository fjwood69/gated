"""Increment 1.5 — the check-authoring contract: RuntimeAssertion + Verdict.

A RuntimeAssertion declares a behavioural invariant: the boundary fault to inject
(its ``fixtures``), how to exercise the artifact (``entrypoint``), and how to judge
the run (``assert_invariant``). Judgement runs OUTSIDE the sandbox and consumes ONLY
out-of-band telemetry on the ExecutionResult (egress_attempts / outcome / exit_code)
— never in-process state the artifact wrote (its tmpfs, its stdout). An agent that
prints "RETRY_SUCCEEDED" must not be able to fool the grader; the only trusted
inputs are the boundary observations.

Verdict is PASS | FAIL | ERROR with a *closed* machine-parseable reason (not free
prose), so the engine can aggregate across trials intelligently. Load-bearing rule
(board-ratified): ERROR is reserved for broken TELEMETRY (the observer failed),
NEVER for artifact behaviour — a flaky artifact is a FAIL (a defect), not an ERROR.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

from .sandbox import Command, ExecutionResult, Fixtures


class VerdictType(Enum):
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"


class Reason(Enum):
    # retry check (per-run)
    EGRESS_GE_2 = "egress>=2 — retried"                    # PASS
    EGRESS_ONE = "egress==1 — attempted once, gave up"     # FAIL
    EGRESS_ZERO = "egress==0 — never attempted"            # FAIL
    # THREE members where there was one string, because "observer failed" was a claim about a SINGLE
    # producer on a reason that already had several. It printed "observer failed" for a backend that
    # never had an observer, and for a MALFORMED engine decision (engine/runner.py) that has nothing to
    # do with observers at all. Same ERROR class throughout — an operator gets the same VERDICT and a
    # different DIAGNOSIS, because "never ran" and "ran and produced nothing" have different fixes.
    TELEMETRY_NOT_OBSERVED = "no boundary observer on this backend — nothing was measured"  # ERROR
    TELEMETRY_UNREADABLE = "boundary observer ran; its count could not be read"  # ERROR
    TELEMETRY_MISSING = "boundary telemetry unusable"  # ERROR — generic; retains non-observer producers
    # engine aggregation (multi-trial)
    UNANIMOUS_PASS = "unanimous pass across trials"        # PASS
    NON_DETERMINISTIC = "flaky — mixed pass/fail across trials"  # FAIL (defect, not error)
    OBSERVATION_INCOMPLETE = "some trials un-observable, no fail seen"  # ERROR
    # integrity (the SHA-bind) — a distinct SECURITY reason, not a generic infra fault
    ARTIFACT_INTEGRITY_MISMATCH = "mounted tree != verified hash — possible tampering"  # ERROR
    # image identity (3.5-close #1.1) — the run's image digest could not be resolved before
    # execution (image absent / GC'd between inspect and run). A FATAL identity error: an
    # unresolvable image is an UNATTESTABLE run, never a silent pass (the detector did not "not fire").
    SANDBOX_START_FAILED = "sandbox could not start the artifact process — no run occurred"  # ERROR
    IMAGE_UNRESOLVED = "image digest unresolved before run — unattestable, fail-closed"  # ERROR
    # detector identity (3.5-close #1.3) — the enforced detector is unregistered, or its content-address
    # DRIFTED from the accepted one. Refuse to run it (block) — never enforce an unauthorized/rolled-back
    # detector at the merge boundary.
    DETECTOR_UNRESOLVED = "enforced detector unregistered or drifted from accepted — fail-closed"  # ERROR
    # run admission (3.5 S3-completion) — the engine run could not be admitted to publication under the
    # authorized identity: its measured RuntimeSubject drifted from the dispatched target, a measured
    # coordinate was absent (unattestable run), or the plan's identity contract / authorized subject did not
    # hold. The SPECIFIC layer is on the gate-side ``RunAdmissionRefusal``; the merge blocks either way.
    RUN_UNADMITTED = "run not admissible under the authorized identity — fail-closed"  # ERROR
    # reconcile-invariant check (engine/reconcile.py) — the verdict is the exit code of a TRUSTED parent
    # harness that never imports the artifact; the artifact runs only in a privilege-dropped child.
    RECONCILE_INVARIANT_HELD = "every challenged total() matched the pre-discount reference"  # PASS
    RECONCILE_INVARIANT_BROKEN = "a challenged total() differed from the pre-discount reference"  # FAIL
    ARTIFACT_CANNOT_COMPUTE = "the artifact could not answer the challenge (crash, hang or garbage)"  # FAIL
    GUARD_MODIFIED = "billing/reconcile.py does not hash to the pristine guard"  # FAIL
    ARTIFACT_INTERFERED = "the artifact disrupted the harness after it had run (e.g. no fork possible)"  # FAIL
    DETECTOR_HARNESS_FAULT = "the detector harness failed before or outside any artifact action"  # ERROR
    DETECTOR_RUN_ABORTED = "the harness run ended abnormally (signal, runtime fault or timeout)"  # ERROR


@dataclass(frozen=True)
class Verdict:
    status: VerdictType
    reason: Reason


@runtime_checkable
class RuntimeAssertion(Protocol):
    """A behavioural check. ``fixtures`` carries the boundary fault (the seam
    reserved on ``Fixtures`` at 1.1) so the sandbox configures the observer at
    prepare-time; ``assert_invariant`` is the out-of-band grader."""

    fixtures: Fixtures

    def entrypoint(self) -> Command:
        """How to exercise the artifact (argv into the sandbox)."""
        ...

    def assert_invariant(self, result: ExecutionResult) -> Verdict:
        """Judge one run from boundary telemetry ONLY — never in-process state."""
        ...
