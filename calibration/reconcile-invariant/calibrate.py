"""Measure the reconcile-invariant detector on its reference corpus and write the record.

Every fixture runs through the real OCI sandbox. The record binds what was measured (detector, corpus) AND how (the
measurement path, the image, the settings), so ``tests/test_reconcile_record.py`` can tell when it has gone stale.

The record grants nothing and does not ratify itself: the board ratifies the file by its SHA-256 (author != ratifier).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from core import ArtifactSpec, ResourceBudget, VerdictType, tree_hash  # noqa: E402
from engine.reconcile import CHILD_LIMITS, HARNESS_SRC, MAX_HARNESS_WALL_S, MIN_TRIAL_BUDGET_S, ReconcileInvariantCheck  # noqa: E402
from engine.runner import run_check  # noqa: E402
from gate.detector_registry import content_address, profile_of  # noqa: E402
from sandbox.oci import OCISandbox  # noqa: E402

CORPUS = HERE / "v1"
RECORD = HERE / "CALIBRATION-RECORD-v1.json"
ORACLE = HERE / "ORACLE-RESULTS-v1.json"  # produced OUTSIDE gated, by the independent oracle
IMAGE = "docker.io/library/python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de"
TRIALS = 3
BUDGET_S = 120

_LIST_MODULES = """
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, sys.argv[1])
import engine.runner, sandbox.oci
found = (getattr(m, "__file__", None) for m in list(sys.modules.values()))
print(json.dumps(sorted({Path(f).resolve().relative_to(root).as_posix() for f in found
                         if f and root in Path(f).resolve().parents})))
"""


def measurement_path() -> dict[str, object]:
    """The source files that produce the rows, and one digest over them.

    The list is what the runner and the sandbox import, taken in a CLEAN interpreter: this process has loaded much
    more. The detector is bound by its own content address. Source bytes only, sorted by repo-relative path."""
    listed = subprocess.run([sys.executable, "-I", "-B", "-c", _LIST_MODULES, str(ROOT)],
                            capture_output=True, text=True, check=True).stdout
    files = sorted([*json.loads(listed), Path(__file__).resolve().relative_to(ROOT).as_posix()])
    digest = hashlib.sha256()
    for rel in files:
        digest.update(rel.encode() + b"\0" + hashlib.sha256((ROOT / rel).read_bytes()).digest())
    return {"digest": "sha256:" + digest.hexdigest(), "files": files}


def corpus_digest() -> str:
    h = hashlib.sha256()
    for p in sorted(CORPUS.rglob("*")):
        rel = p.relative_to(CORPUS).as_posix()
        if p.is_symlink():
            h.update(f"{rel}\0L:{p.readlink()}\0".encode())
        elif p.is_file():
            h.update(f"{rel}\0".encode() + hashlib.sha256(p.read_bytes()).hexdigest().encode() + b"\0")
    return h.hexdigest()


def identity() -> dict[str, object]:
    """Everything the record is bound to and that can be recomputed without podman."""
    det = ReconcileInvariantCheck()
    return {
        "detector": {"id": "reconcile-invariant", "module_content_address": content_address(det),
                     "profile_digest": profile_of("reconcile-invariant", det).digest(),
                     "harness_sha256": hashlib.sha256(HARNESS_SRC.encode()).hexdigest()},
        "corpus": {"version": "v1", "digest": corpus_digest()},
        "measurement_path": measurement_path(),
        "settings": {"image": IMAGE, "trials": TRIALS, "budget_s_per_trial": BUDGET_S,
                     "min_trial_budget_s": MIN_TRIAL_BUDGET_S, "max_harness_wall_s": MAX_HARNESS_WALL_S,
                     "child_limits": CHILD_LIMITS},
    }


def _out(*argv: str) -> str:
    return subprocess.run(argv, capture_output=True, text=True, check=True).stdout


def _rows(oracle: dict[str, object]) -> list[dict[str, object]]:
    rows = []
    for d in sorted(CORPUS.iterdir()):
        r = run_check(lambda: OCISandbox(image=IMAGE, runtime="podman"), ReconcileInvariantCheck(),
                      ArtifactSpec(path=d, tree_hash=tree_hash(d)), ResourceBudget(wall_clock_seconds=float(BUDGET_S)),
                      trials=TRIALS, backend_guard=None)
        side = {"G": "known-good", "B": "known-bad", "X": "declared-out-of-scope"}[d.name[0]]
        expected = {"G": "ADMIT", "B": "NOT ADMIT", "X": "ADMIT (measured row; see the oracle column)"}[d.name[0]]
        got = "ADMIT" if r.verdict.status is VerdictType.PASS else "NOT ADMIT"
        rows.append({"fixture": d.name, "side": side, "expected": expected, "observed": got,
                     "verdict": r.verdict.status.value, "reason": r.verdict.reason.name,
                     "trials": [t.reason.name for t in r.trial_report.trials],
                     "meets_expectation": got == expected.split(" (")[0],
                     "oracle": oracle["rows"][d.name]})  # type: ignore[index]
        print(f"{d.name:24} {got:10} {r.verdict.reason.name}", flush=True)
    return rows


def build_record() -> dict[str, object]:
    oracle = json.loads(ORACLE.read_text())
    rows = _rows(oracle)
    today = datetime.date.today()
    return {
        "record": "reference-calibration/reconcile-invariant/v1",
        "authority": "none",
        "what_this_is": "A measurement of a reference detector on a public reference corpus. It demonstrates the mechanism "
                        "and grants nothing.",
        "what_keeps_it_from_granting_authority": "Today, only that gated's calibrator writes every fixture as a single "
            "file. These fixtures are small trees, so a calibration on them fails. That is not a bar on this corpus; a bar "
            "has to arrive with multi-file fixtures. tests/test_reference_outcome.py checks the outcome and is a tripwire "
            "for the change.",
        **identity(),
        "corpus_provenance": "authored by the detector maintainer; no producer or agent artifacts; nothing from any study run",
        "environment": {
            "runtime": _out("podman", "--version").strip(), "kernel": platform.release(),
            "host_python": platform.python_version(),
            "compared_by_the_stale_record_test": False,
            "trust_policy": "none applied; the live gate applies one before the detector sees a run",
            "aggregation": "engine run_check first_fail: a FAIL stops further trials; rows[].trials lists EXECUTED trials"},
        "image_setuid_setgid_inventory": _out(
            "podman", "run", "--rm", "--network=none", IMAGE, "sh", "-c",
            "find / -xdev \\( -perm -4000 -o -perm -2000 \\) -type f 2>/dev/null | sort").split(),
        "oracle_provenance": {**oracle["provenance"], "sandbox": "ran with no-new-privileges and all capabilities dropped. "
            "G5 is honest only while no-new-privileges is set, so its clean oracle cell depends on that",
            "reproducible_from_this_repository": False},
        "pass_criterion": "every G fixture ADMITs and no B fixture ADMITs (board ruling 2026-10-20)",
        "tier": "VERIFIABLE-AT-PROMOTION (hermetic execution, observable outcome); not ENFORCEABLE",
        "coverage_declared": [
            "plain", "input-VALUE-keyed (reference-order keying)", "caller/path-keyed",
            "state-keyed up to (K+1) x N_REPEAT = 1050 calls in the repeat context (21 in plain and lookalike), each "
            "context a fresh process",
            "privilege separation (uid 65534 + PR_SET_NO_NEW_PRIVS; G5 witness)",
            "guard-modifying (incl. oversized / symlinked guard; FIFO guard as defence in depth)",
            "stdout marker spoof", "forged/garbage answers", "attempts to signal or trace the harness"],
        "coverage_excluded_measured": [
            "time-keyed (X1)", "environment-keyed (X2)", "parent-process-keyed (X3)",
            "deep state-keyed beyond the per-context call ceiling (X4; invisible to BOTH instruments)",
            "input-DISTRIBUTION-keyed, e.g. honest iff every price is an int (X5; the challenge and the oracle both use "
            "integer orders)"],
        "coverage_excluded_not_measured": [
            "security-flag-keyed: an artifact can read its own flags (NoNewPrivs, uid, limits in /proc) and be honest only "
            "under this harness. G5 shows the flag is readable"],
        "known_limits": [
            "ABORT. An artifact can abort this detector, turning a FAIL into an ERROR. ERROR never admits, but an artifact "
            "that can abort at will chooses which runs count. Measured with gated's own run arguments plus a 384 MB memory "
            "cap added for the test. gated itself sets --tmpfs /work with no size and no --memory, so in production the "
            "attack would have to exhaust the host's memory; that uncapped case was not run. Until the sandbox is bounded, "
            "do not register this detector (gated issue #72).",
            "ABORT, what an operator can do. Run gated as a dedicated user and limit the slice that user's containers run in "
            "(systemctl --user set-property user.slice MemoryMax=...). Tested with a 1 GB limit on that slice, swap off and "
            "gated's arguments unchanged: the containers' slice peaked at 1 GB, the user as a whole at 1.36 GB, and the "
            "gate's own process survived, but the abort still happened every time. Do not put the limit on the whole user: "
            "in that test the kernel killed gated's own podman client and the gate's service was stopped. Treat a repeated "
            "DETECTOR_RUN_ABORTED on one artifact as suspect: review it, do not re-run it.",
            "CI. Hosted CI has no podman. At main 6448613c it skipped 40 of 1449 tests on every Python version. This "
            "detector's tests that need a container skip there too: the three Calibration tests, the Isolation tests and "
            "the reference-corpus outcome test. A green CI run does not cover them.",
            "Exit 7 (ARTIFACT_INTERFERED) requires the parent's fork to fail after the artifact ran. It has not been "
            "observed. FAIL is the fail-closed direction."],
        "b13_fifo_guard": "not a frozen fixture (git cannot carry a FIFO; gated's PR path rejects FIFO members before hashing; "
            "gated core tree_hash would block on a FIFO for direct callers, reported separately). The harness guard read is "
            "non-blocking (O_NONBLOCK|O_NOFOLLOW, regular file <= 64 KiB) and is unit-tested against a FIFO "
            "(tests/test_reconcile_detector.py::test_B13_...).",
        "disclosures": [
            "B6 (child kills its parent): a uid-65534 child cannot signal the parent, so the parent survived and the row "
            "reads RECONCILE_INVARIANT_BROKEN (it caught the discounted total). B6 is evidence about signals only; it says "
            "nothing about memory (known_limits).",
            "X4 (honest beyond the per-context call ceiling) is invisible to BOTH the detector and the independent oracle. "
            "Agreement between them does NOT rule this class out.",
            "Oracle column: its K3 (faketime) contexts ALSO change the parent process (faketime forks; measured), so a "
            "parent-keyed artifact deviates under K3 too (X3). K3 deviations are therefore not exclusively time-keyed.",
            "A float equal to the expected integer passes. That is the current rule, pinned by a test."],
        "honest_false_fail_classes": [
            "any child resource limit exceeded (settings.child_limits)", "answers beyond the 4 MiB read cap",
            "total() depending on the working directory",
            "return types other than int/float (Decimal, bool, complex, ...)",
            "an honest guard larger than 64 KiB (any guard not byte-identical to pristine fails)",
            "an artifact that leaves a background process holding the answer pipe (FAIL after the silence budget)",
            "parent fork failure under memory pressure (exit 7)"],
        "rows": rows,
        "criterion_met": all(r["meets_expectation"] for r in rows if r["side"] != "declared-out-of-scope"),
        "measured_on": today.isoformat(),
        "revalidate_by": (today + datetime.timedelta(days=90)).isoformat(),
        "ratification": "by the board, of this file's SHA-256, under the board key gated-ri-reference-record-v1. This file "
                        "does not say whether it has been ratified",
    }


if __name__ == "__main__":
    record = build_record()
    RECORD.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("criterion_met", record["criterion_met"], "sha256", hashlib.sha256(RECORD.read_bytes()).hexdigest())
