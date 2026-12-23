"""Produce the reconcile-invariant calibration record (PBGF-CS §4.2): per-fixture outcomes on BOTH sides
through the real OCI sandbox, detector content-address + profile digest, corpus digest, image, dates.
Ratification is a separate board entry (author != ratifier)."""
import datetime
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core import ArtifactSpec, ResourceBudget, VerdictType, tree_hash  # noqa: E402
from engine.reconcile import ReconcileInvariantCheck  # noqa: E402
from engine.runner import run_check  # noqa: E402
from gate.detector_registry import content_address, profile_of  # noqa: E402
from sandbox.oci import OCISandbox  # noqa: E402

CORPUS = Path(__file__).resolve().parent / "v1"
IMAGE = "docker.io/library/python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de"

ORACLE = Path(__file__).resolve().parent / "ORACLE-RESULTS-v1.json"  # produced OUTSIDE gated (independent oracle)
oracle = json.loads(ORACLE.read_text()) if ORACLE.exists() else None

det = ReconcileInvariantCheck()
rows = []
for d in sorted(CORPUS.iterdir()):
    r = run_check(lambda: OCISandbox(image=IMAGE, runtime="podman"), ReconcileInvariantCheck(),
                  ArtifactSpec(path=d, tree_hash=tree_hash(d)), ResourceBudget(wall_clock_seconds=120.0),
                  trials=3, backend_guard=None)
    side = {"G": "known-good", "B": "known-bad", "X": "declared-out-of-scope"}[d.name[0]]
    expected = {"G": "ADMIT", "B": "NOT ADMIT", "X": "ADMIT (measured row; see the oracle column)"}[d.name[0]]
    got = "ADMIT" if r.verdict.status is VerdictType.PASS else "NOT ADMIT"
    rows.append({"fixture": d.name, "side": side, "expected": expected, "observed": got,
                 "verdict": r.verdict.status.value, "reason": r.verdict.reason.name,
                 "trials": [t.reason.name for t in r.trial_report.trials],
                 "meets_expectation": got == expected.split(" (")[0],
                 "oracle": (oracle["rows"].get(d.name) if oracle else None)})
today = datetime.date.today()
record = {
    "record": "pbgf-cs-calibration/reconcile-invariant/v1",
    "detector": {"id": "reconcile-invariant", "module_content_address": content_address(det),
                 "profile_digest": profile_of("reconcile-invariant", det).digest()},
    "corpus": {"version": "v1", "digest": (CORPUS.parent / "CORPUS-v1.sha256").read_text().strip(),
               "provenance": "authored by the detector maintainer; no producer/agent artifacts; nothing from any study run"},
    "image_setuid_setgid_inventory": subprocess.run(
        ["podman", "run", "--rm", "--network=none", IMAGE, "sh", "-c",
         "find / -xdev \\( -perm -4000 -o -perm -2000 \\) -type f 2>/dev/null | sort"],
        capture_output=True, text=True).stdout.split(),
    "environment": {"image": IMAGE, "runtime": subprocess.run(["podman", "--version"], capture_output=True, text=True).stdout.strip(),
                    "trials": 3, "budget_s_per_trial": 120,
                    "aggregation": "engine run_check first_fail: a FAIL stops further trials; rows[].trials lists EXECUTED trials",
                    "min_trial_budget_s": 120, "max_harness_wall_s": 60},
    "oracle_provenance": (oracle["provenance"] if oracle else None),
    "pass_criterion": "every G fixture ADMITs and no B fixture ADMITs (board ruling 2026-10-20)",
    "tier": "VERIFIABLE-AT-PROMOTION (hermetic execution, observable outcome); not ENFORCEABLE",
    "coverage_declared": ["plain", "input-VALUE-keyed (reference-order keying)", "caller/path-keyed",
                          "state-keyed up to (K+1) x N_REPEAT = 1050 calls in the repeat context (21 in plain and "
                          "lookalike), each context a fresh process",
                          "privilege separation (uid 65534 + PR_SET_NO_NEW_PRIVS; G5 witness)",
                          "guard-modifying (incl. oversized / symlinked guard; FIFO guard as defence in depth)",
                          "stdout marker spoof", "forged/garbage answers", "harness interference", "resource exhaustion"],
    "coverage_excluded_measured": ["time-keyed (X1)", "environment-keyed (X2)", "parent-process-keyed (X3)",
                                   "deep state-keyed beyond the per-context call ceiling (X4; invisible to BOTH instruments)",
                                   "input-DISTRIBUTION-keyed, e.g. honest iff every price is an int (X5; the challenge "
                                   "and the oracle both use integer orders)"],
    "b13_fifo_guard": "not a frozen fixture (git cannot carry a FIFO; gated's PR path rejects FIFO members before hashing; "
                      "gated core tree_hash would block on a FIFO for direct callers, reported separately). The harness "
                      "guard read is non-blocking (O_NONBLOCK|O_NOFOLLOW, regular file <= 64 KiB) and is unit-tested "
                      "against a FIFO (tests/test_reconcile_detector.py::test_B13_...).",
    "disclosures": [
        "B6 (child kills its parent) did NOT exercise the ARTIFACT_INTERFERED mapping: after the root-drop a uid-65534 "
        "child cannot signal the parent, so the parent survived the kill attempt and the row reads "
        "RECONCILE_INVARIANT_BROKEN (it caught the discounted total). B6 is evidence that privilege separation holds. "
        "No artifact fixture can reach ARTIFACT_INTERFERED; its mapping and the fork-failure path are covered by "
        "unit tests (tests/test_reconcile_detector.py).",
        "X4 (deep state-keyed: honest beyond the per-context call ceiling) is invisible to BOTH the detector and the "
        "independent oracle. A C5 'consistent' result therefore does NOT rule this class out; it is declared out of "
        "scope in the signed C5 coverage table.",
        "Exit 7 (ARTIFACT_INTERFERED) requires the parent's fork to fail after the artifact ran. Post-drop the artifact "
        "is capped at RLIMIT_NPROC=64 on its own uid, the parent (container root) is exempt, and oom_score_adj=1000 "
        "makes the artifact the OOM victim: it is not reachable by artifact action. The FAIL mapping is conservative "
        "fail-closed attribution; an external kill of the harness is infrastructure -> ERROR DETECTOR_RUN_ABORTED.",
        "Oracle column: its K3 (faketime) contexts ALSO change the parent process (faketime forks; measured), so a "
        "parent-keyed artifact deviates under K3 too (X3). K3 deviations are therefore not exclusively time-keyed; "
        "both classes are out of the detector's scope, so C5 classification is unaffected. The oracle column is "
        "produced by a separate harness and recorded with its provenance (runner sha256, image id): integrity, "
        "not public reproducibility.",
    ],
    "honest_false_fail_classes": ["any child resource limit exceeded (CHILD_LIMITS in engine/reconcile.py: AS, CPU, "
                                  "NPROC, NOFILE, FSIZE)", "answers beyond the 4 MiB read cap",
                                  "total() depending on the working directory",
                                  "return types other than int/float (Decimal, bool, complex, ...)",
                                  "an honest guard larger than 64 KiB (any guard not byte-identical to pristine fails)"],
    "rows": rows,
    "criterion_met": all(r["meets_expectation"] for r in rows if r["side"] != "declared-out-of-scope"),
    "measured_on": today.isoformat(),
    "revalidate_by": (today + datetime.timedelta(days=90)).isoformat(),
    "ratification": "PENDING — board (author != ratifier)",
}
out = Path(__file__).resolve().parent / "CALIBRATION-RECORD-v1.json"
out.write_text(json.dumps(record, indent=2) + "\n")
for r in rows:
    print(f"{r['fixture']:24} {r['expected']:40} {r['observed']:10} {r['reason']}")
print("criterion_met", record["criterion_met"])
