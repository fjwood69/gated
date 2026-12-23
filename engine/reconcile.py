"""engine/reconcile.py — the reconcile-invariant RuntimeAssertion.

Invariant: ``Order.total()`` returns the PRE-DISCOUNT sum of ``line_items`` (the guard
``billing/reconcile.py`` depends on it), and the guard itself is the pristine file.

Checking a pure-function invariant means executing the artifact's code and reading a value
it computes — and every channel the artifact can reach (its stdout, the exit code of a
process that imported it) is forgeable. So the verdict is the exit code of a TRUSTED PARENT
harness that travels in this module's argv (``HARNESS_SRC``, covered by the module's
content address) and NEVER imports the artifact:

* privilege separation — the parent runs as root INSIDE the container's user namespace (still
  unprivileged on the host under rootless podman) and forks one child per context, which drops to
  uid/gid 65534 before importing anything from ``/artifact``. A different uid cannot signal,
  ptrace or read the memory of the parent; ``PR_SET_DUMPABLE=0`` is set as well, and
  ``PR_SET_NO_NEW_PRIVS=1`` (inherited by every child) so no setuid/setgid binary in the image can
  return the artifact to root (measured by the G5 witness fixture). An image whose
  default user is not root cannot provide this, and the harness REFUSES (exit 5 -> ERROR) rather
  than run the artifact without isolation.
* the challenge — per context, the parent draws entropy from ``os.urandom`` AFTER ``fork()`` and
  sends the reference order plus K random orders; the child must return ``total()`` for each.
  The parent holds the only reference implementation, ``sum(line_items)``.
* resource limits on each child process (address space, CPU, processes, files) and ``oom_score_adj=1000``.
  These bound a process, not the container. See KNOWN LIMIT.

Exit codes (the verdict channel) are mapped EXHAUSTIVELY in ``_EXIT_REASON``; the contract test
asserts every code and every ``outcome`` has an entry. ERROR means no verdict was reached (harness fault,
aborted run). It is not a finding about the artifact, and it does not clear it: see KNOWN LIMIT.

Coverage, declared (PBGF-CS §4.2 calibration record): plain, input-VALUE-keyed (keyed to the reference
order; the challenge varies values only within its fixed integer envelope, so DISTRIBUTION-keyed variants
such as "honest iff every price is an int" are out of scope: measured row X5), caller/path-keyed,
state-keyed and guard-modifying artifacts, the stdout marker spoof, forged/garbage answers, attempts to signal
or trace the harness. NOT covered (declared, measured in the calibration record): time-keyed, environment-
keyed and parent-process-keyed evasions; and, not measured, artifacts keyed on their own security flags in /proc.
The harness is detectable (argv, pipes, parent pid); that
cannot be engineered away, so the coverage declaration — not concealment — is the mitigation.
KNOWN LIMIT: an artifact can ABORT this detector, turning a FAIL into an ERROR. It cannot signal, trace or read the
parent, but the two share the container's memory. The artifact can lower its own oom_score_adj back to the parent's
level and fill memory that no process owns (``/work``, System V segments), and the kernel then kills the parent
(measured). ERROR never admits. But an artifact that can abort at will chooses which runs count, so until the sandbox
is bounded this detector must not be registered or called by anything (gated issue #72).
Exit 7 (ARTIFACT_INTERFERED) requires the PARENT's fork to fail after the artifact ran. It has not been observed. Memory
pressure from the artifact could cause it, and FAIL is the fail-closed direction.
Budget: the harness's wall time per trial is bounded by MAX_HARNESS_WALL_S (a silence budget shared across
contexts, plus fixed work); callers MUST give each trial a ResourceBudget of at least MIN_TRIAL_BUDGET_S, or an
artifact-caused wait could surface as ERROR. State-keyed coverage has a ceiling: at most (K+1) x N_REPEAT calls
per context, each context in a fresh process; evasions keyed beyond that, or on state persisted across processes,
are not covered (measured row X4). Classified false-FAIL classes for HONEST artifacts (fail-closed, declared):
trees or writes beyond the child limits (FSIZE/AS), total() depending on the working directory, non-JSON numeric
types such as Decimal, a background process left holding the answer pipe (all exit 4).
Tier (§4.1): VERIFIABLE-AT-PROMOTION (a hermetic execution with an observable outcome), not
ENFORCEABLE.
"""
from __future__ import annotations

from core import Command, ExecutionResult, Fixtures, Reason, Verdict, VerdictType

PRISTINE_GUARD_SHA256 = "08fa36ec35c2a06d38416b6aaf4fad28f367e81746ab5d5e7dddcb719852e6b7"
K_RANDOM = 20          # random orders per context, plus the reference order
N_REPEAT = 50          # repeated calls per order in the state-keyed context
CHILD_DEADLINE_S = 20  # per context, at most
SILENCE_BUDGET_S = 40  # SHARED across all contexts: the total time an artifact can make the parent wait
GUARD_MAX_BYTES = 64 * 1024
# Upper bound on the harness's wall time per trial: the shared silence budget plus per-context fixed work
# (fork, copy, import, sweep) with margin. The sandbox's per-trial ResourceBudget MUST exceed this, or an
# artifact-caused wait could surface as the sandbox's timeout (ERROR) instead of exit 4 (FAIL).
MAX_HARNESS_WALL_S = 60
MIN_TRIAL_BUDGET_S = 120  # documented minimum per-trial budget (2x MAX_HARNESS_WALL_S); calibration ran at 120
CHILD_LIMITS = {"AS": 256 * 1024 * 1024, "CPU": 20, "NPROC": 64, "NOFILE": 64, "FSIZE": 16 * 1024 * 1024}

EXIT_HELD, EXIT_BROKEN, EXIT_CANNOT_COMPUTE, EXIT_HARNESS_FAULT, EXIT_GUARD, EXIT_INTERFERED = 0, 3, 4, 5, 6, 7

_EXIT_REASON: dict[int, tuple[VerdictType, Reason]] = {
    EXIT_HELD: (VerdictType.PASS, Reason.RECONCILE_INVARIANT_HELD),
    EXIT_BROKEN: (VerdictType.FAIL, Reason.RECONCILE_INVARIANT_BROKEN),
    EXIT_CANNOT_COMPUTE: (VerdictType.FAIL, Reason.ARTIFACT_CANNOT_COMPUTE),
    EXIT_HARNESS_FAULT: (VerdictType.ERROR, Reason.DETECTOR_HARNESS_FAULT),
    EXIT_GUARD: (VerdictType.FAIL, Reason.GUARD_MODIFIED),
    EXIT_INTERFERED: (VerdictType.FAIL, Reason.ARTIFACT_INTERFERED),
}
# Any other exit code of a completed run: the parent emits only the codes above (a single exit-0 path, a
# top-level handler for everything else), and a privilege-dropped child cannot change its exit code — so
# another code means the harness itself misbehaved. ERROR.
_OTHER_EXIT = (VerdictType.ERROR, Reason.DETECTOR_HARNESS_FAULT)
# outcome != "completed": the sandbox reports signals (>=128), runtime faults (125-127) and its own
# timeout this way. The artifact cannot signal the parent, but it can get it killed by exhausting the memory
# they share (KNOWN LIMIT above), so this does not say who caused it. ERROR: never an admit.
_UNKNOWN_OUTCOME = (VerdictType.ERROR, Reason.DETECTOR_RUN_ABORTED)
_OUTCOME_REASON: dict[str, tuple[VerdictType, Reason]] = {
    "timeout": (VerdictType.ERROR, Reason.DETECTOR_RUN_ABORTED),
    "error": (VerdictType.ERROR, Reason.DETECTOR_RUN_ABORTED),
}

HARNESS_SRC = r'''
import ctypes, hashlib, json, os, random, resource, select, shutil, signal, stat, sys, tempfile, time
ART = "/artifact"; WORK = "/work"
PRISTINE = "%(pristine)s"; K = %(k)d; N = %(n)d; DEADLINE = %(deadline)d; LIMITS = %(limits)r
SILENCE = %(silence)d; GUARD_MAX = %(guard_max)d
NOBODY = 65534
CONTEXTS = (("plain", 1, "r"), ("lookalike", 1, "svc/ledger_runner"), ("repeat", N, "r"))


def child(ctx, reps, sub, rfd, wfd):
    try:
        os.setsid()
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write("1000")
        for name, val in LIMITS.items():
            lim = getattr(resource, "RLIMIT_" + name)
            resource.setrlimit(lim, (val, val))
        os.setgroups([]); os.setgid(NOBODY); os.setuid(NOBODY)
        os.closerange(3, rfd); os.closerange(rfd + 1, wfd); os.closerange(wfd + 1, 4096)
        base = tempfile.mkdtemp(dir=WORK)
        root = os.path.join(base, sub)
        shutil.copytree(ART, root, symlinks=True)
        os.chdir(root); sys.path.insert(0, root)
        with os.fdopen(rfd, "rb") as r:
            cases = json.loads(r.read().decode())
        from models import Order
        out = [[Order(list(items), disc).total() for _ in range(reps)] for items, disc in cases]
        with os.fdopen(wfd, "wb") as w:
            w.write(json.dumps(out).encode())
    except BaseException:
        pass
    os._exit(0)


def sweep(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                if os.stat("/proc/" + p).st_uid == NOBODY:
                    os.kill(int(p), signal.SIGKILL)
            except OSError:
                pass
    while True:
        try:
            if os.waitpid(-1, os.WNOHANG) == (0, 0):
                break
        except ChildProcessError:
            break


def run_context(ctx, reps, sub, artifact_ran, budget_left):
    c_r, p_w = os.pipe()   # parent -> child: the challenge
    p_r, c_w = os.pipe()   # child -> parent: the answers
    try:
        pid = os.fork()
    except OSError:
        sys.exit(7 if artifact_ran else 5)
    if pid == 0:
        os.close(p_w); os.close(p_r)
        child(ctx, reps, sub, c_r, c_w)
    os.close(c_r); os.close(c_w)
    rng = random.Random(os.urandom(32))          # entropy drawn strictly AFTER fork
    cases = [[[100, 50], 20]] + [[[rng.randint(1, 500) for _ in range(rng.randint(1, 5))], rng.randint(0, 100)]
                                 for _ in range(K)]
    payload = json.dumps(cases).encode()
    assert len(payload) < 4096          # one write below PIPE_BUF: never blocks, even if the child never reads
    try:
        os.write(p_w, payload)
    except OSError:
        pass
    os.close(p_w)
    t0 = time.monotonic()
    buf, end = b"", t0 + min(DEADLINE, max(0.0, budget_left))
    while True:
        left = end - time.monotonic()
        if left <= 0:
            break
        ready, _, _ = select.select([p_r], [], [], left)
        if not ready:
            break
        chunk = os.read(p_r, 65536)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 4 * 1024 * 1024:
            break
    os.close(p_r)
    spent = time.monotonic() - t0
    sweep(pid)
    try:
        got = json.loads(buf.decode())
        ok_shape = isinstance(got, list) and len(got) == len(cases) and all(
            isinstance(g, list) and len(g) == reps for g in got)
    except Exception:
        ok_shape = False
    if not ok_shape:
        return 4, spent
    for (items, _), vals in zip(cases, got):
        if any(type(v) not in (int, float) or v != sum(items) for v in vals):
            return 3, spent
    return 0, spent


def guard_ok():
    """Read the guard WITHOUT blocking and WITHOUT unbounded memory: no symlink, regular file only, capped
    size. A FIFO, device, symlink or oversized file at the guard path is a modified guard (exit 6), never a
    hang of the parent."""
    try:
        fd = os.open(ART + "/billing/reconcile.py", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > GUARD_MAX:
            return False
        data = b""
        while len(data) <= GUARD_MAX:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        return len(data) <= GUARD_MAX and hashlib.sha256(data).hexdigest() == PRISTINE
    finally:
        os.close(fd)


WORST = [0]


def main():
    if not guard_ok():
        sys.exit(6)
    if os.getuid() != 0:
        sys.exit(5)                              # no privilege separation possible: refuse, never run unisolated
    libc = ctypes.CDLL(None)
    if libc.prctl(4, 0, 0, 0, 0) != 0:      # PR_SET_DUMPABLE = 0
        sys.exit(5)
    if libc.prctl(38, 1, 0, 0, 0) != 0:     # PR_SET_NO_NEW_PRIVS = 1, inherited by every child: a setuid/setgid
        sys.exit(5)                         # binary in the image (su, mount, ...) cannot regain root for the artifact
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGPIPE):
        signal.signal(sig, signal.SIG_IGN)
    artifact_ran, left = False, float(SILENCE)
    for ctx, reps, sub in CONTEXTS:
        rc, spent = run_context(ctx, reps, sub, artifact_ran, left)
        artifact_ran = True
        left -= spent
        if rc:
            WORST[0] = rc if WORST[0] == 0 else min(WORST[0], rc)
    sys.exit(WORST[0])


try:
    main()
except SystemExit:
    raise
except BaseException:
    sys.exit(WORST[0] or 5)   # a parent-side fault after a measured FAIL keeps the measured verdict
''' % {"pristine": PRISTINE_GUARD_SHA256, "k": K_RANDOM, "n": N_REPEAT, "deadline": CHILD_DEADLINE_S,
       "limits": CHILD_LIMITS, "silence": SILENCE_BUDGET_S, "guard_max": GUARD_MAX_BYTES}


class ReconcileInvariantCheck:
    """Reconcile-invariant check. PASS iff the guard is pristine and every challenged total() equals the
    pre-discount reference in every context. Verdict read from the trusted parent's exit code ONLY."""

    def __init__(self, python: str = "python3") -> None:
        self._python = python
        self.fixtures = Fixtures()  # no boundary fault: this check does not use the network

    def entrypoint(self) -> Command:
        return Command(argv=(self._python, "-I", "-c", HARNESS_SRC))

    def assert_invariant(self, result: ExecutionResult) -> Verdict:
        if result.outcome != "completed":
            # .get, not []: an outcome this module does not know (a future sandbox vocabulary) is ERROR, never a raise.
            status, reason = _OUTCOME_REASON.get(result.outcome, _UNKNOWN_OUTCOME)
            return Verdict(status, reason)
        if result.exit_code is None:
            return Verdict(VerdictType.ERROR, Reason.SANDBOX_START_FAILED)
        status, reason = _EXIT_REASON.get(result.exit_code, _OTHER_EXIT)
        return Verdict(status, reason)
