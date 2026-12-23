"""The reconcile harness's PARENT logic: how it reads answers, ranks failures, shares time and refuses to run unisolated.

Drives the real ``HARNESS_SRC`` in a subprocess with only the child, or the whole context, replaced. Needs no container
and no root, so hosted CI runs it. What the child can and cannot do is tested in ``test_reconcile_isolation.py``.

``sweep()`` is replaced as well. The real one signals every uid-65534 process it can see: right inside the container,
wrong on a shared host. The replacement signals only the child it started.
"""
from __future__ import annotations

import json
import subprocess
import sys
import unittest

from engine import reconcile

SRC = reconcile.HARNESS_SRC
_SPLIT = "\ntry:\n    main()"
BODY, TAIL = SRC.split(_SPLIT)[0], _SPLIT + SRC.split(_SPLIT)[1]

_CHILD_STUB = '''
def sweep(pid):
    try:
        if os.getpgid(pid) == pid:
            os.killpg(pid, signal.SIGKILL)
        else:
            os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass
def _child(reply):
    def child(ctx, reps, sub, rfd, wfd):
        os.setsid()
        cases = json.loads(os.fdopen(rfd, "rb").read().decode())
        reply(cases, reps, wfd)
        os._exit(0)
    return child
def _send(wfd, answers):
    with os.fdopen(wfd, "wb") as w:
        w.write(json.dumps(answers).encode())
HONEST = lambda cases, reps, wfd: _send(wfd, [[sum(i)] * reps for i, _ in cases])
SHOW = lambda cases, reps, wfd: (os.write(2, json.dumps(cases).encode()), HONEST(cases, reps, wfd))
'''

_MAIN_STUB = '''
os.getuid = lambda: 0
CALLS = []
class _L:
    def prctl(self, *a):
        CALLS.append(a)
        return 0
ctypes.CDLL = lambda *_: _L()
guard_ok = lambda: True
'''


def _run(code: str, *, tail: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", "-c", BODY + _CHILD_STUB + code + (TAIL if tail else "")],
                          capture_output=True, text=True, timeout=60)


class HarnessShape(unittest.TestCase):
    def test_the_splice_point_is_unique(self) -> None:
        """Every test here cuts HARNESS_SRC at this point. If it moved, they would test something else."""
        self.assertEqual(SRC.count(_SPLIT), 1)
        self.assertEqual(BODY + TAIL, SRC)


class ParentReadsAnswers(unittest.TestCase):
    """One context through the real run_context(), with a stand-in child that answers as told. Expected values are
    written out here, never read from the module under test."""

    def _rc(self, reply: str, *, pre: str = "", reps: int = 1) -> str:
        p = _run(f"{pre}\nchild = _child({reply})\nprint(run_context('plain', {reps}, 'r', False, 10.0)[0])")
        self.assertEqual(p.stderr, "")
        return p.stdout.strip()

    def test_honest_answers_pass(self) -> None:
        self.assertEqual(self._rc("HONEST", reps=3), "0")

    def test_an_equal_float_passes(self) -> None:
        """The current rule, pinned so that changing it is a decision."""
        self.assertEqual(self._rc("lambda c, r, w: _send(w, [[float(sum(i))] * r for i, _ in c])"), "0")

    def test_one_wrong_repeat_is_broken(self) -> None:
        self.assertEqual(self._rc("lambda c, r, w: _send(w, [[sum(i)] * (r - 1) + [-1] for i, _ in c])", reps=3), "3")

    def test_an_empty_answer_list_is_refused(self) -> None:
        self.assertEqual(self._rc("lambda c, r, w: _send(w, [])"), "4")

    def test_empty_repeats_are_refused(self) -> None:
        self.assertEqual(self._rc("lambda c, r, w: _send(w, [[] for _ in c])"), "4")

    def test_a_json_true_is_not_the_number_one(self) -> None:
        ones = "class _R(random.Random):\n    def randint(self, a, b):\n        return 1\nrandom.Random = _R\n"
        self.assertEqual(self._rc("HONEST", pre=ones), "0")  # control: the forced challenge is answerable
        self.assertEqual(
            self._rc("lambda c, r, w: _send(w, [[True if sum(i) == 1 else sum(i)] * r for i, _ in c])", pre=ones), "3")

    def test_a_numeric_string_is_refused(self) -> None:
        self.assertEqual(self._rc("lambda c, r, w: _send(w, [[str(sum(i))] * r for i, _ in c])"), "3")

    def test_a_flood_is_cut_off_early(self) -> None:
        p = _run("def f(c, r, w):\n    while True:\n        os.write(w, b'[' * 65536)\nchild = _child(f)\n"
                 "rc, spent = run_context('plain', 1, 'r', False, 15.0)\nprint(rc, spent < 10)")
        self.assertEqual(p.stdout.strip(), "4 True")

    def test_one_context_cannot_take_the_whole_budget(self) -> None:
        p = _run("DEADLINE = 1\nchild = _child(lambda c, r, w: time.sleep(30))\n"
                 "rc, spent = run_context('plain', 1, 'r', False, 15.0)\nprint(rc, spent < 10)")
        self.assertEqual(p.stdout.strip(), "4 True")


class TheChallenge(unittest.TestCase):
    def _challenge(self, pre: str = "") -> tuple[list[list[object]], str]:
        p = _run(f"{pre}\nchild = _child(SHOW)\nrun_context('plain', 1, 'r', False, 10.0)\nprint(globals().get('N'))")
        return json.loads(p.stderr), p.stdout.strip()

    def test_two_runs_draw_different_challenges(self) -> None:
        self.assertNotEqual(self._challenge()[0], self._challenge()[0])

    def test_its_shape_and_its_entropy(self) -> None:
        cases, asked = self._challenge("_u = os.urandom\nN = []\nos.urandom = lambda n: (N.append(n), _u(n))[1]")
        self.assertEqual(asked, "[32]")
        self.assertEqual(cases[0], [[100, 50], 20])
        self.assertEqual(len(cases), 21)
        self.assertEqual(SRC.count("[[rng.randint(1, 500) for _ in range(rng.randint(1, 5))], rng.randint(0, 100)]"), 1)


class ParentDecides(unittest.TestCase):
    """The real main(), with run_context() returning scripted (code, seconds) results."""

    def _main(self, results: list[tuple[int, float]], extra: str = "") -> tuple[int, list[list[object]]]:
        code = (_MAIN_STUB + f"_R = iter({results!r})\nSEEN = []\n"
                "def run_context(ctx, reps, sub, ran, left):\n"
                "    os.write(2, json.dumps([ctx, reps, sub, left, ran]).encode() + b'\\n')\n"
                "    return next(_R)\n" + extra)
        p = _run(code, tail=True)
        return p.returncode, [json.loads(line) for line in p.stderr.splitlines() if line.startswith("[")]

    def test_all_clean_is_a_pass(self) -> None:
        self.assertEqual(self._main([(0, 1.0)] * 3)[0], 0)

    def test_a_failure_in_the_first_context_is_kept(self) -> None:
        self.assertEqual(self._main([(3, 1.0), (0, 1.0), (0, 1.0)])[0], 3)

    def test_a_measured_deviation_outranks_cannot_compute(self) -> None:
        self.assertEqual(self._main([(4, 1.0), (3, 1.0), (4, 1.0)])[0], 3)

    def test_the_contexts_and_the_shared_silence_budget(self) -> None:
        self.assertEqual(self._main([(0, 15.0)] * 3)[1], [
            ["plain", 1, "r", 40.0, False],
            ["lookalike", 1, "svc/ledger_runner", 25.0, True],
            ["repeat", 50, "r", 10.0, True]])

    def test_it_refuses_to_run_unisolated(self) -> None:
        for what, extra, want in (
                ("not root", "os.getuid = lambda: 1000\n", 5),
                ("no-new-privs refused", "_L.prctl = lambda self, o, *a: -1 if o == 38 else 0\n", 5),
                ("undumpable refused", "_L.prctl = lambda self, o, *a: -1 if o == 4 else 0\n", 5),
                ("guard modified", "guard_ok = lambda: False\n", 6)):
            with self.subTest(what):
                code, contexts = self._main([(0, 1.0)] * 3, extra)
                self.assertEqual((code, contexts), (want, []))

    def test_the_isolation_calls_are_exact(self) -> None:
        seen = self._main([(0, 1.0)] * 3, "import atexit\n"
                          "atexit.register(lambda: os.write(2, json.dumps(CALLS).encode() + b'\\n'))\n")[1]
        self.assertEqual(seen[-1], [[4, 0, 0, 0, 0], [38, 1, 0, 0, 0]])

    def test_a_fault_with_nothing_measured_is_never_a_pass(self) -> None:
        self.assertEqual(self._main([])[0], 5)

    def test_a_late_fault_keeps_a_measured_fail(self) -> None:
        self.assertEqual(self._main([(3, 1.0)])[0], 3)

    def test_stop_signals_do_not_lose_the_verdict(self) -> None:
        for sig in ("SIGTERM", "SIGINT", "SIGHUP", "SIGPIPE"):
            with self.subTest(sig):
                self.assertEqual(self._main([(3, 1.0), (0, 1.0), (0, 1.0)], "_rc = run_context\ndef run_context(*a):\n"
                                            f"    os.kill(os.getpid(), signal.{sig})\n    return _rc(*a)\n")[0], 3)


if __name__ == "__main__":
    unittest.main()
