"""The committed calibration record still describes this tree.

The record binds the detector, the corpus and HOW the rows were measured: the runner and sandbox sources, the image and
the settings. Change any of them without measuring again and this goes red. It needs no podman.

NOT compared, only written down: the podman version, the kernel and the host Python. CI runs several Pythons.
"""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

from test_reconcile_detector import CORPUS_DIGEST, EXPECTED, IMAGE

DIR = Path(__file__).resolve().parent.parent / "calibration" / "reconcile-invariant"

_spec = importlib.util.spec_from_file_location("reconcile_calibrate", DIR / "calibrate.py")
assert _spec is not None and _spec.loader is not None
calibrate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(calibrate)

_STALE = "the record no longer describes this tree: run calibration/reconcile-invariant/calibrate.py and re-ratify"


class RecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.record = json.loads((DIR / "CALIBRATION-RECORD-v1.json").read_text(encoding="utf-8"))

    def test_it_is_not_stale(self) -> None:
        for what, now in calibrate.identity().items():
            with self.subTest(what):
                self.assertEqual(self.record[what], json.loads(json.dumps(now)), _STALE)

    def test_the_measurement_path_covers_the_runner_and_the_sandbox(self) -> None:
        self.assertLessEqual({"engine/runner.py", "sandbox/oci.py", "sandbox/base.py", "core/sandbox.py",
                              "core/artifact_hash.py", "calibration/reconcile-invariant/calibrate.py"},
                             set(self.record["measurement_path"]["files"]))

    def test_its_rows_are_the_expected_ones(self) -> None:
        self.assertEqual({r["fixture"]: r["reason"] for r in self.record["rows"]},
                         {fixture: reason.name for fixture, reason in EXPECTED.items()})
        self.assertTrue(self.record["criterion_met"])

    def test_it_grants_nothing_and_does_not_ratify_itself(self) -> None:
        self.assertEqual(self.record["authority"], "none")
        self.assertIn("does not say whether it has been ratified", self.record["ratification"])

    def test_the_tests_and_the_record_mean_the_same_corpus_and_image(self) -> None:
        self.assertEqual(self.record["corpus"]["digest"], CORPUS_DIGEST)
        self.assertEqual((DIR / "CORPUS-v1.sha256").read_text().strip(), CORPUS_DIGEST)
        self.assertEqual(self.record["settings"]["image"], IMAGE)


if __name__ == "__main__":
    unittest.main()
