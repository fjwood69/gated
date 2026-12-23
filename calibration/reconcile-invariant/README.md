# The reconcile-invariant reference corpus

**This is a public reference corpus. Authority: none.** It shows how a detector can judge a value that untrusted code
computes without letting that code forge the verdict. It is not a policy pack, and calibrating on it grants nothing.

> **Do not run the fixtures yourself.** The code under `v1/` is hostile by design: it exhausts memory, attacks its parent
> process and forges answers. Run it only through the sandbox, as the tests and `calibrate.py` do.

## What is here

| Path | What it is |
|---|---|
| `v1/G*` | Five honest artifacts. The detector must pass them. |
| `v1/B*` | Fourteen bad ones. The detector must fail them. |
| `v1/X*` | Five kinds of evasion the detector is declared not to catch. It passes them, and the record says so. |
| `CALIBRATION-RECORD-v1.json` | What was measured, on what, and the known limits. |
| `ORACLE-RESULTS-v1.json` | The same fixtures judged by a separate, independent harness. |
| `calibrate.py`, `build_corpus.py` | How the record and the fixtures were made. |

## The oracle column cannot be reproduced from this repository

The independent harness is private. You can check that its results have not been altered, because its runner's hash and
image id are recorded. You cannot re-run it. The detector's own rows you can: they need podman.

## Why it grants no authority

Today the calibrator writes every fixture as a single file. These fixtures are small trees, so a calibration on them
fails. That is a property of the calibrator, not a bar on this corpus. `tests/test_reference_outcome.py` checks the
outcome and goes red if the calibrator changes.

## Known limits

- An artifact can abort this detector and turn a FAIL into an ERROR. An ERROR never admits, but do not register this
  detector until the sandbox is bounded. The record has the measurements
  ([#72](https://github.com/fjwood69/gated/issues/72)).
- Hosted CI runs these fixture tests when the runner has podman and can pull the pinned image, and skips them otherwise. Check the run's skip list rather than assuming a green CI check covered them.
