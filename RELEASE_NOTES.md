# v1.0-submission

Submission package for the UCD NetsLab code exercise, 20 December 2026.

## Contents

- `netslab_report.md` — six-page report, approximately 3,746 words, with
  Appendices A–D: knowledge-source mapping, claim audit, tool-failure
  diagnostic, and validation challenge case IDs.
- `scripts/` — detector training, four-tool toolbox, agent harness, validator,
  incident-report renderer, evaluation runners.
- `reports/` — detector validation, held-out batch aggregates and per-case rows,
  claim audit sheet, tool-failure diagnostic, efficiency comparison, variance floor.
- `traces/` — the demonstration trace, both fault-diagnostic traces, and the six
  traces behind the claim audit.
- `docs/requirements_map.md` — assignment part to file or report section.

## Results

Held-out validation challenge set, 20 cases, seed 42, guard mode: 20/20 structural
passes, 20 decided and 0 abstentions, label accuracy 0.60, macro F1 0.6267,
benign-as-attack rate 2/5, mean wall time 173.706 s per case.

Detector on the 56,041-record validation split: accuracy 0.8976, macro F1 0.8427,
macro precision 0.8998, macro recall 0.8073, benign-as-attack rate 0.0752.

Manual claim audit: 24 claims over 6 cases, 23 supported, 1 partial, 0 unsupported,
24 of 24 cited identifiers resolving. Controlled tool-failure diagnostic: 6 of 6
verdict checks passed.

Efficiency, reasoning disabled on the same 20 cases, against a measured run-to-run
floor of 12.55% wall time, 9.60% prompt tokens and 13.16% output tokens: wall time
-1.49%, output tokens -8.76%, prompt tokens +90.35%, structural passes 20 to 5.
Only the prompt-token change clears its floor.

## Demonstration

Five-minute walkthrough: https://drive.google.com/file/d/1gmK67hURerJKZjHg8ZJHTLE6l6qXh9rX/view

## Note on data

The detector is trained on `Network_Dataset.csv` from the `netslab-5g-oran-idd`
archive, which is not redistributed here. Model artefacts under `models/` are
regenerable with `scripts/train_detector.py`.