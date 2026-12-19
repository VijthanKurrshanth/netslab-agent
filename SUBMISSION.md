# Submission package

Assignment: "Code Exercise: Energy-Efficient AI Agent for Evidence-Based Network
Intrusion Investigation", UCD NetsLab. Submitted 20 December 2026.

| Deliverable | Location |
|---|---|
| Report | [`netslab_report.md`](netslab_report.md) |
| Demonstration video | https://drive.google.com/file/d/1gmK67hURerJKZjHg8ZJHTLE6l6qXh9rX/view |
| Code and artefacts | this repository, tag `v1.0-submission` |
| Requirements map | [`docs/requirements_map.md`](docs/requirements_map.md) |
| Sample incident report | [`reports/demo_incident_report.md`](reports/demo_incident_report.md) |
| Sample trace | [`traces/dev/agent_step3_dedda8969d67.jsonl`](traces/dev/agent_step3_dedda8969d67.jsonl) |

## Where each part of the brief is answered

| Part | Report section | Artefacts |
|---|---|---|
| 1 Detector | §3.1, §5, Table 1 | `scripts/train_detector.py`, `reports/detector_validation.json`, `reports/detector_scoring_validation.json` |
| 2 Agent | §3.2, §3.3 | `scripts/agent_step3.py`, `scripts/toolbox.py`, `docs/qwen3-info.txt` |
| 3 Justifications | §3.4, §6, Appendices B and C | `scripts/checks.py`, `traces/`, `reports/eval/claim_audit_sheet.csv` |
| 4 Quality and efficiency | §4, §6, §7, §8 | `reports/eval/`, `reports/eval/variance_floor.json` |
| 5 Video | — | https://drive.google.com/file/d/1gmK67hURerJKZjHg8ZJHTLE6l6qXh9rX/view |
| 6 Report and submission | `netslab_report.md` | this file, `README.md` |

## Reproducing the reported numbers

    uv sync
    uv run python scripts/run_eval_batch.py \
      --manifest manifests/validation_challenge20_seed42.json \
      --split validation --seed 42 --mode guard

The runner refuses to overwrite an existing aggregate or rows file, so move the
current `reports/eval/eval_validation_42_guard.json` and its `.rows.jsonl` aside
before rerunning.