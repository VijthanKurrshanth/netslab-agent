# Energy-Efficient AI Agent for Evidence-Based Network Intrusion Investigation

Submission for the UCD NetsLab code exercise. A locally executed, tool-using agent
investigates one network traffic record at a time and returns an assessment in which
every finding cites an evidence identifier that a tool actually returned.

- Report: [`netslab_report.md`](netslab_report.md)
- Demonstration video: [walkthrough](https://drive.google.com/file/d/1gmK67hURerJKZjHg8ZJHTLE6l6qXh9rX/view)
- Requirements map: [`docs/requirements_map.md`](docs/requirements_map.md)
- Submission package: [`SUBMISSION.md`](SUBMISSION.md)

## System

| Component | What it does |
|---|---|
| Detector | scikit-learn random forest over 17 flow predictors, four classes: benign, bruteforce, ddos, probe. Stored as a joblib artefact and hashed into the `model_id` that every detector payload carries. |
| Toolbox | `detect_intrusion`, `inspect_traffic`, `explain_prediction`, `retrieve_security_knowledge`. Each successful call mints an `ev_` identifier. |
| Agent harness | `qwen3:4b` served by Ollama, temperature 0, seed 42, at most 8 model requests and 8 tool calls per case, `MAX_NUDGES = 1`, `MAX_FOLLOW_UPS = 2`. |
| Validator | 13 named structural checks; a case passes only if 12 hold. |
| Renderer | Turns a trace into a Markdown incident report. |

## Results

Held-out validation challenge set, 20 cases, seed 42, guard mode.

| Measure | Value |
|---|---|
| Structural pass rate | 20/20 |
| Decided / abstained | 20 / 0 |
| Label accuracy | 0.60 |
| Macro F1 | 0.6267 |
| Benign-as-attack rate | 2/5 |
| Mean wall time per case | 173.706 s |
| Prompt / output tokens | 201,017 / 208,268 |
| Manual claim audit | 24 claims over 6 cases: 23 supported, 1 partial, 0 unsupported |
| Tool-failure diagnostic | 6/6 verdict checks passed |

Detector, validation split of 56,041 records: accuracy 0.8976, macro F1 0.8427,
benign-as-attack rate 0.0752.

Efficiency comparison, the same 20 cases with reasoning disabled, against a measured
run-to-run floor of 12.55% on wall time, 9.60% on prompt tokens and 13.16% on output
tokens: wall time -1.49%, output tokens -8.76%, prompt tokens +90.35%, structural
passes 20 to 5. Only the prompt-token change clears its floor.

## Layout

    data/raw/          source archive, not redistributed
    data/processed/    prepared splits
    knowledge/         sourced security passages
    manifests/         case-ID manifests
    models/            detector artefact, regenerable
    reports/           detector validation, evaluation, audits
    reports/eval/      batch aggregates, per-case rows, variance floor
    scripts/           harness, renderer, evaluation runners
    docs/              requirements map, manifest rule
    traces/            JSONL execution traces

## Reproduce

    uv sync

Detector training and scoring:

    uv run python scripts/train_detector.py
    mv reports/detector_scoring_validation.json reports/detector_scoring_validation.prev.json
    uv run python scripts/score_detector.py

Single investigation:

    uv run python scripts/rerun_investigation.py 42 guard case_0128719 validation traces/dev
    uv run python scripts/render_incident_report.py \
      --trace traces/dev/agent_step3_<run_id>.jsonl \
      --out reports/demo_incident_report.md

Batch evaluation:

    uv run python scripts/run_eval_batch.py \
      --manifest manifests/validation_challenge20_seed42.json \
      --split validation --seed 42 --mode guard

Label scoring:

    uv run python scripts/score_agent_labels.py \
      --rows reports/eval/eval_validation_42_guard.rows.jsonl \
      --labels data/processed/validation.parquet \
      --trace-dir traces/eval \
      --out reports/eval/agent_scoring_validation_42_guard.json

`score_detector.py` refuses to overwrite an existing
`reports/detector_scoring_validation.json`, hence the `mv` before it. Retraining
rewrites `models/detector_rf.joblib`, and `Toolbox` derives `model_id` from that
file's SHA-256, so the committed traces will no longer match a freshly trained
artefact.

## Data

The detector is trained on `Network_Dataset.csv` from the `netslab-5g-oran-idd`
archive. The archive is not redistributed here; place it in `data/raw/` before
preparing the splits. `data/processed/preparation_metadata.json` records how the
splits were produced; no committed script rebuilds them.

## Licence

MIT. See [`LICENSE`](LICENSE).