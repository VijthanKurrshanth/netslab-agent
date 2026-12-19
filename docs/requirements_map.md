# Requirements map

Assignment: "Code Exercise: Energy-Efficient AI Agent for Evidence-Based Network Intrusion Investigation" (UCD NetsLab). Deadline 20 December 2026, 23:59 Irish time.

Status legend: **Done** = artefact exists and has been verified.
**Partial** = artefact exists but a required element is missing.
**Pending** = not yet produced.

Tally: 46 requirements, 42 Done, 3 Partial, 1 Pending.

## Part 1 — Intrusion detection model

| Requirement | Where it is satisfied | Status |
|---|---|---|
| Dataset version, selected files, sampling documented | `data/raw/`, `data/processed/preparation_metadata.json`, report §4 | Done |
| Benign plus at least three attack classes | benign, bruteforce, ddos, probe in `data/processed/*.parquet` | Done |
| Class distribution and network-feature analysis | `reports/detector_validation.json`, report §2 | Done |
| Missing values, categoricals, imbalance handled | `scripts/train_detector.py` | Done |
| Train/validation/test separated; preprocessing and benign reference fitted on train only | `data/processed/`, `preparation_metadata.json` | Done |
| One lightweight model on a leakage-limiting split | `scripts/train_detector.py`, `models/detector_rf.joblib` | Done |
| Accuracy, precision, recall, macro F1, per-class F1, confusion matrix | `reports/detector_scoring_validation.json`, `reports/detector_validation.json`, report §5 and Table 1 | Done — macro precision 0.8998 and macro recall 0.8073 are stated in report §5 alongside per-class recall and the confusion matrix |
| Predictions and class scores retained; no labels or label-derived fields to the agent | `scripts/toolbox.py` exposes `case_id` and predictors only | Done |

## Part 2 — Tool-using agent

| Requirement | Where it is satisfied | Status |
|---|---|---|
| Objective, tool descriptions, architecture, input/output schemas, assessment format | `SYSTEM_PROMPT` and `TOOL_SCHEMAS` in `scripts/agent_step3.py` | Done |
| Agent selects tool order, arguments and follow-up calls | harness loop in `scripts/agent_step3.py` | Done |
| A case where incomplete or conflicting evidence forces an extra call or an insufficient-evidence decision | deferred-retrieval follow-up and `MAX_NUDGES` nudge, recorded as `deferred_tool_follow_up` and `premature_final_answer` events | Done |
| Limits on tool calls, tokens and duration, documented | `MAX_REQUESTS = 8`, `MAX_TOOL_CALLS = 8`, `MAX_NUDGES = 1`, `MAX_FOLLOW_UPS = 2`, logged in `run_start` | Done |
| Behaviour on failure, invalid input and exhausted budget | `tool_call` events with `status: error`, `stop_reason: request_budget_exhausted` | Done |
| At least three distinct tools, detection mandatory | four tools in `scripts/toolbox.py` | Done |
| Tools execute working code and return actual results | `scripts/toolbox.py` | Done |
| At least one successful call to each required tool per investigation | `tool_requirement_met` and `all_four_tools_used` in `scripts/checks.py` | Done |
| Failed calls retained; retry or declare incomplete | error events kept in the trace; `stop_reason` records the outcome | Done |
| Open model, downloadable weights, documented licence | `qwen3:4b` via Ollama, `docs/qwen3-info.txt` | Done |
| No proprietary model as agent, baseline, judge or backend | local Ollama only | Done |
| Sources, licences, versions, parameter counts, quantisation, prompts, generation settings, hardware | `docs/qwen3-info.txt`, `run_start` event, report §3.1 | Done — report §3.1 states 4.0B parameters at Q4_K_M, Ollama 0.40.22, one RTX 2060 with 6 GB, temperature 0, seed 42 and an 8192-token context |
| Focused local knowledge collection | `knowledge/passages.json`, `knowledge/sources/K01`–`K06.txt`, report Appendix A | Done |

## Part 3 — Verifiable justifications

| Requirement | Where it is satisfied | Status |
|---|---|---|
| Execution records: investigation ID, call ID, tool, arguments, timestamp, status, duration, result | `traces/*/*.jsonl`, `run_id` and `call_id` fields | Done |
| Evidence IDs on observations, predictions, explanations and passages | `evidence_id` on every successful `tool_call` | Done |
| Trace exported as JSON/JSONL | `traces/` | Done |
| Command for rerunning an investigation | `scripts/rerun_investigation.py`, `README.md` | Done |
| Validation step checking tool completion and citation resolution | `check_answer` in `scripts/checks.py` | Done |
| Observations with found values and deviation from the benign reference | `inspect_traffic`, `inspect_cited` | Done |
| Model evidence as feature attribution | `explain_prediction`, `explain_cited` | Done |
| Security interpretation citing passage IDs and sources | `retrieve_security_knowledge`, `knowledge_cited`, `top_passage_matches_detector_class` | Done |
| Uncertainty: plausible alternatives and missing context | `limitations` field, `scripts/render_incident_report.py`, report §9 | Partial — alternatives are carried inside the limitations string rather than as a separate field; report §9 states this and the renderer supplies alternatives from the detector's recorded class scores |
| Final assessment with case ID, decision, suspected class, severity, key findings, citations, alternatives, limitations, recommended response | `scripts/render_incident_report.py`, `docs/class_response_map.json`, `reports/demo_incident_report.md` | Done — rendered outside the answer schema, which still carries `predicted_class`, `findings` and `limitations` only; severity and response come from the documented policy table, alternatives from the detector's recorded class scores |

## Part 4 — Quality and efficiency

| Requirement | Where it is satisfied | Status |
|---|---|---|
| At least 20 held-out cases, benign and attack | `manifests/validation_challenge20_seed42.json`, report Appendix D | Done |
| Decision accuracy, macro F1, false-positive rate, abstention/incomplete rate | `reports/eval/agent_scoring_validation_42_guard.json`, `scripts/score_agent_labels.py` | Done — 20/20 decided, abstention 0.0, accuracy 0.6, macro F1 0.6267, benign-as-attack 2/5 = 0.4; accuracy is bounded by the detector because `class_matches_detector` forces the agent's class to equal the detector's, so this figure measures the detector on an error-enriched manifest, not agent classification skill |
| Tool completion proportions and evidence resolution | `reports/eval/eval_validation_42_guard.json`, `reports/eval/eval_validation_42_guard.rows.jsonl` | Done — 20/20 complete, 20/20 structurally passed, `failed_checks` empty, no unresolved evidence IDs, 4 successful tool calls per case |
| Unsupported-claim rate and manual audit of representative cases | `scripts/build_claim_audit.py`, `scripts/score_claim_audit.py`, `reports/eval/claim_audit_sheet.csv`, `reports/eval/claim_audit.json`, report Appendix B | Done — 24 claims across 6 sampled cases spanning correct, misclassified and benign outcomes; 23 `supported`, 1 `partial`, 0 `unsupported`, giving an unsupported-claim rate of 0.0 and an unsupported-or-partial rate of 0.0417; all 68 value-bearing figures match tool output exactly |
| One controlled evidence-removal or tool-failure experiment | `scripts/diagnose_tool_failure.py`, `reports/eval/tool_failure_diagnostic.json`, report Appendix C | Done — one case (`case_0128719`, seed 42) with `explain_prediction` injected as failing via `NETSLAB_FAIL_TOOL`; failure recorded, `explain_cited` and `tool_requirement_met` both fail, `passed` false, no unresolved or fabricated evidence IDs; one case and one injected failure, not a robustness rate |
| Baseline versus reduced-resource configuration on the same cases and hardware | `scripts/compare_efficiency.py`, `reports/eval/efficiency_comparison.json`, `reports/eval/eval_validation_42_guard_think.json`, `reports/eval/eval_validation_42_guard_nothink.json` | Done — 20 shared cases, seed 42, same machine, paired against an instrumented baseline re-run; `think=False` raises mean prompt tokens 90.35% (9085.85 to 17294.8) and total tokens 40.91%, and cuts structural passes from 20/20 to 5/20 with 15 flips, all `True -> False`; wall time (−1.49%) and output tokens (−8.76%) are smaller than the 12.55% and 13.16% variance measured between two identical baseline runs, so no latency or output saving is claimed |
| Latency, tokens, call counts, peak memory | `reports/eval/eval_validation_42_guard_think.rows.jsonl`, `reports/eval/eval_validation_42_guard_nothink.rows.jsonl` | Done — paired peak RSS 447532.6 to 448745.0 kB (+0.27%), harness process only, excluding the Ollama server; latency, tokens and call counts per case in both rows files |
| Energy per investigation with documented method | not measured | Pending — report §7 states that energy was not measured and that no energy figure is derived from token counts |
| Setup, training and fine-tuning reported separately | detector training only; no fine-tuning | Partial — report §3.1 reports detector training time and cost and states that no fine-tuning was performed, but the two are not given separate sections |

## Part 5 — Demonstration video

| Requirement | Where it is satisfied | Status |
|---|---|---|
| Video of no more than five minutes showing model and environment, event selection, tool execution with IDs and evidence, detector prediction, final assessment, validation and efficiency comparison | `README.md`, `SUBMISSION.md` | Partial — video uploaded and linked from both files and covers every listed element; the recording runs 5:26 (326 s) against the 300 s limit, so the duration requirement is not met |

## Part 6 — Report and submission

| Requirement | Where it is satisfied | Status |
|---|---|---|
| Report of up to six pages: introduction, scientific background, methodology, results, discussion and conclusion | `netslab_report.md` | Done — approximately 3,746 words and 5.97 pages of body text, sections 1 to 10, with Appendices A–D |
| Main report and links to implementation and video | `README.md`, `SUBMISSION.md` | Done — `SUBMISSION.md` carries the report, the live video link, the repository tag and the requirements map, and maps each part of the brief to a report section and its artefacts |
| One complete sample incident report as file plus JSON/JSONL trace | `reports/demo_incident_report.md`, `traces/dev/agent_step3_dedda8969d67.jsonl` | Done — rendered from `case_0128719`; all nine required elements present, structural citation check `True`, every cited ID resolves |
| Source code, dependency versions, model links and licences, configuration, dataset preparation instructions, knowledge-source list, commands for training, evaluation and rerunning | `scripts/`, `uv.lock`, `docs/qwen3-info.txt`, `knowledge/sources/`, `README.md`, `SUBMISSION.md` | Done — `README.md` and `SUBMISSION.md` give sync, detector training, detector scoring, label scoring, rerun, render and batch-evaluation commands; dataset preparation is recorded in `data/processed/preparation_metadata.json` and the splits are not rebuilt by a committed script |
| Baseline and improved-configuration results with raw logs | `reports/eval/efficiency_comparison.json`, `reports/eval/variance_floor.json`, both `.rows.jsonl` files | Done — paired per-case rows for both arms, the aggregate comparison, and the variance floor from two identical baseline batches |