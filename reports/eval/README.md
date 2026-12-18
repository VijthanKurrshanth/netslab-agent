# Evaluation artefacts

All batches use the validation split, seed 42, guard mode, `qwen3:4b` via Ollama,
and `manifests/validation_challenge20_seed42.json` (20 cases).

## Authoritative batch per purpose

| Purpose | File | Batch | Status |
|---|---|---|---|
| Paired efficiency baseline | `eval_validation_42_guard_think.json` | `c5ed4faa` | authoritative |
| Reduced configuration | `eval_validation_42_guard_nothink.json` | `44f0f5c3` | authoritative |
| Original baseline | `eval_validation_42_guard.json` | `f277bd38` | superseded for efficiency; retained only as the variance-floor pair |
| Variance floor | `variance_floor.json` | derived from `f277bd38` and `c5ed4faa` | authoritative |
| Structural smoke test | `smoke_validation_42_guard.json` | `91ddcae1` | reproducibility evidence only |
| Offline label scoring | `agent_scoring_validation_42_guard.json` | `c5ed4faa` | authoritative |
| Claim audit | `claim_audit.json`, `claim_audit_sheet.csv` | `c5ed4faa` | authoritative, batch-scoped |
| Tool-failure diagnostic | `tool_failure_diagnostic.json`, `tool_failure_answer.md` | fault run | authoritative |
| Request-level mechanism | `inline_reasoning_analysis.json` | `c5ed4faa` and `44f0f5c3` | authoritative |

## Rules

Where two files disagree, the newer batch wins and the file used must be named.
Do not average or reconcile conflicting numbers. Evidence identifiers are minted
per run, so any artefact citing them is valid only against its own batch.

## Traces

`traces/eval/` holds the base batch, `traces/eval/think/` the instrumented
baseline, `traces/eval/nothink/` the reduced batch, `traces/eval/fault/` the
injected-failure run, and `traces/eval/smoke/` the smoke test. Each batch
directory carries an `eval_batch_*.marker` naming its batch identifier.