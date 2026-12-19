# Energy-Efficient AI Agent for Evidence-Based Network Intrusion Investigation

*Code Exercise report, UCD NetsLab, 18 December 2026*

## Abstract

This report documents a tool-using agent that investigates network intrusion cases and justifies each conclusion with evidence identifiers minted at tool-call time. A random-forest detector over the flow predictors classifies a case as benign, bruteforce, ddos or probe. The agent is served by a 4.0B-parameter Qwen3 model quantised to Q4_K_M on a single RTX 2060, and calls four tools: *detect_intrusion*, *inspect_traffic*, *explain_prediction* and *retrieve_security_knowledge*. A structural checker enforces that every finding cites an identifier a tool actually returned. On the 20-case validation challenge the agent passed the structural checker on all 20 cases and scored 0.60 accuracy and 0.6267 macro F1 against validation labels. A manual audit of 24 claims across 6 sampled cases found 23 supported and 1 partial, with an unsupported rate of 0.0. A paired comparison of reasoning-token reduction lost 15 of 20 structural passes, with citation validity collapsing alongside the answer schema, and no efficiency difference is reported without reference to the measured run-to-run floor.

## 1. Objective

The exercise asks for an intrusion-detection model, a tool-using agent that investigates a case, verifiable justifications that cite the evidence supporting each claim, and an evaluation of both quality and efficiency. The objective adopted here is narrower than detection accuracy: to determine whether a small locally served model can produce an investigation whose every factual claim is traceable to a recorded tool result, and to measure what that traceability costs. Efficiency is measured per investigation rather than per model call: each case contributes one wall-clock duration, one prompt-token total, one output-token total, and counts of requests, tool calls and tool errors, so retries and tool overhead fall inside it.

## 2. Scientific background

### 2.1 Selected classes

The dataset labels each case with one of four classes, and the exercise selects three attack classes and benign traffic: ddos, probe and bruteforce, with benign as the negative class. The detector returns one of these four labels and the agent's answer must reproduce it. Interpretation of each label against an authoritative attack description is deferred to Appendix A, which maps each passage to its class tag and source.

### 2.2 Agent tool use

ReAct (Yao et al., ICLR 2023) interleaves reasoning traces with actions that query an external source, and reports that this grounding overcomes hallucination and error propagation relative to chain-of-thought reasoning alone. The harness follows that pattern: the model emits tool calls, receives observations, and reasons again over them, inside a fixed request and tool-call budget. Two departures from ReAct as published: the tools are domain-specific rather than a search API, and every observation carries an identifier that the final answer must cite.

### 2.3 Explanation method

SHAP (Lundberg and Lee, NeurIPS 2017) decomposes the predicted class score into a base value and per-feature contributions, which together reconstruct that score. Following Jacovi and Goldberg (ACL 2020), an attribution is treated as a statement about the model's score, not about the cause of the traffic, and no faithfulness claim is made for it: they argue that faithfulness and plausibility are distinct criteria and that faithfulness is better treated as graded than binary. The prompt therefore requires contribution values to be reported as values.

### 2.4 Justification-quality criteria

Justification quality is judged on two axes. Structural quality includes successful use of all four required tools, recorded by *tool_requirement_met*, and four separate citation checks: *detector_cited*, *inspect_cited*, *explain_cited* and *knowledge_cited*. Factual quality is whether each cited claim is supported by the result it cites, which no checker decides and which is therefore audited by hand. The separation follows Jacovi and Goldberg's distinction between faithfulness and plausibility: a plausible answer can be unfaithful, and a checker can test a citation without testing the claim.

### 2.5 The knowledge collection

The collection holds six passages across four class tags. The agent cites the retrieval result’s evidence ID, which links to passages identified as K01–K06. It is a tool input rather than a literature review: short excerpts that give the agent something citable as background, listed in Appendix A. Coverage is uneven, and Section 9 takes up its limits.

## 3. Method

### 3.1 Components and data flow

The system is three components joined by one JSONL trace (Figure 1). The detector is a scikit-learn pipeline built by `scripts/train_detector.py` and stored as `models/detector_rf.joblib`: a preprocessing step followed by a random forest of 80 trees, maximum depth 18, minimum leaf size 3, square-root feature sampling and seed 42, trained on 168,219 records and evaluated on 56,041 validation records. Its seventeen predictors are thirteen numeric flow counters and four categorical fields: proto, service, conn_state and history. Training took 6.65 s and predicting the validation split 0.124 s. The toolbox, `scripts/toolbox.py`, loads that pipeline, hashes the model file into a `model_id` of the form `sha256:...`, and reads only the predictor columns of the requested split, so no label reaches the agent. It also builds three benign reference distributions from training rows labelled benign, a `shap.TreeExplainer` over the forest, and a TF-IDF index over the six passages in `knowledge/passages.json`. The agent is `qwen3:4b`, 4.0B parameters at Q4_K_M, served by Ollama 0.40.22 on one RTX 2060 with 6 GB, at temperature 0, seed 42 and a context window of 8192 tokens.

![Figure 1. One investigation: tools mint evidence identifiers and the checker tests the answer against them.](visualization.png)

**Figure 1.** One investigation: tools mint evidence identifiers and the checker tests the answer against them.

### 3.2 The four tools

Each tool returns a payload and, on success, an identifier of `ev_` plus eight hex characters that the harness registers against the tool name. `detect_intrusion` returns the predicted class, the four class scores and the model identifier, with a note that the output is a prediction and not ground truth. `inspect_traffic` returns all seventeen observed predictor values and, for duration, src_bytes and dst_bytes, the benign training median and the fraction of benign training records at or below the observed value. `explain_prediction` returns the eight encoded features with the largest absolute SHAP contributions for the predicted class, together with the base value and reconstructed score. Reconstruction uses all feature contributions and is checked against the class score with relative tolerance 1e-5 and absolute tolerance 1e-6; failure raises an error. One-hot features carry a present or absent state. `retrieve_security_knowledge` ranks passages by cosine similarity between the query and a TF-IDF vector of title plus excerpt, returns the top two with non-zero similarity, and reports `no_match` when none scores above zero.

### 3.3 Loop, budgets and the two control mechanisms

The harness, `scripts/agent_step3.py`, issues at most eight chat requests per case, each carrying the four tool schemas, and executes at most eight tool calls; the executed-call counter increments only after a call passes its guards, so a rejected call costs no budget. Two control mechanisms act when the model stops early.

A nudge fires when a response contains no tool calls, guard mode is enabled, no tool has yet succeeded, and fewer than one nudge has been used. The harness appends a fixed user message stating that the model has no evidence and naming the three tools to call, logs `premature_final_answer` with action `nudge_and_retry`, and continues. It consumes a request but not a tool call, and the response remains in the conversation but is not accepted as the final answer..

A follow-up fires in two places, sharing one counter capped at two. The first is a stop with no tool calls after the detector class is known but before knowledge has been retrieved. The second is a deferred knowledge call: a `retrieve_security_knowledge` request issued in the same batch as `detect_intrusion` is rejected rather than executed, because its query depends on a class the detector has not yet returned, and the harness re-prompts with that class's query. Both append a user message naming the query and continue the loop. Termination is `model_answered` when a response has no tool calls and neither mechanism applies, and `request_budget_exhausted` otherwise.

### 3.4 Trace and structural checks

Each run writes one JSONL file under `traces/eval/`, keyed by a twelve-character run identifier. `run_start` holds the model, options, both budgets, guard flag, split, injected-failure tool, thinking flag and the full system and user prompts, which is where prompt provenance lives; `model_response` holds per-request wall time, stop reason, token counts, thinking presence, content and requested calls; `tool_call` holds arguments, status, evidence identifier, result or error and duration; `run_end` holds the stop reason, final answer, checks, executed tool calls, token totals, wall time, peak RSS and both counters. `check_answer` in `scripts/checks.py` returns thirteen named check outcomes and sets `passed` as the conjunction of twelve of them. On the 20-case validation batch the baseline arm used 73 requests and 80 successful tool calls with 12 tool errors; the reduced arm used 75 requests and 86 successful tool calls with 49 tool errors. `tool_calls_executed` in `run_end` counts calls that cleared the guards rather than calls that succeeded, so it can exceed the success count by the number of calls that failed inside a tool.

## 4. Evaluation protocol

The data are the NetsLab-5GORAN-IDD release, read from `data/raw/netslab-5g-oran-idd.zip`; the only file used is `Network_Dataset.csv`, SHA-256 `656ff0fe4a5b…0420f9`, and no other file in the archive is read. Of 803,006 selected rows, 280,379 are retained after collapsing each distinct feature-label combination to one representative and keeping conflicting labels, and the splits are assigned by seeded random group assignment at approximately 60/20/20 by group count, not stratified.

Three splits are used and never mixed, held as `data/processed/train.parquet`, `validation.parquet` and `test.parquet`. The detector trains on 168,219 records and is scored on 56,041 validation records; the test split holds 56,119 cases. Validation is on deduplicated feature-label combinations, so capture or session independence is not established, and the excluded attack categories are not evaluated. Class scores are not calibrated probabilities, which is why every detector payload carries that caveat.

Two 20-case manifests are drawn, `manifests/validation_challenge20_seed42.json` and `manifests/test_random20_seed42.json`, both with seed 42; the challenge manifest records case identifiers only, while the test manifest also records the source hash, population size, sample size and library versions. The validation challenge set is stratified by construction: for each of the four classes, two detector errors and three detector-correct controls are sampled without replacement from pools sorted by case identifier, giving 20 cases of which 12 are detector-correct by design. Appendix D lists the 20 challenge case identifiers. Its accuracy is therefore fixed at 12/20 and is not an estimate of natural performance; the set exists to place the agent on cases the detector gets wrong. The test manifest is a plain random sample of 20 from the 56,119 test cases; it was drawn but not run, so no held-out test result is claimed here.

Every batch runs the same 20 challenge cases under the same seed, split and guard mode, so the comparison is case for case. Incomplete and failed investigations stay in the results rather than being dropped, and structural pass rate is kept distinct from decision accuracy: the first asks whether an answer satisfies the checker, the second whether its class matches the label.

Run-to-run variance is measured before any comparison and recorded in `reports/eval/variance_floor.json`. Two identical baseline configurations, batches `f277bd38` and `c5ed4faa`, differ by 12.55% in mean wall time, 9.6% in mean prompt tokens and 13.16% in mean output tokens; peak memory is absent from the earlier batch and so is not variance-checkable. These observed differences are used as empirical comparison thresholds, not as statistical significance bounds.

Two further checks sit outside the mechanical checker. A manual claim audit, recorded in `reports/eval/claim_audit.json`, samples six challenge cases and adjudicates every finding against the tool output it cites: 24 claims across the six cases, of which 23 are supported and 1 partial, with no unsupported claim and every cited identifier resolving. Support is a human judgement, whereas the checker only proves that identifiers resolve, so the two are reported together and never substituted. A separate diagnostic, `reports/eval/tool_failure_diagnostic.json`, injects a failure into one tool and records whether the harness surfaces it; that run is reported on its own and is not pooled with the batches above.

## 5. Detector results

On the full validation split the detector reaches accuracy 0.8976 and macro F1 0.8427, with macro precision 0.8998 and macro recall 0.8073. Per-class F1 is 0.9444 for ddos, 0.8555 for benign, 0.8467 for probe and 0.7242 for bruteforce. The weakness is recall on the two low-support classes: probe recall is 0.7522, with 570 probe records predicted benign, 239 predicted ddos and 18 predicted bruteforce, and bruteforce recall is 0.6126, with 1,433 of 4,595 records predicted benign and 320 predicted ddos. Benign traffic is predicted as an attack at a rate of 0.0752.

| true \ predicted | benign | ddos | probe | bruteforce | support |
|---|---|---|---|---|---|
| benign | 14,233 | 1,084 | 4 | 69 | 15,390 |
| ddos | 1,647 | 30,744 | 51 | 277 | 32,719 |
| probe | 570 | 239 | 2,510 | 18 | 3,337 |
| bruteforce | 1,433 | 320 | 27 | 2,815 | 4,595 |
| predicted total | 17,883 | 32,387 | 2,592 | 3,179 | 56,041 |

Table 1. Detector confusion matrix on the 56,041-record validation split, from `reports/detector_validation.json`. Rows sum to class support and columns to predicted totals.

The challenge set includes two detector errors and three correct controls from each class, giving equal representation to all four classes. Of the eight challenge cases the detector gets wrong, five are predicted benign and three predicted ddos, which is the direction the confusion matrix already shows as dominant. Detector cost is therefore negligible against the 151.905 s mean investigation wall time in `efficiency_comparison.json`.

## 6. Agent results

All 20 challenge cases completed and passed the structural checker in the instrumented baseline rerun, recorded in `reports/eval/eval_validation_42_guard_think.json`: no check in the pass conjunction failed in any case, no unresolved identifier, and no malformed trace line. Twelve cases recorded one tool error each, none preventing a structural pass. The batch used 73 requests and 80 successful tool calls, means of 3.65 and 4.0 per case against budgets of 8 and 8.

The control mechanisms were exercised but never exhausted. A nudge fired in 8 of the 20 cases, using the single one allowed, and a follow-up in 15, the remaining 5 needing no follow-up; no case reached the follow-up cap of two. Requests ranged from 3 to 6 against a budget of 8, so no case approached the request ceiling and the budget-exhausted branch was never taken.

Label scoring uses the original baseline batch, `eval_validation_42_guard.rows.jsonl`, rather than the instrumented rerun used for the structural and resource counts above. Decision accuracy, scored in `reports/eval/agent_scoring_validation_42_guard.json`, is 0.60, or 12 of 20, with macro F1 0.6267 and no abstention: every case produced a decided class. That is a property of the schema rather than a finding about the model's confidence, since `predicted_class` admits only the detector's label, limitations is checked only for being a string, and `class_matches_detector` sits inside the `passed` conjunction, so an answer that withheld a class or named another would fail structurally and no passing answer can abstain. Recall is 0.6 for all four classes, three of five each, so the confusion matrix has a diagonal of 3, 3, 3, 3. Precision is where the classes separate: 1.0 for bruteforce and probe, 0.5 for ddos and 0.375 for benign, giving F1 of 0.75, 0.75, 0.5455 and 0.4615. Benign traffic is called an attack in 2 of 5 benign cases, a rate of 0.4, on `case_1569055` and `case_1588752`, both predicted ddos.

The eight disagreements are exactly the eight cases the detector gets wrong. That is not a property of the sample: the checker requires the answer's `predicted_class` to equal the detector's class, and that check passes in all 20 cases, so the agent reproduces the detector's label every time. Its decision accuracy here is therefore the detector's 12/20 and not an independent measurement. What the agent contributes is not a second opinion on the class but the evidence chain around it: the traffic observations, the score decomposition and the retrieved passage, each cited.

The two headline numbers answer different questions. A structural pass rate of 1.0 says every answer was well formed, fully cited and labelled consistently with the detector; an accuracy of 0.60 says the label it inherited was right in 12 of 20 cases. A system that passes 20 of 20 while scoring 0.60 is behaving as designed: the checker tests the investigation, the label score tests the detector beneath it.

The failure mode that remains is inherited and concentrates where the detector is weakest: the two benign cases scored as attacks raise the false-positive rate here to 0.4 against 0.0752 on the full validation split, and the manifest oversamples exactly these cases by construction, so 0.4 is a property of the challenge set rather than an estimate for natural traffic.

Evidence quality was audited separately on six of the 20 cases, with the counts in Section 4: 24 claims, 23 supported and 1 partial, no unsupported claim, every cited identifier resolving. Support there is a human judgement against the cited tool output, so it measures whether claims match the evidence, not whether the evidence is right.

## 7. Efficiency comparison

The comparison, recorded in `reports/eval/efficiency_comparison.json`, holds the manifest, seed, split, mode, model and machine fixed and changes one thing: the reduced configuration disables the model's reasoning tokens, so it is a reduced-reasoning run and not a smaller or quantised model. Both batches completed all 20 cases, so the comparison is case for case across 20 pairs.

Against the floors of Section 4, three of the four headline changes do not support a saving claim. Mean wall time falls from 151.905 s to 149.647 s, a change of -1.49% against a 12.55% floor. Mean output tokens fall from 9,043.2 to 8,250.8, -8.76% against a 13.16% floor, so no output-token saving is claimed. Mean peak RSS rises 0.27% and has no floor at all, since the earlier batch did not record it. The one change that clears its floor is mean prompt tokens, which rise from 9,085.85 to 17,294.8, +90.35% against a 9.6% floor, taking the batch total from 181,717 to 345,896.

That increase is the finding, and its mechanism, analysed in `reports/eval/inline_reasoning_analysis.json`, is request-level rather than incidental. With reasoning disabled the model still reasons, but the text moves out of the separate thinking field and into content: first-request content grows from 405.9 to 14,365.15 characters while thinking falls from 16,177.85 to zero. Content is re-sent in every later prompt, so the growth is paid again on each turn. The extra 13,959.2 first-request characters predict an increment of 3,594.2 prompt tokens at the measured 3.8838 characters per token; the observed increment at request two is 3,707.6, leaving a residual of 113.4 tokens, or 3.06% of the increment. This conversion estimates 96.94% of the additional prompt tokens observed at request two.

Quality does not survive the change. Structural passes fall from 20 of 20 to 5 of 20, a pass rate of 1.0 to 0.25, and 15 cases flip from pass to fail. The failures are not scattered: `json_parsed` fails in 14 cases and `schema_ok` in 15, so the reduced model usually does not emit a parseable answer at all, and the citation checks fail in the same 15 because there is no finding list to cite from. Tool coverage holds up better, with `tool_requirement_met` failing in only 2 cases, so the model still calls the tools; what it loses is the discipline of assembling the answer.

Tool reliability degrades alongside it. Tool errors rise from 12 to 49 across the batch, and mean successful calls from 4.0 to 4.3 while requests stay flat at 3.65 to 3.75, so the extra errors are not bought with more requests. The reduced run is therefore not cheaper in any measured sense: it spends 90.35% more prompt tokens, shows no wall-time saving beyond the observed run-to-run difference, and passes a quarter as many cases.

Energy was not measured. Peak RSS covers the harness process only and not the Ollama server, so no energy figure is derived from token counts here; the token accounting above is a cost measurement, not a power measurement.

## 8. Tool-failure diagnostic

One case, one injected failure. On `case_0128719` the harness made `explain_prediction` unavailable, and all six verdict flags hold: the baseline passed, the failure was recorded, the checker rejected the answer, `explain_cited` failed, no fabricated identifier appeared, and the agent terminated with `model_answered` rather than looping. Appendix C lists the six flags and both trace identifiers. The rejection is confined to the explanation axis. `all_citations_resolve` and `every_finding_cited` stay true in the fault run, so the three cited identifiers it did emit all resolve, and the answer loses one finding, four to three, rather than inventing a replacement for the missing explanation. Tool errors rise from one to two and the run still stops on its own, so an unavailable tool degrades the answer instead of stalling the investigation. This is a demonstration that failure is recorded, rejected and not papered over. It is not a robustness rate: one case and one tool cannot generalise to the other three tools or to other cases.

## 9. Threats to validity

Four limits bound what the results support. The first is sample size: 20 cases at one seed, five per class, with no confidence interval attached to any figure, so a single case moves a per-class recall by 0.2. The second is that decision accuracy is inherited, as Section 6 shows, and therefore measures the detector rather than the agent. The third is measurement: wall time, output tokens and prompt tokens carry the floors of Section 4, peak RSS has none, and energy was not measured at all, so no efficiency claim here is a power claim. The fourth is the audit: 24 claims across 6 of the 20 cases, listed in Appendix B, judged by hand against cited tool output, which tests whether claims match evidence and not whether the evidence is correct.

Knowledge collection carries its own limits, and they are the sharpest. The store, `knowledge/passages.json`, holds six passages over four classes, two for ddos and two for bruteforce, one each for probe and benign, drawn from Cloudflare, Microsoft Security, three MITRE ATT&CK passages across two techniques, and one practitioner write-up, each listed with its passage identifier and source in Appendix A. Coverage is therefore thin by design: a class is represented by one or two sentences, and K05 describes HTTP communication only rather than benign traffic in general, so a benign answer can only be supported for that narrow case. Retrieval is lexical over the same store, returns the top two results with any positive similarity, and applies no relevance threshold, because no threshold was measured and one could suppress a relevant hit. Queries are fixed per class rather than free-form, so the retriever is exercised only on the four phrasings the harness issues (Appendix A), and retrieval quality beyond those phrasings is not measured.

The answer schema has no separate benign/attack/insufficient-evidence decision field or abstention outcome. The renderer `scripts/render_incident_report.py` displays the predicted class, adds policy-based severity and response from `docs/class_response_map.json`, and lists alternative detector class scores; these are not alternative explanations. An explicit insufficient-evidence outcome and plausible benign explanations therefore remain gaps.

## 10. Conclusion

The contribution is the system rather than any single number: a detector, four evidence tools, a harness that bounds its own control, and a checker that rejects an answer whose citations do not resolve. What the evaluation establishes is narrower than what the system does. Structural validity is complete at 20 of 20, and the evidence chain holds under audit, 23 of 24 claims supported with no unsupported claim and every cited identifier resolving; label accuracy is 0.60 and inherited from the detector, so it measures the layer beneath the agent. The tool-failure diagnostic shows the checker rejecting an answer that loses its explanation rather than accepting it. The efficiency comparison is one result among these, and it runs against the intuition that less reasoning is cheaper: disabling reasoning tokens raised prompt tokens by 90.35%, cleared no floor on time or output, and cut structural passes from 20 to 5. Efficiency here is a property of the whole investigation, retries and re-sent context included.

## References

Cloudflare. *What is a DDoS attack?* Accessed 15 December 2026. https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/

*From Normal to Malicious: Understanding Network Traffic with Wireshark.* Accessed 15 December 2026. https://medium.com/@mrseranyane/from-normal-to-malicious-understanding-network-traffic-with-wireshark-32f4b7376f27

Jacovi, A. and Goldberg, Y. Towards Faithfully Interpretable NLP Systems: How Should We Define and Evaluate Faithfulness? *ACL 2020*, pp. 4198-4205. https://aclanthology.org/2020.acl-main.386/

Lundberg, S. M. and Lee, S.-I. A Unified Approach to Interpreting Model Predictions. *NeurIPS 2017*. https://arxiv.org/abs/1705.07874

Microsoft Security. *What is a DDoS attack?* Accessed 15 December 2026. https://www.microsoft.com/en-us/security/business/security-101/what-is-a-ddos-attack

MITRE ATT&CK. *T1046: Network Service Discovery.* Accessed 15 December 2026. https://attack.mitre.org/techniques/T1046/

MITRE ATT&CK. *T1110: Brute Force.* Accessed 15 December 2026. https://attack.mitre.org/techniques/T1110/

MITRE ATT&CK. *T1110.001: Brute Force: Password Guessing.* Accessed 15 December 2026. https://attack.mitre.org/techniques/T1110/001/

NetsLab. *NetsLab-5GORAN-IDD* [dataset]. Kaggle. https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd. Version pinned by the SHA-256 of `Network_Dataset.csv` recorded in Section 4.

Yao, S. et al. ReAct: Synergizing Reasoning and Acting in Language Models. *ICLR 2023*. https://arxiv.org/abs/2210.03629

## Appendix A. Knowledge collection sources

The six passages in `knowledge/passages.json`, with the class tag each is retrieved under and the source it is drawn from. K01–K06 identify passages within retrieval results; `knowledge_cited` checks whether a finding cites a retrieval result’s evidence ID.

| ID | Class tag | Source | URL | Accessed |
|---|---|---|---|---|
| K01 | ddos | Cloudflare, *What is a DDoS attack?* | https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/ | 2026-12-15 |
| K02 | ddos | Microsoft Security, *What is a DDoS attack?* | https://www.microsoft.com/en-us/security/business/security-101/what-is-a-ddos-attack | 2026-12-15 |
| K03 | probe | MITRE ATT&CK, *T1046: Network Service Discovery* | https://attack.mitre.org/techniques/T1046/ | 2026-12-15 |
| K04 | bruteforce | MITRE ATT&CK, *T1110: Brute Force* | https://attack.mitre.org/techniques/T1110/ | 2026-12-15 |
| K05 | benign | *From Normal to Malicious: Understanding Network Traffic with Wireshark* | https://medium.com/@mrseranyane/from-normal-to-malicious-understanding-network-traffic-with-wireshark-32f4b7376f27 | 2026-12-15 |
| K06 | bruteforce | MITRE ATT&CK, *T1110.001: Brute Force: Password Guessing* | https://attack.mitre.org/techniques/T1110/001/ | 2026-12-15 |

**The four fixed retrieval queries issued by the harness.**

| Class tag | Query string issued to `retrieve_security_knowledge` | Passages tagged for this class |
|---|---|---|
| ddos | `protocol attacks service disruption` | K01, K02 |
| probe | `network service discovery` | K03 |
| bruteforce | `brute force password guessing` | K04, K06 |
| benign | `normal HTTP communication request and response` | K05 |

The four strings are the values of `KNOWLEDGE_QUERY` in `scripts/checks.py`, imported by `scripts/agent_step3.py`. The system prompt requires the query for the predicted class to be issued verbatim, and both follow-up messages repeat it. The checker requires at least one recorded successful retrieval call to use `KNOWLEDGE_QUERY[detector_class]`; this condition is included in the `passed` conjunction. The tool itself accepts any non-empty string of at most 200 characters, so the constraint is imposed by the harness rather than by the interface. The evaluation therefore characterises the four prescribed query phrasings; it does not establish retrieval quality for arbitrary free-form queries.

## Appendix B. Claim audit sheet

All 24 claims from `reports/eval/claim_audit_sheet.csv`, six cases with four claims each. Claim text is abridged to its kind; the full wording is in the CSV. `resolves` records whether the cited identifier resolves against the batch trace, and `verdict` whether the claim is supported by the result it cites.

| Case | Claim | Kind | Cited ID | Resolves | Verdict | Note |
|---|---|---|---|---|---|---|
| case_0128719 | c1 | Detector class (ddos) | ev_99423c59 | True | supported | |
| case_0128719 | c2 | Background (K01) | ev_a9eb2999 | True | supported | |
| case_0128719 | c3 | Observed features | ev_4972a8cf | True | supported | |
| case_0128719 | c4 | SHAP contributions | ev_b4e6ddca | True | supported | |
| case_0424926 | c1 | Detector class (bruteforce) | ev_15dd4ba7 | True | supported | |
| case_0424926 | c2 | Background (K04) | ev_5d9ae81b | True | supported | |
| case_0424926 | c3 | Observed features | ev_7f0486ca | True | supported | |
| case_0424926 | c4 | SHAP contributions | ev_11dd6bbb | True | supported | |
| case_0360030 | c1 | Detector class (benign) | ev_68c1c678 | True | supported | |
| case_0360030 | c2 | Background (K05) | ev_c139ad6c | True | **partial** | K05 describes HTTP while the case is DNS over UDP |
| case_0360030 | c3 | Observed features | ev_b0c06529 | True | supported | |
| case_0360030 | c4 | SHAP contributions | ev_a40fe2ed | True | supported | |
| case_0446753 | c1 | Detector class (ddos) | ev_4d2c7f03 | True | supported | |
| case_0446753 | c2 | Observed features | ev_44633189 | True | supported | |
| case_0446753 | c3 | SHAP contributions | ev_f1f8e745 | True | supported | |
| case_0446753 | c4 | Background (K01) | ev_72673e07 | True | supported | |
| case_1589851 | c1 | Detector class (benign) | ev_aaf3c8cf | True | supported | |
| case_1589851 | c2 | Background (K05) | ev_5367af3d | True | supported | |
| case_1589851 | c3 | Observed features | ev_c1bca3b7 | True | supported | |
| case_1589851 | c4 | SHAP contributions | ev_2ed7a1d2 | True | supported | |
| case_1569055 | c1 | Detector class (ddos) | ev_1fc75ebf | True | supported | |
| case_1569055 | c2 | Background (K01) | ev_0890550d | True | supported | |
| case_1569055 | c3 | Observed features | ev_5d3c6c37 | True | supported | |
| case_1569055 | c4 | SHAP contributions | ev_923feadb | True | supported | |

Totals: 24 claims, 23 supported, 1 partial, 0 unsupported, 24 of 24 cited identifiers resolving.

## Appendix C. Tool-failure diagnostic

One case, `case_0128719`, seed 42, validation split, guard mode, with `explain_prediction` made unavailable. Source: `reports/eval/tool_failure_diagnostic.json`, with the two traces below.

| Trace | File | Role |
|---|---|---|
| Baseline | `traces/eval/fault/agent_step3_790b0509011a.jsonl` | `fail_tool: null`, `run_end` records `passed: true` with `explain_cited: true` |
| Fault | `traces/eval/fault/agent_step3_bd5164f185c2.jsonl` | `run_start` records `fail_tool: explain_prediction` |

The six verdict flags, all holding:

| Flag | Fault-run value |
|---|---|
| Baseline passed | true |
| Failure recorded in the trace | true |
| Checker rejected the answer | true |
| `explain_cited` failed | true |
| No fabricated evidence identifier | true |
| Terminated with `model_answered` | true |

The fault run's answer cites three identifiers, `ev_f3c7af74`, `ev_f7e7980f` and `ev_bb3777eb`, all of which resolve, against four in the baseline. Its `limitations` string reads: "explain_prediction is unavailable, so SHAP feature contributions could not be determined." The trace carries no answer object; the last model response content is the answer.

## Appendix D. Validation challenge manifest

The 20 case identifiers in `manifests/validation_challenge20_seed42.json`, split `validation`, seed 42, in manifest order.

| # | Case | # | Case | # | Case | # | Case |
|---|---|---|---|---|---|---|---|
| 1 | case_0128719 | 6 | case_0424926 | 11 | case_0484828 | 16 | case_1569055 |
| 2 | case_0138437 | 7 | case_0432328 | 12 | case_0526185 | 17 | case_1588752 |
| 3 | case_0258202 | 8 | case_0432447 | 13 | case_0611148 | 18 | case_1589851 |
| 4 | case_0360030 | 9 | case_0440868 | 14 | case_0622239 | 19 | case_1661822 |
| 5 | case_0383979 | 10 | case_0446753 | 15 | case_0627756 | 20 | case_1716359 |

Twelve of the 20 are detector-correct by construction and eight are detector errors, two errors and three controls per class. The six audited cases in Appendix B are `case_0128719`, `case_0360030`, `case_0424926`, `case_0446753`, `case_1569055` and `case_1589851`.