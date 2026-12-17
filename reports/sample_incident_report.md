# Incident assessment

- **Case ID:** case_0128719
- **Run ID:** 4bcc892da542
- **Model:** qwen3:4b
- **Data split:** validation
- **Trace:** `traces/eval/agent_step3_4bcc892da542.jsonl`
- **Stop reason:** model_answered

## Assessment

- **Decision:** Attack suspected; escalate for triage.
- **Suspected class:** `ddos`
- **Triage severity:** High
- **Recommended response:** Check service availability and traffic-rate evidence. If corroborated, follow the organisation's established denial-of-service response procedure.

> Severity and response are assigned by the documented class-to-response policy, not inferred from detector confidence. The detector prediction is not ground truth.

## Key findings

1. The detector predicted class is ddos — **Citations:** `ev_99423c59`
2. Background: Protocol attacks cause service disruption by over-consuming server resources and/or network equipment resources. — **Citations:** `ev_a9eb2999`
3. The observed traffic features include duration 0.000557, src_bytes 0.0, dst_bytes 0.0, missed_bytes 0, src_pkts 3, src_ip_bytes 120, dst_pkts 1, dst_ip_bytes 44, http_trans_depth 0, files_total_bytes 0.0, is_GET_mthd 0, http_status_error 0, is_file_transfered 0, proto tcp, service '-', conn_state RSTO, history ShR. — **Citations:** `ev_4972a8cf`
4. The features contributing to the detector's score include: conn_state_SF (absent, 0.0558), conn_state_RSTO (0.0464), service_- (0.0406), src_bytes (0.0340), dst_bytes (0.0319), history_ShR (0.0308), dst_ip_bytes (0.0252), duration (-0.0226). — **Citations:** `ev_b4e6ddca`

## Alternative detector classes

Other class scores recorded in the detector result (these are alternatives, not explanations):
- `probe`: `0.034884289858986686`
- `benign`: `0.006301136150965192`
- `bruteforce`: `0.001377560223320247`

## Citation and evidence check

- **Structural citation check:** `True`
- **All findings cited:** `True`
- **Unresolved evidence IDs:** None recorded
- These checks establish whether citations resolve to recorded tool results; they do **not** establish that a claim is factually supported.

### Cited evidence index

- `ev_4972a8cf` — tool: `inspect_traffic`; result: `{"benign_training_reference": {"dst_bytes": {"benign_training_fraction_at_or_below": 0.10159723721131017, "benign_training_median": 8993.0, "benign_training_reference_count": 46330, "observed": 0.0}, "duration": {"benign_training_fraction_at_or_below": 0.03488020720915174, "benign_training_median": 16.517246, "benign_training_reference_count": 46330, "observed": 0.000557}, "src_bytes": {"benign_training_fraction_at_or_below": 0.060565508309950354, "benign_training_median": 4506.0, "benign_training_reference_count": 46330, "observed": 0.0}}, "case_id": "case_0128719", "note": "Reference = prepared training records labelled benign; not live traffic. Comparisons do not establish causality.", "observed_predictors": {"conn_state": "RSTO", "dst_bytes": 0.0, "dst_ip_bytes": 44, "dst_pkts": 1, "duration": 0.000557, "files_total_bytes": 0.0, "history": "ShR", "http_status_error": 0, "http_trans_depth": 0, "is_GET_mthd": 0, "is_file_transfered": 0, "missed_bytes": 0, "proto": "tcp", "service": "-", "src_bytes": 0.0, "src_ip_bytes": 120, "src_pkts": 3}}`
- `ev_99423c59` — tool: `detect_intrusion`; result: `{"case_id": "case_0128719", "class_scores": {"benign": 0.006301136150965192, "bruteforce": 0.001377560223320247, "ddos": 0.9574370137667279, "probe": 0.034884289858986686}, "model_id": "sha256:236f94fb731645afd1063dab76b1b3d1d5656469450f9eb919c59b9c23d5510d", "note": "This is a model prediction, not ground truth. Score calibration has not been verified.", "predicted_class": "ddos"}`
- `ev_a9eb2999` — tool: `retrieve_security_knowledge`; result: `{"note": "General security knowledge, not observations of this case. Similarity is not a probability.", "passages": [{"accessed": "2026-12-15", "class_tag": "ddos", "excerpt": "Protocol attacks cause a service disruption by over-consuming server resources and/or the resources of network equipment", "passage_id": "K01", "similarity": 0.509104, "source_title": "What is a DDoS attack? | Cloudflare", "source_url": "https://www.cloudflare.com/learning/ddos/what-is-a-ddos-attack/"}, {"accessed": "2026-12-15", "class_tag": "probe", "excerpt": "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation.", "passage_id": "K03", "similarity": 0.073647, "source_title": "Network Service Discovery | MITRE ATT&CK T1046", "source_url": "https://attack.mitre.org/techniques/T1046/"}], "query": "protocol attacks service disruption", "status": "ok"}`
- `ev_b4e6ddca` — tool: `explain_prediction`; result: `{"additivity_check": "passed", "base_value": 0.5801987290377426, "case_id": "case_0128719", "class_score": 0.9574370137667279, "note": "Contributions explain the model score only. They do not establish that an attack occurred or why. 'absent' means that category was not observed.", "predicted_class": "ddos", "reconstructed_score": 0.95743701376673, "top_encoded_features": [{"category_state": "absent", "contribution": 0.055840985121376974, "encoded_feature": "categorical__conn_state_SF", "encoded_value": 0.0}, {"category_state": "present", "contribution": 0.04643780352485517, "encoded_feature": "categorical__conn_state_RSTO", "encoded_value": 1.0}, {"category_state": "present", "contribution": 0.040565676482541335, "encoded_feature": "categorical__service_-", "encoded_value": 1.0}, {"contribution": 0.03395399725728802, "encoded_feature": "numeric__src_bytes", "encoded_value": 0.0}, {"contribution": 0.03186515989454216, "encoded_feature": "numeric__dst_bytes", "encoded_value": 0.0}, {"category_state": "present", "contribution": 0.030781128542811276, "encoded_feature": "categorical__history_ShR", "encoded_value": 1.0}, {"contribution": 0.025204550411341068, "encoded_feature": "numeric… [truncated; see source trace]`

## Limitations

This assessment cannot establish the actual cause of the DDoS attack or confirm if the traffic patterns are malicious.

## Trace integrity

- **Malformed or non-object JSONL lines skipped:** 0
- **Agent structural pass:** `True`
- This report is rendered from the trace and policy file; it does not independently validate the detector or the factual accuracy of the findings.
