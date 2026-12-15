# Validation challenge-set selection rule

Purpose:
Construct a reproducible, class-balanced development challenge set.
This is not an unbiased estimate of performance on natural traffic.

Source:
data/processed/validation.parquet

Detector:
models/detector_rf.joblib
Expected SHA-256:
236f94fb731645afd1063dab76b1b3d1d5656469450f9eb919c59b9c23d5510d

True-label column:
attack_category

Classes, in selection order:
benign, bruteforce, ddos, probe

Sample:
For each true class, select 2 detector errors and 3 detector-correct
controls, without replacement. Total: 20 cases.

Definitions:
An error has a detector prediction different from attack_category.
A control has a detector prediction equal to attack_category.

Reproducibility:
Sort each candidate pool by case_id.
Use pandas DataFrame.sample with n equal to the required count,
replace=False, and random_state=42, independently for each pool.
Record the pandas version and the validation file SHA-256 in the
audit file.

Failure rule:
Stop if any pool has too few cases or case IDs are not unique.
Do not silently change quotas or substitute cases.

Selection boundary:
Use validation labels and detector predictions only.
Do not use agent outputs or test records.

Outputs:
manifests/validation_challenge20_seed42.json   (case IDs only)
reports/audit/validation_challenge20_audit.json (labels, error/control
membership, predictions; never read by agent code)

Evaluation:
Use the same cases for think=True and think=False.
Keep incomplete and failed investigations in the results.
Report validation challenge results separately from random test results.

Timing:
Commit this rule before generating the manifest or running the agent on
it. Earlier development runs already happened; this rule applies only to
this selection.