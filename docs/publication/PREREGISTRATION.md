# ARGUS publication protocol

Frozen on 26 December 2026, before generating family B and before running Experiments C and D. The workspace root is not a Git repository, so the freeze is recorded as a UTC timestamp and SHA-256 in `PREREGISTRATION.freeze.json` rather than a commit. Any later change must be listed under deviations in `REPRODUCIBILITY.md`. All outcomes, including increases, decreases, and null differences, will be reported.

## Research question

To what extent do explicit label leakage, synthetic template bias, and data representation affect the measured performance and generalisation of traditional machine learning models and small language models in security incident classification?

## Experiment A

Document the four v2 leakage mechanisms from `research-audit/` and the preserved v2 data: explicit class names, class-correlated identifiers, gold-keyed retrieval, and class-specific giveaway phrases. Recompute historical scores and deterministic leakage-channel checks. These results are evidence of benchmark failure only.

## Experiment B

Reuse frozen v3 (seed 42; 800 train, 100 validation, 100 test), historical ML run `20261103T074252Z`, and historical Qwen run `20261103T091000Z`. Add a majority baseline that predicts the most frequent training label; ties go to the first label in the fixed label order.

Rerun Qwen3-4B on the same 100 v3 test incidents in raw and condensed form (200 generations), recording the model commit, hardware, and truncation. Report historical and new runs separately. Do not select between them by performance.

## Experiment C: family specifications

Family A is the unchanged v3 dataset. Family B adds one generator per class. Both use the same unchanged raw and condensed renderers, identity distribution, and class-independent background noise (3 to 8 events, plus one isolated SSH failure with probability 0.35).

| Class | Family A | Family B |
| --- | --- | --- |
| Benign Activity | Successful routine SSH, Windows, VPN, Microsoft 365, CloudTrail, and web access | Kubernetes health probes, scheduled container jobs, and successful Google Workspace sign-ins by the same user |
| Brute Force | Many SSH password failures against one account | Many Windows RDP logon failures (Event ID 4625, type 10) from one external address against one account, sometimes followed by lockout or success |
| Password Spray | Azure AD and VPN failures across many accounts from one source | Okta sign-in failures across many distinct accounts from one source, with the same common password fingerprint |
| Credential Stuffing | Nginx login API requests from many IPs with scripted clients | Auth0 authentication attempts from many distributed IPs, using previously exposed credential pairs, with mostly rejected and occasional accepted logins |
| Reconnaissance | Firewall denials across many ports and Suricata alert | Zeek connection logs showing one external host contacting many hosts and services without completing connections |
| Privilege Escalation | Windows special logon and local group membership changes | Linux auditd records showing a standard user abusing a set-user-ID program to obtain effective user ID 0 |
| Defense Evasion | Encoded PowerShell, Windows log clearing, Defender registry change | Google Cloud audit logs showing disabling of log sinks, stopping endpoint monitoring, and clearing shell history |
| Malware Execution | Office document spawning a temporary executable, followed by outbound connection | macOS endpoint records showing a downloaded disk-image application launching a hidden process, injecting into another process, and making periodic outbound connections |
| Data Exfiltration | Archive creation and large upload to personal storage | Zeek DNS logs showing many long encoded queries to one external domain and a large volume of outbound DNS traffic |
| Insider Threat | HR lifecycle flag, CloudTrail object reads, shared-file access, mass download | Workday departure notice followed by an employee using their own GitHub and Google Drive access to copy repositories and documents outside their team |

Generate 50 incidents per class (500 total), seed 42, with a distinct ID namespace. Per class, shuffle indices with a seeded hash and assign 40 train, 5 validation, and 5 test. Family identifiers are `A:<class slug>` and `B:<class slug>` and remain metadata only.

The condensed renderer is kept unchanged for comparability. It retains source counts and a small set of extracted fields, and it uses generator-provided evidence flags. Record this limitation; do not redesign the renderer after seeing results.

### Duplicate detection

- Literal exact duplicates: SHA-256 of the user text.
- Normalized exact duplicates: SHA-256 of `validate_v3_leakage.normalize(user text)`.
- Near duplicates: sets of character 5-grams of the normalized text. Use 128-permutation MinHash with seed 42. Candidate pairs have estimated Jaccard similarity of at least 0.6; confirm candidates by exact Jaccard similarity of at least 0.8.
- Compute separately for raw and condensed input, across the union of v3 and v3x.
- Connected components of near-duplicate pairs define near-duplicate groups.
- Report cross-family overlap. Do not remove or regenerate test examples based on model results.

### Splits and models

Directions, for both raw and condensed input:

1. `A_to_A`: train on A train (800), test on A test (100).
2. `A_to_B`: train on A train (800), test on all B (500).
3. `B_to_A`: train on B train (400), test on A test (100).
4. `B_to_B`: train on B train (400), test on B test (50).
5. `mixed_to_A` and `mixed_to_B`: train on the union of A train and B train, test on A test and B test respectively. This is the random-split comparison on the same test incidents.
6. `A400_to_B`: train on a deterministic subset of 40 A training incidents per class, test on all B. This checks sensitivity to training-set size.

Held-out directions must have disjoint template families. Report any near-duplicate overlap and, as a secondary analysis, scores on held-out test examples without a near duplicate in training.

Models: majority, TF-IDF with logistic regression, TF-IDF with linear SVM, and zero-shot Qwen3-4B. Classical models use the configuration selected on v3 validation data in the historical run: word TF-IDF, unigrams and bigrams, `min_df=2`, `max_features=50000`, sublinear term frequency, and `C=0.1`. Fit vectorizers on training data only. Keep this configuration fixed for every C direction and ablation. Validation partitions are not used to change the test protocol.

Qwen evaluates all 500 family-B incidents in both representations (1,000 generations).

### Shortcut ablations

Apply each mask to training and test text and refit classical models:

- `sources`: replace log-source names and aliases with `maskedsource`.
- `numbers`: replace numeric sequences, including ports, with `maskednum`.
- `files`: replace Windows and Unix paths and filenames with known extensions with `maskedfile`.
- `all`: apply files, then sources, then numbers.

Run ablations for `A_to_A`, `A_to_B`, `B_to_A`, and `B_to_B`. Report the top ten positive linear coefficients per class before and after masking. For binary linear classifiers, use signed coefficients for both classes.

## Experiment D: SecAlertBench

Use SecAlertBench at GitHub commit `42a84889fda912ca432c994924a1ccd4b9df6274`, locally only. No license was present. Do not redistribute records or derived text.

Sample 1,000 Attack and 1,000 Non-Attack records with Python `random.Random(42)`, drawing Attack first and then Non-Attack from the combined file in its original order, then shuffle the combined sample. This matches the size and seed of the authors' RQ1 protocol; the exact sampled records may differ because sampling starts from the combined file.

Model input is an allowlist of 18 fields: `attack_type`, `dip`, `host`, `method`, `rule_name`, `rsp_body`, `kill_chain_all`, `proto`, `xff`, `dport`, `rsp_status`, `parameter`, `sip`, `rsp_header`, `uri`, `req_header`, `req_body`, `sport`. Exclude `Label`. Serialize as `Alert fields (JSON):` followed by indented JSON, as in the authors' script.

Classical evaluation uses five-fold out-of-fold predictions:

- Random: `StratifiedKFold(n_splits=5, shuffle=True, random_state=42)`.
- Grouped: `StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)` grouped by `rule_name`.
- Secondary stricter grouped split: merge `rule_name` groups whenever records are duplicates after removing `Label`, `sip`, `dip`, and `sport`, or are near duplicates. Near duplicates use the same 0.8 threshold on normalized content, with MinHash.

Features: character TF-IDF (`analyzer="char"`, 2 to 4 characters, `min_df=2`, `max_features=50000`, sublinear term frequency). Use logistic regression and linear SVM with fixed `C=1.0`, plus majority. No test-based tuning.

Field ablations for random and primary grouped splits: remove `rule_name`; remove `attack_type`; remove both. The stricter split uses all fields.

Qwen evaluates all 2,000 sampled alerts zero-shot. Use the authors' binary task description, adapted to return JSON `{"attack_type":"Attack"}` or `{"attack_type":"Non-Attack"}`. Binary and ten-class results are separate tasks.

## Qwen configuration

- Model: `unsloth/Qwen3-4B-unsloth-bnb-4bit`, pinned for new runs to `bbe12ebf9362b3bcbf44e826e4c98910f2c02e72`. This is the revision selected for new runs and is not asserted to be the historical revision.
- 4-bit bitsandbytes, greedy decoding, thinking disabled, seed 42, maximum input length 2048.
- Maximum new tokens: 128 for ten-class tasks, 32 for binary tasks.
- Retain every example. Truncate over-length inputs with the tokenizer's default right truncation, matching the existing v3 evaluator.
- Shard and resume without changing predictions. Only complete runs enter the final tables.

## Scoring

- Primary: parse with the existing ARGUS parser, extended only to accept the binary label set. Invalid or missing labels are `__UNPARSED__` and count as incorrect.
- Secondary: metrics restricted to parsed responses, reported with the number retained.
- Classify each Qwen output as correct, valid but incorrect, or invalid.
- Input truncation: original prompt length greater than 2048 tokens. Output truncation: generated tokens reach the generation limit. Report these separately and report metrics within each stratum.
- Metrics: accuracy, macro precision, macro recall, macro-F1, per-class precision, recall and F1, confusion matrices with an invalid column, invalid-response rate, input and output tokens, and latency. Macro averages cover all task labels; undefined values are zero.
- Binary: TPR, FPR, precision, and F1 for Attack. Invalid outputs remain in the denominators.
- Classical models have no generated tokens; record those fields as unavailable.

## Statistics

- 95% percentile confidence intervals from 10,000 cluster-bootstrap resamples, seed 42.
- Synthetic clusters: near-duplicate connected components within the evaluated representation, restricted to the evaluated examples. Report the number of clusters.
- External clusters: `rule_name`.
- Also report Wilson intervals for accuracy. A bootstrap interval of [1, 1] for perfect predictions does not establish zero population error.
- Exact two-sided McNemar tests for paired comparisons on identical examples.
- Because paired examples may be correlated, also run a two-sided cluster sign-flip test on per-cluster differences in correctness (10,000 randomizations, seed 42). Use this grouped test for primary significance claims.
- For comparisons between different test sets, report an independent cluster-bootstrap interval for the accuracy difference; do not use McNemar.
- Alpha 0.05. Apply Holm correction across the complete predefined list below, separately for McNemar and the grouped test. Keep pending comparisons in the correction family with p=1.

### Predefined paired comparisons

For each representation (raw, condensed):

1. B: Qwen historical raw versus condensed is listed once below.
2. B: logistic regression versus linear SVM on A test.
3. B: logistic regression versus Qwen historical on A test.
4. B: Qwen historical versus Qwen rerun on A test.
5. C: logistic regression versus linear SVM on `A_to_B`.
6. C: logistic regression versus Qwen on `A_to_B`.
7. C: linear SVM versus Qwen on `A_to_B`.
8. C: logistic regression versus Qwen on A test, using `B_to_A` for logistic regression.
9. C: for each of logistic regression and linear SVM, mixed versus held-out on A test (`mixed_to_A` versus `B_to_A`).
10. C: for each of logistic regression and linear SVM, mixed versus held-out on B test (`mixed_to_B` versus `A_to_B` restricted to B test).
11. C: for each of logistic regression and linear SVM, unmasked versus each of the four ablations, on `A_to_A` and `A_to_B`.

Across representations:

12. Historical Qwen raw versus condensed on A test.
13. Rerun Qwen raw versus condensed on A test.
14. Qwen raw versus condensed on all B.
15. For each of logistic regression and linear SVM, raw versus condensed on `A_to_A` and on `A_to_B`.

External:

16. For each of logistic regression and linear SVM, random versus grouped split.
17. For each of logistic regression and linear SVM, grouped versus stricter grouped split.
18. For each of logistic regression and linear SVM, and for random and grouped splits, full fields versus each of the three field ablations.
19. For each of logistic regression and linear SVM, grouped split versus Qwen.
20. For each of logistic regression, linear SVM (grouped), and Qwen, model versus majority.

### Predefined unpaired comparisons

For each representation and each of logistic regression and linear SVM: `A_to_A` versus `A_to_B`, and `B_to_B` versus `B_to_A`. For Qwen, compare A test with all B within each representation. Report these as descriptive intervals.
