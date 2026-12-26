# Benchmark audit: v2 (raw)

Records: 1000. Labels: Benign Activity, Brute Force, Password Spray, Credential Stuffing, Reconnaissance, Privilege Escalation, Defense Evasion, Malware Execution, Data Exfiltration, Insider Threat.

Results are separate measurements. This report does not combine them into an overall reliability score.

## Leakage

### Ground truth label exposure

| Measurement | Value |
| --- | --- |
| n | 1000 |
| records_containing_own_label | 1000 |
| records_containing_any_label | 1000 |
| rate | 1.0000 |
| note | A label word can also be legitimate content; occurrence alone does not prove leakage. |

#### test probe

| Measurement | Value |
| --- | --- |
| n | 100 |
| covered | 100 |
| coverage | 1.0000 |
| correct | 100 |
| accuracy | 1.0000 |
| accuracy_when_covered | 1.0000 |

### Class correlated identifiers

| Measurement | Value |
| --- | --- |
| split | declared train and test splits |
| records_exposing_own_identifier | 1000 |
| note | Numeric identifiers are grouped into bands of 100; mappings are learned from training records. |

#### stored identifier probe

| Measurement | Value |
| --- | --- |
| n | 100 |
| covered | 100 |
| coverage | 1.0000 |
| correct | 100 |
| accuracy | 1.0000 |
| accuracy_when_covered | 1.0000 |

#### model input identifier probe

| Measurement | Value |
| --- | --- |
| n | 100 |
| covered | 100 |
| coverage | 1.0000 |
| correct | 100 |
| accuracy | 1.0000 |
| accuracy_when_covered | 1.0000 |

### Metadata association

| Measurement | Value |
| --- | --- |
| note | Metadata is assessed separately; association does not imply that the field is supplied to the model. |

#### fields

##### source count

| Measurement | Value |
| --- | --- |
| distinct_values | 8 |
| n | 100 |
| covered | 100 |
| coverage | 1.0000 |
| correct | 26 |
| accuracy | 0.2600 |
| accuracy_when_covered | 0.2600 |

##### sources

| Measurement | Value |
| --- | --- |
| distinct_values | 149 |
| n | 100 |
| covered | 97 |
| coverage | 0.9700 |
| correct | 65 |
| accuracy | 0.6500 |
| accuracy_when_covered | 0.6701 |

##### split

| Measurement | Value |
| --- | --- |
| distinct_values | 3 |
| n | 100 |
| covered | 0 |
| coverage | 0.0000 |
| correct | 0 |
| accuracy | 0.0000 |
| accuracy_when_covered | — |

##### variant

| Measurement | Value |
| --- | --- |
| distinct_values | 1 |
| n | 100 |
| covered | 100 |
| coverage | 1.0000 |
| correct | 10 |
| accuracy | 0.1000 |
| accuracy_when_covered | 0.1000 |

### Label dependent context

| Measurement | Value |
| --- | --- |
| records_with_context | 0 |
| note | No retrieved-context blocks or context fields were found. |

### Known giveaway phrases

#### probe

| Measurement | Value |
| --- | --- |
| n | 100 |
| covered | 90 |
| coverage | 0.9000 |
| correct | 90 |
| accuracy | 0.9000 |
| accuracy_when_covered | 1.0000 |

### Class correlated text

| Measurement | Value |
| --- | --- |
| features_considered | 317 |
| note | Word features occurring in at least five training documents, ranked by class purity. Predictive words may be legitimate evidence. |

#### leading features

| feature | label | training_documents | purity |
| --- | --- | --- | --- |
| access | Credential Stuffing | 80 | 1.0000 |
| accessmask | Insider Threat | 80 | 1.0000 |
| accounts | Insider Threat | 80 | 1.0000 |
| activity | Benign Activity | 80 | 1.0000 |
| administrators | Privilege Escalation | 80 | 1.0000 |
| amp | Privilege Escalation | 80 | 1.0000 |
| anomaly_score | Insider Threat | 80 | 1.0000 |
| api | Credential Stuffing | 80 | 1.0000 |
| appdata | Malware Execution | 80 | 1.0000 |
| auditd | Defense Evasion | 80 | 1.0000 |
| azure | Password Spray | 80 | 1.0000 |
| bad_password | Password Spray | 80 | 1.0000 |
| benign | Benign Activity | 80 | 1.0000 |
| body_user | Credential Stuffing | 80 | 1.0000 |
| brute | Brute Force | 80 | 1.0000 |
| bruteforce | Brute Force | 80 | 1.0000 |
| bucket | Data Exfiltration | 80 | 1.0000 |
| bucketname | Insider Threat | 80 | 1.0000 |
| bulk_download | Insider Threat | 80 | 1.0000 |
| bytes_sent | Data Exfiltration | 80 | 1.0000 |

## Contamination

### Duplicates

#### literal

| Measurement | Value |
| --- | --- |
| records | 1000 |
| unique | 1000 |
| duplicate_groups | 0 |
| redundant_records | 0 |

#### normalized

| Measurement | Value |
| --- | --- |
| records | 1000 |
| unique | 1000 |
| duplicate_groups | 0 |
| redundant_records | 0 |

### Near duplicates

| Measurement | Value |
| --- | --- |
| pairs | 13284 |
| groups | 55 |
| largest_group | 100 |
| pairs_with_different_labels | 0 |
| threshold | 0.8000 |

### Train test overlap

| Measurement | Value |
| --- | --- |
| split | declared train and test splits |
| train_n | 800 |
| test_n | 100 |
| shared_ids | 0 |
| literal_duplicate_test_records | 0 |
| normalized_duplicate_test_records | 0 |
| shared_groups | — |
| test_records_in_shared_groups | — |
| near_duplicate_test_records | 100 |

### Template families

Unavailable: No template-family or grouping information

## Generalization

### Evaluation

Unavailable: No saved evaluation for this dataset; supply --predictions

### Performance gaps

Unavailable: No saved evaluation conditions

## Robustness

### Counterfactuals

Unavailable: No saved robustness results; supply --robustness-pairs

### Stability

Unavailable: No saved robustness predictions

### Feature sensitivity

Unavailable: No saved feature-ablation results

## Limitations

- Automated measurements identify indicators of benchmark weaknesses; they do not independently verify semantic correctness.
- Class-correlated features may represent legitimate security evidence.
- Saved model results apply only to the recorded models, inputs, and evaluation conditions.
- Benchmark results do not establish performance in production environments.
- This dataset is synthetic.
- Historical v2 results are invalid as measures of classification capability because of label leakage.

## Provenance

| Measurement | Value |
| --- | --- |
| created_utc | 2026-12-26T12:32:49.486715+00:00 |
| python | 3.9.6 |
| seed | 42 |

### command

- python
- -m
- argus_audit
- --dataset
- v2
- --output
- reports/v2

### inputs

| Measurement | Value |
| --- | --- |
| datasets/v2/argus_raw_v2.jsonl | df885192e44d41f04c86a3819d6ef2e6ae0485e424b9c90ebb25b5afaa8c29ab |

### code

| Measurement | Value |
| --- | --- |
| scripts/argus_audit/__init__.py | d085c5ad2d759c388ab89e67f26d14c338bb74637bc63e8b11063f75e4391155 |
| scripts/argus_audit/__main__.py | 56bf4feefa4547129ddbbfe604a8b157671b699e89048a0f8d3fa928bb1b3c85 |
| scripts/argus_audit/adapters.py | d3079b770f1ece7d307cd1dbc626727016236dd466d35d20b8d6c5c3efb2be90 |
| scripts/argus_audit/checks.py | fcc001bc4a04aadacf295c2fd93324e18a0ca5cf141a109519b792b65ef184ee |
| scripts/argus_audit/cli.py | 5caec912a85e2788660606d7b9e5d1d0e000d2c416f5b5d490b2899c928645f6 |
| scripts/argus_audit/report.py | 2fa21c3d74f2f9db39c55bd463aee915f9822a7083a2b9064c779f742f9ddd0b |
| scripts/publication/common.py | 48e3df65ed6da365aa72fa9b27cb194a0f13faf96e87c43ad8012ba6fd8359d6 |
| scripts/publication/template_audit.py | 96f7b1eff5c7ce43a224dc4f388a6a1ec988340bd303d6af79e6233015907bbb |
| scripts/publication/stats.py | c79844f12ff4136dadeed1a61d88262751f7d85812a6694cafddf8ab07c38872 |
| scripts/publication/robustness_stats.py | 9faa9eedabbaa8ea578a07410de48bd6b46256da3deeaf9bf8efacd600a6a511 |
| scripts/validate_v3_leakage.py | 99068ccbcef032be015813b2c614901414b0b91a1734b8a6610ca6548b4e0d44 |

### protocols

| Measurement | Value |
| --- | --- |
| original | e2512c4948f863b7595bfee0d45e33ec2e52f684d3bfc6297f8cdb2213783757 |
| amendment_1 | f148c1663e718f5baafc95e326b1965d9114654c1037f12e06a0a00cbbe16f23 |
