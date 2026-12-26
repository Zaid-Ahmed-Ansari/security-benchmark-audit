# Benchmark audit: v3 (raw)

Records: 1000. Labels: Benign Activity, Brute Force, Password Spray, Credential Stuffing, Reconnaissance, Privilege Escalation, Defense Evasion, Malware Execution, Data Exfiltration, Insider Threat.

Results are separate measurements. This report does not combine them into an overall reliability score.

## Leakage

### Ground truth label exposure

| Measurement | Value |
| --- | --- |
| n | 1000 |
| records_containing_own_label | 0 |
| records_containing_any_label | 0 |
| rate | 0.0000 |
| note | A label word can also be legitimate content; occurrence alone does not prove leakage. |

#### test probe

| Measurement | Value |
| --- | --- |
| n | 100 |
| covered | 0 |
| coverage | 0.0000 |
| correct | 0 |
| accuracy | 0.0000 |
| accuracy_when_covered | — |

### Class correlated identifiers

| Measurement | Value |
| --- | --- |
| split | declared train and test splits |
| records_exposing_own_identifier | 0 |
| note | Numeric identifiers are grouped into bands of 100; mappings are learned from training records. |

#### stored identifier probe

| Measurement | Value |
| --- | --- |
| n | 100 |
| covered | 0 |
| coverage | 0.0000 |
| correct | 0 |
| accuracy | 0.0000 |
| accuracy_when_covered | — |

#### model input identifier probe

| Measurement | Value |
| --- | --- |
| n | 100 |
| covered | 0 |
| coverage | 0.0000 |
| correct | 0 |
| accuracy | 0.0000 |
| accuracy_when_covered | — |

### Metadata association

| Measurement | Value |
| --- | --- |
| note | Metadata is assessed separately; association does not imply that the field is supplied to the model. |

#### fields

##### dataset version

| Measurement | Value |
| --- | --- |
| distinct_values | 1 |
| n | 100 |
| covered | 100 |
| coverage | 1.0000 |
| correct | 10 |
| accuracy | 0.1000 |
| accuracy_when_covered | 0.1000 |

##### legacy scenario id

| Measurement | Value |
| --- | --- |
| distinct_values | 1000 |
| n | 100 |
| covered | 0 |
| coverage | 0.0000 |
| correct | 0 |
| accuracy | 0.0000 |
| accuracy_when_covered | — |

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
| covered | 0 |
| coverage | 0.0000 |
| correct | 0 |
| accuracy | 0.0000 |
| accuracy_when_covered | — |

### Class correlated text

| Measurement | Value |
| --- | --- |
| features_considered | 306 |
| note | Word features occurring in at least five training documents, ranked by class purity. Predictive words may be legitimate evidence. |

#### leading features

| feature | label | training_documents | purity |
| --- | --- | --- | --- |
| access | Credential Stuffing | 80 | 1.0000 |
| accessmask | Insider Threat | 80 | 1.0000 |
| accounts | Insider Threat | 80 | 1.0000 |
| agent | Defense Evasion | 80 | 1.0000 |
| amp | Privilege Escalation | 80 | 1.0000 |
| anomaly_score | Insider Threat | 80 | 1.0000 |
| api | Credential Stuffing | 80 | 1.0000 |
| appdata | Malware Execution | 80 | 1.0000 |
| auditd | Defense Evasion | 80 | 1.0000 |
| authanomalyscore | Password Spray | 80 | 1.0000 |
| azure | Password Spray | 80 | 1.0000 |
| azure_ad | Password Spray | 80 | 1.0000 |
| bad_password | Password Spray | 80 | 1.0000 |
| bin | Malware Execution | 80 | 1.0000 |
| body_user | Credential Stuffing | 80 | 1.0000 |
| bucket | Data Exfiltration | 80 | 1.0000 |
| bucketname | Insider Threat | 80 | 1.0000 |
| bulk_sensitive_upload | Data Exfiltration | 80 | 1.0000 |
| bytes_sent | Data Exfiltration | 80 | 1.0000 |
| casb | Insider Threat | 80 | 1.0000 |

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
| pairs | 12025 |
| groups | 60 |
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
| shared_groups | 10 |
| test_records_in_shared_groups | 100 |
| near_duplicate_test_records | 99 |

### Template families

| Measurement | Value |
| --- | --- |
| records_with_group | 1000 |
| records_without_group | 0 |
| groups | 10 |
| note | Groups are template families for synthetic data and detection rules for SecAlertBench. |

## Generalization

### Evaluation

| Measurement | Value |
| --- | --- |
| source | runs/publication/exp_c/20261226T101609Z |

#### conditions

##### A to A|majority

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 0.1000 |
| macro_f1 | 0.0182 |
| train_n | 800 |
| condition | in-family random split |

##### A to A|logreg

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 1.0000 |
| macro_f1 | 1.0000 |
| train_n | 800 |
| condition | in-family random split |

##### A to A|linearsvm

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 1.0000 |
| macro_f1 | 1.0000 |
| train_n | 800 |
| condition | in-family random split |

##### B to A|majority

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 0.1000 |
| macro_f1 | 0.0182 |
| train_n | 400 |
| condition | held-out template family |

##### B to A|logreg

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 0.1900 |
| macro_f1 | 0.1198 |
| train_n | 400 |
| condition | held-out template family |

##### B to A|linearsvm

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 0.1800 |
| macro_f1 | 0.1130 |
| train_n | 400 |
| condition | held-out template family |

##### mixed to A|majority

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 0.1000 |
| macro_f1 | 0.0182 |
| train_n | 1200 |
| condition | mixed-family training |

##### mixed to A|logreg

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 1.0000 |
| macro_f1 | 1.0000 |
| train_n | 1200 |
| condition | mixed-family training |

##### mixed to A|linearsvm

| Measurement | Value |
| --- | --- |
| n | 100 |
| accuracy | 1.0000 |
| macro_f1 | 1.0000 |
| train_n | 1200 |
| condition | mixed-family training |

### Performance gaps

| Measurement | Value |
| --- | --- |
| note | Saved Experiment C conditions. Family-B held-out evaluation uses all family-B records; other family-B conditions use its test split. |

#### gaps

##### A to A to B to A|logreg

| Measurement | Value |
| --- | --- |
| reference | A_to_A |
| comparison | B_to_A |
| accuracy_change | -0.8100 |
| macro_f1_change | -0.8802 |
| reference_n | 100 |
| comparison_n | 100 |

##### mixed to A to B to A|logreg

| Measurement | Value |
| --- | --- |
| reference | mixed_to_A |
| comparison | B_to_A |
| accuracy_change | -0.8100 |
| macro_f1_change | -0.8802 |
| reference_n | 100 |
| comparison_n | 100 |

##### A to A to B to A|linearsvm

| Measurement | Value |
| --- | --- |
| reference | A_to_A |
| comparison | B_to_A |
| accuracy_change | -0.8200 |
| macro_f1_change | -0.8870 |
| reference_n | 100 |
| comparison_n | 100 |

##### mixed to A to B to A|linearsvm

| Measurement | Value |
| --- | --- |
| reference | mixed_to_A |
| comparison | B_to_A |
| accuracy_change | -0.8200 |
| macro_f1_change | -0.8870 |
| reference_n | 100 |
| comparison_n | 100 |

## Robustness

### Counterfactuals

| Measurement | Value |
| --- | --- |
| source | runs/publication/exp_e/20261226T105430Z |

#### conditions

##### synthetic|raw|A|logreg|hostname

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|logreg|ip

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|logreg|timestamp

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|logreg|terminology

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|logreg|formatting

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|logreg|background

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|logreg|combined

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|linearsvm|hostname

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|linearsvm|ip

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|linearsvm|timestamp

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|linearsvm|terminology

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|linearsvm|formatting

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|linearsvm|background

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

##### synthetic|raw|A|linearsvm|combined

| Measurement | Value |
| --- | --- |
| n | 50 |
| changed | 50 |
| unchanged | 0 |
| not_applicable | 0 |
| validation_failures | 0 |
| original_accuracy | 1.0000 |
| transformed_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| original_macro_f1 | 1.0000 |
| transformed_macro_f1 | 1.0000 |
| macro_f1_change | 0.0000 |
| consistency | 1.0000 |
| correct_to_incorrect_rate | 0.0000 |
| incorrect_to_correct_rate | 0.0000 |
| transformed_invalid_rate | 0.0000 |

###### ci95

**accuracy change**

- 0.0000
- 0.0000

**macro f1 change**

- 0.0000
- 0.0000

**consistency**

- 1.0000
- 1.0000

### Stability

#### conditions

##### linearsvm

| Measurement | Value |
| --- | --- |
| records | 50 |
| stable_across_all | 50 |
| pairs | 350 |
| consistent_pairs | 350 |
| stable_fraction | 1.0000 |

##### logreg

| Measurement | Value |
| --- | --- |
| records | 50 |
| stable_across_all | 50 |
| pairs | 350 |
| consistent_pairs | 350 |
| stable_fraction | 1.0000 |

### Evidence removal

| Measurement | Value |
| --- | --- |
| source | runs/publication/exp_e/20261226T105430Z |

#### conditions

##### removal|raw|A|logreg|remove evidence

| Measurement | Value |
| --- | --- |
| n | 45 |
| persistence_rate | 0.1111 |
| any_attack_predicted | 42 |
| benign_or_non_attack_predicted | 3 |

###### confidence

| Measurement | Value |
| --- | --- |
| type | probability |

**predicted**

| Measurement | Value |
| --- | --- |
| original_mean | 0.2699 |
| transformed_mean | 0.1131 |
| mean_change | -0.1569 |

**original prediction**

| Measurement | Value |
| --- | --- |
| original_mean | 0.2699 |
| transformed_mean | 0.0990 |
| mean_change | -0.1709 |

##### removal|raw|A|logreg|remove noise

| Measurement | Value |
| --- | --- |
| n | 45 |
| persistence_rate | 1.0000 |
| any_attack_predicted | 45 |
| benign_or_non_attack_predicted | 0 |

###### confidence

| Measurement | Value |
| --- | --- |
| type | probability |

**predicted**

| Measurement | Value |
| --- | --- |
| original_mean | 0.2699 |
| transformed_mean | 0.3244 |
| mean_change | 0.0544 |

**original prediction**

| Measurement | Value |
| --- | --- |
| original_mean | 0.2699 |
| transformed_mean | 0.3244 |
| mean_change | 0.0544 |

##### removal|raw|A|linearsvm|remove evidence

| Measurement | Value |
| --- | --- |
| n | 45 |
| persistence_rate | 0.0667 |
| any_attack_predicted | 40 |
| benign_or_non_attack_predicted | 5 |

###### confidence

| Measurement | Value |
| --- | --- |
| type | decision_score |

**predicted**

| Measurement | Value |
| --- | --- |
| original_mean | 0.5317 |
| transformed_mean | -0.6788 |
| mean_change | -1.2105 |

**original prediction**

| Measurement | Value |
| --- | --- |
| original_mean | 0.5317 |
| transformed_mean | -0.8001 |
| mean_change | -1.3318 |

**margin**

| Measurement | Value |
| --- | --- |
| original_mean | 1.4108 |
| transformed_mean | 0.0365 |
| mean_change | -1.3743 |

##### removal|raw|A|linearsvm|remove noise

| Measurement | Value |
| --- | --- |
| n | 45 |
| persistence_rate | 1.0000 |
| any_attack_predicted | 45 |
| benign_or_non_attack_predicted | 0 |

###### confidence

| Measurement | Value |
| --- | --- |
| type | decision_score |

**predicted**

| Measurement | Value |
| --- | --- |
| original_mean | 0.5317 |
| transformed_mean | 0.8501 |
| mean_change | 0.3184 |

**original prediction**

| Measurement | Value |
| --- | --- |
| original_mean | 0.5317 |
| transformed_mean | 0.8501 |
| mean_change | 0.3184 |

**margin**

| Measurement | Value |
| --- | --- |
| original_mean | 1.4108 |
| transformed_mean | 1.7581 |
| mean_change | 0.3473 |

### Feature sensitivity

| Measurement | Value |
| --- | --- |
| source | runs/publication/exp_c/20261226T101609Z |
| note | Existing ablation experiments; synthetic ablations refit models on masked training and test inputs. |

#### conditions

##### raw|A to A|sources|logreg

| Measurement | Value |
| --- | --- |
| reference_accuracy | 1.0000 |
| ablated_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|A to A|sources|linearsvm

| Measurement | Value |
| --- | --- |
| reference_accuracy | 1.0000 |
| ablated_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|B to A|sources|logreg

| Measurement | Value |
| --- | --- |
| reference_accuracy | 0.1900 |
| ablated_accuracy | 0.1900 |
| accuracy_change | 0.0000 |
| macro_f1_change | -0.0006 |

##### raw|B to A|sources|linearsvm

| Measurement | Value |
| --- | --- |
| reference_accuracy | 0.1800 |
| ablated_accuracy | 0.1800 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|A to A|numbers|logreg

| Measurement | Value |
| --- | --- |
| reference_accuracy | 1.0000 |
| ablated_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|A to A|numbers|linearsvm

| Measurement | Value |
| --- | --- |
| reference_accuracy | 1.0000 |
| ablated_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|B to A|numbers|logreg

| Measurement | Value |
| --- | --- |
| reference_accuracy | 0.1900 |
| ablated_accuracy | 0.1600 |
| accuracy_change | -0.0300 |
| macro_f1_change | -0.0296 |

##### raw|B to A|numbers|linearsvm

| Measurement | Value |
| --- | --- |
| reference_accuracy | 0.1800 |
| ablated_accuracy | 0.1700 |
| accuracy_change | -0.0100 |
| macro_f1_change | -0.0176 |

##### raw|A to A|files|logreg

| Measurement | Value |
| --- | --- |
| reference_accuracy | 1.0000 |
| ablated_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|A to A|files|linearsvm

| Measurement | Value |
| --- | --- |
| reference_accuracy | 1.0000 |
| ablated_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|B to A|files|logreg

| Measurement | Value |
| --- | --- |
| reference_accuracy | 0.1900 |
| ablated_accuracy | 0.1500 |
| accuracy_change | -0.0400 |
| macro_f1_change | -0.0245 |

##### raw|B to A|files|linearsvm

| Measurement | Value |
| --- | --- |
| reference_accuracy | 0.1800 |
| ablated_accuracy | 0.1700 |
| accuracy_change | -0.0100 |
| macro_f1_change | -0.0111 |

##### raw|A to A|all|logreg

| Measurement | Value |
| --- | --- |
| reference_accuracy | 1.0000 |
| ablated_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|A to A|all|linearsvm

| Measurement | Value |
| --- | --- |
| reference_accuracy | 1.0000 |
| ablated_accuracy | 1.0000 |
| accuracy_change | 0.0000 |
| macro_f1_change | 0.0000 |

##### raw|B to A|all|logreg

| Measurement | Value |
| --- | --- |
| reference_accuracy | 0.1900 |
| ablated_accuracy | 0.1400 |
| accuracy_change | -0.0500 |
| macro_f1_change | -0.0413 |

##### raw|B to A|all|linearsvm

| Measurement | Value |
| --- | --- |
| reference_accuracy | 0.1800 |
| ablated_accuracy | 0.1600 |
| accuracy_change | -0.0200 |
| macro_f1_change | -0.0228 |

#### leading features

##### raw|A to A|none|logreg

###### Benign Activity

- ["consolelogin", 0.4598]
- ["10 data", 0.3473]
- ["ipaddress", 0.344]
- ["logontype 10", 0.344]
- ["name ipaddress", 0.344]

###### Brute Force

- ["22 2025", 0.4846]
- ["password", 0.3281]
- ["password for", 0.3281]
- ["port 22", 0.3281]
- ["admin", 0.3268]

###### Credential Stuffing

- ["nginx", 0.5441]
- ["access", 0.5358]
- ["access post", 0.5358]
- ["api", 0.5358]
- ["api v1", 0.5358]

###### Data Exfiltration

- ["proxy", 0.4793]
- ["proxy swg", 0.4793]
- ["swg", 0.4793]
- ["zip", 0.4284]
- ["seq", 0.4215]

###### Defense Evasion

- ["powershell", 0.4802]
- ["1102", 0.3407]
- ["1102 eventid", 0.3407]
- ["agent", 0.3407]
- ["auditd", 0.3407]

###### Insider Threat

- ["getobject", 0.4265]
- ["accounts", 0.3978]
- ["bucketname", 0.3978]
- ["bucketname prod", 0.3978]
- ["csv", 0.3978]

###### Malware Execution

- ["appdata", 0.4533]
- ["appdata local", 0.4533]
- ["local temp", 0.4533]
- ["temp", 0.4533]
- ["bin", 0.3535]

###### Password Spray

- ["50126", 0.5176]
- ["errornumber", 0.5176]
- ["errornumber 50126", 0.5176]
- ["operation userloginfailed", 0.5176]
- ["userloginfailed", 0.5176]

###### Privilege Escalation

- ["add", 0.3314]
- ["add data", 0.3314]
- ["amp", 0.3314]
- ["amp net", 0.3314]
- ["cmd exe", 0.3314]

###### Reconnaissance

- ["deny", 0.6557]
- ["action deny", 0.6305]
- ["deny src", 0.6305]
- ["port_probe", 0.6305]
- ["port_probe threshold_exceeded", 0.6305]

##### raw|A to A|none|linearsvm

###### Benign Activity

- ["consolelogin", 0.7063]
- ["10 data", 0.5377]
- ["200 512", 0.5358]
- ["512", 0.5358]
- ["dashboard", 0.5358]

###### Brute Force

- ["22 2025", 0.7371]
- ["10000", 0.4798]
- ["10000 failed", 0.4798]
- ["sshd 10000", 0.4798]
- ["admin", 0.4699]

###### Credential Stuffing

- ["nginx", 0.5895]
- ["access", 0.5803]
- ["access post", 0.5803]
- ["api", 0.5803]
- ["api v1", 0.5803]

###### Data Exfiltration

- ["proxy", 0.6034]
- ["proxy swg", 0.6034]
- ["swg", 0.6034]
- ["zip", 0.5401]
- ["seq", 0.5302]

###### Defense Evasion

- ["powershell", 0.7114]
- ["1102", 0.5048]
- ["1102 eventid", 0.5048]
- ["agent", 0.5048]
- ["auditd", 0.5048]

###### Insider Threat

- ["getobject", 0.4645]
- ["accounts", 0.4329]
- ["bucketname", 0.4329]
- ["bucketname prod", 0.4329]
- ["csv", 0.4329]

###### Malware Execution

- ["appdata", 0.6619]
- ["appdata local", 0.6619]
- ["local temp", 0.6619]
- ["temp", 0.6619]
- ["bin", 0.516]

###### Password Spray

- ["50126", 0.5541]
- ["errornumber", 0.5541]
- ["errornumber 50126", 0.5541]
- ["operation userloginfailed", 0.5541]
- ["userloginfailed", 0.5541]

###### Privilege Escalation

- ["add", 0.53]
- ["add data", 0.53]
- ["amp", 0.53]
- ["amp net", 0.53]
- ["cmd exe", 0.53]

###### Reconnaissance

- ["deny", 0.7466]
- ["action deny", 0.7176]
- ["deny src", 0.7176]
- ["port_probe", 0.7176]
- ["port_probe threshold_exceeded", 0.7176]

##### raw|B to A|none|logreg

###### Benign Activity

- ["kubelet", 0.3134]
- ["pod", 0.3134]
- ["report", 0.2561]
- ["application", 0.2401]
- ["application login", 0.2401]

###### Brute Force

- ["4625", 0.4266]
- ["4625 eventid", 0.4234]
- ["eventid 4625", 0.4234]
- ["name targetusername", 0.4234]
- ["system eventid", 0.4234]

###### Credential Stuffing

- ["description", 0.3178]
- ["user_name", 0.3178]
- ["user_agent", 0.3176]
- ["description failed", 0.303]
- ["failed login", 0.303]

###### Data Exfiltration

- ["query", 0.3641]
- ["dns", 0.3491]
- ["dns id", 0.3491]
- ["noerror", 0.3491]
- ["noerror query_len", 0.3491]

###### Defense Evasion

- ["activity", 0.2323]
- ["activity protopayload", 0.2323]
- ["authenticationinfo", 0.2323]
- ["authenticationinfo principalemail", 0.2323]
- ["callerip", 0.2323]

###### Insider Threat

- ["access", 0.2385]
- ["access temporary_exception", 0.2385]
- ["action git", 0.2385]
- ["actor_ip", 0.2385]
- ["clone", 0.2385]

###### Malware Execution

- ["library", 0.2705]
- ["users", 0.2705]
- ["endpointsecurity", 0.2365]
- ["endpointsecurity event", 0.2365]
- ["8443", 0.2198]

###### Password Spray

- ["actor alternateid", 0.3475]
- ["alternateid", 0.3475]
- ["client ipaddress", 0.3475]
- ["eventtype", 0.3475]
- ["eventtype user", 0.3475]

###### Privilege Escalation

- ["auid", 0.2911]
- ["syscall", 0.2911]
- ["bin", 0.2639]
- ["uid", 0.2639]
- ["usr", 0.2639]

###### Reconnaissance

- ["conn", 0.3249]
- ["conn id", 0.3249]
- ["conn_state", 0.3249]
- ["history orig_bytes", 0.3249]
- ["id orig_p", 0.3249]

##### raw|B to A|none|linearsvm

###### Benign Activity

- ["kubelet", 0.4277]
- ["pod", 0.4277]
- ["report", 0.3448]
- ["application", 0.3296]
- ["application login", 0.3296]

###### Brute Force

- ["4625", 0.6815]
- ["4625 eventid", 0.6766]
- ["eventid 4625", 0.6766]
- ["name targetusername", 0.6766]
- ["system eventid", 0.6766]

###### Credential Stuffing

- ["description", 0.4421]
- ["user_name", 0.4421]
- ["user_agent", 0.4417]
- ["description failed", 0.4218]
- ["failed login", 0.4218]

###### Data Exfiltration

- ["query", 0.5016]
- ["dns", 0.4807]
- ["dns id", 0.4807]
- ["noerror", 0.4807]
- ["noerror query_len", 0.4807]

###### Defense Evasion

- ["activity", 0.3127]
- ["activity protopayload", 0.3127]
- ["authenticationinfo", 0.3127]
- ["authenticationinfo principalemail", 0.3127]
- ["callerip", 0.3127]

###### Insider Threat

- ["access", 0.3253]
- ["access temporary_exception", 0.3253]
- ["action git", 0.3253]
- ["actor_ip", 0.3253]
- ["clone", 0.3253]

###### Malware Execution

- ["library", 0.3824]
- ["users", 0.3824]
- ["endpointsecurity", 0.3344]
- ["endpointsecurity event", 0.3344]
- ["8443", 0.3107]

###### Password Spray

- ["actor alternateid", 0.4712]
- ["alternateid", 0.4712]
- ["client ipaddress", 0.4712]
- ["eventtype", 0.4712]
- ["eventtype user", 0.4712]

###### Privilege Escalation

- ["auid", 0.3884]
- ["syscall", 0.3884]
- ["bin", 0.3522]
- ["uid", 0.3522]
- ["usr", 0.3522]

###### Reconnaissance

- ["conn", 0.3971]
- ["conn id", 0.3971]
- ["conn_state", 0.3971]
- ["history orig_bytes", 0.3971]
- ["id orig_p", 0.3971]

### Qwen robustness

Unavailable: Pinned Qwen robustness results have not been imported

## Limitations

- Automated measurements identify indicators of benchmark weaknesses; they do not independently verify semantic correctness.
- Class-correlated features may represent legitimate security evidence.
- Saved model results apply only to the recorded models, inputs, and evaluation conditions.
- Benchmark results do not establish performance in production environments.
- This dataset is synthetic.

## Provenance

| Measurement | Value |
| --- | --- |
| created_utc | 2026-12-26T12:32:51.933449+00:00 |
| python | 3.9.6 |
| seed | 42 |

### command

- python
- -m
- argus_audit
- --dataset
- v3
- --output
- reports/v3

### inputs

| Measurement | Value |
| --- | --- |
| datasets/v3/argus_raw_v3.jsonl | 54ea31fa60d8f7f437a47800919999d7ea5f02fab20058cfc96a609585bd0da5 |
| runs/publication/exp_c/20261226T101609Z/summary.json | 013a628670fc65d32ca4da51140639480858b2085b336fa4aaa16dd16110b688 |
| runs/publication/exp_e/20261226T105430Z/summary.json | daa6e240fd349f6d4993219a18e7e8dd8a455aa238e9f7d65a30d1f08b9adf0e |
| runs/publication/exp_e/20261226T105430Z/predictions.jsonl | 9fc710bb948998050308b98c99c445eedbfedd35ba5234acf244d65157930444 |
| runs/publication/exp_c/20261226T101609Z/features.json | b147c59d8a32c54c35750c00dfa91d8af808b2660e696aec3510feb23b061906 |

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
