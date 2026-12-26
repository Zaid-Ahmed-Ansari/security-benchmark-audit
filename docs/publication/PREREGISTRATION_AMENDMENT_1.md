# Preregistration amendment 1: controlled robustness and auditing

This amendment defines Experiment E. It leaves `PREREGISTRATION.md` and its 82 comparisons unchanged. Experiments A–D had already been executed and their classical results examined before this amendment was written. The same test partitions are reused here. This amendment is frozen before generating final Experiment E variants or evaluating transformed test inputs. Transformation development and validation use only the validation partitions of families A and B.

## Research questions and hypotheses

- **RQ1:** How does explicit and implicit leakage inflate benchmark performance? Reuse Experiment A and apply the auditing framework to v2, v3, v3x, and SecAlertBench.
- **RQ2:** How well do classification models generalise across unseen security log templates? Reuse Experiment C and report Experiment E separately for family A and family B.
- **RQ3:** How sensitive are classification models to behaviour-preserving changes in log representation?
- **RQ4:** Can a reusable auditing framework identify benchmark weaknesses across independently sourced datasets?

For each label-preserving transformation, the null hypothesis is that accuracy on original and transformed inputs is equal. The alternative is two-sided: accuracy may decrease or increase, and no change is also a possible outcome. Prediction consistency is reported separately because changes between incorrect classes do not change accuracy. For evidence removal, the null hypothesis is that the original prediction persists equally often after removing incident evidence and after removing only background noise; the alternative is two-sided. RQ1, RQ2, and RQ4 use descriptive measurements without a composite score.

## Sampling

The fixed samples are in `AMENDMENT_1_samples.json`. For each stratum, sort candidate IDs and shuffle them with Python `random.Random` seeded by the integer value of SHA-256 of `42:amendment1:<stratum>`.

- Synthetic: 50 family-A test incidents and 50 family-B test incidents, five per class in each family. Stratum names are `A:<class>` and `B:<class>`. Use the same incidents for raw and condensed input.
- Qwen synthetic: the first two shuffled incidents in each synthetic stratum, giving 40 incidents, raw input only.
- External: 200 alerts from the existing SecAlertBench sample, 100 per binary class. Stratum names are `external:Attack` and `external:Non-Attack`.
- Qwen external: the first 20 shuffled alerts in each external stratum, giving 40 alerts.

## Models

Use the four saved historical logistic regression and linear SVM pipelines trained on family A, for raw and condensed input. Verify their predictions against the original Experiment C predictions for `A_to_A` and `A_to_B`. If a saved model does not reproduce Experiment C, refit the original Experiment C configuration once, verify identical predictions, and freeze that model. Refit the 30 unablated external fold models once with the original settings and splits, verify every out-of-fold prediction, and freeze them. Stop if verification fails. No tuning is permitted. Each external alert is evaluated by the model whose original test fold contained that alert.

## Synthetic transformations

Apply each transformation directly to the frozen rendered user text. Regenerated structured incidents are used only to identify events and validate results. Preserve the order and content of unrelated existing lines. Do not rerender or retruncate label-preserving variants. Each individual transformation starts from the original text.

1. **Hostname (`hostname`).** Replace every generated hostname of the form `<type>-<number>.<domain>` with a new numeric identifier in 100–999. Preserve the host type and domain. Mapping is simultaneous, consistent, and one-to-one within an incident; replacements are disjoint from the original hostnames.
2. **IP addresses (`ip`).** Replace every valid IPv4 address consistently and one-to-one. Preserve RFC 1918 private, public, loopback, link-local, shared, or other special address category. Replacements are disjoint from all original addresses in the record. Preserve ports, direction markers, and surrounding text.
3. **Timestamps (`timestamp`).** Add seven days to every absolute timestamp, including ISO timestamps and Apache timestamps, preserving time of day, fractional seconds, and intervals. Condensed input has no absolute timestamps and is marked not applicable.
4. **Terminology (`terminology`).** Apply the fixed dictionary below simultaneously to prose in telemetry and descriptive summary labels. Preserve event IDs, commands, protocol codes, JSON keys, and XML attributes. In JSON, change only the values of `description`, `message`, `msg`, `details`, and `reason`. Do not change command-bearing fields. In condensed input, change only the descriptive field names listed below.
5. **Formatting (`formatting`).** Serialize complete JSON lines compactly, preserving keys, values, and key order. Leave truncated or incomplete JSON lines unchanged during formatting. Change the delimiters of the title lines from `=== ... ===` to `--- ... ---`, the raw identity-header delimiter from ` | ` to ` ; `, and the condensed source-count delimiter from `, ` to `; `.
6. **Background events (`background`).** Append three neutral Apache `GET /health HTTP/1.1` events with status 200, using the incident's internal IP and the latest existing event time. Update only the corresponding background, noise, and Apache counts. If a corresponding raw count is absent from the original capped summary, leave that summary otherwise unchanged and record the absence. Update the condensed noise note to reflect the most frequent noise source after insertion.
7. **Combination (`combined`).** Apply hostname, then IP, then timestamp replacement. Generate and evaluate individual transformations before the combination.

### Terminology dictionary

| Original | Replacement |
| --- | --- |
| Accepted password | Password accepted |
| Failed password | Password failed |
| Accepted publickey | Publickey accepted |
| invalid user | unknown user |
| Failed Login | Login failed |
| Successful Login | Login successful |
| wrong password | incorrect password |
| probe threshold | threshold for probes |
| readiness probe | probe for readiness |
| container restarted | container was restarted |
| report completed | report finished |
| after planned rollout | following planned rollout |
| Employee Termination Submitted | Employee termination request submitted |
| IDS alert | IDS warning |
| DLP alert | DLP warning |
| CASB alert | CASB warning |
| Authentication failures | Failed authentication |
| Background noise events | Background unrelated events |
| Failed login | Login failure |
| Successful auth | Successful authentication |

Condensed field names: `Failed auth events` → `Failed authentication events`; `Distinct usernames` → `Unique usernames`; `Destination ports` → `Target ports`; `Evidence events` → `Incident evidence events`; `Noise events` → `Background events`; `Window minutes` → `Window duration in minutes`. Also change `unrelated` to `unconnected` in the condensed noise note.

## Evidence removal

For the 90 synthetic attack incidents:

- **`remove_evidence`:** Remove every telemetry line derived from an event marked as incident evidence, including truncated lines and their aggregate labels. Remove derived summaries and reconstruct only the summaries supported by retained background events. Retain the original background telemetry and the class-independent identity header when present. For condensed input, retain the title and primary identity fields and compute the remaining fields from background events only.
- **`remove_noise`:** Control that removes only background-noise telemetry and its aggregate labels, retaining incident evidence. Update summaries to the retained evidence.

If a rendered line matches both evidence and background events, remove it in the evidence-removal condition and retain it in the control condition. Do not introduce previously omitted telemetry. Store the original category only as a reference label and do not assign a benign label. Measure persistence of the original prediction, prediction of any attack class, prediction of Benign Activity, and changes in confidence. For logistic regression, confidence is the probability of the original predicted class and the maximum predicted probability. For linear SVM, report the decision score of the original predicted class and the margin between the two highest decision scores; these are not probabilities. Classical models cannot abstain.

## External transformations

- **`compact_json`:** Serialize the same alert fields with compact JSON separators, retaining the existing prefix, field order, and values.
- **`ip`:** Apply the same category-preserving, consistent IPv4 remapping to all string values of the alert, including repeated occurrences. Preserve field names and non-string values.

Reuse existing detector-field ablations. Keep random, rule-grouped, strict, and counterfactual conditions distinct. Store all transformed external records under `data/external/secalertbench/`.

## Validation and inclusion

Validate entity mappings, preserved ports and direction, class-specific indicators, chronology and intervals, metadata, newly introduced leakage, and deterministic repetition. For formatting, check parsed equality. For background insertion, check that all original lines remain and that counts change correctly. For removal, check retained and removed event provenance. These are programmatic consistency checks and do not establish semantic equivalence independently.

Record each variant as `changed`, `unchanged`, or `not_applicable`, separately from validation status. The primary analysis includes every applicable sampled variant, including unchanged variants. Report changed-only and unchanged subsets separately, with terminology coverage by family and class. Not-applicable cases are reported and excluded from applicable-case metrics. Retain validation failures in the report and in the full analysis, and also report results restricted to valid pairs. Do not replace incidents or tune transformations after seeing results. Record character-length changes and original truncation.

## Metrics

Record original and transformed predictions, correctness, transformation, consistency, correct-to-incorrect, incorrect-to-correct, incorrect-to-different-incorrect, accuracy and macro-F1 changes, invalid responses, and truncation. Differences are transformed minus original.

Primary metrics are accuracy change and prediction consistency. Consistency is the fraction of pairs with identical valid predictions; two invalid predictions are not counted as consistent. Secondary metrics are macro-F1, transition rates, invalid-response rates, input and output truncation, coverage, and evidence-removal confidence. Correct-to-incorrect and incorrect-to-correct rates use all evaluated pairs as the denominator; also report rates conditional on original correctness. Invalid outputs count as incorrect. Macro-F1 averages over all labels of the task.

## Statistical tests

Use exact two-sided McNemar tests on paired correctness and 10,000 paired percentile cluster-bootstrap resamples with seed 42 for accuracy, macro-F1, and consistency. Cluster synthetic incidents by template family and SecAlertBench alerts by detection rule. Also report the existing cluster sign-flip test as a secondary test.

The amendment's Holm family consists of:

- Synthetic classical: 2 representations × 2 models × 2 families × 7 transformations, excluding 4 not-applicable condensed timestamp comparisons: 108.
- External classical: 3 split types × 2 models × 2 transformations: 12.
- Qwen synthetic: 2 families × 7 transformations: 14.
- Qwen external: 2 transformations: 2.
- Evidence removal versus noise-removal control, testing persistence of the original prediction: classical 2 representations × 2 models × 2 families: 8.

Total: **144 comparisons**. Apply Holm correction at alpha 0.05 separately to McNemar p-values and cluster sign-flip p-values, keeping all 144 comparisons in the family. Pending Qwen comparisons enter as p=1. The original 82 comparisons remain unchanged. Changed-only subsets, valid-only subsets, pooled families, and Qwen evidence removal are descriptive. When comparing Qwen with classical models, restrict classical results to the identical Qwen subset.

## Budget

- Synthetic classical: 100 × 7 = 700 label-preserving variants, plus 90 × 2 = 180 removal and control variants, per representation. Total 1,760 variants and 3,520 predictions across two models, counting not-applicable cases as recorded rows.
- External classical: 200 × 2 transformations × 3 split types × 2 models = 2,400 transformed predictions.
- Qwen: 40 × 7 = 280 synthetic label-preserving generations, 36 evidence-removal generations, and 40 × 2 = 80 external generations. Total 396 additional generations, 3,596 including the original 3,200. Estimated 30–60 additional minutes on a Colab T4.
- Qwen uses the original pinned model revision, prompts, greedy decoding, and truncation. Reuse the new pinned Experiment B, C, and D predictions as original outputs. Run all fixed Qwen variants, including unchanged ones, to preserve the fixed budget.
- Classical work is CPU only, estimated under 30 minutes.

## Limitations

Automated checks do not prove semantic equivalence. The same author writes the data and the transformations. The test sets were examined in earlier experiments. In-family classical accuracy is at a ceiling. Some inputs are already truncated, and transformations can change input length and Qwen truncation. Only ten template families exist per synthetic family group. SecAlertBench is the only independent external dataset and is binary. The condensed representation exposes generator-derived evidence counts. Evidence removal may leave residual information in background noise, including false leads. Synthetic results do not establish production performance.

Any deviation from this amendment must be documented in `REPRODUCIBILITY.md` without rewriting this frozen file.
