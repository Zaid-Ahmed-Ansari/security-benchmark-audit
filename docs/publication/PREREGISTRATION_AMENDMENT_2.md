# Amendment 2: pre-submission revision experiments

This amendment was written after the classical results and historical Qwen results had been examined, and before generating or evaluating the corrected representation. It is a local timestamped freeze. All new experiments are secondary analyses on previously used test sets. The original protocol, Amendment 1, original datasets, and original results remain unchanged.

## Corrected condensed representation

Generate separate datasets for all 1,000 family-A and 500 family-B incidents, preserving IDs, labels, and splits. The corrected renderer receives only observable event content, event sources, timestamps, and the primary host, user, and internal IP. It treats every event equally. It reports the total event count and removes `Evidence events`, `Noise events`, and `Noise note`. Extraction patterns remain the same. The fallback for usernames uses only the primary user. Apply the existing condensed length limit.

Audit invariance to changes in labels, incident metadata, and event flags; check explicit labels and identifiers, generator-derived fields, benign-class probes, and duplicate overlap.

Refit majority, LR, and linear SVM models with the original word TF-IDF features, C=0.1, and original splits for Experiments B and C, including all masking conditions and directions. Repeat Experiment E on the same 100 incidents and transformations. For background insertion, append three observable health-check events and rerender. For removal experiments, retain the original experimental definition of which events are removed, then rerender the retained events without exposing their flags. Removal interventions use generator annotations only to define the intervention.

As a separate classical sensitivity check, remove only the explicit `Background noise events` summary line from raw inputs and refit LR and SVM for A→A, B→B, A→B, and B→A. This does not undo flag-dependent raw compaction.

## Fixed language-model samples

`AMENDMENT_2_samples.json` reuses the 40 synthetic Qwen incidents from Amendment 1: 20 family-A test incidents and 20 family-B test incidents, two per class in each family. It also reuses the 40 external Qwen alerts. The context experiment uses a seeded balanced subset of 20 of those external alerts. Robustness uses the combined hostname, IP, and timestamp transformation for one seeded incident per class in each family (20 variants). Selection does not use predictions or truncation status.

## Additional language-model runs

| Run | Model | Inputs | Input limit | Output limit | Generations |
| --- | --- | --- | ---: | ---: | ---: |
| Corrected condensed | Qwen3-4B | 40 synthetic corrected condensed | 2,048 | 128 | 40 |
| Context sensitivity | Qwen3-4B | 40 synthetic raw and 20 external | 8,192 | 128 synthetic; 32 external | 60 |
| Output sensitivity | Qwen3-4B | 40 synthetic raw | 2,048 | 256 | 40 |
| Additional model | Phi-4-mini-instruct | 40 synthetic raw, 40 synthetic corrected condensed, 40 external, 20 raw robustness variants | 2,048 | 128 synthetic; 32 external | 140 |

Total: 280 additional generations. The original Qwen runs remain unchanged.

Qwen remains `unsloth/Qwen3-4B-unsloth-bnb-4bit` at `bbe12ebf9362b3bcbf44e826e4c98910f2c02e72`. Phi is `microsoft/Phi-4-mini-instruct` at `cfbefacb99257ffa30c83adab238a50856ac3083`. Both use 4-bit NF4 quantization, greedy decoding, seed 42, the same system and user messages, and their own chat templates. Qwen thinking remains disabled. Right truncation retains the first tokens up to the input limit.

Before evaluating Phi, load it and generate a response for a designated training incident to check memory and runtime. If Phi cannot run within the Colab T4 budget, record the failure and retain Qwen as a single-model case study. Do not choose a model or configuration based on test performance.

Compare each sensitivity condition with the pinned original Qwen predictions for exactly the same IDs. Compare Phi and Qwen only on identical IDs and representations. Report input truncation, output truncation, invalid-response rate, accuracy, macro-F1, and input and output token usage separately. Invalid responses count as incorrect. Report all outcomes. New paired comparisons use exact McNemar tests with a separate Holm correction; they are descriptive secondary analyses.

## Case study

Use the raw LR predictions for brute force: the first family-A test incident and the first family-B incident in dataset order that matches the most frequent cross-family error for that class. Present the pair as illustrative and report the frequency of that outcome.
