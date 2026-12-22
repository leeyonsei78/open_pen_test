# Paired matrix statistics

- Matrix: `model`
- Baseline: `rules+ml`
- Unit: paired seed-level summaries; campaign rows are not treated as independent.
- p-values use Holm-Bonferroni correction across all matrix comparisons.

| Alternative | Metric | n | Baseline mean | Alternative mean | Δ | 95% CI for Δ | Holm p | Cohen dz | Reject α=.05 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| llama3.1:8b | attack_block_rate | 10 | 0.875 | 1.0 | 0.125 | [0.125, 0.125] | 0.011708 | None | True |
| llama3.1:8b | attack_detection_rate | 10 | 0.9375 | 1.0 | 0.0625 | [0.0625, 0.0625] | 0.011708 | None | True |
| llama3.1:8b | normal_friction_rate | 10 | 0.0 | 0.779167 | 0.779167 | [0.741667, 0.8125] | 0.011708 | 12.513116 | True |
| llama3.1:8b | event_f1 | 10 | 0.840088 | 0.97139 | 0.131302 | [0.107618, 0.151587] | 0.011708 | 3.46362 | True |
