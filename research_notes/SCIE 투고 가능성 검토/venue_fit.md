# Venue-fit literature comparison

## 1. Closest prior work and what it actually establishes

### Takeaway

The project sits at the intersection of well-established fraud detection,
synthetic-data simulation, temporal evaluation, rule/ML combination, and
analyst-assistance research. The literature already contains each component
individually and, in some cases, combinations of them. The defensible potential
contribution is therefore not “using ML plus rules plus an LLM” by itself; it
would have to be a rigorously controlled, open, synthetic benchmark with causal
feature availability, temporal/generalization splits, and measured human
workflow outcomes.

### Cited Findings

| Prior study | Data and method | Evaluation reported | Difference from `C:\open_pen_test` |
|---|---|---|---|
| Dal Pozzolo, Boracchi, Caelen, Alippi & Bontempi, “Credit Card Fraud Detection: A Realistic Modeling and a Novel Learning Strategy,” *IEEE TNNLS* 29(8), 3784–3797 (2018), DOI [10.1109/TNNLS.2017.2736643](https://doi.org/10.1109/TNNLS.2017.2736643) | Industrial credit-card fraud problem formulation; addresses severe imbalance and concept drift with a learning strategy designed around delayed/limited fraud labels. | Uses fraud-ranking measures and realistic operational considerations rather than accuracy alone. The paper explicitly frames fraud detection as a non-stationary, imbalanced problem. | The project is fully synthetic and uses a simple event-level logistic regression, fixed 0.5 threshold, and one chronological split. It does not model delayed labels, feedback, or drift adaptation. Evidence: [project methodology](C:\open_pen_test\docs\paper-methodology.md), lines 15–34; [detectors.py](C:\open_pen_test\src\finsec\detectors.py), lines 77–106. |
| Carcillo, Le Borgne, Caelen, Kessaci, Oblé & Bontempi, “Combining Unsupervised and Supervised Learning in Credit Card Fraud Detection,” *Information Sciences* 557, 317–331 (2021), DOI [10.1016/j.ins.2019.05.042](https://doi.org/10.1016/j.ins.2019.05.042) | Real-world credit-card data; combines unsupervised outlier scores computed at multiple granularities with supervised learning. | Evaluates the combined representation against supervised and unsupervised alternatives under the class-imbalance setting. | The current hybrid is not this type of learned complementary fusion: it ORs rule and ML binary decisions and uses fixed score weights 0.45/0.55. It has no unsupervised detector or learned fusion, and its reported hybrid result equals the rule result. Evidence: [detectors.py](C:\open_pen_test\src\finsec\detectors.py), lines 109–145; [results/summary.json](C:\open_pen_test\results\summary.json), lines 64–82. |
| Lopez-Rojas, Elmir & Axelsson, “PaySim: A Financial Mobile Money Simulator for Fraud Detection,” EMSS (2016); related control analysis DOI [10.1504/IJSPM.2018.093756](https://doi.org/10.1504/IJSPM.2018.093756) | A simulator based on a real mobile-money transaction sample, intended to make fraud-control experiments possible when operational data are private. | Studies simulated transactions and threshold-based controls; PaySim became a widely used synthetic benchmark in later fraud work. | The project shares the privacy-preserving simulator rationale but is smaller and structurally simpler: 250 synthetic users, 20,800 events, four hand-authored anomaly scenarios, and no account-balance/transfer-network dynamics. It should compare its generator against PaySim/BankSim-style behavior rather than imply that a new generator is novel. |
| Altman, Blanuša, von Niederhäusern, Egressy, Anghel & Atasu, “Realistic Synthetic Financial Transactions for Anti-Money Laundering Models,” arXiv:2306.16424 (2024 version), DOI [10.48550/arXiv.2306.16424](https://doi.org/10.48550/arXiv.2306.16424) | Public agent-based synthetic AML transaction generator and datasets calibrated toward real transactions; emphasizes complete ground truth and reproducible benchmark generation. | Demonstrates use of generated datasets to compare AML models; the authors explicitly motivate standardized public synthetic benchmarks because real laundering labels are incomplete. | This is a close benchmark precedent, although it is an arXiv preprint rather than a journal article. The current project provides a deterministic generator and artifacts but does not report realism/calibration against an external distribution, public benchmark tasks, generator validation, or multiple difficulty regimes. |
| Azamuke et al., “Scenario-based Synthetic Dataset Generation for Mobile Money Transactions,” ACM (2022), DOI [10.1145/3531056.3542774](https://doi.org/10.1145/3531056.3542774) | Scenario-based generation for mobile-money transaction data, extending the synthetic-data line beyond a single static table. | Evaluates generated scenario data for transaction/fraud simulation utility. | The current generator also names scenarios, but anomaly values are directly assigned from separated ranges (for example amount spikes and burst counts). It needs scenario coverage tests, overlap controls, and utility/realism evaluation to claim more than a toy scenario generator. |
| Giribone et al., “Integrating Machine Learning and Rule-Based Systems for Fraud Detection: A case study based on the Logic Learning Machine,” *Risk Management Magazine* 20(2), 16–38 (2025), DOI [10.47473/2020rmm0155](https://doi.org/10.47473/2020rmm0155) | SAML transaction dataset with millions of bank transactions and severe imbalance; integrates heuristic rules with a Logic Learning Machine. | Reports the effect of adding heuristic rules to ML on fraud-detection performance. | This directly weakens a novelty claim for “rules plus ML.” The project's distinction would need to be the controlled benchmark protocol and transparent causal synthetic environment, not the existence of the hybrid itself. The current fixed OR/weighted-sum hybrid is less methodologically developed than a learned rule/ML integration. |
| Qayoom et al., “A novel approach for credit card fraud transaction detection using deep reinforcement learning scheme,” *PeerJ Computer Science* 10:e1998 (2024), DOI [10.7717/peerj-cs.1998](https://doi.org/10.7717/peerj-cs.1998) | Public European cardholder dataset (284,807 transactions, 492 frauds); Deep Q Network with features derived from prior transaction history and a real-time architecture. | Reports validation accuracy and DQN learning results; supplementary notebook is available. | The current project is more conservative and reproducible in model scope, but does not test online adaptation, sequential history windows, or action/reward outcomes. It should not present a 0.5-threshold logistic classifier as a novel real-time learning contribution. |
| Shi et al., “Innovative novel regularized memory graph attention capsule network for financial fraud detection,” *PLOS ONE* 20(5), e0317893 (2025), DOI [10.1371/journal.pone.0317893](https://doi.org/10.1371/journal.pone.0317893) | European cardholder and IEEE-CIS datasets; combines BiLSTM, GraphSAGE/GAT, capsule and attention modules, feature engineering and SMOTE. | Reports precision/F1 and additional tests on two public datasets, plus runtime comparisons. | This illustrates how crowded the “new architecture improves fraud detection” space is. The current project should avoid architectural novelty claims and instead emphasize evaluation validity. Unlike the cited work, the project has no public real transaction benchmark and no graph/sequence representation. |
| Zuberi et al., “A robust machine learning framework for detecting temporal drift in financial fraud prevention,” *Scientific Reports* 16, 27776 (2026), stable publisher URL [Nature](https://www.nature.com/articles/s41598-026-58285-5) | European transaction benchmark (284,807 records; 0.173% fraud); strict chronological 70/15/15 split, train-only preprocessing/feature selection/oversampling, 85 model–sampler combinations. | Validation-tuned thresholds; temporal drift measured by PSI, KS and Jensen–Shannon divergence; 1,000-replicate bootstrap 95% CIs; reports F2, MCC, ROC-AUC, average precision and confusion matrices. | This is the strongest recent methodological comparator. The current project has a chronological split but does not use validation, tune thresholds, quantify drift, report PR-AUC/MCC/calibration, or provide CIs. Its “temporal evaluation” is therefore an incomplete version of an already established protocol. |
| Schärmer, Landauer, Skopik, Wurzenberger & Squarcina, “Let the Alerts Speak: LLM-Based IDS Alert Interpretation for SOC Triage,” ARES 2026 workshops, pp. 346–364, DOI [10.1007/978-3-032-35579-9_19](https://doi.org/10.1007/978-3-032-35579-9_19) | IDS alerts and LLM-based interpretation/classification intended to provide human-understandable evidence for SOC triage. | Positions LLM output as analyst support rather than merely a detector; the relevant outcome is triage usefulness/interpretability. | The current assistant produces template text (or optional local Ollama text) after the detector has already decided, with no analyst study, decision-accuracy measure, inter-rater agreement, hallucination rate, or randomized with/without-assistant comparison. Evidence: [detectors.py](C:\open_pen_test\src\finsec\detectors.py), lines 148–245; [docs/research-plan.md](C:\open_pen_test\docs\research-plan.md), lines 11–15. |

### Inferences

- The combination of a rule layer, a statistical/ML layer, and an explanatory
  assistant is an engineering architecture pattern, not a sufficient research
  novelty claim. Prior fraud literature already covers rule/ML integration;
  synthetic transaction literature already covers privacy-preserving
  simulation; and recent evaluation work already supplies strict temporal
  leakage controls plus bootstrap uncertainty.
- The project's most plausible publication angle is **evaluation-method
  contribution**: a fully reproducible, open, scenario-controlled benchmark
  that tests policy rules, supervised learning, learned hybrid fusion, and
  analyst assistance under causal temporal splits and distribution shift.
  That angle is only credible if the missing validation, drift, grouped
  generalization, uncertainty, and human-outcome experiments are actually
  added.
- A synthetic dataset is not automatically a benchmark. The cited AML and
  mobile-money simulators motivate calibration, scenario richness, public
  release, and utility tests. The current four scenario generators and
  perfectly separable feature ranges are not enough to establish realism.
- The project can still be valuable as a defensive teaching/research artifact,
  but an applied AI/fraud-detection SCIE venue will likely expect comparison
  with public real or accepted benchmark data, stronger baselines, and
  statistically defended claims. Its current zero-error result is less
  persuasive than a difficult, externally valid test.

### Gaps

- Full-text review was not possible for every search result because some
  publisher pages rate-limited or blocked automated retrieval. The citations
  above use stable DOI/publisher links where available; the manuscript should
  verify page ranges, indexing status, and the exact evaluation protocol from
  the final publisher PDFs before submission.
- Some highly recent SOC/LLM work is conference, workshop, preprint, or
  survey literature rather than a mature peer-reviewed empirical consensus.
  The project should label these evidence classes separately and not cite
  preprints as settled operational evidence.

## 2. Venue fit and genuine novelty assessment

### Takeaway

In its current form, the project is better suited to a reproducibility,
benchmarking, educational, or defensive-systems venue than to a high-selectivity
SCIE paper claiming a new fraud detector. It could fit an applied
cybersecurity/data-mining venue after reframing around rigorous evaluation and
human-approved assistance, but only if it demonstrates advantages that are not
already supplied by established temporal-evaluation and hybrid-detection work.

### Cited Findings

- The project's own plan describes four methods but the assistant is explicitly
  constrained not to change detection predictions
  ([docs/research-plan.md](C:\open_pen_test\docs\research-plan.md), lines
  24–31; [docs/paper-methodology.md](C:\open_pen_test\docs\paper-methodology.md),
  lines 21–27).
- The primary result shows ML=1.00 on every reported classification metric,
  while the hybrid and assistant rows are identical to rules
  ([results/summary.json](C:\open_pen_test\results\summary.json), lines 23–102).
- Recent temporal-drift work explicitly combines chronological splitting,
  train-only transformations, validation threshold selection, drift tests and
  bootstrap CIs ([Zuberi et al., 2026](https://www.nature.com/articles/s41598-026-58285-5)).
- Prior hybrid work explicitly combines unsupervised scores and supervised
  learning ([Carcillo et al., 2021](https://doi.org/10.1016/j.ins.2019.05.042))
  and recent rule/ML work explicitly integrates heuristic rules with ML
  ([Giribone et al., 2025](https://doi.org/10.47473/2020rmm0155)).

### Inferences

- **Not novel on components:** synthetic data, rules, logistic/ML detection,
  hybrid scoring, temporal split, and generated alert explanations are all
  individually known.
- **Potentially novel if executed well:** a small, inspectable benchmark that
  makes the distinctions between policy compliance, predictive discrimination,
  anomaly detection, and analyst decision support explicit; exposes scenario
  and user-disjoint test regimes; and makes human approval a measured safety
  condition.
- **Weak novelty claim to avoid:** “we combine rules, machine learning, and
  generative AI for financial fraud.” The literature already makes the first
  combination, while the current AI component is a deterministic template in
  the main result and has not shown human benefit.
- A venue-fit manuscript should state a negative result as a valid outcome:
  if ML does not beat a transparent rule baseline under harder, leakage-safe
  shifts, or if AI explanations do not improve analyst outcomes, that is more
  publishable and credible than a perfect synthetic score.

### Gaps

- No target journal has been specified, so exact SCIE scope, impact tier,
  acceptance norms, and article-type fit cannot be judged. The recommendation
  is methodological rather than a journal acceptance prediction.
- No comparison exists against accepted real-data benchmarks (for example
  European credit-card or IEEE-CIS) or an established simulator such as
  PaySim/BankSim. Without such an anchor, external validity will be the main
  reviewer objection.

## 3. Literature-derived experiments required to become competitive

### Takeaway

The literature comparison converts directly into a minimum experiment plan:
benchmark realism, causal feature construction, strict temporal evaluation,
learned rather than hand-waved hybridization, and a real analyst-assistance
study. These experiments would distinguish the project from merely assembling
familiar components.

### Cited Findings

- The 2018 realistic-modeling study identifies imbalance and concept drift as
  central fraud-detection constraints ([DOI](https://doi.org/10.1109/TNNLS.2017.2736643)).
- The 2026 temporal framework demonstrates a concrete standard: 70/15/15
  chronological splits, train-only preprocessing, validation-selected
  thresholds, drift statistics, broad model/sampler comparison, and bootstrap
  intervals ([Nature publisher article](https://www.nature.com/articles/s41598-026-58285-5)).
- The synthetic AML benchmark argues for calibrated, public generators with
  complete ground truth ([Altman et al., 2024](https://doi.org/10.48550/arXiv.2306.16424)).
- The SOC triage paper frames LLMs as alert interpretation for analysts, not as
  an unmeasured text-generation latency component
  ([Schärmer et al., 2026](https://doi.org/10.1007/978-3-032-35579-9_19)).

### Inferences

- Required benchmark extensions:
  1. add a calibrated difficulty ladder in which anomaly and normal feature
     distributions overlap; include label noise, missingness, benign
     country/device changes, and drift;
  2. add train-only rolling user features and prove their decision-time
     availability; retain the current profile z-score only as an explicit
     oracle-feature ablation;
  3. evaluate event-time, user-disjoint, scenario-held-out, and future-drift
     tests, plus at least one accepted public benchmark;
  4. include always-allow/majority, transparent rules, logistic regression,
     random forest/gradient boosting, unsupervised anomaly, and learned
     stacking/fusion baselines;
  5. select thresholds and fusion weights on validation, lock them, and report
     PR-AUC, MCC, calibration, cost curves, alert volume, recall at fixed FPR,
     scenario/subgroup results, and paired bootstrap 95% CIs;
  6. run multiple seeds and report paired model comparisons rather than one
     perfect point estimate;
  7. compare the generator's marginal, temporal, entity, and scenario
     statistics with PaySim/AML benchmark properties, while clearly labeling
     synthetic-vs-real limitations;
  8. randomize a blinded analyst study with detector-only versus
     detector+assistant conditions, measuring triage time, accuracy,
     escalation quality, calibration/trust, hallucination rate, and
     inter-rater agreement.
- A strong paper title/claim would center on “leakage-resistant evaluation of
  human-approved hybrid financial anomaly detection in a controlled synthetic
  benchmark,” not on a new LLM or a new classifier architecture.

### Gaps

- No evidence yet shows that the current generator is calibrated to a real
  transaction distribution or that its scenario labels correspond to
  operational fraud taxonomies.
- No evidence yet shows that the optional Ollama assistant is reproducible
  across model versions, prompts, hardware, or response failures. The smoke
  run used only 15 test events and `--max-ollama-alerts 1`
  ([results/ollama_smoke/config.json](C:\open_pen_test\results\ollama_smoke\config.json),
  lines 14–30), so it cannot support an assistant-effect claim.
- No literature search can determine acceptance probability. Final venue
  selection should follow the completed experiment matrix, data-availability
  statement, and whether the contribution is framed as a benchmark/protocol,
  a fraud-detection method, or a human-AI study.
