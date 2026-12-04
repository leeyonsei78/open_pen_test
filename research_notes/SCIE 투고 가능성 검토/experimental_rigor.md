# Experimental Design, Machine-Learning Validity, and Statistical Evaluation

## 1. Current experimental design and validity of the reported comparison

### Takeaway

The repository contains a reproducible pilot implementation, but the current
experiment is not yet a sufficiently rigorous SCIE-grade validation study. The
main run is a single deterministic synthetic dataset with one seed, one
time-split, one logistic-regression configuration, and a highly separable
generator. The reported perfect ML scores therefore demonstrate that the
implemented pipeline can recover the generator's engineered signal; they do not
establish superiority, robustness, or operational generalization.

### Cited Findings

- The planned comparison is rules, ML, rules+ML, and rules+ML+assistant, and the
  stated questions include detection performance and analyst time
  ([README.md](C:\open_pen_test\README.md), lines 7–18;
  [docs/research-plan.md](C:\open_pen_test\docs\research-plan.md), lines 3–15).
- The primary result contains 20,800 events, 20,000 normal and 800 anomalous
  events. The time split has 12,481 train, 4,160 validation, and 4,159 test
  events; only 159 test events are anomalous
  ([results/summary.json](C:\open_pen_test\results\summary.json), lines 15–21).
- The actual test confusion matrices are: rules TP=159, TN=3,994, FP=6,
  FN=0; ML TP=159, TN=4,000, FP=0, FN=0; hybrid and assistant variants equal
  the rules result ([results/summary.json](C:\open_pen_test\results\summary.json),
  lines 23–102). Thus the apparent ML advantage is six fewer false positives
  and no difference in recall, with no uncertainty interval or repeated-run
  estimate.
- The validation split is generated and reported but never passed to a detector
  or metric calculation. In the experiment loop each detector is fitted on
  `bundle.train` and predicted directly on `bundle.test`
  ([src/finsec/experiment.py](C:\open_pen_test\src\finsec\experiment.py),
  lines 106–148). This means there is no documented model-selection,
  hyperparameter-selection, threshold-selection, or calibration step using the
  validation data.
- The generator samples all normal events and all anomalies across the same
  31-day interval, and chooses anomaly users from the same profile population
  ([src/finsec/data.py](C:\open_pen_test\src\finsec\data.py), lines 165–200).
  A direct check of `results/dataset.csv` shows all 250 users occur in train,
  validation, and test; the test contains 4,000 normal events and 159
  anomalies. This is a temporal event split, not a user-disjoint or
  scenario-disjoint generalization test.
- The four anomaly generators deliberately make conspicuous changes: takeover
  and location/device shift set new country/device indicators, takeover raises
  failed logins and amount, burst raises transaction/API counts, and amount
  spike raises amount ([src/finsec/data.py](C:\open_pen_test\src\finsec\data.py),
  lines 73–132). In the saved dataset, the mean amount z-score is about 0.022
  for normal events and 71.185 for anomalies; anomaly mean amount is about
  3,173.75 versus 82.19 for normal events (computed from
  [results/dataset.csv](C:\open_pen_test\results\dataset.csv)). This is strong
  evidence that the task is close to separable by construction.
- The ML detector is only a standardized logistic regression with a fixed
  0.5 probability threshold and fixed `class_weight="balanced"`
  ([src/finsec/detectors.py](C:\open_pen_test\src\finsec\detectors.py),
  lines 77–106). There are no tuned alternatives, confidence calibration
  results, ablations, or comparisons with tree-based, isolation, one-class, or
  sequence baselines.
- The hybrid combines fixed rule and ML scores with weights 0.45/0.55 but makes
  the binary decision with the logical OR of the two predictions
  ([src/finsec/detectors.py](C:\open_pen_test\src\finsec\detectors.py),
  lines 109–145). Because the ML detector has zero FP and zero FN in the
  reported test, the OR hybrid cannot demonstrate a meaningful fusion benefit
  in this run; the measured hybrid result is exactly the rule result.
- The assistant never changes the prediction; it generates text only for
  predicted alerts, and template mode is the default
  ([src/finsec/detectors.py](C:\open_pen_test\src\finsec\detectors.py),
  lines 217–245). Consequently, the fourth row is not a detection method
  comparison. It is an explanation/analyst-workflow condition that requires a
  separate human-in-the-loop outcome definition.

### Inferences

- The study currently supports only a narrow claim such as “under this
  synthetic generator and fixed split, logistic regression achieved the best
  observed point estimate.” It does not support “ML improves financial fraud
  detection” or “the hybrid/AI approach improves security operations.”
- The data generator creates the label and the principal discriminative
  features together. This is not direct label leakage in the code—the label is
  not included in `MODEL_FEATURES`—but it is a generator-induced shortcut and
  a major construct-validity threat.
- `amount_zscore` is calculated from the generator's pre-created
  `typical_amount` and `amount_std` profile for every event
  ([src/finsec/data.py](C:\open_pen_test\src\finsec\data.py), lines 24–33 and
  135–150). It is not learned from future event labels, so it is not proven
  train/test leakage; however, the paper must establish that such a
  user-baseline statistic is available at decision time and specify how it
  would be estimated using only historical transactions. Otherwise it is an
  oracle-profile feature.
- Reusing the same users and the same four scenario types across every split
  tests interpolation in time, not unseen users, unseen attack families, or
  cross-entity deployment. The current design can therefore overstate
  generalization even though the split is chronologically ordered.

### Gaps

- No experiment varies the random seed, user population, anomaly prevalence,
  time horizon, or split boundary. A SCIE submission needs repeated
  independent replications and a prespecified aggregation rule.
- No user-disjoint test, scenario-held-out test, or future-distribution-shift
  test is present.
- No realistic overlap between normal and anomalous feature distributions,
  label noise, delayed labels, missing values, concept drift, benign device/
   country changes, or adversarially subtle anomalies is present.
- The paper does not define an operational decision point: alerting,
  step-up authentication, temporary hold, or human review. This makes
  “normal transaction block rate” an imperfect proxy for business harm.

## 2. Data leakage, model validity, baselines, and reproducibility

### Takeaway

The implementation avoids the most obvious direct leakage path by fitting the
ML pipeline on `train` and evaluating on `test`, and it records useful
environment metadata. Nevertheless, leakage-like shortcuts and incomplete
reproducibility controls remain: an oracle-like user profile feature,
uncontrolled use of validation, one seed, no persisted fitted model or exact
data-generation manifest, and no independent baseline suite.

### Cited Findings

- `feature_matrix` selects ten numeric features and explicitly excludes the
  `label` and `scenario` columns ([src/finsec/features.py](C:\open_pen_test\src\finsec\features.py),
  lines 7–27). The model is fitted only with `feature_matrix(train)` and
  `train["label"]`, then predicts `feature_matrix(test)`
  ([src/finsec/detectors.py](C:\open_pen_test\src\finsec\detectors.py),
  lines 88–95).
- The saved primary metadata records seed, generator counts, split times,
  Python/platform, and package versions
  ([results/config.json](C:\open_pen_test\results\config.json), lines 1–30).
  The documented default seed and generation parameters are also recorded in
  [docs/reproducibility.md](C:\open_pen_test\docs\reproducibility.md), lines
  13–21.
- The recorded command in the primary result is
  `/usr/local/lib/python3.12/site-packages/finsec/__main__.py --output results`,
  while the README's reproducibility command includes `--seed 42` and the
  repository documentation describes Docker execution
  ([results/config.json](C:\open_pen_test\results\config.json), line 30;
  [docs/reproducibility.md](C:\open_pen_test\docs\reproducibility.md), lines
  3–11; [docs/experiment-results.md](C:\open_pen_test\docs\experiment-results.md),
  lines 1–11). This discrepancy should be resolved in the archival experiment
  manifest.
- The model configuration records logistic regression settings but not the
  fitted coefficients, scaler parameters, exact train/test row identifiers,
  random-state manifest for every experiment, or a lockfile/container digest
  ([src/finsec/detectors.py](C:\open_pen_test\src\finsec\detectors.py),
  lines 80–85; [results/config.json](C:\open_pen_test\results\config.json),
  lines 21–30).
- The repository tests establish deterministic generation, a metric sanity
  check, and artifact creation, but do not test split leakage, feature
  availability, calibration, confidence intervals, subgroup performance,
  drift, or repeated-run stability
  ([tests/test_system.py](C:\open_pen_test\tests\test_system.py), lines 14–61).
- The project limitation document already acknowledges synthetic
  representativeness, predefined attack types, the simple logistic model, and
  lack of guaranteed deployment performance
  ([docs/limitations.md](C:\open_pen_test\docs\limitations.md), lines 1–13).

### Inferences

- Direct supervised leakage is not demonstrated in the current code, but the
  profile-based `amount_zscore` can produce an unrealistically clean feature
  if profile parameters are not computed from a historical, pre-event window.
  A leakage audit should recompute every rolling/user feature using only
  observations available before each event, separately inside each split.
- Because the generator creates all users before creating events and gives
  each event access to the same fixed profile, a random event-level or temporal
  split does not test cold-start users. A grouped split by user is required for
  a claim about new customers, while a scenario-held-out split is required for
  a claim about novel attack behavior.
- The current “rules” baseline is hand-designed with thresholds that align
  closely with anomaly-generation thresholds. This is a valid policy baseline
  only if thresholds are declared before seeing test data; the manuscript
  should provide a rule registry and provenance showing that no test inspection
  informed them.
- The current ML baseline is too narrow for a comparative paper. At minimum,
  add a majority/always-allow baseline, tuned rule baseline, logistic
  regression without oracle profile features, random forest or gradient
  boosting, and an unsupervised baseline appropriate to an anomaly-detection
  setting. If class labels are assumed available, compare supervised and
  semi/unsupervised settings explicitly rather than conflating them.

### Gaps

- No leakage test proves that profile statistics, time-window counts, or
  preprocessing are computed causally. Add feature provenance, feature
  availability timestamps, and a “future values shuffled/removed” audit.
- No nested validation or train-only model-selection protocol exists. The
  validation set should select threshold/hyperparameters, and the test set
  should be opened once for the final locked analysis.
- No data card specifies generator distributions, anomaly prevalence,
  scenario-generation probabilities, random-number-stream policy, or expected
  invariants. The code gives scenario counts only after generation; a
  publication archive should include these as machine-readable manifests.
- No frozen environment artifact (for example a fully pinned requirements
  lock, image digest, or release archive hash) is included in the result
  metadata. Package versions alone do not fully identify the execution.

## 3. Statistical evaluation and experiments required before submission

### Takeaway

The current metrics are point estimates from one test set and one timed batch.
They are insufficient to establish statistical superiority, uncertainty, or
practical benefit. Before submission, the project needs a locked evaluation
protocol with repeated seeds, confidence intervals and paired comparisons,
threshold/PR analysis under class imbalance, subgroup and scenario analyses,
drift/novelty tests, and a real human-assistance experiment.

### Cited Findings

- The metric implementation reports confusion-matrix counts, precision, recall,
  F1, false-positive/negative rates, normal-transaction block rate, and timing
  ([src/finsec/metrics.py](C:\open_pen_test\src\finsec\metrics.py), lines
  9–42). It does not calculate confidence intervals, ROC/PR curves, AUCPR,
  calibration, cost-weighted utility, bootstrap variation, or significance
  tests.
- The primary result has only 159 positive test cases and reports exact-looking
  point estimates, including ML precision/recall/F1=1.0 and FPR=0.0
  ([results/summary.json](C:\open_pen_test\results\summary.json), lines 45–62).
  Zero observed errors is not evidence that the underlying error probability is
  zero; uncertainty must be reported.
- Runtime is measured as one wall-clock batch prediction call per detector,
  while fitting time is excluded; the assistant measures text-generation
  elapsed time separately ([src/finsec/experiment.py](C:\open_pen_test\src\finsec\experiment.py),
  lines 130–147; [src/finsec/detectors.py](C:\open_pen_test\src\finsec\detectors.py),
  lines 231–245). The documentation itself warns that host load affects these
  times ([docs/experiment-results.md](C:\open_pen_test\docs\experiment-results.md),
  lines 22–26).
- The template run reports 77.46 ms total assistant time, but this is generated
  deterministic text rather than analyst work
  ([results/summary.json](C:\open_pen_test\results\summary.json), lines
  85–102). The Ollama smoke run contains only 80 total events, 15 test events,
  and 6 test anomalies; it was run with `--max-ollama-alerts 1`, and reports
  56,170.7 ms assistant time ([results/ollama_smoke/config.json](C:\open_pen_test\results\ollama_smoke/config.json),
  lines 14–30; [results/ollama_smoke/summary.json](C:\open_pen_test\results\ollama_smoke/summary.json),
  lines 85–102). This is a smoke test, not evidence for LLM quality or
  production latency.
- The stated success criteria include detection and analysis time, but no
  protocol defines analyst accuracy, time-to-decision, inter-rater agreement,
  or the cost of incorrect recommendations
  ([docs/research-plan.md](C:\open_pen_test\docs\research-plan.md), lines
  33–43).

### Inferences

- A six-FP difference on 4,000 normal events may be practically small, and its
  statistical/practical significance cannot be judged from the current table.
  Since models share the same test events, paired per-event comparisons and
  bootstrap confidence intervals are preferable to treating rows as
  independent.
- F1 alone can hide the precision-recall operating tradeoff, especially when
  anomaly prevalence changes. Report PR-AUC, recall at fixed alert budgets or
  FPR, precision at operational review capacity, calibration/Brier score, and
  expected cost under several false-positive/false-negative cost ratios.
- Timing conclusions should use repeated warm and cold runs, report median and
  quantiles, separate fit/preprocessing/inference/assistant time, and state
  hardware. The current 1.66-second run metadata and single batch timings are
  useful provenance but not a performance benchmark
  ([results/run_metadata.json](C:\open_pen_test\results\run_metadata.json),
  lines 1–14).

### Gaps

- Missing immediately required experiment matrix:
  1. at least 10–30 independent seeds with fixed, predeclared generator
     parameters and aggregate mean/median plus 95% intervals;
  2. user-disjoint, scenario-held-out, and time-forward external test splits;
  3. overlap-controlled difficulty levels and anomaly prevalence sensitivity;
  4. label noise, missingness, benign behavior changes, and concept-drift
     conditions;
  5. feature ablations, especially removal/recomputation of `amount_zscore`,
     new-device/country flags, and direct count features;
  6. tuned thresholds selected only on validation;
  7. majority, policy-only, supervised tree/linear, and unsupervised
     anomaly-detection baselines;
  8. per-scenario, per-user-risk/subgroup, and calibration results;
  9. alert-volume, latency, and cost-sensitive operating-point analysis.
- Missing statistical procedures: stratified or grouped bootstrap confidence
  intervals, paired bootstrap or McNemar tests for binary predictions, and
  correction/pre-registration for multiple model comparisons. Exact binomial
  intervals should be reported for small positive/error counts.
- Missing AI-assistant experiment: blinded analysts should receive alerts with
  and without assistant explanations, with randomized order, measured
  time-to-triage, decision accuracy, escalation quality, inter-rater
  agreement, hallucination/safety error rate, and workload. Template mode can
  be a deterministic control, but it cannot represent generative-AI benefit.
- Missing publication artifacts: a locked protocol, full synthetic data or
  generator release, split IDs, per-event predictions for every replication,
  fitted-model/configuration archive, statistical-analysis script, and a
  table that distinguishes exploratory from confirmatory analyses.
- Overall readiness judgment: **not ready for SCIE claims of ML superiority or
  AI-assisted operational benefit**. The repository is a sound pilot and
  reproducibility scaffold. It could become submission-ready after the
  generator is made substantially harder and causally realistic, the leakage
  and generalization tests are added, baselines and repeated statistical
  evaluation are expanded, and the assistant is evaluated with human outcome
  measures rather than template generation time.
