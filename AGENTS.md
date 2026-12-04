# Project Instructions

## Project goal

Build an AI-assisted financial cybersecurity defense research platform that
detects abnormal authentication, API, account, and transaction behavior in an
isolated synthetic environment.

## Safety boundaries

- Use only synthetic data and explicitly authorized sandbox systems.
- Never target real financial systems, public IP addresses, or third-party
  services.
- Do not generate, execute, or store malware, ransomware, credential theft
  tools, persistence mechanisms, or weaponized exploit code.
- Represent attack behavior with approved scenario templates and mock event
  generators.
- Do not store API keys, passwords, tokens, or real personal financial data.
- High-risk response actions require human approval.

## Architecture

- Rules handle explicit security policies and emergency conditions.
- Machine learning handles anomaly detection and risk scoring.
- Generative AI is limited to alert summarization, evidence explanation, and
  response recommendations.
- Generative AI must not directly approve transactions, delete accounts, or
  perform irreversible blocking actions.

## Data and reproducibility

- Use synthetic or publicly licensed datasets only.
- Keep credentials, raw private data, and local secrets outside version control.
- Record the random seed, data-generation parameters, software versions, and
  model configuration for every experiment.
- Use time-based train/validation/test splits and check for leakage.

## Evaluation

- Compare rules, machine learning, hybrid detection, and hybrid detection with
  analyst assistance on the same untouched test set.
- Report recall, precision, F1-score, false-positive rate, false-negative rate,
  detection time, analyst analysis time, and normal-transaction block rate.
- Include drift, unseen-scenario, subgroup, and failure-case analysis when
  possible.

## Verification

- Run unit tests and data validation before model evaluation.
- Test response actions in dry-run mode first.
- Document limitations, assumptions, and known failure cases.
- Do not claim that an experiment succeeded unless it was actually executed.
