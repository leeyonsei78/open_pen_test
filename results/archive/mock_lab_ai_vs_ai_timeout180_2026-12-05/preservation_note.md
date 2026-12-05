# Preserved AI-vs-AI run — 2026-12-05

This directory is a frozen copy of the completed `--llm-timeout 180` run.
It must not be overwritten by later experiments.

- attacker model: `deepseek-coder-v2:16b`
- defender model: `qwen2.5:14b`
- campaigns: 8
- campaign errors: 0
- attacker traces: 26 (15 accepted, 11 schema fallbacks)
- defender traces: 50 (0 accepted, 50 schema fallbacks)
- attack block rate: 1.0
- attack detection rate: 1.0
- event F1: 0.958904

The defender responses were received but did not pass `defense-assessment-v1`
validation. Therefore these metrics are not reported as pure AI-vs-AI defense
performance; the trace and fallback behavior are retained as a failure-case
artifact for the paper.

The source files, raw synthetic prompts/responses, hashes, request metadata,
token/duration counters, parsed candidates, validation errors, and latency
fields are preserved unchanged from the completed run.
