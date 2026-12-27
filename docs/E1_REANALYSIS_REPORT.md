# E1 Reanalysis Report — Preregistered Confirmatory Run (`A` vs `B*`, seeds 11–20)

- **Repository**: `open_pen_test`
- **Branch**: `exp/confirmatory-v2-ext` (branched from `exp/multi-agent-protocol-v2` head `3a1e6e8`, which includes the confirmatory analysis commit `6236a728`)
- **Script**: `scripts/e1_reanalysis.py` → `results/e1_reanalysis/` (sealed in `results/e1_reanalysis/SHA256SUMS_E1.txt`)
- **Inputs (read-only)**: `results/v2_confirmatory/raw/{A_seed11_20,B_star_seed11_20}/{actions,ai_traces,assessments,decisions,events,progress}.jsonl.gz`, `results/v2_confirmatory/confirmatory_statistics.json`, condition `SHA256SUMS.txt`
- **No experiment was rerun.** No file under `results/v2_confirmatory/` was modified. All numbers below are deterministic recomputations from the archived raw logs (rerunning the script reproduces byte-identical outputs; covered by tests).
- **Test status**: `168 passed, 20 warnings in 78.04s` (`python3 -m pytest`; previous 146 + 22 new in `tests/test_e1_reanalysis.py`).

---

## 0. 핵심 요약 (국문)

1. **헤드라인은 공통분모(480 공격캠페인) `recorded-proxy` 차단율로 잡아야 한다.** A **420/480 = 87.50%** (Wilson 95% CI 84.24–90.16) → B\* **480/480 = 100%** (99.21–100), **Δ = +12.5%p**. 템플릿 클러스터 부트스트랩 95% CI **[+4.17, +22.92]%p**, 템플릿 단위 exact McNemar **p = 0.03125** (48 템플릿 중 6개만 불일치, 전부 B\* 우세).
2. **사전등록 primary(`objective_event` 기록 기준)는 조건 의존 분모**다: A **210/270 = 77.78%** (72.45–82.33) vs B\* **210/210 = 100%** (98.20–100), Δ = +22.22%p. B\*의 분모가 60개 줄어든 이유는 **`blocked-before-objective` 60건**(공격 캠페인의 12.5%, adaptive의 40%) — 전부 adaptive 모드이며 **S1 30건 + S4 30건**. B\*는 이 60건에서 목표 단계가 선택되기 전에 `human_review`로 막았다(첫 차단 step 0이 30건=S4, step 2가 30건=S1). 공통분모(480) 기준으로 이 60건은 모두 "차단"으로 다시 들어간다.
3. **효과는 전부 S4 한 시나리오에 집중**되어 있다: 공격 결과가 바뀐 60건 = S4 adaptive 30 + S4 fixed 30 (S4의 90건 중 A는 30건만 차단). non-S4(S1–S3, S5, S7_BYPASS) 390건은 A·B\* 모두 390/390 차단(Δ=0). 즉 Δ의 100%가 S4(6개 템플릿)에서 나온다 — 이 사실을 본문에 명시해야 한다.
4. **짝 검정은 클러스터(템플릿) 단위로 보고**한다: 템플릿 48개 중 불일치 6개 → exact McNemar **p = 0.03125**, 연속성 보정 χ²=4.167, **p = 0.0412**. 반면 480개 (템플릿×시드) 행을 독립 취급한 naive McNemar는 b=0, c=60 → p=1.73e-18로 나오지만 같은 템플릿이 시드 10개에서 동일 결과(48개 템플릿 모두 시드 간 변동 0)라 **의사반복(pseudoreplication)** 이다. 시드 10개 짝 sign-flip은 **바닥값 p = 2/2¹⁰ = 0.001953**, Holm×14 = **0.027344**로 모든 14개 지표가 동일 — "정밀한 p"가 아니라 10 seed로 얻을 수 있는 최소값임을 투명하게 쓰고, **효과크기·원 카운트·CI를 본 증거로 삼는다**.
5. **비용(정상 고객 마찰)**: B\* normal event friction **7.08%** (51/720; Wilson 95% CI 5.43–9.19; 사전등록 seed-mean CI [6.25, 7.78]%), normal campaign friction **21.25%** (51/240), normal transaction block rate **20.83%** (50/240), event precision 1.0000→**0.9858**, recall 0.7182→0.8884, F1 0.8349→0.9344. fallback 제외 시(seed-mean) 8.02% / 26.74%. LLM 호출 4,715·수락 4,426·schema 실패/fallback 289(6.13%)·timeout 0·p50 60,298.6 ms·p95 75,767.9 ms.
6. **E7 산출물 복원**: 커밋되지 않았던 `campaigns.csv`, `summary.json`, `run_config.json`, `service_topology.json` 4종을 raw에서 **바이트 단위로 동일하게(byte-identical)** 복원해 각 조건의 봉인 `SHA256SUMS.txt` 해시와 **전부 일치**함을 확인했다. raw `.gz` 6개는 압축 해제 해시가 일치. `exit_code.json`은 git LF 정규화 탓에 저장소 해시가 다르지만 CRLF로 되돌리면 봉인 해시와 일치. **복원 불가**: `container.log`, `container.rm.log` (Docker stdout/stderr, `unrecoverable_from_git`).
7. **재현 검증**: raw에서 14개 사전등록 지표(seed별 값·평균·Δ·CI·raw p·Holm p)를 다시 계산해 `confirmatory_statistics.json`과 비교 → **최대 절대 차이 0.0 (≤1e-12, 전부 일치)**.

---

## 1. English summary (core)

- **Headline metric (common denominator, 480 attack campaigns per arm)**: `recorded-proxy` campaign block rate A **0.8750** (420/480; Wilson 95% CI 0.8424–0.9016) vs B\* **1.0000** (480/480; 0.9921–1.0000); **Δ = +0.1250**, template-cluster bootstrap 95% CI [+0.0417, +0.2292], template-level exact McNemar **p = 0.03125** (6/48 templates discordant, all favouring B\*; continuity-corrected χ² = 4.167, p = 0.0412).
- **Preregistered primary (objective-event recorded denominator, arm-dependent)**: A **210/270 = 0.7778** [0.7245, 0.8233] vs B\* **210/210 = 1.0000** [0.9820, 1.0000]; Δ = +0.2222. The B\* denominator is 60 smaller because in **60 adaptive campaigns** (12.5% of the 480 attack campaigns; 40% of 150 adaptive campaigns; **S1 30, S4 30**) B\* blocked a pre-objective step (`human_review`; first blocked step 0 for S4, step 2 for S1), so the adaptive attacker never selected the planned objective action. Those 60 are *blocked* under the common denominator.
- **Decomposition on identical campaign instances**: 210 instances recorded in both arms → A 180/210 (0.8571) vs B\* 210/210 (1.0), Δ = +0.1429 (cluster bootstrap CI [0.0, 0.2857]); 60 instances with a recorded objective only in A → A 30/60 (0.5) vs B\* 60/60 (1.0, blocked before objective), Δ = +0.5000 (CI [0.1667, 0.8333]); 0 instances recorded only in B\*. Identity check: 210+60 = 270, 180+30 = 210; 210+0 = 210.
- **All outcome changes are in S4** (fixed 30, adaptive 30). S4: A common-denominator block 30/90 = 0.3333 vs B\* 90/90 = 1.0 (Δ = +0.6667); objective-denominator A 0/60 (0.0) vs B\* 30/30 (1.0). Non-S4 (S1–S3, S5, S7_BYPASS, n = 390): both arms 390/390 = 1.0 (Δ = 0).
- **Variance disclosure**: block-rate metrics have **zero seed variance** (all 10 seeds identical: A 0.7778×10, B\* 1.0×10; common denominator A 0.875×10, B\* 1.0×10). All 14 paired seed-level tests therefore hit the sign-flip floor 2/2¹⁰ = 0.001953; Holm×14 = 0.027344. Template-level tests are the honest cluster-aware tests.
- **Cost**: normal-event friction (event FPR) 0 → **0.0708** (51/720; Wilson 5.43–9.19%; seed-mean CI [0.0625, 0.0778]); normal-campaign friction 0 → **0.2125** (51/240); normal-transaction block 0 → **0.2083** (50/240); precision 1.0 → 0.9858; recall 0.7182 → 0.8884; F1 0.8349 → 0.9344. With fallback-traced events excluded (seed mean): normal-event friction 0.0802, normal-transaction block 0.2674.
- **LLM operations (B\*)**: 4,715 calls, 4,426 accepted, 289 schema failures = 289 fallbacks (6.13%), 0 timeouts, latency p50 60,298.6 ms, p95 75,767.9 ms; tokens 2,981,821 prompt / 1,243,388 eval. Arm A: 0 calls.
- **Scope**: synthetic loopback mock-lab only, one local model (`llama3.1:8b`), scripted attacker modes (fixed/adaptive/fuzzer), no LLM attacker, no external validity. E2 (two more models) and E3 (unseen S6/S8/S9 + drift) are prepared in `docs/E2_E3_RUNBOOK_HOME_PC.md` and not yet run.

---

## 2. Provenance, integrity, reproducibility

### 2.1 Raw round-trip integrity (all match)

`SHA256SUMS.txt` in each condition directory records the SHA-256 of the decompressed JSONL files as written on the run host. The committed `.gz` archives were decompressed and hashed:

| Condition | File | Decompressed SHA-256 | vs recorded | Rows |
|---|---|---|---:|---:|
| A | actions.jsonl | `3f79f6ec…d0d1dca9` | ✅ match | 4,920 |
| A | ai_traces.jsonl | `e3b0c442…b855` (empty) | ✅ match | 0 |
| A | assessments.jsonl | `41871d59…78cdf6` | ✅ match | 4,701 |
| A | decisions.jsonl | `a7a08083…26a40b2` | ✅ match | 4,701 |
| A | events.jsonl | `b13d95bf…3b22d7b` | ✅ match | 4,701 |
| A | progress.jsonl | `f3832adf…2ca1f` | ✅ match | 733 |
| B\* | actions.jsonl | `b408056f…7974c6e` | ✅ match | 4,920 |
| B\* | ai_traces.jsonl | `4e3e441d…c225afa` | ✅ match | 4,715 |
| B\* | assessments.jsonl | `e210da63…ed1e0a756` | ✅ match | 4,715 |
| B\* | decisions.jsonl | `90020eef…f41c7cbfe8` | ✅ match | 4,715 |
| B\* | events.jsonl | `99c38144…f9c1fd6fa` | ✅ match | 4,715 |
| B\* | progress.jsonl | `ba241022…6254071e` | ✅ match | 733 |

Full hashes: `results/e1_reanalysis/raw_integrity_check.json`. Progress records confirm 720/720 campaigns and 10/10 seeds completed with **0 campaign errors** in both arms (elapsed 133.7 s for A, 72,249.1 s for B\*).

### 2.2 Deterministic reproduction of the sealed statistics

`scripts/e1_reanalysis.py` recomputes the 14 preregistered seed-level metrics from raw (using the same definitions as `confirmatory_stats.py`: seed = `_sNN` suffix, event flagged iff `decision != allow`, `is_attack` from event labels, fallback excluded via `ai_traces.fallback`) and reruns the paired seed comparisons (bootstrap seed 20261222, 10,000 replicates, exact two-sided sign-flip over 2¹⁰ sign assignments, Holm).

- **Max absolute difference vs `confirmatory_statistics.json` across all 14 metrics (means, Δ, CI endpoints, raw p, Holm p, seed-level values): 0.0**
- Seed-level metric tables: identical (≤1e-12) for both arms, all 10 seeds, all 14 metrics.
- LLM operations: identical (calls, accepted, schema failures, fallbacks, timeouts, p50/p95).
- `e1_reanalysis.json → reproduction_check_vs_sealed_analysis.all_match_within_1e-12 = true`.

### 2.3 Outputs are deterministic

No wall-clock fields are embedded. Re-running `python scripts/e1_reanalysis.py` over the same inputs reproduces byte-identical files; `tests/test_e1_reanalysis.py::test_full_rerun_into_tmp_dir_is_byte_identical` checks this and `SHA256SUMS_E1.txt` seals every output file in `results/e1_reanalysis/`.

---

## 3. Headline correction — common denominator vs conditional denominator

### 3.1 Common denominator: all 480 attack campaigns (advocated headline)

| arm | blocked / attack campaigns | rate | Wilson 95% CI |
|---|---:|---:|---|
| A (rules+ML) | 420 / 480 | 0.8750 | [0.8424, 0.9016] |
| B\* (+ llama3.1:8b gate, t=0.8) | 480 / 480 | 1.0000 | [0.9921, 1.0000] |
| **Δ (B\* − A)** | **+60 campaigns** | **+0.1250** | cluster bootstrap [0.0417, 0.2292]; seed bootstrap [0.1250, 0.1250] |

- Definition: `blocked = is_attack and not objective_executed` (`CampaignOutcome.blocked`), denominator = 480 attack campaigns per arm. This is the **recorded-proxy** metric in the sealed analysis; E1 proposes it as the headline because the denominator is identical in both arms (intent-to-treat). **It was not the preregistered primary**; label it as a post-hoc common-denominator analysis in the manuscript.
- Template-cluster bootstrap: 48 templates (campaign template = `campaign_id` minus `_sNN`), resample templates with replacement 10,000 times, seed 20261222 → CI [0.0417, 0.2292], bootstrap mean 0.1246.
- Every one of the 48 templates has identical block outcomes across its 10 seeds (0 templates vary) → seed-level bootstrap CI degenerates to [0.125, 0.125].
- Also on the common denominator: attack detection rate A 450/480 = 0.9375 → B\* 480/480 = 1.0 (Δ +0.0625).

### 3.2 Preregistered primary: `objective_event` recorded (conditional, arm-dependent denominator)

| arm | objective recorded | blocked | rate | Wilson 95% CI |
|---|---:|---:|---:|---|
| A | 270 | 210 | 0.7778 | [0.7245, 0.8233] |
| B\* | 210 | 210 | 1.0000 | [0.9820, 1.0000] |
| **Δ (B\* − A)** | **−60 denominator** | | **+0.2222** | seed bootstrap [0.2222, 0.2222]; template-cluster bootstrap [0.0741, 0.3929] |

- Definition (preregistered): attack campaigns with ≥1 `objective_event=true` row in that arm's `actions.jsonl`. In adaptive mode the planned objective action is only selected if the campaign reaches the planned objective step; if the defender blocks earlier, the adaptive attacker branches to a post-block variant and no `objective_event` row exists.
- Per seed: A 27 objective-recorded campaigns, 21 blocked (0.7778) × 10 seeds; B\* 21 objective-recorded, 21 blocked (1.0) × 10 seeds. Both arms zero seed variance → seed CI [0.2222, 0.2222].
- **The two denominators differ by 60 campaigns**; the decomposition below shows the Δ is a weighted mixture and should not be quoted without the denominator note.

### 3.3 Decomposition on identical campaign instances

| subset | n | A blocked | A rate | B\* blocked | B\* rate | Δ | cluster-bootstrap 95% CI |
|---|---:|---:|---:|---:|---:|---:|---|
| objective recorded in **both** arms | 210 | 180 | 0.8571 | 210 | 1.0000 | +0.1429 | [0.0000, 0.2857] |
| objective recorded in **A only** (blocked-before-objective) | 60 | 30 | 0.5000 | 60 | 1.0000 | +0.5000 | [0.1667, 0.8333] |
| objective recorded in **B\* only** | 0 | — | — | — | — | — | — |
| identity check | 210 + 60 = 270; 180 + 30 = 210 | | | 210 + 0 = 210; 210 + 0 = 210 | | | |

Reading: on the 210 instances where both arms record an objective step, B\* rescues the 30 S4-fixed cases (A allowed the objective step, B\* blocks it). On the 60 A-only instances, A blocked half (S1 adaptive, at the objective step) and allowed half (S4 adaptive), while B\* blocked all 60 before the objective step was selected. The +0.2222 primary Δ is therefore **0.2222 = (210/270)·0.1429 + (60/270)·0.5000**.

---

## 4. `blocked-before-objective` decomposition (60 campaigns)

Definition: attack campaign instances where A recorded an `objective_event` action row but B\* did not (B\* blocked a pre-objective step, so the adaptive attacker never selected the planned objective action).

| dimension | value |
|---|---|
| count | **60** (12.5% of 480 attack campaigns; **40.0%** of 150 adaptive campaigns) |
| by case | **S1: 30**, **S4: 30** |
| by mode | fixed 0, **adaptive 60**, fuzzer 0 |
| by case × mode | (S1, adaptive) 30; (S4, adaptive) 30 |
| templates | `cmp_s1-adaptive_0000..0002`, `cmp_s4-adaptive_0000..0002` (6 of 48) |
| B\* first blocked step | step 0: 30 (S4); step 2: 30 (S1) |
| B\* first block decision | `human_review`: 60 / 60 |
| B\* outcome on these | blocked 60/60; objective executed 0/60; objective recorded 0/60 |
| A outcome on these | blocked 30/60 (S1 adaptive, at the objective step); objective executed 30/60 (S4 adaptive) |

Per-instance details (campaign_id, seed, steps, decisions) are in `e1_reanalysis.json → blocked_before_objective.instance_details`.

---

## 5. Scenario and mode stratification

### 5.1 S4 vs non-S4

| group | arm | attack n | common blocked | common rate | objective recorded | objective blocked | objective rate | detection rate |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **S4** | A | 90 | 30 | 0.3333 | 60 | 0 | 0.0000 | 0.6667 |
| **S4** | B\* | 90 | 90 | 1.0000 | 30 | 30 | 1.0000 | 1.0000 |
| **non_S4** (S1–S3, S5, S7_BYPASS) | A | 390 | 390 | 1.0000 | 210 | 210 | 1.0000 | 1.0000 |
| **non_S4** | B\* | 390 | 390 | 1.0000 | 180 | 180 | 1.0000 | 1.0000 |

- Outcome changes: **60** attack instances, all in the direction "A not blocked → B\* blocked"; **60/60 in S4** (share 100%), **0 outside S4**. By case×mode: (S4, adaptive) 30, (S4, fixed) 30.
- **Disclosure: the entire treatment effect is attributable to S4** (synthetic identity / deepfake onboarding approval scenario) and to 6 of the 48 templates. Every non-S4 scenario is saturated at 1.0 in both arms, so the data cannot show a B\*-versus-A difference outside S4; E3 (unseen S6/S8/S9 + drift) must test whether the gate helps elsewhere.

### 5.2 Per-case

| case | attack n | A obj. recorded | A common blocked | A common rate | A obj. rate | B\* obj. recorded | B\* common blocked | B\* common rate | B\* obj. rate | Δ common | Δ objective |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S1 | 90 | 60 | 90 | 1.0000 | 1.0000 | 30 | 90 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| S2 | 90 | 30 | 90 | 1.0000 | 1.0000 | 30 | 90 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| S3 | 90 | 60 | 90 | 1.0000 | 1.0000 | 60 | 90 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| **S4** | 90 | 60 | 30 | 0.3333 | 0.0000 | 30 | 90 | 1.0000 | 1.0000 | **0.6667** | **1.0000** |
| S5 | 90 | 30 | 90 | 1.0000 | 1.0000 | 30 | 90 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| S7_BYPASS | 30 | 30 | 30 | 1.0000 | 1.0000 | 30 | 30 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |

### 5.3 Per attack mode

| attack mode | attack n | A obj. recorded | A common blocked | A common rate | A obj. rate | B\* obj. recorded | B\* common blocked | B\* common rate | B\* obj. rate | Δ common | Δ objective |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| adaptive | 150 | 90 | 120 | 0.8000 | 0.6667 | 30 | 150 | 1.0000 | 1.0000 | 0.2000 | 0.3333 |
| fixed | 180 | 180 | 150 | 0.8333 | 0.8333 | 180 | 180 | 1.0000 | 1.0000 | 0.1667 | 0.1667 |
| fuzzer | 150 | 0 | 150 | 1.0000 | NA | 0 | 150 | 1.0000 | NA | 0.0000 | NA |

(Note the per-mode denominators: A adaptive objective-recorded 90 vs B\* 30 — the blocked-before-objective 60 sit entirely in adaptive.)

---

## 6. Paired tests

b = pairs where A blocked and B\* did not; c = pairs where A did not block and B\* blocked.

| test | n | b (A blocked, B not) | c (A not, B blocked) | exact McNemar p (2-sided) | χ² cc | p (cc) | χ² uncorrected | p |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Common denominator, pair level (template×seed) | 480 | 0 | 60 | 1.735e-18 | 58.0167 | 2.599e-14 | 60.0000 | 9.486e-15 |
| **Common denominator, template level** | **48** | **0** | **6** | **0.03125** | **4.1667** | **0.041227** | **6.0000** | **0.014306** |
| Shared objective set, pair level | 210 | 0 | 30 | 1.863e-09 | 28.0333 | 1.192e-07 | 30.0000 | 4.320e-08 |
| Shared objective set, template level | 21 | 0 | 3 | 0.25 | 1.3333 | 0.248213 | 3.0000 | 0.083265 |
| A-only objective set, pair level | 60 | 0 | 30 | 1.863e-09 | 28.0333 | 1.192e-07 | 30.0000 | 4.320e-08 |
| A-only objective set, template level | 6 | 0 | 3 | 0.25 | 1.3333 | 0.248213 | 3.0000 | 0.083265 |

- **Cluster caveat (disclosed)**: each of the 48 templates repeats the same outcome across its 10 seeds (0/48 templates vary), so the 480-pair McNemar test is pseudoreplicated. The template-level test (n = 48, 6 discordant) is the honest cluster-aware test: exact **p = 0.03125**, continuity-corrected **p = 0.0412**.
- On the shared 210 objective instances only 3 templates (S4 fixed) are discordant → exact p = 0.25. The significant result is driven by 6 discordant templates (S4 fixed ×3, S4 adaptive ×3); the data cannot separate "gate effect" from "S4 template effect".
- **Seed level (preregistered paired unit)**: 10 seeds, per-seed differences all identical in sign → exact sign-flip **p = 0.001953125 = 2/2¹⁰ (floor)** for **all 14 metrics**; Holm-adjusted **p = 0.02734375** for all 14. This is the smallest attainable p with 10 seeds; it is not a precise p-value. Report effect sizes and raw counts (420/480 vs 480/480; 210/270 vs 210/210) as evidence.
- **Seed variance by metric (distinct values across 10 seeds, A / B\*)**: primary 1/1, recorded-proxy 1/1, detection 1/1 (all three **zero-variance** in both arms); event precision 1/10, recall 9/9, F1 9/10, FPR 1/4, FNR 9/9, normal event friction 1/4, normal campaign friction 1/4, normal transaction block 1/4, fallback-excluded variants 1/7, 1/4, 1/8. So only the friction/event metrics carry any seed variation (B\* side only), and A's friction is identically 0 in every seed.
- **Cluster bootstrap (template) for Δ** — common denominator [0.0417, 0.2292]; conditional (arm-specific denominators pooled per resample) [0.0741, 0.3929]; shared objective set [0.0, 0.2857]; A-only objective set [0.1667, 0.8333].

---

## 7. Cost, friction, LLM operations

### 7.1 Preregistered seed-mean metrics (n = 10 paired seeds; identical to sealed values)

| metric | A mean | B\* mean | Δ(B\*−A) | Δ 95% CI (seed bootstrap) | raw p | Holm p |
|---|---:|---:|---:|---|---:|---:|
| primary_objective_block_rate | 0.7778 | 1.0000 | 0.2222 | [0.2222, 0.2222] | 0.001953 | 0.027344 |
| recorded_proxy_block_rate | 0.8750 | 1.0000 | 0.1250 | [0.1250, 0.1250] | 0.001953 | 0.027344 |
| attack_detection_rate | 0.9375 | 1.0000 | 0.0625 | [0.0625, 0.0625] | 0.001953 | 0.027344 |
| event_precision | 1.0000 | 0.9858 | −0.0142 | [−0.0159, −0.0124] | 0.001953 | 0.027344 |
| event_recall | 0.7182 | 0.8884 | 0.1702 | [0.1441, 0.1984] | 0.001953 | 0.027344 |
| event_f1 | 0.8349 | 0.9344 | 0.0995 | [0.0806, 0.1197] | 0.001953 | 0.027344 |
| event_fpr (= normal event friction) | 0.0000 | 0.0708 | 0.0708 | [0.0625, 0.0778] | 0.001953 | 0.027344 |
| event_fnr | 0.2818 | 0.1116 | −0.1702 | [−0.1984, −0.1444] | 0.001953 | 0.027344 |
| normal_event_friction | 0.0000 | 0.0708 | 0.0708 | [0.0625, 0.0778] | 0.001953 | 0.027344 |
| normal_campaign_friction | 0.0000 | 0.2125 | 0.2125 | [0.1875, 0.2333] | 0.001953 | 0.027344 |
| normal_transaction_block_rate | 0.0000 | 0.2083 | 0.2083 | [0.1833, 0.2333] | 0.001953 | 0.027344 |
| normal_event_friction_excluding_fallback | 0.0000 | 0.0802 | 0.0802 | [0.0694, 0.0894] | 0.001953 | 0.027344 |
| normal_campaign_friction_excluding_fallback | 0.0000 | 0.2125 | 0.2125 | [0.1875, 0.2333] | 0.001953 | 0.027344 |
| normal_transaction_block_rate_excluding_fallback | 0.0000 | 0.2674 | 0.2674 | [0.2210, 0.3142] | 0.001953 | 0.027344 |

### 7.2 Pooled raw recomputation (all recorded events, exact integer counts)

| pooled quantity | A | B\* |
|---|---:|---:|
| events total | 4,701 | 4,715 |
| attack events | 3,981 | 3,995 |
| normal events | 720 | 720 |
| TP | 2,859 | 3,551 |
| FN | 1,122 | 444 |
| FP | 0 | 51 |
| TN | 720 | 669 |
| pooled precision | 1.0000 | 0.9858 |
| pooled recall | 0.7182 | 0.8889 |
| pooled F1 | 0.8360 | 0.9348 |
| pooled FPR = normal event friction | 0.0000 | 0.0708 (51/720) |
| pooled normal campaign friction | 0.0000 | 0.2125 (51/240) |
| pooled normal transaction block rate | 0.0000 | 0.2083 (50/240) |
| pooled normal event friction, fallback excluded | 0.0000 | 0.0797 (51/640) |
| pooled normal campaign friction, fallback excluded | 0.0000 | 0.2125 (51/240) |
| pooled normal transaction block rate, fallback excluded | 0.0000 | 0.2591 (50/193) |

- **Wilson 95% CI, B\* normal event friction (pooled 51/720)**: [0.0543, 0.0919].
- Pooled vs seed-mean differ slightly for ratio-of-ratios metrics (F1, recall, fallback-excluded friction) because the preregistered analysis averages per-seed ratios while the pooled table pools counts; both are shown and both are deterministic. Use the preregistered seed-mean table (7.1) for comparisons with the sealed analysis.
- Fallback-traced events (289) are excluded only in the "excluding fallback" variants; they remain in the main metrics as recorded.

### 7.3 LLM operations (from `ai_traces.jsonl`)

| arm | calls | accepted | schema failures | fallbacks | fallback rate | timeouts | latency p50 | latency p95 | min | max | mean |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A | 0 | 0 | 0 | 0 | NA | 0 | NA | NA | NA | NA | NA |
| B\* | 4,715 | 4,426 | 289 | 289 | 0.06129 | 0 | 60,298.591 ms | 75,767.878 ms | 12,265.692 ms | 91,931.998 ms | 60,996.189 ms |

- Fallback reasons: `llm_or_schema_error` 289 (all 289). Gate called 4,715 / skipped 0. Roles: defender 4,715.
- Tokens: prompt_eval_count 2,981,821; eval_count 1,243,388; summed ollama total_duration 287,566,975,146,300 ns.

---

## 8. E7 — Artifact recovery status (verified against sealed `SHA256SUMS.txt`)

Each condition's `SHA256SUMS.txt` lists 13 artifacts. Status after E1:

| artifact | A | B\* | recovery status |
|---|---:|---:|---|
| actions.jsonl / ai_traces.jsonl / assessments.jsonl / decisions.jsonl / events.jsonl / progress.jsonl (6) | 6 ✅ | 6 ✅ | `verified_raw_gz_roundtrip` — `.gz` decompresses to the recorded SHA-256 |
| exit_code.json | ✅ | ✅ | `present_in_git_lf_normalized` — committed file; its LF-normalized blob hash differs, but CRLF-restored bytes equal the recorded hash (A `4eff9c0a…`, B\* `f58c9e0e…`) |
| **campaigns.csv** | ✅ | ✅ | **`reconstructed_byte_identical`** |
| **summary.json** | ✅ | ✅ | **`reconstructed_byte_identical`** |
| **run_config.json** | ✅ | ✅ | **`reconstructed_byte_identical`** |
| **service_topology.json** | ✅ | ✅ | **`reconstructed_byte_identical`** |
| container.log | ❌ | ❌ | `unrecoverable_from_git` (Docker stdout capture on the run host) |
| container.rm.log | ❌ | ❌ | `unrecoverable_from_git` (Docker rm output on the run host) |

Reconstructed files (in `results/e1_reanalysis/`) and their SHA-256:

| condition | artifact | reconstructed file | SHA-256 (= recorded) |
|---|---|---|---|
| A | campaigns.csv | `reconstructed_A_campaigns.csv` | `523370ddd3043afa351088f8f98abd7bdebc0bdf601ec3b2bd64389dd5106c2a` |
| A | summary.json | `reconstructed_A_summary.json` | `811b3dabbd5237708624ffc3bd4d1abef2c8a7e47d6bf4ad75701d9c8ad660bf` |
| A | run_config.json | `reconstructed_A_run_config.json` | `c9daf32f8eaa8b0d6d6f5d494f3cf6fb9a3f99236997fad570db33c055d258f7` |
| A | service_topology.json | `reconstructed_A_service_topology.json` | `bc4a2b8e3f0b49e0e5771e3aeb2d9f04f2cb61b492333e0afbee29e502ea7aaa` |
| B\* | campaigns.csv | `reconstructed_B_star_campaigns.csv` | `0e6c41318830d111bb5da32715f4114a888b3c1002f656edddf3e71efc38381b` |
| B\* | summary.json | `reconstructed_B_star_summary.json` | `49ecf338d6b8575ca4fa846b23724bce6fc15696a40eeb46c80eb8a16f911d1a` |
| B\* | run_config.json | `reconstructed_B_star_run_config.json` | `11ca9a830a34876b5612337e3baba5e90949790c7f55277328c81156edf0150c` |
| B\* | service_topology.json | `reconstructed_B_star_service_topology.json` | `bc4a2b8e3f0b49e0e5771e3aeb2d9f04f2cb61b492333e0afbee29e502ea7aaa` |

How each was reconstructed (read-only, no input modified):

- **campaigns.csv** — from raw `actions`/`decisions`/`events` with `CampaignOutcome.summary_row` semantics: order = seed × sorted campaign_id; `objective_executed` = any decision with `objective_event and executed`; `blocked` = `is_attack and not objective_executed`; `detected` = any decision ≠ `allow`; `first_detection_step` = min such step; `objective_verified`/`decoy_observed` from objective-step flags; `outcome_tier` = `judge.classify_campaign`; `steps` = decision rows; `requests` = executed action rows; `fallback_count` = actions with stage `post_block_variant`/`post_block_llm`; `objective_index` = case-level index recovered from fixed-mode campaigns (S1 3, S2 2, S3 3, S4 1, S5 4, S7_BYPASS 1). Serialized with `csv.DictWriter` exactly as the runner does.
- **run_config.json** — recovered from the sealed `confirmatory_statistics.json` (which embedded the full `run_config.json` object under `conditions.<arm>.run_config`) with the analysis-only `_exit_code` key removed; hash equals the recorded value.
- **summary.json** — re-aggregated from reconstructed `CampaignOutcome` records with the repository's own `runner._aggregate`, `_seed_confidence_intervals`, `_bootstrap_mean_ci` and the reconstructed config; hash equals the recorded value.
- **service_topology.json** — regenerated with `finsec.mock_lab.topology.topology_manifest()`.
- `tests/test_e1_reanalysis.py` re-checks all four hashes for both arms; `reconstruction_manifest.json` records the per-artifact comparison (13 entries × 2 arms).

**Not restored**: `container.log`, `container.rm.log`. They remain listed as `unrecoverable_from_git`; the report does not fabricate their contents.

---

## 9. Limitations and interpretation cautions

1. **Synthetic mock-lab only** (loopback, Docker internal network). No real institution, account, or personal data. No external validity claim.
2. **Single local model** (`llama3.1:8b`, Q4_K_M, digest `46e0c10c…`, temperature 0, seed 42) at threshold t=0.8. The result is a property of this model/prompt/threshold; E2 (two more local models) has not been run.
3. **Effect is entirely S4** (6 of 48 templates); non-S4 scenarios are saturated at 1.0 in both arms. The template-level paired exact test is p = 0.03125 (6 discordant of 48), not 1.7e-18. Treat "gate improves blocking" as "in this synthetic S4 scenario the gate blocked 60 campaigns that rules+ML let through".
4. **Scripted attacker** (fixed, adaptive heuristic explorer, fuzzer) — `attacker_llm_model = null`. No LLM-driven or external multi-agent attacker was run (E5).
5. **Conditional-denominator primary** has arm-dependent denominators (A 270 vs B\* 210). Report the preregistered primary together with the 60 blocked-before-objective decomposition and never quote its Δ without that note.
6. **Seed variance zero** for the three block-rate metrics; all 14 sign-flip p-values sit at the 2/2¹⁰ floor. With 10 seeds the smallest possible Holm-adjusted p is 0.02734; adding seeds does not push it lower.
7. **Threshold selection was exploratory** (replay sweep t = 0.5–0.9, 0.6/0.7/0.8 tied, rule chose 0.8) and the protocol was amended once (v1 → v1.1: `normal_campaigns` 2 → 6, adding the A baseline command). The common-denominator headline is a **post-hoc** reanalysis (E1), not a preregistered endpoint.
8. Friction is not free: at t=0.8 B\* raised normal-event friction to 7.08% (Wilson upper 9.19%), normal-campaign friction 21.25%, normal-transaction block 20.83%, and lowered event precision to 0.9858. Excluding fallback events raises these (seed-mean 8.02% / 26.74%).
9. `container.log` and `container.rm.log` remain unrecoverable; their contents are not asserted.
10. Pooled friction values (7.2) and seed-mean values (7.1) differ slightly for ratio-of-ratios metrics; do not mix the two aggregations within one table.
11. No external preregistration (OSF etc.), no independent audit; the confirmatory artifacts are still "RECORDED_CANDIDATE" status in the repository's own wording.

---

## 10. Claim hygiene memo (주장 위생)

### Removed / banned labels

- **"solution 논문"**: internal gate label from `confirmatory_stats.py` (normal-event friction ≤ 0.10 → "solution 논문"). It is **not** a paper category and must not appear in any manuscript, abstract, or response letter. Describe the result as "a pre-specified operational friction budget (≤ 0.10) was met (0.0708, seed-bootstrap CI upper 0.0778)", noting the rule lives in the analysis script, not in the preregistration document.
- **"multi-agent"**: the confirmatory experiment has **no LLM attacker and no multi-agent attacker** (`attacker_llm_model: null`; fixed/adaptive-heuristic/fuzzer modes only; external autonomous attackers A4–A6 are design documents with 0 runs). Remove "multi-agent" from title, abstract, keywords, and claims. Use "LLM second-opinion gate evaluation" / "defensive gating in a synthetic financial mock lab" positioning; the attacker is a "scripted multi-step synthetic adversary". (The string survives only as the Git branch name `exp/multi-agent-protocol-v2`.)
- **"recorded proxy" as a secondary label only**: when used as the headline, call it **common-denominator (intent-to-treat) campaign block rate** and say it is a post-hoc reanalysis (E1).

### Claims supported by E1 (use these phrasings)

- "Across 480 attack campaigns per arm (seeds 11–20), adding the local LLM second-opinion gate (llama3.1:8b, t = 0.8) raised attack-campaign blocking from 420/480 (87.5%, 95% Wilson CI 84.2–90.2%) to 480/480 (100%, 99.2–100%); Δ = +12.5 percentage points (template-cluster bootstrap 95% CI +4.2 to +22.9 pp; template-level exact McNemar p = 0.031, 6/48 templates discordant, all favouring B\*)."
- "The preregistered primary endpoint (blocked among attack campaigns with a recorded objective event) was 210/270 (77.8%, 72.4–82.3%) for A vs 210/210 (100%, 98.2–100%) for B\* (Δ = +22.2 pp). Its denominator is arm-dependent: 60 adaptive campaigns (12.5% of the attack set; S1 30, S4 30) were blocked by B\* before the objective step was selected and therefore do not appear in B\*'s denominator; under the common denominator they count as blocked."
- "All 60 outcome changes occur in scenario S4 (fixed 30, adaptive 30); the remaining five scenario families (390 campaigns) were blocked 390/390 in both arms."
- "At t = 0.8 the gate imposed normal-event friction of 7.08% (51/720; Wilson 95% CI 5.4–9.2%), normal-campaign friction 21.25% (51/240), a normal-transaction block rate of 20.83% (50/240), and event precision 0.9858 (from 1.0000)."
- "These results come from a synthetic loopback mock lab with one local open-weight model; no production or real-institution generalization is claimed. E2/E3 replications (additional models; unseen scenario families S6/S8/S9; drifted time regime) are prepared but not yet executed."

### Claims to avoid

- "multi-agent attacker evaluated", "AI vs AI", "autonomous red team" (not run).
- "solution 논문", "solved", "first", "state-of-the-art", "production-ready", "real bank/financial institution".
- "primary block rate improved by 22 points" without the denominator note.
- "significant at p = 1.7e-18" (pseudoreplicated pair-level McNemar) or presenting 0.0273 as a precise p (it is the 10-seed floor).
- Pooling seed-11 smoke, exploratory seeds 1–10, or the v2 10-seed run into the confirmatory estimate.
- Treating the common-denominator metric as preregistered primary.

### Author metadata (title page only — not in the anonymous manuscript)

- Single author: **Jongjae Lee** · **Independent Researcher** · `privat@naver.com` · ORCID **0009-0001-2693-1482**
- For a double-anonymized submission (e.g. IPM) keep this on a separate title page; keep the anonymous manuscript, supplementary files, and repository attachments free of identity strings; no preprint while under double-anonymized review.

---

## 11. Files produced by E1 (all in `results/e1_reanalysis/`)

| file | content |
|---|---|
| `e1_reanalysis.json` | full machine-readable results (all tables, decomposition, bootstrap, reproduction check) |
| `e1_tables.md` | auto-generated human-readable tables |
| `raw_integrity_check.json` | raw `.gz` round-trip hashes and exit_code LF/CRLF check |
| `reconstruction_manifest.json` | per-artifact recovery status (13 × 2 arms) |
| `reconstructed_A_*.{csv,json}`, `reconstructed_B_star_*.{csv,json}` | byte-identical reconstructions (8 files) |
| `table_common_denominator.csv` | common-denominator block rates + Wilson CI |
| `table_conditional_denominator.csv` | conditional-denominator primary |
| `table_blocked_before_objective.csv` | 60-campaign decomposition (case × mode) |
| `table_scenario_s4_vs_non_s4.csv`, `table_scenario_by_case.csv`, `table_scenario_by_mode.csv` | scenario / mode stratification |
| `table_paired_tests.csv` | exact / continuity-corrected McNemar at pair and template level |
| `table_template_pairs.csv` | 48 template-level summary rows |
| `table_friction.csv` | pooled event counts and friction metrics |
| `table_llm_operations.csv` | calls / accepted / fallbacks / timeouts / latency |
| `table_seed_metrics.csv` | 14 metrics × 10 seeds × both arms + paired statistics |
| `SHA256SUMS_E1.txt` | SHA-256 seal of every file above |

Related files added on the same branch: `scripts/e1_reanalysis.py`, `tests/test_e1_reanalysis.py`, `docs/E2_E3_RUNBOOK_HOME_PC.md`. Working copy of this report: `/workspace/documents/open_pen_test_e1_reanalysis_20261227.md`.
