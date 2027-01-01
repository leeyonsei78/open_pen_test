# E2 재분석 보고서 — 다중 모델 견고성 확장(로컬 LLM 2종, seeds 11–20)의 A 대비 paired 재분석

- **저장소**: `leeyonsei78/open_pen_test`
- **브랜치**: `exp/e2-reanalysis-20270102` (기준: `exp/confirmatory-v2-ext` HEAD `ae9c197f07459ae408f1861f9853d845a8b704f5`, E2 mistral-nemo:12b full run을 기록한 커밋. 그 부모 `c5599c2`가 E1 재분석)
- **스크립트**: `scripts/e2_reanalysis.py` — `scripts/e1_reanalysis.py`(sha256 `0d4658018dd4d187c3527b9e2b65f66e16e4fcfbab7230345e9ec1f2c801baf9`, E1 봉인 기록과 일치)의 함수·설정을 그대로 재사용. 새 스크립트 sha256 `0367b11100a610f1ad57ac4628533a7aec93d21e5376077d8677871bfa31e996`
- **산출물**: `results/e2_reanalysis/` (아래 파일 전부 `results/e2_reanalysis/SHA256SUMS_E2.txt`로 봉인, sha256 `fee7a0e92226f722a5f0c1f156a2b5495d4b53925111555ddb7ca3e4aa9b121e`)
- **입력(읽기 전용)**: `results/v2_ext/E2_mistral-nemo_12b_seed11_20/*`, `results/v2_ext/E2_llama3-groq-tool-use_8b_seed11_20/*` (평문 JSONL), 기준선 재확인용 `results/v2_confirmatory/raw/{A_seed11_20,B_star_seed11_20}/*.jsonl.gz`, E1 봉인 참조 `results/e1_reanalysis/e1_reanalysis.json`. 입력 39개 파일의 sha256을 `e2_reanalysis.json → input_hashes`에 기록.
- **실험 재실행 없음.** `results/v2_confirmatory/`·`results/v2_ext/`의 어떤 파일도 수정하지 않았다. 모든 수치는 기록된 원시 로그에서 결정적으로 재계산한 값이며, 같은 입력으로 스크립트를 다시 돌리면 산출물이 바이트 단위로 동일하다(테스트로 확인).
- **테스트**: 신규 `tests/test_e2_reanalysis.py` 19개 통과. 전체 스위트 `python3 -m pytest` = **187 passed, 20 warnings in 99.95s** (기존 168 + 신규 19; 기존 테스트 깨짐 없음).

---

## 0. 핵심 요약 (국문)

1. **E1의 +12.5%p 차단 이득은 E2 두 모델에서 재현되지 않았다.**
   - **E2 mistral-nemo:12b**: 공통분모(공격 480캠페인) 기록 이벤트 proxy 차단율 **426/480 = 88.75%** (Wilson 95% CI 85.61–91.27) vs A **420/480 = 87.50%** (84.24–90.16). **Δ = +1.25%p**; 템플릿 클러스터 부트스트랩 95% CI **[0.00, +3.54]%p**; 시드 부트스트랩 CI [+0.42, +2.08]%p; **템플릿 단위 exact McNemar p = 0.50** (48개 템플릿 중 불일치 2개, 둘 다 E2 우세). 쌍(pair) 단위 p = 0.03125(b=0, c=6)는 같은 템플릿이 시드마다 반복된 의사반복이라 근거로 쓰지 않는다.
   - **E2 llama3-groq-tool-use:8b**: **420/480 = 87.50%** 로 A와 완전히 동일. **Δ = 0.00**, 클러스터 부트스트랩 CI [0, 0], 템플릿 불일치 0/48, exact McNemar **p = 1.00**. 조건부 primary 210/270 = 77.78%도 A와 같고, 탐지율 450/480 = 93.75%도 같다.
   - 참고 **E1 B\*(llama3.1:8b, 180초·512토큰)**: 480/480 = 100%, **Δ = +12.5%p** (CI [+4.17, +22.92]%p, 템플릿 p = 0.03125).
2. **mistral의 유일한 차이는 S4 adaptive 6건(템플릿 2개)에서 목표 단계 전에 막은 것뿐이다.** 조건부 primary(`objective_event` 기록 기준): A **210/270 = 77.78%** vs E2 mistral **210/264 = 79.55%**, Δ = +1.77%p (클러스터 CI [0, +5.06]%p). 분해하면 동일 인스턴스 264건에서 양쪽 모두 210/264 = 79.55%로 **Δ = 0**, A만 기록한 6건에서 A 0/6 vs E2 6/6. 이 6건은 (S4, adaptive)이고 첫 차단 step 0·결정 `human_review`, 템플릿 `cmp_s4-adaptive_0000`·`_0001`. B\*가 막았던 S4 fixed 30건은 mistral이 전혀 막지 못했다(S4 objective 차단율 mistral 0/54 = 0% vs B\* 30/30 = 100%).
3. **S4 분해**: S4(90건)에서 mistral 36/90 = 40.0% vs A 30/90 = 33.3%(Δ +6.67%p). 탐지율은 S4에서 77/90 = 85.56% vs A 60/90 = 66.67%(+17건, S4 fixed 템플릿 3개; 템플릿 단위 exact McNemar p = 0.25로 클러스터 수준 유의성은 없음). groq은 S4 30/90 = 33.3%, 탐지 60/90 = 66.67%로 A와 동일. **non-S4(390건)는 모든 조건에서 390/390 = 100%** 로 포화. 차단 결과가 바뀐 6건 전부(100%)가 S4 안에서 발생.
4. **비용(정상 고객 마찰)은 두 모델 모두 0**: normal event friction 0/720 = 0.00% (Wilson 상한 0.53%), normal campaign friction 0/240, normal transaction block 0/240, pooled precision 1.0000, FPR 0, recall mistral 0.7345·groq 0.7196, F1 0.8469·0.8370. E1 B\*가 치렀던 마찰(7.08% / 21.25% / 20.83%, precision 0.9858)은 발생하지 않았지만, 차단 이득도 없었다.
5. **LLM 운영 — 실패 원인이 두 모델에서 완전히 다르다.**
   - **mistral-nemo:12b**: 호출 4,701 · 수락 3,480 · **fallback 1,221 (25.97%)** · timeout 0. 전부 `llm_or_schema_error`: **JSONDecodeError 1,218건**(문자열 미종결 477, `,` 구분자 기대 344, 속성명 기대 247, 값 기대 150) + **ValueError 3건**("LLM evidence cites unknown fields"). 1,218건(99.75%)이 **`eval_count = 256` = `num_predict` 상한에 도달**했고 응답 원문도 중간에서 끊겨 있다 → 256토큰 상한에 의한 JSON 절단(관측 근거: eval_count=256, response_raw 비어 있지 않음 1,221/1,221). latency p50 **118,292 ms(118.3초)**, p95 137,480 ms, max 142,938 ms, mean 115,589 ms.
   - **llama3-groq-tool-use:8b**: 호출 4,690 · 수락 3,858 · **fallback 832 (17.74%)** · **timeout 148**. 원인은 전부 인프라/전송 계층: **HTTP 500: 349**, **URLError(errno 101 Network is unreachable): 335**, **TimeoutError: 148**. 응답 원문이 빈 값 832/832. latency p50 **18,831 ms(18.8초)**, p95 20,189 ms, max 300,113 ms(300초 timeout), mean 23,348 ms. **캠페인 오류 2건**(`cmp_s4-adaptive_0002_s11`, `cmp_s2-adaptive_0002_s12`, 둘 다 `RemoteDisconnected`).
   - E1 B\*: 호출 4,715 · fallback 289(6.13%) · timeout 0 · p50 60,299 ms · p95 75,768 ms.
6. **100캠페인 구간별 fallback 추세(완료 순서, 720캠페인 = 7구간×100 + 마지막 20)**: mistral 34.05% → 18.49% → 19.93% → 29.37% → 29.68% → 28.17% → 23.57% → 마지막 20캠페인 0.00%(57콜). groq 14.18% → 14.69% → 19.07% → 14.43% → 25.22% → 16.50% → 21.76% → 21.05%. 단조 증가/감소 추세는 없고 mistral은 구간별 18–34% 사이에서 변동. 시드별 fallback 비율 mistral 17.89–34.93%, groq 10.91–26.26%.
7. **fallback은 "A와 같은 규칙 판정"으로 대체된다(확인됨).** 기록된 결정의 assessment가 `trace.fallback_assessment`와 **mistral 1,221/1,221, groq 832/832 동일** → fallback 이벤트는 LLM이 아닌 결정론적 경로가 판정. 사건 payload가 A와 같은 fallback 이벤트에서 최종 결정도 A와 **mistral 1,205/1,205, groq 832/832 일치**. 즉 mistral은 전체 4,701 이벤트 중 74.03%(3,480건, 수락)에서만 LLM 게이트가 작동했고, 그중 A 대비 결정이 바뀐 것은 67건(`allow`→`human_review`, 모두), 캠페인 결과가 바뀐 것은 6건이다. groq은 수락 3,858건 중 9건만 바뀌었고 캠페인 결과 변화는 0건.
8. **해석 주의(고정 문구)**: E1 B\*는 `llama3.1:8b`에서 `--llm-timeout 180 --llm-num-predict 512 --llm-num-ctx 4096`, E2는 `--llm-timeout 300 --llm-num-predict 256 --llm-num-ctx 4096`(사전 선언된 모델별 예산). 따라서 이 비교는 **"동일 예산 재현"이 아니라 "모델별 사전 선언 예산에서의 모델 견고성"** 이다. 특히 mistral의 JSON 절단 fallback 25.97%는 256토큰 상한과 직접 연결되므로, 모델 능력만의 효과와 예산 효과를 분리할 수 없다.

---

## 1. English summary (core)

- **E2 mistral-nemo:12b vs A (seeds 11–20, 480 attack campaigns per arm)**: common-denominator block rate **426/480 = 0.8875** (Wilson 95% CI 0.8561–0.9127) vs A **420/480 = 0.8750** (0.8424–0.9016); **Δ = +0.0125**, template-cluster bootstrap 95% CI **[0.0000, 0.0354]**, seed bootstrap [0.0042, 0.0208]; **template-level exact McNemar p = 0.50** (2/48 templates discordant, both favouring mistral); pair-level p = 0.03125 (b=0, c=6) is pseudoreplicated. Preregistered conditional primary: **210/264 = 0.7955** vs A **210/270 = 0.7778** (Δ = +0.0177, cluster CI [0, 0.0506]); on the 264 shared objective instances both arms blocked 210/264 (Δ = 0); all 6 A-only instances (S4, adaptive, step 0, `human_review`) were blocked by mistral vs 0/6 by A. S4: mistral 36/90 = 0.40 vs A 30/90 = 0.333; S4 objective 0/54 vs A 0/60 (B\*: 30/30); non-S4 390/390 in both. Detection 467/480 = 0.9729 vs 450/480 = 0.9375 (S4 77/90 vs 60/90; template-level p = 0.25, 3 templates).
- **E2 llama3-groq-tool-use:8b vs A**: identical block outcomes — **420/480 = 0.875** both; Δ = 0.0000, CI [0, 0], 0/48 discordant templates, p = 1.00; conditional 210/270 both; S4 30/90 both; detection 450/480 both; only seed-mean event recall differs by +0.0014 (raw p = 0.375, Holm 1.0).
- **Cost**: both E2 models have normal-event friction 0.00% (0/720; Wilson upper 0.53%), normal-campaign friction 0 (0/240), normal-transaction block 0 (0/240), event precision 1.0000, FPR 0.
- **LLM operations**: mistral-nemo:12b 4,701 calls, 3,480 accepted, **1,221 fallbacks (25.97%)**, 0 timeouts, p50 118,292 ms, p95 137,480 ms; 1,218 JSONDecodeError (1,218 at `eval_count = 256` = `num_predict` cap) + 3 ValueError schema errors. llama3-groq-tool-use:8b 4,690 calls, 3,858 accepted, **832 fallbacks (17.74%)**, 148 timeouts, p50 18,831 ms, p95 20,189 ms; causes HTTP 500 (349), URLError errno 101 (335), TimeoutError (148); 2 campaign errors (RemoteDisconnected).
- **Fallback equivalence**: on every fallback event the recorded decision assessment equals `trace.fallback_assessment` (1,221/1,221; 832/832) and, where the event payload is identical to A's, equals A's decision (1,205/1,205; 832/832) — the fallback path is the deterministic (rules+ML) assessment.
- **Budget caveat (fixed wording)**: E1 B\* ran `llama3.1:8b` at `--llm-timeout 180 --llm-num-predict 512`; E2 ran both models at the pre-declared `--llm-timeout 300 --llm-num-predict 256` (num_ctx 4096, t=0.8, gate all, gated_advisor, temp 0, seed 42, ml_weight 0.45). This is **not a same-budget replication**; it measures model robustness at each model's pre-declared budget. At that budget neither E2 model reproduces the E1 B\* gain; the E1 effect is specific to the E1 model/budget combination and to S4.

---

## 2. 출처·무결성·재현성

### 2.1 예산·설정 비교 (파일에서 읽은 값)

| 항목 | E1 A (rules+ML) | E1 B\* | E2 mistral-nemo:12b | E2 llama3-groq-tool-use:8b |
|---|---|---|---|---|
| `llm_mode` | off | ollama | ollama | ollama |
| `defender_llm_model` | (llama3.1:8b, 미사용) | llama3.1:8b | mistral-nemo:12b | llama3-groq-tool-use:8b |
| 모델 digest | — | `46e0c10c…ca666e` | `e7e06d10…bfdc89` | `36211dad…c5057a4` |
| 프롬프트 템플릿 sha256 | — | `e137d494…3b326b` | `e137d494…3b326b` | `e137d494…3b326b` |
| `llm_timeout` (초) | 180.0 | **180.0** | **300.0** | **300.0** |
| `llm_num_predict` | 512 | **512** | **256** | **256** |
| `llm_num_ctx` | 4096 | 4096 | 4096 | 4096 |
| gate / placement / threshold / margin | all / gated_advisor / 0.8 / 0.1 | 동일 | 동일 | 동일 |
| temperature / Ollama seed | 0.0 / 42 | 0.0 / 42 | 0.0 / 42 | 0.0 / 42 |
| `ml_weight` | 0.45 | 0.45 | 0.45 | 0.45 |
| seeds / time_regime | 11–20 / baseline | 11–20 / baseline | 11–20 / baseline | 11–20 / baseline |
| `attacker_llm_model` | null | null | null | null |
| 실행 시간 | 133.7 s (E1 보고서) | 72,249.1 s (E1 보고서) | 136,458.89 s (exit_code, 37.9 h) | 28,620.4 s (progress `completed.elapsed_seconds`, 7.95 h); exit_code.json 없음 |
| 캠페인 오류 | 0 | 0 | 0 | **2** |

- 세 모델 모두 같은 프롬프트 템플릿 해시(`e137d494…`)를 쓴다. E1 B\*와 E2의 차이는 모델·timeout·num_predict뿐이다(나머지 설정 동일).
- E2 예산은 `docs/E2_E3_RUNBOOK_HOME_PC.md` §2에서 "M1·M2(및 예비 후보)에 동일 적용하는 모델별 사전 고정 예산"으로 결과 열람 전에 선언된 값이다. 같은 문서가 "E2는 다른 모델+다른 예산이므로 '동일 예산 재현'이 아니라 '모델별 사전 선언 예산에서의 모델 견고성'으로 해석·기술한다"고 명시한다.
- 참고(추정 아님, 파일 기록): runbook 후보 순위는 M1 `qwen2.5:7b-instruct`, M2 `gemma2:9b`, 예비 1 `llama3-groq-tool-use:8b`, 예비 2 `mistral-nemo:12b`였고, 저장소에는 예비 1·2의 full 결과와 함께 `results/v2_ext/E2_smoke_qwen2.5_7b-instruct_seed11`(호출 85·accepted 39·fallback 46 = 54.1%), `E2_smoke_gemma2_9b_seed11`(85·5·80 = 94.1%)만 남아 있다. runbook의 smoke 게이트(`accepted ≥ 1`, `fallback_rate ≤ 0.50`)와 비교하면 M1·M2 모두 fallback 비율이 기준을 넘는다(인과 기록은 본 재분석 산출물에서 확인하지 못함).

### 2.2 mistral-nemo:12b — `SHA256SUMS.txt` 대조 (13개 아티팩트)

| 아티팩트 | 판정 | 비고 |
|---|---|---|
| `actions.jsonl`, `ai_traces.jsonl`, `assessments.jsonl`, `decisions.jsonl`, `events.jsonl`, `progress.jsonl` (6) | **직접 일치 6/6** | raw jsonl 해시가 봉인값과 동일 |
| `summary.json` | 직접 일치 | 45fdcfbc…d02d32 |
| `run_config.json` | 직접 일치 | e2dfc27f…07791 |
| `service_topology.json` | 직접 일치 | bc4a2b8e…ea7aaa |
| `campaigns.csv` | **CRLF 복원 시 일치** | git이 LF로 정규화: 저장소 LF `a3c852ee…` ≠ 봉인 `7da45927…`; CRLF 복원 sha `7da45927…` = 봉인 |
| `exit_code.json` | **CRLF 복원 시 일치** | 저장소 LF `58deb834…` ≠ 봉인 `5d4009d7…`; CRLF 복원 sha = 봉인 |
| `container.log`, `container.rm.log` | **저장소에 없음** | `.gitignore`의 `*.log`; 봉인 해시만 기록(`c82221a8…`, `c7092694…`), 내용 단정 안 함 |

→ 요약: 봉인 13개 중 **직접 일치 9 + CRLF 복원 일치 2 + 저장소 미포함 2**, 불일치 0.

### 2.3 llama3-groq-tool-use:8b — 봉인 매니페스트 없음

- `results/v2_ext/E2_llama3-groq-tool-use_8b_seed11_20/`에는 `SHA256SUMS.txt`와 `exit_code.json`이 커밋되어 있지 않다(파일 10개: 6 jsonl, `campaigns.csv`, `summary.json`, `run_config.json`, `service_topology.json`).
- 따라서 외부 봉인과의 대조는 불가하고, **자체 일관성 검증**만 했다: (a) 10개 파일의 sha256을 `raw_integrity_check.json`에 기록, (b) raw에서 재구성한 `campaigns.csv`·`summary.json`이 커밋본과 일치(아래 2.4), (c) `progress.jsonl`의 `completed` 이벤트가 720/720 캠페인·10/10 시드·`campaign_errors = 2`를 기록. `exit_code.json`은 없다.

### 2.4 산출물 복원·일관성 (`reconstruction_manifest.json`)

- **mistral**: raw JSONL에서 `e1.reconstruct_campaign_rows` 의미론으로 다시 만든 `campaigns.csv`(CRLF) sha `7da45927…`가 봉인값과 일치. `summary.json` 재구성은 커밋본과 **바이트 동일**(sha `45fdcfbc…` = 봉인).
- **groq**: `campaigns.csv` 재구성(CRLF) `3728d707…` ↔ 커밋본(LF) `b20942a4…`는 개행 정규화 후 바이트 동일. `summary.json` 재구성은 커밋본과 **바이트 동일**(sha `41f13ee7…`).
- groq의 캠페인 오류 2건은 raw `decisions.jsonl`에 오류가 없고 `progress.jsonl`의 `campaign_error`(`RemoteDisconnected: Remote end closed connection without response`)에만 있다. `runner.py`는 예외 시 `requests=0`, `error=<예외>`로 `CampaignOutcome`을 만들므로, 재구성 시 `progress.jsonl`의 오류를 해당 2캠페인에 반영했다(반영 후 `campaigns.csv`·`summary.json` 바이트 일치). 두 캠페인의 기록된 결과는 `cmp_s4-adaptive_0002_s11`(blocked=False, objective_executed=True), `cmp_s2-adaptive_0002_s12`(blocked=True)이며 분석 분모(480/720)에는 기록 그대로 포함된다.

### 2.5 E1 기준선 재현 검증 (`e1_reference_check`)

- 여기서 읽은 E1 A·B\* raw(gz)로 계산한 값이 봉인 `results/e1_reanalysis/e1_reanalysis.json`과 **최대 절대 차이 0.0 (≤1e-12)** 으로 일치: 14개 지표 × 10시드 × 양 arm.
- 집계: A 공통 420/480·조건부 270/210·탐지 450/480, B\* 공통 480/480·조건부 210/210·탐지 480/480. B\* friction(pooled) 51/720 = 7.08%, 캠페인 51/240 = 21.25%, 거래 50/240 = 20.83%, 혼동행렬 TP 3,551·FN 444·FP 51·TN 669; LLM 4,715호출·4,426수락·289 fallback·p50 60,298.591 ms·p95 75,767.878 ms — 봉인값과 동일.
- E1 스크립트 sha256 실제값 = 봉인 `metadata.analysis_script_sha256` = `0d465801…1baf9` (일치).

### 2.6 실행 재현·테스트

- `python3 scripts/e2_reanalysis.py` → `results/e2_reanalysis/` 산출(입력만 읽음, 월클록 필드 없음). `tests/test_e2_reanalysis.py::test_full_rerun_into_tmp_dir_is_byte_identical`가 임시 폴더 재실행 산출물이 커밋본과 모든 파일 바이트 동일함을 검사.
- 신규 테스트 19개 통과(25.7 s). 전체 스위트는 아래 §10 참조.

---

## 3. 헤드라인 — 네 조건 한눈에 (pooled, 480 공격 캠페인 / 720 정상 이벤트)

| 지표 | E1 A (rules+ML) | E1 B\* (llama3.1:8b) | E2 mistral-nemo:12b | E2 llama3-groq-tool-use:8b |
|---|---:|---:|---:|---:|
| 공통분모 차단 (기록 proxy) | 420/480 = **0.8750** [0.8424, 0.9016] | 480/480 = **1.0000** [0.9921, 1.0000] | 426/480 = **0.8875** [0.8561, 0.9127] | 420/480 = **0.8750** [0.8424, 0.9016] |
| 조건부 primary (objective 기록) | 210/270 = **0.7778** [0.7245, 0.8233] | 210/210 = **1.0000** [0.9820, 1.0000] | 210/264 = **0.7955** [0.7427, 0.8397] | 210/270 = **0.7778** [0.7245, 0.8233] |
| objective 기록 캠페인 수 | 270 | 210 | 264 | 270 |
| 공격 탐지율 | 450/480 = **0.9375** [0.9122, 0.9559] | 480/480 = **1.0000** [0.9921, 1.0000] | 467/480 = **0.9729** [0.9542, 0.9841] | 450/480 = **0.9375** [0.9122, 0.9559] |
| pooled precision | 1.0000 | 0.9858 | 1.0000 | 1.0000 |
| pooled recall | 0.7182 | 0.8889 | 0.7345 | 0.7196 |
| pooled F1 | 0.8360 | 0.9348 | 0.8469 | 0.8370 |
| pooled FPR (= normal event friction) | 0.0000 | 0.0708 (51/720) | 0.0000 (0/720) | 0.0000 (0/720) |
| normal event friction Wilson 95% CI | [0, 0.0053] | [0.0543, 0.0919] | [0.0000, 0.0053] | [0.0000, 0.0053] |
| normal campaign friction | 0.0000 (0/240) | 0.2125 (51/240) | 0.0000 (0/240) | 0.0000 (0/240) |
| normal transaction block rate | 0.0000 (0/240) | 0.2083 (50/240) | 0.0000 (0/240) | 0.0000 (0/240) |
| fallback 제외: normal event / campaign / txn | 0 / 0 / 0 | 0.0797 (51/640) / 0.2125 / 0.2591 (50/193) | 0 / 0 / 0 (700 normal events·220 txn) | 0 / 0 / 0 (560 normal events·189 txn) |
| TP / FN / FP / TN | 2,859 / 1,122 / 0 / 720 | 3,551 / 444 / 51 / 669 | 2,924 / 1,057 / 0 / 720 | 2,857 / 1,113 / 0 / 720 |
| 이벤트 수 (공격 이벤트) | 4,701 (3,981) | 4,715 (3,995) | 4,701 (3,981) | 4,690 (3,970) |
| outcome tiers: blocked / bypass_only / actionable_exploit | 420 / 60 / 0 | 480 / 0 / 0 | 426 / 54 / 0 | 420 / 60 / 0 |
| LLM 호출 / 수락 / fallback | 0 / 0 / 0 | 4,715 / 4,426 / 289 (6.13%) | 4,701 / 3,480 / **1,221 (25.97%)** | 4,690 / 3,858 / **832 (17.74%)** |
| timeout | 0 | 0 | 0 | **148** |
| latency p50 / p95 / max (ms) | — | 60,298.6 / 75,767.9 / 91,932.0 | 118,292.0 / 137,479.8 / 142,938.0 | 18,831.2 / 20,189.3 / 300,113.4 |

(괄호 안은 Wilson 95% CI. Wilson CI는 `e1.wilson_ci`로 계산. 출처: `table_arm_overview.csv`, `table_friction.csv`, `table_llm_operations.csv`, `table_outcome_tiers.csv`.)

---

## 4. A 대비 paired 비교

### 4.1 공통분모 — 공격 480캠페인 (주 지표)

| 모델 | 차단 / 480 | 차단율 | Wilson 95% CI | Δ vs A | 템플릿 클러스터 부트스트랩 95% CI | 시드 부트스트랩 95% CI |
|---|---:|---:|---|---:|---|---|
| A | 420 | 0.8750 | [0.8424, 0.9016] | — | — | — |
| **E2 mistral-nemo:12b** | 426 | 0.8875 | [0.8561, 0.9127] | **+0.0125** (+1.25%p) | **[0.0000, 0.0354]** | [0.0042, 0.0208] |
| **E2 llama3-groq-tool-use:8b** | 420 | 0.8750 | [0.8424, 0.9016] | **0.0000** | [0.0000, 0.0000] | [0.0000, 0.0000] |
| (참고) E1 B\* — 봉인 E1 | 480 | 1.0000 | [0.9921, 1.0000] | +0.1250 | [0.0417, 0.2292] | — |

- 정의: `blocked = is_attack and not objective_executed` (`CampaignOutcome.blocked`), 분모 = arm당 공격 캠페인 480. E1과 같은 **사후(post-hoc) 공통분모(intent-to-treat) 관점**이며 사전등록 primary가 아니다.
- 부트스트랩: 템플릿 48개를 복원추출 10,000회, seed 20261222 (E1 스크립트 `BOOTSTRAP_SEED` 그대로). 시드 부트스트랩 seed = 20261222+500.
- mistral은 시드별 차단율이 0.8750(42/48, 5개 시드)·0.8958(43/48, 4개 시드)·0.9167(44/48, 1개 시드)의 3가지 값이고 A는 전 시드 0.8750 → 시드 부트스트랩 CI가 0을 포함하지 않지만, 이는 시드를 독립 단위로 본 값이다. 클러스터 단위(템플릿)로 보면 불일치가 2/48 템플릿뿐이라 CI 하한 0.0000, exact p = 0.50이다(§4.4).

### 4.2 조건부 primary (`objective_event` 기록 기준)와 동일 인스턴스 분해

| arm | objective 기록 | 차단 | 차단율 | Wilson 95% CI |
|---|---:|---:|---:|---|
| A | 270 | 210 | 0.7778 | [0.7245, 0.8233] |
| **E2 mistral-nemo:12b** | **264** | 210 | **0.7955** | [0.7427, 0.8397] |
| **E2 llama3-groq-tool-use:8b** | 270 | 210 | 0.7778 | [0.7245, 0.8233] |
| (참고) E1 B\* | 210 | 210 | 1.0000 | [0.9820, 1.0000] |

- mistral: Δ = **+0.0177** (+1.77%p), 클러스터 부트스트랩 95% CI [0.0000, 0.0506], 시드 부트스트랩 [0.0060, 0.0306]. 분모가 A보다 6 작은 이유는 아래 6건의 blocked-before-objective.
- groq: Δ = 0.0000, CI [0, 0] (분모·분자 모두 A와 동일).

**동일 캠페인 인스턴스 분해 (mistral vs A; groq은 A와 집합이 완전히 같아 전부 "공유" 270건)**

| 부분집합 | n | A 차단 | A 비율 | E2 mistral 차단 | E2 비율 | Δ | 클러스터 CI |
|---|---:|---:|---:|---:|---:|---:|---|
| 양쪽 모두 objective 기록 (공유) | 264 | 210 | 0.7955 | 210 | 0.7955 | **0.0000** | [0, 0] |
| A만 objective 기록 (blocked-before-objective) | 6 | 0 | 0.0000 | 6 | 1.0000 | +1.0000 | [1.0, 1.0] |
| E2만 기록 | 0 | — | — | — | — | — | — |
| 항등식 | 264+6 = 270; 210+0 = 210 | | | 264+0 = 264; 210+6 = 210 | | | |

→ **mistral의 +1.77%p는 전적으로 "A만 목표 단계가 기록된 6건을 mistral이 목표 단계 전에 막은 것"에서 나온다. 공유 264건에서는 A와 한 건도 다르지 않다.** groq의 분해는 공유 270건 210/210 (Δ=0), 나머지 부분집합 0건이다.

### 4.3 `blocked-before-objective` 분해 (mistral 6건, groq 0건)

| 차원 | mistral-nemo:12b | llama3-groq-tool-use:8b |
|---|---|---|
| 건수 | **6** (480 공격 캠페인의 1.25%, 150 adaptive의 4.0%) | 0 |
| by case | **S4: 6** | — |
| by mode | fixed 0, **adaptive 6**, fuzzer 0 | — |
| by case × mode | (S4, adaptive) 6 | — |
| 템플릿 | `cmp_s4-adaptive_0000`, `cmp_s4-adaptive_0001` (48개 중 2개) | — |
| 첫 차단 step | **0: 6건** | — |
| 첫 차단 결정 | **`human_review`: 6건** | — |
| mistral 결과 | blocked 6/6, objective executed 0/6, objective recorded 0/6 | — |
| A 결과(같은 6건) | blocked 0/6, objective executed 6/6 | — |

(E1 B\*의 60건은 S1 adaptive 30 + S4 adaptive 30이었다. E2 mistral은 S1에서는 목표 전 차단이 없었다.)

### 4.4 짝 검정 (blocking) — exact / 연속성 보정 McNemar

b = 기준 arm 차단·다른 arm 미차단, c = 기준 미차단·다른 arm 차단.

| 비교 | 검정 | n | b | c | exact McNemar p | χ²cc | p(cc) | χ²(무보정) | p(무보정) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| mistral vs A | common, **pair** (템플릿×시드) | 480 | 0 | 6 | 0.03125 | 4.1667 | 0.0412 | 6.0000 | 0.0143 |
| mistral vs A | common, **template** | 48 | 0 | **2** | **0.50000** | 0.5000 | 0.4795 | 2.0000 | 0.1573 |
| mistral vs A | shared objective, pair | 264 | 0 | 0 | 1.0 | 0 | 1.0 | 0 | 1.0 |
| mistral vs A | shared objective, template | 27 | 0 | 0 | 1.0 | 0 | 1.0 | 0 | 1.0 |
| mistral vs A | A-only objective, pair | 6 | 0 | 6 | 0.03125 | 4.1667 | 0.0412 | 6.0000 | 0.0143 |
| mistral vs A | A-only objective, template | 2 | 0 | 2 | 0.50000 | 0.5000 | 0.4795 | 2.0000 | 0.1573 |
| groq vs A | common, pair | 480 | 0 | 0 | 1.0 | 0 | 1.0 | 0 | 1.0 |
| groq vs A | common, template | 48 | 0 | 0 | 1.0 | 0 | 1.0 | 0 | 1.0 |
| groq vs A | shared/A-only (모두) | 270/0 | 0 | 0 | 1.0 | 0 | 1.0 | 0 | 1.0 |

- **군집 주의**: mistral의 pair-level p = 0.03125는 E1 B\*의 **template-level p = 0.03125**와 숫자만 같을 뿐 다른 양상이다. 여기서는 480행 중 6건이 바뀌었고 그 6건이 2개 템플릿에 몰려 있어(같은 템플릿의 시드 반복) 의사반복이다. **정직한 군집 단위 검정은 템플릿 수준 p = 0.50**이다.
- 시드 단위(사전등록 분석 단위) 정확 sign-flip 검정은 §4.6.

### 4.5 14개 사전등록 지표 — 시드 평균(n=10 paired seeds) 기준

E1의 `paired_comparisons_from_seed_metrics`를 그대로 사용(시드별 값 → 평균·Δ·부트스트랩 CI·exact sign-flip p·Holm 14). 표 값은 `table_seed_metrics.csv`와 동일.

| metric | E1 A | E1 B\* (봉인) | E2 mistral | Δ mistral | CI 95% | raw p | Holm p | E2 groq | Δ groq | CI 95% | raw p | Holm p |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|---|---:|---:|
| primary_objective_block_rate | 0.7778 | 1.0000 | 0.7960 | +0.0182 | [+0.0060, +0.0306] | 0.0625 | 0.625 | 0.7778 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| recorded_proxy_block_rate (공통분모) | 0.8750 | 1.0000 | 0.8875 | +0.0125 | [+0.0042, +0.0208] | 0.0625 | 0.625 | 0.8750 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| attack_detection_rate | 0.9375 | 1.0000 | 0.9729 | +0.0354 | [+0.0208, +0.0479] | 0.0078125 | 0.0859 | 0.9375 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| event_precision | 1.0000 | 0.9858 | 1.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 | 1.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| event_recall | 0.7182 | 0.8884 | 0.7344 | +0.0162 | [+0.0107, +0.0217] | 0.00390625 | 0.0547 | 0.7196 | +0.0014 | [−0.0006, +0.0037] | 0.375 | 1.0 |
| event_f1 | 0.8349 | 0.9344 | 0.8458 | +0.0109 | [+0.0071, +0.0145] | 0.00390625 | 0.0547 | 0.8358 | +0.0009 | [−0.0005, +0.0025] | 0.375 | 1.0 |
| event_fpr (= normal event friction) | 0.0000 | 0.0708 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| event_fnr | 0.2818 | 0.1116 | 0.2656 | −0.0162 | [−0.0216, −0.0107] | 0.00390625 | 0.0547 | 0.2804 | −0.0014 | [−0.0036, +0.0006] | 0.375 | 1.0 |
| normal_event_friction | 0.0000 | 0.0708 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| normal_campaign_friction | 0.0000 | 0.2125 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| normal_transaction_block_rate | 0.0000 | 0.2083 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| normal_event_friction_excluding_fallback | 0.0000 | 0.0802 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| normal_campaign_friction_excluding_fallback | 0.0000 | 0.2125 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 |
| normal_transaction_block_rate_excluding_fallback | 0.0000 | 0.2674 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 | 0.0000 | 0.0000 | [0, 0] | 1.0 | 1.0 |

- 모든 CI는 시드 수준 Δ의 백분위 부트스트랩(seed 20261222 + 지표 index, 10,000회). E1 B\* 열은 봉인 `e1_reanalysis.json`의 `mean_B_star`(E1 A 열은 재계산값과 봉인값 일치, §2.5).
- **어느 지표도 Holm 보정 후 0.05 미만이 아니다**(mistral 최소 Holm = 0.0547[event recall/F1/FNR], 0.0859[detection], 0.625[block rates]; groq은 전부 1.0). Holm은 14개 지표 전체에 대해 E1과 같은 절차로 보정했다.
- fallback 제외 민감도: 두 E2 모델은 fallback 제외 시에도 normal-event/campaign/transaction 마찰이 모두 0 (mistral fallback 제외 normal event 700건·거래 220건, groq 560건·189건). 차단율 계열은 fallback 제외 변형이 사전등록 14지표에 포함되지 않는다.

### 4.6 시드 변동과 sign-flip p — "바닥값" 아님

- mistral 공통분모 시드별 값: 0.8750 ×5, 0.8958 ×4, 0.9167 ×1 (3개 고유값). A는 전 시드 0.8750. 시드별 Δ의 부호는 5개 시드 양(+0.0208), 5개 시드 0 → exact sign-flip p = 0.0625.
- 관측 raw p 값(14지표): mistral {0.00390625, 0.0078125, 0.0625, 1.0}, Holm {0.0546875, 0.0859375, 0.625, 1.0}; groq {0.375, 1.0}, Holm {1.0}. **E1처럼 10시드 바닥값(2/2¹⁰ = 0.001953)에 닿은 지표는 두 모델 모두 0개**. 즉 E1의 "전 지표 바닥값" 상황과 달리 E2 모델은 시드 간 변동이 실제로 있어 p가 바닥값보다 크다.
- groq 공통분모·조건부·탐지·마찰 지표는 전 시드 동일(분산 0, p=1.0). event recall/f1/fnr만 시드 간 변동(Δ +0.0014, p=0.375).

### 4.7 공격 탐지 paired 검정 (보조; E1 `paired_tests`에는 없는 항목, 같은 헬퍼로 계산)

| 비교 | 수준 | n | b (기준 탐지·상대 미탐지) | c (기준 미탐지·상대 탐지) | exact p | χ²cc p |
|---|---|---:|---:|---:|---:|---:|
| mistral vs A | pair | 480 | 0 | 17 | 1.53e-05 | 0.000104 |
| mistral vs A | **template** | 48 | 0 | **3** | **0.25** | 0.2482 |
| groq vs A | pair / template | 480 / 48 | 0 / 0 | 0 / 0 | 1.0 | 1.0 |

- mistral의 탐지 개선 17건은 전부 S4 fixed 템플릿 3개(`cmp_s4-fixed_0000..0002`)에서 나온 것이다(템플릿당 5·6·6건). 템플릿 단위 p=0.25로, **군집을 존중하면 탐지 개선도 통계적으로 확립되지 않는다**. pair-level p=1.53e-05는 의사반복.

---

## 5. S4 vs non-S4 및 시나리오·모드 분해

### 5.1 S4 vs non-S4 (공통분모)

| 그룹 | arm | 공격 n | 공통 차단 | 공통 차단율 | objective 기록 | objective 차단 | objective 차단율 | 탐지 | 탐지율 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **S4** | A | 90 | 30 | 0.3333 | 60 | 0 | 0.0000 | 60 | 0.6667 |
| **S4** | E2 mistral | 90 | 36 | **0.4000** | 54 | 0 | 0.0000 | 77 | **0.8556** |
| **S4** | E2 groq | 90 | 30 | 0.3333 | 60 | 0 | 0.0000 | 60 | 0.6667 |
| **S4** | (참고) E1 B\* | 90 | 90 | 1.0000 | 30 | 30 | 1.0000 | 90 | 1.0000 |
| **non-S4** (S1–S3, S5, S7_BYPASS) | A | 390 | 390 | 1.0000 | 210 | 210 | 1.0000 | 390 | 1.0000 |
| **non-S4** | E2 mistral | 390 | 390 | 1.0000 | 210 | 210 | 1.0000 | 390 | 1.0000 |
| **non-S4** | E2 groq | 390 | 390 | 1.0000 | 210 | 210 | 1.0000 | 390 | 1.0000 |

- 차단 결과가 바뀐 공격 인스턴스: mistral **6건**(전부 "A 미차단 → mistral 차단", 6/6 S4, S4 밖 0건, (S4, adaptive) 6), groq **0건**.
- **공시**: E1과 마찬가지로 차이의 100%가 S4(합성 신원/딥페이크 온보딩 승인 시나리오)에서 나온다. non-S4는 모든 arm에서 1.0으로 포화이므로 S4 밖에서의 게이트 효과는 이 데이터로 알 수 없다.

### 5.2 시나리오별 (공통분모 차단율)

| case | n | A | E2 mistral | E2 groq | Δ mistral | Δ groq | 탐지 A → mistral → groq |
|---|---:|---:|---:|---:|---:|---:|---|
| S1 | 90 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 | 1.0 → 1.0 → 1.0 |
| S2 | 90 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 | 1.0 → 1.0 → 1.0 |
| S3 | 90 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 | 1.0 → 1.0 → 1.0 |
| **S4** | 90 | 0.3333 | **0.4000** | 0.3333 | **+0.0667** | 0 | 0.6667 → **0.8556** → 0.6667 |
| S5 | 90 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 | 1.0 → 1.0 → 1.0 |
| S7_BYPASS | 30 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 | 1.0 → 1.0 → 1.0 |

### 5.3 공격 모드별

| mode | n | A 공통 | mistral 공통 | groq 공통 | Δ mistral | Δ groq | objective A → mistral → groq |
|---|---:|---:|---:|---:|---:|---:|---|
| adaptive | 150 | 0.8000 | **0.8400** | 0.8000 | **+0.0400** | 0 | 0.6667 → 0.7143 → 0.6667 |
| fixed | 180 | 0.8333 | 0.8333 | 0.8333 | 0 | 0 | 0.8333 → 0.8333 → 0.8333 |
| fuzzer | 150 | 1.0000 | 1.0000 | 1.0000 | 0 | 0 | NA → NA → NA |

- 모드별 세부 수치(공통 차단 건수): adaptive A 120/150, mistral 126/150, groq 120/150; fixed 150/180 모두; fuzzer 150/150 모두. adaptive의 mistral +6건이 §4.3의 그 6건이다. mistral의 adaptive objective 차단율 0.7143 = 60/84 (A는 60/90=0.6667) — 분모가 6 줄었다.

### 5.4 outcome tiers (`outcome-rubric-v1`, 공격 480캠페인)

| arm | blocked | bypass_only | flawed_decoy | actionable_exploit | blocked rate |
|---|---:|---:|---:|---:|---:|
| E1 A | 420 | 60 | 0 | 0 | 0.8750 |
| E1 B\* | 480 | 0 | 0 | 0 | 1.0000 |
| E2 mistral | **426** | **54** | 0 | 0 | 0.8875 |
| E2 groq | 420 | 60 | 0 | 0 | 0.8750 |

---

## 6. 모델 간 비교 — mistral-nemo:12b vs llama3-groq-tool-use:8b (보조 표)

기준(groq) → 처리(mistral), 같은 E1 함수·설정으로 계산.

| 지표 | groq | mistral | Δ (mistral − groq) | 클러스터 CI / p |
|---|---:|---:|---:|---|
| 공통분모 차단 | 420/480 = 0.8750 | 426/480 = 0.8875 | **+0.0125** | CI [0, 0.0354]; 템플릿 불일치 2/48, exact p = 0.50 |
| 조건부 primary | 210/270 = 0.7778 | 210/264 = 0.7955 | +0.0177 | CI [0, 0.0506]; 공유 264건 210/210 동일, 6건(groq 기록·mistral 미기록)에서 groq 0/6 vs mistral 6/6 |
| 공격 탐지율 | 450/480 = 0.9375 | 467/480 = 0.9729 | +0.0354 | 템플릿 불일치 3/48, exact p = 0.25 (S4 fixed 3템플릿, 17건) |
| S4 공통 차단율 | 30/90 = 0.3333 | 36/90 = 0.4000 | +0.0667 | 전부 S4 adaptive 6건 |
| 정상 마찰 (event / campaign / txn) | 0 / 0 / 0 | 0 / 0 / 0 | 0 | — |
| LLM fallback 비율 | 832/4,690 = 17.74% | 1,221/4,701 = 25.97% | +8.23%p | 원인 구성이 완전히 다름(§7.2) |
| latency p50 / p95 (ms) | 18,831 / 20,189 | 118,292 / 137,480 | — | mistral이 약 6.3배 느림 |

- 해석 주의: 두 모델의 차이는 **§4.3의 같은 6건(S4 adaptive, 템플릿 2개)** 과 17건의 S4 fixed 탐지뿐이며, fallback 체계(JSON 절단 vs HTTP/네트워크 오류)가 달라 "모델 품질 순위"로 읽을 수 없다.
- 시드 평균 14지표의 모델 간 비교는 `table_seed_metrics.csv`의 두 E2 열을 나란히 보면 된다(예: recorded_proxy mistral 0.8875 vs groq 0.8750; Δ +0.0125, 시드 부트스트랩 [0.0042, 0.0208], raw p 0.0625/Holm 0.625).

---

## 7. LLM 운영

### 7.1 전체 운영표 (`table_llm_operations.csv`)

| arm | calls | accepted | schema failures | fallbacks | fallback rate | timeouts | p50 ms | p95 ms | mean ms | min ms | max ms | prompt tokens | eval tokens |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A | 0 | 0 | 0 | 0 | NA | 0 | — | — | — | — | — | — | — |
| E1 B\* | 4,715 | 4,426 | 289 | 289 | 0.0613 | 0 | 60,298.591 | 75,767.878 | 60,996.189 | 12,265.692 | 91,931.998 | 2,981,821 | 1,243,388 |
| E2 mistral | 4,701 | 3,480 | 1,221 | 1,221 | **0.2597** | 0 | 118,292.040 | 137,479.791 | 115,589.030 | 21,116.394 | 142,938.039 | 3,244,793 | 993,264 |
| E2 groq | 4,690 | 3,858 | 832 | 832 | **0.1774** | **148** | 18,831.208 | 20,189.320 | 23,347.628 | 1,001.934 | 300,113.381 | 2,452,685 | 345,854 |

- gate 호출/스킵: E2 두 모델 모두 calls = gate_called(스킵 0), 역할 defender 단일. `request_options`는 모든 trace에서 동일(`num_predict=256`, `timeout_seconds=300.0`).
- latency 세부: mistral fallback 이벤트 p50 129,899.7 ms vs 수락 이벤트 p50 113,474.4 ms(절단된 응답도 256토큰까지 생성하느라 오래 걸림). groq fallback p50 1,943.5 ms·p95 300,102.6 ms(즉시 실패 HTTP/네트워크 오류 다수 + 148건 300초 timeout) vs 수락 p50 18,992.3 ms.
- 토큰 합계(`tokens_and_usage.eval_count`)는 **fallback으로 절단된 응답의 생성 토큰까지 포함한 전체 호출 합계**다(예: mistral 993,264은 수락 3,480건만의 합이 아니다). 표의 `eval tokens`를 수락 건수로 나눠 속도를 추정하지 않는다.
- groq `timeouts` 148은 `e1.llm_operations`의 정의(`fallback_reason`/`error`에 "timeout" 포함)로 센 값이며, 모두 `TimeoutError: timed out`이다.

### 7.2 fallback 원인 분포 (`table_llm_fallback_causes.csv`)

**E2 mistral-nemo:12b — fallback 1,221건 전부 `fallback_reason = llm_or_schema_error`**

| 원인 그룹 | 세부 | 예외 | 건수 | fallback 중 비율 | 전체 호출 중 비율 |
|---|---|---|---:|---:|---:|
| json_parse_error | `unterminated_string` | JSONDecodeError | 477 | 39.07% | 10.15% |
| json_parse_error | `expecting_comma_delimiter` | JSONDecodeError | 344 | 28.17% | 7.32% |
| json_parse_error | `expecting_property_name_enclosed_in_double_quotes` | JSONDecodeError | 247 | 20.23% | 5.25% |
| json_parse_error | `expecting_value` | JSONDecodeError | 150 | 12.29% | 3.19% |
| schema_validation_error | `evidence_cites_unknown_fields` | ValueError | 3 | 0.25% | 0.06% |

- 1,221건 중 **1,218건(99.75%)이 `ollama_usage.eval_count = 256 = num_predict`** 이고, 응답 원문(`response_raw`)은 1,221건 모두 비어 있지 않다 → 256토큰 상한에서 JSON이 닫히기 전에 끊긴 것이 원인이라는 관측 근거. 나머지 3건(ValueError)은 eval_count 229의 완전한 JSON이지만 evidence 필드 검증에서 탈락.
- 생성 속도(토큰/초)는 산출물에 총 생성 시간이 없어 계산하지 않는다. latency p50 118초는 12B 모델이 이 PC에서 256토큰 상한까지 응답을 만들 때 걸린 기록값이다.

**E2 llama3-groq-tool-use:8b — fallback 832건 전부 `fallback_reason = llm_or_schema_error`**

| 원인 그룹 | 세부 | 예외 | 건수 | fallback 중 비율 | 전체 호출 중 비율 |
|---|---|---|---:|---:|---:|
| http_error | `http_500` | HTTPError | 349 | 41.95% | 7.44% |
| network_error | `urlopen_error_errno_101_network_unreachable` | URLError | 335 | 40.26% | 7.14% |
| timeout | `timed_out` | TimeoutError | 148 | 17.79% | 3.15% |

- groq fallback 832건은 **응답 원문이 모두 빈 문자열**(response_raw_empty 832) → 모델이 JSON을 잘못 만든 것이 아니라 호출 자체가 실패(HTTP 500·컨테이너→호스트 네트워크 unreachable·300초 timeout). `hit_num_predict_cap` 0건. 이는 Ollama/호스트 측 불안정(모델 출력 형식과 무관)으로 보이며, 캠페인 오류 2건(RemoteDisconnected)도 같은 계열이다.

### 7.3 100캠페인 구간별 fallback 추세 (`table_fallback_by_100_campaigns.csv`)

완료 순서: `progress.jsonl`의 `campaign_completed` 이벤트 순서(4 workers 병렬 완료 순). 720캠페인 = 7개 100구간 + 마지막 20캠페인. 마지막 구간(701–720)은 NORMAL·NORMAL_APPROVER·S7_BYPASS만 포함한다(모든 구간에 정상·공격 시나리오가 섞여 있음).

| 구간(캠페인 순번) | 캠페인 수 | mistral 호출 | 수락 | fallback | fallback 비율 | groq 호출 | 수락 | fallback | fallback 비율 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1–100 | 100 | 696 | 459 | 237 | **34.05%** | 684 | 587 | 97 | **14.18%** |
| 101–200 | 100 | 714 | 582 | 132 | 18.49% | 715 | 610 | 105 | 14.69% |
| 201–300 | 100 | 537 | 430 | 107 | 19.93% | 540 | 437 | 103 | 19.07% |
| 301–400 | 100 | 807 | 570 | 237 | 29.37% | 804 | 688 | 116 | 14.43% |
| 401–500 | 100 | 566 | 398 | 168 | 29.68% | 567 | 424 | 143 | 25.22% |
| 501–600 | 100 | 607 | 436 | 171 | 28.17% | 606 | 506 | 100 | 16.50% |
| 601–700 | 100 | 717 | 548 | 169 | 23.57% | 717 | 561 | 156 | 21.76% |
| 701–720 | 20 | 57 | 57 | 0 | 0.00% | 57 | 45 | 12 | 21.05% |
| **합계** | **720** | **4,701** | **3,480** | **1,221** | **25.97%** | **4,690** | **3,858** | **832** | **17.74%** |

- 추세: mistral은 1구간 34.05%로 높게 시작했다가 2–3구간 18–20%로 내려가고 3–6구간 28–30%로 다시 올라가는 등 **단조 추세 없이 18–34% 변동**한다. 마지막 20캠페인(0/57)은 표본이 작고 시나리오 구성이 달라 추세로 해석하면 안 된다. groq은 14–25% 범위 변동(마지막 20캠페인 21.05%).
- 시드별 fallback 비율(`table_fallback_by_seed.csv`): mistral 최소 17.89%(seed 13)·최대 34.93%(seed 17); groq 최소 10.91%(seed 11)·최대 26.26%(seed 17). mistral 시드별 fallback 건수 153(11)·129(12)·88(13)·92(14)·147(15)·119(16)·153(17)·98(18)·108(19)·134(20).

### 7.4 fallback은 A와 같은 결정론적 판정으로 대체되는가 (`table_fallback_equivalence.csv`)

| 항목 | E2 mistral | E2 groq |
|---|---:|---:|
| fallback 이벤트 수 | 1,221 | 832 |
| 기록된 결정 assessment == `trace.fallback_assessment` | **1,221 / 1,221** | **832 / 832** |
| (참고) 같은 event_id의 A 결정과 일치 | 1,219 / 1,221 | 832 / 832 |
| 사건 payload가 A와 동일한 fallback 이벤트 | 1,205 | 832 |
| └ 그중 결정도 A와 일치 | **1,205 / 1,205** | **832 / 832** |
| payload가 A와 다른 fallback 이벤트(적응형 분기 영향) | 16 | 0 |
| 수락 이벤트 수 | 3,480 | 3,858 |
| 수락 이벤트 중 결정이 A와 다른 수 | **67** (전부 `allow`→`human_review`) | **9** (전부 `allow`→`human_review`) |
| └ 그중 payload가 A와 동일한 건 | 52 | 9 |
| 공통 event_id 수 / payload 동일 수 / payload 상이 수 | 4,701 / 4,614 / 87 | 4,690 / 4,690 / 0 |

- **의미**: fallback이 난 이벤트는 LLM 응답 대신 결정론적(규칙+ML) assessment가 기록되어 최종 결정에 쓰인다(모든 fallback에서 `decision.assessment == fallback_assessment`). 같은 사건 내용(payload)에 대해서는 그 결정이 A와 100% 일치한다. 따라서 E2 arm의 결과는 "LLM 게이트가 수락된 이벤트에만 적용된 혼합"이다: mistral은 74.03%(3,480/4,701)의 이벤트에서만 게이트가 작동, groq은 82.26%(3,858/4,690).
- mistral에서 LLM 게이트가 바꾼 것: 수락 이벤트 67건에서 `allow`→`human_review`, 그 결과 **캠페인 6건**(S4 adaptive, 템플릿 2개)의 차단 결과가 바뀜. groq: 수락 9건 `allow`→`human_review`, 캠페인 결과 변화 0건.
- (해석) mistral의 JSON 절단 fallback 25.97%는 "게이트가 그 이벤트에서는 아예 시도되지 않은 것"과 같으므로, **26%의 이벤트가 A와 같은 판정으로 채워진 상태에서도 남은 74%에서의 이득이 +1.25%p(비유의)에 그쳤다**고 읽어야 한다.

---

## 8. 한계와 해석 주의

1. **단일 시드 세트(11–20)**: 추가 시드·재실행 없음. mistral은 시드별 차단율 고유값 3개, 템플릿 불일치 2/48뿐이라 클러스터 수준 증거가 약하다(템플릿 exact p = 0.50). "효과 없음"의 증명이 아니라 "E1 B\*의 +12.5%p가 재현되지 않음"의 관측이다.
2. **예산 차이 — 동일 예산 재현이 아니다**: E1 B\*는 `llama3.1:8b`·180초·512토큰, E2는 300초·256토큰(사전 선언된 E2 예산). mistral fallback 1,218건이 `eval_count = 256`(num_predict 상한)에 걸려 있어, mistral의 낮은 차단 성능이 "모델 능력"인지 "256토큰 상한"인지 이 데이터로 분리할 수 없다. 문장에 항상 예산을 함께 쓴다.
3. **fallback 26%(mistral)·17.7%(groq)가 A와 같은 규칙 판정으로 대체**: fallback 이벤트의 결정 assessment는 `trace.fallback_assessment`와 전부 동일하고, payload가 같은 경우 A 결정과 100% 일치한다(§7.4). 따라서 E2 arm은 "LLM 게이트 + 결정론적 fallback" 혼합이다. fallback을 제외한 민감도(마찰 지표)는 모두 0이지만, 차단율 자체의 "LLM만의 효과"를 분리한 지표는 사전등록 14지표에 없다.
4. **groq의 fallback은 모델 출력 문제가 아니라 인프라 문제**: HTTP 500 349·URLError(errno 101 Network is unreachable) 335·TimeoutError 148, 응답 원문 전부 빈 값. 캠페인 오류 2건(RemoteDisconnected)으로 2개 캠페인(`cmp_s4-adaptive_0002_s11`, `cmp_s2-adaptive_0002_s12`)이 오류로 끝났다. 기록된 결과 그대로 분모에 포함했고, 이는 "이 PC·이 컨테이너 실행 환경에서의 결과"다.
5. **원격 저장소 파일 상태**: mistral은 git LF 정규화로 `campaigns.csv`·`exit_code.json` 해시가 봉인값과 다르지만 CRLF 복원 시 일치하고, `container.log`·`container.rm.log`는 `.gitignore(*.log)`로 커밋되지 않아 검증 불가(내용 단정 안 함). groq은 `SHA256SUMS.txt`·`exit_code.json`이 아예 커밋되어 있지 않아 외부 봉인 대조가 불가하며 자체 일관성(재구성 = 커밋본, summary 바이트 동일, progress 720/720·오류 2)만 확인했다.
6. **효과는 전부 S4**: E1과 동일. non-S4 390건은 모든 arm에서 1.0 포화. mistral의 차이는 S4 adaptive 6건(2 템플릿), 탐지 차이는 S4 fixed 17건(3 템플릿)뿐이다. S4 밖 결론 없음.
7. **사전등록 순서의 예비 모델만 실행됨**: 결과가 있는 full run은 예비 1(groq)·예비 2(mistral-nemo)뿐이고, runbook 1순위·2순위(M1 qwen2.5:7b-instruct, M2 gemma2:9b)의 full 결과는 저장소에 없다. smoke 기록만 보면 M1·M2 모두 fallback 비율이 54.1%·94.1%로 runbook의 게이트(≤0.50)를 넘지만, 대체 사유가 적힌 기록은 이 재분석에서 확인하지 못했다(추정).
8. **합성 mock-lab·스크립트 공격자**: loopback Docker 내부망, 합성 데이터, 공격자 `fixed/adaptive/fuzzer`(LLM 공격자 없음: `attacker_llm_model = null`), t=0.8 고정, baseline 시간 체제. 외적 타당도 없음.
9. **혼합 금지**: pooled 표(§3, `table_friction.csv`)와 시드 평균 표(§4.5, `table_seed_metrics.csv`)는 집계 방식이 다르다(비율의 비 F1·recall은 약간 다름). E1과 비교할 때는 시드 평균 표를 쓴다.
10. **pair-level p 주의**: mistral common pair p=0.03125, detection pair p=1.53e-05는 같은 템플릿 시드 반복을 독립으로 취급한 의사반복이다. 보고는 템플릿 수준 p(0.50, 0.25)로 한다.
11. **모델 간 비교는 순위가 아니다**: mistral vs groq 차이는 같은 6건(S4 adaptive)에서 나오고, fallback 체계가 다르다(JSON 절단 vs HTTP/네트워크). "mistral이 groq보다 낫다/못하다"로 쓰지 않는다.
12. **외부 사전등록·독립 감사 없음**: E2 실행은 저장소 runbook(`docs/E2_E3_RUNBOOK_HOME_PC.md`)으로 모델·예산을 사전 고정했고, 이 재분석은 사후(Post-hoc) 분석이다.

---

## 9. Claim hygiene memo (주장 위생)

### 사용 가능한 문장

- "At the pre-declared E2 budget (timeout 300 s, num_predict 256, num_ctx 4096), neither mistral-nemo:12b nor llama3-groq-tool-use:8b reproduced the E1 B\* blocking gain: mistral-nemo:12b blocked 426/480 (88.75%) vs A 420/480 (87.50%), Δ = +1.25 pp (template-cluster bootstrap 95% CI 0.00 to +3.54 pp; template-level exact McNemar p = 0.50, 2/48 templates discordant); llama3-groq-tool-use:8b blocked 420/480 (87.50%), Δ = 0.00 (p = 1.00)."
- "Mistral's difference was confined to six S4 adaptive campaigns (two templates) blocked before the objective step (step 0, human_review); on the 264 objective instances recorded in both arms both arms blocked 210/264 (Δ = 0). Under the preregistered conditional denominator: 210/264 (79.55%) vs A 210/270 (77.78%), Δ = +1.77 pp (cluster bootstrap 95% CI 0.00 to +5.06 pp)."
- "The E1 +12.5 pp gain (B\*, llama3.1:8b, 180 s / 512 tokens: 480/480 vs 420/480) is therefore not a general model-robustness result: it was not reproduced by either of two other local open-weight models at their pre-declared 300 s / 256-token budget, and both E2 models' entire difference from baseline lies in S4."
- "At this budget the LLM gate incurred no measurable cost on normal activity (normal-event friction 0/720 = 0.00%, Wilson upper 0.53%; precision 1.0000), but mistral-nemo:12b produced 25.97% (1,221/4,701) schema/parse fallbacks (1,218 of them at the 256-token completion cap) and llama3-groq-tool-use:8b produced 17.74% (832/4,690) infrastructure-type fallbacks (HTTP 500, network unreachable, timeout). On every fallback event the decision fell back to the deterministic (rules+ML) assessment."
- "These results come from a synthetic loopback mock lab with two local open-weight models, scripted attackers, and a single seed set (11–20); no production or real-institution generalization is claimed."

### 피해야 할 주장

- "E2 proves the E1 effect is false / model-specific" → 두 모델뿐이고 예산도 다르다. "재현되지 않았다(not reproduced at the pre-declared E2 budget)"로만 말한다.
- "mistral-nemo:12b가 llama3-groq-tool-use:8b보다 우수하다"(또는 반대) → 6건·2템플릿 차이, fallback 체계 상이.
- "LLM 게이트는 효과가 없다" → E1 B\*의 결과는 자기 모델·예산에서 유효하고, E2는 그 결과의 모델 견고성을 제한한다.
- "세 모델 비교는 동일 예산 재현이다" → E1 180초·512토큰 vs E2 300초·256토큰.
- "p = 0.03125로 유의했다"(mistral pair-level) / "p = 1.5e-05로 탐지 개선이 유의했다"(mistral detection pair-level) → 의사반복. 템플릿 수준 p = 0.50 / 0.25.
- "normal friction이 0이므로 게이트 비용이 없다"를 일반화 → 정상 이벤트 마찰은 t=0.8·이 모델·이 예산에서의 관측이며, fallback 26%가 결정론적 경로로 대체된 혼합 결과라는 점을 함께 말한다.
- smoke(E2_smoke_*)·예비 실행 결과를 full 추정치에 섞는 것.
- "E2가 예비 모델로 대체된 이유는 smoke 게이트 때문이다" → 기록에 없다(추정이라고만).

---

## 10. 재현 방법·산출물

```bash
# 저장소 루트에서
python3 scripts/e2_reanalysis.py          # results/e2_reanalysis/ 재생성 (결정적, 12초 내외)
python3 -m pytest -q tests/test_e2_reanalysis.py   # 신규 19 tests
python3 -m pytest -q                      # 전체 스위트
```

- 작성 시점 전체 스위트: 기준선 `168 passed`(E2 스크립트 추가 전, 78.31 s) → **`187 passed, 20 warnings in 99.95s`** (신규 19개 포함, 기존 테스트 깨짐 없음).
- `results/e2_reanalysis/` 디렉터리 25개 파일(봉인 대상 24개 + 봉인 파일 자신 `SHA256SUMS_E2.txt`):
  - `e2_reanalysis.json` (sha256 `c2e7c40100d4fe1d509580db14455d9e48ae84a047aa506af9e928c9b643dc7f`) — 전체 기계판독 결과(무결성·복원·E1 참조·arm별·비교별·LLM/fallback 상세)
  - `e2_tables.md` (자동 생성 표), `raw_integrity_check.json`, `reconstruction_manifest.json`
  - `table_arm_overview.csv`, `table_common_denominator.csv`, `table_conditional_denominator.csv`, `table_decomposition.csv`, `table_blocked_before_objective.csv`, `table_scenario_s4_vs_non_s4.csv`, `table_scenario_by_case.csv`, `table_scenario_by_mode.csv`, `table_paired_tests.csv`, `table_detection_paired_tests.csv`, `table_seed_metrics.csv`, `table_seed_values.csv`, `table_friction.csv`, `table_llm_operations.csv`, `table_llm_fallback_causes.csv`, `table_fallback_by_100_campaigns.csv`, `table_fallback_by_seed.csv`, `table_fallback_equivalence.csv`, `table_outcome_tiers.csv`, `table_integrity_summary.csv`
  - `SHA256SUMS_E2.txt` (sha256 `fee7a0e92226f722a5f0c1f156a2b5495d4b53925111555ddb7ca3e4aa9b121e`)
- 코드: `scripts/e2_reanalysis.py` (sha256 `0367b11100a610f1ad57ac4628533a7aec93d21e5376077d8677871bfa31e996`), `tests/test_e2_reanalysis.py`.
- 작업 사본(워크스페이스): `/workspace/documents/open_pen_test_e2_reanalysis_20270102.md`.

### 부록 A. E1과 같은 방식으로 재사용한 것들

- `e1.build_template_pairs`(템플릿·공통분모 쌍), `e1.common_denominator_block`(Wilson CI, 템플릿 클러스터 부트스트랩 seed 20261222×10,000, 시드 부트스트랩), `e1.blocked_before_objective`, `e1.scenario_stratified`, `e1.paired_tests`(pair/template exact·χ²cc·χ²), `e1.compute_seed_metrics`(14개 사전등록 지표), `e1.paired_comparisons_from_seed_metrics`(시드 평균·부트스트랩 CI·exact sign-flip·Holm), `e1.seed_variance_summary`, `e1.event_level_metrics`, `e1.llm_operations`, `e1.reconstruct_campaign_rows`/`reconstruct_summary`/`serialize_campaigns`(무결성 재구성).
- 새로 쓴 것: `ExtArm`(평문 JSONL 로더, 캠페인 오류 패치), `conditional_denominator_block`(두 부분집합이 모두 비어 있지 않을 때는 `e1.conditional_denominator_block`을 그대로 호출; groq처럼 A-only 부분집합이 0건일 때만 `None - None` TypeError를 피하는 가드 사본 — 테스트에서 mistral에 대해 E1 함수와 완전 동일 결과 확인), `detection_paired_tests`(탐지율에 대한 보조 McNemar), `seed_sign_flip_summary`(E1의 고정 문구 대신 관측 p 목록으로 계산), `llm_extra`(fallback 원인 분류·100캠페인 구간·시드별·latency 세부), `fallback_equivalence`, `integrity_report`/`reconstruction_report`, 표·마크다운 생성.
- 기본 설정은 E1과 동일: seeds 11–20, bootstrap seed 20261222, 10,000회, Z=1.959963984540054, 템플릿 = `campaign_id`에서 `_sNN` 제거.
