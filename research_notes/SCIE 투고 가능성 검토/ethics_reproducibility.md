# SCIE 투고 가능성 검토: 윤리·재현성·사이버보안 연구 무결성

## 1. 출판윤리·사이버보안 이중용도 검토

### Takeaway
현재 프로젝트는 합성 이벤트, 로컬 실행, 사람 승인 전제의 권고만 사용하므로 기본적인 개인정보·실시스템 침해 위험은 낮다. 다만 논문에서는 이를 “실제 금융권 방어 성능”이나 공격 탐지 보장으로 확대 해석하지 말고, 합성 벤치마크의 방어적 방법론 검증으로 한정해야 한다.

### Cited Findings
- 프로젝트 지침은 합성 데이터와 명시적으로 승인된 샌드박스만 허용하고, 실제 금융시스템·공개 IP·제3자 서비스·비밀번호·토큰·실제 개인정보를 금지한다 — `AGENTS.md:9-19`.
- 구현된 Ollama 프롬프트는 합성 금융보안 경보만 분석하고 exploit 지침을 제공하지 않도록 요구하며, 로컬호스트 `127.0.0.1:11434`만 호출한다 — `src/finsec/detectors.py:177-207`.
- 생성형 보조는 탐지 결과를 변경하지 않고 `human_review` 또는 모니터링 권고를 내리며, 자동 영구차단을 수행하지 않는다 — `src/finsec/detectors.py:164-175, 231-245`; `AGENTS.md:21-28`.
- Docker Compose 네트워크는 `internal: true`로 설정되어 있다 — `docker-compose.yml:1-14`. 그러나 이것은 실행 구성의 격리 조치이지, 모든 호스트·Docker·Ollama 환경에서의 정보 유출을 독립적으로 입증하는 보안 보증은 아니다.
- 공격 표현은 계정탈취, 거래급증, 금액급증, 지역·기기 변경의 사전 정의 템플릿뿐이며 실제 공격·스캔은 제외된다 — `src/finsec/data.py:182-197`; `docs/threat-model.md:10-28`. 이는 방어 연구의 이중용도 노출을 줄이지만, 현실 공격 절차·공격 재현성·새로운 공격군을 평가하지 못한다.
- 실제 데이터가 아닌 합성 데이터만 사용한다고 README와 방법론에 명시되어 있다 — `README.md:1-5`; `docs/research-plan.md:16-22`.

### Inferences
- 논문 윤리 선언에는 (a) 인간 피험자·실제 고객 데이터·실제 금융기관 로그를 사용하지 않았음, (b) 외부 시스템에 대한 공격·스캔을 수행하지 않았음, (c) 고위험 대응은 인간 승인 대상임, (d) 공개 코드가 운영 차단이나 공격 자동화에 사용되지 않도록 범위를 제한했음을 명시하는 것이 적절하다.
- 공개 시 결과 CSV와 예측 로그를 배포해도 합성 ID뿐이면 개인정보 위험은 낮지만, 공개 패키지에 로컬 경로·실행 환경·모델 응답·로그가 섞이지 않았는지 최종 점검해야 한다. 현재 `.gitignore`는 데이터셋·예측로그를 무시하지만, 배포 아카이브에는 별도 포함/비포함 정책이 필요하다 — `.gitignore:1-15`; `README.md:97-99`.
- “금융권에 활용 가능”은 설계 동기 수준으로만 표현하고, 배포 적합성·규제 준수·사고 감소를 주장하려면 별도의 보안, 개인정보, 모델위험, 법무 및 운영 승인 증거가 필요하다 — `README.md:131-140`.

### Gaps
- 저자·기관의 이해상충, 자금지원, 데이터 라이선스, 윤리심의 면제 판단, 책임저자와 코드/데이터 관리자는 저장소에서 확인되지 않는다. 투고 양식에 별도 공개해야 한다.
- 위협모델은 실제 공격·스캔·자격증명 탈취·악성코드·자동 송금/삭제/영구차단을 제외하고, 시간분할·합성 ID·사람 승인·근거 표시·내부 네트워크를 통제로 둔다 — `docs/threat-model.md:10-40`. 다만 공격 시나리오 승인 근거, 공개 전 위협모델 재검토, Docker/호스트 경계의 검증 기록은 별도로 보강해야 한다.
- Docker 격리가 운영체제, 이미지 공급망, 로컬 Ollama 모델, 호스트 마운트까지 포함하는지 검증 기록이 없다. 이미지 digest, 패키지 provenance, 네트워크/파일시스템 검증을 보강해야 한다.

## 2. 연구 무결성·데이터셋 한계·재현성·보고 주장

### Takeaway
실험은 결정적 seed와 실행 산출물을 저장하는 기본 골격은 갖췄지만, 현재 결과는 하나의 단순 합성 분포와 하나의 seed에서 얻은 결과다. 특히 100% 재현율·정밀도 100%는 시나리오 특징이 너무 분리되어 나타난 벤치마크 내부 결과이지, 실제 금융사기 탐지의 성능 추정치가 아니다.

### Cited Findings
- 기본 실행은 250명, 사용자당 정상 80건, 이상 800건, seed 42이며 총 20,800건 중 테스트 4,159건·테스트 이상 159건이다 — `results/summary.json:2-21`; `docs/experiment-results.md:3-11`.
- 테스트에서 ML은 TP=159, TN=4000, FP=0, FN=0으로 precision/recall/F1 모두 1.0을 기록했고, 규칙·하이브리드 계열도 recall 1.0이었다 — `results/summary.json:23-102`.
- 데이터 생성기는 정상과 이상을 네 가지 명시적 시나리오로 만들며, 이상은 큰 금액·새 기기/국가·로그인 실패·거래/API 급증 등의 강한 신호를 가진다 — `src/finsec/data.py:73-132`.
- 학습/검증/테스트 시간 분할은 구현되어 있으나, `validation`은 생성 후 반환될 뿐 실험 루프에서 사용되지 않는다 — `src/finsec/data.py:200-220`; `src/finsec/experiment.py:106-150`. 현재 모델 임계값 0.5와 하이브리드 가중치 0.45/0.55는 고정값이다 — `src/finsec/detectors.py:81-98, 126-133`.
- 개인별 `typical_amount`와 `amount_std`를 데이터 생성 시 모든 이벤트에 대해 먼저 만들고, 미래 테스트 이벤트의 `amount_zscore` 계산에도 사용한다 — `src/finsec/data.py:24-33, 135-150, 165-200`. 이 값이 실제 운영에서 사전 등록된 프로필인지, 학습 시점에 이용 가능한 baseline인지 논문에서 명확히 정의하지 않으면 시간 분할의 누출 또는 낙관적 feature availability로 해석될 수 있다.
- 단일 seed, 단일 합성 생성 분포, 사전 정의 시나리오 중심이라는 한계는 문서에 스스로 기재되어 있다 — `docs/limitations.md:1-13`; `docs/experiment-results.md:28-33`.
- 패키지 버전과 Python/platform은 `config.json`에 저장되지만, 기록된 실행 명령은 Docker Compose 명령이 아니라 `/usr/local/lib/python3.12/site-packages/finsec/__main__.py --output results`로 남아 있다 — `results/config.json:21-30`; `docs/experiment-results.md:1-10`. README의 환경 확인(Python 3.13.3, Windows)과 이 결과의 Python 3.12.16/WSL2도 서로 다르다 — `README.md:22-33`; `results/config.json:21-28`.
- 재현성 문서는 명령과 seed를 제공하지만, 저장소의 고정 dependency와 Dockerfile digest, OS 이미지 digest, CPU/스레드 설정, 반복 실행/분산 요약은 제공하지 않는다 — `docs/reproducibility.md:1-31`; `pyproject.toml:5-19`.
- 시간은 테스트 배치 한 번의 벽시계 시간이며 호스트 부하 의존성을 문서도 인정한다 — `src/finsec/experiment.py:130-147`; `docs/experiment-results.md:22-26`. warm-up, 반복 횟수, 분산/신뢰구간, 동일 하드웨어 통제가 없다.
- 연구질문 3은 분석 보조가 분석 시간을 줄이는지 묻지만, 현재 측정값은 사람의 분석시간이 아니라 template 문자열 생성 또는 Ollama 호출의 CPU 벽시계 시간이다 — `docs/research-plan.md:10-15`; `src/finsec/detectors.py:231-245`; `src/finsec/metrics.py:35-41`.
- 분석 보조의 기본 template은 외부 LLM 일반화의 대표가 아니라고 명시되어 있다 — `docs/limitations.md:8-9`; Ollama 결과도 분석 텍스트만 바꾸며 탐지 예측에는 영향을 주지 않는다 — `docs/experiment-results.md:38-41`.
- 테스트는 결정성, 기초 confusion matrix, 산출물 존재를 확인하지만 데이터 검증, split 누출, 시나리오별 성능, drift/unseen-scenario/subgroup/failure-case 검증은 하지 않는다 — `tests/test_system.py:14-61`; 요구사항에는 이런 분석이 “가능하면” 포함되어야 한다 — `AGENTS.md:39-45`.

### Inferences
- 현재 논문의 가장 강한 방어 가능한 결론은 “이 합성 생성기와 고정 프로토콜에서, 분리도가 높은 네 시나리오를 ML이 완벽히 분류했고, AI 보조는 분류 성능을 바꾸지 않았다” 정도다. “ML이 규칙보다 우수하다”, “정확도가 100%다”, “분석시간을 줄인다”, “실제 금융사고를 줄인다”는 일반화 주장은 보류하거나 조건부로 써야 한다.
- 테스트 positive가 159건뿐이고 한 번의 realization이므로 점수는 point estimate이다. bootstrap 또는 반복 seed 기반 confidence interval, PR-AUC/ROC-AUC, prevalence와 confusion matrix를 함께 보고해야 한다.
- 검증 세트가 사용되지 않아 “validation으로 임계값을 정했다”는 서술은 금지해야 한다. 임계값/가중치/규칙을 validation에서 사전 고정하거나, 사전등록된 설정임을 명시하고 별도 sensitivity 분석을 해야 한다.
- `amount_zscore`의 profile baseline은 실험 설계상 사전 생성된 사용자 속성일 수 있지만, 테스트 시점 이후 정보를 사용한 것인지 판정할 문서가 없다. baseline을 train-period에서만 추정한 변형과 비교하고, feature availability 표를 추가하는 것이 안전하다.
- 데이터 분할은 이벤트 단위 시간순이지만 사용자·계좌가 train/validation/test에 반복된다. 이는 “미래 사용자 일반화”가 아니라 기존 사용자에 대한 시간적 탐지 평가다. 사용자 신규성 일반화가 필요하면 user-disjoint 또는 cold-start split을 추가 보고해야 한다.
- 정상/이상 비율과 시나리오 생성량은 현실 유병률을 재현한다는 근거가 없다. 따라서 precision, 정상거래 차단율, 운영 workload는 이 prevalence에 조건부이며, prevalence sensitivity 분석 없이는 운영 비용 결론을 낼 수 없다.
- run metadata의 결과 목록은 저장했지만 Git commit, 소스 해시, Docker image digest, command-line 전체 인자, dataset checksum, random-state 계층, 반복 횟수는 충분히 고정되지 않았다. 현재 결과의 “재현 가능” 표현은 “동일한 환경에서 seed를 고정한 재실행 가능성”으로 좁히는 편이 정확하다.

### Gaps
- `README.md`와 문서에는 결과가 실제 실행되었다고 되어 있으나, 이번 검토에서는 직접 재실행/독립 재현을 수행하지 않았다. 투고 전 CI 로그 또는 clean-environment 재실행 로그를 보존해야 한다.
- 모델별 threshold tuning 이력, feature selection 사전등록, random seed 반복 결과, confidence intervals, calibration/Brier score, PR-AUC, subgroup 정의 및 결과가 없다.
- 라벨 생성기가 정답을 거의 직접 암시하는 feature를 만드는 정도, 시나리오별 표본수, 정상 분포의 현실적 근거, 난이도 조정 버전, 라벨 오류·overlap·drift의 생성 규칙이 보고되지 않았다.
- `docs/threat-model.md`와 결과의 원시 CSV에 대한 checksum/공개 버전 관리/라이선스가 확인되지 않았다. 데이터 공개 계획은 “별도 저장소나 릴리스 아카이브” 수준이다 — `README.md:97-99`.

## 3. 투고 전 수정·검증 체크리스트

### Takeaway
현재 상태는 윤리적으로 저위험인 합성 방어 연구의 프로토타입으로는 정리되어 있으나, SCIE 투고용 주장과 재현성 패키지로는 보강이 필요하다. 아래의 “필수” 항목을 완료하기 전에는 실제 금융권 성능·운영 효과·AI 분석시간 단축을 결론으로 쓰지 않는 것이 안전하다.

### Cited Findings
- [ ] **범위/윤리 선언:** 합성 데이터만 사용, 실제 시스템 접촉 없음, 연구 목적·승인 범위, 이해상충·자금·저자 기여·데이터/코드 라이선스·윤리심의 면제 근거를 논문에 명시한다 — 현재 프로젝트의 안전 경계는 `AGENTS.md:9-19`.
- [ ] **주장 완화:** 초록·제목·결론의 “금융권 성능”, “100% 정확도”, “사고 감소”, “분석시간 단축”을 합성 벤치마크의 조건부 관찰로 바꾼다. 예: “본 설정에서 ML이 완벽 분류를 보였으나 실제 환경 일반화를 입증하지 않는다.” — 근거 `docs/limitations.md:1-13`; `docs/experiment-results.md:28-33`.
- [ ] **검증 사용 명시:** validation set을 실제 threshold/가중치 선택에 사용하거나, 사용하지 않았다면 사전 고정 설정이라고 명시한다. test set으로 선택한 흔적이 없음을 표와 코드로 설명한다 — `src/finsec/experiment.py:130-147`.
- [ ] **누출/가용성 감사:** 모든 feature별 생성시점·운영 가용시점 표를 만들고, `typical_amount`/`amount_std`를 train-period baseline으로만 산출한 대조실험을 추가한다 — `src/finsec/data.py:135-150`.
- [ ] **난이도·외부타당도:** feature overlap, noisy labels, unseen attack scenario, temporal drift, benign behavior change, class prevalence 변화, user-disjoint/cold-start split을 추가하고 사전에 정한 primary endpoint를 유지한다 — 현재 후속 필요 사항 `docs/experiment-results.md:30-33`.
- [ ] **불확실성:** 최소 10개 이상의 사전 선택 seed 또는 bootstrap 계획을 정하고 평균·분산/95% CI를 보고한다. test 이벤트 수·positive 수·시나리오별 confusion matrix를 함께 제공한다.
- [ ] **지표 확장:** precision/recall/F1/FPR/FNR와 함께 PR-AUC, ROC-AUC, calibration, alert rate, per-scenario recall, normal-transaction block rate, detection latency 분포를 보고한다. prevalence를 바꾼 sensitivity analysis를 추가한다.
- [ ] **분석 보조 평가 재설계:** template/Ollama를 “사람 분석시간”의 대리변수로 부르지 않는다. 실제 analyst study를 하거나, task completion time·정확도·근거 적절성·hallucination·inter-rater agreement·표본수/전문성/사전등록을 명시한다. 사람 연구가 없으면 연구질문 3을 시스템 생성시간 비교로 축소한다 — `docs/research-plan.md:10-15`.
- [ ] **런타임 공정성:** 각 detector에 동일한 warm-up, 반복 횟수, 하드웨어·thread 수·batch size를 적용하고 median/IQR 또는 CI를 보고한다. Python 호출/컨테이너 실행 오버헤드와 모델 분석시간을 분리한다 — `docs/experiment-results.md:22-26`.
- [ ] **재현성 패키지:** clean install/clean Docker 실행 로그, Dockerfile base image digest, dependency lock/hash, source commit/hash, full command-line args, dataset/result checksums, seed 목록, CPU/RAM/threads, OS/Python/package version을 보존한다. `config.json`의 command와 `docs/experiment-results.md`의 실행 명령 불일치도 해소한다 — `results/config.json:21-30`.
- [ ] **검증 자동화:** unit test에 split boundary/leakage, class counts, schema/range, deterministic checksum, no-secret scan, scenario coverage, subgroup/failure-case checks를 추가한다 — `tests/test_system.py:14-61`.
- [ ] **보안 공개 검토:** 공격 지침·실제 식별자·토큰·환경 경로가 릴리스에 포함되지 않는지 검토하고, 합성 데이터임을 파일 metadata와 README에 반복 표시한다. high-risk action은 계속 human approval/dry-run으로 제한한다 — `AGENTS.md:18-19, 47-52`.
- [ ] **결과 독립성:** 주 결과와 Ollama smoke 결과를 명확히 분리하고, 로컬 모델명·모델 checksum·prompt·실패/거부 응답·호출 수·timeout을 기록한다 — `docs/reproducibility.md:23-31`; `docs/experiment-results.md:38-41`.
- [ ] **최종 문장 검토:** “재현 가능”은 공개된 코드·환경·seed·데이터를 가진 독립 연구자가 재실행 가능한 의미로 정의하고, “객관적”·“일반화”·“운영 가능”은 증거가 있을 때만 사용한다 — 연구 목적의 표현 `docs/research-plan.md:3-8`은 결과보다 강하므로 조정 대상이다.

### Inferences
- 필수 체크리스트를 완료하면 논문의 기여는 “합성 금융보안 이벤트에서 규칙/ML/하이브리드/설명 보조를 동일한 시간분할 프로토콜로 비교하는 재현 가능한 방어 연구 프레임워크”로 정직하게 제시할 수 있다. 현재 데이터만으로는 실제 금융기관의 배포 성능 또는 사고 예방 효과를 결론 내릴 수 없다.
- 가장 우선순위가 높은 세 가지는 (1) feature availability와 누출 감사, (2) 반복 seed·불확실성·난이도/미지 시나리오 실험, (3) 사람 분석시간 주장의 철회 또는 적절한 analyst study이다.

### Gaps
- 본 검토는 저장소 정적 검사이며 SCIE 저널의 특정 author guidelines, 데이터보호법 관할, 기관 윤리위원회 판단, 독립 보안감사 결과를 확인하지 않았다. 제출 저널과 관할을 정한 뒤 해당 요건을 별도 대조해야 한다.
- 실제 재현 실행, Docker image 보안 스캔, 공개 아카이브 다운로드 검증, 독립 연구자 재현은 아직 수행하지 않았다.
