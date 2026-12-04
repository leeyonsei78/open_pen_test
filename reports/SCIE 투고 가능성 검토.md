# 완벽한 점수보다 검증력을 먼저 세워라

**결론부터 말하면, 현재 실험은 SCIE 투고 자체가 불가능한 수준은 아니지만, 현 상태로는 “금융 이상탐지에서 ML이 규칙보다 우수하고 생성형 AI가 운영 효과를 낸다”는 논문으로는 준비가 부족하다.** 저장소는 합성 데이터, 시간순 분할, 규칙·ML·하이브리드·분석 보조를 비교하는 방어적 연구용 파일럿이며 실제 실행 결과와 재현성 산출물을 갖추고 있다. 그러나 seed 42의 단일 합성 분포에서 테스트 4,159건 중 이상 159건만 평가했고, ML의 precision/recall/F1이 모두 1.0이었다. 이 결과는 현실 금융사기 성능의 증거라기보다, 네 가지 이상 시나리오와 정상 데이터가 매우 쉽게 분리되도록 생성된 벤치마크를 모델이 회복했다는 뜻에 가깝다. SCIE 등재 여부는 저널의 현재 색인 상태이고, 게재 가능성은 심사자가 기여·타당성·재현성·범위를 평가한 결과이므로 둘을 혼동해서는 안 된다. 현재는 중상위권 방법론·응용 보안 저널보다 재현성·벤치마크·방어 시스템 성격의 낮은 위험 투고 경로가 현실적이며, 아래의 보강을 완료하면 응용 SCIE를 노릴 수 있다. 어떤 보강도 게재를 보장하지 않는다.

## 저장소 결과는 ML 우월성보다 쉬운 합성 문제를 보여준다

저장소의 기본 실행은 사용자 250명, 사용자당 정상 이벤트 80건, 이상 이벤트 800건, 전체 20,800건을 seed 42로 생성했다. 시간순으로 train 12,481건, validation 4,160건, test 4,159건이며 테스트 이상은 159건이다 ([실험 결과](../docs/experiment-results.md), [summary.json](../results/summary.json)). 규칙 기반은 TP=159, TN=3,994, FP=6, FN=0으로 precision 0.9636, recall 1.0, F1 0.9815를 기록했다. ML은 TP=159, TN=4,000, FP=0, FN=0으로 모든 주요 분류 지표가 1.0이었고, 규칙+ML 및 분석 보조 행은 규칙 기반과 동일했다. 따라서 관측된 ML의 차이는 **재현율 개선이 아니라 정상 4,000건에서 오탐 6건을 줄인 것**뿐이며, 하이브리드가 추가 이득을 보였다는 결과는 없다 ([summary.json](../results/summary.json)).

이 수치는 특히 조심해서 해석해야 한다. 생성기는 인수탈취, 거래·API burst, 금액 급증, 지역·기기 변경처럼 이상 라벨을 강하게 암시하는 네 시나리오를 만들고, 이상 이벤트에 큰 금액·새 국가/기기·실패 로그인·급증 count를 부여한다. 저장 데이터에서도 정상과 이상 간 amount z-score 평균이 각각 약 0.022와 71.185, 금액 평균이 약 82.19와 3,173.75로 크게 갈린다. 따라서 “100% 정확도”는 현실 금융 환경에서의 오류율 0%가 아니라 **현재 생성 규칙이 만든 분리 가능한 신호에 대한 한 번의 point estimate**다. 저장소 문서도 이 결과가 실제 금융권 성능을 의미하지 않으며 feature overlap, 라벨 오류, 새로운 시나리오, drift와 정상 행동변화를 추가해야 한다고 명시한다 ([실험 결과](../docs/experiment-results.md)).

또한 validation split은 생성·보고되지만 detector의 threshold, 가중치 또는 hyperparameter 선택에 실제 사용되지 않는다. ML은 고정 0.5 threshold와 `class_weight="balanced"`를 사용하고, hybrid는 고정 0.45/0.55 가중치와 OR 논리를 사용한다. 네 모델은 동일한 테스트 이벤트를 보므로, 여섯 건의 FP 차이는 paired 비교와 불확실성 구간 없이 실질적 우월성으로 해석할 수 없다. 기본 분석 보조의 77.46ms는 사람 분석 시간이 아니라 template 문자열 생성 시간이며, Ollama smoke run도 테스트 15건·이상 6건·호출 최대 1건의 소규모 검증이다. 이는 LLM이 analyst triage를 개선했다는 증거가 아니다 ([결과 문서](../docs/experiment-results.md), [재현성·무결성 노트](../research_notes/SCIE%20%ED%88%AC%EA%B3%A0%20%EA%B0%80%EB%8A%A5%EC%84%B1%20%EA%B2%80%토/ethics_reproducibility.md)).

## 선행연구와 비교하면 구성요소 자체에는 새로움이 없다

금융사기 탐지는 본질적으로 불균형·비정상성·지연 라벨·concept drift를 다뤄야 한다. Dal Pozzolo 등은 산업 신용카드 문제를 현실적 모델링과 drift·불균형을 고려한 학습전략으로 다뤘고 ([IEEE TNNLS, DOI 10.1109/TNNLS.2017.2736643](https://doi.org/10.1109/TNNLS.2017.2736643)), 현재 프로젝트는 단일 합성 분포와 고정 logistic regression, 한 번의 시간분할에 머문다. Carcillo 등은 실제 신용카드 데이터에서 여러 granularity의 비지도 outlier score와 supervised learning을 결합했다 ([Information Sciences, DOI 10.1016/j.ins.2019.05.042](https://doi.org/10.1016/j.ins.2019.05.042)). 이는 현재의 고정 규칙 점수와 ML binary prediction을 OR로 묶는 hybrid보다 훨씬 강한 의미의 fusion이며, “규칙+ML” 자체를 신규 기여로 주장하기 어렵게 만든다. Giribone 등의 규칙·ML 통합 사례도 같은 점을 보강한다 ([DOI 10.47473/2020rmm0155](https://doi.org/10.47473/2020rmm0155)).

합성 데이터도 새 영역이 아니다. PaySim은 실제 mobile-money 표본을 바탕으로 privacy-preserving fraud-control 실험을 가능하게 한 대표적 simulator 계열이다 ([DOI 10.1504/IJSPM.2018.093756](https://doi.org/10.1504/IJSPM.2018.093756)). Altman 등은 공개 agent-based AML generator에서 현실 거래에 대한 calibration과 완전한 ground truth를 강조한다 ([DOI 10.48550/arXiv.2306.16424](https://doi.org/10.48550/arXiv.2306.16424)). Azamuke 등의 scenario-based mobile-money 생성 연구도 시나리오를 이용한 합성 거래 벤치마크를 다룬다 ([DOI 10.1145/3531056.3542774](https://doi.org/10.1145/3531056.3542774)). 현재 프로젝트는 이들과 달리 250명·20,800건·네 가지 hand-authored scenario의 작고 투명한 generator이며, 외부 분포 calibration, 네트워크/잔액 동역학, 난이도 계층, 공개 benchmark utility 검증이 없다.

최근 비교 기준은 더 엄격하다. Zuberi 등은 시간순 70/15/15 분할, train-only 전처리·feature selection·oversampling, validation threshold tuning, PSI·KS·Jensen–Shannon drift 측정, 1,000회 bootstrap CI와 다양한 model–sampler 조합을 함께 보고했다 ([Scientific Reports publisher article](https://www.nature.com/articles/s41598-026-58285-5)). 현재 프로젝트도 시간순 split을 갖지만 validation을 쓰지 않고 drift·PR-AUC·MCC·calibration·CI를 보고하지 않는다. 따라서 “temporal evaluation”은 방향은 맞지만 이미 문헌에 존재하는 프로토콜의 불완전한 초기형이다.

생성형 AI의 차이도 아직 성립하지 않는다. Schärmer 등은 LLM을 SOC alert interpretation과 analyst triage 지원으로 위치시키며, 핵심 결과를 텍스트 생성 속도가 아니라 분석가에게 주는 유용성으로 본다 ([DOI 10.1007/978-3-032-35579-9_19](https://doi.org/10.1007/978-3-032-35579-9_19)). 현재 assistant는 detector가 이미 낸 alert 뒤에 template 또는 선택적 로컬 Ollama 설명을 붙이고 예측을 바꾸지 않는다. 따라서 “rules + ML + generative AI 금융탐지”는 기존 구성요소의 조합일 뿐이고, genuine novelty는 현재 결과에서 입증되지 않았다.

그렇다고 연구 가치가 없는 것은 아니다. **가장 방어 가능한 잠재 기여는 새 classifier가 아니라, 공개·검사 가능한 합성 benchmark에서 정책 준수, 예측 분류, anomaly detection, analyst decision support를 분리해 평가하는 프로토콜**이다. 이를 위해서는 causal feature availability, 사용자·시나리오 분리, drift와 prevalence 변화, 반복 seed, paired uncertainty, human-approved response를 실제로 구현해야 한다. 그때의 신규성은 “AI를 사용했다”가 아니라 “어떤 조건에서 어떤 계층이 이득을 얻고, 언제 실패하는지를 재현 가능하게 드러냈다”가 된다.

## 현재 논문을 막는 핵심 약점은 일반화와 통계적 불확실성이다

첫째, 데이터 난이도와 construct validity가 부족하다. 정상·이상 feature overlap, label noise, missingness, delayed label, benign device/country change, subtle anomaly, concept drift가 없다. 모든 사용자가 train·validation·test에 반복 등장하므로 현재 split은 신규 사용자 일반화가 아니라 기존 사용자에 대한 시간적 interpolation이다. `amount_zscore`도 사용자별 `typical_amount`와 `amount_std`가 전체 이벤트 생성 전에 만들어져 모든 이벤트에 이용되므로, 실제 운영에서 의사결정 시점에 이용 가능한 train-period baseline인지 문서화되지 않으면 oracle-like feature 또는 낙관적 feature availability로 보인다. 이 feature를 과거 관측만으로 rolling 산출한 대조군과 비교해야 한다.

둘째, 실험 비교가 좁다. logistic regression 한 종류와 손으로 정한 규칙만으로는 ML superiority를 말할 수 없다. 최소한 always-allow/majority, 투명한 규칙, leakage-safe logistic, random forest 또는 gradient boosting, 비지도 anomaly detector, validation에서 학습한 stacking/fusion을 추가하고, supervised label availability와 unsupervised 설정을 명확히 구분해야 한다. user-disjoint/cold-start, scenario-held-out, future-drift split을 별도로 두고, 기존 generator보다 어려운 overlap 단계와 prevalence sensitivity를 사전 지정해야 한다.

셋째, 현재 지표는 point estimate다. 테스트 positive가 159건뿐이고 한 번의 realization에서 오차가 0건이었다고 해서 실제 error probability가 0은 아니다. 최소 10개 이상, 가능하면 10–30개의 사전 선택 seed와 95% CI, paired bootstrap 또는 McNemar 검정, 작은 count의 exact binomial interval을 보고해야 한다. precision/recall/F1/FPR/FNR 외에 PR-AUC, ROC-AUC, MCC, calibration/Brier, alert rate, fixed-FPR에서 recall, fixed review capacity에서 precision, scenario·subgroup별 confusion matrix, 비용비율별 expected utility를 포함해야 한다. 같은 테스트 이벤트를 공유하는 모델을 독립 표본처럼 비교해서는 안 된다.

넷째, “분석시간 단축” 연구질문은 다시 설계해야 한다. 실제 analyst study가 없다면 연구질문을 시스템의 text-generation elapsed time 비교로 축소하고 운영 효과를 주장하지 않아야 한다. 효과를 주장하려면 detector-only 대 detector+assistant를 무작위·맹검·교차 배치하고, triage time, decision accuracy, escalation quality, 근거 적절성, hallucination/safety error, trust/calibration, inter-rater agreement, 참가자 수와 전문성을 사전 등록해야 한다. assistant가 탐지 예측을 바꾸지 않는 현재 구조는 안전성에는 유리하지만, “탐지 성능 비교의 네 번째 방법”이 아니라 별도의 human-in-the-loop 조건이다.

재현성도 “seed를 고정하면 다시 실행된다”보다 좁게 표현해야 한다. `config.json`에는 seed, Python 3.12.16, WSL2, package version과 실행 command가 기록되어 있지만, 문서의 Docker 명령·README의 Windows/Python 3.13.3 환경과 command가 일치하지 않는다 ([config.json](../results/config.json), [README](../README.md)). source commit/hash, dependency lock, Docker base-image digest, 전체 CLI 인자, CPU/RAM/thread, dataset checksum, split IDs, 모델·scaler 산출물, 모든 seed별 prediction, clean-environment 로그가 필요하다. 테스트도 현재 결정성·기본 confusion matrix·산출물 존재를 확인하는 수준이므로 split leakage, schema/range, feature availability, scenario coverage, no-secret scan, subgroup·failure-case 검사를 추가해야 한다.

## 윤리 위험은 낮지만 실제 금융권 효과를 주장할 근거는 없다

프로젝트는 합성 이벤트와 로컬 실행, 승인된 sandbox만 사용하고 실제 계좌·개인정보·공개 IP·제3자 금융시스템에 접근하지 않는다. Docker Compose 네트워크도 `internal: true`이며, Ollama 호출은 localhost를 대상으로 한다. 생성형 보조는 탐지 결과를 바꾸지 않고 human review 또는 모니터링 권고를 내리며, 자동 영구차단·송금·계정삭제를 하지 않는다 ([프로젝트 지침](../AGENTS.md), [윤리·재현성 노트](../research_notes/SCIE%20투고%20가능성%20검토/ethics_reproducibility.md)). 따라서 인간 피험자·실제 고객 데이터·실시스템 공격이 없다는 윤리 설명은 비교적 명확하다.

다만 Docker 격리가 호스트, 이미지 공급망, local model, mount까지 보안 보증한다는 뜻은 아니다. 논문과 공개 릴리스에는 합성 데이터만 사용했다는 범위, 외부 시스템을 공격하지 않았다는 점, high-risk action은 인간 승인을 필요로 한다는 점, 저자 기여·자금·이해상충·데이터/코드 라이선스·윤리심의 면제 판단을 명시해야 한다. 공개 archive에는 로컬 경로, 모델 응답, 환경 정보, secret, 공격 절차가 섞이지 않았는지 점검하고, Docker image digest·package provenance·네트워크와 파일시스템 검증 기록도 보존해야 한다. “금융권에 활용 가능”, “사고 감소”, “운영 배포 가능”은 별도 보안·개인정보·모델위험·법무·운영 승인 증거 없이는 설계 동기 이상으로 쓰면 안 된다.

## 현실적인 투고 경로는 기여를 낮추지 말고 범위를 맞추는 것이다

SCIE는 연구의 품질 등급이나 게재 확률이 아니라 Clarivate의 저널 색인 범주다. 어떤 저널이 현재 SCIE인지, 해당 article type과 주제가 scope에 맞는지는 투고 직전에 Clarivate Master Journal List와 저널 공식 author guidelines에서 확인해야 한다. SCIE 저널에 투고할 수 있다는 사실은 게재를 뜻하지 않으며, SCIE 내부에도 선택도·심사 기준·데이터 요구·거절률이 크게 다르다. 현재 자료만으로 acceptance probability나 특정 저널의 합격 확률을 산출할 수 없고, 보장된 출판 경로도 없다.

현 단계의 **1순위(낮은 위험)**는 reproducibility, benchmark, defensive-system, educational artifact를 환영하는 전문 저널 또는 연구 소프트웨어·데이터/benchmark 성격의 venue다. 이 경우 논문을 “완벽한 사기 탐지기”가 아니라 synthetic benchmark와 실패 분석, 공개 실행 프로토콜로 포지셔닝해야 한다. 다만 이런 venue가 SCIE인지 여부는 개별 저널마다 별도 확인해야 한다.

보강 후의 **2순위(현실적인 SCIE 응용권)**는 applied cybersecurity, financial data mining, fraud/anomaly detection 저널이다. 여기서는 최소한 다중 seed·CI, causal feature audit, 강한 baseline, drift와 cold-start, accepted public benchmark anchor, cost-sensitive 운영점이 필요하며, 결론은 합성 환경에 조건부여야 한다. ML이 규칙을 이기지 못하거나 assistant가 analyst 결과를 개선하지 못하는 negative result도 그대로 보고하는 편이 신뢰도를 높인다.

**3순위(상위 선택적 SCIE)**인 고선택도 AI·data-mining·financial engineering 저널은 현 프로젝트를 단순 확장한 정도로는 어렵다. 현실 또는 승인된 공개 benchmark와 합성 generator calibration, 강한 sequence/graph·unsupervised baseline, 엄격한 temporal drift, human study 또는 명확한 방법론적 새로움이 필요하다. 현재의 네 시나리오·logistic regression·template assistant·단일 seed 결과만으로 이 tier를 노리는 것은 비현실적이다. 어느 tier에서도 “SCIE라서 합격 가능성이 높다”는 식의 해석은 금지해야 한다.

## 제출 전에는 누출 감사부터 사람 평가까지 순서대로 닫아라

가장 먼저 할 일은 **주장과 평가 프로토콜을 잠그는 것**이다. 제목·초록·결론에서 “금융권 100% 정확도”, “사고 감소”, “분석시간 단축”을 제거하고, primary endpoint·threshold·fusion weight·seed·split·비교 모델·통계 절차를 사전 등록한다. 이어서 모든 feature에 생성 시점과 운영 가용 시점을 표로 만들고 `amount_zscore`를 과거 window만으로 재계산한 변형, profile feature 제거 ablation, train-only preprocessing을 검증한다. 이 단계가 끝나기 전에는 현재의 perfect score를 주 결과로 확장해서는 안 된다.

다음으로 **실험을 어렵고 넓게 만든다**. 최소 10–30개 seed, overlap 난이도, label noise, missingness, benign change, prevalence 변화, temporal drift를 추가하고 user-disjoint, scenario-held-out, future-forward test를 만든다. always-allow, policy-only, logistic, tree/boosting, unsupervised detector, learned fusion을 동일 프로토콜에서 비교한다. PR-AUC·MCC·calibration·alert volume·cost curve·scenario/subgroup 결과와 paired 95% CI를 보고하며, test set은 최종 protocol lock 뒤 한 번만 연다. 가능하면 PaySim/BankSim 계열 또는 accepted public transaction benchmark를 추가해 합성 환경의 외부 anchor를 제시하되, synthetic과 real의 차이를 명시한다.

그 다음 **AI 보조를 독립적인 human-in-the-loop 연구로 분리**한다. 사람 평가를 하지 않을 경우 assistant 관련 결론을 시스템 생성시간과 안전한 설명 출력에 한정한다. 사람 연구를 할 경우 detector-only와 detector+assistant를 무작위·맹검 비교하고 시간·정확도·근거·hallucination·inter-rater agreement를 기록한다. Ollama 모델명, checksum, prompt, 호출 수, timeout, 실패·거부 응답을 저장하되, local LLM 결과를 일반 생성형 AI의 대표값으로 포장하지 않는다.

마지막으로 **출판 패키지와 윤리 검증을 완성**한다. clean Docker와 clean install을 독립 실행하고 source hash, lockfile, image digest, dataset/result checksum, seed manifest, hardware, full command, per-event predictions, fitted model/configuration, statistical-analysis script를 release archive에 넣는다. unit test에는 leakage boundary, schema/range, scenario coverage, no-secret, subgroup/failure-case 검사를 추가한다. 논문에서는 합성 데이터·비공격적 sandbox·human approval·제한된 외부타당도를 명시하고, 저자 기여·funding·COI·라이선스·IRB/윤리심의 근거를 채운 뒤 목표 저널의 현재 SCIE 상태와 scope를 확인한다.

## Conclusion

현재 저장소는 폐기할 프로젝트가 아니라, **정직하게 범위를 좁힌 합성 방어 benchmark 파일럿**이다. 가장 강한 현재 결론은 “이 생성기와 고정 시간분할에서, 분리도가 높은 네 시나리오를 ML이 완벽히 분류했고, 분석 보조는 탐지 예측을 바꾸지 않았다”이다. 이 결론은 재현 가능한 출발점이지만, 실제 금융기관 일반화·ML의 통계적 우월성·LLM의 analyst 효과를 말해주지 않는다.

출판 경쟁력은 모델을 더 복잡하게 만드는 데 있지 않다. 누출 없는 feature availability, 더 어려운 분포와 미지 시나리오, 반복 불확실성, 외부 benchmark anchor, 실제 human outcome을 공개적으로 검증하는 데 있다. 그 순서를 지키면 응용 SCIE 투고를 합리적으로 시도할 수 있지만, SCIE 색인은 게재 보장이 아니며 최종 결과는 저널별 심사와 원고의 실제 증거에 달려 있다.
