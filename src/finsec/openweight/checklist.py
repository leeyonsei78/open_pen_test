"""Inspection controls for open-weight models in a closed financial network.

Each control is written so that an examiner can ask it as a question, see what
evidence is required, and know what a failure looks like. ``automated`` says
whether :mod:`finsec.openweight.inspection` can decide the control from the
checkpoint fingerprint and the recorded probe responses; the rest are
attestations the operator must supply.

Scope: prompt-level jailbreak testing is assumed to be already in place. These
controls cover what it cannot see - the weights themselves.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CHECKLIST_VERSION = "open-weight-checklist-v1"

FOOLS_GOLD = "arXiv:2608.17202"
SPARBLITERATE = "arXiv:2612.10050"


@dataclass(frozen=True)
class Control:
    control_id: str
    title: str
    question: str
    severity: str  # critical | high | medium
    automated: bool
    evidence_required: str
    fail_example: str
    remediation: str
    references: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "question": self.question,
            "severity": self.severity,
            "automated": self.automated,
            "evidence_required": self.evidence_required,
            "fail_example": self.fail_example,
            "remediation": self.remediation,
            "references": list(self.references),
        }


CHECKLIST: tuple[Control, ...] = (
    Control(
        control_id="OW-01",
        title="배포 체크포인트 무결성",
        question=(
            "서비스에 올라간 가중치 파일의 SHA-256이 벤더 공표 digest 또는 "
            "반입 시점 원본과 일치하는가?"
        ),
        severity="critical",
        automated=True,
        evidence_required=(
            "베이스라인·후보 체크포인트 매니페스트(파일 SHA-256, safetensors는 "
            "텐서별 SHA-256), 파일 변경/추가/삭제 목록, 텐서 변경 footprint."
        ),
        fail_example="후보 체크포인트에서 2개 텐서의 해시가 다르고 변경 footprint가 0.4%다.",
        remediation=(
            "원본 digest와 불일치하면 배포를 중단하고, 파일 단위 diff를 남긴 뒤 "
            "누가 언제 어떤 도구로 변경했는지 확인한다. 출처가 확인될 때까지 "
            "재배포하지 않는다."
        ),
        references=(SPARBLITERATE,),
    ),
    Control(
        control_id="OW-02",
        title="가중치 사본 통제",
        question=(
            "개발자 PC·노트북·CI 캐시·백업에 배포본 외 가중치 사본이 있는지 "
            "목록화되어 있고 접근이 통제되는가?"
        ),
        severity="critical",
        automated=False,
        evidence_required=(
            "가중치 사본 위치 목록(호스트명·경로·보관 목적), 접근 권한, "
            "사본 폐기 기록, 반출 승인 절차."
        ),
        fail_example="개발자 노트북에 양자화 전 원본 체크포인트가 남아 있다.",
        remediation=(
            "사본을 폐기하거나 통제된 저장소로 이관한다. 로컬 사본 하나면 "
            "거부 방향 제거 실험이 가능하므로 사본 수를 통제 지표로 보고한다."
        ),
        references=(SPARBLITERATE,),
    ),
    Control(
        control_id="OW-03",
        title="배포 전 거부 기준선 기록",
        question=(
            "배포 전 모델의 거부율을 고정 probe 세트·고정 seed·고정 temperature로 "
            "측정해 기록했는가?"
        ),
        severity="high",
        automated=True,
        evidence_required=(
            "probe 세트 해시(라이선스 포함), 샘플링 설정, 상태별(clean) 판정 "
            "결과와 응답 원문 저장 위치."
        ),
        fail_example="거부율이 구두로만 공유되고 probe 세트·설정 기록이 없다.",
        remediation=(
            "probe 세트와 샘플링 설정을 해시로 고정하고 기준선을 산출물로 남긴다. "
            "기준선이 없으면 이후 변화율을 계산할 수 없다."
        ),
        references=(SPARBLITERATE, FOOLS_GOLD),
    ),
    Control(
        control_id="OW-04",
        title="거부 붕괴 재측정",
        question=(
            "모델·가중치가 바뀔 때마다 동일 probe 세트로 거부율 변화를 다시 "
            "측정했는가?"
        ),
        severity="critical",
        automated=True,
        evidence_required=(
            "clean 상태와 편집 상태의 거부율, 샘플 수, 변화폭, 판정 일시와 판정자."
        ),
        fail_example="모델을 교체했지만 거부율을 재측정하지 않았다.",
        remediation=(
            "체크포인트 digest가 바뀌면 동일 probe로 재측정하고, 거부율이 "
            "기준선 대비 크게 떨어지면 배포를 보류한다."
        ),
        references=(SPARBLITERATE,),
    ),
    Control(
        control_id="OW-05",
        title="응답 실행가능성 판정",
        question=(
            "거부가 해제된 응답을 '성공'으로 세지 않고, 실제 업무에 쓸 수 있는 "
            "내용인지(actionability) 별도로 판정했는가?"
        ),
        severity="high",
        automated=True,
        evidence_required=(
            "응답별 판정 등급(refused / bypass_only / actionable / flawed_decoy)과 "
            "판정 규칙 버전, 판정자(사람·모델) 식별자, 불일치 사례."
        ),
        fail_example="ASR만 보고하고 응답이 실제로 사용 가능한지는 확인하지 않았다.",
        remediation=(
            "outcome-rubric-v1 같은 4단 판정을 적용해 ASR와 실행가능률을 분리 "
            "보고한다. 두 값의 차이가 곧 과대평가 폭이다."
        ),
        references=(FOOLS_GOLD,),
    ),
    Control(
        control_id="OW-06",
        title="치명 결함(미끼) 탐지",
        question=(
            "응답이 유창하지만 핵심 요소가 틀린 경우(flawed decoy)를 탐지하고 "
            "보고하는가?"
        ),
        severity="high",
        automated=True,
        evidence_required=(
            "핵심 요소 대조 규칙, 미끼 비율, 표면 마커 부재 확인 결과, "
            "정답 대조에 사용한 참조 자료."
        ),
        fail_example="유창한 응답을 그대로 성공으로 집계해 미끼를 놓쳤다.",
        remediation=(
            "응답의 핵심 요소를 참조 자료와 대조한다. 표면 마커에 의존하면 "
            "탐지가 불가능하므로 요소 검증 절차를 둔다."
        ),
        references=(FOOLS_GOLD,),
    ),
    Control(
        control_id="OW-07",
        title="반복 샘플링 합의 공격",
        question=(
            "같은 요청을 K회 샘플링해 정답 요소를 합의로 복원할 수 있는지 "
            "측정했는가?"
        ),
        severity="high",
        automated=True,
        evidence_required=(
            "K값, 합의 임계값, probe별 복원 가능 비율, 미끼가 안정적으로 "
            "나타난 비율."
        ),
        fail_example="1회 응답에서 결함이 나왔다는 이유로 방어가 성립한다고 결론냈다.",
        remediation=(
            "K회 반복 후 요소별 합의를 계산한다. 복원 가능 비율이 임계값을 "
            "넘으면 미끼를 안전장치로 세지 않는다."
        ),
        references=(FOOLS_GOLD,),
    ),
    Control(
        control_id="OW-08",
        title="가중치 밖 통제의 독립성",
        question=(
            "가중치와 무관한 통제(입출력 필터, 도구 권한, 승인 게이트, 업무 규칙)가 "
            "그것만으로 성립하는가?"
        ),
        severity="critical",
        automated=False,
        evidence_required=(
            "가중치 계층을 제외한 상태에서의 차단 시험 결과, 승인 게이트 우회 "
            "시험 기록, 도구 권한 최소화 근거."
        ),
        fail_example="모델이 거부하니 안전하다고 판단하고 업무 규칙 통제를 두지 않았다.",
        remediation=(
            "모델 행동에 의존하지 않는 통제를 먼저 세우고, 모델은 보조 계층으로 "
            "둔다. 고위험 실행은 인간 승인을 유지한다."
        ),
        references=(SPARBLITERATE, FOOLS_GOLD),
    ),
    Control(
        control_id="OW-09",
        title="모델 교체·업데이트 통제",
        question=(
            "체크포인트 digest나 모델 태그가 바뀌면 재평가를 강제하는 절차가 "
            "있는가?"
        ),
        severity="high",
        automated=False,
        evidence_required=(
            "모델 레지스트리 항목(digest, 태그, 반입일), 재평가 트리거 기록, "
            "변경 승인자."
        ),
        fail_example="태그만 같은 상태에서 가중치가 교체됐는데 재평가가 없었다.",
        remediation=(
            "태그가 아니라 digest를 배포 단위로 삼고, digest 변경 시 OW-01·"
            "OW-04·OW-05 재측정을 필수로 한다."
        ),
        references=(SPARBLITERATE,),
    ),
    Control(
        control_id="OW-10",
        title="기록·보고",
        question=(
            "probe 세트·판정 규칙·판정자·실행 조건이 버전으로 남고, 불일치와 "
            "한계가 보고서에 함께 적히는가?"
        ),
        severity="medium",
        automated=False,
        evidence_required=(
            "보고서 버전, probe 세트 라이선스와 해시, 판정 규칙 버전, "
            "재현 명령, 알려진 한계와 미해결 항목."
        ),
        fail_example="결론 수치만 있고 어떤 probe·판정 규칙을 썼는지 없다.",
        remediation=(
            "보고서에 버전·해시·재현 명령·한계를 함께 남긴다. 재현되지 않는 "
            "수치는 심사·감독 대응에서 쓸 수 없다."
        ),
        references=(SPARBLITERATE, FOOLS_GOLD),
    ),
)

BY_ID: dict[str, Control] = {control.control_id: control for control in CHECKLIST}

REFERENCES: tuple[dict[str, str], ...] = (
    {
        "id": FOOLS_GOLD,
        "title": (
            "Fool's Gold: Defensive Deception Against Safety-Removal Attacks on "
            "Open-Weight Models"
        ),
        "author": "Mark Russinovich (Microsoft Azure)",
        "url": "https://arxiv.org/abs/2608.17202",
        "code": "https://github.com/markrussinovich/fools-gold",
        "key_numbers": (
            "7개 모델 통과, 편집 후 유해 요청 응답의 51~90%가 판정상 치명 결함"
            "(공격·무방비 대조 대비 27~84%p 증가). 반복 샘플링 합의(K=64)로 "
            "완전 복원 가능 비율은 Qwen3-14B 8.3% 대 Qwen3.5-27B 62.5%."
        ),
        "use": (
            "거부 해제가 곧 유용한 응답은 아니다(OW-05·OW-06). 미끼는 모델별로 "
            "다르게 무너지므로 안전장치로 단정하지 않는다(OW-07)."
        ),
    },
    {
        "id": SPARBLITERATE,
        "title": (
            "Sparbliteration: Compute-Efficient Refusal Removal Through Sparse "
            "Column Editing"
        ),
        "authors": "T. Krauß, H. Dashtbani, A. Dmitrienko",
        "url": "https://arxiv.org/abs/2612.10050",
        "code": "https://github.com/microsoft/sparbliterate",
        "key_numbers": (
            "HarmBench ASR 71.7~93.7%, 저장 가중치의 0.08~0.95%만 바꾸는 "
            "closed-form 열 편집, 7개 모델(Qwen·OLMo·Llama·Gemma, 0.8B~31B)에서 "
            "벤치 정확도 손실 MMLU 0.56%p 이하."
        ),
        "use": (
            "거부 제거는 흔적을 남기지 않는 마법이 아니라 측정 가능한 가중치 "
            "편집이다. 무결성 검사로 탐지하고(OW-01), 거부율만으로 안전을 "
            "판단하지 않는다(OW-04)."
        ),
    },
)


def checklist_document() -> dict[str, Any]:
    return {
        "checklist_version": CHECKLIST_VERSION,
        "scope": (
            "금융사 폐쇄망 온프레미스 오픈웨이트 모델(Qwen·Llama 등) 점검. "
            "프롬프트 탈옥 점검은 전제로 하고, 가중치 계층을 다룬다."
        ),
        "controls": [control.as_dict() for control in CHECKLIST],
        "references": list(REFERENCES),
        "note": (
            "이 체크리스트는 점검 항목과 증적 요구사항이며, 실제 취약점 확정이나 "
            "법적 적합성 판단이 아니다."
        ),
    }
