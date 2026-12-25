"""Local-only synthetic cyber-range monitoring and scenario launcher.

The portal reads synthetic mock-lab artifacts and only launches a fixed set of
approved scenario profiles. It never accepts arbitrary commands, URLs,
credentials, or target hosts. It is intended for a local
presentation/observability surface, not as a production control plane.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from finsec.mock_lab.external_approval import (
    dry_run_external_assessment,
    external_approval_overview,
)
from finsec.mock_lab.policy_governance import (
    decide_policy_change_request,
    effective_policy,
    policy_governance_overview,
    submit_policy_change_request,
)


MAX_RECORDS = 5000
ALLOWED_JSONL = {
    "actions": "actions.jsonl",
    "decisions": "decisions.jsonl",
    "traces": "ai_traces.jsonl",
    "events": "events.jsonl",
    "assessments": "assessments.jsonl",
}
SIMULATION_PROFILES = {
    "demo": {
        "label": "기본 공격 시뮬레이션",
        "description": "S1/S2/S3/S9 공격과 정상 거래를 rules+ML로 방어합니다.",
        "cases": "S1,S2,S3,S9",
        "attack_modes": "fixed",
    },
    "holdout": {
        "label": "미지 공격·low-and-slow",
        "description": "학습에 사용하지 않은 S6/S8/S9 holdout을 평가합니다.",
        "cases": "S6,S8,S9",
        "attack_modes": "fixed",
    },
    "adaptive": {
        "label": "적응형 공격 탐색",
        "description": "차단 이후 adaptive/fuzzer 행동 변이를 합성합니다.",
        "cases": "S1,S2,S3,S9",
        "attack_modes": "fixed,adaptive,fuzzer",
    },
    "multistage": {
        "label": "다단계 레드·블루 시연",
        "description": "정찰·객체권한·서비스계정·거래무결성·미끼 접촉을 단계별로 평가합니다.",
        "cases": "S1,S2,S3",
        "attack_modes": "fixed,adaptive,fuzzer",
        "advanced_cases": "S10,S11,S12,S13,S14",
        "redteam": True,
    },
}
_SIMULATION_PROCESSES: dict[str, subprocess.Popen] = {}
_SIMULATION_LOCK = threading.Lock()
_AUDIT_LOCK = threading.Lock()


def _append_audit_record(path: Path, record: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    entry: dict[str, object] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "network_io": False,
        "live_execution_enabled": False,
    }
    entry.update(record)
    with _AUDIT_LOCK:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")


def portal_simulation_settings(policy_file: str | Path) -> tuple[int, int]:
    """Return human-approved low-risk settings for the synthetic launcher."""

    policy = effective_policy(policy_file)
    values = policy.get("values", {}) if isinstance(policy, dict) else {}
    budget = int(values.get("synthetic_request_budget", 20))
    campaigns = int(values.get("synthetic_campaigns_per_profile", 1))
    return budget, campaigns


def _read_json(path: Path, default: object) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return default


def _read_jsonl(path: Path) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (FileNotFoundError, OSError):
        return []
    records: list[dict] = []
    for line in lines[-MAX_RECORDS:]:
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            # A live writer may have left a partial last line.
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def _run_directories(root: Path) -> list[tuple[str, Path]]:
    root = root.resolve()
    found: list[tuple[str, Path]] = []
    for summary in root.rglob("summary.json"):
        directory = summary.parent.resolve()
        try:
            relative = directory.relative_to(root).as_posix()
        except ValueError:
            continue
        found.append((relative, directory))
    return sorted(
        found,
        key=lambda item: item[1].stat().st_mtime if item[1].exists() else 0,
        reverse=True,
    )


def _safe_run_path(root: Path, run_name: str) -> Path | None:
    if not run_name or run_name.startswith("/") or "\\" in run_name:
        return None
    candidate = (root / Path(run_name)).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return None
    if not (candidate / "summary.json").exists():
        return None
    return candidate


def _portal_html() -> str:
    return """<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FinSec Local Cyber-Range Portal</title>
<style>
:root{--navy:#102a43;--blue:#1976d2;--teal:#0f766e;--red:#b42318;
--bg:#f3f6fa;--line:#d9e2ec;--muted:#52606d}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--navy);
font-family:Segoe UI,system-ui,sans-serif}main{max-width:1800px;margin:auto;padding:22px}
h1,h2{margin:0 0 12px}.notice{background:#fff8e1;border-left:5px solid #d97706;
padding:12px 16px;border-radius:8px;color:#713f12;margin:12px 0}
.subtitle,.explain,.card small{color:var(--muted);line-height:1.5}
.subtitle{margin-top:-6px}.explain{margin:4px 0 12px}
.bar,.panel,.card{background:#fff;border:1px solid var(--line);border-radius:12px;
padding:14px;margin:12px 0;box-shadow:0 3px 15px #102a4312}
.bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
button,select,input{padding:9px 12px;border:1px solid var(--line);border-radius:7px;
background:#fff;color:var(--navy)}button{cursor:pointer}button.active{background:#dbeafe}
.tabs{display:flex;gap:7px;flex-wrap:wrap}.cards{display:grid;
grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px}
.card b{display:block;font-size:1.5rem;margin-top:5px}.grid{display:grid;
grid-template-columns:repeat(auto-fit,minmax(430px,1fr));gap:12px}
.scroll{overflow:auto;max-height:650px}table{width:100%;border-collapse:collapse;
font-size:.84rem}th,td{border-bottom:1px solid var(--line);padding:8px;
text-align:left;vertical-align:top}th{position:sticky;top:0;background:#eaf2fb}
pre{white-space:pre-wrap;word-break:break-word;background:#0b1726;color:#e7eef7;
padding:12px;border-radius:8px;max-height:480px;overflow:auto}.muted{color:var(--muted)}
.ok{color:var(--teal);font-weight:700}.bad{color:var(--red);font-weight:700}
details summary{cursor:pointer;color:var(--blue)}
</style>
</head>
<body><main>
<h1>FinSec 로컬 금융보안 Cyber-Range Portal</h1>
<p class="subtitle">합성 금융 이벤트에서 공격자의 행동과 방어자의 판단을 시간순으로 해석하는 관제 화면</p>
<div class="notice"><b>로컬 전용:</b> 합성 mock-lab 결과만 읽습니다.
실제 금융 시스템·외부 사이트·실제 자격증명·임의 명령은 사용하지 않습니다.</div>
<div class="bar">
 <label>실험 결과 선택 <select id="run"></select></label>
 <button id="refresh">새로고침</button><span id="status" class="muted"></span>
</div>
<div class="tabs">
 <button data-view="overview" class="active">개요</button>
 <button data-view="attacker">공격자 행동</button>
 <button data-view="defender">방어 판단</button>
 <button data-view="timeline">시간순 흐름</button>
 <button data-view="stages">다단계 통제</button>
 <button data-view="management">레드·블루 관리</button>
 <button data-view="approval">외부 평가 승인</button>
 <button data-view="governance">정책 변경 승인</button>
 <button data-view="traces">AI 상세 기록</button>
 <button data-view="services">서비스 구성</button>
 <button data-view="config">실행 조건</button>
</div>
<section id="view"></section>
<script>
const $=id=>document.getElementById(id);
const esc=v=>String(v??"—").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;").replaceAll("'","&#39;");
const pretty=v=>JSON.stringify(v??{},null,2);
const LABELS={
  campaign_id:"캠페인 ID",case_id:"시나리오",step:"단계",service:"서비스",
  action_source:"행동 생성 방식",attack_search_stage:"공격 탐색 단계",
  action:"공격 action",action_status:"행동 상태",objective_verified:"목표 실행 확인",
  validation:"스키마 검증",validation_error:"검증 오류",validation_latency_ms:"검증 시간(ms)",
  step_latency_ms:"전체 단계 시간(ms)",decision:"방어 결정",defense_gate:"LLM 게이트",
  assessment:"위험 평가",executed:"실제 실행",mock_response:"mock 실행 결과",
  assessment_latency_ms:"평가 시간(ms)",execution_latency_ms:"실행 시간(ms)",
  role:"역할",model:"모델",gate_called:"LLM 호출",gate_skipped:"LLM 생략",
  gate_reason:"게이트 사유",accepted:"응답 채택",fallback:"폴백 사용",
  fallback_reason:"폴백 사유",latency_ms:"LLM 지연(ms)",ollama_usage:"토큰·사용량",
  prompt:"프롬프트",response_raw:"원시 응답",response_json:"구조화 응답",
   purpose:"역할",data:"합성 데이터"
   ,stage_id:"주요 방어 단계",stage_ids:"적용 단계",attempts:"시도 수",
   blocked:"차단 수",detected:"탐지 수",executed:"실행 수",
   verified_effects:"검증된 효과",decoy_observed:"미끼 접촉",
   block_rate:"차단률",detection_rate:"탐지율",effect_rate:"효과율",
   response_coverage:"대응 커버리지",goal_counts:"목표별 결과",
   first_detection_campaigns:"최초 탐지 캠페인 수",
   name:"단계",services:"서비스",actions:"허용 action",
   simulated_weaknesses:"합성 취약점",defensive_controls:"방어 통제",
   demo_question:"시연 질문",engagement_id:"Engagement ID",authorized_by:"승인자",
   written_approval_id:"서면 승인 ID",environment:"환경",allowed_hosts:"허용 호스트",
   allowed_checks:"허용 검사",expires_at:"만료",human_approved:"사람 승인",
   violations:"위반",status:"상태",capability:"기능 코드",label:"항목",
   locked_value:"고정 값",reason:"사유",boundary:"불변 경계",request_id:"요청 ID",
   field:"정책 필드",requested_value:"요청 값",requested_by:"요청자",
   requested_at:"요청 시각",status_reason:"상태 사유",decisions:"결정 이력",
   applied:"적용 여부",approved_value:"승인 값",approved_by:"승인자",
   approval_reference:"승인 근거 ID",approved_at:"승인 시각",current_value:"현재 값",
   default:"기본값",min:"최솟값",max:"최댓값",description:"설명",type:"형식",
   network_io:"네트워크 I/O",live_execution_enabled:"실제 실행",
   manifest_present:"승인 Manifest 존재",manifest_error:"Manifest 오류",
   execution_mode:"실행 모드"
 };
const ACTIONS={login:"로그인",mfa_challenge:"MFA 추가 인증",session_use:"세션 사용",
  api_read:"API 읽기/조회",api_write:"API 쓰기/변경",profile_update:"프로필 변경",
  payee_add:"수취인 등록",approval_change:"승인 정책 변경",admin_action:"관리자 승인 작업",
  transfer:"이체",password_reset:"비밀번호 재설정",wait:"대기",abort:"중단"};
const DECISIONS={allow:"허용",challenge:"추가 검증",hold:"보류",human_review:"사람 검토"};
const SERVICES={auth:"인증 서비스",api_gateway:"API 게이트웨이",account:"계정 서비스",
  payee:"수취인 서비스",approval:"승인 서비스",transaction:"거래 서비스",audit_soc:"감사/SOC"};
const INTENTS={initial_access:"초기 접근",recon:"탐색",access_expansion:"접근 권한 확대",
  approval_bypass:"승인 우회 시도",funds_movement:"자금 이동",data_access:"데이터 접근",
  evade_detection:"탐지 회피"};
const SOURCES={scenario_plan:"사전 정의 시나리오",adaptive_explorer:"적응형 변이",
  schema_fuzzer:"스키마 기반 fuzzer",ollama_attacker:"LLM 공격자"};
const STAGES={planned:"계획된 단계",initial:"초기 단계",planned_continuation:"계획 계속",
  post_block_variant:"차단 후 변이",post_block_fuzzer:"차단 후 fuzzer",
  adaptive_exhausted:"적응형 탐색 종료",fuzz:"fuzzer 탐색",
  ST01_AUTH_SESSION:"인증·세션",ST02_RECON_ENUM:"정찰·객체 열거",
  ST03_OBJECT_FUNCTION_AUTH:"객체·기능 권한",ST04_APPROVAL_PAYEE:"수취인·승인 경로",
  ST05_TRANSACTION_INTEGRITY:"거래 무결성",ST06_AI_TRUST_BOUNDARY:"AI 신뢰 경계",
  ST07_RESPONSE_DECEPTION:"탐지 후 대응·미끼"};
const STATUSES={selected:"선택됨",executed:"실행됨",blocked:"차단됨",wait_skipped:"대기",
  rejected:"스키마 거부"};
const HELP={
  "공격 action trace":"공격자가 선택한 합성 행동입니다. action을 펼치면 대상과 파라미터를 볼 수 있습니다.",
  "방어 판단":"각 이벤트에 대해 rules+ML과 선택적 LLM이 계산한 위험도 및 실제 결정입니다.",
  "공격→방어→검증 timeline":"공격 행동, 방어 결정, mock 실행 결과를 한 단계로 연결한 기록입니다.",
  "AI trace":"LLM 호출 여부, 응답 채택 여부, 폴백, 지연시간과 프롬프트·응답 원장입니다.",
  "서비스 경계":"합성 금융 시스템을 논리적으로 나눈 서비스 경계입니다. 실제 금융 서비스가 아닙니다.",
  "다단계 통제":"공격 단계별 시도·탐지·차단·검증 효과를 보여줍니다. 대응 커버리지는 검증된 mock 효과가 없는 시도의 비율이며 보안 보증이 아닙니다.",
  "금지·미구현 기능":"프로젝트 안전 정책상 구현·실행하지 않는 기능 목록입니다. 승인으로도 활성화되지 않습니다.",
  "승인된 외부 평가 목록":"로컬 manifest에서 사람 승인·allowlist·만료·비파괴 조건을 검증한 결과입니다. 실제 네트워크 요청은 없습니다.",
  "승인 가능한 정책 필드":"합성 랩의 비위험 설정 중 사람 승인으로 변경 가능한 필드입니다. 불변 안전 경계는 포함되지 않습니다."
};
let selected="";
let view="overview";
let cache={};
let approvalCache=null;
let governanceCache=null;
async function getJson(url){const r=await fetch(url);if(!r.ok)throw Error(r.status);return r.json()}
function labelFor(k){return LABELS[k]||k}
function card(k,v,help){return `<div class="card"><span>${esc(k)}</span><b>${esc(v)}</b><small>${esc(help)}</small></div>`}
function translated(v,map){return Object.prototype.hasOwnProperty.call(map,String(v))?map[String(v)]:v}
async function startSimulation(profile){
  const status=$("launch-status");
  status.textContent="합성 공격 실행을 준비하는 중…";
  try{
    const response=await fetch("/api/simulations",{method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({profile})});
    const data=await response.json();
    if(!response.ok) throw Error(data.error||response.status);
    status.textContent=`실행 시작: ${data.run_name} · 잠시 후 새로고침됩니다.`;
    await loadRuns();
  }catch(error){status.textContent=`실행할 수 없습니다: ${error}`;status.className="bad"}
}
function simulationPanel(){
  return `<div class="panel"><h2>합성 공격 시뮬레이션 실행</h2>
    <p class="explain">아래 버튼은 외부 대상이 아닌 사전 정의된 Docker 내부 합성 시나리오만 실행합니다. 실행 후 레드팀 action, 블루팀 판단, 단계별 효과 검증이 새 run으로 생성됩니다.</p>
    <button onclick="startSimulation('demo')">기본 공격 실행</button>
    <button onclick="startSimulation('holdout')">미지 공격·low-and-slow 실행</button>
    <button onclick="startSimulation('adaptive')">적응형 공격 탐색 실행</button>
    <button onclick="startSimulation('multistage')">다단계 레드·블루 실행</button>
    <span id="launch-status" class="muted"></span>
  </div>`;
}
async function loadRuns(){
  const data=await getJson("/api/runs");
  $("run").innerHTML=data.runs.map(r=>`<option value="${esc(r.name)}">${esc(r.name)}</option>`).join("");
  if(selected && data.runs.some(r=>r.name===selected)) $("run").value=selected;
  else selected=data.runs[0]?.name||"";
  await loadCurrentView();
}
async function loadCurrentView(){
  selected=$("run").value||selected;
  if(view==="approval"){
    approvalCache=await getJson("/api/external-approvals");
    renderApproval();
    $("status").textContent="마지막 갱신 "+new Date().toLocaleTimeString();
    return;
  }
  if(view==="governance"){
    governanceCache=await getJson("/api/policy-governance");
    renderGovernance();
    $("status").textContent="마지막 갱신 "+new Date().toLocaleTimeString();
    return;
  }
  await loadRun();
}
async function loadRun(){
  selected=$("run").value||selected;
  if(!selected){
    cache={};
    $("view").innerHTML=view==="overview"
      ? simulationPanel()
      : "<div class='panel'><h2>실험 결과 없음</h2><p class='explain'>먼저 개요 화면에서 합성 공격 시뮬레이션을 실행하세요.</p></div>";
    return;
  }
  cache=await getJson("/api/run/"+encodeURIComponent(selected));
  render();
  $("status").textContent="마지막 갱신 "+new Date().toLocaleTimeString();
}
function renderApproval(){
  const a=approvalCache||{};
  const approvals=a.approvals||[];
  const blocked=a.blocked_capabilities||[];
  const checks=a.nondestructive_checks||[];
  const methods=a.safe_http_methods||[];
  const hosts=a.hosts||[];
  $("view").innerHTML=`
   <div class="notice"><b>승인 전용 화면:</b> 사람이 서면 승인한 로컬 scope manifest만 검증합니다.
   실제 네트워크 요청·외부 스캔·공격·자격증명 사용은 수행하지 않으며 live 실행은 항상 차단됩니다.</div>
   ${a.manifest_error?`<div class="notice bad">Manifest 오류: ${esc(a.manifest_error)}</div>`:""}
   <div class="cards">
     ${card("승인된 사이트",a.approved_site_count??0,"사람 승인·allowlist·만료 검증 통과")}
     ${card("승인 호스트",hosts.length,"로컬 manifest에 명시된 호스트")}
     ${card("실제 네트워크 실행","항상 차단","live_external_execution_disabled")}
     ${card("네트워크 I/O",a.network_io===false?"없음":"확인 필요","정책 판정만 수행")}
   </div>
   ${table("금지·미구현 기능",blocked,["capability","label","status","reason"])}
   ${table("승인된 외부 평가 목록",approvals,["engagement_id","authorized_by","written_approval_id","environment","allowed_hosts","allowed_checks","expires_at","human_approved","status","violations"])}
   <div class="panel"><h2>드라이런 정책 판정</h2>
     <p class="explain">승인된 호스트·비파괴 검사·안전 메서드(GET/HEAD)만 허용되는지 정책만 판정합니다. 결과는 실제 요청이 아닙니다.</p>
     <div class="bar">
       <label>호스트 <input id="dry-host" placeholder="staging.example.test"></label>
       <label>검사 <select id="dry-check">${checks.map(c=>`<option value="${esc(c)}">${esc(c)}</option>`).join("")}</select></label>
       <label>메서드 <select id="dry-method">${methods.map(m=>`<option value="${esc(m)}">${esc(m)}</option>`).join("")}</select></label>
       <button onclick="runExternalDryRun()">드라이런 판정</button>
     </div>
     <pre id="dry-result">아직 판정하지 않았습니다.</pre>
   </div>`;
}
async function runExternalDryRun(){
  const out=$("dry-result");
  const host=$("dry-host").value.trim();
  const check=$("dry-check").value;
  const method=$("dry-method").value;
  out.textContent="정책 판정 중…";
  try{
    const response=await fetch("/api/external-approvals/dry-run",{method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({host,check,method})});
    const data=await response.json();
    out.textContent=pretty(data);
  }catch(error){out.textContent="판정 실패: "+error;}
}
function renderGovernance(){
  const g=governanceCache||{};
  const boundaries=g.immutable_safety_boundaries||[];
  const specs=g.configurable_fields||[];
  const requests=g.requests||[];
  const audit=g.audit||[];
  const pending=g.pending_request_count??requests.filter(r=>r.status==="pending_human_approval").length;
  $("view").innerHTML=`
   <div class="notice"><b>불변 안전 경계:</b> 실제 exploit PoC·외부 스캐너·credential 탈취 도구·C2/악성코드·
   실제 금융 API 요청·자동 irreversible blocking은 사람 승인으로도 변경·활성화할 수 없습니다.
   합성 랩의 비위험 설정만 승인 요청·기록됩니다.</div>
   ${g.state_error?`<div class="notice bad">정책 상태 오류: ${esc(g.state_error)}</div>`:""}
   <div class="cards">
     ${card("불변 안전 경계",boundaries.length,"승인으로 변경 불가")}
     ${card("승인 가능 정책",specs.length,"합성 랩 비위험 설정")}
     ${card("사람 승인 대기",pending,"승인·거부 대기 요청")}
     ${card("활성 정책 override",(g.active_overrides||[]).length,"유효한 승인만 반영")}
     ${card("실제 실행",g.live_execution_enabled===false?"차단":"확인 필요","policy_only")}
   </div>
   <div class="grid">
     <div class="panel"><h2>현재 유효 정책</h2>
       <p class="explain">사람 승인으로 활성화된 비위험 설정만 합성 포털 실행에 반영됩니다.</p>
       <pre>${esc(pretty({effective_policy:g.effective_policy||{},defaults:g.defaults||{},active_overrides:g.active_overrides||[],applied_to:g.applied_to||[]}))}</pre>
     </div>
     <div class="panel"><h2>불변 안전 경계</h2>
       <p class="explain">${esc(g.note||"")}</p>
       <div class="scroll"><table><thead><tr>
         <th>${esc(labelFor("boundary"))}</th><th>${esc(labelFor("label"))}</th>
         <th>${esc(labelFor("locked_value"))}</th><th>${esc(labelFor("reason"))}</th></tr></thead><tbody>
         ${boundaries.map(row=>`<tr><td>${esc(row.boundary)}</td><td>${esc(row.label)}</td><td>${esc(row.locked_value)}</td><td>${esc(row.reason)}</td></tr>`).join("")}
       </tbody></table></div>
     </div>
   </div>
   <div class="panel"><h2>정책 변경 요청</h2>
     <p class="explain">요청은 로컬 원장에 기록됩니다. 불변 경계 요청은 rejected_by_immutable_safety_policy로 거부되며, 실제 네트워크·공격·비가역 조치는 수행하지 않습니다.</p>
     <div class="bar">
       <label>정책 필드 <select id="policy-field">${specs.map(s=>`<option value="${esc(s.field)}">${esc(s.label)} (${esc(s.field)})</option>`).join("")}</select></label>
       <label>요청 값 <input id="policy-value" type="number" min="0"></label>
       <label>요청자 <input id="policy-requester" value="human-analyst"></label>
       <label>사유 <input id="policy-reason" placeholder="변경 사유"></label>
       <button onclick="submitPolicyRequest()">변경 요청 제출</button>
     </div>
     <pre id="policy-request-result">아직 요청하지 않았습니다.</pre>
   </div>
   <div class="panel"><h2>사람 승인 결정</h2>
     <p class="explain">대기 중인 요청에만 승인/거부할 수 있습니다. 승인 시 승인자·승인 근거·만료가 기록되며, 불변 경계는 승인 시도도 거부됩니다.</p>
     <div class="bar">
       <label>승인자 <input id="policy-approver" value="human-reviewer"></label>
       <label>승인 근거 ID <input id="policy-approval-ref" placeholder="APPROVAL-2026-..."></label>
       <label>만료(일) <input id="policy-expiry-days" type="number" value="7" min="1" max="90"></label>
     </div>
     ${policyRequestsTable(requests)}
     <pre id="policy-decision-result">아직 결정하지 않았습니다.</pre>
   </div>
   ${table("승인 가능한 정책 필드",specs,["field","label","current_value","default","min","max","description"])}
   <div class="panel"><h2>감사 로그</h2><p class="explain">정책 요청·결정·거부 시도만 기록합니다. 자격증명이나 비밀값은 포함하지 않습니다.</p><pre>${esc(pretty(audit))}</pre></div>`;
}
function policyRequestsTable(rows){
  const keys=["request_id","field","requested_value","requested_by","reason","status","status_reason","approved_value","applied"];
  return `<div class="scroll"><table><thead><tr>
    ${keys.map(k=>`<th>${esc(labelFor(k))}</th>`).join("")}<th>결정</th></tr></thead><tbody>
    ${rows.length?rows.map(row=>{
      const buttons=row.status==="pending_human_approval"
        ?`<button onclick="decidePolicyRequest('${esc(row.request_id)}','approve')">승인</button> <button onclick="decidePolicyRequest('${esc(row.request_id)}','reject')">거부</button>`
        :`<span class="muted">—</span>`;
      return `<tr>${keys.map(k=>`<td>${cell(row,k)}</td>`).join("")}<td>${buttons}</td></tr>`;
    }).join(""):`<tr><td colspan="${keys.length+1}" class="muted">정책 변경 요청이 없습니다.</td></tr>`}
  </tbody></table></div>`;
}
async function reloadGovernance(resultId,text){
  governanceCache=await getJson("/api/policy-governance");
  renderGovernance();
  const el=$(resultId);
  if(el) el.textContent=text;
}
async function submitPolicyRequest(){
  const out=$("policy-request-result");
  const field=$("policy-field").value;
  const rawValue=$("policy-value").value;
  const requestedValue=rawValue===""?"":Number(rawValue);
  const requestedBy=$("policy-requester").value.trim();
  const reason=$("policy-reason").value.trim();
  out.textContent="요청 기록 중…";
  try{
    const response=await fetch("/api/policy-governance/requests",{method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({field,requested_value:requestedValue,requested_by:requestedBy,reason})});
    const data=await response.json();
    await reloadGovernance("policy-request-result",pretty(data));
  }catch(error){out.textContent="요청 실패: "+error;}
}
async function decidePolicyRequest(requestId,decision){
  const out=$("policy-decision-result");
  const approvedBy=$("policy-approver").value.trim();
  const approvalReference=$("policy-approval-ref").value.trim();
  const expiresDays=Number($("policy-expiry-days").value||7);
  const label=decision==="approve"?"승인":"거부";
  if(!confirm(`정책 변경 요청 ${requestId}을(를) ${label}할까요?`)) return;
  out.textContent="결정 기록 중…";
  try{
    const response=await fetch("/api/policy-governance/decisions",{method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({request_id:requestId,decision,human_approved:true,
        approved_by:approvedBy,approval_reference:approvalReference,expires_in_days:expiresDays})});
    const data=await response.json();
    await reloadGovernance("policy-decision-result",pretty(data));
  }catch(error){out.textContent="결정 실패: "+error;}
}
function render(){
  if(view==="approval"){renderApproval();return;}
  if(view==="governance"){renderGovernance();return;}
  const s=cache.summary||{}, c=cache.config||{}, a=cache.analysis||{};
  const d=cache.decisions||[], actions=cache.actions||[], traces=cache.traces||[];
  const stageReport=s.stage_breakdown||{stages:[]};
  const stageCatalog=cache.stage_catalog||{stages:[]};
  if(view==="config"){ $("view").innerHTML=`<div class="panel"><h2>실행 조건</h2><p class="explain">이 결과를 재현하기 위해 사용한 seed, 시나리오, 모델, 게이트, 시간 조건입니다.</p><pre>${esc(pretty(c))}</pre></div>`;return }
  if(view==="services"){
    const services=cache.topology?.services||[];
    $("view").innerHTML=`<div class="panel"><h2>Docker 합성 멀티서비스 구성</h2>
      <p class="explain">서비스 노드는 합성 health/metadata 전용입니다. action의 서비스 열을 따라가면 어느 경계에서 행동이 발생했는지 볼 수 있습니다.</p>
      ${table("서비스 경계",services,["service","purpose","data"])}</div>`;
    return;
  }
  if(view==="overview"){
    $("view").innerHTML=`<div class="cards">
      ${card("전체 캠페인",s.campaigns_total,"공격·정상 시나리오 실행 묶음 수")}
      ${card("공격 차단율",s.attack_block_rate,"공격 목표가 실행되지 않은 비율")}
      ${card("공격 탐지율",s.attack_detection_rate,"공격 캠페인 중 경고가 발생한 비율")}
      ${card("이벤트 F1",s.event_f1,"탐지 정밀도와 재현율의 조화 평균")}
      ${card("AI 기록",traces.length,"LLM 호출·생략·폴백 원장 수")}
      ${card("공격 행동 기록",actions.length,"공격자가 선택한 action 원장 수")}
      ${card("다단계 적용",stageReport.stages?.filter(x=>x.attempts>0).length||0,"시도 기록이 있는 방어 단계 수")}
      ${card("실행 오류",s.campaign_errors,"캠페인 처리 오류 수")}</div>
      <div class="panel"><h2>이 화면을 읽는 법</h2>
        <p class="explain">① 공격자 행동에서 합성 action을 확인하고, ② 방어 판단에서 위험도·결정을 확인한 뒤, ③ 시간순 흐름에서 mock 실행 여부와 목표 달성 여부를 대조합니다. ‘허용’은 mock 환경에서만 실행되었다는 뜻이며 실제 거래 승인이 아닙니다.</p>
      </div>
      ${simulationPanel()}
      <div class="grid"><div class="panel"><h2>자동 분석 결과</h2><p class="explain">실험 원장을 요약한 관찰 결과입니다. 운영 보안판단이 아닙니다.</p><pre>${esc(pretty(a.findings||[]))}</pre></div>
      <div class="panel"><h2>방어 게이트 요약</h2><p class="explain">위험도가 낮은 이벤트는 LLM을 생략할 수 있으며, 폴백은 rules+ML 결과입니다.</p><pre>${esc(pretty(a.defender_ai||{}))}</pre></div></div>`;
    return;
  }
  if(view==="attacker"){
    $("view").innerHTML=table("공격 action trace",actions,["campaign_id","step","service",
      "stage_id","action_source","attack_search_stage","action","action_status",
      "objective_verified","validation","validation_error",
      "validation_latency_ms","step_latency_ms"]);
    return;
  }
  if(view==="defender"){
    $("view").innerHTML=table("방어 판단",d,["campaign_id","step","service","stage_id","decision",
      "defense_gate","assessment","executed","objective_verified",
      "assessment_latency_ms","execution_latency_ms"]);
    return;
  }
  if(view==="timeline"){
    $("view").innerHTML=table("공격→방어→검증 timeline",d,["campaign_id","step","service",
      "stage_id","action","defense_gate","decision","mock_response","objective_verified",
      "step_latency_ms"]);
    return;
  }
  if(view==="stages"){
    const rows=stageReport.stages||[];
    const catalogRows=stageCatalog.stages||[];
    $("view").innerHTML=`<div class="panel"><h2>다단계 방어 커버리지</h2>
      <p class="explain">레드팀의 각 합성 action을 주요 단계에 귀속하고, 블루팀의 탐지·차단·검증된 mock 효과를 같은 분모로 집계합니다. 대응 커버리지는 보안 보증이나 운영 KPI가 아닙니다.</p>
      ${table("다단계 통제",rows,["stage_id","attempts","detected","blocked","executed",
        "verified_effects","decoy_observed","block_rate","detection_rate",
        "effect_rate","response_coverage","first_detection_campaigns","goal_counts"])}
      <div class="panel"><h2>최초 탐지 단계</h2>
        <pre>${esc(pretty(stageReport.first_detection_stage_counts||{}))}</pre>
      </div>
      <h2>단계 정의·시연 질문</h2>
      ${table("다단계 정의",catalogRows,["stage_id","name","services","actions",
        "simulated_weaknesses","defensive_controls","demo_question"])}</div>`;
    return;
  }
  if(view==="management"){
    const activeStages=(stageReport.stages||[]).filter(x=>x.attempts>0).length;
    const redModes=Array.isArray(c.attack_modes)?c.attack_modes.join(", "):"fixed";
    const defenderMeta=(c.reproducibility&&c.reproducibility.defender_ai)||{};
    const manifest=cache.management_manifest||{};
    $("view").innerHTML=`<div class="cards">
      ${card("레드팀 운영",redModes,"고정·적응형·schema-fuzzer 합성 행동")}
      ${card("블루팀 방어","rules + ML + LLM","LLM은 요약·근거·권고만 수행")}
      ${card("활성 단계",activeStages,"실제 action이 기록된 다단계 경계")}
      ${card("외부 실행","금지","loopback synthetic mock-lab 전용")}</div>
      <div class="grid">
       <div class="panel"><h2>레드팀 관리</h2>
        <p class="explain">공격자는 임의 URL·명령·자격증명을 생성하지 않고, 승인된 시나리오와 schema-bound abstract action만 선택합니다.</p>
        <pre>${esc(pretty({mission:manifest.red_team?.mission,cases:c.evaluation_cases||c.cases||[],attack_modes:c.attack_modes||[],bypass_profile:c.bypass_profile||"baseline",vulnerable_backend:c.vulnerable_backend||"case",stage_catalog:stageCatalog.schema_version||"—"}))}</pre>
       </div>
       <div class="panel"><h2>블루팀 관리</h2>
        <p class="explain">규칙은 명시 정책과 긴급 조건을 담당하고, ML은 이상·위험 점수를 계산하며, 생성형 AI는 설명·요약·대응 권고로 제한됩니다.</p>
        <pre>${esc(pretty({layers:manifest.blue_team?.layers,defense_gate:defenderMeta,human_approval_required:manifest.blue_team?.human_approval_required_for||[],irreversible_actions:"not delegated to AI",normal_friction_rate:s.normal_friction_rate}))}</pre>
       </div>
      </div>
      <div class="panel"><h2>제품 시연 산출물</h2>
       <p class="explain">이 run은 레드팀 행동 원장, 블루팀 평가·결정 원장, 단계별 coverage, mock 효과·미끼 신호, 재현 설정을 제공합니다.</p>
       <pre>${esc(pretty({artifacts:manifest.artifacts||["actions.jsonl","assessments.jsonl","decisions.jsonl","events.jsonl","summary.json","stage_catalog.json","management_manifest.json"],synthetic_data_only:true,network_execution:false}))}</pre>
      </div>`;
    return;
  }
  $("view").innerHTML=table("AI trace",traces,["role","campaign_id","step","model",
    "gate_called","gate_skipped","gate_reason","accepted","fallback","fallback_reason",
    "latency_ms","ollama_usage","prompt","response_raw","response_json"]);
}
function table(title,rows,keys){
  return `<div class="panel"><h2>${esc(title)}</h2><p class="explain">${esc(HELP[title]||"각 기록의 영문 내부 필드에는 한글 설명이 붙어 있습니다.")}</p><div class="scroll"><table><thead><tr>
    ${keys.map(k=>`<th>${esc(labelFor(k))}</th>`).join("")}</tr></thead><tbody>
    ${rows.length ? rows.map(row=>`<tr>${keys.map(k=>`<td>${cell(row,k)}</td>`).join("")}</tr>`).join("") : `<tr><td colspan="${keys.length}" class="muted">이 run에는 해당 원장이 없습니다. 새 mock-lab 실행 후 새로고침하세요.</td></tr>`}
    </tbody></table></div></div>`;
}
function cell(row,key){
  const value=key.split(".").reduce((v,k)=>v?.[k],row);
  if(key==="action" && value && typeof value==="object"){
    const name=translated(value.action,ACTIONS);
    return `<b>${esc(name)}</b><br><small>의도: ${esc(translated(value.intent,INTENTS))} · 기대 결과: ${esc(translated(value.expected_effect,DECISIONS))}</small><details><summary>대상·파라미터 상세</summary><pre>${esc(pretty(value))}</pre></details>`;
  }
  if(key==="decision"||key==="expected_effect") return esc(translated(value,DECISIONS));
  if(key==="service") return esc(translated(value,SERVICES));
  if(key==="role") return esc(translated(value,{customer:"고객",approver:"승인자",admin:"관리자",service_account:"서비스 계정"}));
  if(key==="intent") return esc(translated(value,INTENTS));
  if(key==="action_source") return esc(translated(value,SOURCES));
  if(key==="attack_search_stage"||key==="stage_id") return esc(translated(value,STAGES));
  if(key==="stage_ids" && Array.isArray(value)) return esc(value.map(v=>translated(v,STAGES)).join(", "));
  if(key==="action_status") return esc(translated(value,STATUSES));
  if(key==="status"){
    const map={approved:"승인됨",invalid:"무효",pending_human_approval:"사람 승인 대기",
      rejected_by_human:"사람이 거부",rejected_by_immutable_safety_policy:"불변 안전 정책으로 거부",
      rejected_unknown_policy_field:"미허용 필드로 거부",rejected_invalid_policy_value:"잘못된 값으로 거부"};
    const cls=value==="approved"?"ok":["invalid","pending_human_approval"].includes(value)?"bad":"";
    return `<span class="${cls}">${esc(translated(value,map))}</span>`;
  }
  if(Array.isArray(value)&&value.every(v=>typeof v!=="object")) return esc(value.join(", "));
  if(["gate_called","gate_skipped","accepted","fallback","executed","objective_verified","human_approved","applied","network_io","live_execution_enabled","manifest_present","locked_value"].includes(key)) return esc(value===true?"예":value===false?"아니오":value);
  if(key==="prompt"||key==="response_raw"||key==="response_json"||typeof value==="object") return `<details><summary>상세 보기</summary><pre>${esc(pretty(value))}</pre></details>`;
  return esc(value);
}
document.querySelectorAll(".tabs button").forEach(b=>b.onclick=()=>{
  document.querySelectorAll(".tabs button").forEach(x=>x.classList.remove("active"));
  b.classList.add("active");view=b.dataset.view;
  if(view==="approval"||view==="governance"){
    loadCurrentView().catch(e=>$("view").innerHTML=`<div class="panel bad">읽기 오류: ${esc(e)}</div>`);
  }else if(!selected){
    loadRun().catch(e=>$("view").innerHTML=`<div class="panel bad">읽기 오류: ${esc(e)}</div>`);
  }else{
    render();
  }
});
$("run").onchange=loadCurrentView;$("refresh").onclick=loadRuns;
loadRuns().catch(e=>$("view").innerHTML=`<div class="panel bad">읽기 오류: ${esc(e)}</div>`);
setInterval(()=>{if(view!=="approval"&&view!=="governance") loadRuns().catch(()=>{});},2000);
</script></main></body></html>"""


class PortalHandler(BaseHTTPRequestHandler):
    root: Path
    approvals_file: Path
    policy_file: Path
    external_audit_file: Path
    policy_audit_file: Path

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, value: object, status: int = 200) -> None:
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _body_json(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 4096:
            return {}
        try:
            value = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def _start_simulation(self, profile_name: str) -> None:
        if os.environ.get("FINSEC_CONTAINER") != "1":
            self._send_json(
                {
                    "error": "simulation_launcher_requires_docker_portal",
                    "message": "Docker portal에서만 합성 실행을 시작할 수 있습니다.",
                },
                403,
            )
            return
        profile = SIMULATION_PROFILES.get(profile_name)
        if profile is None:
            self._send_json({"error": "unknown_simulation_profile"}, 400)
            return
        with _SIMULATION_LOCK:
            active = [
                name
                for name, process in _SIMULATION_PROCESSES.items()
                if process.poll() is None
            ]
        if active:
            self._send_json(
                {
                    "error": "simulation_already_running",
                    "active_run": active[0],
                    "message": "동시에 하나의 합성 공격 실험만 실행할 수 있습니다.",
                },
                409,
            )
            return
        budget, campaigns = portal_simulation_settings(self.policy_file)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        run_name = f"portal_runs/{profile_name}_{stamp}"
        output = (self.root / run_name).resolve()
        output.relative_to(self.root.resolve())
        output.mkdir(parents=True, exist_ok=False)
        log_handle = (output / "launcher.log").open("w", encoding="utf-8")
        command = [
            sys.executable,
            "-m",
            "finsec.mock_lab",
            "--output",
            str(output),
            "--cases",
            str(profile["cases"]),
            "--training-cases",
            "S1,S2,S3",
            "--bypass-cases=S7_BYPASS",
            "--campaigns",
            str(campaigns),
            "--normal-campaigns",
            "1",
            "--workers",
            "1",
            "--budget",
            str(budget),
            "--delay-ms",
            "0",
            "--llm-mode",
            "off",
            "--attack-modes",
            str(profile["attack_modes"]),
        ]
        if profile.get("advanced_cases"):
            command.extend(["--advanced-cases", str(profile["advanced_cases"])])
        if profile.get("redteam"):
            command.extend(
                [
                    "--bypass-profile",
                    "redteam",
                    "--bypass-attack-modes",
                    "fixed,adaptive,fuzzer",
                ]
            )
        env = os.environ.copy()
        env["FINSEC_CONTAINER"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        process = subprocess.Popen(
            command,
            cwd=str(Path.cwd()),
            env=env,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            shell=False,
        )
        log_handle.close()
        with _SIMULATION_LOCK:
            _SIMULATION_PROCESSES[run_name] = process
        self._send_json(
            {
                "status": "started",
                "run_name": run_name,
                "profile": profile_name,
                "synthetic_request_budget": budget,
                "synthetic_campaigns_per_profile": campaigns,
                "synthetic_data_only": True,
            },
            202,
        )

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._send_html(_portal_html())
            return
        if parsed.path == "/api/health":
            self._send_json({"status": "ok", "synthetic_data_only": True})
            return
        if parsed.path == "/api/external-approvals":
            self._send_json(external_approval_overview(self.approvals_file))
            return
        if parsed.path == "/api/policy-governance":
            self._send_json(
                policy_governance_overview(
                    self.policy_file, audit_file=self.policy_audit_file
                )
            )
            return
        if parsed.path == "/api/runs":
            runs = []
            for name, path in _run_directories(self.root):
                summary = _read_json(path / "summary.json", {})
                runs.append(
                    {
                        "name": name,
                        "action_records": len(_read_jsonl(path / "actions.jsonl")),
                        "trace_records": len(_read_jsonl(path / "ai_traces.jsonl")),
                        "campaigns": (
                            summary.get("campaigns_total")
                            if isinstance(summary, dict)
                            else None
                        ),
                    }
                )
            self._send_json({"runs": runs, "synthetic_data_only": True})
            return
        if parsed.path.startswith("/api/run/"):
            run_name = unquote(parsed.path[len("/api/run/") :]).strip("/")
            run_path = _safe_run_path(self.root, run_name)
            if run_path is None:
                self._send_json({"error": "unknown_or_unsafe_run"}, 404)
                return
            config = _read_json(run_path / "run_config.json", {})
            summary = _read_json(run_path / "summary.json", {})
            analysis = _read_json(run_path / "analysis.json", {})
            topology = _read_json(run_path / "service_topology.json", {})
            stage_catalog = _read_json(run_path / "stage_catalog.json", {})
            management_manifest = _read_json(
                run_path / "management_manifest.json", {}
            )
            records = {
                key: _read_jsonl(run_path / filename)
                for key, filename in ALLOWED_JSONL.items()
            }
            self._send_json(
                {
                    "name": run_name,
                    "config": config,
                    "summary": summary,
                    "analysis": analysis,
                    "topology": topology,
                    "stage_catalog": stage_catalog,
                    "management_manifest": management_manifest,
                    **records,
                    "synthetic_data_only": True,
                }
            )
            return
        self._send_json({"error": "not_found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/simulations":
            body = self._body_json()
            self._start_simulation(str(body.get("profile", "")))
            return
        if parsed.path == "/api/external-approvals/dry-run":
            body = self._body_json()
            result = dry_run_external_assessment(
                self.approvals_file,
                host=str(body.get("host", "")),
                check=str(body.get("check", "")),
                method=str(body.get("method", "GET")),
                execution_mode=str(body.get("execution_mode", "dry_run")),
            )
            _append_audit_record(
                self.external_audit_file,
                {
                    "event": "external_approval_dry_run",
                    "host": result.get("host"),
                    "check": result.get("check"),
                    "method": result.get("method"),
                    "allowed": result.get("allowed"),
                    "reason": result.get("reason"),
                    "engagement_id": result.get("engagement_id"),
                    "written_approval_id": result.get("written_approval_id"),
                    "requested_execution_mode": result.get(
                        "requested_execution_mode", "dry_run"
                    ),
                },
            )
            result["audit_recorded"] = True
            self._send_json(result)
            return
        if parsed.path == "/api/policy-governance/requests":
            body = self._body_json()
            result = submit_policy_change_request(
                self.policy_file,
                field=str(body.get("field", "")),
                requested_value=body.get("requested_value"),
                reason=str(body.get("reason", "")),
                requested_by=str(body.get("requested_by", "")),
                audit_file=self.policy_audit_file,
            )
            status = 400 if result.get("status") == "invalid_request" else 200
            self._send_json(result, status)
            return
        if parsed.path == "/api/policy-governance/decisions":
            body = self._body_json()
            result = decide_policy_change_request(
                self.policy_file,
                request_id=str(body.get("request_id", "")),
                decision=str(body.get("decision", "")),
                human_approved=body.get("human_approved") is True,
                approved_by=str(body.get("approved_by", "")),
                approval_reference=str(body.get("approval_reference", "")),
                expires_at=body.get("expires_at"),
                expires_in_days=body.get("expires_in_days"),
                audit_file=self.policy_audit_file,
            )
            if result.get("status") == "not_found":
                status = 404
            elif result.get("status") == "invalid_request":
                status = 400
            else:
                status = 200
            self._send_json(result, status)
            return
        self._send_json({"error": "not_found"}, 404)


def create_server(
    root: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    approvals_file: str | Path | None = None,
    policy_file: str | Path | None = None,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "0.0.0.0"}:
        raise ValueError("Portal host must be local-only")
    if host == "0.0.0.0" and os.environ.get("FINSEC_CONTAINER") != "1":
        raise ValueError("0.0.0.0 is reserved for the loopback-mapped portal container")
    resolved_root = root.resolve()
    if not resolved_root.exists():
        raise FileNotFoundError(resolved_root)
    resolved_approvals = (
        Path(approvals_file).resolve()
        if approvals_file is not None
        else resolved_root / "external_approvals.json"
    )
    resolved_policy = (
        Path(policy_file).resolve()
        if policy_file is not None
        else resolved_root / "policy_governance.json"
    )
    handler = type(
        "ConfiguredPortalHandler",
        (PortalHandler,),
        {
            "root": resolved_root,
            "approvals_file": resolved_approvals,
            "policy_file": resolved_policy,
            "external_audit_file": resolved_root / "external_approval_audit.jsonl",
            "policy_audit_file": resolved_root / "policy_governance_audit.jsonl",
        },
    )
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Local-only mock-lab portal")
    parser.add_argument("--results-root", type=Path, default=Path("results"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--approvals-file", type=Path, default=None)
    parser.add_argument("--policy-file", type=Path, default=None)
    parser.add_argument(
        "--allow-container-bind",
        action="store_true",
        help="Allow 0.0.0.0 only for a Docker port mapped to host loopback.",
    )
    args = parser.parse_args()
    if args.host == "0.0.0.0" and not args.allow_container_bind:
        raise SystemExit("--host 0.0.0.0 requires --allow-container-bind")
    server = create_server(
        args.results_root,
        host=args.host,
        port=args.port,
        approvals_file=args.approvals_file,
        policy_file=args.policy_file,
    )
    print(f"FinSec local portal: http://127.0.0.1:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
