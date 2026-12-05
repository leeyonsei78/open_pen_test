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
}
_SIMULATION_PROCESSES: dict[str, subprocess.Popen] = {}
_SIMULATION_LOCK = threading.Lock()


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
button,select{padding:9px 12px;border:1px solid var(--line);border-radius:7px;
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
 <button data-view="traces">AI 상세 기록</button>
 <button data-view="services">서비스 구성</button>
 <button data-view="config">실행 조건</button>
</div>
<section id="view"></section>
<script>
const $=id=>document.getElementById(id);
const esc=v=>String(v??"—").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;");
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
  adaptive_exhausted:"적응형 탐색 종료",fuzz:"fuzzer 탐색"};
const STATUSES={selected:"선택됨",executed:"실행됨",blocked:"차단됨",wait_skipped:"대기",
  rejected:"스키마 거부"};
const HELP={
  "공격 action trace":"공격자가 선택한 합성 행동입니다. action을 펼치면 대상과 파라미터를 볼 수 있습니다.",
  "방어 판단":"각 이벤트에 대해 rules+ML과 선택적 LLM이 계산한 위험도 및 실제 결정입니다.",
  "공격→방어→검증 timeline":"공격 행동, 방어 결정, mock 실행 결과를 한 단계로 연결한 기록입니다.",
  "AI trace":"LLM 호출 여부, 응답 채택 여부, 폴백, 지연시간과 프롬프트·응답 원장입니다.",
  "서비스 경계":"합성 금융 시스템을 논리적으로 나눈 서비스 경계입니다. 실제 금융 서비스가 아닙니다."
};
let selected="";
let view="overview";
let cache={};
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
    <p class="explain">아래 버튼은 외부 대상이 아닌 사전 정의된 Docker 내부 합성 시나리오만 실행합니다. 실행 후 공격자의 action 선택과 방어자의 차단·보류·사람 검토 결과가 새 run으로 생성됩니다.</p>
    <button onclick="startSimulation('demo')">기본 공격 실행</button>
    <button onclick="startSimulation('holdout')">미지 공격·low-and-slow 실행</button>
    <button onclick="startSimulation('adaptive')">적응형 공격 탐색 실행</button>
    <span id="launch-status" class="muted"></span>
  </div>`;
}
async function loadRuns(){
  const data=await getJson("/api/runs");
  $("run").innerHTML=data.runs.map(r=>`<option value="${esc(r.name)}">${esc(r.name)}</option>`).join("");
  if(selected && data.runs.some(r=>r.name===selected)) $("run").value=selected;
  else selected=data.runs[0]?.name||"";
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
function render(){
  const s=cache.summary||{}, c=cache.config||{}, a=cache.analysis||{};
  const d=cache.decisions||[], actions=cache.actions||[], traces=cache.traces||[];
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
      "action_source","attack_search_stage","action","action_status",
      "objective_verified","validation","validation_error",
      "validation_latency_ms","step_latency_ms"]);
    return;
  }
  if(view==="defender"){
    $("view").innerHTML=table("방어 판단",d,["campaign_id","step","service","decision",
      "defense_gate","assessment","executed","objective_verified",
      "assessment_latency_ms","execution_latency_ms"]);
    return;
  }
  if(view==="timeline"){
    $("view").innerHTML=table("공격→방어→검증 timeline",d,["campaign_id","step","service",
      "action","defense_gate","decision","mock_response","objective_verified",
      "step_latency_ms"]);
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
  if(key==="attack_search_stage") return esc(translated(value,STAGES));
  if(key==="action_status") return esc(translated(value,STATUSES));
  if(["gate_called","gate_skipped","accepted","fallback","executed","objective_verified"].includes(key)) return esc(value===true?"예":value===false?"아니오":value);
  if(key==="prompt"||key==="response_raw"||key==="response_json"||typeof value==="object") return `<details><summary>상세 보기</summary><pre>${esc(pretty(value))}</pre></details>`;
  return esc(value);
}
document.querySelectorAll(".tabs button").forEach(b=>b.onclick=()=>{
  document.querySelectorAll(".tabs button").forEach(x=>x.classList.remove("active"));
  b.classList.add("active");view=b.dataset.view;render();
});
$("run").onchange=loadRun;$("refresh").onclick=loadRuns;
loadRuns().catch(e=>$("view").innerHTML=`<div class="panel bad">읽기 오류: ${esc(e)}</div>`);
setInterval(()=>loadRuns().catch(()=>{}),2000);
</script></main></body></html>"""


class PortalHandler(BaseHTTPRequestHandler):
    root: Path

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
            "1",
            "--normal-campaigns",
            "1",
            "--workers",
            "1",
            "--budget",
            "20",
            "--delay-ms",
            "0",
            "--llm-mode",
            "off",
            "--attack-modes",
            str(profile["attack_modes"]),
        ]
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
                    **records,
                    "synthetic_data_only": True,
                }
            )
            return
        self._send_json({"error": "not_found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/simulations":
            self._send_json({"error": "not_found"}, 404)
            return
        body = self._body_json()
        self._start_simulation(str(body.get("profile", "")))


def create_server(
    root: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "0.0.0.0"}:
        raise ValueError("Portal host must be local-only")
    if host == "0.0.0.0" and os.environ.get("FINSEC_CONTAINER") != "1":
        raise ValueError("0.0.0.0 is reserved for the loopback-mapped portal container")
    resolved_root = root.resolve()
    if not resolved_root.exists():
        raise FileNotFoundError(resolved_root)
    handler = type("ConfiguredPortalHandler", (PortalHandler,), {"root": resolved_root})
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Local-only mock-lab portal")
    parser.add_argument("--results-root", type=Path, default=Path("results"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--allow-container-bind",
        action="store_true",
        help="Allow 0.0.0.0 only for a Docker port mapped to host loopback.",
    )
    args = parser.parse_args()
    if args.host == "0.0.0.0" and not args.allow_container_bind:
        raise SystemExit("--host 0.0.0.0 requires --allow-container-bind")
    server = create_server(args.results_root, host=args.host, port=args.port)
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
