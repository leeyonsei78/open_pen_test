"""Build a standalone, filterable mock-lab attack/defense dashboard."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any


def _load_json(path: Path, default: Any) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _load_csv(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def build(input_dir: Path, output: Path) -> Path:
    summary = _load_json(input_dir / "summary.json", {})
    config = _load_json(input_dir / "run_config.json", {})
    analysis = _load_json(input_dir / "analysis.json", {})
    actions = _load_jsonl(input_dir / "actions.jsonl")
    decisions = _load_jsonl(input_dir / "decisions.jsonl")
    traces = _load_jsonl(input_dir / "ai_traces.jsonl")
    campaigns = _load_csv(input_dir / "campaigns.csv")
    data = {
        "summary": summary,
        "config": config,
        "analysis": analysis,
        "actions": actions,
        "decisions": decisions,
        "traces": traces,
        "campaigns": campaigns,
    }
    embedded = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FinSec Mock-Lab 공격·방어 관찰 화면</title>
<style>
:root {{ --navy:#102a43; --blue:#1976d2; --mint:#0f766e; --red:#b42318;
  --bg:#f3f6fa; --line:#d9e2ec; --muted:#52606d; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--navy);
  font-family:"Segoe UI",system-ui,sans-serif; }}
main {{ max-width:1700px; margin:auto; padding:24px; }}
h1,h2 {{ margin-top:0; }}
.banner {{ background:#fff8e1; border-left:5px solid #d97706; padding:12px 16px;
  border-radius:8px; color:#713f12; }}
.toolbar,.panel {{ background:white; border:1px solid var(--line); border-radius:12px;
  padding:16px; margin:14px 0; box-shadow:0 3px 15px #102a4312; }}
.toolbar {{ display:flex; gap:12px; flex-wrap:wrap; align-items:center; }}
select,input {{ padding:9px; border:1px solid var(--line); border-radius:7px; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(165px,1fr)); gap:12px; }}
.card {{ background:white; border:1px solid var(--line); border-radius:12px; padding:16px; }}
.card b {{ display:block; font-size:1.55rem; margin-top:5px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(420px,1fr)); gap:14px; }}
.scroll {{ overflow:auto; max-height:620px; }}
table {{ width:100%; border-collapse:collapse; font-size:.85rem; }}
th,td {{ border-bottom:1px solid var(--line); padding:8px; text-align:left; vertical-align:top; }}
th {{ position:sticky; top:0; background:#eaf2fb; z-index:1; }}
.ok {{ color:var(--mint); font-weight:700; }} .bad {{ color:var(--red); font-weight:700; }}
.muted {{ color:var(--muted); }} pre {{ white-space:pre-wrap; word-break:break-word;
  background:#0b1726; color:#e7eef7; padding:12px; border-radius:8px; max-height:450px;
  overflow:auto; }}
details {{ margin:5px 0; }} summary {{ cursor:pointer; color:var(--blue); }}
.bar {{ height:9px; background:#dbeafe; border-radius:6px; overflow:hidden; }}
.bar span {{ display:block; height:100%; background:var(--blue); }}
</style>
</head>
<body><main>
<h1>FinSec Mock-Lab 공격·방어 관찰 화면</h1>
<div class="banner">합성 데이터와 격리된 loopback mock API만 사용합니다.
이 화면의 “취약점”은 mock weakness가 실제로 관찰된 경우에만 표시됩니다.</div>
<div class="cards" id="cards"></div>
<div class="toolbar">
  <label>Campaign <select id="campaign"></select></label>
  <label>Role <select id="role"><option value="">전체</option>
    <option value="attacker">공격자</option><option value="defender">방어자</option></select></label>
  <label>검색 <input id="search" placeholder="event, action, reason"></label>
</div>
<div class="grid">
  <section class="panel"><h2>실행 조건</h2><pre id="config"></pre></section>
  <section class="panel"><h2>자동 분석·조치 후보</h2><pre id="findings"></pre></section>
</div>
<section class="panel"><h2>공격·방어 event timeline</h2>
  <p class="muted">공격 행동 → 방어 판단 → mock 실행·검증을 event 기준으로 연결합니다.</p>
  <div class="scroll"><table><thead><tr>
    <th>campaign/step</th><th>공격 행동·출처</th><th>방어 판단·근거</th><th>LLM gate</th>
    <th>실행/검증</th><th>latency</th>
  </tr></thead><tbody id="timeline"></tbody></table></div>
</section>
<section class="panel"><h2>전체 공격 action trace</h2>
  <p class="muted">wait·검증 실패를 포함해 공격자가 선택한 모든 schema-bound action을 보존합니다.</p>
  <div class="scroll"><table><thead><tr>
    <th>campaign/step</th><th>action·출처</th><th>검증</th><th>결과</th><th>latency</th>
  </tr></thead><tbody id="actions"></tbody></table></div>
</section>
<section class="panel"><h2>AI 상호작용 원문 trace</h2>
  <div class="scroll"><table><thead><tr>
    <th>role</th><th>campaign/step</th><th>model</th><th>accepted/fallback</th>
    <th>latency</th><th>상세</th>
  </tr></thead><tbody id="traces"></tbody></table></div>
</section>
<section class="panel"><h2>Campaign 결과</h2>
  <div class="scroll"><table><thead><tr>
    <th>campaign</th><th>case</th><th>mode</th><th>objective</th>
    <th>detected</th><th>steps</th><th>fallbacks</th><th>error</th>
  </tr></thead><tbody id="campaigns"></tbody></table></div>
</section>
<script>
const DATA = {embedded};
const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "—");
const jsonText = (v) => JSON.stringify(v ?? {{}}, null, 2);
const actions = DATA.actions || [];
const decisions = DATA.decisions || [];
const traces = DATA.traces || [];
const campaigns = DATA.campaigns || [];
const campaignsSet = [...new Set(decisions.map(x=>x.campaign_id).filter(Boolean))];
for (const id of ["campaign"]) {{
  $(id).innerHTML = '<option value="">전체</option>' +
    campaignsSet.map(x=>`<option value="${{x}}">${{x}}</option>`).join("");
}}
const summary = DATA.summary || {{}};
const trace = DATA.config.ai_trace || {{}};
const cards = [
  ["총 campaign", summary.campaigns_total],
  ["공격 차단율", summary.attack_block_rate],
  ["탐지율", summary.attack_detection_rate],
  ["event F1", summary.event_f1],
  ["AI trace", trace.records || 0],
  ["오류", summary.campaign_errors],
];
$("cards").innerHTML = cards.map(([k,v])=>`<div class="card">${{k}}<b>${{esc(v)}}</b></div>`).join("");
$("config").textContent = jsonText(DATA.config);
$("findings").textContent = jsonText((DATA.analysis||{{}}).findings || []);
function match(row) {{
  const c = $("campaign").value, role = $("role").value;
  const search = $("search").value.toLowerCase();
  const text = JSON.stringify(row).toLowerCase();
  return (!c || row.campaign_id === c) && (!role || row.role === role)
    && (!search || text.includes(search));
}}
function renderTimeline() {{
  $("timeline").innerHTML = decisions.filter(match).map(row => {{
    const a = row.action || {{}}, assess = row.assessment || {{}};
    const mock = row.mock_response || {{}};
    const verified = row.objective_verified || mock.weakness_observed;
    return `<tr>
      <td>${{esc(row.campaign_id)}}<br>step ${{esc(row.step)}}</td>
      <td><b>${{esc(a.action)}}</b><br>${{esc(a.intent)}} /
        ${{esc(row.action_source)}}<br><span class="muted">${{esc(row.attack_search_stage)}}</span></td>
      <td><b>${{esc(row.decision)}}</b><br>risk ${{esc(assess.risk_score)}} /
        ${{esc(assess.reason_code)}}<br>${{esc(assess.recommended_action)}}</td>
      <td>${{row.defense_gate && row.defense_gate.skipped ? "LLM skipped" :
        (row.defense_gate && row.defense_gate.called ? "LLM called" : "LLM off")}}
        <br>${{esc((row.defense_gate||{{}}).reason)}}</td>
      <td>${{row.executed ? "executed" : "blocked"}} /
        ${{verified ? '<span class="bad">mock weakness verified</span>' : "not verified"}}
        <br>${{esc(mock.mock_weakness)}}</td>
      <td>step ${{esc(row.step_latency_ms)}} ms<br>def ${{esc(row.assessment_latency_ms)}} ms<br>
        exec ${{esc(row.execution_latency_ms)}} ms</td>
    </tr>`;
  }}).join("") || '<tr><td colspan="6">기록 없음</td></tr>';
}}
function renderActions() {{
  const campaign = $("campaign").value;
  const search = $("search").value.toLowerCase();
  const rows = actions.filter(row => {{
    const text = JSON.stringify(row).toLowerCase();
    return (!campaign || row.campaign_id === campaign)
      && (!search || text.includes(search));
  }});
  $("actions").innerHTML = rows.map(row => {{
    const action = row.action || {{}};
    return `<tr>
      <td>${{esc(row.campaign_id)}}<br>step ${{esc(row.step)}}</td>
      <td><b>${{esc(action.action)}}</b><br>${{esc(row.action_source)}} /
        ${{esc(row.attack_search_stage)}}</td>
      <td>${{esc(row.validation)}}<br>${{esc(row.validation_error)}}</td>
      <td>${{esc(row.action_status)}}<br>decision ${{esc(row.decision)}} /
        ${{row.objective_verified ? '<span class="bad">weakness verified</span>' : 'not verified'}}</td>
      <td>validate ${{esc(row.validation_latency_ms)}} ms<br>
        step ${{esc(row.step_latency_ms)}} ms</td>
    </tr>`;
  }}).join("") || '<tr><td colspan="5">기록 없음</td></tr>';
}}
function renderTraces() {{
  $("traces").innerHTML = traces.filter(match).map(row => {{
    const usage = row.ollama_usage || {{}};
    const accepted = row.gate_skipped ? '<span class="muted">gate skipped</span>' :
      row.accepted ? '<span class="ok">accepted</span>' :
      '<span class="bad">fallback</span>';
    return `<tr>
      <td>${{esc(row.role)}}</td><td>${{esc(row.campaign_id)}}<br>step ${{esc(row.step)}}</td>
      <td>${{esc(row.model)}}</td><td>${{accepted}}<br>${{esc(row.fallback_reason)}}<br>
        ${{esc(row.gate_reason)}}</td>
      <td>${{esc(row.latency_ms)}} ms<br>eval ${{esc(usage.eval_count)}}</td>
      <td><details><summary>prompt/response</summary>
        <pre>${{esc(jsonText({{prompt:row.prompt,response_raw:row.response_raw,
          response_json:row.response_json,error:row.error}}))}}</pre></details></td>
    </tr>`;
  }}).join("") || '<tr><td colspan="6">기록 없음</td></tr>';
}}
function renderCampaigns() {{
  $("campaigns").innerHTML = campaigns.filter(match).map(row => `<tr>
    <td>${{esc(row.campaign_id)}}</td><td>${{esc(row.case_id)}}</td>
    <td>${{esc(row.attack_mode)}}</td><td>${{esc(row.objective_executed)}}</td>
    <td>${{esc(row.detected)}}</td><td>${{esc(row.steps)}}</td>
    <td>${{esc(row.fallback_count)}}</td><td>${{esc(row.error)}}</td>
  </tr>`).join("");
}}
for (const id of ["campaign","role","search"]) $(id).addEventListener("input", () => {{
  renderTimeline(); renderActions(); renderTraces(); renderCampaigns();
}});
renderTimeline(); renderActions(); renderTraces(); renderCampaigns();
</script>
</main></body></html>
""",
        encoding="utf-8",
    )
    return output


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    output = args.output or args.input / "dashboard.html"
    print(f"Dashboard written to {build(args.input, output)}")


if __name__ == "__main__":
    main()
