"""Local-only read-only cyber-range monitoring portal.

The portal reads synthetic mock-lab artifacts and never accepts arbitrary
commands, URLs, credentials, or target hosts. It is intended for a local
presentation/observability surface, not as a production control plane.
"""
from __future__ import annotations

import argparse
import html
import json
import os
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
    return sorted(found)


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
<h1>FinSec Local Cyber-Range Portal</h1>
<div class="notice"><b>LOCAL ONLY:</b> synthetic mock-lab artifacts만 읽습니다.
실제 금융 시스템·외부 사이트·실제 자격증명·임의 명령을 사용하지 않습니다.</div>
<div class="bar">
 <label>Run <select id="run"></select></label>
 <button id="refresh">새로고침</button><span id="status" class="muted"></span>
</div>
<div class="tabs">
 <button data-view="overview" class="active">Overview</button>
 <button data-view="attacker">공격자</button>
 <button data-view="defender">방어자</button>
 <button data-view="timeline">Timeline</button>
 <button data-view="traces">AI Trace</button>
 <button data-view="services">Services</button>
 <button data-view="config">실행 조건</button>
</div>
<section id="view"></section>
<script>
const $=id=>document.getElementById(id);
const esc=v=>String(v??"—").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;");
const pretty=v=>JSON.stringify(v??{},null,2);
let selected="";
let view="overview";
let cache={};
async function getJson(url){const r=await fetch(url);if(!r.ok)throw Error(r.status);return r.json()}
function card(k,v){return `<div class="card">${esc(k)}<b>${esc(v)}</b></div>`}
async function loadRuns(){
  const data=await getJson("/api/runs");
  $("run").innerHTML=data.runs.map(r=>`<option value="${esc(r.name)}">${esc(r.name)}</option>`).join("");
  if(selected && data.runs.some(r=>r.name===selected)) $("run").value=selected;
  else selected=data.runs[0]?.name||"";
  await loadRun();
}
async function loadRun(){
  selected=$("run").value||selected;
  if(!selected){$("view").innerHTML="<div class='panel'>결과 없음</div>";return}
  cache=await getJson("/api/run/"+encodeURIComponent(selected));
  render();
  $("status").textContent="마지막 갱신 "+new Date().toLocaleTimeString();
}
function render(){
  const s=cache.summary||{}, c=cache.config||{}, a=cache.analysis||{};
  const d=cache.decisions||[], actions=cache.actions||[], traces=cache.traces||[];
  if(view==="config"){ $("view").innerHTML=`<div class="panel"><h2>실행 조건</h2><pre>${esc(pretty(c))}</pre></div>`;return }
  if(view==="services"){
    const services=cache.topology?.services||[];
    $("view").innerHTML=`<div class="panel"><h2>Docker synthetic multi-service topology</h2>
      <p class="muted">서비스 노드는 합성 health/metadata 전용이며, 실제 금융 시스템에 연결되지 않습니다.</p>
      ${table("서비스 경계",services,["service","purpose","data"])}</div>`;
    return;
  }
  if(view==="overview"){
    $("view").innerHTML=`<div class="cards">
      ${card("campaign",s.campaigns_total)}${card("block rate",s.attack_block_rate)}
      ${card("detection",s.attack_detection_rate)}${card("event F1",s.event_f1)}
      ${card("AI trace",traces.length)}${card("action trace",actions.length)}
      ${card("errors",s.campaign_errors)}</div>
      <div class="grid"><div class="panel"><h2>자동 분석</h2><pre>${esc(pretty(a.findings||[]))}</pre></div>
      <div class="panel"><h2>방어 gate 요약</h2><pre>${esc(pretty(a.defender_ai||{}))}</pre></div></div>`;
    return;
  }
  if(view==="attacker"){
    $("view").innerHTML=table("공격 action trace",actions,["campaign_id","step","service",
      "action_source","attack_search_stage","action_status","objective_verified",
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
  return `<div class="panel"><h2>${esc(title)}</h2><div class="scroll"><table><thead><tr>
    ${keys.map(k=>`<th>${esc(k)}</th>`).join("")}</tr></thead><tbody>
    ${rows.map(row=>`<tr>${keys.map(k=>`<td>${cell(row,k)}</td>`).join("")}</tr>`).join("")}
    </tbody></table></div></div>`;
}
function cell(row,key){
  const value=key.split(".").reduce((v,k)=>v?.[k],row);
  if(key==="prompt"||key==="response_raw"||key==="response_json") return `<details><summary>보기</summary><pre>${esc(pretty(value))}</pre></details>`;
  return esc(typeof value==="object"?pretty(value):value);
}
document.querySelectorAll(".tabs button").forEach(b=>b.onclick=()=>{
  document.querySelectorAll(".tabs button").forEach(x=>x.classList.remove("active"));
  b.classList.add("active");view=b.dataset.view;render();
});
$("run").onchange=loadRun;$("refresh").onclick=loadRuns;
loadRuns().catch(e=>$("view").innerHTML=`<div class="panel bad">읽기 오류: ${esc(e)}</div>`);
setInterval(()=>loadRun().catch(()=>{}),2000);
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
