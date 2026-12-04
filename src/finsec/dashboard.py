from __future__ import annotations

import base64
import html
import json
from pathlib import Path

import pandas as pd


def _image_data_uri(path: Path) -> str:
    encoded = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def render_dashboard(
    output_dir: Path,
    *,
    config: dict,
    summary: pd.DataFrame,
    logs: pd.DataFrame,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    graph_path = output_dir / "model_comparison.png"
    image_uri = _image_data_uri(graph_path) if graph_path.exists() else ""
    summary_table = summary.to_html(
        index=False,
        classes="summary-table",
        float_format=lambda value: f"{value:.4f}",
        escape=True,
    )
    alert_logs = logs[logs["y_pred"].eq(1)].head(200)
    alert_table = alert_logs.to_html(
        index=False, classes="log-table", escape=True, justify="left"
    )
    config_json = html.escape(json.dumps(config, ensure_ascii=False, indent=2))
    content = f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FinSec Anomaly Lab Dashboard</title>
<style>
body {{ font-family: Segoe UI, sans-serif; margin: 2rem; color: #172033; background: #f4f7fb; }}
main {{ max-width: 1400px; margin: auto; }}
section {{ background: white; padding: 1.25rem; margin: 1rem 0; border-radius: 12px;
  box-shadow: 0 2px 12px rgba(20,40,80,.08); overflow-x: auto; }}
h1 {{ color: #123b6d; }}
table {{ border-collapse: collapse; width: 100%; font-size: .86rem; }}
th, td {{ border: 1px solid #dbe3ef; padding: .45rem; text-align: right; }}
th {{ background: #eaf1fa; }}
td:first-child, th:first-child {{ text-align: left; }}
pre {{ background: #101828; color: #e6edf3; padding: 1rem; overflow: auto; border-radius: 8px; }}
img {{ max-width: 100%; height: auto; }}
.note {{ color: #536276; }}
</style>
</head>
<body><main>
<h1>FinSec Anomaly Lab 실험 대시보드</h1>
<p class="note">합성 데이터만 사용한 재현 가능한 이상거래 탐지 실험입니다.
탐지 결과는 자동 영구차단을 수행하지 않으며 고위험 대응은 사람 승인을 전제로 합니다.</p>
<section><h2>실험 조건</h2><pre>{config_json}</pre></section>
<section><h2>모델별 평가 결과</h2>{summary_table}</section>
<section><h2>비교 그래프</h2><img src="{image_uri}" alt="Model comparison graph"></section>
<section><h2>상세 경보 로그 (최대 200건)</h2>{alert_table}</section>
</main></body></html>"""
    dashboard_path = output_dir / "dashboard.html"
    dashboard_path.write_text(content, encoding="utf-8")
    return dashboard_path
