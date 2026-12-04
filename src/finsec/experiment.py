from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from . import __version__
from .dashboard import render_dashboard
from .data import generate_dataset
from .detectors import (
    HybridDetector,
    HybridWithAnalystAssistant,
    MLDetector,
    RuleDetector,
)
from .metrics import calculate_metrics


def _build_plot(summary: pd.DataFrame, output_path: Path) -> None:
    metric_columns = ["recall", "precision", "f1_score", "false_positive_rate"]
    labels = summary["model"].tolist()
    x = range(len(labels))
    width = 0.18
    fig, axes = plt.subplots(1, 2, figsize=(15, 6))
    for index, metric in enumerate(metric_columns):
        axes[0].bar(
            [value + (index - 1.5) * width for value in x],
            summary[metric],
            width=width,
            label=metric,
        )
    axes[0].set_xticks(list(x), labels, rotation=20, ha="right")
    axes[0].set_ylim(0, 1.05)
    axes[0].set_title("Detection metrics")
    axes[0].legend(fontsize=8)
    axes[0].grid(axis="y", alpha=0.25)

    axes[1].bar(
        [value - width / 2 for value in x],
        summary["detection_time_ms_per_event"],
        width=width,
        label="detection ms/event",
    )
    axes[1].bar(
        [value + width / 2 for value in x],
        summary["analysis_time_ms_per_event"],
        width=width,
        label="analysis ms/event",
    )
    axes[1].set_xticks(list(x), labels, rotation=20, ha="right")
    axes[1].set_title("Runtime per test event")
    axes[1].set_ylabel("milliseconds")
    axes[1].legend(fontsize=8)
    axes[1].grid(axis="y", alpha=0.25)

    fig.suptitle("FinSec Anomaly Lab")
    fig.tight_layout()
    fig.savefig(output_path, dpi=160)
    plt.close(fig)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the reproducible synthetic financial anomaly experiment."
    )
    parser.add_argument("--output", type=Path, default=Path("results"))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--users", type=int, default=250)
    parser.add_argument("--normal-per-user", type=int, default=80)
    parser.add_argument("--anomalies", type=int, default=800)
    parser.add_argument(
        "--assistant-mode", choices=["template", "ollama"], default="template"
    )
    parser.add_argument("--ollama-model", default="llama3.1:8b")
    parser.add_argument("--max-ollama-alerts", type=int, default=100)
    return parser.parse_args()


def _package_versions() -> dict[str, str]:
    packages = {
        "numpy": "numpy",
        "pandas": "pandas",
        "scikit-learn": "scikit-learn",
        "scipy": "scipy",
        "matplotlib": "matplotlib",
    }
    versions: dict[str, str] = {}
    for label, distribution in packages.items():
        try:
            versions[label] = version(distribution)
        except PackageNotFoundError:
            versions[label] = "not-installed"
    return versions


def run_experiment(args: argparse.Namespace) -> dict:
    output_dir: Path = args.output
    output_dir.mkdir(parents=True, exist_ok=True)
    started_at = time.time()
    bundle = generate_dataset(
        n_users=args.users,
        normal_per_user=args.normal_per_user,
        anomaly_count=args.anomalies,
        seed=args.seed,
    )
    bundle.events.to_csv(output_dir / "dataset.csv", index=False)

    detectors = [
        RuleDetector(),
        MLDetector(),
        HybridDetector(),
        HybridWithAnalystAssistant(
            assistant_mode=args.assistant_mode,
            ollama_model=args.ollama_model,
            max_ollama_alerts=args.max_ollama_alerts,
        ),
    ]
    all_logs: list[pd.DataFrame] = []
    metrics: list[dict] = []
    for detector in detectors:
        detector.fit(bundle.train)
        prediction = detector.predict(bundle.test)
        frame = prediction.frame.copy()
        frame.insert(0, "model", detector.name)
        frame["detection_time_ms_total"] = prediction.detection_time_ms
        frame["analysis_time_ms_total"] = prediction.analysis_time_ms
        all_logs.append(frame)
        row = {"model": detector.name}
        row.update(
            calculate_metrics(
                bundle.test["label"],
                frame["y_pred"],
                detection_time_ms=prediction.detection_time_ms,
                analysis_time_ms=prediction.analysis_time_ms,
                n_events=len(bundle.test),
            )
        )
        metrics.append(row)

    summary = pd.DataFrame(metrics)
    logs = pd.concat(all_logs, ignore_index=True)
    summary.to_csv(output_dir / "summary.csv", index=False)
    logs.to_csv(output_dir / "prediction_logs.csv", index=False)
    summary_json = {
        "experiment": {
            "version": __version__,
            "seed": args.seed,
            "users": args.users,
            "normal_per_user": args.normal_per_user,
            "anomalies": args.anomalies,
            "assistant_mode": args.assistant_mode,
            "ollama_model": args.ollama_model,
            "split_times": bundle.split_times,
            "counts": {
                "all": len(bundle.events),
                "train": len(bundle.train),
                "validation": len(bundle.validation),
                "test": len(bundle.test),
                "test_anomalies": int(bundle.test["label"].sum()),
            },
        },
        "models": summary.to_dict(orient="records"),
    }
    (output_dir / "summary.json").write_text(
        json.dumps(summary_json, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    config = {
        **summary_json["experiment"],
        "python": sys.version,
        "platform": platform.platform(),
        "packages": _package_versions(),
        "command": " ".join(sys.argv),
    }
    (output_dir / "config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    _build_plot(summary, output_dir / "model_comparison.png")
    render_dashboard(output_dir, config=config, summary=summary, logs=logs)

    metadata = {
        "started_at_unix": started_at,
        "finished_at_unix": time.time(),
        "duration_seconds": time.time() - started_at,
        "results": [str(path.name) for path in sorted(output_dir.iterdir())],
    }
    (output_dir / "run_metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return summary_json


def main() -> None:
    args = _parse_args()
    summary = run_experiment(args)
    for model in summary["models"]:
        print(
            f"{model['model']}: recall={model['recall']:.4f}, "
            f"precision={model['precision']:.4f}, f1={model['f1_score']:.4f}, "
            f"fpr={model['false_positive_rate']:.4f}"
        )
