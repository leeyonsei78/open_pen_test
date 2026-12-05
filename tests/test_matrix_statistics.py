from __future__ import annotations

import json
from pathlib import Path

from scripts.compare_matrix_statistics import compare


def _write_run(
    root: Path, label: str, values: list[float]
) -> dict[str, object]:
    output = root / label
    output.mkdir()
    (output / "summary.json").write_text(
        json.dumps(
            {
                "per_seed": [
                    {
                        "seed": index,
                        "attack_block_rate": value,
                        "attack_detection_rate": value,
                        "normal_friction_rate": 0.1,
                        "event_f1": value,
                    }
                    for index, value in enumerate(values, start=1)
                ]
            }
        ),
        encoding="utf-8",
    )
    return {"model": label, "output": str(output), "returncode": 0}


def test_matrix_statistics_pairs_common_seeds(tmp_path: Path) -> None:
    manifest = {
        "schema_version": "model-matrix-v1",
        "fixed_conditions": {"seeds": "1,2,3"},
        "runs": [
            _write_run(tmp_path, "baseline", [0.4, 0.5, 0.6]),
            _write_run(tmp_path, "alternative", [0.6, 0.7, 0.8]),
        ],
    }
    (tmp_path / "matrix_manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )

    report = compare(
        tmp_path,
        kind="model",
        baseline="baseline",
        replicates=100,
    )

    assert len(report["comparisons"]) == 4
    block = report["comparisons"][0]
    assert block["n"] == 3
    assert block["difference_mean"] == 0.2
    assert block["paired_permutation"]["method"] == "paired_sign_flip_exact"
    assert block["paired_permutation"]["p_value_holm"] is not None
    assert block["reject_holm_alpha_0.05"] is False
