"""Cross-check one split run: attacker-side log vs defender-side artifacts.

Usage (on the PC, after copying the laptop's attacker folder next to the
gateway folder):

    docker compose --env-file split.env -f docker-compose.split-pc.yml run --rm \
        split-gateway python scripts/split/check_split_run.py \
        --gateway-dir results/split/<run>/gateway --attacker-dir results/split/<run>/laptop

Checks that both sides name the same run, that every step the attacker sent
was recorded by the gateway with the same decision, and that campaign
counts agree. Writes split_crosscheck.json into the gateway folder.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path


def crosscheck(gateway_dir: Path, attacker_dir: Path) -> dict:
    problems: list[str] = []
    run_config = json.loads((gateway_dir / "run_config.json").read_text(encoding="utf-8"))
    attacker_run = json.loads((attacker_dir / "attacker_run.json").read_text(encoding="utf-8"))
    gw_run_id = (run_config.get("split_deployment") or {}).get("run_id")
    if gw_run_id != attacker_run.get("run_id"):
        problems.append(f"run_id differs: gateway {gw_run_id} vs attacker {attacker_run.get('run_id')}")

    gateway_actions: dict[tuple[str, int], dict] = {}
    with (gateway_dir / "actions.jsonl").open(encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line)
            gateway_actions[(row["campaign_id"], int(row["step"]))] = row
    sent = 0
    mismatched = 0
    missing = 0
    with (attacker_dir / "attacker_actions.jsonl").open(encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line)
            sent += 1
            key = (row["campaign_id"], int(row["step"]))
            recorded = gateway_actions.get(key)
            if recorded is None:
                missing += 1
                continue
            answer = row.get("answer") or {}
            if "decision" in answer and recorded.get("decision") != answer["decision"]:
                mismatched += 1
            if recorded.get("action") != row.get("action"):
                mismatched += 1
    if missing:
        problems.append(f"{missing} attacker step(s) missing on the gateway")
    if mismatched:
        problems.append(f"{mismatched} step(s) differ between attacker log and gateway")
    if sent != len(gateway_actions):
        problems.append(f"attacker sent {sent} steps, gateway recorded {len(gateway_actions)}")

    with (gateway_dir / "campaigns.csv").open(encoding="utf-8") as handle:
        campaigns = list(csv.DictReader(handle))
    if len(campaigns) != attacker_run.get("campaigns_sent"):
        problems.append(
            f"campaigns.csv has {len(campaigns)} rows, attacker sent {attacker_run.get('campaigns_sent')}"
        )
    errors = sum(1 for row in campaigns if row.get("error"))
    result = {
        "schema_version": "finsec-split-crosscheck-v1",
        "run_id": gw_run_id,
        "attacker_steps_sent": sent,
        "gateway_steps_recorded": len(gateway_actions),
        "campaigns": len(campaigns),
        "campaign_errors": errors,
        "network_policy": (run_config.get("split_deployment") or {}).get("network_policy"),
        "attacker_gateway_view": attacker_run.get("gateway"),
        "gateway_peer_seen_by_attacker": attacker_run.get("gateway_peer_seen"),
        "problems": problems,
        "result": "PASS" if not problems else "FAIL",
    }
    (gateway_dir / "split_crosscheck.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gateway-dir", type=Path, required=True)
    parser.add_argument("--attacker-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    result = crosscheck(args.gateway_dir, args.attacker_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
