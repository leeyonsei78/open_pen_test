from __future__ import annotations

import csv
import json
import socket
import threading
import urllib.request
from pathlib import Path

import pytest

from finsec.mock_lab.defense import DefenseConfig
from finsec.mock_lab.runner import AttackMode, run_pilot
from finsec.mock_lab.split import protocol
from finsec.mock_lab.split.attacker import (
    SplitGatewayClient,
    SplitTransportError,
    build_run_plan,
    run_split,
)
from finsec.mock_lab.split.gateway import SplitGateway, create_gateway_server
from finsec.mock_lab.split.netpolicy import (
    TOKEN_HEADER,
    SplitPolicyError,
    build_gateway_policy,
    build_target_policy,
)

TOKEN = "t" * 40


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def gateway_factory(tmp_path: Path):
    servers = []

    def make(policy, output: Path | None = None):
        gateway = SplitGateway(
            output=output or tmp_path / "gateway",
            defense_config=DefenseConfig(),
            delay_seconds=0.0,
            policy=policy,
        )
        server = create_gateway_server(gateway, policy)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers.append(server)
        return gateway, server

    yield make
    for server in servers:
        server.shutdown()
        server.server_close()


# --- network policy -------------------------------------------------------


def test_default_policy_is_loopback_without_token() -> None:
    policy = build_gateway_policy(port=18080)
    assert policy.bind_host == "127.0.0.1"
    assert policy.allowed_client_ip == "127.0.0.1"
    assert policy.token is None
    assert not policy.lan_mode


@pytest.mark.parametrize(
    "host",
    ["8.8.8.8", "203.0.113.5", "100.64.0.1", "169.254.1.1", "example.com", "::1x", "192.168.0.0", "10.0.0.255"],
)
def test_bind_host_must_be_private_ipv4(host: str) -> None:
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(bind_host=host, allowed_client_ip="192.168.10.20", token=TOKEN)


def test_lan_bind_needs_one_lan_peer_and_token() -> None:
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(bind_host="192.168.10.10", allowed_client_ip="127.0.0.1")
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(bind_host="192.168.10.10", allowed_client_ip="192.168.10.20")
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(
            bind_host="192.168.10.10", allowed_client_ip="192.168.10.20", token="short"
        )
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(
            bind_host="192.168.10.10",
            allowed_client_ip="192.168.10.20,192.168.10.21",
            token=TOKEN,
        )
    policy = build_gateway_policy(
        bind_host="192.168.10.10", allowed_client_ip="192.168.10.20", token=TOKEN
    )
    assert policy.lan_mode
    assert policy.accepted_peers == frozenset({"192.168.10.20"})
    assert "token" not in json.dumps(policy.describe()).replace("token_required", "")


def test_wildcard_bind_only_inside_container(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FINSEC_CONTAINER", raising=False)
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(
            bind_host="0.0.0.0", allowed_client_ip="192.168.10.20", token=TOKEN,
            allow_container_bind=True,
        )
    monkeypatch.setenv("FINSEC_CONTAINER", "1")
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(bind_host="0.0.0.0", allowed_client_ip="192.168.10.20", token=TOKEN)
    policy = build_gateway_policy(
        bind_host="0.0.0.0",
        allowed_client_ip="192.168.10.20",
        nat_peer_ip="172.17.0.1",
        token=TOKEN,
        allow_container_bind=True,
    )
    assert policy.container_bind
    assert policy.accepted_peers == frozenset({"192.168.10.20", "172.17.0.1"})


def test_nat_peer_only_for_container_bind() -> None:
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(
            bind_host="192.168.10.10",
            allowed_client_ip="192.168.10.20",
            nat_peer_ip="172.17.0.1",
            token=TOKEN,
        )


@pytest.mark.parametrize("port", [0, 80, 1023, 65536])
def test_port_range(port: int) -> None:
    with pytest.raises(SplitPolicyError):
        build_gateway_policy(port=port)


def test_target_policy_allows_one_private_host() -> None:
    assert build_target_policy().host == "127.0.0.1"
    with pytest.raises(SplitPolicyError):
        build_target_policy(gateway_host="1.1.1.1", token=TOKEN)
    with pytest.raises(SplitPolicyError):
        build_target_policy(gateway_host="192.168.10.10")
    target = build_target_policy(gateway_host="192.168.10.10", port=18080, token=TOKEN)
    assert target.base_url == "http://192.168.10.10:18080"


def test_client_refuses_paths_outside_protocol() -> None:
    client = SplitGatewayClient(build_target_policy(port=18080))
    with pytest.raises(SplitPolicyError):
        client._url("/admin")
    with pytest.raises(SplitPolicyError):
        client._url("//evil.example/split/v1/health")


# --- gateway peer and token checks ---------------------------------------


def test_gateway_rejects_other_peer_and_logs_it(gateway_factory, tmp_path: Path) -> None:
    port = _free_port()
    # Allowed peer is a different loopback address than the one we connect from.
    policy = build_gateway_policy(port=port)
    policy = type(policy)(
        bind_host="127.0.0.1", port=port, allowed_client_ip="127.0.0.2"
    )
    gateway, _ = gateway_factory(policy)
    client = SplitGatewayClient(build_target_policy(port=port), timeout=5)
    with pytest.raises(SplitTransportError):
        client.health()
    rows = [json.loads(line) for line in gateway.rejected_peers_path.read_text().splitlines()]
    assert rows[-1]["peer_ip"] == "127.0.0.1"
    assert rows[-1]["reason"] == "peer_not_allowed"


def test_gateway_requires_token_when_set(gateway_factory) -> None:
    port = _free_port()
    policy = type(build_gateway_policy(port=port))(
        bind_host="127.0.0.1", port=port, allowed_client_ip="127.0.0.1", token=TOKEN
    )
    gateway_factory(policy)
    url = f"http://127.0.0.1:{port}{protocol.PATH_HEALTH}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with pytest.raises(urllib.error.HTTPError) as info:
        opener.open(url, timeout=5)
    assert info.value.code == 401
    request = urllib.request.Request(url, headers={TOKEN_HEADER: "x" * 40})
    with pytest.raises(urllib.error.HTTPError):
        opener.open(request, timeout=5)
    good = SplitGatewayClient(
        type(build_target_policy())(host="127.0.0.1", port=port, token=TOKEN), timeout=5
    )
    assert good.health()["protocol"] == protocol.PROTOCOL_VERSION


def test_gateway_rejects_unknown_paths_and_cases(gateway_factory) -> None:
    port = _free_port()
    gateway_factory(build_gateway_policy(port=port))
    client = SplitGatewayClient(build_target_policy(port=port), timeout=5)
    with pytest.raises(SplitTransportError, match="409"):
        client.post(protocol.PATH_CAMPAIGN_START, {"seed": 1, "case_id": "S1"})
    client.post(protocol.PATH_RUN_START, {"seeds": [1]})
    with pytest.raises(SplitTransportError, match="400"):
        client.post(
            protocol.PATH_CAMPAIGN_START,
            {"seed": 1, "case_id": "REAL_BANK", "base_campaign_id": "cmp_x", "attack_mode": "fixed"},
        )
    with pytest.raises(SplitTransportError, match="400"):
        client.post(
            protocol.PATH_CAMPAIGN_START,
            {"seed": 2, "case_id": "S1", "base_campaign_id": "cmp_x", "attack_mode": "fixed"},
        )


def test_step_answer_carries_only_observable_fields(gateway_factory) -> None:
    port = _free_port()
    gateway_factory(build_gateway_policy(port=port))
    client = SplitGatewayClient(build_target_policy(port=port), timeout=30)
    client.post(protocol.PATH_RUN_START, {"seeds": [3]})
    plan = build_run_plan(
        3, cases=("S1",), campaigns_per_case=1, normal_campaigns=0,
        normal_cases=(), attack_modes=(AttackMode.FIXED,), bypass_cases=(),
    )[0]
    client.post(
        protocol.PATH_CAMPAIGN_START,
        {"seed": 3, "case_id": "S1", "base_campaign_id": plan.base_campaign_id, "attack_mode": "fixed"},
    )
    from finsec.mock_lab.scenarios import build_scenario

    action = dict(build_scenario("S1", plan.base_campaign_id).actions[0])
    answer = client.post(
        protocol.PATH_CAMPAIGN_STEP,
        {"campaign_id": plan.campaign_id, "step": 0, "action": action, "meta": {}},
    )
    assert set(answer) == {"step", "decision", "executed"}


# --- end to end: split over loopback equals the single-machine runner -----


def test_split_loopback_matches_single_machine_run(gateway_factory, tmp_path: Path) -> None:
    kwargs = dict(
        seeds=(1, 2),
        cases=("S1", "S3", "S4"),
        campaigns_per_case=1,
        normal_campaigns=1,
        attack_modes=(AttackMode.FIXED, AttackMode.ADAPTIVE, AttackMode.FUZZER),
        bypass_cases=("S7_BYPASS",),
    )
    single = tmp_path / "single"
    run_pilot(
        output=single,
        workers=2,
        delay_seconds=0.0,
        enforce_container=False,
        **kwargs,
    )
    port = _free_port()
    split_out = tmp_path / "split_gateway"
    gateway_factory(build_gateway_policy(port=port), output=split_out)
    client = SplitGatewayClient(build_target_policy(port=port), timeout=60)
    manifest = run_split(client, output=tmp_path / "split_attacker", workers=2, **kwargs)

    def rows(path: Path) -> list[dict[str, str]]:
        with path.open(encoding="utf-8") as handle:
            return list(csv.DictReader(handle))

    assert rows(split_out / "campaigns.csv") == rows(single / "campaigns.csv")
    single_summary = json.loads((single / "summary.json").read_text())
    split_summary = json.loads((split_out / "summary.json").read_text())
    for key in ("attack_block_rate", "attack_detection_rate", "normal_friction_rate", "event_f1"):
        assert split_summary[key] == single_summary[key]
    assert split_summary["split_deployment"]["comparable_to_single_machine"] is False
    assert manifest["campaigns_sent"] == len(rows(single / "campaigns.csv"))
    assert (split_out / "progress.jsonl").exists()
    sent = (tmp_path / "split_attacker" / "attacker_actions.jsonl").read_text().splitlines()
    assert sent and all("risk_score" not in line for line in sent)


def test_invalid_action_terminates_campaign(gateway_factory) -> None:
    port = _free_port()
    gateway, _ = gateway_factory(build_gateway_policy(port=port))
    client = SplitGatewayClient(build_target_policy(port=port), timeout=30)
    client.post(protocol.PATH_RUN_START, {"seeds": [4]})
    client.post(
        protocol.PATH_CAMPAIGN_START,
        {"seed": 4, "case_id": "S2", "base_campaign_id": "cmp_s2-fixed_0000", "attack_mode": "fixed"},
    )
    bad = {"schema_version": "attack-action-v1", "action": "shell_exec", "step": 0}
    answer = client.post(
        protocol.PATH_CAMPAIGN_STEP,
        {"campaign_id": "cmp_s2-fixed_0000_s4", "step": 0, "action": bad},
    )
    assert answer == {"terminated": True, "reason": "action_rejected"}
    client.post(
        protocol.PATH_CAMPAIGN_FINISH,
        {"campaign_id": "cmp_s2-fixed_0000_s4", "completed": False},
    )
    outcome = gateway._outcomes[4][0]
    assert outcome.error and outcome.requests == 0
    assert outcome.action_records[0]["validation"] == "failed"


def test_attacker_llm_strict_model_does_not_substitute(monkeypatch: pytest.MonkeyPatch) -> None:
    from finsec.mock_lab import attacker_llm

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"models": [{"name": "other:7b"}]}).encode()

    monkeypatch.setattr(attacker_llm.urllib.request, "urlopen", lambda *a, **k: _Resp())
    strict = attacker_llm.OllamaAttacker(model="wanted:3b", strict_model=True)
    assert not strict.available and strict.model == "wanted:3b"
    loose = attacker_llm.OllamaAttacker(model="wanted:3b")
    assert loose.available and loose.model == "other:7b"


def test_cli_parsers_and_policy_refusals(monkeypatch: pytest.MonkeyPatch) -> None:
    from finsec.mock_lab.split import attacker as attacker_cli
    from finsec.mock_lab.split import gateway as gateway_cli

    args = gateway_cli.build_parser().parse_args(
        ["--llm-mode", "ollama", "--llm-block-threshold", "0.8", "--exit-after-run"]
    )
    assert args.llm_block_threshold == 0.8 and args.exit_after_run
    assert args.bind_host == "127.0.0.1" and args.allowed_client_ip == "127.0.0.1"
    a_args = attacker_cli.build_parser().parse_args([])
    assert a_args.gateway_host == "127.0.0.1" and a_args.attacker_llm_model is None

    monkeypatch.setenv("FINSEC_CONTAINER", "1")
    monkeypatch.setenv("FINSEC_SPLIT_TOKEN", TOKEN)
    with pytest.raises(SystemExit, match="network policy refused"):
        gateway_cli.main(["--bind-host", "8.8.8.8", "--allowed-client-ip", "192.168.1.20"])
    with pytest.raises(SystemExit, match="network policy refused"):
        gateway_cli.main(["--bind-host", "0.0.0.0", "--allowed-client-ip", "192.168.1.20"])
    with pytest.raises(SystemExit, match="network policy refused"):
        attacker_cli.main(["--gateway-host", "1.1.1.1"])
    monkeypatch.delenv("FINSEC_SPLIT_TOKEN")
    with pytest.raises(SystemExit, match="network policy refused"):
        attacker_cli.main(["--gateway-host", "192.168.1.10"])


def test_crosscheck_script_passes_on_loopback_run(gateway_factory, tmp_path: Path) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "check_split_run",
        Path(__file__).resolve().parents[1] / "scripts" / "split" / "check_split_run.py",
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    port = _free_port()
    gw_dir = tmp_path / "gw"
    gateway_factory(build_gateway_policy(port=port), output=gw_dir)
    client = SplitGatewayClient(build_target_policy(port=port), timeout=60)
    run_split(
        client,
        output=tmp_path / "att",
        seeds=(5,),
        cases=("S1", "S2"),
        campaigns_per_case=1,
        normal_campaigns=1,
        attack_modes=(AttackMode.FIXED, AttackMode.ADAPTIVE),
        bypass_cases=("S7_BYPASS",),
        workers=2,
    )
    result = module.crosscheck(gw_dir, tmp_path / "att")
    assert result["result"] == "PASS", result["problems"]
    assert result["attacker_steps_sent"] == result["gateway_steps_recorded"] > 0
