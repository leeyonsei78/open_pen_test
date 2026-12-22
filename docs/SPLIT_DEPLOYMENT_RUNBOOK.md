# 두 대 분리 배치 실행 안내서 (공격 노트북 → 방어 PC)

**브랜치:** `exp/split-deployment-v1`
**범위:** 합성 mock 은행만 대상으로 하는 실험실. 실제 기관, 공인 IP, 실계좌, 실제 자격 증명은 쓰지 않습니다.
**성격:** "분리 배치 검증" 조건입니다. 네트워크 지연과 두 대의 하드웨어 때문에 한 PC에서 돌린 결과(v2_10seed, 확증 실험)와 직접 비교하지 않습니다.

## 1. 구성 한눈에 보기

| 구분 | 방어 PC (RTX 3050) | 공격 노트북 |
|---|---|---|
| 하는 일 | 방어 게이트웨이: 규칙+ML, 방어 LLM(로컬 Ollama), 캠페인마다 loopback mock 은행 | 공격 드라이버: 규칙 기반 adaptive/fuzzer(기본), 선택적으로 노트북 Ollama의 공격자 LLM |
| 여는 것 | `SPLIT_PC_IP:SPLIT_PORT` 하나, 노트북 IP 하나에게만 | 없음(나가는 연결 `SPLIT_PC_IP:SPLIT_PORT` 하나만 허용) |
| 실행 | `docker-compose.split-pc.yml` | `docker-compose.split-laptop.yml` |
| 결과 | `results/split/<실행이름>/gateway/` (campaigns.csv 등 기존과 같은 파일) | `results/split/<실행이름>/attacker/` (보낸 행동 기록, 실행 정보) |

- 공격 쪽은 단계마다 `decision`(allow/challenge/hold/human_review)과 `executed`만 돌려받습니다. 위험 점수, 라벨, 판정 근거는 PC 밖으로 나가지 않습니다.
- 게이트웨이는 지정한 노트북 IP가 아닌 연결을 요청을 읽기 전에 끊고 `rejected_peers.jsonl`에 남깁니다. LAN에서는 실행 토큰(`split.env`)이 없으면 401로 거절합니다.
- 기본값은 지금까지와 같은 loopback입니다. LAN 주소는 명시적인 옵션으로만 켜지고, 사설 IPv4(10/8, 172.16/12, 192.168/16) 하나만 받습니다.

## 2. 인터넷이 연결된 동안 미리 할 일

두 대 모두 Windows, Docker Desktop, Git이 있다고 가정합니다.

1. **두 대 모두 같은 커밋 받기**

   ```powershell
   cd C:\work
   git clone https://github.com/leeyonsei78/open_pen_test.git open_pen_test_split
   cd open_pen_test_split
   git checkout exp/split-deployment-v1
   git rev-parse HEAD   # 두 대의 값이 같아야 합니다
   ```

2. **PC에서 이미지 만들고 노트북으로 복사** (두 대가 같은 이미지 ID를 쓰게 하려는 것)

   ```powershell
   # PC
   docker compose -f docker-compose.split-pc.yml build
   docker image inspect --format "{{.Id}}" finsec-mock-lab:split
   docker save finsec-mock-lab:split -o finsec-split-image.tar
   ```

   USB로 `finsec-split-image.tar`를 노트북에 옮긴 뒤:

   ```powershell
   # 노트북
   docker load -i finsec-split-image.tar
   docker image inspect --format "{{.Id}}" finsec-mock-lab:split   # PC와 같은 값
   ```

3. **PC 방어 모델 확인:** `ollama list`에 `llama3.1:8b`가 있는지 봅니다. B\* 설정은 digest `46e0c10c…`입니다.
4. **(선택) 노트북 공격자 LLM:** 쓸 경우에만 노트북에 Ollama를 설치하고 모델을 미리 받아 둡니다. 6절을 보세요.
5. **절전 끄기:** PC와 노트북 모두 실행 중 절전·화면 잠금으로 네트워크가 끊기지 않게 설정합니다.

## 3. 오프라인 네트워크 만들기

1. 인터넷 공유기 WAN 선을 뽑거나, 두 대를 랜선으로 직접 연결합니다. **Wi-Fi는 두 대 모두 끕니다.**
2. 유선 랜카드에 고정 IP를 줍니다(관리자 PowerShell). 아래 값은 예시입니다.

   ```powershell
   Get-NetAdapter   # 유선 어댑터 이름 확인 (예: "이더넷")
   # PC
   New-NetIPAddress -InterfaceAlias "이더넷" -IPAddress 192.168.50.10 -PrefixLength 24
   # 노트북
   New-NetIPAddress -InterfaceAlias "이더넷" -IPAddress 192.168.50.20 -PrefixLength 24
   ```

   기본 게이트웨이와 DNS는 넣지 않습니다. 끝난 뒤 되돌리는 방법은 9절에 있습니다.

3. **PC에서 설정 파일 만들기**

   ```powershell
   .\scripts\split\New-SplitConfig.ps1 -PcIp 192.168.50.10 -LaptopIp 192.168.50.20 -Port 18080
   ```

   `split.env`가 생깁니다(실행 토큰과 IP, 포트). Git에는 올라가지 않습니다. **USB로 노트북 저장소 폴더에 같은 파일을 복사합니다.** 화면에 나온 토큰 해시 앞 12자리가 두 대의 점검 기록에서 같아야 합니다. 실험마다 새로 만듭니다.

4. **방화벽 규칙** (두 대 모두 관리자 PowerShell, 저장소 폴더에서)

   ```powershell
   # PC: 노트북 IP에서 PC IP:18080으로 오는 TCP만 허용, 같은 포트의 다른 주소는 차단
   .\scripts\split\Set-SplitFirewall.ps1 -Role PC -Action Add
   # 노트북: PC IP:18080으로 나가는 TCP 허용
   .\scripts\split\Set-SplitFirewall.ps1 -Role Laptop -Action Add
   ```

   `-StrictOutbound`를 붙이면 기본 아웃바운드도 차단합니다. Docker Desktop이나 WSL이 멈출 수 있어서 짧은 시험으로 먼저 확인하고 씁니다. 지금 규칙은 `-Action Show`로 봅니다.

## 4. 시작 전 점검과 환경 기록

```powershell
# PC (게이트웨이 시작 전)
.\scripts\split\Test-SplitPreflight.ps1 -Role PC -OllamaModels llama3.1:8b
```

FAIL이 하나라도 있으면 실행하지 않습니다. 확인하는 것:

- 이 컴퓨터가 `split.env`의 자기 IP를 갖고 있는지
- 인터넷이 꺼졌는지: `example.com` 이름 조회 실패, `1.1.1.1:443` TCP 연결 실패(내용 없이 연결 시도 한 번). 공인 주소에 연결 시도도 하지 않으려면 `-SkipPublicProbe`
- PC: Ollama(11434)가 `127.0.0.1`에만 열려 있는지, `OLLAMA_HOST`가 `0.0.0.0`이 아닌지
- 분리 배치 방화벽 규칙이 있는지, Git 작업 트리가 깨끗한지(경고), 이미지가 있는지

기록은 `results/split/env/split_env_pc_<시각>.json`과 `.sha256`에 남습니다. 커밋, 이미지 ID, Docker·Ollama 버전, 모델 해시, OS, CPU, RAM, GPU, IP, 경로, 열린 포트, 방화벽 규칙, 점검 결과가 들어갑니다. 토큰 원문은 남기지 않습니다.

## 5. 실행

### 5-1. 먼저 짧은 시험(규칙+ML, LLM 없음, 약 1분)

PC에서 게이트웨이를 띄웁니다(PowerShell 창 하나).

```powershell
$cfg = Get-Content split.env -Raw | ConvertFrom-StringData
docker compose --env-file split.env -f docker-compose.split-pc.yml run -d --rm --service-ports `
  --name finsec-split-gateway split-gateway `
  python -m finsec.mock_lab.split.gateway `
  --bind-host 0.0.0.0 --allow-container-bind --port 18080 `
  --allowed-client-ip $cfg.SPLIT_LAPTOP_IP "--nat-peer-ip=$($cfg.SPLIT_NAT_PEER_IP)" `
  --exit-after-run --output results/split/A_smoke/gateway `
  --llm-mode off --training-cases S1,S2,S3 --budget 20 --delay-ms 50 --time-regime baseline
docker logs finsec-split-gateway   # "listening" 줄과 정책 확인
.\scripts\split\Test-SplitPreflight.ps1 -Role PC -ExpectGatewayRunning
```

노트북에서 점검 후 공격을 보냅니다.

```powershell
.\scripts\split\Test-SplitPreflight.ps1 -Role Laptop
$cfg = Get-Content split.env -Raw | ConvertFrom-StringData
docker compose --env-file split.env -f docker-compose.split-laptop.yml run --rm split-attacker `
  python -m finsec.mock_lab.split.attacker `
  --gateway-host $cfg.SPLIT_PC_IP --port $cfg.SPLIT_PORT `
  --output results/split/A_smoke/attacker `
  --seeds 201 --cases S1,S2,S3 --campaigns 1 --normal-campaigns 1 `
  --attack-modes fixed,adaptive,fuzzer --bypass-cases S7_BYPASS --workers 4
```

캠페인은 3모드 × 3시나리오 + 정상 4 + 우회 1 = 14개입니다. 끝나면 게이트웨이 컨테이너가 스스로 멈춥니다(`--exit-after-run`).

### 5-2. 노트북 점검에서 `pc_gateway_health`가 실패할 때 (Docker Desktop 주소 변환)

Windows의 Docker Desktop은 공개한 포트로 들어온 연결의 출발 주소를 노트북 IP가 아닌 내부 주소(예: `172.x.0.1`, `192.168.65.x`)로 바꿔 전달하는 경우가 있습니다. 그러면 게이트웨이가 노트북을 거절합니다.

1. PC에서 `Get-Content results\split\A_smoke\gateway\rejected_peers.jsonl`을 봅니다.
2. 노트북에서 시도한 시각에 찍힌 `peer_ip`가 하나라면, 그 값을 PC의 `split.env`의 `SPLIT_NAT_PEER_IP=`에 넣습니다(사설 주소만 허용).
3. 게이트웨이를 멈추고(`docker stop finsec-split-gateway`) 같은 명령으로 다시 띄웁니다.

이 경우 앱은 "노트북 IP 또는 그 내부 주소"를 받고, 노트북만 들어오게 하는 일은 PC 방화벽 규칙(원격 주소 = 노트북 IP)이 맡습니다. 토큰 검사는 그대로입니다. 어느 방식으로 돌았는지는 `run_config.json`의 `split_deployment.network_policy`에 남습니다.

### 5-3. B\* 조건 분리 배치 검증

사전등록한 B\* 설정을 그대로 씁니다. 확증 실험(시드 11-20)과 우회 실험 계획(시드 21-30, 101-103)과 겹치지 않게 시드 201번대를 씁니다. 같은 PC에서 다른 실험을 돌리지 않습니다.

```powershell
# PC
$cfg = Get-Content split.env -Raw | ConvertFrom-StringData
docker compose --env-file split.env -f docker-compose.split-pc.yml run -d --rm --service-ports `
  --name finsec-split-gateway split-gateway `
  python -m finsec.mock_lab.split.gateway `
  --bind-host 0.0.0.0 --allow-container-bind --port 18080 `
  --allowed-client-ip $cfg.SPLIT_LAPTOP_IP "--nat-peer-ip=$($cfg.SPLIT_NAT_PEER_IP)" `
  --exit-after-run --output results/split/Bstar_split_v1/gateway `
  --llm-mode ollama --defender-llm-model llama3.1:8b --llm-timeout 180 `
  --llm-num-predict 512 --llm-num-ctx 4096 --llm-gate-mode all `
  --llm-placement gated_advisor --llm-block-threshold 0.8 `
  --training-cases S1,S2,S3 --budget 20 --delay-ms 50 --time-regime baseline
```

```powershell
# 노트북
$cfg = Get-Content split.env -Raw | ConvertFrom-StringData
docker compose --env-file split.env -f docker-compose.split-laptop.yml run --rm split-attacker `
  python -m finsec.mock_lab.split.attacker `
  --gateway-host $cfg.SPLIT_PC_IP --port $cfg.SPLIT_PORT `
  --output results/split/Bstar_split_v1/attacker `
  --seeds 201,202,203 --cases S1,S2,S3,S4,S5 --campaigns 3 --normal-campaigns 2 `
  --attack-modes fixed,adaptive,fuzzer --bypass-cases S7_BYPASS --workers 4
```

시드당 56개, 3개 시드 168개입니다. 기존 B 실행(캠페인당 약 114초) 기준으로 약 5-6시간으로 추정하며, 네트워크 왕복만큼 늘 수 있습니다. 노트북 PowerShell 창을 닫거나 노트북이 잠들면 공격이 멈춥니다.

### 5-4. 진행 확인 (PC)

게이트웨이는 기존 실행과 같은 형식의 `progress.jsonl`을 씁니다. 기존 모니터를 그대로 씁니다.

```powershell
.\scripts\monitor_b_run.ps1 -ContainerId finsec-split-gateway `
  -OutputDir results/split/Bstar_split_v1/gateway -ExpectedCampaigns 168 -ExpectedSeeds 3 -IntervalSeconds 1800
Get-Content results\split\Bstar_split_v1\gateway\monitor.log -Tail 5
```

노트북 쪽은 화면의 `[split-attacker] seed N done` 줄과 `results/split/<실행>/attacker/attacker_actions.jsonl` 줄 수로 봅니다.

## 6. (선택) 노트북 공격자 LLM

기본은 규칙 기반 공격자입니다. 노트북 GPU를 먼저 확인합니다: `nvidia-smi`(없으면 GPU 없음).

| 노트북 | 권장 |
|---|---|
| GPU 없음 | 3B급 양자화 모델을 CPU로. 호출당 수십 초가 걸릴 수 있어 짧은 시험으로 실측 |
| GPU 6-8GB | 7B-8B급 양자화 모델 |
| 방어와 같은 모델 | 피합니다(공격과 방어가 같은 모델이면 해석이 어려움) |

- 노트북 Ollama는 `127.0.0.1`에만 열어 둡니다. 컨테이너는 `host.docker.internal`로 접근합니다.
- 공격 명령에 `--attacker-llm-model <모델 이름>`을 더합니다. 지정한 모델이 없으면 다른 모델로 바꾸지 않고 멈춥니다(`--allow-attacker-model-substitution`으로만 예전 동작).
- 원격 공격자 LLM은 결정 기록만 봅니다. 한 PC 실행에서는 실험실 상태값 일부도 보였으므로 이 점이 다릅니다.
- 공격자 LLM 기록은 노트북의 `attacker_ai_traces.jsonl`에 남습니다.

## 7. 끝난 뒤 기록과 교차 점검

1. 두 대 모두 점검을 다시 돌려 끝 상태를 남깁니다(`Test-SplitPreflight.ps1`, PC는 게이트웨이가 멈춘 뒤라 `-ExpectGatewayRunning` 없이).
2. 노트북의 `results/split/<실행>/attacker/`와 `results/split/env/split_env_laptop_*.json`을 USB로 PC의 `results/split/<실행>/laptop/`에 복사합니다.
3. PC에서 교차 점검:

   ```powershell
   docker compose --env-file split.env -f docker-compose.split-pc.yml run --rm split-gateway `
     python scripts/split/check_split_run.py `
     --gateway-dir results/split/Bstar_split_v1/gateway --attacker-dir results/split/Bstar_split_v1/laptop
   ```

   실행 ID, 보낸 단계 수와 기록된 단계 수, 단계별 결정, 캠페인 수가 맞는지 보고 `split_crosscheck.json`을 남깁니다. FAIL이면 결과를 쓰지 않고 원인을 기록합니다.

4. 실행 폴더의 SHA-256 목록을 만듭니다.

   ```powershell
   Get-ChildItem results\split\Bstar_split_v1 -Recurse -File |
     Get-FileHash -Algorithm SHA256 |
     ForEach-Object { "{0}  {1}" -f $_.Hash.ToLower(), (Resolve-Path -Relative $_.Path) } |
     Set-Content results\split\Bstar_split_v1\SHA256SUMS.txt
   ```

## 8. 결과를 어떻게 쓸지

- 논문에서는 "폐쇄망에서 공격 장비와 방어 장비를 나눈 배치 검증"으로 따로 보고합니다. 한 PC 결과와 숫자를 합치지 않습니다.
- 같은 설정의 한 PC 실행과 비교할 때는 결정과 실행 여부가 같은지(같은 시드라면 규칙+ML은 같아야 함)와 지연 차이를 봅니다. 클라우드 루프백 시험에서는 규칙+ML 2개 시드 결과가 한 PC 실행과 파일 단위로 같았습니다.
- 지원하지 않는 것: 실제 서비스나 다른 기기를 향한 요청, 여러 공격 장비 동시 접속(한 IP만 허용).

## 9. 정리(인터넷 복구)

```powershell
# 두 대 모두 관리자 PowerShell
.\scripts\split\Set-SplitFirewall.ps1 -Role PC -Action Remove       # 노트북은 -Role Laptop
Remove-NetIPAddress -InterfaceAlias "이더넷" -IPAddress 192.168.50.10 -Confirm:$false   # 노트북은 .20
Set-NetIPInterface -InterfaceAlias "이더넷" -Dhcp Enabled
```

그다음 Wi-Fi와 WAN 선을 다시 연결합니다. `split.env`는 실험이 끝나면 지워도 됩니다(토큰은 그 실행에만 쓰입니다).

## 10. 알려진 한계와 확인되지 않은 점

- Docker Desktop의 출발 주소 변환 여부는 PC 환경마다 다를 수 있어 5-2 절차로 실측합니다. 클라우드에서는 실제 두 대 시험을 하지 않았습니다.
- `-StrictOutbound`는 Docker Desktop·WSL 동작에 영향을 줄 수 있어 기본으로 끄고 있습니다. 인터넷 차단의 기본 수단은 물리적 분리(WAN 제거, Wi-Fi 끄기)와 점검 스크립트입니다.
- 공격자 LLM의 노트북 실행 시간은 모델과 하드웨어에 따라 크게 다릅니다. 짧은 시험으로 먼저 잽니다.
