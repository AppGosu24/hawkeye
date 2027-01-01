# 🛡️ HawkEye — Defensive, Read-Only Threat & Anomaly Detection (Core)

**HawkEye** reads the logs and configuration dumps you already have and tells you — in plain
language, with one-line evidence for every alert — where something is moving at a speed no human
can produce. It never scans, never connects out, and never blocks anything on its own. Every
mitigation it proposes waits for a person to approve it.

> Defensive only · Read-only · Local · No external packages · No network calls

The project starts from one premise: LLM-driven multi-agent attack frameworks (the original
motivation was **ARTEX**) do not invent new techniques. They **execute existing attacks at machine
speed**. So the decisive signal is not a novel exploit pattern but *velocity and repetition that a
human cannot generate* — 24 login failures in 23 seconds from one address, 33 admin-path requests in
5 seconds, a withdrawal API called in a tight loop. HawkEye finds those, scores them, and explains
them so that someone who is not a security specialist can act.

---

## Table of contents

- [What it does](#what-it-does)
- [The safety contract](#the-safety-contract)
- [Quick start](#quick-start)
- [CLI reference](#cli-reference)
- [Verdicts, scores, exit codes](#verdicts-scores-exit-codes)
- [Local dashboard](#local-dashboard)
- [Detection rules (Sigma / YARA)](#detection-rules-sigma--yara)
- [Samples](#samples)
- [Tests](#tests)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)
- [HawkEye Sentinel (separate edition)](#hawkeye-sentinel-separate-edition)
- [License](#license)
- [한국어 요약](#한국어-요약)

---

## What it does

Five read-only defense layers, one report:

| # | Layer | What it catches |
|---|-------|-----------------|
| 1 | **Behavior anomaly detection** | Machine-speed login bursts, password spraying, successful login right after a burst, admin/config path enumeration, HTTP request floods, outbound exfiltration to collect sites, known IOC strings |
| 2 | **Signature & rule engine (Sigma / YARA)** | ARTEX agent traces, credential dumping commands, web RCE probes, prompt-injection and jailbreak payloads, web shell / reverse shell strings, encoded binary payloads — plus any rule you write |
| 3 | **Exposure & phishing review** | Port dumps (`ss` / `netstat` / `lsof`) with sensitive services listening on all interfaces, risky settings and plaintext secrets in `.env` / nginx / compose files (values masked), and `.eml` messages: header forgery, SPF/DKIM/DMARC failures, link-text vs. real-target mismatch, punycode / lookalike domains, dangerous attachments, social-engineering phrasing |
| 4 | **Honeypot & canary tokens** | Four kinds of decoy (`env_secret`, `json_key`, `honeypot_path`, `wallet_hint`) planted where an intruder is bound to touch them; if a decoy marker shows up in a single log line the verdict is **danger 100/100**. An optional local `/trap/*` honeypot records requests |
| 5 | **Human-approved mitigation** | Turns findings into pending **tickets** (`block_ip`, `lock_account`, `rotate_secret`, `close_port`, `quarantine_mail`) with copy-ready UFW / iptables / Nginx / Postfix commands, an **audit log** of approve / dismiss decisions, a **read-only script** of only the approved steps, and Slack / Discord / email message bodies |

Everything lands in one of three outputs: terminal, a self-contained HTML report, or JSON. The same
engine powers a local web dashboard with the same five tabs.

---

## The safety contract

These are design constraints, not settings, and the test suite scans the source to enforce them:

- **Read-only on everything it inspects.** HawkEye reads files and pasted text. It never writes to,
  or modifies, the systems whose logs it analyzes.
- **No scanning, no attacking, no traceback.** No network client code exists in the package — no
  `socket`, no `urllib`, no `requests`, no shell execution. Exposure review works on a port dump you
  produced; phishing review never opens a link and never saves or runs an attachment.
- **No automatic response.** Blocking and locking are *recommendations*. The approve button records a
  decision; it does not execute anything. There is no code path that runs a firewall command.
- **Local data only.** Nothing is uploaded, mailed, or posted. Alert payloads are text for you to
  copy and send yourself.
- **Standard library only.** Python 3.11+ and nothing else — no PyYAML, no yara-python.
- **Dashboard on loopback only.** The web UI binds `127.0.0.1`, rejects other addresses, and rejects
  requests whose `Host` header is not loopback (DNS-rebinding defense).

---

## Quick start

```bash
git clone https://github.com/AppGosu24/hawkeye.git
cd hawkeye

# 1) a normal day: expect "safe"
python3 main.py samples/normal.log

# 2) a password spray: expect "danger"
python3 main.py samples/attack_spray.log

# 3) HTML report + JSON for automation
python3 main.py samples/attack_spray.log --html report.html --json result.json

# 4) other inputs
python3 main.py --exposure samples/exposure_open_ports.txt
python3 main.py --phishing samples/phishing_attack.eml

# 5) with the bundled Sigma/YARA rules
python3 main.py samples/mixed_artex.log --default-rules

# 6) what would we block? (nothing is executed — tickets only)
python3 main.py samples/attack_spray.log --mitigate

# 7) open the dashboard
python3 main.py --serve --port 8080     # then browse http://127.0.0.1:8080
```

No installation step, no virtualenv, no dependency resolution. `python3 main.py --version` prints the
version; `python3 -m hawkeye <log>` works too.

---

## CLI reference

| Option | Meaning |
|---|---|
| `logfile` | Log file to analyze; `-` reads standard input |
| `--html [PATH]` | Write a self-contained HTML report (default `report.html`) |
| `--json [PATH]` | Write the result as JSON (default `result.json`) |
| `--top N` | Show only the N highest-risk findings |
| `--quiet` | Print the verdict line only |
| `--no-color` | No ANSI colors (for log collectors) |
| `--exposure PATH` | Layer 3: review a port dump or config file (`-` for stdin) |
| `--phishing PATH` | Layer 3: review a `.eml` message or raw mail text (`-` for stdin) |
| `--rules PATH` | Layer 2: Sigma (`.yml` / `.yaml`) or YARA (`.yar` / `.yara`) rule file or directory; repeatable |
| `--default-rules` | Also load the bundled rules in `rules/` |
| `--list-rules` | Print the loaded rule inventory and exit |
| `--canary-generate` | Layer 4: create decoy files plus a registry (the only mode that writes files, and only where you point it) |
| `--canary-dir DIR` | Folder for `--canary-generate` (default `./canary_decoys`; existing files are never overwritten) |
| `--canary-file PATH` | Watch a canary registry while analyzing a log |
| `--honeypot` | With `--serve`, enable the local `/trap/*` honeypot |
| `--watch PATH` | With `--serve`, re-analyze this log when it changes |
| `--mitigate` | Layer 5: print pending approval tickets and command previews (executes nothing) |
| `--alert-format CHANNEL` | Layer 5: print an alert body for `slack`, `discord`, or `email` (sends nothing) |
| `--serve` | Run the local dashboard on `127.0.0.1` (bundled rules loaded by default) |
| `--no-default-rules` | Do not load bundled rules in `--serve` mode |
| `--port PORT` | Dashboard port (default `8080`, `0` picks a free one) |
| `--verbose` | Log dashboard requests to the terminal |

Typical workflow: analyze a log with `--mitigate` (or in the dashboard), read the tickets, approve the
ones you agree with, then run the approved commands yourself on the host.

---

## Verdicts, scores, exit codes

| Verdict | Score | Exit code | Meaning |
|---|---|---|---|
| 🟢 안전 (safe) | 0–29 | `0` | Nothing crossed a threshold |
| 🟠 주의 (caution) | 30–69 | `1` | Something is worth a look now |
| 🔴 위험 (danger) | 70–100 | `2` | Machine-speed or confirmed-compromise signal |

`3` means an input or usage error. The verdicts are intentionally three-level and the evidence text is
written for a non-specialist reader: every alert carries a one-line reason such as *"24 login failures
from 203.0.113.77 within 23.0 seconds (avg 1.0s apart, 12 accounts) — a speed no human can produce."*

---

## Local dashboard

```bash
python3 main.py --serve                      # http://127.0.0.1:8080
python3 main.py --serve --watch samples/attack_spray.log --verbose
python3 main.py --serve --honeypot           # also answer /trap/* decoy paths
```

The dashboard has five tabs — **log analysis**, **exposure review**, **phishing review**, **honeypot ·
canary**, **mitigation & alerts** — with sample pickers, paste boxes and file upload, verdict badges, a
risk gauge, a timeline, detail tables per mode, rule paste-and-apply, canary issuance, and the approval
queue.

Safety guards, all covered by tests:

- Binds loopback only; a non-loopback address raises; non-loopback `Host` headers get `403`.
- Analysis targets can only come from the sample list, files passed on the command line, or text the
  browser sent — the UI cannot open an arbitrary server path.
- Rules pasted in the browser live in server memory only and vanish when the server stops.
- Secrets are shown with their middle masked (`AWS_SECRET_ACCESS_KEY=AKIA****9f2c`) in the terminal,
  the HTML report, the JSON and the API.
- The approve button records a decision. It executes nothing.

<details>
<summary>HTTP API</summary>

| Endpoint | Purpose |
|---|---|
| `GET /api/state` | Version, sample lists, watch state, rule/canary/mitigation summaries |
| `POST /api/analyze` | `{"sample": "normal.log"}` or `{"text": "...", "source": "name"}` or `{"watch": true}` |
| `POST /api/analyze-exposure` | Same shape, exposure mode |
| `POST /api/analyze-phishing` | Same shape, phishing mode |
| `GET /api/rules` · `POST /api/rules` · `POST /api/rules/reset` | Inspect, add (parsed and validated, then re-analyze), reset rules |
| `GET /api/canary` · `POST /api/canary` · `POST /api/canary/reset` | Issued decoys, trap events, reset |
| `GET /api/mitigations` · `POST /api/mitigations/decide` · `POST /api/mitigations/reset` | Tickets, approve/dismiss, reset decisions |
| `GET /api/alerts/preview?channel=slack` | Alert body preview (`slack`, `discord`, `email`) |
| `GET·POST /trap/*` | Only with `--honeypot`: record the request, answer with a fake response |

```bash
curl -s -X POST http://127.0.0.1:8080/api/analyze \
     -H 'Content-Type: application/json' \
     -d '{"sample": "attack_spray.log"}' | python3 -m json.tool | head -20
```

</details>

---

## Detection rules (Sigma / YARA)

The bundled set is 21 rules — Sigma 17, YARA 4 — implemented by a pure-Python parser and evaluator
(`hawkeye/rules.py`), so no external engine is required:

- Sigma: ARTEX automated-agent activity, credential access / dump commands, web RCE & command-injection probes,
  Movable Type exploit (CVE-2026-125615 · CVE-2026-139968), SonicWall SMA 1000 REST API bypass (CVE-2026-152654),
  Rocket TE Web Edition WebSocket TCP relay (CVE-2026-155261), ServiceNow AI Platform unsafe reflection (CVE-2026-138442),
  exposed diagnostic API paths (`/actuator`, `/swagger`), Nu.Validator schema/preset RCE (CVE-2026-161211),
  GLPI file deletion / session-log exposure / GenericObject PHP injection (CVE-2020-15175 · CVE-2026-52728),
  MongoDB Ops Manager password-reset twin-character abuse (CVE-2026-155101),
  Trellix HX Console host-header bypass / alternate-path upload / PDF `code=` SSRF
  (CVE-2026-107101 · CVE-2026-107105 · CVE-2026-13403),
  PaperCut NG/MF XML-RPC weak auth / Java deserialization / external API config tampering / scan path traversal
  (CVE-2026-94182 · CVE-2026-160619 · CVE-2026-160616 · CVE-2026-160618),
  VMware vCenter sendmail OS command injection (CVE-2026-149566),
  PgBouncer < 1.26.2 auth bypass / NULL-md5 password / replication HBA bypass / oversized packet
  (CVE-2026-145678~145684 · CVE-2026-145686),
  HaloPSA Halo2Shell alternate-path auth bypass / ticket-import SQL execution / admin API abuse /
  KB vote missing authorization (CVE-2026-160777 · CVE-2026-160778),
  and Ubiquiti UniFi OS path traversal / missing authorization / wrong-session exposure / ownership &
  privilege manipulation / SQL injection (CVE-2026-162355~162364)
- YARA: prompt-injection payload, jailbreak roleplay payload, web shell / reverse shell, encoded binary payload

Latest update (2027-01-01): two Sigma rules added from the 2026-12-31 CISA KEV addition (HaloPSA Halo2Shell,
CVE-2026-160777, with companion CVE-2026-160778) and the KISA advisory on Ubiquiti UniFi OS
(CVE-2026-162355~162364). They are validated against mock logs only; no live server or blocking was tested.

Use `--rules <path>` for your own files or directories, or paste rule text in the dashboard. Broken
rules are reported and skipped; analysis continues.

---

## Samples

| File | What it demonstrates |
|---|---|
| `samples/normal.log` | A quiet day of logins and web requests — expect *safe* |
| `samples/attack_spray.log` | 24 login attempts in 23 seconds across 12 accounts — expect *danger* |
| `samples/suspicious_enum.log` | 33 admin and config paths in 5 seconds — expect *caution* |
| `samples/mixed_artex.log` | ARTEX command-line traces plus exfiltration to a collect site |
| `samples/canary_triggered.log` | A decoy token appearing in a log line — *danger 100/100* |
| `samples/canary_registry.sample.json` | A canary registry to watch with `--canary-file` |
| `samples/exposure_open_ports.txt` · `exposure_risky.env` · `exposure_safe.conf` | Exposure review: open DB ports, plaintext secrets, a hardened config |
| `samples/phishing_attack.eml` · `phishing_safe.eml` | Phishing review: brand impersonation with a double-extension attachment, and a clean newsletter |

`dashboard.html` and `report.html` are pre-rendered snapshots (a dashboard and an HTML report) so you
can look at the output in a browser without starting the server. `tools/` regenerates them.

---

## Tests

```bash
python3 -m unittest discover -s tests -v
```

**496 tests, all passing** in this repository. They cover the parser and detectors, the scoring and
evidence text, the rule engine, exposure and phishing analysis, canaries and the local trap, the
mitigation queue and audit trail, the dashboard API and rendering, and — as a constraint check — that
no module contains network-client or shell-execution code. No test needs the network.

---

## Repository layout

```
main.py                  CLI entry point
hawkeye/
  cli.py                 argument parsing and terminal output
  parser.py              JSONL / sshd / nginx log parsing
  detector.py            behavioral anomaly detection and scoring
  rules.py               Sigma / YARA parser and evaluator
  exposure.py            port dumps, config files, masked secrets
  phishing.py            .eml header, auth, link and attachment analysis
  canary.py              decoy generation, registry, detection
  response.py            mitigation tickets, audit queue, alert payloads
  report.py              HTML report and JSON serialization
  web.py                 local dashboard (HTTP server, UI, API)
  models.py, ioc.py      shared data model and IOC tables
rules/sigma, rules/yara  bundled rules
samples/                 sample logs and inputs
tests/                   unittest suite (496 tests)
tools/                   sample and snapshot generators
dashboard.html           pre-rendered dashboard snapshot
report.html              pre-rendered report snapshot
```

---

## Limitations

HawkEye is a detection and review tool, not an agent on your hosts:

- It analyzes **text you give it**. There is no log shipper, agent, or syslog listener; you produce the
  dumps and files.
- Exposure review judges the dump, not reachability behind a firewall or security group.
- The Sigma engine treats `logsource` as display metadata only, and the YARA engine supports a subset
  of the language (no `import`, no set conditions).
- Thresholds are tuned against the bundled samples and the shapes they represent; tune them for your
  own traffic before relying on the verdicts.
- Verdicts, tickets, and alert bodies are advisory. Nothing here replaces a person reading the evidence.

---

## HawkEye Sentinel (separate edition)

**HawkEye Sentinel** — the Crypto Exchange Edition — is a **separate commercial / private edition** and
is **not** part of this repository. It builds on this core for exchange back-office workloads: withdrawal
APIs called at machine speed or split into many small transfers, transfers to addresses outside the
whitelist, KMS / private-key / seed access anomalies, and canary wallets. Its code, thresholds, and
procedures are intentionally kept out of the public core.

---

## License

**PolyForm Noncommercial License 1.0.0** — see [LICENSE](LICENSE).

You may use, change, and share HawkEye for **noncommercial purposes** (personal study, research,
experiment, hobby projects, and use by charities, educational institutions, public research
organizations, public safety or health organizations, environmental organizations, and government
institutions). **Commercial use, resale, or offering it as a paid or hosted service requires separate
permission** from the licensor.

Required Notice: Copyright 2026 AppGosu24 (Park Sehyeok) — https://github.com/AppGosu24

---

## Commercial Licensing & Collaboration

For commercial licensing, **HawkEye Sentinel** (Crypto Exchange Edition) inquiries, or technical collaboration with enterprises and financial institutions:

- **Email**: letgo2242@gmail.com
- **GitHub**: https://github.com/AppGosu24

---

## 한국어 요약

**HawkEye Core** 는 이미 가지고 있는 로그와 설정 덤프를 **읽기만 해서** "사람이 낼 수 없는 속도"의
행동을 찾아내고, 비전문가도 바로 이해할 수 있는 3단계 판정(안전 / 주의 / 위험)과 경보별 한 줄 근거로
알려 주는 방어 전용 도구입니다.

- **다섯 겹 방어**: ① 기계 속도 행동 이상 탐지(로그인 폭주·스프레이·경로 열거·유출) ② Sigma/YARA
  시그니처 룰(기본 21개, 직접 작성 가능) ③ 노출면·피싱 메일 점검(포트 덤프, `.env`·설정 파일, `.eml`)
  ④ 허니팟·카나리 미끼(미끼가 로그에 나타나면 위험 100/100) ⑤ **사람이 승인하는** 차단 권고
  (티켓·감사 로그·읽기용 스크립트·Slack/Discord/메일 본문)
- **안전 원칙**: 보호 대상은 읽기 전용, 외부 서버 스캔·공격 없음, 차단·잠금은 자동 실행하지 않고
  승인 대기까지만, 수집 데이터는 로컬 보관. 웹 대시보드는 `127.0.0.1` 에만 열립니다.
- **단계 구성**: 1~3단계 로그 분석(행동 탐지 · 로컬 대시보드 · Sigma/YARA 룰), 4단계 노출면·피싱
  메일 점검, 5단계 허니팟·카나리 미끼, 6단계 **수동 승인** 차단 권고(`--mitigate`)와 알림 본문
  (`--alert-format`)입니다.
- **의존성 없음**: Python 3.11 이상 + 표준 라이브러리만. 설치 과정이 없습니다.
- **빠른 실행**: `python3 main.py samples/attack_spray.log` → 판정·점수·근거 출력,
  `--html` 로 보고서, `--serve` 로 대시보드(`http://127.0.0.1:8080`).
- **테스트**: `python3 -m unittest discover -s tests` → 517개 전부 통과. 네트워크·셸 실행 코드가
  없다는 것도 테스트가 소스 검사로 확인합니다.
- **거래소 전용 에디션(HawkEye Sentinel)** 은 **별도의 비공개·상용 에디션**이며 이 저장소에 포함되지
  않습니다.
- **라이선스**: PolyForm Noncommercial License 1.0.0 — 개인 학습·연구·평가·비영리 기관 사용은
  허용, **상업적 사용·재판매·유료/호스팅 서비스 제공은 별도 허가 필요**.
- **상업 라이선스 · 협업 문의**: `letgo2242@gmail.com`
