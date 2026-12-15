"""HawkEye HTML 보고서 생성기.

외부 CSS·폰트·이미지를 쓰지 않는 단일 파일 보고서를 만든다.
CSP(default-src 'none')로 브라우저가 무엇도 외부에서 불러오지 못하게 막는다.
"""

from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path

from hawkeye.canary import alert_paths, alert_tokens, is_canary_rule
from hawkeye.detector import summary_reason
from hawkeye.models import (
    SEVERITY_CAUTION,
    SEVERITY_DANGER,
    Analysis,
    collect_actions,
)
from hawkeye.response import build_mitigations

RULE_LABELS = {
    "login_burst": "기계 속도 로그인",
    "login_spray": "패스워드 스프레이",
    "enumeration": "경로 열거 스캔",
    "http_burst": "요청 폭주",
    "exfiltration": "외부 유출",
    "exfiltration_domain": "추가 유출 경로",
    "ioc_string": "침해 지표(IOC)",
    "success_after_burst": "로그인 성공(침해 의심)",
    "canary_token": "카나리 토큰 발동",
    "honeypot_path": "허니팟 경로 접근",
}

VERDICT_CLASS = {"안전": "safe", "주의": "caution", "위험": "danger"}

#: 4단계 보고서 문구
MODE_TITLES = {
    "log": ("로그 분석", "ARTEX 대응 방어 전용 · 읽기 전용 로그 분석"),
    "exposure": ("노출면 점검", "설정·포트 덤프 읽기 전용 분석"),
    "phishing": ("피싱 메일 분석", "메일 원문 오프라인 분석"),
}
MODE_SAFE_TEXT = {
    "log": "특이 행동이 발견되지 않았습니다.",
    "exposure": "외부에 열린 DB·캐시·관리 포트와 평문 시크릿·위험 설정이 발견되지 않았습니다.",
    "phishing": "발신 도메인·인증 결과·링크·첨부파일에서 위장 징후가 발견되지 않았습니다.",
}


def _stat_items(analysis: Analysis) -> list[tuple[str, object]]:
    """보고서 상단 통계 — 분석 종류에 따라 항목을 고른다."""
    stats = analysis.stats
    mode = getattr(analysis, "mode", "log") or "log"
    if mode == "exposure":
        return [
            ("검사한 줄", stats.get("lines", 0)),
            ("LISTEN 소켓", stats.get("listeners", 0)),
            ("외부 공개 포트", stats.get("external", 0)),
            ("민감 포트", stats.get("sensitive", 0)),
            ("평문 시크릿", stats.get("secrets", 0)),
            ("위험 설정", stats.get("issues", 0)),
        ]
    if mode == "phishing":
        return [
            ("본문 링크", stats.get("links", 0)),
            ("첨부파일", stats.get("attachments", 0)),
            ("인증 실패(SPF/DKIM/DMARC)", stats.get("auth_headers_failed", 0)),
            ("검사한 도메인", stats.get("suspicious_domains", 0)),
            ("사회공학 문구", stats.get("phrases", 0)),
        ]
    top_ip = stats["top_ip"][0] or "-"
    return [
        ("분석 줄 수", stats["lines"]),
        ("해석된 이벤트", stats["events"]),
        ("로그인 실패", stats["auth_fail"]),
        ("웹 요청", stats["web"]),
        ("출발지 IP", stats["unique_ips"]),
        ("계정 수", stats["unique_users"]),
        ("최다 출발지", top_ip),
        ("해석 실패 줄", stats["unparsed"]),
    ]


_CSS = """
:root{
  --bg:#0d1117; --panel:#161b22; --panel-2:#1c2129; --line:#2d333b;
  --text:#e6edf3; --muted:#8b949e;
  --safe:#2ea043; --caution:#d29922; --danger:#f85149;
  --accent:#58a6ff;
}
*{box-sizing:border-box;}
body{
  margin:0; padding:32px 20px 56px; background:var(--bg); color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Malgun Gothic",
    "Apple SD Gothic Neo","Noto Sans KR",Roboto,sans-serif;
  line-height:1.55; -webkit-font-smoothing:antialiased;
}
.wrap{max-width:1000px;margin:0 auto;}
header.top{display:flex;justify-content:space-between;align-items:flex-start;
  gap:16px;flex-wrap:wrap;margin-bottom:22px;}
.brand{font-size:22px;font-weight:700;letter-spacing:-.2px;}
.brand span{color:var(--accent);}
.meta{color:var(--muted);font-size:13px;text-align:right;word-break:break-all;}
.meta b{color:var(--text);font-weight:600;}
.hero{background:linear-gradient(180deg,var(--panel),var(--panel-2));
  border:1px solid var(--line);border-radius:16px;padding:26px 26px 22px;
  display:grid;grid-template-columns:auto 1fr;gap:26px;align-items:center;}
@media(max-width:680px){.hero{grid-template-columns:1fr;}}
.verdict{display:flex;flex-direction:column;align-items:center;gap:6px;
  min-width:170px;}
.badge{font-size:34px;font-weight:800;padding:14px 30px;border-radius:14px;
  letter-spacing:1px;border:2px solid;}
.badge.safe{color:var(--safe);border-color:var(--safe);background:rgba(46,160,67,.12);}
.badge.caution{color:var(--caution);border-color:var(--caution);background:rgba(210,153,34,.12);}
.badge.danger{color:var(--danger);border-color:var(--danger);background:rgba(248,81,73,.12);}
.score{font-size:13px;color:var(--muted);}
.score b{font-size:22px;color:var(--text);}
.gauge{height:10px;border-radius:6px;background:#21262d;overflow:hidden;margin-top:14px;}
.gauge > i{display:block;height:100%;border-radius:6px;}
.gauge.safe > i{background:var(--safe);}
.gauge.caution > i{background:var(--caution);}
.gauge.danger > i{background:var(--danger);}
.scale{display:flex;justify-content:space-between;font-size:11px;color:var(--muted);
  margin-top:6px;}
h2{font-size:15px;font-weight:600;color:var(--muted);letter-spacing:.04em;
  text-transform:uppercase;margin:34px 0 12px;}
.lead{font-size:15px;margin:0 0 10px;}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;
  padding:16px 18px;margin-bottom:12px;border-left:4px solid var(--line);}
.card.danger{border-left-color:var(--danger);}
.card.caution{border-left-color:var(--caution);}
.card.info{border-left-color:var(--accent);}
.card-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;
  margin-bottom:6px;}
.chip{font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;}
.chip.danger{background:rgba(248,81,73,.16);color:var(--danger);}
.chip.caution{background:rgba(210,153,34,.16);color:var(--caution);}
.chip.info{background:rgba(88,166,255,.16);color:var(--accent);}
.rule{font-weight:700;font-size:15px;}
.facts{color:var(--muted);font-size:12px;margin-left:auto;}
.reason{margin:2px 0 0;font-size:14.5px;}
details{margin-top:10px;}
summary{cursor:pointer;color:var(--muted);font-size:12.5px;}
pre{background:#0b0f14;border:1px solid var(--line);border-radius:8px;
  padding:10px 12px;overflow-x:auto;font-size:12px;color:#c9d1d9;margin:8px 0 0;
  white-space:pre-wrap;word-break:break-all;}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;
  padding:12px 14px;}
.stat .k{font-size:12px;color:var(--muted);}
.stat .v{font-size:20px;font-weight:700;margin-top:2px;}
.bars{display:flex;align-items:flex-end;gap:2px;height:110px;padding:10px;
  background:var(--panel);border:1px solid var(--line);border-radius:10px;}
.bars .bar{flex:1;min-width:2px;background:var(--accent);border-radius:2px 2px 0 0;
  opacity:.75;}
.bars .bar.hot{background:var(--danger);opacity:1;}
.axis{display:flex;justify-content:space-between;font-size:11px;
  color:var(--muted);margin-top:6px;}
.empty{background:var(--panel);border:1px dashed var(--line);border-radius:12px;
  padding:22px;color:var(--muted);font-size:14px;}
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);
  color:var(--muted);font-size:12px;}
.tag{display:inline-block;border:1px solid var(--line);border-radius:999px;
  padding:2px 9px;margin-right:6px;font-size:11px;color:var(--muted);}
.canary-alert{background:rgba(248,81,73,.12);border:2px solid var(--danger);
  border-radius:12px;padding:16px 20px;margin:22px 0 4px;}
.canary-title{font-size:17px;font-weight:800;color:#ff9b94;}
.canary-body{margin-top:6px;font-size:13.5px;color:var(--text);}
.canary-facts{margin-top:8px;font-size:12px;color:var(--muted);word-break:break-all;}
"""


def _e(value) -> str:
    return html.escape("" if value is None else str(value))


def mitigation_summary(analysis: Analysis) -> dict:
    """6단계: 차단 권고 요약 (보고서·JSON·화면 공통, 승인 전 '대기중' 상태)."""
    proposals = build_mitigations(analysis)
    return {
        "total": len(proposals),
        "proposals": [item.to_dict() for item in proposals],
    }


def _canary_summary(analysis: Analysis) -> dict:
    """5단계: 카나리 발동 요약 (JSON·화면 공통)."""
    rules = [alert.rule for alert in analysis.alerts if is_canary_rule(alert.rule)]
    summary = {
        "triggered": bool(rules),
        "tokens": alert_tokens(analysis.alerts),
        "paths": alert_paths(analysis.alerts),
        "alerts": len(rules),
    }
    wallet = (analysis.details or {}).get("canary") or {}
    if wallet.get("triggered"):
        summary["triggered"] = True
        summary["wallet"] = True
    return summary


def analysis_to_dict(analysis: Analysis, *, include_evidence: bool = False) -> dict:
    """Analysis를 JSON 직렬화 가능한 dict로 바꾼다.

    CLI의 `--json` 출력과 웹 대시보드 API가 같은 모양을 쓰도록 한 곳에 모았다.
    웹 대시보드는 원본 로그 근거(`evidence`)까지 필요하므로 옵션으로 더한다.
    4단계(노출면·피싱) 결과는 `mode`·`summary`·`details` 로 구분한다.
    """
    payload = {
        "source": analysis.source,
        "mode": getattr(analysis, "mode", "log") or "log",
        "verdict": analysis.verdict,
        "score": analysis.score,
        "reasons": analysis.reasons,
        "summary": summary_reason(analysis),
        "stats": {
            key: (value.isoformat() if hasattr(value, "isoformat") else value)
            for key, value in analysis.stats.items()
        },
        "alerts": [],
        "unparsed_lines": len(analysis.unparsed),
        "rules": list(analysis.rules),
        "actions": collect_actions(analysis),
        "canary": _canary_summary(analysis),
        "mitigations": mitigation_summary(analysis),
    }
    if getattr(analysis, "details", None):
        payload["details"] = analysis.details
    for alert in analysis.alerts:
        item = {
            "rule": alert.rule,
            "label": alert.label or RULE_LABELS.get(alert.rule, alert.rule),
            "type": alert.rule_type,
            "rule_source": alert.rule_source,
            "severity": alert.severity,
            "score": alert.score,
            "reason": alert.reason,
            "count": alert.count,
            "ip": alert.ip,
            "target": alert.target,
            "action": alert.action,
            "first_seen": alert.first_seen.isoformat() if alert.first_seen else None,
            "last_seen": alert.last_seen.isoformat() if alert.last_seen else None,
        }
        if include_evidence:
            item["user"] = alert.user
            item["evidence"] = list(alert.evidence)
        payload["alerts"].append(item)
    return payload



def _fmt_ts(value: datetime | None) -> str:
    if value is None:
        return "-"
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _gauge(score: int, verdict: str) -> str:
    cls = VERDICT_CLASS[verdict]
    return (
        f'<div class="gauge {cls}"><i style="width:{max(2, min(score, 100))}%"></i></div>'
        '<div class="scale"><span>0 안전</span><span>30 주의</span>'
        '<span>70 위험</span><span>100</span></div>'
    )


def _canary_banner(analysis: Analysis) -> str:
    """카나리·허니팟이 발동했을 때 보고서 맨 위에 붙는 경고."""
    summary = _canary_summary(analysis)
    if not summary["triggered"]:
        return ""
    facts = []
    if summary["tokens"]:
        facts.append("발동 토큰: " + ", ".join(summary["tokens"]))
    if summary["paths"]:
        facts.append("접근된 미끼 경로: " + ", ".join(summary["paths"]))
    return (
        '<section class="canary-alert">'
        '<div class="canary-title">🚨 카나리·허니팟 발동 — 미끼 파일이 읽혔습니다</div>'
        '<div class="canary-body">정상 사용자·정상 프로그램은 이 미끼에 접근하지 않습니다. '
        '침해가 확정된 것으로 보고 즉시 원인 계정과 출발지를 확인하세요.</div>'
        f'<div class="canary-facts">{_e(" · ".join(facts))}</div>'
        "</section>"
    )


def _alert_card(alert) -> str:
    cls = "danger" if alert.severity == SEVERITY_DANGER else (
        "caution" if alert.severity == SEVERITY_CAUTION else "info"
    )
    label = alert.label or RULE_LABELS.get(alert.rule, alert.rule)
    facts = []
    if alert.rule_type:
        facts.append(alert.rule_type)
    if alert.count:
        facts.append(f"{alert.count}건")
    if alert.ip:
        facts.append(alert.ip)
    elif alert.target:
        facts.append(str(alert.target))
    if alert.first_seen:
        facts.append(_fmt_ts(alert.first_seen))
    evidence = ""
    if alert.evidence:
        rows = "\n".join(_e(line) for line in alert.evidence)
        evidence = (
            "<details><summary>원본 로그 근거 보기 "
            f"({len(alert.evidence)}줄)</summary><pre>{rows}</pre></details>"
        )
    return (
        f'<div class="card {cls}">'
        f'<div class="card-head"><span class="chip {cls}">{_e(alert.severity)}</span>'
        f'<span class="rule">{_e(label)}</span>'
        f'<span class="facts">{_e(" · ".join(facts))}</span></div>'
        f'<p class="reason">{_e(alert.reason)}</p>{evidence}</div>'
    )


def _mitigation_section(analysis: Analysis) -> str:
    """6단계: 보고서에 붙는 차단 권고 요약 (명령은 복사용 미리보기)."""
    proposals = build_mitigations(analysis)
    if not proposals:
        return (
            '<h2>차단 권고 (수동 승인)</h2>'
            '<div class="empty">이 분석에서 자동으로 도출된 차단 권고가 없습니다. '
            "탐지 근거의 권고 조치를 참고하세요.</div>"
        )
    cards = []
    for item in proposals:
        cls = "danger" if item.severity == SEVERITY_DANGER else (
            "caution" if item.severity == SEVERITY_CAUTION else "info"
        )
        commands = "\n".join(
            f"{command['label']}: {command['command']}" for command in item.commands
        )
        labels = "".join(
            f'<span class="tag">{_e(label)}</span>' for label in item.labels
        )
        cards.append(
            f'<div class="card {cls}">'
            f'<div class="card-head"><span class="chip {cls}">{_e(item.severity)}</span>'
            f'<span class="rule">{_e(item.title)}</span>'
            f'<span class="facts">{_e(item.kind_label)} · {_e(item.target)} · {_e(item.status_label)}</span>'
            f"</div>"
            f'<p class="reason">{_e(item.reason)}</p>'
            f'<div style="margin-top:4px">{labels}</div>'
            f"<details><summary>복사용 명령 보기 ({len(item.commands)}개)</summary>"
            f"<pre>{_e(commands)}</pre></details>"
            f"</div>"
        )
    return (
        f'<h2>차단 권고 (수동 승인 대기 {len(proposals)}건)</h2>'
        '<div class="empty" style="margin-bottom:12px">아래 명령은 복사용 미리보기입니다. '
        "HawkEye는 어떤 명령도 실행하지 않으며, 승인·거절은 로컬 대시보드에서 기록합니다.</div>"
        + "".join(cards)
    )


def _timeline(analysis: Analysis) -> str:
    timed = [e.ts for e in analysis.events if e.ts is not None]
    if not timed:
        return ""
    timed.sort()
    first, last = timed[0], timed[-1]
    span = (last - first).total_seconds()
    if span <= 0:
        span = 1.0
    buckets = 48
    bucket = max(span / buckets, 1.0)
    counts = [0] * buckets
    for ts in timed:
        index = int((ts - first).total_seconds() / bucket)
        index = min(max(index, 0), buckets - 1)
        counts[index] += 1
    peak = max(counts) or 1
    bars = []
    for value in counts:
        height = max(1.5, value / peak * 100) if value else 1.5
        hot = " hot" if value == peak and peak >= 5 else ""
        bars.append(
            f'<div class="bar{hot}" style="height:{height:.1f}%" '
            f'title="{value}건"></div>'
        )
    return (
        '<h2>시간대별 이벤트</h2>'
        '<div class="bars">' + "".join(bars) + "</div>"
        '<div class="axis"><span>' + _e(_fmt_ts(first)) + "</span><span>"
        + _e(_fmt_ts(last)) + "</span></div>"
    )


def render_html(analysis: "Analysis", generated_at: datetime | None = None) -> str:
    """Analysis를 단일 HTML 문서로 렌더링한다."""
    generated_at = generated_at or datetime.now()
    cls = VERDICT_CLASS[analysis.verdict]
    stats = analysis.stats
    mode = getattr(analysis, "mode", "log") or "log"
    mode_title, mode_subtitle = MODE_TITLES.get(mode, MODE_TITLES["log"])

    alert_cards = "".join(_alert_card(a) for a in analysis.alerts)
    if not alert_cards:
        alert_cards = (
            '<div class="empty">' + _e(MODE_SAFE_TEXT.get(mode, MODE_SAFE_TEXT["log"]))
            + "</div>"
        )

    lead = analysis.alerts[0].reason if analysis.alerts else summary_reason(analysis)

    stat_html = "".join(
        f'<div class="stat"><div class="k">{_e(k)}</div>'
        f'<div class="v">{_e(v)}</div></div>'
        for k, v in _stat_items(analysis)
    )

    kst = generated_at.strftime("%Y-%m-%d %H:%M:%S")
    if mode == "log":
        period = f'{_fmt_ts(stats["first_ts"])} ~ {_fmt_ts(stats["last_ts"])}'
    else:
        period = "시각 정보 없음 (파일 전체)"

    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'">
<title>HawkEye {_e(mode_title)} 보고서 — {_e(analysis.verdict)}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div>
      <div class="brand">🛡️ Hawk<span>Eye</span> {_e(mode_title)} 보고서</div>
      <div class="meta">{_e(mode_subtitle)}</div>
    </div>
    <div class="meta">
      <b>대상</b> {_e(analysis.source)}<br>
      <b>생성</b> {_e(kst)}<br>
      <b>분석 구간</b> {_e(period)}
    </div>
  </header>

  <section class="hero">
    <div class="verdict">
      <div class="badge {cls}">{_e(analysis.verdict)}</div>
      <div class="score">위험도 <b>{analysis.score}</b> / 100</div>
    </div>
    <div>
      <p class="lead">{_e(lead)}</p>
      {_gauge(analysis.score, analysis.verdict)}
    </div>
  </section>

  <h2>탐지 근거 ({len(analysis.alerts)}건)</h2>
  {_canary_banner(analysis)}
  {alert_cards}

  {_mitigation_section(analysis)}

  {_timeline(analysis)}

  <h2>분석 통계</h2>
  <div class="grid">{stat_html}</div>

  <footer>
    <span class="tag">방어 전용</span><span class="tag">읽기 전용</span>
    <span class="tag">로컬 분석</span><span class="tag">외부 전송 없음</span>
    <div style="margin-top:8px">
      이 보고서는 로컬 파일만 읽어 만들었습니다. 네트워크 요청, 스캔, 역추적 기능은 없습니다.
      판정 기준: 점수 30 이상 주의, 70 이상 위험.
    </div>
  </footer>
</div>
</body>
</html>
"""


def write_report(analysis: Analysis, path: str | Path) -> Path:
    """HTML 보고서를 파일로 저장하고 경로를 돌려준다."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(analysis), encoding="utf-8")
    return target
