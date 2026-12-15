"""HawkEye 명령줄 인터페이스.

사용 예
-------
    python3 main.py samples/normal.log
    python3 main.py samples/attack_spray.log --html report.html
    python3 -m hawkeye samples/suspicious_enum.log --json result.json
    python3 main.py --exposure samples/exposure_open_ports.txt
    python3 main.py --phishing samples/phishing_attack.eml
    python3 main.py --canary-generate --canary-dir decoys
    python3 main.py samples/canary_triggered.log --canary-file decoys/canary_registry.json
    python3 main.py samples/attack_spray.log --mitigate
    python3 main.py samples/attack_spray.log --alert-format slack
    python3 main.py --exposure samples/exposure_open_ports.txt --mitigate
    python3 main.py --serve --port 8080
    python3 main.py --serve --honeypot
    python3 main.py --serve --watch samples/attack_spray.log

종료 코드: 0 = 안전, 1 = 주의, 2 = 위험, 3 = 입력/사용 오류.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):     # `python3 hawkeye/cli.py` 직접 실행 지원
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hawkeye import __version__  # noqa: E402
from hawkeye.canary import (  # noqa: E402
    CANARY_KINDS,
    CanaryError,
    CanaryRegistry,
    default_registry,
    write_bundle,
)
from hawkeye.detector import analyze_file, analyze_text, summary_reason  # noqa: E402
from hawkeye.exposure import analyze_exposure_file, analyze_exposure_text  # noqa: E402
from hawkeye.models import VERDICT_SAFE  # noqa: E402
from hawkeye.phishing import (  # noqa: E402
    PhishingParseError,
    analyze_phishing_file,
    analyze_phishing_text,
)
from hawkeye.report import RULE_LABELS, analysis_to_dict, write_report  # noqa: E402
from hawkeye.response import (  # noqa: E402
    MitigationError,
    format_alert_payload,
    mitigation_lines,
)
from hawkeye.rules import (  # noqa: E402
    LEVEL_KO,
    RuleEngine,
    display_source,
    load_default_rules,
)

LINE = "─" * 62
DEFAULT_CANARY_DIR = "canary_decoys"
CANARY_RULE_IDS = ("canary_token", "honeypot_path")
VERDICT_ICON = {"안전": "🟢", "주의": "🟠", "위험": "🔴"}
MODE_TITLES = {
    "exposure": ("노출면 점검", "설정·포트 덤프 읽기 전용 분석"),
    "phishing": ("피싱 메일 분석", "메일 원문 오프라인 분석"),
}
ANSI = {
    "안전": "\033[32m",
    "주의": "\033[33m",
    "위험": "\033[31m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}


def _color(text: str, key: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{ANSI[key]}{text}{ANSI['reset']}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hawkeye",
        description="HawkEye — ARTEX 대응 방어 플랫폼 (로컬·읽기 전용 로그 분석)",
        epilog="종료 코드: 0 안전, 1 주의, 2 위험, 3 오류",
    )
    parser.add_argument(
        "logfile", nargs="?",
        help="분석할 로그 파일 경로 ('-' 이면 표준 입력). --serve 에서는 초기 분석 대상",
    )
    parser.add_argument(
        "--html", nargs="?", const="report.html", metavar="PATH",
        help="HTML 보고서를 저장 (경로 생략 시 report.html)",
    )
    parser.add_argument(
        "--json", nargs="?", const="result.json", metavar="PATH",
        help="분석 결과를 JSON으로 저장",
    )
    parser.add_argument(
        "--top", type=int, default=0, metavar="N",
        help="근거를 위험한 순서로 N개만 표시 (기본: 전부)",
    )
    parser.add_argument("--quiet", action="store_true", help="판정 한 줄만 출력")
    parser.add_argument("--no-color", action="store_true", help="색상 없이 출력")
    parser.add_argument(
        "--serve", action="store_true",
        help="로컬 웹 대시보드를 실행 (127.0.0.1 전용, 브라우저에서 판정·근거 확인)",
    )
    parser.add_argument(
        "--rules", action="append", default=[], metavar="PATH",
        help="Sigma(.yml/.yaml) · YARA(.yar/.yara) 룰 파일 또는 디렉터리 (여러 번 지정 가능)",
    )
    parser.add_argument(
        "--exposure", metavar="PATH",
        help="4단계: 노출면 점검 — ss/netstat/lsof 포트 덤프 또는 .env·설정 파일",
    )
    parser.add_argument(
        "--phishing", metavar="PATH",
        help="4단계: 피싱 메일 분석 — .eml 파일 또는 메일 원문",
    )
    parser.add_argument(
        "--default-rules", action="store_true",
        help="함께 제공되는 샘플 룰(rules/)을 함께 적용 (--serve 에서는 기본 켜짐)",
    )
    parser.add_argument(
        "--no-default-rules", action="store_true",
        help="--serve 에서 기본 제공 룰을 올리지 않음",
    )
    parser.add_argument(
        "--list-rules", action="store_true",
        help="불러온 Sigma/YARA 룰 목록만 출력하고 종료",
    )
    parser.add_argument(
        "--port", type=int, default=8080, metavar="PORT",
        help="--serve 의 포트 (기본 8080, 0 이면 빈 포트 자동 선택)",
    )
    parser.add_argument(
        "--canary-generate", action="store_true",
        help="5단계: 카나리 미끼 파일과 레지스트리를 --canary-dir 폴더에 생성 (명시할 때만 파일을 씀)",
    )
    parser.add_argument(
        "--canary-dir", metavar="DIR",
        help=f"--canary-generate 가 미끼 파일을 만들 폴더 (기본: ./{DEFAULT_CANARY_DIR})",
    )
    parser.add_argument(
        "--canary-file", metavar="REGISTRY.json",
        help="5단계: 카나리 레지스트리 — 로그를 분석하며 등록된 미끼 토큰·경로를 함께 감시",
    )
    parser.add_argument(
        "--honeypot", action="store_true",
        help="5단계: --serve 와 함께 실행하면 로컬 /trap/* 허니팟 트랩을 켬 (기본은 꺼짐)",
    )
    parser.add_argument(
        "--watch", metavar="PATH",
        help="--serve 와 함께: 이 로그 파일이 바뀌면 대시보드에 자동 반영",
    )
    parser.add_argument(
        "--mitigate", action="store_true",
        help="6단계: 분석 후 수동 승인 대기 차단 권고와 UFW·iptables·Nginx 명령을 함께 출력 (실행 없음)",
    )
    parser.add_argument(
        "--alert-format", choices=("slack", "discord", "email"), metavar="CHANNEL",
        help="6단계: 알림 본문만 stdout으로 출력 — slack(Block Kit JSON) · discord(Embed JSON) · email(텍스트). 외부 전송은 하지 않습니다",
    )
    parser.add_argument("--verbose", action="store_true", help="--serve 의 요청 로그 출력")
    parser.add_argument("--version", action="version", version=f"HawkEye {__version__}")
    return parser


def _result_to_dict(analysis) -> dict:
    """--json 출력 (웹 대시보드 API와 같은 직렬화기를 쓴다)."""
    return analysis_to_dict(analysis)


def _load_rule_engine(args, *, include_defaults: bool) -> tuple[RuleEngine | None, int]:
    """CLI 옵션(--rules / --default-rules)으로 룰 엔진을 만든다.

    깨진 룰 파일은 stderr 에 한국어 경고를 찍고 건너뛴다 (분석은 계속).
    경로 자체가 없으면 입력 오류(3)로 끝낸다.
    """
    engine = RuleEngine()
    if include_defaults:
        load_default_rules(engine)
    for raw in args.rules or []:
        path = Path(raw).expanduser()
        if not path.exists():
            print(f"오류: 룰 경로를 찾을 수 없습니다: {path}", file=sys.stderr)
            return None, 3
        engine.load_path(path)
    for issue in engine.issues:
        print(f"    ⚠ 룰을 건너뛰었습니다 — {issue}", file=sys.stderr)
    return engine, 0


def _load_canary(raw_path: str | None) -> tuple[CanaryRegistry | None, int]:
    """`--canary-file` 레지스트리를 읽는다 (5단계). 형식 오류는 입력 오류(3)."""
    if not raw_path:
        return None, 0
    path = Path(raw_path).expanduser()
    if not path.is_file():
        print(f"오류: 카나리 레지스트리를 찾을 수 없습니다: {path}", file=sys.stderr)
        return None, 3
    try:
        registry = CanaryRegistry.load(path)
    except CanaryError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return None, 3
    for issue in registry.issues:
        print(f"    ⚠ {issue}", file=sys.stderr)
    return registry, 0


def _run_canary_generate(args) -> int:
    """`--canary-generate`: 미끼 파일·레지스트리를 폴더에 만든다 (5단계)."""
    directory = Path(args.canary_dir or DEFAULT_CANARY_DIR).expanduser()
    registry = default_registry()
    try:
        result = write_bundle(registry, directory)
    except CanaryError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 3

    print()
    print("🛡️  HawkEye 카나리 미끼 발급 (5단계) — 모두 가짜 값입니다")
    print(f"    폴더: {result['directory']}")
    print(LINE)
    for item in result["files"]:
        token = registry.find(item["token"])
        label = token.label if token else ""
        print(f"  · {item['token']}  {item['kind']}  ({label})  →  {Path(item['path']).name}")
    for item in result["skipped"]:
        print(f"  · {item['token']}  건너뜀 — {item['reason']}: {Path(item['path']).name}")
    print(LINE)
    print(f"    레지스트리: {result['registry']}")
    print(f"    안내문:     {result['note']}")
    print()
    print("    다음 단계")
    print("      1) 미끼 파일을 운영 서버의 .env·백업·키 위치에 같은 이름으로 두세요.")
    print("      2) 로그를 분석할 때 이 레지스트리를 함께 넘기면 미끼가 열린 순간을 잡습니다:")
    print(f"         python3 main.py <로그파일> --canary-file {result['registry']}")
    print("      3) 대시보드에서 이 미끼를 자동 감시하고 로컬 트랩까지 켜려면:")
    print(
        f"         python3 main.py --serve --honeypot --canary-file {result['registry']}"
    )
    print()
    print("    ※ 미끼 값은 모두 HAWKEYE_CANARY_ 표식으로 시작합니다 — 실제 키가 아닙니다.")
    print(f"    ※ 생성한 유형: {', '.join(CANARY_KINDS)}")
    print()
    return 0


def _print_canary_line(analysis, canary: CanaryRegistry | None, color: bool = True) -> None:
    """카나리 감시 상태를 한 줄로 보여 준다 (5단계)."""
    if canary is None:
        return
    summary = canary.summary()
    fired = [alert for alert in analysis.alerts if alert.rule in CANARY_RULE_IDS]
    if fired:
        state = _color("🚨 발동", "위험", color)
    else:
        state = "발동 없음"
    print(
        f"    카나리 감시: 토큰 {summary['total']}개 · 미끼 경로 "
        f"{summary['all_paths']}개 — {state}"
    )


def _print_rules(engine: RuleEngine) -> None:
    summary = engine.summary()
    print()
    print(f"🛡️  HawkEye 보안 룰 목록 — {summary['total']}개 "
          f"(Sigma {summary['sigma']} · YARA {summary['yara']})")
    print(LINE)
    if not len(engine):
        print("    불러온 룰이 없습니다. --rules <경로> 또는 --default-rules 를 지정하세요.")
    for index, rule in enumerate(engine, start=1):
        print(
            f"  {index}. [{rule.kind}] [{rule.severity}] {rule.name}  ({rule.rule_id})"
        )
        if rule.description:
            print(f"     설명: {rule.description}")
        print(f"     심각도: {LEVEL_KO.get(rule.level, rule.level)} · 출처: {display_source(rule.source)}")
    print(LINE)
    print()


def print_report(analysis, top: int = 0, color: bool = True, quiet: bool = False,
                 rules: RuleEngine | None = None,
                 canary: CanaryRegistry | None = None) -> None:
    if getattr(analysis, "mode", "log") != "log":
        print_finding_report(analysis, top=top, color=color, quiet=quiet)
        return
    stats = analysis.stats
    if quiet:
        print(
            f"{VERDICT_ICON[analysis.verdict]} {analysis.verdict} "
            f"({analysis.score}/100) — {summary_reason(analysis)}"
        )
        return

    print()
    print(f"🛡️  {_color('HawkEye', 'bold', color)} — ARTEX 대응 방어 플랫폼 (읽기 전용 로그 분석)")
    print(
        f"    대상: {analysis.source}  ·  "
        f"{stats['lines']}줄 / 이벤트 {stats['events']}건"
        + (f" (해석 실패 {stats['unparsed']}줄)" if stats["unparsed"] else "")
    )
    print(LINE)

    verdict_text = f"{VERDICT_ICON[analysis.verdict]} 판정: {analysis.verdict}"
    print(
        f"    {_color(verdict_text, analysis.verdict, color)}"
        f"    위험도 {_color(str(analysis.score), 'bold', color)}/100"
    )
    print(f"    요약: {summary_reason(analysis)}")

    if stats["first_ts"] and stats["last_ts"]:
        print(
            f"    구간: {stats['first_ts']:%Y-%m-%d %H:%M:%S} ~ "
            f"{stats['last_ts']:%H:%M:%S}  ·  "
            f"출발지 {stats['unique_ips']}곳 · 계정 {stats['unique_users']}개"
        )
    print(LINE)

    if not analysis.alerts:
        print("    ✅ 임계값을 넘은 위험 행동이 없습니다.")
    else:
        alerts = analysis.alerts[:top] if top else analysis.alerts
        for index, alert in enumerate(alerts, start=1):
            label = alert.label or RULE_LABELS.get(alert.rule, alert.rule)
            head = _color(f"[{alert.severity}]", alert.severity, color)
            kind = f" · {alert.rule_type}" if alert.rule_type else ""
            print(f"  {index}. {head} {label} ({alert.rule}{kind}) · {alert.count}건")
            print(f"     근거: {alert.reason}")
        if top and len(analysis.alerts) > top:
            print(f"  … 외 {len(analysis.alerts) - top}건")

    print(LINE)
    if rules is not None and len(rules):
        summary = rules.summary()
        print(
            f"    보안 룰: {summary['total']}개 적용 "
            f"(Sigma {summary['sigma']} · YARA {summary['yara']})"
        )
    _print_canary_line(analysis, canary, color)
    print(f"    판정 기준: 30점 이상 주의, 70점 이상 위험.  {_color('방어 전용·외부 전송 없음', 'dim', color)}")
    print()


def _findings_facts(analysis) -> str:
    """4단계 분석 결과의 한 줄 통계."""
    stats = analysis.stats
    if analysis.mode == "exposure":
        return (
            f"검사한 줄 {stats.get('lines', 0)}개 · LISTEN 소켓 {stats.get('listeners', 0)}개 · "
            f"외부 공개 민감 포트 {stats.get('sensitive', 0)}개"
        )
    if analysis.mode == "phishing":
        return (
            f"링크 {stats.get('links', 0)}개 · 첨부 {stats.get('attachments', 0)}개 · "
            f"SPF/DKIM/DMARC 실패 {stats.get('auth_headers_failed', 0)}건"
        )
    return ""


def _detail_lines(analysis) -> list[str]:
    """4단계 분석의 부가 정보 (헤더·포트 요약)."""
    details = analysis.details or {}
    lines: list[str] = []
    if analysis.mode == "exposure":
        ports = details.get("ports") or []
        external = [item for item in ports if item.get("external")]
        if external:
            shown = ", ".join(
                f"{item['address']}({item['service']})" for item in external[:6]
            )
            if len(external) > 6:
                shown += f" 외 {len(external) - 6}개"
            lines.append(f"외부에 열린 포트: {shown}")
        if details.get("secrets"):
            labels = []
            for item in details["secrets"]:
                if item.get("label") not in labels:
                    labels.append(item.get("label"))
            lines.append(f"평문 시크릿: {', '.join(str(label) for label in labels[:6])}")
    elif analysis.mode == "phishing":
        headers = details.get("headers") or {}
        auth = details.get("auth") or {}
        for name in ("From", "Reply-To", "Return-Path", "Subject"):
            value = headers.get(name)
            if value:
                lines.append(f"{name}: {value[:110]}")
        if auth:
            lines.append(
                f"인증: SPF {auth.get('spf', '-')} · DKIM {auth.get('dkim', '-')} · "
                f"DMARC {auth.get('dmarc', '-')} ({auth.get('source', '-')})"
            )
    return lines


def print_finding_report(analysis, top: int = 0, color: bool = True, quiet: bool = False) -> None:
    """4단계(노출면·피싱) 결과를 콘솔에 보여 준다."""
    if quiet:
        print(
            f"{VERDICT_ICON[analysis.verdict]} {analysis.verdict} "
            f"({analysis.score}/100) — {summary_reason(analysis)}"
        )
        return

    title, subtitle = MODE_TITLES.get(analysis.mode, ("분석", ""))
    print()
    print(f"🛡️  {_color('HawkEye', 'bold', color)} — {title} ({subtitle})")
    print(f"    대상: {analysis.source}  ·  {_findings_facts(analysis)}")
    print(LINE)

    verdict_text = f"{VERDICT_ICON[analysis.verdict]} 판정: {analysis.verdict}"
    print(
        f"    {_color(verdict_text, analysis.verdict, color)}"
        f"    위험도 {_color(str(analysis.score), 'bold', color)}/100"
    )
    print(f"    요약: {summary_reason(analysis)}")
    for line in _detail_lines(analysis):
        print(f"    {line}")
    print(LINE)

    if not analysis.alerts:
        print("    ✅ 기준을 넘은 노출·위장 징후가 없습니다.")
    else:
        alerts = analysis.alerts[:top] if top else analysis.alerts
        for index, alert in enumerate(alerts, start=1):
            label = alert.label or RULE_LABELS.get(alert.rule, alert.rule)
            head = _color(f"[{alert.severity}]", alert.severity, color)
            target = f" · {alert.target}" if alert.target else ""
            print(f"  {index}. {head} {label} ({alert.rule}){target} · {alert.count}건")
            print(f"     근거: {alert.reason}")
            for evidence in alert.evidence[:2]:
                print(f"     줄: {evidence[:150]}")
        if top and len(analysis.alerts) > top:
            print(f"  … 외 {len(analysis.alerts) - top}건")

    actions = [alert.action for alert in analysis.alerts if alert.action]
    unique: list[str] = []
    for action in actions:
        if action not in unique:
            unique.append(action)
    print(LINE)
    if unique:
        print("    권고 조치 (다음 할 일)")
        for index, action in enumerate(unique[:8], start=1):
            print(f"      {index}. {action}")
    print(f"    판정 기준: 30점 이상 주의, 70점 이상 위험.  {_color('방어 전용·외부 전송 없음', 'dim', color)}")
    print()


def _print_mitigations(analysis, color: bool = True) -> None:
    """6단계: 수동 승인 대기 차단 권고를 콘솔에 보여 준다 (명령은 복사용 미리보기)."""
    print(LINE)
    print(
        "    🛡️  "
        + _color("차단 권고 (수동 승인 대기)", "bold", color)
        + " — HawkEye는 어떤 명령도 실행하지 않습니다"
    )
    for line in mitigation_lines(analysis):
        print(line)
    print(LINE)
    print("    ※ 승인·거절은 대시보드(차단 권고 · 알림 탭)에서 기록하고,")
    print("      승인된 조치만 `실행 스크립트 내보내기`로 복사해 직접 실행하세요.")
    print()


def _emit_outputs(analysis, args, color: bool, rules=None, canary=None) -> int:
    """결과 출력 (+ 6단계 `--mitigate` · `--alert-format`).

    `--alert-format` 을 쓰면 사람용 리포트 대신 알림 본문만 stdout에 찍는다
    (파이프로 바로 넘길 수 있게 하기 위해서다).
    """
    if args.alert_format:
        try:
            print(format_alert_payload(analysis, channel=args.alert_format))
        except MitigationError as exc:
            print(f"오류: {exc}", file=sys.stderr)
            return 3
        _write_outputs(analysis, args)
        return 0
    print_report(
        analysis, top=args.top, color=color, quiet=args.quiet, rules=rules, canary=canary
    )
    if args.mitigate:
        _print_mitigations(analysis, color)
    _write_outputs(analysis, args)
    return 0


def _serve(args, parser: argparse.ArgumentParser) -> int:
    """`--serve`: 로컬(127.0.0.1) 웹 대시보드를 띄운다."""
    from hawkeye import web  # 로컬 서버가 필요할 때만 불러온다 (일반 분석은 가볍게 유지)

    if not 0 <= args.port <= 65535:
        parser.error("포트 번호는 0~65535 사이여야 합니다.")

    watch = Path(args.watch).expanduser() if args.watch else None
    if watch is not None and not watch.is_file():
        print(f"오류: 감시할 로그 파일을 찾을 수 없습니다: {watch}", file=sys.stderr)
        return 3

    engine, code = _load_rule_engine(args, include_defaults=not args.no_default_rules)
    if code != 0:
        return code

    canary, code = _load_canary(args.canary_file)
    if code != 0:
        return code

    default = None
    if args.logfile and args.logfile != "-":
        path = Path(args.logfile)
        if not path.is_file():
            print(f"오류: 로그 파일을 찾을 수 없습니다: {path}", file=sys.stderr)
            return 3
        default = path
    elif watch is not None:
        default = watch

    return web.serve(
        port=args.port,
        default_source=default,
        watch_path=watch,
        verbose=args.verbose,
        rules=engine,
        honeypot=args.honeypot,
        canary=canary,
    )


def _write_outputs(analysis, args) -> None:
    """--html / --json 출력 파일을 쓴다."""
    if args.html:
        target = write_report(analysis, args.html)
        print(f"    📄 HTML 보고서 저장: {target.resolve()}")
    if args.json:
        target = Path(args.json)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(_result_to_dict(analysis), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"    🧾 JSON 저장: {target.resolve()}")


def _run_finding_mode(mode: str, raw_path: str, args, color: bool) -> int:
    """4단계: --exposure / --phishing 실행."""
    if args.logfile:
        print(
            "오류: 로그 파일과 --exposure/--phishing 은 함께 지정할 수 없습니다. "
            "하나만 선택하세요.",
            file=sys.stderr,
        )
        return 3

    try:
        if raw_path == "-":
            text = sys.stdin.read()
            analysis = (
                analyze_exposure_text(text, source="<표준 입력>")
                if mode == "exposure"
                else analyze_phishing_text(text, source="<표준 입력>")
            )
        else:
            path = Path(raw_path).expanduser()
            if not path.is_file():
                print(f"오류: 파일을 찾을 수 없습니다: {path}", file=sys.stderr)
                return 3
            analysis = (
                analyze_exposure_file(path) if mode == "exposure"
                else analyze_phishing_file(path)
            )
    except OSError as exc:
        print(f"오류: 파일을 읽지 못했습니다 — {exc}", file=sys.stderr)
        return 3
    except PhishingParseError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 3

    code = _emit_outputs(analysis, args, color)
    return analysis.exit_code() if code == 0 else code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    color = sys.stdout.isatty() and not args.no_color

    if args.honeypot and not args.serve:
        print(
            "오류: --honeypot 은 --serve 와 함께 써야 합니다. "
            "(예: python3 main.py --serve --honeypot)",
            file=sys.stderr,
        )
        return 3

    if (args.mitigate or args.alert_format) and args.serve:
        print(
            "오류: --mitigate · --alert-format 은 --serve 와 함께 쓸 수 없습니다. "
            "대시보드의 '차단 권고 · 알림' 탭을 쓰거나, 파일을 직접 분석하세요.",
            file=sys.stderr,
        )
        return 3

    if args.serve:
        if args.exposure or args.phishing:
            print(
                "오류: --serve 와 --exposure/--phishing 은 함께 쓸 수 없습니다. "
                "대시보드의 모드 탭에서 분석하세요.",
                file=sys.stderr,
            )
            return 3
        if args.canary_generate:
            print(
                "오류: --canary-generate 는 대시보드 없이 단독으로 실행하세요.",
                file=sys.stderr,
            )
            return 3
        return _serve(args, parser)

    if args.canary_generate:
        if args.logfile or args.exposure or args.phishing or args.canary_file:
            print(
                "오류: --canary-generate 는 로그·노출면·피싱 분석과 함께 쓸 수 없습니다. "
                "미끼 발급만 하려면 로그 파일 없이 실행하세요.",
                file=sys.stderr,
            )
            return 3
        if args.mitigate or args.alert_format:
            print(
                "오류: --mitigate · --alert-format 은 분석 결과가 필요합니다 "
                "(--canary-generate 와 함께 쓸 수 없습니다).",
                file=sys.stderr,
            )
            return 3
        return _run_canary_generate(args)

    engine, code = _load_rule_engine(
        args, include_defaults=args.default_rules,
    )
    if code != 0:
        return code

    if args.list_rules:
        if args.mitigate or args.alert_format:
            print(
                "오류: --list-rules 는 룰 목록만 출력합니다 "
                "(--mitigate · --alert-format 과 함께 쓸 수 없습니다).",
                file=sys.stderr,
            )
            return 3
        _print_rules(engine)
        return 0

    canary, code = _load_canary(args.canary_file)
    if code != 0:
        return code

    requested = [
        (name, path)
        for name, path in (
            ("exposure", args.exposure),
            ("phishing", args.phishing),
        )
        if path
    ]
    if len(requested) > 1:
        print(
            "오류: --exposure · --phishing 은 한 번에 하나만 지정할 수 있습니다.",
            file=sys.stderr,
        )
        return 3
    if requested and args.canary_file:
        print(
            "오류: --canary-file 은 로그 분석에서만 씁니다 "
            "(--exposure·--phishing 과 함께 쓸 수 없습니다).",
            file=sys.stderr,
        )
        return 3
    if requested:
        return _run_finding_mode(requested[0][0], requested[0][1], args, color)

    if not args.logfile:
        parser.error("분석할 로그 파일을 지정하거나, --exposure · --phishing · --serve 중 하나를 사용하세요.")

    try:
        if args.logfile == "-":
            text = sys.stdin.read()
            analysis = analyze_text(text, source="<표준 입력>", rules=engine, canary=canary)
        else:
            path = Path(args.logfile)
            if not path.is_file():
                parser.error(f"로그 파일을 찾을 수 없습니다: {path}")
            analysis = analyze_file(path, rules=engine, canary=canary)
    except OSError as exc:
        print(f"오류: 로그를 읽지 못했습니다 — {exc}", file=sys.stderr)
        return 3

    code = _emit_outputs(analysis, args, color, rules=engine, canary=canary)
    return analysis.exit_code() if code == 0 else code


if __name__ == "__main__":
    raise SystemExit(main())
