"""HawkEye 로컬 웹 대시보드 (2~6단계).

127.0.0.1 에만 열리는 읽기 전용 HTTP 서버로, 로그 분석(1~3단계)뿐 아니라
**노출면 점검**과 **피싱 메일 분석**(4단계), **허니팟·카나리**(5단계),
**차단 권고·알림**(6단계)도 같은 화면에서 다룬다.

    python3 main.py --serve
    python3 main.py --serve --port 8080
    python3 main.py --serve --port 8080 samples/attack_spray.log
    python3 main.py --serve --watch samples/attack_spray.log
    python3 main.py --serve --honeypot --canary-file decoys/canary_registry.json

설계 원칙 (1단계와 같다)
-------------------------
- 방어 전용: 이미 만들어진 판정을 보여 주기만 한다. 스캔·역추적·공격 기능은 없다.
- 읽기 전용: 샘플·감시 파일을 읽기만 하고, 붙여넣거나 업로드한 로그는
  브라우저와 이 서버의 메모리에서만 분석한다. 원본을 수정하지 않는다.
- 로컬 전용: 루프백(127.0.0.1)에만 바인딩하고, Host 헤더를 검사해
  DNS 리바인딩 같은 외부 페이지의 접근을 막는다. 외부로 무엇도 보내지 않는다.
- 표준 라이브러리만: `http.server`(ThreadingHTTPServer) 위에 얹었다.
- 5단계 `--honeypot` 은 **로컬 체험용 미끼 경로**(`/trap/*`)다. 요청을 메모리에 기록하고
  실제 데이터 대신 가짜 응답만 돌려준다. 기본은 꺼짐이다.

HTTP API
--------
    GET  /                 대시보드 HTML (서버가 초기 판정까지 렌더링)
    GET  /api/state        버전·샘플 목록·감시 설정·룰/카나리 요약
    GET  /api/samples      샘플 로그 목록
    GET  /api/watch        감시 중인 파일을 지금 분석 (mtime 포함)
    GET  /api/rules        현재 메모리에 올라온 Sigma/YARA 룰 목록
    GET  /api/canary       등록된 카나리 토큰 + 허니팟 트랩 상태·포착 이벤트
    GET  /api/mitigations  현재 분석의 차단 권고·감사 로그·승인 스크립트 (6단계)    GET  /api/alerts/preview?channel=slack  알림 본문 미리보기 (6단계, 전송 없음)
    GET  /trap/*           (--honeypot) 미끼 경로 — 기록 후 가짜 응답
    POST /api/analyze      {"sample": "normal.log"} | {"text": "...", "source": "..."} | {"watch": true}
    POST /api/analyze-exposure  {"sample": "exposure_risky.env"} | {"text": "...", "source": "..."}
    POST /api/analyze-phishing  {"sample": "phishing_attack.eml"} | {"text": "...", "source": "..."}
    POST /api/rules        {"text": "룰 원문", "source": "이름", "kind": "auto|sigma|yara"}
    POST /api/rules/reset  추가한 룰을 지우고 기본 제공 룰로 되돌림
    POST /api/canary       {"kind": "env_secret", "label": "..."} — 메모리에 발급 + 미끼 내용
    POST /api/canary/reset 발급한 토큰·포착 기록을 모두 지움
    POST /api/mitigations/decide  {"id": "MIT-...", "decision": "approve|dismiss", "note": "..."}
    POST /api/mitigations/reset   결정을 모두 대기중으로 되돌림 (감사 로그는 유지)
    POST /trap/*           (--honeypot) 미끼 경로 — 기록 후 가짜 응답
"""

from __future__ import annotations

import html
import json
import re
import sys
import threading
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from hawkeye import __version__
from hawkeye.canary import (
    BUILTIN_HONEYPOT_PATHS,
    CANARY_KINDS,
    DECOY_FILENAMES,
    KIND_HINTS,
    KIND_LABELS,
    TRAP_EVENT_LIMIT,
    CanaryError,
    CanaryRegistry,
    is_trap_request_path,
    trap_response,
)
from hawkeye.detector import analyze_file, analyze_text
from hawkeye.exposure import analyze_exposure_file, analyze_exposure_text
from hawkeye.models import VERDICT_CAUTION, VERDICT_DANGER, VERDICT_SAFE
from hawkeye.parser import DEFAULT_TIMEZONE
from hawkeye.phishing import (
    PhishingParseError,
    analyze_phishing_file,
    analyze_phishing_text,
)
from hawkeye.report import analysis_to_dict
from hawkeye.response import (
    ALERT_CHANNELS,
    CHANNEL_LABELS,
    MANUAL_APPROVAL_NOTICE,
    MAX_NOTE,
    MitigationError,
    MitigationQueue,
    empty_mitigation_state,
    format_alert_payload,
)
from hawkeye.rules import (
    MAX_RULE_TEXT_BYTES,
    RuleEngine,
    RuleError,
    load_default_rules,
)

LOOPBACK = "127.0.0.1"
DEFAULT_PORT = 8080
MAX_BODY_BYTES = 8 * 1024 * 1024        # 붙여넣기·업로드 본문 상한 (8MB)
MAX_SAMPLES = 40
DEFAULT_SAMPLE_DIR = Path(__file__).resolve().parent.parent / "samples"

# 샘플 로그 소개 (파일이 없으면 목록에서 빠진다)
SAMPLE_META = {
    "normal.log": ("정상 트래픽 — 하루치 로그인·웹 요청", "🟢"),
    "attack_spray.log": ("1초 간격 로그인 24회 + 계정 12개 스프레이", "🔴"),
    "suspicious_enum.log": ("5초 동안 관리자·설정 경로 33건 열거", "🟠"),
    "mixed_artex.log": ("ARTEX 명령줄 흔적 + 외부 수집 사이트 전송", "🔴"),
}

# 4단계: 노출면 점검 샘플
EXPOSURE_SAMPLE_META = {
    "exposure_open_ports.txt": ("MySQL·Redis·MongoDB 가 전체 인터페이스에 열린 포트 덤프", "🔴"),
    "exposure_risky.env": ("평문 시크릿·디버그 모드가 남은 운영 .env", "🔴"),
    "exposure_safe.conf": ("접근 제한·최신 TLS 가 적용된 nginx 설정", "🟢"),
}
EXPOSURE_SUFFIXES = {".env", ".conf", ".cfg", ".config", ".ini", ".yml", ".yaml", ".txt"}

# 4단계: 피싱 메일 분석 샘플
PHISHING_SAMPLE_META = {
    "phishing_attack.eml": ("네이버 사칭 + 실행 첨부 + SPF/DKIM/DMARC 실패", "🔴"),
    "phishing_safe.eml": ("인증을 통과한 정상 뉴스레터", "🟢"),
}
PHISHING_SUFFIXES = {".eml", ".msg", ".mbox"}

MODES = ("log", "exposure", "phishing")
MODE_LABELS = {
    "log": "로그 분석",
    "exposure": "노출면 점검",
    "phishing": "피싱 메일 분석",
}
#: 6단계 — 차단 권고 탭의 알림 채널 (기본값 = slack)
DEFAULT_ALERT_CHANNEL = "slack"
#: 5단계 — 대시보드 허니팟 트랩이 응답하는 미끼 경로 (요청이 오면 기록만 하고 가짜 응답)
TRAP_PATHS = BUILTIN_HONEYPOT_PATHS
EMPTY_TEXT_MESSAGES = {
    "log": "분석할 로그가 비어 있습니다. 로그를 붙여넣거나 파일을 선택하세요.",
    "exposure": "점검할 내용이 비어 있습니다. 포트 덤프나 설정 파일을 붙여넣으세요.",
    "phishing": "분석할 메일 원문이 비어 있습니다. .eml 파일을 올리거나 원문을 붙여넣으세요.",
}
SAFE_ACTIONS = {
    "log": "임계값을 넘은 행동이 없습니다. 같은 기준으로 주기적으로 다시 분석하세요.",
    "exposure": "외부에 열린 민감 포트와 평문 시크릿이 없습니다. 설정을 바꾼 뒤 다시 점검하세요.",
    "phishing": "위장 징후가 없습니다. 그래도 링크·첨부는 열기 전에 한 번 더 확인하세요.",
}

# 경보 규칙별 권고 조치 (화면에 '다음 할 일'로 보여 준다)
RULE_ACTIONS = {
    "login_burst": "해당 출발지를 방화벽·fail2ban에서 차단하고, SSH 비밀번호 로그인을 키 기반으로 바꾸세요.",
    "login_spray": "스프레이에 노출된 계정의 비밀번호를 재설정하고, 로그인 시도 횟수 제한을 켜세요.",
    "success_after_burst": "대입 직후 로그인에 성공한 계정의 비밀번호를 즉시 바꾸고 활성 세션을 모두 끊은 뒤 로그인 기록을 확인하세요.",
    "enumeration": "웹 서버에서 관리자·설정 경로의 외부 접근을 제한하고, 403/404 반복에 대한 차단 규칙을 추가하세요.",
    "http_burst": "요청 폭주 출발지에 속도 제한을 적용하고, 정상 자동화(모니터링·백업)인지 먼저 확인하세요.",
    "exfiltration": "외부 수집 도메인으로의 아웃바운드 통신을 차단하고, 어떤 내부 데이터가 나갔는지 확인하세요.",
    "exfiltration_domain": "추가로 확인된 유출 경로 도메인도 차단 목록에 넣으세요.",
    "ioc_string": "해당 프로세스를 중지·격리하고, 실행 계정의 자격증명을 교체한 뒤 호스트 전체를 점검하세요.",
    "canary_token": "카나리 토큰이 발동했습니다. 미끼 파일을 읽은 계정·프로세스를 확인하고 자격증명을 모두 교체하세요.",
    "honeypot_path": "미끼 경로를 요청한 출발지를 차단하고, 같은 시간대의 디렉터리 열거·파일 다운로드를 확인하세요.",
}

NICE_STEPS = (
    1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800,
    3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800,
)

STAT_DEFS = (
    ("lines", "분석 줄 수"),
    ("events", "해석된 이벤트"),
    ("auth_fail", "로그인 실패"),
    ("auth_success", "로그인 성공"),
    ("web", "웹 요청"),
    ("process", "프로세스"),
    ("network", "외부 통신"),
    ("unique_ips", "출발지 IP"),
    ("unique_users", "계정 수"),
    ("unparsed", "해석 실패"),
)

#: 모드별 통계 카드 (화면·API가 같은 정의를 본다)
MODE_STAT_DEFS = {
    "log": STAT_DEFS,
    "exposure": (
        ("lines", "검사한 줄"),
        ("listeners", "LISTEN 소켓"),
        ("ports", "포트 종류"),
        ("external", "외부 공개"),
        ("sensitive", "민감 포트"),
        ("secrets", "평문 시크릿"),
        ("issues", "위험 설정"),
    ),
    "phishing": (
        ("links", "본문 링크"),
        ("attachments", "첨부파일"),
        ("auth_headers_failed", "인증 실패"),
        ("suspicious_domains", "검사한 도메인"),
        ("phrases", "사회공학 문구"),
    ),
}

#: 모드별 기간 문구
MODE_PERIOD_TEXT = {
    "log": "시각 정보가 있는 이벤트가 없습니다.",
    "exposure": "파일 전체를 읽기 전용으로 검사했습니다 (실제 스캔 없음).",
    "phishing": "메일 원문 전체(헤더·본문·첨부)를 해석했습니다 (링크는 열지 않음).",
}


class AppError(Exception):
    """사용자에게 그대로 보여 줄 수 있는 오류 (HTTP 상태 코드 포함)."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


# ---------------------------------------------------------------------------
# 작은 도우미들
# ---------------------------------------------------------------------------
def _safe_name(value: str, limit: int = 80) -> str:
    cleaned = "".join(ch for ch in value if ch not in "\r\n\t\x00")
    cleaned = cleaned.replace("\\", "/").split("/")[-1].strip()
    return cleaned[:limit] or "이름 없는 파일"


def _short(value: str, limit: int = 80) -> str:
    """오류 메시지에 넣을 짧은 문자열 (제어문자 제거)."""
    return "".join(ch for ch in str(value) if ch >= " " or ch == " ")[:limit]


def _query_value(raw_path: str, key: str) -> str:
    """쿼리 문자열에서 안전하게 값 하나만 꺼낸다 (urllib 없이)."""
    _, _, query = str(raw_path).partition("?")
    for part in query.split("&"):
        name, _, value = part.partition("=")
        if name.strip() == key:
            return value.strip()[:40]
    return ""


def _fmt_iso(value: str | None) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return str(value)


def _fmt_clock(value: str | None) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value).strftime("%H:%M:%S")
    except (TypeError, ValueError):
        return str(value)


def _verdict_class(verdict: str | None) -> str:
    return {
        VERDICT_DANGER: "danger",
        VERDICT_CAUTION: "caution",
        VERDICT_SAFE: "safe",
    }.get(verdict or "", "safe")


def _severity_class(severity: str | None) -> str:
    return {"위험": "danger", "주의": "caution", "정보": "info"}.get(severity or "", "info")


def _json_for_script(value) -> str:
    """`<script type="application/json">` 안에 안전하게 넣을 JSON 문자열."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return (
        text.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _discover_meta_samples(sample_dir: Path, meta: dict, suffixes: set[str]) -> dict[str, dict]:
    """메타 순서를 먼저, 그 밖의 같은 확장자 파일은 이름순으로 뒤에 붙인다."""
    found: dict[str, dict] = {}
    for name, (label, hint) in meta.items():
        found[name] = {"name": name, "label": label, "hint": hint, "path": str(sample_dir / name)}
    try:
        extra = sorted(
            item.name for item in sample_dir.iterdir()
            if item.suffix.lower() in suffixes and item.name not in found
        )
    except OSError:
        extra = []
    for name in extra[:MAX_SAMPLES]:
        found[name] = {"name": name, "label": "추가 샘플", "hint": "📄", "path": str(sample_dir / name)}

    result: dict[str, dict] = {}
    for name, info in found.items():
        path = Path(info["path"])
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        info = dict(info)
        info["bytes"] = size
        info["lines"] = _count_lines(path)
        result[name] = info
    return result


def _discover_samples(sample_dir: Path) -> dict[str, dict]:
    """샘플 로그 목록. SAMPLE_META 순서를 먼저, 그 밖의 *.log 는 이름순으로 뒤에."""
    return _discover_meta_samples(sample_dir, SAMPLE_META, {".log"})


def _count_lines(path: Path) -> int:
    try:
        with path.open("rb") as handle:
            total = sum(1 for _ in handle)
    except OSError:
        return 0
    return total


def _step_label(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}초 간격"
    if seconds < 3600:
        return f"{seconds // 60}분 간격"
    if seconds < 86400:
        return f"{seconds / 3600:g}시간 간격"
    return f"{seconds / 86400:g}일 간격"


def _timeline(analysis) -> dict | None:
    """이벤트를 균등 구간으로 묶어 막대 그래프 데이터를 만든다."""
    timed = [event.ts for event in analysis.events if event.ts is not None]
    if not timed:
        return None
    timed.sort()
    first, last = timed[0], timed[-1]
    span = max((last - first).total_seconds(), 1.0)

    step = NICE_STEPS[-1]
    for candidate in NICE_STEPS:
        if candidate >= span / 48:
            step = candidate
            break
    count = min(96, int(span // step) + 1)

    counts = [0] * count
    for ts in timed:
        index = int((ts - first).total_seconds() // step)
        counts[min(max(index, 0), count - 1)] += 1

    hot = [False] * count
    for alert in analysis.alerts:
        if not alert.first_seen or not alert.last_seen:
            continue
        start = int((alert.first_seen - first).total_seconds() // step)
        end = int((alert.last_seen - first).total_seconds() // step)
        for index in range(max(0, start), min(count - 1, end) + 1):
            hot[index] = True

    return {
        "start": first.isoformat(),
        "end": last.isoformat(),
        "step_seconds": step,
        "step_label": _step_label(step),
        "counts": counts,
        "hot": hot,
        "peak": max(counts) or 0,
        "total": len(timed),
    }


def _recommended_actions(analysis) -> list[str]:
    mode = getattr(analysis, "mode", "log") or "log"
    seen: set[str] = set()
    actions: list[str] = []
    for alert in analysis.alerts:
        action = ""
        if alert.action:
            action = alert.action
        elif alert.rule_type in ("Sigma", "YARA"):
            action = (
                f"[{alert.rule_type}] '{alert.label or alert.rule}' 룰에 일치한 요청·프로세스의 출발지를 "
                "확인해 필요하면 차단하고, 실행됐다면 해당 계정의 자격증명을 교체하세요."
            )
        elif mode == "log":
            action = RULE_ACTIONS.get(alert.rule) or ""
        if action and action not in seen:
            seen.add(action)
            actions.append(action)
    if not actions:
        return [SAFE_ACTIONS.get(mode, SAFE_ACTIONS["log"])]
    actions.append("표시된 근거를 확인한 뒤 조치는 운영 담당자가 직접 수행하세요. HawkEye는 읽기 전용입니다.")
    return actions


def _payload(analysis, source_label: str) -> dict:
    """Analysis → 대시보드 API 응답 (로그·노출면·피싱 공통 형식)."""
    data = analysis_to_dict(analysis, include_evidence=True)
    mode = getattr(analysis, "mode", "log") or "log"
    stats = analysis.stats
    rules = data.get("rules") or []
    is_log = mode == "log"
    first = stats.get("first_ts") if is_log else None
    last = stats.get("last_ts") if is_log else None
    top_ip = (stats.get("top_ip") or (None, 0)) if is_log else (None, 0)

    if is_log:
        if first and last:
            period_label = f"분석 구간 {_fmt_iso(first.isoformat())} ~ {_fmt_iso(last.isoformat())}"
        else:
            period_label = MODE_PERIOD_TEXT["log"]
    else:
        period_label = MODE_PERIOD_TEXT.get(mode, "")

    data.update(
        {
            "ok": True,
            "version": __version__,
            "mode": mode,
            "mode_label": MODE_LABELS.get(mode, mode),
            "source_label": source_label,
            "sample": None,
            "rule_summary": {
                "total": len(rules),
                "sigma": sum(1 for rule in rules if rule.get("type") == "Sigma"),
                "yara": sum(1 for rule in rules if rule.get("type") == "YARA"),
            },
            "generated_at": datetime.now(tz=DEFAULT_TIMEZONE).isoformat(timespec="seconds"),
            "period": {
                "first": first.isoformat() if first else None,
                "last": last.isoformat() if last else None,
            },
            "period_label": period_label,
            "top_ip": {"ip": top_ip[0], "count": top_ip[1]},
            "timeline": _timeline(analysis) if is_log else None,
            "stat_defs": [[key, label] for key, label in MODE_STAT_DEFS.get(mode, STAT_DEFS)],
            "actions": _recommended_actions(analysis),
            "unparsed_samples": list(analysis.unparsed[:5]),
            "limit_mb": MAX_BODY_BYTES // (1024 * 1024),
        }
    )
    return data


# ---------------------------------------------------------------------------
# 분석 상태 (샘플·파일·텍스트·감시)
# ---------------------------------------------------------------------------
class HawkEyeApp:
    """대시보드가 쓰는 분석 상태. 파일은 (경로, mtime, 크기)로 캐시한다."""

    def __init__(
        self,
        sample_dir: Path | str | None = None,
        default_source: Path | str | None = None,
        watch_path: Path | str | None = None,
        rules: RuleEngine | None = None,
        honeypot: bool = False,
        canary: CanaryRegistry | None = None,
    ) -> None:
        self.sample_dir = Path(sample_dir) if sample_dir else DEFAULT_SAMPLE_DIR
        self.samples = _discover_samples(self.sample_dir)
        self.exposure_samples = _discover_meta_samples(
            self.sample_dir, EXPOSURE_SAMPLE_META, EXPOSURE_SUFFIXES
        )
        self.phishing_samples = _discover_meta_samples(
            self.sample_dir, PHISHING_SAMPLE_META, PHISHING_SUFFIXES
        )
        self.watch_path = Path(watch_path).expanduser() if watch_path else None
        self._cache: dict[tuple, object] = {}
        self._lock = threading.Lock()
        self._last_request: dict | None = None
        # 3단계: 룰은 이 서버 프로세스의 메모리에만 둔다 (디스크 쓰기 없음).
        self.rule_engine = rules if rules is not None else load_default_rules()
        self.rules_version = 0
        # 5단계: 카나리 토큰·허니팟 트랩도 메모리에만 둔다 (기본은 비어 있음).
        self.canary = canary if canary is not None else CanaryRegistry()
        self.canary_version = 0
        self.honeypot = bool(honeypot)
        self.trap_events: list[dict] = []
        self._trap_lock = threading.Lock()
        # 6단계: 차단 권고 대기열 — 현재 분석 결과 하나에 묶인다 (메모리에만).
        self.mitigations = MitigationQueue()
        self._mitigation_analysis = None
        self._mitigation_lock = threading.Lock()

        self.default_name: str | None = None
        self.default_path: Path | None = None
        if default_source:
            path = Path(default_source).expanduser()
            self.default_path = path
            info = self.samples.get(path.name)
            if info and Path(info["path"]).resolve() == path.resolve():
                self.default_name = path.name
        else:
            pick = "normal.log" if "normal.log" in self.samples else next(iter(self.samples), None)
            if pick:
                self.default_name = pick
                self.default_path = Path(self.samples[pick]["path"])

    # -- 상태 -------------------------------------------------------------
    def _watch_state(self) -> dict:
        if not self.watch_path:
            return {"path": None, "exists": False}
        return {"path": str(self.watch_path), "exists": self.watch_path.is_file()}

    def state(self) -> dict:
        return {
            "ok": True,
            "version": __version__,
            "samples": list(self.samples.values()),
            "exposure_samples": list(self.exposure_samples.values()),
            "phishing_samples": list(self.phishing_samples.values()),
            "default": self.default_name,
            "exposure_default": next(iter(self.exposure_samples), None),
            "phishing_default": next(iter(self.phishing_samples), None),
            "watch": self._watch_state(),
            "rules": self.rules_state(),
            "canary": self.canary_state(),
            "mitigations": self.mitigations_state(),
            "limit_mb": MAX_BODY_BYTES // (1024 * 1024),
        }

    def initial_payload(self) -> dict | None:
        """첫 화면에 바로 보여 줄 분석 (샘플 또는 --serve 에 넘긴 파일).

        캐시하지 않는다 — 파일 분석 자체는 (경로, mtime, 크기)로 캐시되므로
        새로고침하면 파일이 자란 만큼 바로 반영된다.
        """
        if self.default_path is None:
            return None
        try:
            analysis = self._analyze_path(self.default_path)
        except AppError:
            return None
        label = (
            f"샘플 · {self.default_name}"
            if self.default_name
            else f"파일 · {self.default_path.name}"
        )
        payload = _payload(analysis, label)
        payload["sample"] = self.default_name
        return payload

    # -- 분석 -------------------------------------------------------------
    def _analyze_path(self, path: Path):
        try:
            stat = path.stat()
        except OSError:
            raise AppError(f"파일을 읽지 못했습니다: {path}", status=404) from None
        key = (str(path.resolve()), stat.st_mtime_ns, stat.st_size, self.rules_version,
               self.canary_version)
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None:
            self._note_analysis(cached)
            return cached
        try:
            analysis = analyze_file(path, rules=self.rule_engine, canary=self.canary)
        except OSError:
            raise AppError(f"파일을 읽지 못했습니다: {path}", status=404) from None
        with self._lock:
            if len(self._cache) > 16:
                self._cache.clear()
            self._cache[key] = analysis
        self._note_analysis(analysis)
        return analysis

    def analyze_sample(self, name: str) -> dict:
        info = self.samples.get(name)
        if not info:
            raise AppError(f"알 수 없는 샘플입니다: {_safe_name(name)}", status=404)
        analysis = self._analyze_path(Path(info["path"]))
        payload = _payload(analysis, f"샘플 · {name}")
        payload["sample"] = name
        return payload

    def analyze_text(self, text: str, label: str) -> dict:
        if not text.strip():
            raise AppError("분석할 로그가 비어 있습니다. 로그를 붙여넣거나 파일을 선택하세요.")
        if len(text.encode("utf-8")) > MAX_BODY_BYTES:
            raise AppError(
                f"로그가 너무 큽니다 (최대 {MAX_BODY_BYTES // (1024 * 1024)}MB).", status=413
            )
        analysis = analyze_text(text, source=label, rules=self.rule_engine, canary=self.canary)
        self._note_analysis(analysis)
        return _payload(analysis, label)

    def analyze_watch(self) -> dict:
        if not self.watch_path:
            raise AppError("감시 중인 파일이 없습니다. --serve --watch <경로> 로 실행하세요.", status=404)
        try:
            stat = self.watch_path.stat()
        except OSError:
            raise AppError(f"감시 파일을 찾을 수 없습니다: {self.watch_path}", status=404) from None
        analysis = self._analyze_path(self.watch_path)
        payload = _payload(analysis, f"감시 중 · {self.watch_path.name}")
        return {
            "ok": True,
            "mtime": stat.st_mtime_ns,
            "size": stat.st_size,
            "payload": payload,
            "generated_at": payload["generated_at"],
        }

    def handle_analyze(self, data: dict) -> dict:
        self._last_request = dict(data)
        if "sample" in data:
            name = data.get("sample")
            if not isinstance(name, str) or not name:
                raise AppError("sample 값이 올바르지 않습니다.")
            return self.analyze_sample(name)
        if "text" in data:
            text = data.get("text")
            if not isinstance(text, str):
                raise AppError("text 값이 올바르지 않습니다.")
            source = data.get("source")
            label = "붙여넣은 로그"
            if isinstance(source, str) and source.strip():
                label = f"업로드 · {_safe_name(source)}"
            return self.analyze_text(text, label)
        if data.get("watch"):
            return self.analyze_watch()["payload"]
        raise AppError("sample · text · watch 중 하나를 지정하세요.")

    # -- 4단계: 노출면 점검 · 피싱 메일 분석 --------------------------------
    def _mode_samples(self, mode: str) -> dict[str, dict]:
        if mode == "exposure":
            return self.exposure_samples
        return self.phishing_samples

    def _run_analyzer(self, mode: str, *, path: Path | None = None,
                      text: str = "", source: str | None = None):
        """분석기를 골라 실행한다 (파일이면 파일, 아니면 텍스트)."""
        try:
            if mode == "exposure":
                analysis = (
                    analyze_exposure_file(path) if path is not None
                    else analyze_exposure_text(text, source=source or "<메모리>")
                )
            elif mode == "phishing":
                analysis = (
                    analyze_phishing_file(path) if path is not None
                    else analyze_phishing_text(text, source=source or "<메모리>")
                )
            else:
                analysis = (
                    analyze_file(path, rules=self.rule_engine, canary=self.canary) if path is not None
                    else analyze_text(
                        text, source=source or "<메모리>", rules=self.rule_engine,
                        canary=self.canary,
                    )
                )
        except OSError:
            raise AppError(f"파일을 읽지 못했습니다: {path}", status=404) from None
        except PhishingParseError as exc:
            raise AppError(str(exc)) from None
        self._note_analysis(analysis)
        return analysis

    def analyze_mode_sample(self, mode: str, name: str) -> dict:
        info = self._mode_samples(mode).get(name)
        if not info:
            raise AppError(f"알 수 없는 샘플입니다: {_safe_name(name)}", status=404)
        path = Path(info["path"])
        try:
            stat = path.stat()
        except OSError:
            raise AppError(f"파일을 읽지 못했습니다: {path}", status=404) from None
        key = (mode, str(path.resolve()), stat.st_mtime_ns, stat.st_size)
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None:
            analysis = cached
        else:
            analysis = self._run_analyzer(mode, path=path)
            with self._lock:
                if len(self._cache) > 16:
                    self._cache.clear()
                self._cache[key] = analysis
        self._note_analysis(analysis)
        payload = _payload(analysis, f"샘플 · {name}")
        payload["sample"] = name
        return payload

    def analyze_mode_text(self, mode: str, text: str, label: str) -> dict:
        if not text.strip():
            raise AppError(EMPTY_TEXT_MESSAGES.get(mode, EMPTY_TEXT_MESSAGES["log"]))
        if len(text.encode("utf-8")) > MAX_BODY_BYTES:
            raise AppError(
                f"내용이 너무 큽니다 (최대 {MAX_BODY_BYTES // (1024 * 1024)}MB).", status=413
            )
        analysis = self._run_analyzer(mode, text=text, source=label)
        return _payload(analysis, label)

    def handle_mode(self, mode: str, data: dict) -> dict:
        """`/api/analyze-exposure` · `/api/analyze-phishing` 공통 처리."""
        if "sample" in data:
            name = data.get("sample")
            if not isinstance(name, str) or not name:
                raise AppError("sample 값이 올바르지 않습니다.")
            return self.analyze_mode_sample(mode, name)
        if "text" in data:
            text = data.get("text")
            if not isinstance(text, str):
                raise AppError("text 값이 올바르지 않습니다.")
            source = data.get("source")
            default_label = "붙여넣은 설정" if mode == "exposure" else "붙여넣은 메일"
            label = (
                f"업로드 · {_safe_name(source)}"
                if isinstance(source, str) and source.strip()
                else default_label
            )
            return self.analyze_mode_text(mode, text, label)
        raise AppError("sample 또는 text 를 지정하세요.")

    def handle_exposure(self, data: dict) -> dict:
        return self.handle_mode("exposure", data)

    def handle_phishing(self, data: dict) -> dict:
        return self.handle_mode("phishing", data)

    # -- 보안 룰 (Sigma / YARA) -------------------------------------------
    def rules_state(self) -> dict:
        summary = self.rule_engine.summary()
        return {
            "ok": True,
            "count": summary["total"],
            "sigma": summary["sigma"],
            "yara": summary["yara"],
            "version": self.rules_version,
            "limit_kb": MAX_RULE_TEXT_BYTES // 1024,
            "rules": self.rule_engine.export(),
            "issues": [issue.to_dict() for issue in self.rule_engine.issues[-10:]],
        }

    def _reanalyze(self) -> dict | None:
        """룰이 바뀌면 지금 화면의 로그를 같은 조건으로 다시 분석한다."""
        if self._last_request is None:
            try:
                return self.initial_payload()
            except AppError:
                return None
        try:
            return self.handle_analyze(self._last_request)
        except AppError:
            return None

    def add_rules(self, data: dict) -> dict:
        """붙여넣은 Sigma/YARA 룰을 검증해 메모리에만 추가한다."""
        text = data.get("text")
        if not isinstance(text, str) or not text.strip():
            raise AppError("추가할 룰 텍스트가 비어 있습니다. Sigma 또는 YARA 룰을 붙여넣으세요.")
        if len(text.encode("utf-8")) > MAX_RULE_TEXT_BYTES:
            raise AppError(
                f"룰 텍스트가 너무 큽니다 (최대 {MAX_RULE_TEXT_BYTES // 1024}KB).", status=413
            )
        kind = data.get("kind") or "auto"
        if not isinstance(kind, str) or kind.lower() not in ("auto", "sigma", "yara"):
            raise AppError("kind 는 auto · sigma · yara 중 하나여야 합니다.")
        source = data.get("source")
        label = _safe_name(source) if isinstance(source, str) and source.strip() else "대시보드 붙여넣기"
        try:
            added = self.rule_engine.load_text(text, source=label, kind=kind.lower())
        except RuleError as exc:
            raise AppError(str(exc)) from None
        self.rules_version += 1
        with self._lock:
            self._cache.clear()
        result = self.rules_state()
        result["added"] = [rule.to_dict() for rule in added]
        result["payload"] = self._reanalyze()
        return result

    def reset_rules(self) -> dict:
        """추가한 룰을 모두 지우고 기본 제공 룰로 되돌린다."""
        self.rule_engine = load_default_rules()
        self.rules_version += 1
        with self._lock:
            self._cache.clear()
        result = self.rules_state()
        result["payload"] = self._reanalyze()
        return result

    # -- 5단계: 카나리 토큰 · 허니팟 트랩 ----------------------------------
    def canary_state(self) -> dict:
        """등록된 카나리 토큰과 허니팟 트랩 상태 (화면·API 공통)."""
        summary = self.canary.summary()
        with self._trap_lock:
            events = list(self.trap_events)
        return {
            "ok": True,
            "version": __version__,
            "summary": summary,
            "count": summary["total"],
            "tokens": [token.to_dict(include_content=True) for token in self.canary],
            "kinds": [
                {
                    "value": kind,
                    "label": KIND_LABELS[kind],
                    "hint": KIND_HINTS[kind],
                    "filename": DECOY_FILENAMES[kind],
                }
                for kind in CANARY_KINDS
            ],
            "honeypot": {
                "enabled": self.honeypot,
                "paths": list(TRAP_PATHS),
                "events": events,
                "count": len(events),
                "limit": TRAP_EVENT_LIMIT,
            },
        }

    def issue_canary(self, data: dict) -> dict:
        """새 카나리 토큰을 메모리에 발급하고 복사할 미끼 내용을 돌려준다."""
        kind = data.get("kind") or CANARY_KINDS[0]
        if not isinstance(kind, str) or kind not in CANARY_KINDS:
            raise AppError(
                f"미끼 유형은 {', '.join(CANARY_KINDS)} 중 하나여야 합니다."
            )
        raw_label = data.get("label")
        label = raw_label if isinstance(raw_label, str) else ""
        try:
            token = self.canary.add(kind, label)
        except CanaryError as exc:
            raise AppError(str(exc)) from None
        self.canary_version += 1
        with self._lock:
            self._cache.clear()
        result = self.canary_state()
        result["token"] = token.to_dict(include_content=True)
        result["created"] = True
        return result

    def reset_canary(self) -> dict:
        """발급한 카나리 토큰과 허니팟 포착 기록을 모두 지운다."""
        self.canary.clear()
        self.canary_version += 1
        with self._trap_lock:
            self.trap_events.clear()
        with self._lock:
            self._cache.clear()
        result = self.canary_state()
        result["reset"] = True
        result["payload"] = self._reanalyze()
        return result

    def is_trap_path(self, path: str) -> bool:
        return self.honeypot and is_trap_request_path(path)

    def record_trap(self, path: str, *, method: str = "GET", ua: str = "",
                    ip: str = "") -> dict:
        """미끼 경로 요청을 메모리에 기록한다 (최근 TRAP_EVENT_LIMIT 건만)."""
        event = {
            "at": datetime.now(tz=DEFAULT_TIMEZONE).isoformat(timespec="seconds"),
            "path": _short(path, 200),
            "method": _short(method, 10),
            "ua": _short(ua, 200),
            "ip": _short(ip, 60),
        }
        with self._trap_lock:
            self.trap_events.insert(0, event)
            del self.trap_events[TRAP_EVENT_LIMIT:]
        return event

    def trap_body(self, path: str) -> tuple[int, str, str]:
        """미끼 경로에 돌려줄 가짜 응답 (실제 데이터 없음)."""
        return trap_response(path)

    # -- 6단계: 수동 승인 차단 권고 · 알림 ---------------------------------
    def _note_analysis(self, analysis) -> None:
        """분석 결과가 바뀌면 그 결과에 맞는 차단 권고 대기열을 다시 만든다.

        같은 분석 객체(캐시된 결과)에는 다시 만들지 않는다 — 화면을 새로고침해도
        승인·거절 기록이 날아가지 않게 하기 위해서다.
        """
        if analysis is None:
            return
        with self._mitigation_lock:
            if self._mitigation_analysis is analysis:
                return
            self._mitigation_analysis = analysis
            self.mitigations = MitigationQueue.build(analysis)

    def mitigations_state(self) -> dict:
        """현재 분석의 차단 권고 + 감사 기록 + 승인 스크립트 (화면·API 공통)."""
        with self._mitigation_lock:
            queue = self.mitigations
            analysis = self._mitigation_analysis
        if analysis is None and self.default_path is not None:
            # 아직 아무것도 분석하지 않았으면 첫 화면 분석(캐시)으로 권고를 채운다.
            try:
                self.initial_payload()
            except AppError:
                pass
            with self._mitigation_lock:
                queue = self.mitigations
                analysis = self._mitigation_analysis
        if analysis is None:
            state = empty_mitigation_state()
        else:
            state = queue.state()
            if not state["proposals"]:
                state["note"] = (
                    "이 분석에서는 자동으로 도출된 차단 권고가 없습니다. "
                    "탐지 근거의 권고 조치를 참고하세요."
                )
        state["version"] = __version__
        state["notice"] = MANUAL_APPROVAL_NOTICE
        state["note_limit"] = MAX_NOTE
        state["default_channel"] = DEFAULT_ALERT_CHANNEL
        return state

    def decide_mitigation(self, data: dict) -> dict:
        """승인·거절을 **기록만** 한다 (명령 실행 없음)."""
        proposal_id = data.get("id")
        decision = data.get("decision")
        note = data.get("note", "")
        if not isinstance(proposal_id, str) or not proposal_id.strip():
            raise AppError("id 값이 올바르지 않습니다.")
        if not isinstance(decision, str) or decision.strip().lower() not in ("approve", "dismiss"):
            raise AppError("decision 은 approve 또는 dismiss 여야 합니다.")
        if note is not None and not isinstance(note, str):
            raise AppError("note 는 문자열이어야 합니다.")
        with self._mitigation_lock:
            queue = self.mitigations
        try:
            item = queue.decide(proposal_id.strip(), decision, note or "")
        except MitigationError as exc:
            raise AppError(str(exc)) from None
        result = self.mitigations_state()
        result["decided"] = item.to_dict()
        return result

    def reset_mitigations(self) -> dict:
        """결정을 모두 대기중으로 되돌린다 (감사 기록은 유지)."""
        with self._mitigation_lock:
            queue = self.mitigations
        queue.reset()
        result = self.mitigations_state()
        result["reset"] = True
        return result

    def alert_preview(self, channel: str = DEFAULT_ALERT_CHANNEL) -> dict:
        """알림 본문을 만들어 준다 — 외부로 전송하지 않는다."""
        name = str(channel or DEFAULT_ALERT_CHANNEL).strip().lower()
        if name not in ALERT_CHANNELS:
            raise AppError(
                f"지원하지 않는 알림 채널입니다: {_short(name) or '(빈 값)'} — "
                "slack · discord · email 중 하나를 쓰세요."
            )
        with self._mitigation_lock:
            analysis = self._mitigation_analysis
            queue = self.mitigations
        if analysis is None:
            raise AppError(
                "알림을 만들 분석 결과가 없습니다. 먼저 로그·노출면·피싱 메일을 분석하세요.",
                status=404,
            )
        try:
            payload = format_alert_payload(analysis, name, queue)
        except MitigationError as exc:
            raise AppError(str(exc)) from None
        return {
            "ok": True,
            "channel": name,
            "channel_label": CHANNEL_LABELS.get(name, name),
            "format": "text" if name == "email" else "json",
            "payload": payload,
            "bytes": len(payload.encode("utf-8")),
            "generated_at": datetime.now(tz=DEFAULT_TIMEZONE).isoformat(timespec="seconds"),
            "notice": MANUAL_APPROVAL_NOTICE,
        }


# ---------------------------------------------------------------------------
# HTML 조각 (서버가 초기 화면을 그대로 렌더링한다 → JS 없이도 판정이 보인다)
# ---------------------------------------------------------------------------
def _facts_text(alert: dict) -> str:
    facts = []
    if alert.get("count"):
        facts.append(f"{alert['count']}건")
    if alert.get("ip"):
        facts.append(str(alert["ip"]))
    if alert.get("first_seen"):
        window = _fmt_iso(alert["first_seen"])
        if alert.get("last_seen") and alert["last_seen"] != alert["first_seen"]:
            window += " ~ " + _fmt_clock(alert["last_seen"])
        facts.append(window)
    facts.append(f"+{alert['score']}점")
    return " · ".join(facts)


def _alert_card_html(alert: dict) -> str:
    sev = _severity_class(alert.get("severity"))
    evidence = ""
    lines = alert.get("evidence") or []
    if lines:
        rows = "\n".join(html.escape(line) for line in lines)
        evidence = (
            f'<details><summary>원본 로그 근거 {len(lines)}줄 보기</summary><pre>{rows}</pre></details>'
        )
    return (
        f'<article class="card {sev}">'
        f'<div class="card-head"><span class="chip {sev}">{html.escape(alert["severity"])}</span>'
        f'<span class="rule">{html.escape(alert["label"])}</span>'
        f'<span class="code">{html.escape(alert["rule"])}</span>'
        f'<span class="facts">{html.escape(_facts_text(alert))}</span></div>'
        f'<p class="reason">{html.escape(alert["reason"])}</p>{evidence}</article>'
    )


def _empty_alerts_html() -> str:
    return (
        '<div class="empty-ok"><div class="ok-title">✅ 임계값을 넘은 위험 행동이 없습니다</div>'
        '<div class="ok-sub">로그인 반복·경로 열거·외부 유출 징후가 모두 기준 아래입니다. '
        "아래 통계와 시간대 그래프에서 전체 흐름을 확인하세요.</div></div>"
    )


def _alerts_html(payload: dict | None) -> str:
    if not payload:
        return (
            '<div class="empty-ok"><div class="ok-title">분석할 로그를 선택하세요</div>'
            '<div class="ok-sub">왼쪽에서 샘플 로그를 고르거나, 로그를 붙여넣어 분석할 수 있습니다.</div></div>'
        )
    alerts = payload.get("alerts") or []
    if not alerts:
        return _empty_alerts_html()
    return "".join(_alert_card_html(alert) for alert in alerts)


def _stats_html(payload: dict | None) -> str:
    stats = (payload or {}).get("stats") or {}
    defs = STAT_DEFS
    if payload and payload.get("stat_defs"):
        defs = [(item[0], item[1]) for item in payload["stat_defs"]]
    cards = []
    for key, label in defs:
        value = stats.get(key, "—")
        warn = " warn" if key == "unparsed" and value else ""
        cards.append(
            f'<div class="stat{warn}"><div class="k">{html.escape(label)}</div>'
            f'<div class="v">{html.escape(str(value))}</div></div>'
        )
    top_ip = (payload or {}).get("top_ip") or {}
    if top_ip.get("ip"):
        cards.append(
            '<div class="stat"><div class="k">최다 출발지</div>'
            f'<div class="v small">{html.escape(str(top_ip["ip"]))}</div>'
            f'<div class="sub">{html.escape(str(top_ip.get("count", 0)))}건</div></div>'
        )
    return "".join(cards)


def _actions_html(payload: dict | None) -> str:
    actions = (payload or {}).get("actions") or []
    return "".join(f"<li>{html.escape(action)}</li>" for action in actions)


def _rule_card_html(rule: dict) -> str:
    sev = _severity_class(rule.get("severity"))
    tags = "".join(
        f'<span class="tag">{html.escape(str(tag))}</span>' for tag in (rule.get("tags") or [])[:4]
    )
    description = rule.get("description") or "설명이 없습니다."
    return (
        f'<article class="rule-card {sev}">'
        f'<div class="rule-head"><span class="chip {sev}">{html.escape(str(rule.get("severity", "")))}</span>'
        f'<span class="rule-kind">{html.escape(str(rule.get("type", "")))}</span>'
        f'<span class="rule-name">{html.escape(str(rule.get("name", "")))}</span>'
        f'<span class="facts">{html.escape(str(rule.get("level_label", "")))} · {html.escape(str(rule.get("score", 0)))}점</span>'
        f"</div>"
        f'<p class="rule-desc">{html.escape(str(description))}</p>'
        f'<div class="rule-foot"><span class="code">{html.escape(str(rule.get("id", "")))}</span>'
        f'<span class="hint mono">{html.escape(str(rule.get("source") or "—"))}</span>{tags}</div>'
        f"</article>"
    )


def _rules_html(rules: list[dict] | None) -> str:
    rules = rules or []
    if not rules:
        return (
            '<div class="empty-ok"><div class="ok-title">로드된 보안 룰이 없습니다</div>'
            '<div class="ok-sub">아래에서 Sigma·YARA 룰을 붙여넣어 추가하거나, '
            "<code>python3 main.py --serve --default-rules</code> 로 샘플 룰을 올려 실행하세요.</div></div>"
        )
    return "".join(_rule_card_html(rule) for rule in rules)


def _rules_count_text(rules_state: dict | None) -> str:
    info = rules_state or {}
    return f"{info.get('count', 0)}개 · Sigma {info.get('sigma', 0)} · YARA {info.get('yara', 0)}"


def _canary_kind_options(selected: str = "") -> str:
    rows = []
    for kind in CANARY_KINDS:
        mark = " selected" if kind == selected else ""
        label = f"{KIND_LABELS[kind]} — {DECOY_FILENAMES[kind]}"
        rows.append(f'<option value="{html.escape(kind)}"{mark}>{html.escape(label)}</option>')
    return "".join(rows)


def _canary_token_cards(tokens: list[dict] | None) -> str:
    tokens = tokens or []
    if not tokens:
        return (
            '<div class="empty-ok"><div class="ok-title">발급된 카나리 토큰이 없습니다</div>'
            '<div class="ok-sub">위에서 유형을 고르고 “카나리 토큰 발급”을 누르면 미끼 파일 내용이 '
            "바로 만들어집니다. 발급한 토큰은 <b>로그 분석 탭에서 자동으로 감시</b>됩니다.</div></div>"
        )
    cards = []
    for token in tokens:
        content = html.escape(str(token.get("content") or ""))
        path_tag = (
            f'<span class="tag mono">{html.escape(str(token.get("path")))}</span>'
            if token.get("path")
            else ""
        )
        cards.append(
            '<article class="rule-card danger">'
            '<div class="rule-head"><span class="chip danger">활성</span>'
            f'<span class="rule-kind">{html.escape(str(token.get("kind_label") or token.get("kind") or ""))}</span>'
            f'<span class="rule-name">{html.escape(str(token.get("label") or ""))}</span>'
            f'<span class="facts">{html.escape(str(token.get("id") or ""))} · '
            f'{html.escape(str(token.get("filename") or ""))}</span></div>'
            f'<div class="rule-foot"><span class="hint mono">'
            f'{html.escape(str(token.get("marker") or ""))}</span>{path_tag}</div>'
            f'<details><summary>미끼 내용 보기</summary><pre>{content}</pre></details>'
            "</article>"
        )
    return "".join(cards)


def _canary_trap_status(honeypot: dict | None) -> str:
    info = honeypot or {}
    if info.get("enabled"):
        return (
            '<span class="live"><span class="dot"></span>허니팟 켜짐</span>'
            f'<div class="hint">최근 포착 <b>{info.get("count", 0)}</b>건 '
            f'(최대 {info.get("limit", TRAP_EVENT_LIMIT)}건 보관)</div>'
        )
    return (
        '<span class="muted">허니팟 꺼짐</span>'
        '<div class="hint">켜기: <code>python3 main.py --serve --honeypot</code></div>'
    )


def _canary_paths_html(honeypot: dict | None) -> str:
    paths = (honeypot or {}).get("paths") or list(TRAP_PATHS)
    return "".join(f'<span class="tag mono">{html.escape(str(path))}</span>' for path in paths)


def _canary_events_html(honeypot: dict | None) -> str:
    info = honeypot or {}
    events = info.get("events") or []
    if not info.get("enabled"):
        return (
            '<div class="empty-ok"><div class="ok-title">허니팟 트랩이 꺼져 있습니다</div>'
            '<div class="ok-sub">켜려면 <code>python3 main.py --serve --honeypot</code> 로 '
            "대시보드를 실행하세요. 켜면 미끼 경로(<code>/trap/*</code>) 요청이 이 목록에 기록됩니다.</div></div>"
        )
    if not events:
        return (
            '<div class="empty-ok"><div class="ok-title">아직 포착된 요청이 없습니다</div>'
            '<div class="ok-sub">허니팟이 켜져 있습니다. 미끼 경로를 요청하면 시각·경로·'
            "User-Agent·출발지가 여기에 쌓입니다.</div></div>"
        )
    rows = []
    for event in events:
        rows.append(
            "<tr>"
            f'<td class="mono">{html.escape(_fmt_iso(str(event.get("at") or "")))}</td>'
            f'<td class="mono">{html.escape(str(event.get("path") or ""))}</td>'
            f"<td>{html.escape(str(event.get('method') or ''))}</td>"
            f'<td class="mono">{html.escape(str(event.get("ip") or "—"))}</td>'
            f'<td class="mono">{html.escape(str(event.get("ua") or "—"))}</td>'
            "</tr>"
        )
    return (
        '<div class="table-wrap"><table class="table"><thead><tr>'
        "<th>시각</th><th>경로</th><th>메서드</th><th>출발지</th><th>User-Agent</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def _mitigation_counter_html(summary: dict | None) -> str:
    """6단계: 대기중 / 승인됨 / 보류·거절됨 배지 (서버 렌더링)."""
    info = summary or {}
    parts = []
    for status, label in (
        ("pending", "대기중"),
        ("approved", "승인됨"),
        ("dismissed", "보류·거절됨"),
    ):
        count = info.get(status, 0)
        parts.append(
            f'<span class="mit-status {status}">{html.escape(label)} {html.escape(str(count))}</span>'
        )
    return "".join(parts)


def _mitigation_channel_options(selected: str = DEFAULT_ALERT_CHANNEL) -> str:
    rows = []
    for channel in ALERT_CHANNELS:
        mark = " selected" if channel == selected else ""
        rows.append(
            f'<option value="{html.escape(channel)}"{mark}>{html.escape(CHANNEL_LABELS[channel])}</option>'
        )
    return "".join(rows)


def _mitigation_card_html(item: dict) -> str:
    sev = item.get("severity_class") or "info"
    status = item.get("status") or "pending"
    extra = ""
    if status == "approved":
        extra = " approved"
    elif status == "dismissed":
        extra = " dismissed"
    labels = "".join(
        f'<span class="tag">{html.escape(str(label))}</span>' for label in (item.get("labels") or [])
    )
    commands = "".join(
        '<div class="cmd"><div class="cmd-tool">'
        f'{html.escape(str(command.get("label") or ""))} · {html.escape(str(command.get("tool") or ""))}'
        f'</div><pre>{html.escape(str(command.get("command") or ""))}</pre></div>'
        for command in (item.get("commands") or [])
    )
    proposal_id = str(item.get("id") or "")
    note_id = "note-" + proposal_id
    decided = (
        f'<span class="hint">결정 {html.escape(_fmt_iso(item.get("decided_at")))}</span>'
        if item.get("decided_at")
        else ""
    )
    return (
        f'<article class="mit-card {html.escape(sev)}{extra}">'
        '<div class="card-head">'
        f'<span class="chip {html.escape(sev)}">{html.escape(str(item.get("severity") or ""))}</span>'
        f'<span class="rule-kind">{html.escape(str(item.get("kind_label") or ""))}</span>'
        f'<span class="rule">{html.escape(str(item.get("title") or ""))}</span>'
        f'<span class="facts">{html.escape(proposal_id)} · 대상 {html.escape(str(item.get("target") or ""))}</span>'
        "</div>"
        f'<p class="reason">{html.escape(str(item.get("reason") or ""))}</p>'
        + (f'<div class="pills">{labels}</div>' if labels else "")
        + f'<div class="cmd-grid">{commands}</div>'
        f'<div class="mit-foot">'
        f'<span class="mit-status {html.escape(status)}">{html.escape(str(item.get("status_label") or ""))}</span>'
        f'<input id="{html.escape(note_id, quote=True)}" type="text" maxlength="{MAX_NOTE}"'
        f' placeholder="결정 사유 (선택)" value="{html.escape(str(item.get("note") or ""), quote=True)}" spellcheck="false">'
        f'<button type="button" class="btn tiny primary" data-id="{html.escape(proposal_id, quote=True)}"'
        ' data-decision="approve">승인</button>'
        f'<button type="button" class="btn tiny" data-id="{html.escape(proposal_id, quote=True)}"'
        ' data-decision="dismiss">거절</button>'
        f"{decided}</div>"
        "</article>"
    )


def _mitigation_cards_html(info: dict | None) -> str:
    info = info or {}
    proposals = info.get("proposals") or []
    if not proposals:
        note = info.get("note") or (
            "로그·노출면·피싱 메일을 분석하면 여기에 수동 승인 대기 조치가 생성됩니다."
        )
        return (
            '<div class="empty-ok"><div class="ok-title">차단 권고가 없습니다</div>'
            f'<div class="ok-sub">{html.escape(str(note))}</div></div>'
        )
    return "".join(_mitigation_card_html(item) for item in proposals)


def _mitigation_audit_html(info: dict | None) -> str:
    entries = list(reversed((info or {}).get("audit") or []))
    if not entries:
        return (
            '<div class="empty-ok"><div class="ok-title">아직 결정 기록이 없습니다</div>'
            '<div class="ok-sub">카드에서 승인 또는 거절을 누르면 누가·언제·왜 결정했는지 '
            "여기에 남습니다.</div></div>"
        )
    action_labels = {
        "approve": "승인",
        "dismiss": "거절",
        "reset": "초기화",
        "build": "생성",
    }
    rows = "".join(
        "<tr>"
        f'<td class="mono">{html.escape(_fmt_iso(str(entry.get("at") or "")))}</td>'
        f'<td>{html.escape(action_labels.get(str(entry.get("action")), str(entry.get("action") or "")))}</td>'
        f'<td class="mono">{html.escape(str(entry.get("id") or "—"))}</td>'
        f'<td class="mono">{html.escape(str(entry.get("target") or "—"))}</td>'
        f'<td>{html.escape(str(entry.get("note") or "—"))}</td>'
        "</tr>"
        for entry in entries
    )
    return (
        '<div class="table-wrap"><table class="table"><thead><tr>'
        "<th>시각</th><th>결정</th><th>권고 ID</th><th>대상</th><th>메모</th>"
        "</tr></thead><tbody>" + rows + "</tbody></table></div>"
    )


def _timeline_parts(timeline: dict | None) -> tuple[str, str, str, str, str]:
    """(bars, axis_start, axis_step, axis_end, hidden_attr)"""
    if not timeline:
        return "", "—", "", "—", " hidden"
    peak = max(timeline.get("peak") or 1, 1)
    try:
        start = datetime.fromisoformat(timeline["start"])
    except (KeyError, ValueError):
        start = None
    bars = []
    for index, value in enumerate(timeline.get("counts") or []):
        height = 2 if not value else max(4, round(value / peak * 100))
        classes = "bar"
        if timeline.get("hot") and timeline["hot"][index]:
            classes += " hot"
        if not value:
            classes += " zero"
        stamp = (
            (start + timedelta(seconds=index * timeline["step_seconds"])).strftime("%H:%M")
            if start
            else ""
        )
        bars.append(
            f'<div class="{classes}" style="height:{height}%" title="{stamp} · {value}건"></div>'
        )
    return (
        "".join(bars),
        _fmt_iso(timeline.get("start")),
        f'{timeline.get("step_label", "")} · 총 {timeline.get("total", 0)}건',
        _fmt_iso(timeline.get("end")),
        "",
    )


def _unparsed_html(payload: dict | None) -> tuple[str, str]:
    stats = (payload or {}).get("stats") or {}
    total = stats.get("unparsed") or 0
    if not total:
        return "", " hidden"
    lines = (payload or {}).get("unparsed_samples") or []
    block = (
        f'<div class="note-head">해석하지 못한 줄 {html.escape(str(total))}개</div>'
        '<div class="note-sub">로그 형식을 알아보지 못한 줄입니다. 아래 예시로 형식을 확인하세요. '
        "분석은 중단되지 않습니다.</div>"
    )
    if lines:
        rows = "\n".join(html.escape(line) for line in lines)
        block += (
            f'<details><summary>예시 {len(lines)}줄 보기</summary><pre>{rows}</pre></details>'
        )
    return block, ""


def _watch_html(state: dict) -> str:
    watch = state.get("watch") or {}
    if not watch.get("path"):
        return (
            '<span class="muted">감시 꺼짐</span>'
            '<div class="hint">실시간 감시: <code>python3 main.py --serve --watch &lt;경로&gt;</code></div>'
        )
    status = "감시 중" if watch.get("exists") else "파일 없음"
    return (
        f'<span class="live"><span class="dot"></span>{status}</span>'
        f'<div class="hint mono">{html.escape(str(watch["path"]))}</div>'
    )


def _sample_options(items: list[dict], selected: str = "") -> str:
    rows = ['<option value="">직접 입력 / 붙여넣기</option>']
    for info in items or []:
        name = info["name"]
        label = f'{info.get("hint", "")} {name} — {info.get("label", "")}'.strip()
        mark = " selected" if name == selected else ""
        rows.append(f'<option value="{html.escape(name)}"{mark}>{html.escape(label)}</option>')
    return "".join(rows)


def _arc_dash(score) -> str:
    """위험도 링(반지름 52)의 stroke-dasharray — JS 없이도 게이지가 보이게."""
    circumference = 2 * 3.141592653589793 * 52
    try:
        value = max(0, min(100, int(score or 0)))
    except (TypeError, ValueError):
        value = 0
    filled = circumference * value / 100
    return f"{filled:.2f} {circumference - filled:.2f}"


def _payload_canary(payload: dict | None) -> dict:
    """분석 응답의 카나리 발동 요약 (report.analysis_to_dict 가 채운다)."""
    return (payload or {}).get("canary") or {}


def _canary_trigger_html(payload: dict | None) -> str:
    """카나리·허니팟이 발동했을 때 탐진 근거 위에 보이는 경고 (5단계)."""
    info = _payload_canary(payload)
    if not info.get("triggered"):
        return ""
    facts = []
    if info.get("tokens"):
        facts.append("발동 토큰: " + ", ".join(str(item) for item in info["tokens"]))
    if info.get("paths"):
        facts.append("접근된 미끼 경로: " + ", ".join(str(item) for item in info["paths"]))
    body = " · ".join(facts) or "미끼 파일이 읽혔습니다."
    return (
        '<div class="canary-title">🚨 카나리·허니팟 발동 — 미끼가 읽혔습니다</div>'
        f'<div class="canary-body">{html.escape(body)}</div>'
    )


def _mitigation_source_text(info: dict) -> str:
    """차단 권고 탭 상단의 '권고 기준 분석' 문구."""
    info = info or {}
    source = str(info.get("source") or "")
    if not source:
        return "아직 분석한 결과가 없습니다"
    mode = str(info.get("mode_label") or "")
    return f"{source} · {mode}" if mode else source


def _page_context(state: dict, payload: dict | None) -> dict:
    bars, axis_start, axis_step, axis_end, timeline_hidden = _timeline_parts(
        (payload or {}).get("timeline")
    )
    unparsed, unparsed_hidden = _unparsed_html(payload)
    verdict = (payload or {}).get("verdict") or "대기"
    score = (payload or {}).get("score")
    if payload:
        period = payload.get("period_label") or ""
    else:
        period = "샘플을 선택하거나 내용을 붙여넣으면 바로 분석합니다."

    return {
        "TITLE": f"{verdict} · HawkEye 대시보드",
        "CLOCK": datetime.now(tz=DEFAULT_TIMEZONE).strftime("%Y-%m-%d %H:%M:%S"),
        "VERSION": __version__,
        "LIMIT_MB": str(MAX_BODY_BYTES // (1024 * 1024)),
        "SAMPLE_OPTIONS": _sample_options(state.get("samples") or [], (payload or {}).get("sample") or ""),
        "EXPOSURE_SAMPLE_OPTIONS": _sample_options(state.get("exposure_samples") or []),
        "PHISHING_SAMPLE_OPTIONS": _sample_options(state.get("phishing_samples") or []),
        "SOURCE_PATH": html.escape((payload or {}).get("source", ""), quote=True),
        "VCLASS": _verdict_class((payload or {}).get("verdict")),
        "VERDICT": html.escape(verdict),
        "SCORE": html.escape(str(score if score is not None else "—")),
        "ARC_DASH": _arc_dash(score),
        "SUMMARY": html.escape(
            (payload or {}).get("summary")
            or "샘플 로그를 고르거나, 로그를 붙여넣어 분석하세요."
        ),
        "SOURCE_LABEL": html.escape(
            (payload or {}).get("source_label") or "분석 대기 중"
        ),
        "GENERATED": html.escape(
            ("생성 " + _fmt_iso(payload["generated_at"])) if payload else "아직 분석하지 않았습니다"
        ),
        "PERIOD": html.escape(period),
        "ACTIONS": _actions_html(payload),
        "ALERTS": _alerts_html(payload),
        "ALERT_COUNT": f"{len((payload or {}).get('alerts') or [])}건",
        "STATS": _stats_html(payload),
        "BARS": bars,
        "AXIS_START": html.escape(axis_start),
        "AXIS_STEP": html.escape(axis_step),
        "AXIS_END": html.escape(axis_end),
        "TIMELINE_HIDDEN": timeline_hidden,
        "UNPARSED": unparsed,
        "UNPARSED_HIDDEN": unparsed_hidden,
        "WATCH": _watch_html(state),
        "RULES_COUNT": html.escape(_rules_count_text(state.get("rules"))),
        "RULES_LIST": _rules_html((state.get("rules") or {}).get("rules")),
        "RULES_LIMIT_KB": str(MAX_RULE_TEXT_BYTES // 1024),
        "RULES_NOTE": html.escape(
            "룰은 이 서버의 메모리에만 있습니다. 적용하면 지금 화면의 로그를 같은 기준으로 바로 다시 분석합니다."
        ),
        "CANARY_KIND_OPTIONS": _canary_kind_options(),
        "CANARY_TOKENS": _canary_token_cards((state.get("canary") or {}).get("tokens")),
        "CANARY_EVENTS": _canary_events_html((state.get("canary") or {}).get("honeypot")),
        "CANARY_STATUS": _canary_trap_status((state.get("canary") or {}).get("honeypot")),
        "CANARY_PATHS": _canary_paths_html((state.get("canary") or {}).get("honeypot")),
        "CANARY_COUNT": html.escape(str((state.get("canary") or {}).get("count") or 0)) + "개",
        "CANARY_EVENT_COUNT": html.escape(
            str(len(((state.get("canary") or {}).get("honeypot") or {}).get("events") or []))
        ) + "건",
        "CANARY_TRIGGER": _canary_trigger_html(payload),
        "CANARY_TRIGGER_HIDDEN": "" if _payload_canary(payload).get("triggered") else " hidden",
        "MITIGATION_SOURCE": html.escape(
            _mitigation_source_text(state.get("mitigations") or {})
        ),
        "MITIGATION_NOTICE": html.escape(MANUAL_APPROVAL_NOTICE),
        "MITIGATION_COUNTER": _mitigation_counter_html(
            (state.get("mitigations") or {}).get("summary")
        ),
        "MITIGATION_COUNT": html.escape(
            str((state.get("mitigations") or {}).get("count") or 0)
        ) + "건",
        "MITIGATION_CARDS": _mitigation_cards_html(state.get("mitigations")),
        "MITIGATION_SCRIPT": html.escape(
            str((state.get("mitigations") or {}).get("script") or "")
        ),
        "MITIGATION_AUDIT": _mitigation_audit_html(state.get("mitigations")),
        "MITIGATION_AUDIT_COUNT": html.escape(
            str(len(((state.get("mitigations") or {}).get("audit") or [])))
        ) + "건",
        "MITIGATION_CHANNEL_OPTIONS": _mitigation_channel_options(),
        "BOOT": _json_for_script({"state": state, "initial": payload}),
        "CSS": _CSS,
        "JS": _JS,
    }


def render_dashboard(state: dict, payload: dict | None) -> str:
    """대시보드 HTML 한 장 (외부 CSS·JS·폰트 없음)."""
    context = _page_context(state, payload)
    return _PLACEHOLDER.sub(lambda match: context.get(match.group(1), match.group(0)), _PAGE)


# ---------------------------------------------------------------------------
# 스타일 · 스크립트 · 페이지 뼈대
# ---------------------------------------------------------------------------
_CSS = r"""
:root{
  --bg:#0a0e14; --panel:#131a23; --panel-2:#18212c; --line:#253041;
  --text:#e7eef7; --muted:#8b9cb3; --dim:#64748b;
  --safe:#2ea043; --caution:#d29922; --danger:#f85149; --accent:#58a6ff;
}
*{box-sizing:border-box;}
html,body{margin:0;}
body{
  color:var(--text); font-size:15px; line-height:1.6;
  background:
    radial-gradient(1100px 560px at 12% -12%, #16233a 0%, transparent 62%),
    radial-gradient(900px 520px at 100% 0%, #1a1f2e 0%, transparent 58%),
    var(--bg);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Malgun Gothic",
    "Apple SD Gothic Neo","Noto Sans KR",Roboto,sans-serif;
  padding:26px 18px 60px; -webkit-font-smoothing:antialiased;
}
code,kbd,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,DejaVu Sans Mono,monospace;}
.wrap{max-width:1080px;margin:0 auto;}

/* 헤더 */
.top{display:flex;justify-content:space-between;align-items:flex-start;
  gap:18px;flex-wrap:wrap;margin-bottom:18px;}
.brand{font-size:23px;font-weight:750;letter-spacing:-.3px;margin:0;}
.brand span{color:var(--accent);}
.brand em{font-style:normal;font-weight:600;font-size:15px;color:var(--muted);margin-left:8px;}
.sub{margin:4px 0 0;color:var(--muted);font-size:13px;}
.sub b{color:var(--text);font-weight:600;}
.pills{display:flex;gap:6px;flex-wrap:wrap;align-items:center;}
.pill{border:1px solid var(--line);border-radius:999px;padding:3px 10px;
  font-size:11.5px;color:var(--muted);background:rgba(19,26,35,.6);}
.pill.mono{font-variant-numeric:tabular-nums;}

/* 진행 바 */
.busybar{height:3px;border-radius:3px;margin:0 0 12px;
  background:linear-gradient(90deg,transparent,var(--accent),transparent);
  background-size:40% 100%;background-repeat:no-repeat;
  animation:slide 1.1s linear infinite;}
@keyframes slide{from{background-position:-40% 0;}to{background-position:140% 0;}}

/* 패널 */
.panel{background:linear-gradient(180deg,var(--panel),var(--panel-2));
  border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 30px rgba(0,0,0,.25);}
.controls{padding:18px;}
.row{display:grid;grid-template-columns:minmax(220px,1.1fr) minmax(240px,1.6fr) minmax(200px,.9fr);
  gap:14px;align-items:start;}
@media(max-width:840px){.row{grid-template-columns:1fr;}}
.field{display:flex;flex-direction:column;gap:6px;min-width:0;}
.field label,.paste-head label{font-size:12px;font-weight:650;color:var(--muted);
  letter-spacing:.02em;}
.tag-inline{font-weight:500;color:var(--dim);border:1px solid var(--line);
  border-radius:6px;padding:0 5px;font-size:10.5px;}
select,input[type=text],textarea{
  width:100%;background:#0d131b;color:var(--text);border:1px solid var(--line);
  border-radius:10px;padding:10px 12px;font-size:14px;font-family:inherit;}
input[readonly]{color:var(--muted);}
select:focus,input:focus,textarea:focus{outline:2px solid rgba(88,166,255,.45);outline-offset:1px;}
textarea{min-height:104px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  font-size:12.5px;line-height:1.55;}
.paste{margin-top:16px;padding-top:14px;border-top:1px dashed var(--line);}
.paste-head{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;
  align-items:baseline;margin-bottom:8px;}
.hint{font-size:11.5px;color:var(--dim);margin-top:4px;word-break:break-all;}
.paste-actions{display:flex;justify-content:space-between;gap:12px;align-items:center;
  margin-top:10px;flex-wrap:wrap;}
.dropzone{display:flex;align-items:center;gap:9px;border:1px dashed var(--line);
  border-radius:10px;padding:9px 13px;font-size:12.5px;color:var(--muted);cursor:pointer;
  background:rgba(13,19,27,.6);transition:border-color .15s,color .15s;}
.dropzone:hover,.dropzone.over{border-color:var(--accent);color:var(--text);}
.dropzone-icon{font-size:13px;}
.btn{border:1px solid var(--line);background:#1b2430;color:var(--text);
  border-radius:10px;padding:9px 16px;font-size:13.5px;font-family:inherit;
  cursor:pointer;transition:border-color .15s,transform .05s;}
.btn:hover{border-color:var(--accent);}
.btn:active{transform:translateY(1px);}
.btn.primary{background:linear-gradient(180deg,#2f6fb3,#245a94);border-color:#3b7fc4;
  font-weight:650;}
.btn.primary:hover{background:linear-gradient(180deg,#3a7fc4,#2a67a6);}
.btn.tiny{padding:4px 10px;font-size:11.5px;border-radius:8px;}
kbd{font-size:10.5px;border:1px solid var(--line);border-radius:4px;padding:0 4px;
  color:var(--muted);background:#0d131b;margin-left:4px;}
.watch{display:flex;flex-direction:column;gap:5px;min-height:38px;justify-content:center;}
.watch .hint{font-size:11px;}
.live{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--safe);
  border:1px solid rgba(46,160,67,.4);background:rgba(46,160,67,.1);
  border-radius:999px;padding:2px 10px;width:max-content;}
.live .dot{width:7px;height:7px;border-radius:50%;background:var(--safe);
  animation:pulse 1.8s ease-in-out infinite;}
@keyframes pulse{0%,100%{opacity:1;}50%{opacity:.35;}}
.muted{color:var(--muted);font-size:12.5px;}

/* 판정 히어로 */
.hero{margin-top:16px;padding:24px 26px;display:grid;
  grid-template-columns:150px 1fr;gap:26px;align-items:center;
  background:linear-gradient(180deg,var(--panel),var(--panel-2));
  border:1px solid var(--line);border-radius:18px;box-shadow:0 18px 40px rgba(0,0,0,.3);}
@media(max-width:720px){.hero{grid-template-columns:1fr;justify-items:center;text-align:center;}}
.ring{position:relative;width:132px;height:132px;flex:none;}
.ring svg{width:132px;height:132px;display:block;}
.ring-track{fill:none;stroke:#1e2836;stroke-width:9;}
.arc{fill:none;stroke-width:9;stroke-linecap:round;
  transform:rotate(-90deg);transform-origin:60px 60px;
  transition:stroke-dasharray .6s cubic-bezier(.2,.8,.2,1),stroke .25s;}
.arc.safe{stroke:var(--safe);} .arc.caution{stroke:var(--caution);} .arc.danger{stroke:var(--danger);}
.ring-center{position:absolute;inset:0;display:flex;flex-direction:column;
  align-items:center;justify-content:center;pointer-events:none;}
.ring-center b{font-size:30px;font-weight:800;line-height:1;font-variant-numeric:tabular-nums;}
.ring-center span{font-size:11px;color:var(--muted);margin-top:3px;}
.hero-body{min-width:0;}
.verdict-line{display:flex;align-items:center;gap:14px;flex-wrap:wrap;}
.badge{font-size:24px;font-weight:800;letter-spacing:1px;padding:6px 20px;border-radius:12px;
  border:2px solid;line-height:1.25;}
.badge.safe{color:var(--safe);border-color:var(--safe);background:rgba(46,160,67,.12);}
.badge.caution{color:var(--caution);border-color:var(--caution);background:rgba(210,153,34,.12);}
.badge.danger{color:var(--danger);border-color:var(--danger);background:rgba(248,81,73,.12);}
.hero-meta{display:flex;flex-direction:column;gap:2px;min-width:0;}
.source-label{font-size:13px;font-weight:600;}
.stamp{font-size:11.5px;color:var(--dim);}
.summary{margin:14px 0 0;font-size:15.5px;line-height:1.65;}
.period{margin:6px 0 0;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums;}
.actions{margin:14px 0 0;padding:12px 16px 12px 30px;background:rgba(13,19,27,.55);
  border:1px solid var(--line);border-radius:12px;font-size:13px;color:var(--muted);}
.actions li{margin:3px 0;}
.actions li::marker{color:var(--accent);}
.actions:empty{display:none;}

/* 섹션 */
.block{margin-top:30px;}
h2{font-size:13px;font-weight:700;color:var(--muted);letter-spacing:.08em;
  text-transform:uppercase;margin:0 0 12px;display:flex;align-items:center;gap:9px;}
.count{font-size:11px;font-weight:700;color:var(--text);background:#1e2836;
  border-radius:999px;padding:1px 9px;letter-spacing:0;}
.card{background:var(--panel);border:1px solid var(--line);border-radius:13px;
  padding:15px 18px;margin-bottom:11px;border-left:4px solid var(--line);}
.card.danger{border-left-color:var(--danger);}
.card.caution{border-left-color:var(--caution);}
.card.info{border-left-color:var(--accent);}
.card-head{display:flex;align-items:center;gap:9px;flex-wrap:wrap;margin-bottom:5px;}
.chip{font-size:11px;font-weight:750;padding:2px 9px;border-radius:999px;}
.chip.danger{background:rgba(248,81,73,.16);color:var(--danger);}
.chip.caution{background:rgba(210,153,34,.16);color:var(--caution);}
.chip.info{background:rgba(88,166,255,.16);color:var(--accent);}
.rule{font-weight:700;font-size:15px;}
.code{font-size:11px;color:var(--dim);font-family:ui-monospace,Menlo,monospace;}
.facts{margin-left:auto;font-size:11.5px;color:var(--muted);
  font-variant-numeric:tabular-nums;}
.reason{margin:2px 0 0;font-size:14.5px;}
details{margin-top:9px;}
summary{cursor:pointer;color:var(--muted);font-size:12.5px;width:max-content;}
summary:hover{color:var(--text);}
pre{background:#080c12;border:1px solid var(--line);border-radius:9px;padding:10px 12px;
  overflow-x:auto;font-size:11.5px;color:#c9d5e3;margin:8px 0 0;white-space:pre-wrap;
  word-break:break-all;font-family:ui-monospace,Menlo,monospace;}
.empty-ok{background:rgba(46,160,67,.07);border:1px solid rgba(46,160,67,.3);
  border-radius:13px;padding:20px 22px;}
.ok-title{font-size:15.5px;font-weight:700;color:#7ee2a8;}
.ok-sub{margin-top:5px;font-size:13px;color:var(--muted);}

/* 차트 */
.chart{padding:16px 16px 12px;}
.bars{display:flex;align-items:flex-end;gap:2px;height:150px;}
.bar{flex:1 1 0;min-width:2px;border-radius:2px 2px 0 0;
  background:linear-gradient(180deg,#5aa9f8,#2c659c);opacity:.66;min-height:2px;
  transition:opacity .15s;}
.bar:hover{opacity:1;}
.bar.hot{background:linear-gradient(180deg,#ff9b94,#e8473e);opacity:.95;}
.bar.zero{background:#1c2634;opacity:.55;}
.axis{display:flex;justify-content:space-between;gap:10px;margin-top:8px;
  font-size:11px;color:var(--muted);font-variant-numeric:tabular-nums;}
.axis .mid{color:var(--dim);}
.legend{display:flex;align-items:center;gap:6px;margin-top:8px;font-size:11px;color:var(--dim);}
.legend .dot{width:8px;height:8px;border-radius:2px;background:#3d76b0;display:inline-block;
  margin-left:8px;}
.legend .dot.hot{background:var(--danger);margin-left:0;}

/* 통계 */
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(132px,1fr));gap:9px;}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:11px;padding:11px 13px;}
.stat .k{font-size:11.5px;color:var(--muted);}
.stat .v{font-size:20px;font-weight:750;margin-top:1px;font-variant-numeric:tabular-nums;}
.stat .v.small{font-size:13px;font-weight:650;word-break:break-all;}
.stat .sub{font-size:11px;color:var(--dim);}
.stat.warn{border-color:rgba(210,153,34,.45);background:rgba(210,153,34,.07);}

/* 알림/토스트 */
.note{margin-top:24px;background:rgba(210,153,34,.07);border:1px solid rgba(210,153,34,.32);
  border-radius:13px;padding:15px 18px;}
.note-head{font-weight:700;color:var(--caution);font-size:14px;}
.note-sub{margin-top:3px;font-size:12.5px;color:var(--muted);}
/* 보안 룰 (Sigma / YARA) */
.rules-panel{padding:16px;}
.rules-head-row{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px;}
.rules-list{display:flex;flex-direction:column;gap:8px;}
.rule-card{background:var(--panel-2);border:1px solid var(--line);border-radius:11px;
  padding:11px 14px;border-left:3px solid var(--line);}
.rule-card.danger{border-left-color:var(--danger);}
.rule-card.caution{border-left-color:var(--caution);}
.rule-card.info{border-left-color:var(--accent);}
.rule-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;}
.rule-kind{font-size:10.5px;font-weight:700;letter-spacing:.06em;color:var(--accent);
  border:1px solid rgba(88,166,255,.35);border-radius:5px;padding:0 6px;}
.rule-name{font-weight:650;font-size:14px;}
.rule-desc{margin:4px 0 0;font-size:12.5px;color:var(--muted);}
.rule-foot{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:5px;}
.rule-foot .hint{margin:0;font-size:10.5px;}
.tag{font-size:10.5px;color:var(--dim);border:1px solid var(--line);border-radius:999px;
  padding:0 7px;}
.rule-add{margin-top:13px;border-top:1px dashed var(--line);padding-top:12px;}
.rule-form{margin-top:10px;display:flex;flex-direction:column;gap:9px;}
.rule-form-row{display:flex;gap:9px;flex-wrap:wrap;align-items:center;}
.rule-form-row select{width:auto;min-width:120px;}
.rule-form-row input[type=text]{flex:1 1 200px;min-width:150px;}
.rule-form-row .dropzone{padding:7px 11px;font-size:11.5px;flex:0 0 auto;}
.rule-form textarea{min-height:130px;}
.status{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);
  background:#1b2430;border:1px solid var(--line);border-radius:12px;padding:9px 18px;
  font-size:13px;box-shadow:0 14px 34px rgba(0,0,0,.45);z-index:20;max-width:min(90vw,560px);}
.status.error{border-color:rgba(248,81,73,.55);color:#ffb4ad;background:#2a1618;}

/* 모드 탭 (1~3단계 / 노출면 점검 / 피싱 메일) */
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px;}
.tab{border:1px solid var(--line);background:rgba(19,26,35,.6);color:var(--muted);
  border-radius:12px 12px 0 0;padding:9px 18px;font-size:14px;font-family:inherit;
  cursor:pointer;display:inline-flex;align-items:center;gap:8px;
  transition:color .15s,border-color .15s;}
.tab:hover{color:var(--text);border-color:var(--accent);}
.tab.active{background:linear-gradient(180deg,var(--panel),var(--panel-2));color:var(--text);
  border-color:var(--line);font-weight:700;box-shadow:inset 0 2px 0 var(--accent);}
.tab-sub{font-size:10.5px;color:var(--dim);border:1px solid var(--line);
  border-radius:999px;padding:0 7px;}
.tab.active .tab-sub{color:var(--accent);border-color:rgba(88,166,255,.4);}

/* 상세 정보 (포트·헤더·링크·첨부) */
.detail-block{margin-bottom:14px;}
.detail-block:last-child{margin-bottom:0;}
.detail-title{font-size:12px;font-weight:700;color:var(--muted);letter-spacing:.04em;margin-bottom:6px;}
.table-wrap{overflow-x:auto;}
table.table{width:100%;border-collapse:collapse;font-size:12.5px;}
table.table th,table.table td{border-bottom:1px solid var(--line);padding:6px 8px;
  text-align:left;vertical-align:top;}
table.table th{color:var(--dim);font-weight:600;font-size:11px;}
table.table td.mono{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;
  word-break:break-all;}

footer{margin-top:44px;padding-top:18px;border-top:1px solid var(--line);
  color:var(--dim);font-size:12px;}footer p{margin:8px 0 0;}
footer b{color:var(--muted);font-weight:600;}
[hidden]{display:none !important;}

/* 5단계: 허니팟 · 카나리 */
.canary-alert{background:rgba(248,81,73,.12);border:2px solid var(--danger);
  border-radius:13px;padding:14px 18px;margin-bottom:12px;}
.canary-title{font-size:15.5px;font-weight:800;color:#ff9b94;}
.canary-body{margin-top:4px;font-size:13px;color:var(--text);word-break:break-all;}
.canary-buttons{display:flex;gap:8px;flex-wrap:wrap;}
.panel .pills{margin-top:4px;}

/* 6단계: 차단 권고 · 알림 */
.mit-banner{background:rgba(88,166,255,.08);border:1px solid rgba(88,166,255,.35);
  border-radius:12px;padding:12px 16px;margin:0 0 14px;font-size:13px;line-height:1.6;}
.mit-banner b{color:var(--accent);}
.counter{display:flex;gap:7px;flex-wrap:wrap;align-items:center;min-height:38px;}
.mit-status{font-size:11.5px;font-weight:750;padding:2px 10px;border-radius:999px;
  border:1px solid var(--line);white-space:nowrap;}
.mit-status.pending{background:rgba(210,153,34,.14);color:var(--caution);border-color:rgba(210,153,34,.4);}
.mit-status.approved{background:rgba(46,160,67,.14);color:#7ee2a8;border-color:rgba(46,160,67,.45);}
.mit-status.dismissed{background:#1e2836;color:var(--muted);}
.mit-card{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--line);
  border-radius:13px;padding:14px 16px;margin-bottom:11px;}
.mit-card.danger{border-left-color:var(--danger);}
.mit-card.caution{border-left-color:var(--caution);}
.mit-card.info{border-left-color:var(--accent);}
.mit-card.approved{box-shadow:inset 0 0 0 1px rgba(46,160,67,.4);}
.mit-card.dismissed{opacity:.72;}
.cmd-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:8px;margin-top:10px;}
.cmd{background:#0b1017;border:1px solid var(--line);border-radius:9px;padding:7px 10px;min-width:0;}
.cmd-tool{font-size:10.5px;font-weight:700;color:var(--accent);letter-spacing:.04em;}
.cmd pre{margin:4px 0 0;background:transparent;border:0;padding:0;font-size:11.5px;}
.mit-foot{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:11px;}
.mit-foot input[type=text]{flex:1 1 190px;min-width:140px;padding:6px 10px;font-size:12.5px;}
.mit-foot .hint{margin:0;}
"""

_JS = r"""
(function () {
  'use strict';

  var boot = {};
  try { boot = JSON.parse(document.getElementById('boot').textContent || '{}'); } catch (e) { boot = {}; }
  var state = boot.state || { samples: [] };
  var RING = 2 * Math.PI * 52;
  var MAX_MB = state.limit_mb || 8;
  var current = null;
  var watchBaseline = null;
  var watchPaused = false;
  var results = {
    log: boot.initial || null,
    exposure: (boot.preloaded && boot.preloaded.exposure) || null,
    phishing: (boot.preloaded && boot.preloaded.phishing) || null
  };
  var currentMode = 'log';
  var MODE_URL = {
    log: '/api/analyze',
    exposure: '/api/analyze-exposure',
    phishing: '/api/analyze-phishing'
  };
  var MODE_NAME = {
    log: '로그 분석', exposure: '노출면 점검', phishing: '피싱 메일 분석'
  };
  var SOURCE_INPUT = {
    log: 'source-path',
    exposure: 'exposure-source-path',
    phishing: 'phishing-source-path'
  };
  var MODE_SAMPLE = {
    log: 'sample', exposure: 'exposure-sample', phishing: 'phishing-sample'
  };
  var MODE_AREA = {
    log: 'logtext', exposure: 'exposure-text', phishing: 'phishing-text'
  };
  var EMPTY_MSG = {
    log: '붙여넣은 로그가 없습니다. 로그를 붙여넣거나 파일을 선택하세요.',
    exposure: '점검할 내용이 없습니다. 포트 덤프나 설정 파일을 붙여넣으세요.',
    phishing: '분석할 메일 원문이 없습니다. .eml 파일을 올리거나 원문을 붙여넣으세요.'
  };
  var SAFE_EMPTY = {
    log: '로그인 반복·경로 열거·외부 유출 징후가 모두 기준 아래입니다. ' +
      '아래 통계와 시간대 그래프에서 전체 흐름을 확인하세요.',
    exposure: '외부에 열린 민감 포트와 평문 시크릿이 없습니다. 설정을 바꾼 뒤 다시 점검하세요.',
    phishing: '발신 도메인·인증 결과·본문 링크·첨부파일에서 위장 징후가 없습니다.'
  };

  function $(id) { return document.getElementById(id); }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }
  function toDate(value) {
    if (!value) { return null; }
    var d = new Date(value);
    return isNaN(d.getTime()) ? null : d;
  }
  function fmtTime(value) {
    var d = toDate(value);
    if (!d) { return value || '—'; }
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
      pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }
  function fmtClock(value) {
    var d = toDate(value);
    if (!d) { return '—'; }
    return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }
  function verdictClass(v) {
    return v === '위험' ? 'danger' : (v === '주의' ? 'caution' : 'safe');
  }
  function severityClass(v) {
    return v === '위험' ? 'danger' : (v === '주의' ? 'caution' : 'info');
  }

  var statusTimer = null;
  function setStatus(text, isError) {
    var box = $('status');
    if (!box) { return; }
    box.textContent = text || '';
    box.className = 'status' + (isError ? ' error' : '');
    box.hidden = !text;
    if (statusTimer) { clearTimeout(statusTimer); statusTimer = null; }
    if (text && !isError) {
      statusTimer = setTimeout(function () { box.hidden = true; }, 4200);
    }
  }
  function setBusy(on) {
    document.body.classList.toggle('busy', !!on);
    var bar = $('busybar');
    if (bar) { bar.hidden = !on; }
  }

  /* ---------------------------------------------------------------- 렌더 */
  function renderActions(actions) {
    var list = $('actions');
    if (!list) { return; }
    list.textContent = '';
    (actions || []).forEach(function (text) { list.appendChild(el('li', null, text)); });
  }

  function renderAlerts(alerts, mode) {
    var box = $('alerts');
    var count = $('alert-count');
    if (!box) { return; }
    box.textContent = '';
    if (count) { count.textContent = (alerts || []).length + '건'; }
    if (!alerts || !alerts.length) {
      var ok = el('div', 'empty-ok');
      ok.appendChild(el('div', 'ok-title', '✅ 임계값을 넘은 위험 행동이 없습니다'));
      ok.appendChild(el('div', 'ok-sub', SAFE_EMPTY[mode] || SAFE_EMPTY.log));
      box.appendChild(ok);
      return;
    }
    alerts.forEach(function (alert) {
      var sev = severityClass(alert.severity);
      var card = el('article', 'card ' + sev);
      var head = el('div', 'card-head');
      head.appendChild(el('span', 'chip ' + sev, alert.severity));
      head.appendChild(el('span', 'rule', alert.label || alert.rule));
      head.appendChild(el('span', 'code', alert.rule));
      var facts = [];
      if (alert.count) { facts.push(alert.count + '건'); }
      if (alert.ip) { facts.push(alert.ip); } else if (alert.target) { facts.push(alert.target); }
      if (alert.first_seen) {
        var window = fmtTime(alert.first_seen);
        if (alert.last_seen && alert.last_seen !== alert.first_seen) {
          window += ' ~ ' + fmtClock(alert.last_seen);
        }
        facts.push(window);
      }
      facts.push('+' + alert.score + '점');
      head.appendChild(el('span', 'facts', facts.join(' · ')));
      card.appendChild(head);
      card.appendChild(el('p', 'reason', alert.reason));
      if (alert.evidence && alert.evidence.length) {
        var details = el('details');
        details.appendChild(el('summary', null, '원본 로그 근거 ' + alert.evidence.length + '줄 보기'));
        details.appendChild(el('pre', null, alert.evidence.join('\n')));
        card.appendChild(details);
      }
      box.appendChild(card);
    });
  }

  function renderTimeline(timeline) {
    var section = $('timeline-section');
    var barsBox = $('bars');
    if (!section || !barsBox) { return; }
    barsBox.textContent = '';
    if (!timeline || !timeline.counts || !timeline.counts.length) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    var peak = Math.max(timeline.peak || 1, 1);
    var startTime = toDate(timeline.start);
    timeline.counts.forEach(function (value, index) {
      var cls = 'bar';
      if (timeline.hot && timeline.hot[index]) { cls += ' hot'; }
      if (!value) { cls += ' zero'; }
      var bar = el('div', cls);
      bar.style.height = (value ? Math.max(4, Math.round(value / peak * 100)) : 2) + '%';
      var stamp = '';
      if (startTime) {
        var at = new Date(startTime.getTime() + index * timeline.step_seconds * 1000);
        stamp = pad(at.getHours()) + ':' + pad(at.getMinutes()) + ' · ';
      }
      bar.title = stamp + value + '건';
      barsBox.appendChild(bar);
    });
    var axisStart = $('axis-start');
    var axisEnd = $('axis-end');
    var axisStep = $('axis-step');
    if (axisStart) { axisStart.textContent = fmtTime(timeline.start); }
    if (axisEnd) { axisEnd.textContent = fmtTime(timeline.end); }
    if (axisStep) {
      axisStep.textContent = (timeline.step_label || '') + ' · 총 ' + (timeline.total || 0) + '건';
    }
  }

  var STAT_DEFS = [
    ['lines', '분석 줄 수'], ['events', '해석된 이벤트'], ['auth_fail', '로그인 실패'],
    ['auth_success', '로그인 성공'], ['web', '웹 요청'], ['process', '프로세스'],
    ['network', '외부 통신'], ['unique_ips', '출발지 IP'], ['unique_users', '계정 수'],
    ['unparsed', '해석 실패']
  ];

  function renderStats(stats, topIp, defs) {
    var grid = $('stats');
    if (!grid) { return; }
    grid.textContent = '';
    stats = stats || {};
    var list = (defs && defs.length) ? defs : STAT_DEFS;
    list.forEach(function (def) {
      var key = def[0];
      var value = stats[key];
      var card = el('div', 'stat' + (key === 'unparsed' && value ? ' warn' : ''));
      card.appendChild(el('div', 'k', def[1]));
      card.appendChild(el('div', 'v', value === undefined || value === null ? '—' : value));
      grid.appendChild(card);
    });
    if (topIp && topIp.ip) {
      var top = el('div', 'stat');
      top.appendChild(el('div', 'k', '최다 출발지'));
      top.appendChild(el('div', 'v small', topIp.ip));
      top.appendChild(el('div', 'sub', (topIp.count || 0) + '건'));
      grid.appendChild(top);
    }
  }

  /* ------------------------------------------------- 모드별 상세 정보 */
  function detailBlock(title, node) {
    var block = el('div', 'detail-block');
    block.appendChild(el('div', 'detail-title', title));
    block.appendChild(node);
    return block;
  }

  function makeTable(headers, rows) {
    var wrap = el('div', 'table-wrap');
    var table = el('table', 'table');
    var thead = el('thead');
    var headRow = el('tr');
    headers.forEach(function (header) { headRow.appendChild(el('th', null, header)); });
    thead.appendChild(headRow);
    table.appendChild(thead);
    var body = el('tbody');
    rows.forEach(function (cells) {
      var row = el('tr');
      cells.forEach(function (cell, index) {
        row.appendChild(el('td', index === 0 ? 'mono' : null, cell));
      });
      body.appendChild(row);
    });
    table.appendChild(body);
    wrap.appendChild(table);
    return wrap;
  }

  function renderDetails(payload) {
    var section = $('details-section');
    var box = $('details');
    if (!section || !box) { return; }
    box.textContent = '';
    var mode = payload.mode || 'log';
    if (mode === 'log') { section.hidden = true; return; }

    var details = payload.details || {};
    var title = $('details-title');
    var count = $('details-count');
    var blocks = [];
    var total = 0;

    if (mode === 'exposure') {
      if (title) { title.textContent = '점검 상세'; }
      var ports = details.ports || [];
      if (ports.length) {
        blocks.push(detailBlock('포트 (LISTEN)', makeTable(['주소', '서비스', '구분'],
          ports.map(function (item) {
            return [item.address, item.service, item.external ? '외부 공개' : '로컬만'];
          }))));
      }
      var secrets = details.secrets || [];
      if (secrets.length) {
        blocks.push(detailBlock('평문 시크릿 (앞뒤만 표시)', makeTable(['종류', '값', '줄'],
          secrets.map(function (item) {
            return [item.label, item.masked, String(item.line)];
          }))));
      }
      var issues = details.config || [];
      if (issues.length) {
        blocks.push(detailBlock('위험 설정', makeTable(['항목', '줄', '내용'],
          issues.map(function (item) {
            return [item.label, String(item.line), item.sample];
          }))));
      }
      total = ports.length + secrets.length + issues.length;
    } else {
      if (title) { title.textContent = '메일 상세'; }
      var headers = details.headers || {};
      var rows = [];
      ['From', 'To', 'Reply-To', 'Return-Path', 'Subject', 'Date', 'Message-ID', 'X-Mailer']
        .forEach(function (key) {
          if (headers[key]) { rows.push([key, headers[key]]); }
        });
      if (rows.length) {
        blocks.push(detailBlock('헤더', makeTable(['항목', '값'], rows)));
      }
      var auth = details.auth || {};
      if (auth.spf || auth.dkim || auth.dmarc) {
        blocks.push(detailBlock('인증 결과', makeTable(['항목', '결과', '출처'], [
          ['SPF', auth.spf || 'none', auth.source || '—'],
          ['DKIM', auth.dkim || 'none', auth.source || '—'],
          ['DMARC', auth.dmarc || 'none', auth.source || '—']
        ])));
      }
      var links = details.links || [];
      if (links.length) {
        blocks.push(detailBlock('본문 링크', makeTable(['실제 링크', '표시 주소', '표시 텍스트', '징후'],
          links.map(function (item) {
            return [item.href, item.display || '—', item.text || '—',
              (item.issues || []).join(', ') || '없음'];
          }))));
      }
      var attachments = details.attachments || [];
      if (attachments.length) {
        blocks.push(detailBlock('첨부파일', makeTable(['파일명', '형식', '크기'],
          attachments.map(function (item) {
            return [item.name, item.type, item.size + ' bytes'];
          }))));
      }
      var phrases = details.phrases || [];
      if (phrases.length) {
        blocks.push(detailBlock('발견된 문구 묶음', el('div', 'muted', phrases.join(' · '))));
      }
      total = links.length + attachments.length + phrases.length;
    }

    if (!blocks.length) {
      box.appendChild(el('div', 'empty-ok', '표시할 상세 정보가 없습니다.'));
    } else {
      blocks.forEach(function (block) { box.appendChild(block); });
    }
    if (count) { count.textContent = total + '건'; }
    section.hidden = false;
  }

  function renderUnparsed(samples, stats) {
    var box = $('unparsed-box');
    if (!box) { return; }
    var total = stats && stats.unparsed;
    if (!total) { box.hidden = true; box.textContent = ''; return; }
    box.hidden = false;
    box.textContent = '';
    box.appendChild(el('div', 'note-head', '해석하지 못한 줄 ' + total + '개'));
    box.appendChild(el('div', 'note-sub',
      '로그 형식을 알아보지 못한 줄입니다. 아래 예시로 형식을 확인하세요. 분석은 중단되지 않습니다.'));
    if (samples && samples.length) {
      var details = el('details');
      details.appendChild(el('summary', null, '예시 ' + samples.length + '줄 보기'));
      details.appendChild(el('pre', null, samples.join('\n')));
      box.appendChild(details);
    }
  }

  /* --------------------------------------------------- 허니팟 · 카나리 */
  function renderCanaryTrigger(payload) {
    var box = $('canary-trigger');
    if (!box) { return; }
    var info = (payload && payload.canary) || {};
    var facts = [];
    if (info.tokens && info.tokens.length) { facts.push('발동 토큰: ' + info.tokens.join(', ')); }
    if (info.paths && info.paths.length) { facts.push('접근된 미끼 경로: ' + info.paths.join(', ')); }
    if (!info.triggered || !facts.length) {
      box.hidden = true;
      box.textContent = '';
      return;
    }
    box.textContent = '';
    box.appendChild(el('div', 'canary-title', '🚨 카나리·허니팟 발동 — 미끼가 읽혔습니다'));
    box.appendChild(el('div', 'canary-body', facts.join(' · ')));
    box.hidden = false;
  }

  function canaryEmpty(title, sub) {
    var box = el('div', 'empty-ok');
    box.appendChild(el('div', 'ok-title', title));
    box.appendChild(el('div', 'ok-sub', sub));
    return box;
  }

  function renderCanary(info) {
    info = info || {};
    var tokens = info.tokens || [];
    var count = $('canary-count');
    if (count) { count.textContent = tokens.length + '개'; }

    var list = $('canary-tokens');
    if (list) {
      list.textContent = '';
      if (!tokens.length) {
        list.appendChild(canaryEmpty(
          '발급된 카나리 토큰이 없습니다',
          '유형을 고르고 "카나리 토큰 발급"을 누르면 미끼 내용이 만들어집니다. ' +
          '발급한 토큰은 로그 분석 탭에서 자동 감시됩니다.'));
      } else {
        tokens.forEach(function (token) {
          var card = el('article', 'rule-card danger');
          var head = el('div', 'rule-head');
          head.appendChild(el('span', 'chip danger', '활성'));
          head.appendChild(el('span', 'rule-kind', token.kind_label || token.kind));
          head.appendChild(el('span', 'rule-name', token.label || ''));
          head.appendChild(el('span', 'facts', (token.id || '') + ' · ' + (token.filename || '')));
          card.appendChild(head);
          var foot = el('div', 'rule-foot');
          foot.appendChild(el('span', 'hint mono', token.marker || ''));
          if (token.path) { foot.appendChild(el('span', 'tag mono', token.path)); }
          card.appendChild(foot);
          if (token.content) {
            var details = el('details');
            details.appendChild(el('summary', null, '미끼 내용 보기'));
            details.appendChild(el('pre', null, token.content));
            card.appendChild(details);
          }
          list.appendChild(card);
        });
      }
    }

    var hp = info.honeypot || {};
    var status = $('canary-trap-status');
    if (status) {
      status.textContent = '';
      if (hp.enabled) {
        var live = el('span', 'live');
        live.appendChild(el('span', 'dot'));
        live.appendChild(el('span', null, '허니팟 켜짐'));
        status.appendChild(live);
        status.appendChild(el('div', 'hint',
          '최근 포착 ' + (hp.count || 0) + '건 (최대 ' + (hp.limit || 50) + '건 보관)'));
      } else {
        status.appendChild(el('span', 'muted', '허니팟 꺼짐'));
        status.appendChild(el('div', 'hint', '켜기: python3 main.py --serve --honeypot'));
      }
    }

    var events = hp.events || [];
    var eventCount = $('canary-event-count');
    if (eventCount) { eventCount.textContent = events.length + '건'; }
    var eventsBox = $('canary-events');
    if (eventsBox) {
      eventsBox.textContent = '';
      if (!hp.enabled) {
        eventsBox.appendChild(canaryEmpty(
          '허니팟 트랩이 꺼져 있습니다',
          '켜려면 python3 main.py --serve --honeypot 로 실행하세요. ' +
          '켜면 미끼 경로(/trap/*) 요청이 이 목록에 기록됩니다.'));
      } else if (!events.length) {
        eventsBox.appendChild(canaryEmpty(
          '아직 포착된 요청이 없습니다',
          '미끼 경로를 요청하면 시각·경로·User-Agent·출발지가 여기에 쌓입니다.'));
      } else {
        eventsBox.appendChild(makeTable(
          ['시각', '경로', '메서드', '출발지', 'User-Agent'],
          events.map(function (item) {
            return [fmtTime(item.at), item.path || '', item.method || '',
              item.ip || '—', item.ua || '—'];
          })));
      }
    }
  }

  function pollCanary() {
    fetch('/api/canary', { headers: { 'Accept': 'application/json' } })
      .then(function (response) { return response.json(); })
      .then(function (data) {
        if (!data || !data.ok) { return; }
        state.canary = data;
        renderCanary(data);
      })
      .catch(function () { /* 폴링 실패는 조용히 넘어간다 */ });
  }

  function issueCanary() {
    var kindBox = $('canary-kind');
    var labelBox = $('canary-label');
    setBusy(true);
    setStatus('카나리 토큰을 발급하는 중…');
    postJson('/api/canary', {
      kind: kindBox ? kindBox.value : 'env_secret',
      label: labelBox ? labelBox.value : ''
    }).then(function (data) {
      state.canary = data;
      renderCanary(data);
      var out = $('canary-output');
      if (out) { out.value = (data.token && data.token.content) || ''; }
      var result = $('canary-result');
      if (result) {
        result.textContent = (data.token ? data.token.id + ' · ' + data.token.filename : '발급 완료') +
          ' — 로그 분석 탭에서 자동 감시됩니다.';
      }
      setBusy(false);
      setStatus('카나리 토큰을 발급했습니다 · 활성 ' + (data.count || 0) + '개');
    }).catch(function (error) {
      setBusy(false);
      setStatus('카나리 발급 오류: ' + error.message, true);
    });
  }

  function resetCanary() {
    setBusy(true);
    setStatus('카나리 토큰과 포착 기록을 지우는 중…');
    postJson('/api/canary/reset', {}).then(function (data) {
      state.canary = data;
      renderCanary(data);
      var out = $('canary-output');
      if (out) { out.value = ''; }
      var result = $('canary-result');
      if (result) { result.textContent = '발급한 토큰과 포착 기록을 모두 지웠습니다.'; }
      if (data.payload) {
        results.log = data.payload;
        if (currentMode === 'log') { render(data.payload); }
      }
      setBusy(false);
      setStatus('카나리 초기화 완료 · 활성 0개');
    }).catch(function (error) {
      setBusy(false);
      setStatus('카나리 초기화 오류: ' + error.message, true);
    });
  }

  function copyCanary() {
    var out = $('canary-output');
    if (!out || !out.value) {
      setStatus('복사할 미끼 내용이 없습니다. 먼저 토큰을 발급하세요.', true);
      return;
    }
    out.focus();
    out.select();
    var done = false;
    try { done = document.execCommand('copy'); } catch (e) { done = false; }
    if (done) {
      setStatus('미끼 내용을 클립보드에 복사했습니다.');
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(out.value).then(function () {
        setStatus('미끼 내용을 클립보드에 복사했습니다.');
      }, function () {
        setStatus('복사에 실패했습니다. 내용을 직접 선택해 복사하세요.', true);
      });
      return;
    }
    setStatus('복사에 실패했습니다. 내용을 직접 선택해 복사하세요.', true);
  }

  /* ------------------------------------------- 차단 권고 · 알림 (6단계) */
  function mitigationStatusClass(status) {
    return status === 'approved' ? 'approved' : (status === 'dismissed' ? 'dismissed' : 'pending');
  }

  function renderMitigationCounter(summary) {
    var box = $('mitigation-counter');
    if (!box) { return; }
    box.textContent = '';
    [['pending', '대기중'], ['approved', '승인됨'], ['dismissed', '보류·거절됨']]
      .forEach(function (pair) {
        box.appendChild(el('span', 'mit-status ' + pair[0],
          pair[1] + ' ' + ((summary || {})[pair[0]] || 0)));
      });
  }

  function mitigationCard(item) {
    var sev = severityClass(item.severity);
    var extra = item.status === 'approved' ? ' approved' :
      (item.status === 'dismissed' ? ' dismissed' : '');
    var card = el('article', 'mit-card ' + sev + extra);
    var head = el('div', 'card-head');
    head.appendChild(el('span', 'chip ' + sev, item.severity));
    head.appendChild(el('span', 'rule-kind', item.kind_label || item.kind));
    head.appendChild(el('span', 'rule', item.title));
    head.appendChild(el('span', 'facts', item.id + ' · 대상 ' + item.target));
    card.appendChild(head);
    card.appendChild(el('p', 'reason', item.reason));
    if (item.labels && item.labels.length) {
      var pills = el('div', 'pills');
      item.labels.forEach(function (label) { pills.appendChild(el('span', 'tag', label)); });
      card.appendChild(pills);
    }
    var grid = el('div', 'cmd-grid');
    (item.commands || []).forEach(function (command) {
      var box = el('div', 'cmd');
      box.appendChild(el('div', 'cmd-tool', (command.label || '') + ' · ' + (command.tool || '')));
      box.appendChild(el('pre', null, command.command || ''));
      grid.appendChild(box);
    });
    card.appendChild(grid);

    var foot = el('div', 'mit-foot');
    foot.appendChild(el('span', 'mit-status ' + mitigationStatusClass(item.status),
      item.status_label || ''));
    var note = el('input');
    note.type = 'text';
    note.id = 'note-' + item.id;
    note.maxLength = (state.mitigations && state.mitigations.note_limit) || 200;
    note.placeholder = '결정 사유 (선택)';
    note.value = item.note || '';
    foot.appendChild(note);
    ['approve', 'dismiss'].forEach(function (decision) {
      var button = el('button', 'btn tiny' + (decision === 'approve' ? ' primary' : ''),
        decision === 'approve' ? '승인' : '거절');
      button.type = 'button';
      button.setAttribute('data-id', item.id);
      button.setAttribute('data-decision', decision);
      foot.appendChild(button);
    });
    if (item.decided_at) {
      foot.appendChild(el('span', 'hint', '결정 ' + fmtTime(item.decided_at)));
    }
    card.appendChild(foot);
    return card;
  }

  function renderMitigationAudit(entries) {
    var box = $('mitigation-audit');
    var count = $('mitigation-audit-count');
    entries = entries || [];
    if (count) { count.textContent = entries.length + '건'; }
    if (!box) { return; }
    box.textContent = '';
    if (!entries.length) {
      box.appendChild(canaryEmpty('아직 결정 기록이 없습니다',
        '카드에서 승인 또는 거절을 누르면 누가·언제·왜 결정했는지 여기에 남습니다.'));
      return;
    }
    var actionLabels = { approve: '승인', dismiss: '거절', reset: '초기화', build: '생성' };
    var rows = entries.slice().reverse().map(function (entry) {
      return [fmtTime(entry.at), actionLabels[entry.action] || entry.action || '',
        entry.id || '—', entry.target || '—', entry.note || '—'];
    });
    box.appendChild(makeTable(['시각', '결정', '권고 ID', '대상', '메모'], rows));
  }

  function renderMitigations(info) {
    info = info || {};
    renderMitigationCounter(info.summary || {});
    var count = $('mitigation-count');
    if (count) { count.textContent = (info.count || 0) + '건'; }
    var list = $('mitigation-cards');
    if (list) {
      list.textContent = '';
      var proposals = info.proposals || [];
      if (!proposals.length) {
        list.appendChild(canaryEmpty('차단 권고가 없습니다', info.note ||
          '로그·노출면·피싱 메일을 분석하면 여기에 수동 승인 대기 조치가 생성됩니다.'));
      } else {
        proposals.forEach(function (item) { list.appendChild(mitigationCard(item)); });
      }
    }
    var source = $('mitigation-source');
    if (source) {
      source.value = info.source
        ? info.source + (info.mode_label ? ' · ' + info.mode_label : '')
        : '아직 분석한 결과가 없습니다';
    }
    var script = $('mitigation-script');
    if (script) { script.value = info.script || ''; }
    renderMitigationAudit(info.audit || []);
  }

  function loadMitigations() {
    fetch('/api/mitigations', { headers: { 'Accept': 'application/json' } })
      .then(function (response) { return response.json(); })
      .then(function (data) {
        if (!data || !data.ok) { return; }
        state.mitigations = data;
        renderMitigations(data);
      })
      .catch(function () { /* 조용히 넘어간다 */ });
  }

  function decideMitigation(id, decision) {
    var noteBox = document.getElementById('note-' + id);
    setBusy(true);
    setStatus(decision === 'approve' ? '승인을 기록하는 중…' : '거절을 기록하는 중…');
    postJson('/api/mitigations/decide', {
      id: id, decision: decision, note: noteBox ? noteBox.value : ''
    }).then(function (data) {
      state.mitigations = data;
      renderMitigations(data);
      setBusy(false);
      setStatus((decision === 'approve' ? '승인' : '거절') +
        '을 감사 로그에 기록했습니다 — 서버 명령은 실행하지 않았습니다.');
    }).catch(function (error) {
      setBusy(false);
      setStatus('결정 기록 오류: ' + error.message, true);
    });
  }

  function resetMitigations() {
    setBusy(true);
    setStatus('결정 상태를 초기화하는 중…');
    postJson('/api/mitigations/reset', {}).then(function (data) {
      state.mitigations = data;
      renderMitigations(data);
      setBusy(false);
      setStatus('모든 결정을 대기중으로 되돌렸습니다 (감사 로그는 유지).');
    }).catch(function (error) {
      setBusy(false);
      setStatus('초기화 오류: ' + error.message, true);
    });
  }

  function loadAlertPreview() {
    var channel = $('alert-channel');
    var name = channel ? channel.value : 'slack';
    setBusy(true);
    setStatus('알림 본문을 만드는 중…');
    fetch('/api/alerts/preview?channel=' + encodeURIComponent(name),
      { headers: { 'Accept': 'application/json' } })
      .then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok || !data.ok) {
            throw new Error(data && data.error ? data.error : ('HTTP ' + response.status));
          }
          return data;
        });
      })
      .then(function (data) {
        var out = $('alert-payload');
        if (out) { out.value = data.payload || ''; }
        var result = $('alert-result');
        if (result) {
          result.textContent = (data.channel_label || name) + ' 형식 · ' +
            (data.payload || '').length + '자 — 외부로 전송하지 않았습니다.';
        }
        setBusy(false);
        setStatus((data.channel_label || name) + ' 알림 본문을 만들었습니다.');
      })
      .catch(function (error) {
        setBusy(false);
        setStatus('알림 미리보기 오류: ' + error.message, true);
      });
  }

  function copyBox(id, okText, emptyText) {
    var box = $(id);
    if (!box || !box.value) {
      setStatus(emptyText, true);
      return;
    }
    box.focus();
    box.select();
    var done = false;
    try { done = document.execCommand('copy'); } catch (e) { done = false; }
    if (done) { setStatus(okText); return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(box.value).then(function () {
        setStatus(okText);
      }, function () {
        setStatus('복사에 실패했습니다. 내용을 직접 선택해 복사하세요.', true);
      });
      return;
    }
    setStatus('복사에 실패했습니다. 내용을 직접 선택해 복사하세요.', true);
  }

  /* --------------------------------------------------------- 보안 룰 UI */
  function ruleSeverityClass(v) {
    return v === '위험' ? 'danger' : (v === '주의' ? 'caution' : 'info');
  }

  function renderRules(rulesState) {
    var box = $('rules-list');
    var count = $('rules-count');
    var info = rulesState || {};
    var list = info.rules || [];
    if (count) {
      count.textContent = (info.count || 0) + '개 · Sigma ' + (info.sigma || 0) +
        ' · YARA ' + (info.yara || 0);
    }
    if (!box) { return; }
    box.textContent = '';
    if (!list.length) {
      var empty = el('div', 'empty-ok');
      empty.appendChild(el('div', 'ok-title', '로드된 보안 룰이 없습니다'));
      empty.appendChild(el('div', 'ok-sub', '아래에서 Sigma·YARA 룰을 붙여넣어 추가하세요.'));
      box.appendChild(empty);
      return;
    }
    list.forEach(function (rule) {
      var sev = ruleSeverityClass(rule.severity);
      var card = el('article', 'rule-card ' + sev);
      var head = el('div', 'rule-head');
      head.appendChild(el('span', 'chip ' + sev, rule.severity));
      head.appendChild(el('span', 'rule-kind', rule.type));
      head.appendChild(el('span', 'rule-name', rule.name));
      head.appendChild(el('span', 'facts', (rule.level_label || '') + ' · ' + (rule.score || 0) + '점'));
      card.appendChild(head);
      card.appendChild(el('p', 'rule-desc', rule.description || '설명이 없습니다.'));
      var foot = el('div', 'rule-foot');
      foot.appendChild(el('span', 'code', rule.id));
      foot.appendChild(el('span', 'hint mono', rule.source || '—'));
      (rule.tags || []).slice(0, 4).forEach(function (tag) {
        foot.appendChild(el('span', 'tag', tag));
      });
      card.appendChild(foot);
      box.appendChild(card);
    });
  }

  function postJson(url, payload) {
    return fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify(payload || {})
    }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok || !data.ok) {
          throw new Error(data && data.error ? data.error : ('서버 오류 (HTTP ' + response.status + ')'));
        }
        return data;
      }, function () {
        throw new Error('서버 응답을 읽지 못했습니다 (HTTP ' + response.status + ')');
      });
    });
  }

  function readRuleFile(file) {
    if (!file) { return; }
    if (file.size > MAX_MB * 1024 * 1024) {
      setStatus('룰 파일이 너무 큽니다 (최대 ' + MAX_MB + 'MB).', true);
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      var area = $('rule-text');
      if (area) { area.value = String(reader.result || ''); }
      var source = $('rule-source');
      if (source && !source.value) { source.value = file.name; }
      var label = $('rule-file-name');
      if (label) { label.textContent = file.name; }
      var kind = $('rule-kind');
      var ext = (file.name.split('.').pop() || '').toLowerCase();
      if (kind) {
        if (ext === 'yar' || ext === 'yara') { kind.value = 'yara'; }
        else if (ext === 'yml' || ext === 'yaml') { kind.value = 'sigma'; }
      }
      setStatus(file.name + ' 파일을 읽었습니다. "룰 적용"을 누르면 검증 후 추가합니다.');
    };
    reader.onerror = function () { setStatus('룰 파일을 읽지 못했습니다.', true); };
    reader.readAsText(file, 'utf-8');
  }

  function applyRule() {    var area = $('rule-text');
    var text = area ? area.value : '';
    if (!text.trim()) {
      setStatus('추가할 룰 텍스트가 없습니다. Sigma 또는 YARA 룰을 붙여넣으세요.', true);
      return;
    }
    var kindBox = $('rule-kind');
    var sourceBox = $('rule-source');
    setBusy(true);
    setStatus('룰을 검사하는 중…');
    postJson('/api/rules', {
      text: text,
      source: sourceBox ? sourceBox.value : '',
      kind: kindBox ? kindBox.value : 'auto'
    }).then(function (data) {
      renderRules(data);
      if (data.payload) {
        results.log = data.payload;
        if (currentMode === 'log') { render(data.payload); }
      }
      if (area) { area.value = ''; }
      setBusy(false);
      setStatus('룰 ' + (data.added || []).length + '개를 추가했습니다 · 보안 룰 ' + data.count + '개');
    }).catch(function (error) {
      setBusy(false);
      setStatus('룰 오류: ' + error.message, true);
    });
  }

  function resetRules() {
    setBusy(true);
    setStatus('기본 룰로 되돌리는 중…');
    postJson('/api/rules/reset', {}).then(function (data) {
      renderRules(data);
      if (data.payload) {
        results.log = data.payload;
        if (currentMode === 'log') { render(data.payload); }
      }
      setBusy(false);
      setStatus('기본 제공 룰 ' + data.count + '개로 초기화했습니다.');
    }).catch(function (error) {
      setBusy(false);
      setStatus('룰 초기화 오류: ' + error.message, true);
    });
  }

  function render(payload) {
    if (!payload) { return; }
    current = payload;
    var mode = payload.mode || 'log';
    var cls = verdictClass(payload.verdict);
    var badge = $('verdict-badge');
    if (badge) { badge.textContent = payload.verdict; badge.className = 'badge ' + cls; }
    var score = $('score');
    if (score) { score.textContent = payload.score; }

    var arc = $('ring-arc');
    if (arc) {
      var len = RING * Math.min(100, Math.max(0, payload.score || 0)) / 100;
      arc.setAttribute('class', 'arc ' + cls);
      arc.style.strokeDasharray = len.toFixed(2) + ' ' + (RING - len).toFixed(2);
    }

    var summary = $('summary');
    if (summary) { summary.textContent = payload.summary || ''; }
    var sourceLabel = $('source-label');
    if (sourceLabel) { sourceLabel.textContent = payload.source_label || payload.source || ''; }
    var sourcePath = $(SOURCE_INPUT[mode] || 'source-path');
    if (sourcePath) { sourcePath.value = payload.source || ''; }
    var generated = $('generated');
    if (generated) {
      generated.textContent = (MODE_NAME[mode] || '분석') + ' · 생성 ' + fmtTime(payload.generated_at);
    }

    var period = $('period');
    if (period) {
      period.textContent = payload.period_label || (payload.period && payload.period.first
        ? '분석 구간 ' + fmtTime(payload.period.first) + ' ~ ' + fmtTime(payload.period.last)
        : '시각 정보가 있는 이벤트가 없습니다.');
    }

    renderActions(payload.actions);
    renderAlerts(payload.alerts, mode);
    renderCanaryTrigger(payload);
    renderTimeline(payload.timeline);
    renderStats(payload.stats, payload.top_ip, payload.stat_defs);
    renderUnparsed(payload.unparsed_samples, payload.stats);
    renderDetails(payload);

    var select = $(MODE_SAMPLE[mode] || 'sample');
    if (select) { select.value = payload.sample || ''; }

    var rulesSection = $('rules-section');
    if (rulesSection) { rulesSection.hidden = mode !== 'log'; }

    document.title = 'HawkEye ' + (MODE_NAME[mode] || '') +
      ' — ' + payload.verdict + ' (' + payload.score + '/100)';
  }

  /* ------------------------------------------------------- 모드 전환 */
  var ANALYSIS_SECTIONS = ['hero-section', 'alerts-section', 'stats-section'];
  var CANARY_SECTIONS = ['canary-tokens-section', 'canary-events-section'];
  var MITIGATION_SECTIONS = ['mitigation-section', 'mitigation-audit-section'];
  var PANELS = {
    log: 'panel-log', exposure: 'panel-exposure', phishing: 'panel-phishing',
    canary: 'panel-canary', mitigate: 'panel-mitigate'
  };

  function showSections(ids, hidden) {
    ids.forEach(function (id) {
      var node = $(id);
      if (node) { node.hidden = hidden; }
    });
  }

  function setMode(mode) {
    if (!PANELS[mode]) { return; }
    currentMode = mode;
    Object.keys(PANELS).forEach(function (key) {
      var panel = $(PANELS[key]);
      if (panel) { panel.hidden = key !== mode; }
    });
    var tabs = document.querySelectorAll('.tab');
    for (var index = 0; index < tabs.length; index++) {
      var isActive = tabs[index].getAttribute('data-mode') === mode;
      tabs[index].className = 'tab' + (isActive ? ' active' : '');
      tabs[index].setAttribute('aria-selected', isActive ? 'true' : 'false');
    }
    if (mode === 'canary') {
      showSections(ANALYSIS_SECTIONS, true);
      showSections(MITIGATION_SECTIONS, true);
      ['rules-section', 'timeline-section', 'details-section', 'unparsed-box'].forEach(
        function (id) { var node = $(id); if (node) { node.hidden = true; } }
      );
      showSections(CANARY_SECTIONS, false);
      renderCanary(state.canary || {});
      document.title = 'HawkEye 허니팟 · 카나리 — 미끼 감시 (5단계)';
      setStatus('허니팟 · 카나리 탭입니다. 미끼를 발급하면 로그 분석 탭에서 자동 감시됩니다.');
      return;
    }
    if (mode === 'mitigate') {
      showSections(ANALYSIS_SECTIONS, true);
      showSections(CANARY_SECTIONS, true);
      showSections(MITIGATION_SECTIONS, false);
      ['rules-section', 'timeline-section', 'details-section', 'unparsed-box'].forEach(
        function (id) { var node = $(id); if (node) { node.hidden = true; } }
      );
      renderMitigations(state.mitigations || {});
      loadMitigations();
      loadAlertPreview();
      document.title = 'HawkEye 차단 권고 · 알림 — 수동 승인 (6단계)';
      setStatus('차단 권고 탭입니다. 승인해도 서버 명령은 실행되지 않습니다.');
      return;
    }
    showSections(ANALYSIS_SECTIONS, false);
    showSections(CANARY_SECTIONS, true);
    showSections(MITIGATION_SECTIONS, true);
    var rulesSection = $('rules-section');
    if (rulesSection) { rulesSection.hidden = mode !== 'log'; }
    if (results[mode]) {
      render(results[mode]);
      return;
    }
    if (mode === 'log') { return; }
    var sampleSelect = $(MODE_SAMPLE[mode]);
    var sample = sampleSelect ? sampleSelect.value : '';
    if (sample) {
      var label = sampleSelect.selectedIndex >= 0
        ? sampleSelect.options[sampleSelect.selectedIndex].text
        : sample;
      analyze({ sample: sample }, label + ' 점검 중…', mode);
      return;
    }
    setStatus(MODE_NAME[mode] + ' 탭입니다. 샘플을 고르거나 내용을 붙여넣으세요.');
  }

  /* ------------------------------------------------------------ 서버 호출 */
  function analyze(payload, busyText, mode) {
    var target = mode || currentMode;
    var url = MODE_URL[target] || '/api/analyze';
    setBusy(true);
    setStatus(busyText || (MODE_NAME[target] + ' 중…'));
    return fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok || !data.ok) {
          throw new Error(data && data.error ? data.error : ('서버 오류 (HTTP ' + response.status + ')'));
        }
        return data;
      }, function () {
        throw new Error('서버 응답을 읽지 못했습니다 (HTTP ' + response.status + ')');
      });
    }).then(function (data) {
      results[target] = data;
      if (currentMode === target) { render(data); }
      setBusy(false);
      setStatus((MODE_NAME[target] || '분석') + ' 완료 · ' + data.verdict + ' ' + data.score + '/100');
    }).catch(function (error) {
      setBusy(false);
      setStatus('오류: ' + error.message, true);
    });
  }

  /* --------------------------------------------------------------- 감시 */
  function renderWatch() {
    var box = $('watch-box');
    if (!box) { return; }
    var info = state.watch || {};
    box.textContent = '';
    if (!info.path) {
      box.appendChild(el('span', 'muted', '감시 꺼짐'));
      box.appendChild(el('div', 'hint', '실시간 감시: python3 main.py --serve --watch <경로>'));
      return;
    }
    var live = el('span', 'live');
    live.appendChild(el('span', 'dot'));
    live.appendChild(el('span', null, watchPaused ? '감시 일시정지' : '감시 중'));
    box.appendChild(live);
    box.appendChild(el('div', 'hint mono', info.path));
    var button = el('button', 'btn tiny', watchPaused ? '다시 감시' : '일시정지');
    button.type = 'button';
    button.addEventListener('click', function () {
      watchPaused = !watchPaused;
      renderWatch();
      setStatus(watchPaused ? '감시를 일시정지했습니다.' : '감시를 다시 시작했습니다.');
    });
    box.appendChild(button);
  }

  function pollWatch() {
    if (!state.watch || !state.watch.path || watchPaused || currentMode !== 'log') { return; }
    fetch('/api/watch', { headers: { 'Accept': 'application/json' } })
      .then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok || !data.ok) {
            throw new Error(data && data.error ? data.error : ('HTTP ' + response.status));
          }
          return data;
        });
      })
      .then(function (data) {
        if (watchBaseline === null) {
          watchBaseline = data.mtime;
          if (!current || current.source !== data.payload.source) {
            render(data.payload);
            setStatus('감시 중인 파일을 표시합니다.');
          }
          return;
        }
        if (data.mtime !== watchBaseline) {
          watchBaseline = data.mtime;
          render(data.payload);
          setStatus('감시 중 · 새 내용을 반영했습니다 (' + fmtTime(data.generated_at) + ')');
        }
      })
      .catch(function (error) {
        setStatus('감시 오류: ' + error.message, true);
      });
  }

  /* --------------------------------------------------------------- 입력 */
  function readFile(file) {
    if (!file) { return; }
    if (file.size > MAX_MB * 1024 * 1024) {
      setStatus('파일이 너무 큽니다 (최대 ' + MAX_MB + 'MB).', true);
      return;
    }
    var label = $('file-name');
    if (label) {
      label.textContent = file.name + ' · ' + Math.max(1, Math.round(file.size / 1024)) + 'KB';
    }
    var reader = new FileReader();
    reader.onload = function () {
      var text = String(reader.result || '');
      var area = $('logtext');
      if (area) { area.value = text; }
      analyze({ text: text, source: file.name }, file.name + ' 분석 중…', 'log');
    };
    reader.onerror = function () { setStatus('파일을 읽지 못했습니다.', true); };
    reader.readAsText(file, 'utf-8');
  }

  function analyzePasted(mode) {
    var target = mode || 'log';
    var area = $(MODE_AREA[target] || 'logtext');
    var text = area ? area.value : '';
    if (!text.trim()) {
      setStatus(EMPTY_MSG[target] || EMPTY_MSG.log, true);
      return;
    }
    analyze({ text: text }, (MODE_NAME[target] || '분석') + ' 중…', target);
  }

  function readModeFile(file, mode) {
    if (!file) { return; }
    if (file.size > MAX_MB * 1024 * 1024) {
      setStatus('파일이 너무 큽니다 (최대 ' + MAX_MB + 'MB).', true);
      return;
    }
    var nameId = mode === 'exposure' ? 'exposure-file-name' : 'phishing-file-name';
    var label = $(nameId);
    if (label) {
      label.textContent = file.name + ' · ' + Math.max(1, Math.round(file.size / 1024)) + 'KB';
    }
    var reader = new FileReader();
    reader.onload = function () {
      var text = String(reader.result || '');
      var area = $(MODE_AREA[mode]);
      if (area) { area.value = text; }
      analyze({ text: text, source: file.name }, file.name + ' 분석 중…', mode);
    };
    reader.onerror = function () { setStatus('파일을 읽지 못했습니다.', true); };
    reader.readAsText(file, 'utf-8');
  }

  function wire() {
    var select = $('sample');
    if (select) {
      select.addEventListener('change', function () {
        if (!select.value) { return; }
        analyze({ sample: select.value }, select.value + ' 분석 중…', 'log');
      });
    }

    var fileInput = $('file');
    if (fileInput) {
      fileInput.addEventListener('change', function () {
        readFile(fileInput.files && fileInput.files[0]);
        fileInput.value = '';
      });
    }

    var button = $('analyze-text');
    if (button) { button.addEventListener('click', function () { analyzePasted('log'); }); }

    var applyButton = $('apply-rule');
    if (applyButton) { applyButton.addEventListener('click', applyRule); }

    var ruleFile = $('rule-file');
    if (ruleFile) {
      ruleFile.addEventListener('change', function () {
        readRuleFile(ruleFile.files && ruleFile.files[0]);
        ruleFile.value = '';
      });
    }

    var resetButton = $('reset-rules');
    if (resetButton) { resetButton.addEventListener('click', resetRules); }

    var canaryButton = $('canary-generate');
    if (canaryButton) { canaryButton.addEventListener('click', issueCanary); }

    var canaryReset = $('canary-reset');
    if (canaryReset) { canaryReset.addEventListener('click', resetCanary); }

    var canaryCopy = $('canary-copy');
    if (canaryCopy) { canaryCopy.addEventListener('click', copyCanary); }

    var mitigationReset = $('mitigation-reset');
    if (mitigationReset) { mitigationReset.addEventListener('click', resetMitigations); }

    var scriptCopy = $('mitigation-script-copy');
    if (scriptCopy) {
      scriptCopy.addEventListener('click', function () {
        copyBox('mitigation-script', '실행 스크립트를 클립보드에 복사했습니다.',
          '복사할 스크립트가 없습니다. 먼저 조치를 승인하세요.');
      });
    }

    var alertPreview = $('alert-preview');
    if (alertPreview) { alertPreview.addEventListener('click', loadAlertPreview); }

    var alertCopy = $('alert-copy');
    if (alertCopy) {
      alertCopy.addEventListener('click', function () {
        copyBox('alert-payload', '알림 본문을 클립보드에 복사했습니다.',
          '복사할 알림 본문이 없습니다. 먼저 미리보기를 생성하세요.');
      });
    }

    var alertChannel = $('alert-channel');
    if (alertChannel) { alertChannel.addEventListener('change', loadAlertPreview); }

    var mitigationCards = $('mitigation-cards');
    if (mitigationCards) {
      mitigationCards.addEventListener('click', function (event) {
        var target = event.target;
        while (target && target !== mitigationCards && !target.getAttribute) {
          target = target.parentNode;
        }
        if (!target || !target.getAttribute) { return; }
        var id = target.getAttribute('data-id');
        var decision = target.getAttribute('data-decision');
        if (id && decision) { decideMitigation(id, decision); }
      });
    }

    var area = $('logtext');
    if (area) {
      area.addEventListener('keydown', function (event) {
        if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
          event.preventDefault();
          analyzePasted('log');
        }
      });
      ['dragenter', 'dragover'].forEach(function (name) {
        area.addEventListener(name, function (event) { event.preventDefault(); });
      });
      area.addEventListener('drop', function (event) {
        event.preventDefault();
        var files = event.dataTransfer && event.dataTransfer.files;
        if (files && files.length) { readFile(files[0]); }
      });
    }

    var zone = $('dropzone');
    if (zone) {
      ['dragenter', 'dragover'].forEach(function (name) {
        zone.addEventListener(name, function (event) {
          event.preventDefault();
          zone.classList.add('over');
        });
      });
      ['dragleave', 'dragend'].forEach(function (name) {
        zone.addEventListener(name, function () { zone.classList.remove('over'); });
      });
      zone.addEventListener('drop', function (event) {
        event.preventDefault();
        zone.classList.remove('over');
        var files = event.dataTransfer && event.dataTransfer.files;
        if (files && files.length) { readFile(files[0]); }
      });
    }

    var clock = $('clock');
    if (clock) {
      var tick = function () {
        var now = new Date();
        clock.textContent = now.getFullYear() + '-' + pad(now.getMonth() + 1) + '-' +
          pad(now.getDate()) + ' ' + pad(now.getHours()) + ':' +
          pad(now.getMinutes()) + ':' + pad(now.getSeconds());
      };
      tick();
      setInterval(tick, 1000);
    }

    /* 4단계: 탭과 노출면 점검·피싱 메일 입력 */
    var tabs = document.querySelectorAll('.tab');
    for (var index = 0; index < tabs.length; index++) {
      tabs[index].addEventListener('click', function () {
        setMode(this.getAttribute('data-mode'));
      });
    }

    var modeInputs = [
      {
        mode: 'exposure', sample: 'exposure-sample', button: 'analyze-exposure',
        file: 'exposure-file', zone: 'exposure-dropzone', area: 'exposure-text'
      },
      {
        mode: 'phishing', sample: 'phishing-sample', button: 'analyze-phishing',
        file: 'phishing-file', zone: 'phishing-dropzone', area: 'phishing-text'
      },
    ];
    modeInputs.forEach(function (config) {
      var sample = $(config.sample);
      if (sample) {
        sample.addEventListener('change', function () {
          if (!sample.value) { return; }
          var label = sample.selectedIndex >= 0
            ? sample.options[sample.selectedIndex].text
            : sample.value;
          analyze({ sample: sample.value }, label + ' 분석 중…', config.mode);
        });
      }
      var pasteButton = $(config.button);
      if (pasteButton) {
        pasteButton.addEventListener('click', function () { analyzePasted(config.mode); });
      }
      var fileInput = $(config.file);
      if (fileInput) {
        fileInput.addEventListener('change', function () {
          readModeFile(fileInput.files && fileInput.files[0], config.mode);
          fileInput.value = '';
        });
      }
      var textArea = $(config.area);
      if (textArea) {
        textArea.addEventListener('keydown', function (event) {
          if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
            event.preventDefault();
            analyzePasted(config.mode);
          }
        });
        ['dragenter', 'dragover'].forEach(function (name) {
          textArea.addEventListener(name, function (event) { event.preventDefault(); });
        });
        textArea.addEventListener('drop', function (event) {
          event.preventDefault();
          var files = event.dataTransfer && event.dataTransfer.files;
          if (files && files.length) { readModeFile(files[0], config.mode); }
        });
      }
      var zone = $(config.zone);
      if (zone) {
        ['dragenter', 'dragover'].forEach(function (name) {
          zone.addEventListener(name, function (event) {
            event.preventDefault();
            zone.classList.add('over');
          });
        });
        ['dragleave', 'dragend'].forEach(function (name) {
          zone.addEventListener(name, function () { zone.classList.remove('over'); });
        });
        zone.addEventListener('drop', function (event) {
          event.preventDefault();
          zone.classList.remove('over');
          var files = event.dataTransfer && event.dataTransfer.files;
          if (files && files.length) { readModeFile(files[0], config.mode); }
        });
      }
    });
  }

  /* ---------------------------------------------------------------- 시작 */
  if (boot.initial) {
    render(boot.initial);
  } else if (!state.samples || !state.samples.length) {
    setStatus('샘플 로그를 찾지 못했습니다. 로그를 붙여넣어 분석하세요.');
  }
  wire();
  renderWatch();
  renderRules(state.rules || {});
  renderCanary(state.canary || {});
  renderMitigations(state.mitigations || {});
  if (state.canary && state.canary.honeypot && state.canary.honeypot.enabled) {
    setInterval(function () {
      if (!document.hidden && currentMode === 'canary') { pollCanary(); }
    }, 3000);
  }
  if (state.watch && state.watch.path) {
    pollWatch();
    setInterval(function () { if (!document.hidden) { pollWatch(); } }, 3000);
  }
}());
"""

_PAGE = r"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%%TITLE%%</title>
<style>%%CSS%%</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div>
      <h1 class="brand">🛡️ Hawk<span>Eye</span> <em>대시보드</em></h1>
      <p class="sub">ARTEX 대응 방어 플랫폼 · 로그·노출면·피싱 메일 <b>읽기 전용</b> 분석 · <b>로컬 127.0.0.1 전용</b></p>
    </div>
    <div class="pills">
      <span class="pill">방어 전용</span>
      <span class="pill">외부 전송 없음</span>
      <span class="pill mono" id="clock">%%CLOCK%%</span>
    </div>
  </header>

  <div id="busybar" class="busybar" hidden></div>

  <nav class="tabs" role="tablist" aria-label="분석 모드">
    <button type="button" class="tab active" data-mode="log" role="tab" aria-selected="true">
      로그 분석 <span class="tab-sub">1~3단계</span>
    </button>
    <button type="button" class="tab" data-mode="exposure" role="tab" aria-selected="false">
      노출면 점검 <span class="tab-sub">4단계</span>
    </button>
    <button type="button" class="tab" data-mode="phishing" role="tab" aria-selected="false">
      피싱 메일 분석 <span class="tab-sub">4단계</span>
    </button>
    <button type="button" class="tab" data-mode="canary" role="tab" aria-selected="false">
      허니팟 · 카나리 <span class="tab-sub">5단계</span>
    </button>
    <button type="button" class="tab" data-mode="mitigate" role="tab" aria-selected="false">
      차단 권고 · 알림 <span class="tab-sub">6단계</span>
    </button>
  </nav>

  <section id="panel-log" class="panel controls mode-panel" aria-label="로그 선택과 입력">
    <div class="row">
      <div class="field">
        <label for="sample">샘플 로그</label>
        <select id="sample">%%SAMPLE_OPTIONS%%</select>
      </div>
      <div class="field">
        <label for="source-path">현재 분석 대상 <span class="tag-inline">읽기 전용</span></label>
        <input id="source-path" type="text" readonly value="%%SOURCE_PATH%%" spellcheck="false">
      </div>
      <div class="field">
        <label>실시간 감시</label>
        <div id="watch-box" class="watch">%%WATCH%%</div>
      </div>
    </div>
    <div class="paste">
      <div class="paste-head">
        <label for="logtext">로그 붙여넣기 / 파일 끌어다 놓기</label>
        <span class="hint">JSONL · sshd · nginx · ISO 텍스트 · 붙여넣은 내용은 이 컴퓨터 메모리에서만 분석됩니다.</span>
      </div>
      <textarea id="logtext" spellcheck="false" placeholder="로그를 한 줄씩 붙여넣으세요.&#10;Dec 14 10:20:31 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 44322 ssh2&#10;198.51.100.23 - - [14/Dec/2026:03:14:02 +0900] &quot;GET /.env HTTP/1.1&quot; 404 162 &quot;-&quot; &quot;curl/8.4.0&quot;"></textarea>
      <div class="paste-actions">
        <label class="dropzone" id="dropzone" for="file">
          <input type="file" id="file" accept=".log,.txt,.json,.jsonl,.csv,text/plain" hidden>
          <span class="dropzone-icon">⬆</span>
          <span id="file-name">로그 파일 선택 또는 끌어다 놓기 (최대 %%LIMIT_MB%%MB)</span>
        </label>
        <button type="button" id="analyze-text" class="btn primary">붙여넣은 로그 분석<kbd>Ctrl</kbd>+<kbd>Enter</kbd></button>
      </div>
    </div>
  </section>

  <section id="panel-exposure" class="panel controls mode-panel" aria-label="노출면 점검 입력" hidden>
    <div class="row">
      <div class="field">
        <label for="exposure-sample">샘플 (포트 덤프 · 설정 파일)</label>
        <select id="exposure-sample">%%EXPOSURE_SAMPLE_OPTIONS%%</select>
      </div>
      <div class="field">
        <label for="exposure-source-path">현재 점검 대상 <span class="tag-inline">읽기 전용</span></label>
        <input id="exposure-source-path" type="text" readonly value="" spellcheck="false">
      </div>
      <div class="field">
        <label>점검 방식</label>
        <div class="watch">
          <span class="muted">파일 내용만 읽습니다 — 실제 스캔·접속 없음</span>
          <div class="hint">ss · netstat · lsof 포트 덤프 / .env · nginx.conf · docker-compose.yml</div>
        </div>
      </div>
    </div>
    <div class="paste">
      <div class="paste-head">
        <label for="exposure-text">포트 덤프 / 설정 파일 붙여넣기</label>
        <span class="hint">시크릿 값은 리포트에서 앞뒤 일부만 남기고 *** 로 가립니다.</span>
      </div>
      <textarea id="exposure-text" spellcheck="false" placeholder="State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process&#10;LISTEN 0      128          0.0.0.0:6379       0.0.0.0:*     users:((&quot;redis-server&quot;,pid=1188,fd=6))&#10;&#10;DEBUG=True&#10;AWS_SECRET_ACCESS_KEY=..."></textarea>
      <div class="paste-actions">
        <label class="dropzone" id="exposure-dropzone" for="exposure-file">
          <input type="file" id="exposure-file" accept=".env,.conf,.cfg,.config,.ini,.yml,.yaml,.txt,text/plain" hidden>
          <span class="dropzone-icon">⬆</span>
          <span id="exposure-file-name">설정·포트 덤프 파일 선택 또는 끌어다 놓기 (최대 %%LIMIT_MB%%MB)</span>
        </label>
        <button type="button" id="analyze-exposure" class="btn primary">노출면 점검 실행<kbd>Ctrl</kbd>+<kbd>Enter</kbd></button>
      </div>
    </div>
  </section>

  <section id="panel-phishing" class="panel controls mode-panel" aria-label="피싱 메일 분석 입력" hidden>
    <div class="row">
      <div class="field">
        <label for="phishing-sample">샘플 메일 (.eml)</label>
        <select id="phishing-sample">%%PHISHING_SAMPLE_OPTIONS%%</select>
      </div>
      <div class="field">
        <label for="phishing-source-path">현재 분석 대상 <span class="tag-inline">읽기 전용</span></label>
        <input id="phishing-source-path" type="text" readonly value="" spellcheck="false">
      </div>
      <div class="field">
        <label>분석 방식</label>
        <div class="watch">
          <span class="muted">메일 원문만 해석합니다 — 링크를 열지 않음</span>
          <div class="hint">From·Reply-To·Return-Path · 인증 헤더 · 본문 링크 · 첨부 · 문구</div>
        </div>
      </div>
    </div>
    <div class="paste">
      <div class="paste-head">
        <label for="phishing-text">메일 원문 붙여넣기</label>
        <span class="hint">.eml 파일을 올리거나, 헤더부터 본문까지 원문을 그대로 붙여넣으세요.</span>
      </div>
      <textarea id="phishing-text" spellcheck="false" placeholder="From: 네이버 고객센터 &lt;security@naverr.com&gt;&#10;Reply-To: support@paypa1-secure.com&#10;Subject: [긴급] 계정이 정지될 예정입니다&#10;Authentication-Results: mx.example.com; spf=fail dkim=fail dmarc=fail&#10;&#10;본문…"></textarea>
      <div class="paste-actions">
        <label class="dropzone" id="phishing-dropzone" for="phishing-file">
          <input type="file" id="phishing-file" accept=".eml,.msg,.mbox,.txt,message/rfc822,text/plain" hidden>
          <span class="dropzone-icon">⬆</span>
          <span id="phishing-file-name">메일 파일(.eml) 선택 또는 끌어다 놓기 (최대 %%LIMIT_MB%%MB)</span>
        </label>
        <button type="button" id="analyze-phishing" class="btn primary">피싱 메일 분석<kbd>Ctrl</kbd>+<kbd>Enter</kbd></button>
      </div>
    </div>
  </section>

  <section id="panel-canary" class="panel controls mode-panel" aria-label="허니팟 · 카나리 (5단계)" hidden>
    <div class="row">
      <div class="field">
        <label for="canary-kind">미끼 유형</label>
        <select id="canary-kind">%%CANARY_KIND_OPTIONS%%</select>
      </div>
      <div class="field">
        <label for="canary-label">라벨 <span class="tag-inline">선택</span></label>
        <input id="canary-label" type="text" placeholder="예: 운영 .env 미끼" spellcheck="false">
      </div>
      <div class="field">
        <label>허니팟 트랩</label>
        <div id="canary-trap-status" class="watch">%%CANARY_STATUS%%</div>
      </div>
    </div>
    <div class="paste">
      <div class="paste-head">
        <label for="canary-output">발급된 미끼 내용 (복사해서 서버에 두기)</label>
        <span class="hint">값은 모두 <code>HAWKEYE_CANARY_</code> 표식으로 시작하는 더미입니다 — 실제 키가 아닙니다.</span>
      </div>
      <textarea id="canary-output" spellcheck="false" readonly placeholder="유형을 고르고 “카나리 토큰 발급”을 누르면 여기에 미끼 파일 내용이 나옵니다."></textarea>
      <div class="paste-actions">
        <span class="hint" id="canary-result">발급한 토큰은 로그 분석 탭의 자동 감시 대상이 됩니다.</span>
        <span class="canary-buttons">
          <button type="button" id="canary-copy" class="btn tiny">미끼 내용 복사</button>
          <button type="button" id="canary-generate" class="btn primary">카나리 토큰 발급</button>
          <button type="button" id="canary-reset" class="btn">초기화</button>
        </span>
      </div>
    </div>
    <div class="paste">
      <div class="paste-head">
        <label>미끼 경로 (허니팟)</label>
        <span class="hint">이 경로들은 실제 서비스에 존재하지 않습니다. 요청되면 침해 신호입니다.</span>
      </div>
      <div class="pills">%%CANARY_PATHS%%</div>
    </div>
  </section>

  <section id="panel-mitigate" class="panel controls mode-panel" aria-label="차단 권고 · 알림 (6단계)" hidden>
    <div class="mit-banner">
      <b>수동 승인 원칙:</b> 승인 버튼을 눌러도 서버 명령을 자동 실행하지 않으며,
      승인된 조치 목록과 실행용 명령어만 확정합니다.
    </div>
    <div class="row">
      <div class="field">
        <label for="mitigation-source">권고 기준 분석 <span class="tag-inline">읽기 전용</span></label>
        <input id="mitigation-source" type="text" readonly value="%%MITIGATION_SOURCE%%" spellcheck="false">
      </div>
      <div class="field">
        <label>결정 현황</label>
        <div id="mitigation-counter" class="counter">%%MITIGATION_COUNTER%%</div>
      </div>
      <div class="field">
        <label for="alert-channel">알림 채널</label>
        <select id="alert-channel">%%MITIGATION_CHANNEL_OPTIONS%%</select>
      </div>
    </div>
    <div class="paste">
      <div class="paste-head">
        <label for="alert-payload">알림 페이로드 미리보기 (복사해 직접 전송)</label>
        <span class="hint">Slack Block Kit · Discord Embed · 이메일 텍스트 — HawkEye는 어떤 채널로도 전송하지 않습니다.</span>
      </div>
      <textarea id="alert-payload" spellcheck="false" readonly placeholder="채널을 고르고 《미리보기 생성》을 누르면 여기에 알림 본문이 나옵니다."></textarea>
      <div class="paste-actions">
        <span class="hint" id="alert-result">승인·거절 상태가 알림 본문에 그대로 반영됩니다.</span>
        <span class="canary-buttons">
          <button type="button" id="alert-preview" class="btn">미리보기 생성</button>
          <button type="button" id="alert-copy" class="btn tiny">알림 복사</button>
        </span>
      </div>
    </div>
    <div class="paste">
      <div class="paste-head">
        <label for="mitigation-script">승인된 조치 실행 스크립트</label>
        <span class="hint">승인된 항목만 모은 읽기용 셸 스크립트입니다. HawkEye는 파일로 저장하거나 실행하지 않습니다.</span>
      </div>
      <textarea id="mitigation-script" spellcheck="false" readonly placeholder="승인한 조치가 생기면 여기에 실행용 스크립트가 나옵니다.">%%MITIGATION_SCRIPT%%</textarea>
      <div class="paste-actions">
        <span class="hint" id="mitigation-result">승인·거절은 아래 카드에서 누르면 바로 감사 로그에 남습니다.</span>
        <span class="canary-buttons">
          <button type="button" id="mitigation-script-copy" class="btn tiny">스크립트 복사</button>
          <button type="button" id="mitigation-reset" class="btn">상태 초기화</button>
        </span>
      </div>
    </div>
  </section>

  <section class="hero" id="hero-section" aria-live="polite">
    <div class="ring">
      <svg viewBox="0 0 120 120" role="img" aria-label="위험도 게이지">
        <circle class="ring-track" cx="60" cy="60" r="52"></circle>
        <circle id="ring-arc" class="arc %%VCLASS%%" cx="60" cy="60" r="52"
                style="stroke-dasharray:%%ARC_DASH%%"></circle>
      </svg>
      <div class="ring-center"><b id="score">%%SCORE%%</b><span>/100</span></div>
    </div>
    <div class="hero-body">
      <div class="verdict-line">
        <span id="verdict-badge" class="badge %%VCLASS%%">%%VERDICT%%</span>
        <div class="hero-meta">
          <span id="source-label" class="source-label">%%SOURCE_LABEL%%</span>
          <span id="generated" class="stamp">%%GENERATED%%</span>
        </div>
      </div>
      <p id="summary" class="summary">%%SUMMARY%%</p>
      <p id="period" class="period">%%PERIOD%%</p>
      <ul id="actions" class="actions">%%ACTIONS%%</ul>
    </div>
  </section>

  <section class="block" id="alerts-section">
    <h2>탐지 근거 <span class="count" id="alert-count">%%ALERT_COUNT%%</span></h2>
    <div id="canary-trigger" class="canary-alert"%%CANARY_TRIGGER_HIDDEN%%>%%CANARY_TRIGGER%%</div>
    <div id="alerts">%%ALERTS%%</div>
  </section>

  <section class="block" id="details-section" hidden>
    <h2 id="details-title">상세 정보 <span class="count" id="details-count">—</span></h2>
    <div class="panel rules-panel" id="details"></div>
  </section>

  <section id="timeline-section" class="block"%%TIMELINE_HIDDEN%%>
    <h2>시간대별 이벤트</h2>
    <div class="panel chart">
      <div id="bars" class="bars">%%BARS%%</div>
      <div class="axis">
        <span id="axis-start">%%AXIS_START%%</span>
        <span id="axis-step" class="mid">%%AXIS_STEP%%</span>
        <span id="axis-end">%%AXIS_END%%</span>
      </div>
      <div class="legend"><span class="dot hot"></span> 경보 발생 구간 <span class="dot"></span> 일반 이벤트</div>
    </div>
  </section>

  <section class="block" id="stats-section">
    <h2>분석 통계</h2>
    <div id="stats" class="grid">%%STATS%%</div>
  </section>

  <section class="block" id="canary-tokens-section" hidden>
    <h2>발급한 카나리 토큰 <span class="count" id="canary-count">%%CANARY_COUNT%%</span></h2>
    <div id="canary-tokens" class="rules-list">%%CANARY_TOKENS%%</div>
  </section>

  <section class="block" id="canary-events-section" hidden>
    <h2>허니팟 트랩 포착 내역 <span class="count" id="canary-event-count">%%CANARY_EVENT_COUNT%%</span></h2>
    <div class="panel rules-panel">
      <div class="rules-head-row">
        <span class="muted">로컬 127.0.0.1 대시보드의 <code>/trap/*</code> 미끼 경로에 들어온 요청입니다. 실제 데이터는 돌려주지 않습니다.</span>
      </div>
      <div id="canary-events">%%CANARY_EVENTS%%</div>
    </div>
  </section>

  <section class="block" id="mitigation-section" hidden>
    <h2>차단 권고 <span class="count" id="mitigation-count">%%MITIGATION_COUNT%%</span></h2>
    <div id="mitigation-cards">%%MITIGATION_CARDS%%</div>
  </section>

  <section class="block" id="mitigation-audit-section" hidden>
    <h2>승인 감사 로그 <span class="count" id="mitigation-audit-count">%%MITIGATION_AUDIT_COUNT%%</span></h2>
    <div class="panel rules-panel">
      <div class="rules-head-row">
        <span class="muted">승인·거절은 이 서버 메모리에만 기록됩니다. HawkEye는 승인된 명령을 대신 실행하지 않습니다.</span>
      </div>
      <div id="mitigation-audit">%%MITIGATION_AUDIT%%</div>
    </div>
  </section>

  <section class="block" id="rules-section">
    <h2>보안 룰 (Sigma / YARA) <span class="count" id="rules-count">%%RULES_COUNT%%</span></h2>
    <div class="panel rules-panel">
      <div class="rules-head-row">
        <span class="muted" id="rules-note">%%RULES_NOTE%%</span>
      </div>
      <div id="rules-list" class="rules-list">%%RULES_LIST%%</div>
      <details class="rule-add">
        <summary>사용자 정의 룰 추가 (Sigma · YARA 붙여넣기)</summary>
        <div class="rule-form">
          <div class="rule-form-row">
            <select id="rule-kind" aria-label="룰 유형">
              <option value="auto">자동 판별</option>
              <option value="sigma">Sigma (.yml)</option>
              <option value="yara">YARA (.yar)</option>
            </select>
            <input id="rule-source" type="text" placeholder="출처 이름 (예: my-rule.yml)" spellcheck="false">
            <label class="dropzone small" for="rule-file">
              <input type="file" id="rule-file" accept=".yml,.yaml,.yar,.yara,text/plain" hidden>
              <span class="dropzone-icon">⬆</span>
              <span id="rule-file-name">룰 파일 선택</span>
            </label>
            <button type="button" id="apply-rule" class="btn primary">룰 적용</button>
            <button type="button" id="reset-rules" class="btn">기본 룰로 초기화</button>
          </div>
          <textarea id="rule-text" spellcheck="false" placeholder="title: 내 탐지 룰&#10;level: high&#10;detection:&#10;  selection:&#10;    path|contains: '/admin'&#10;  condition: selection"></textarea>
          <div class="hint">룰은 이 서버의 메모리에만 추가되고 디스크에 저장되지 않습니다 (최대 %%RULES_LIMIT_KB%%KB).
            적용하면 지금 화면의 로그를 같은 기준으로 바로 다시 분석합니다.</div>
        </div>
      </details>
    </div>
  </section>

  <div id="unparsed-box" class="note"%%UNPARSED_HIDDEN%%>%%UNPARSED%%</div>

  <footer>
    <div class="pills">
      <span class="pill">방어 전용</span><span class="pill">읽기 전용</span>
      <span class="pill">로컬 분석</span><span class="pill">외부 전송 없음</span>
    </div>
    <p>HawkEye %%VERSION%% · 이 대시보드는 <b>127.0.0.1</b> 에만 열려 있고, 입력한 내용은 서버 메모리에서만
      분석됩니다. 원본 파일은 수정·삭제하지 않고, 링크를 열거나 네트워크로 나가지 않습니다.</p>
    <p class="muted">판정 기준: 30점 이상 주의, 70점 이상 위험 · 조치 안내는 참고용이며 실제 대응은
      운영 담당자가 근거를 확인한 뒤 수행하세요.</p>
  </footer>
</div>
<div id="status" class="status" role="status" aria-live="polite" hidden></div>
<script type="application/json" id="boot">%%BOOT%%</script>
<script>%%JS%%</script>
</body>
</html>
"""

_PLACEHOLDER = re.compile(r"%%([A-Z_]+)%%")


# ---------------------------------------------------------------------------
# HTTP 서버
# ---------------------------------------------------------------------------
PAGE_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)


class HawkEyeRequestHandler(BaseHTTPRequestHandler):
    """대시보드 정적 페이지 + JSON API. GET/POST 외에는 받지 않는다."""

    server_version = "HawkEye/" + __version__
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> HawkEyeApp:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 - 상위 클래스 시그니처
        if getattr(self.server, "verbose", False):
            sys.stderr.write("[hawkeye] %s %s\n" % (self.address_string(), fmt % args))

    # -- 응답 -------------------------------------------------------------
    def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if status >= 400:
                self.send_header("Connection", "close")
                self.close_connection = True
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, status: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, exc: AppError) -> None:
        self._json(exc.status, {"ok": False, "error": exc.message})

    # -- 안전 장치 ---------------------------------------------------------
    def _host_ok(self) -> bool:
        """Host 헤더가 루프백인지 확인한다 (DNS 리바인딩 차단)."""
        host = self.headers.get("Host")
        if not host:
            return True
        if host.startswith("["):
            name = host.split("]")[0][1:]
        elif ":" in host:
            name = host.rsplit(":", 1)[0]
        else:
            name = host
        return name.strip().lower() in {LOOPBACK, "localhost"}

    def _guard(self) -> bool:
        if self._host_ok():
            return True
        self._error(AppError("허용되지 않은 Host 헤더입니다. http://127.0.0.1 로 접속하세요.", status=403))
        return False

    def _read_json(self) -> dict:
        raw_length = self.headers.get("Content-Length") or "0"
        try:
            length = int(raw_length)
        except ValueError:
            raise AppError("Content-Length 헤더가 올바르지 않습니다.") from None
        limit = getattr(self.server, "max_body", MAX_BODY_BYTES)
        if length > limit:
            raise AppError(f"요청이 너무 큽니다 (최대 {limit // 1024}KB).", status=413)
        if length <= 0:
            raise AppError("요청 본문이 비어 있습니다.")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise AppError("JSON 본문을 읽지 못했습니다.") from None
        if not isinstance(data, dict):
            raise AppError("JSON 객체를 보내야 합니다.")
        return data
    def do_GET(self) -> None:  # noqa: N802 - 상위 클래스 시그니처
        if not self._guard():
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            # 권고 탭이 첫 화면부터 채워지도록 분석을 먼저 만든다 (캐시된 분석 객체 재사용)
            initial = self.app.initial_payload()
            page = render_dashboard(self.app.state(), initial)
            self._send(
                200, page.encode("utf-8"), "text/html; charset=utf-8",
                {"Content-Security-Policy": PAGE_CSP},
            )
        elif path == "/api/state":
            self._json(200, self.app.state())
        elif path == "/api/samples":
            state = self.app.state()
            self._json(200, {
                "ok": True,
                "samples": state["samples"],
                "exposure_samples": state["exposure_samples"],
                "phishing_samples": state["phishing_samples"],
                "default": state["default"],
            })
        elif path == "/api/watch":
            try:
                self._json(200, self.app.analyze_watch())
            except AppError as exc:
                self._error(exc)
        elif path == "/api/rules":
            self._json(200, self.app.rules_state())
        elif path == "/api/canary":
            self._json(200, self.app.canary_state())
        elif path == "/api/mitigations":
            self._json(200, self.app.mitigations_state())
        elif path == "/api/alerts/preview":
            try:
                self._json(
                    200,
                    self.app.alert_preview(
                        _query_value(self.path, "channel") or DEFAULT_ALERT_CHANNEL
                    ),
                )
            except AppError as exc:
                self._error(exc)
        elif self.app.is_trap_path(path):
            self._serve_trap(path)
        elif path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
        else:
            self._json(404, {"ok": False, "error": f"없는 경로입니다: {_short(path)}"})

    def do_POST(self) -> None:  # noqa: N802 - 상위 클래스 시그니처
        if not self._guard():
            return
        path = self.path.split("?", 1)[0]
        try:
            if path == "/api/analyze":
                payload = self.app.handle_analyze(self._read_json())
            elif path == "/api/analyze-exposure":
                payload = self.app.handle_exposure(self._read_json())
            elif path == "/api/analyze-phishing":
                payload = self.app.handle_phishing(self._read_json())
            elif path == "/api/rules":
                payload = self.app.add_rules(self._read_json())
            elif path == "/api/rules/reset":
                self._discard_body()
                payload = self.app.reset_rules()
            elif path == "/api/canary":
                payload = self.app.issue_canary(self._read_json())
            elif path == "/api/canary/reset":
                self._discard_body()
                payload = self.app.reset_canary()
            elif path == "/api/mitigations/decide":
                payload = self.app.decide_mitigation(self._read_json())
            elif path == "/api/mitigations/reset":
                self._discard_body()
                payload = self.app.reset_mitigations()
            elif self.app.is_trap_path(path):
                self._discard_body()
                self._serve_trap(path)
                return
            else:
                self._json(404, {"ok": False, "error": f"없는 경로입니다: {_short(path)}"})
                return
        except AppError as exc:
            self._error(exc)
            return
        except Exception as exc:  # noqa: BLE001 - 로컬 서버가 죽지 않게 마지막 방어선
            self._json(500, {"ok": False, "error": f"분석 중 오류가 발생했습니다: {exc}"})
            return
        self._json(200, payload)

    def _serve_trap(self, path: str) -> None:
        """5단계: 미끼 경로 요청 — 메모리에 기록하고 그럴듯한 가짜 응답만 돌려준다.

        실제 데이터는 절대 내보내지 않는다. Host 헤더 검사(`_guard`)와
        루프백 전용 원칙은 다른 경로와 독같이 적용된다.
        """
        ua = self.headers.get("User-Agent") or ""
        try:
            ip = str(self.client_address[0])
        except (IndexError, TypeError):
            ip = ""
        self.app.record_trap(path, method=self.command, ua=ua, ip=ip)
        status, content_type, body = self.app.trap_body(path)
        self._send(status, body.encode("utf-8"), content_type)

    def _discard_body(self) -> None:
        """본문이 있어도 무시하는 경로(예: 룰 초기화)에서 연결이 꼬이지 않게 읽어 버린다."""
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length > 0:
            limit = getattr(self.server, "max_body", MAX_BODY_BYTES)
            self.rfile.read(min(length, limit))
            if length > limit:
                self.close_connection = True

    def do_PUT(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802
        self._method_not_allowed()

    def _method_not_allowed(self) -> None:
        self._json(405, {"ok": False, "error": "GET · POST 만 지원합니다."})


class HawkEyeServer(ThreadingHTTPServer):
    """127.0.0.1 전용 스레드 HTTP 서버."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        app: HawkEyeApp,
        *,
        max_body: int = MAX_BODY_BYTES,
        verbose: bool = False,
    ) -> None:
        self.app = app
        self.max_body = max_body
        self.verbose = verbose
        super().__init__(address, HawkEyeRequestHandler)


def create_server(
    port: int = DEFAULT_PORT,
    host: str = LOOPBACK,
    *,
    sample_dir: Path | str | None = None,
    default_source: Path | str | None = None,
    watch_path: Path | str | None = None,
    rules: RuleEngine | None = None,
    honeypot: bool = False,
    canary: CanaryRegistry | None = None,
    max_body: int = MAX_BODY_BYTES,
    verbose: bool = False,
) -> HawkEyeServer:
    """대시보드 서버를 만든다 (아직 실행하지 않음). 테스트에서도 이걸 쓴다.

    `rules` 를 넘기지 않으면 함께 제공되는 기본 룰(`rules/`)을 메모리에 올린다.
    `honeypot=True` 면 `/trap/*` 미끼 경로가 가짜 응답을 돌려주고 요청을 기록한다.
    `canary` 를 넘기면 그 레지스트리로 미끼 토큰을 자동 감시한다.
    """
    if host not in {LOOPBACK, "localhost"}:
        raise ValueError("HawkEye 대시보드는 로컬(127.0.0.1)에만 바인딩합니다.")
    if not 0 <= port <= 65535:
        raise ValueError("포트 번호는 0~65535 사이여야 합니다.")
    app = HawkEyeApp(
        sample_dir=sample_dir, default_source=default_source,
        watch_path=watch_path, rules=rules, honeypot=honeypot, canary=canary,
    )
    return HawkEyeServer((LOOPBACK, port), app, max_body=max_body, verbose=verbose)


def serve(
    port: int = DEFAULT_PORT,
    *,
    default_source: Path | str | None = None,
    watch_path: Path | str | None = None,
    sample_dir: Path | str | None = None,
    rules: RuleEngine | None = None,
    honeypot: bool = False,
    canary: CanaryRegistry | None = None,
    verbose: bool = False,
    stream=None,
) -> int:
    """대시보드를 실행한다. Ctrl+C 로 멈춘다."""
    out = stream or sys.stdout
    try:
        server = create_server(
            port=port, sample_dir=sample_dir, default_source=default_source,
            watch_path=watch_path, rules=rules, honeypot=honeypot, canary=canary,
            verbose=verbose,
        )
    except OSError as exc:
        print(f"오류: {port} 포트를 열 수 없습니다 — {exc}", file=sys.stderr)
        print("      다른 포트로 실행하세요: python3 main.py --serve --port 8081", file=sys.stderr)
        return 3

    bound = server.server_address[1]
    print()
    print(f"🛡️  HawkEye 대시보드 — ARTEX 대응 방어 플랫폼 (6단계, 로컬 전용)")
    print(f"    주소: http://{LOOPBACK}:{bound}   ← 브라우저에서 여세요")
    print(
        "    탭: 로그 분석(1~3단계) · 노출면 점검(4단계) · 피싱 메일 분석(4단계) · "
        "허니팟·카나리(5단계) · 차단 권고·알림(6단계)"
    )
    app = server.app
    try:
        initial = app.initial_payload()
    except Exception:  # noqa: BLE001 - 첫 화면 실패가 서버 시작을 막지 않게
        initial = None
    if initial:
        print(f"    초기 분석: [{initial['verdict']}] {initial['score']}/100 — {initial['source_label']}")
    summary = app.rule_engine.summary()
    print(
        f"    보안 룰: {summary['total']}개 (Sigma {summary['sigma']} · YARA {summary['yara']})"
        " — 대시보드에서 추가·초기화할 수 있습니다"
    )
    for issue in app.rule_engine.issues:
        print(f"    ⚠ 룰을 건너뛰었습니다 — {issue}", file=sys.stderr)
    if app.watch_path:
        print(f"    실시간 감시: {app.watch_path} (파일이 바뀌면 3초 안에 반영)")
    else:
        print("    실시간 감시: 꺼짐  (켜려면 --watch <경로>)")
    canary_summary = app.canary.summary()
    if app.honeypot:
        print(
            "    허니팟 트랩: 켜짐 — 미끼 경로 "
            + ", ".join(TRAP_PATHS[:4])
            + " … 요청이 오면 기록하고 가짜 응답만 돌려줍니다"
        )
    else:
        print("    허니팟 트랩: 꺼짐  (켜려면 --honeypot)")
    print(
        f"    카나리 감시: 토큰 {canary_summary['total']}개 · 미끼 경로 "
        f"{canary_summary['all_paths']}개"
        + ("  (탭에서 바로 발급할 수 있습니다)" if not canary_summary["total"] else "")
    )
    mitigation_summary = app.mitigations_state().get("summary") or {}
    print(
        f"    차단 권고: {mitigation_summary.get('total', 0)}건 대기중 — "
        "승인해도 명령은 실행되지 않습니다 (승인 스크립트만 복사)"
    )
    print(f"    · {LOOPBACK} 에만 열려 있습니다. 외부에서 접속할 수 없고, 바깥으로 나가는 요청도 없습니다.")
    print("    · 중지: Ctrl+C")
    print(flush=True)

    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\n  대시보드를 종료합니다.")
    finally:
        server.server_close()
    return 0
