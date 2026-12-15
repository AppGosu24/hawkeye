"""HawkEye — ARTEX 대응 방어 플랫폼 (6단계: 수동 승인 차단 권고 · 알림 페이로드).

방어 전용·읽기 전용 로컬 분석 라이브러리.
공격, 스캔, 역추적 기능은 제공하지 않으며 외부 네트워크로 무엇도 보내지 않는다.
웹 대시보드(`hawkeye.web`)는 127.0.0.1 에만 열린다.
Sigma·YARA 룰(`hawkeye.rules`)은 표준 라이브러리만으로 읽고 평가한다.
노출면 점검(`hawkeye.exposure`)은 포트 덤프·설정 파일을, 피싱 메일 분석
(`hawkeye.phishing`)은 .eml 원문을 실제 접속 없이 해석한다.
카나리·허니팟(`hawkeye.canary`)은 가짜 미끼 파일을 만들어 두고, 그것이
로그에 나타나는 순간(위험 100/100) 침해로 판정한다.
차단 권고(`hawkeye.response`)는 분석 결과를 **수동 승인 대기 티켓**과
복사용 명령·알림 본문으로 바꾼다. 어떤 명령도 실행하지 않고 알림도 보내지 않는다.
"""

from __future__ import annotations

__version__ = "1.5.0"

from hawkeye.detector import (  # noqa: E402
    analyze_events,
    analyze_file,
    analyze_text,
    summary_reason,
)
from hawkeye.canary import (  # noqa: E402
    BUILTIN_HONEYPOT_PATHS,
    CANARY_KINDS,
    CanaryError,
    CanaryRegistry,
    CanaryToken,
    decoy_content,
    default_registry,
    detect_canary,
    make_token,
    write_bundle,
)
from hawkeye.exposure import (  # noqa: E402
    analyze_exposure_file,
    analyze_exposure_text,
    mask_secret,
)
from hawkeye.models import VERDICTS, Analysis, Alert, Event  # noqa: E402
from hawkeye.parser import parse_file, parse_text  # noqa: E402
from hawkeye.phishing import (  # noqa: E402
    PhishingParseError,
    analyze_phishing_file,
    analyze_phishing_text,
)
from hawkeye.report import render_html, write_report  # noqa: E402
from hawkeye.response import (  # noqa: E402
    ALERT_CHANNELS,
    KIND_BLOCK_IP,
    KIND_CLOSE_PORT,
    KIND_LOCK_ACCOUNT,
    KIND_QUARANTINE_MAIL,
    KIND_ROTATE_SECRET,
    MITIGATION_KINDS,
    MitigationError,
    MitigationProposal,
    MitigationQueue,
    STATUS_APPROVED,
    STATUS_DISMISSED,
    STATUS_PENDING,
    build_mitigations,
    format_alert_payload,
    normalize_ip,
)
from hawkeye.rules import (  # noqa: E402
    Rule,
    RuleEngine,
    RuleError,
    load_default_rules,
    parse_sigma,
    parse_yara,
)

__all__ = [
    "__version__",
    "analyze_events",
    "analyze_file",
    "analyze_text",
    "summary_reason",
    "analyze_exposure_file",
    "analyze_exposure_text",
    "mask_secret",
    "analyze_phishing_file",
    "analyze_phishing_text",
    "PhishingParseError",
    "BUILTIN_HONEYPOT_PATHS",
    "CANARY_KINDS",
    "CanaryError",
    "CanaryRegistry",
    "CanaryToken",
    "decoy_content",
    "default_registry",
    "detect_canary",
    "make_token",
    "write_bundle",
    "parse_file",
    "parse_text",
    "render_html",
    "write_report",
    "ALERT_CHANNELS",
    "KIND_BLOCK_IP",
    "KIND_CLOSE_PORT",
    "KIND_LOCK_ACCOUNT",
    "KIND_QUARANTINE_MAIL",
    "KIND_ROTATE_SECRET",
    "MITIGATION_KINDS",
    "MitigationError",
    "MitigationProposal",
    "MitigationQueue",
    "STATUS_APPROVED",
    "STATUS_DISMISSED",
    "STATUS_PENDING",
    "build_mitigations",
    "format_alert_payload",
    "normalize_ip",
    "Rule",
    "RuleEngine",
    "RuleError",
    "load_default_rules",
    "parse_sigma",
    "parse_yara",
    "Analysis",
    "Alert",
    "Event",
    "VERDICTS",
]
