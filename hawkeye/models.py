"""HawkEye 공용 데이터 모델.

모든 분석은 메모리 안에서만 이뤄지며, 어떤 값도 외부로 전송되지 않는다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

# ---------------------------------------------------------------------------
# 이벤트 종류
# ---------------------------------------------------------------------------
KIND_AUTH_FAIL = "auth_fail"          # 로그인/인증 실패
KIND_AUTH_SUCCESS = "auth_success"    # 로그인/인증 성공
KIND_WEB = "web_request"              # 웹 접근 로그
KIND_PROCESS = "process"              # 프로세스 실행 / 명령줄
KIND_NETWORK = "network"              # 외부 통신(아웃바운드) 흐름
KIND_OTHER = "other"                  # 분류되지 않은 이벤트

ALL_KINDS = (
    KIND_AUTH_FAIL,
    KIND_AUTH_SUCCESS,
    KIND_WEB,
    KIND_PROCESS,
    KIND_NETWORK,
    KIND_OTHER,
)

# ---------------------------------------------------------------------------
# 판정 3단계
# ---------------------------------------------------------------------------
VERDICT_SAFE = "안전"
VERDICT_CAUTION = "주의"
VERDICT_DANGER = "위험"
VERDICTS = (VERDICT_SAFE, VERDICT_CAUTION, VERDICT_DANGER)

# 점수 → 판정 경계값
CAUTION_THRESHOLD = 30
DANGER_THRESHOLD = 70

SEVERITY_INFO = "정보"
SEVERITY_CAUTION = "주의"
SEVERITY_DANGER = "위험"
SEVERITY_ORDER = {SEVERITY_DANGER: 0, SEVERITY_CAUTION: 1, SEVERITY_INFO: 2}


@dataclass(slots=True)
class Event:
    """로그 한 줄을 정규화한 결과."""

    line_no: int
    raw: str
    ts: datetime | None
    kind: str
    src_ip: str | None = None
    user: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    host: str | None = None
    process: str | None = None
    ua: str | None = None


@dataclass(slots=True)
class Alert:
    """탐지 규칙 하나가 만든 경보."""

    rule: str                 # 규칙 식별자 (예: login_burst, sigma:...)
    severity: str             # 정보 / 주의 / 위험
    score: int                # 위험도 점수 기여분
    reason: str               # 사람이 읽는 한 줄 근거
    ip: str | None = None
    user: str | None = None
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    evidence: list[str] = field(default_factory=list)
    # 3단계: Sigma / YARA 룰에서 만들어진 경보일 때 채워진다.
    label: str = ""           # 룰 이름 (화면 표시용)
    rule_type: str = ""       # "Sigma" | "YARA" (기본 규칙은 빈 문자열)
    rule_source: str = ""     # 룰 출처 (파일 경로 또는 '붙여넣기')
    # 4단계: 노출면 점검·피싱 메일 분석 경보에서 채워진다.
    target: str = ""          # 경보가 가리키는 대상 (예: 0.0.0.0:6379, paypa1.com)
    action: str = ""          # 이 경보에 대한 권고 조치 (비어 있으면 화면 기본 문구)


@dataclass
class Analysis:
    """파일 하나에 대한 전체 분석 결과.

    `mode` 는 어떤 분석기(로그·노출면·피싱 메일)가 만든 결과인지 알려 준다.
    기존 로그 분석은 "log" 이며 1~3단계 동작과 완전히 같다.
    """

    source: str
    events: list[Event]
    alerts: list[Alert]
    score: int
    verdict: str
    stats: dict
    unparsed: list[str] = field(default_factory=list)
    rules: list[dict] = field(default_factory=list)   # 3단계: 적용된 Sigma/YARA 룰 요약
    # 4단계
    mode: str = "log"                                 # "log" | "exposure" | "phishing"
    summary: str = ""                                 # 한 줄 요약 (비어 있으면 detector가 만든다)
    details: dict = field(default_factory=dict)       # 분석기별 부가 정보 (헤더·링크·포트·시크릿)

    @property
    def reasons(self) -> list[str]:
        """경보를 위험한 순서로 정렬한 한 줄 근거 목록."""
        return [a.reason for a in self.alerts]

    def exit_code(self) -> int:
        return {VERDICT_SAFE: 0, VERDICT_CAUTION: 1, VERDICT_DANGER: 2}[self.verdict]


def collect_actions(analysis: "Analysis") -> list[str]:
    """경보에 붙은 권고 조치를 중복 없이 모은다 (4단계).

    각 경보의 `action` 을 먼저 쓰고, 없으면 화면 쪽 기본 문구에 맡긴다.
    """
    seen: set[str] = set()
    actions: list[str] = []
    for alert in analysis.alerts:
        action = (alert.action or "").strip()
        if action and action not in seen:
            seen.add(action)
            actions.append(action)
    return actions


def verdict_for_score(score: int) -> str:
    """점수를 3단계 판정으로 바꾼다."""
    if score >= DANGER_THRESHOLD:
        return VERDICT_DANGER
    if score >= CAUTION_THRESHOLD:
        return VERDICT_CAUTION
    return VERDICT_SAFE


def severity_for_score(score: int) -> str:
    """경보 하나의 표시 등급.

    '이 경보 하나만 있었을 때의 판정'과 같은 기준(30/70)을 쓴다.
    그래야 화면의 등급과 전체 판정이 서로 어긋나지 않는다.
    """
    if score >= DANGER_THRESHOLD:
        return SEVERITY_DANGER
    if score >= CAUTION_THRESHOLD:
        return SEVERITY_CAUTION
    return SEVERITY_INFO
