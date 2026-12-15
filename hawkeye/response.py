"""HawkEye 6단계 — 수동 승인 기반 차단 권고 · 알림 페이로드 생성기.

이 모듈은 **권고안만 만든다.**

* 방화벽 명령을 실행하지 않는다 (자동 차단 없음 · 셸 실행 코드 없음).
* 알림을 외부로 보내지 않는다 (네트워크 코드 없음). Slack · Discord · 이메일
  형식의 **본문 텍스트**를 만들어 주고, 사람이 복사해 직접 보낸다.

만드는 것은 세 가지다.

1. 분석 결과 → 실행 가능한 방어 조치 티켓(`MitigationProposal`)
2. 사람의 승인·거절 기록을 남기는 대기열(`MitigationQueue`)과,
   승인된 항목만 모은 **읽기용 셸 스크립트 텍스트**(디스크에 쓰거나 실행하지 않음)
3. `format_alert_payload()` — Slack Block Kit JSON · Discord Embed JSON · 이메일 텍스트

명령어 문자열에 들어가는 IP·계정·도메인·포트는 모두 화이트리스트로 검증한다.
로그에 섞인 셸 메타문자(`;` `&&` `$()` 백틱 등)가 명령에 섞이면 그 조치는
아예 만들지 않는다 — 권고안이 새로운 공격 경로가 되면 안 되기 때문이다.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime

from hawkeye.models import SEVERITY_ORDER
from hawkeye.detector import summary_reason
from hawkeye.parser import DEFAULT_TIMEZONE

# ---------------------------------------------------------------------------
# 조치 종류 · 상태
# ---------------------------------------------------------------------------
KIND_BLOCK_IP = "block_ip"
KIND_LOCK_ACCOUNT = "lock_account"
KIND_ROTATE_SECRET = "rotate_secret"
KIND_CLOSE_PORT = "close_port"
KIND_QUARANTINE_MAIL = "quarantine_mail"

MITIGATION_KINDS = (
    KIND_BLOCK_IP,
    KIND_LOCK_ACCOUNT,
    KIND_ROTATE_SECRET,
    KIND_CLOSE_PORT,
    KIND_QUARANTINE_MAIL,
)

KIND_LABELS = {
    KIND_BLOCK_IP: "출발지 IP 차단",
    KIND_LOCK_ACCOUNT: "계정·세션 잠금",
    KIND_ROTATE_SECRET: "시크릿 폐기·재발급",
    KIND_CLOSE_PORT: "공개 포트 제한",
    KIND_QUARANTINE_MAIL: "피싱 메일 격리",
}

KIND_HINTS = {
    KIND_BLOCK_IP: "방화벽·iptables·Nginx 에서 이 출발지를 막는 명령입니다.",
    KIND_LOCK_ACCOUNT: "무차별 대입 대상 계정을 잠그고 열린 세션을 끊는 명령입니다.",
    KIND_ROTATE_SECRET: "이미 노출된 값은 폐기하고 새 값으로 교체해야 합니다.",
    KIND_CLOSE_PORT: "0.0.0.0 에 열린 DB·캐시 포트를 방화벽에서 막습니다.",
    KIND_QUARANTINE_MAIL: "피싱 발신 도메인을 메일 게이트웨이에서 막고 첨부를 격리합니다.",
}

STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_DISMISSED = "dismissed"
STATUSES = (STATUS_PENDING, STATUS_APPROVED, STATUS_DISMISSED)
STATUS_LABELS = {
    STATUS_PENDING: "대기중",
    STATUS_APPROVED: "승인됨",
    STATUS_DISMISSED: "보류·거절됨",
}
DECISIONS = {"approve": STATUS_APPROVED, "dismiss": STATUS_DISMISSED}

ALERT_CHANNELS = ("slack", "discord", "email")
CHANNEL_LABELS = {"slack": "Slack", "discord": "Discord", "email": "이메일"}

MAX_PROPOSALS = 40          # 한 분석에서 만들 권고 상한
MAX_NOTE = 200              # 결정 메모 길이 상한
MAX_ALERTS_IN_ALERT = 5     # 알림 본문에 넣을 근거 개수

INTERNAL_IP_LABEL = "내부 테스트 IP 주의"
DOC_IP_LABEL = "문서용 대역 IP"
SEVERITY_CLASS = {"위험": "danger", "주의": "caution", "정보": "info"}

#: 수동 승인 원칙 — 화면·알림·스크립트에 같은 문장을 쓴다.
MANUAL_APPROVAL_NOTICE = (
    "수동 승인 원칙: 승인 버튼을 눌러도 서버 명령을 자동 실행하지 않으며, "
    "승인된 조치 목록과 실행용 명령어만 확정합니다."
)


class MitigationError(Exception):
    """권고·대기열 사용 오류 (사용자에게 그대로 보여 줄 수 있는 한국어 메시지)."""


# ---------------------------------------------------------------------------
# 값 검증 (명령에 넣기 전 화이트리스트)
# ---------------------------------------------------------------------------
_IP_MAX = 45
_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$")
_DOMAIN_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}$"
)
_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_ENV_LINE_RE = re.compile(r"^([A-Z][A-Z0-9_]{1,63})\s*=")
_PORT_RE = re.compile(r"^\d{1,5}$")
_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
_TOKEN_RE = re.compile(r"^HE-CANARY-[0-9A-F]{8}$")
#: 명령 문자열에 절대 들어가면 안 되는 것 (줄바꿈·명령 치환·백틱)
_UNSAFE_COMMAND_RE = re.compile(r"[\r\n\x00`]|\$\(")

_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
    )
)
_DOC_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def _now_iso() -> str:
    return datetime.now(tz=DEFAULT_TIMEZONE).isoformat(timespec="seconds")


def _short(value, limit: int = 60) -> str:
    text = "".join(ch for ch in str(value) if ch >= " " or ch == " ")
    return text[:limit]


def normalize_ip(value) -> str | None:
    """IPv4/IPv6 문자열만 통과시킨다 (`ipaddress` 파싱). 그 밖의 문자는 전부 거부."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or len(text) > _IP_MAX:
        return None
    try:
        address = ipaddress.ip_address(text)
    except (ValueError, TypeError):
        return None
    return str(address)


def ip_labels(ip: str) -> list[str]:
    """사설·루프백·문서용 대역이면 사람이 알아야 할 주의 라벨을 붙인다."""
    labels: list[str] = []
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return labels
    if address.is_loopback:
        labels.append(INTERNAL_IP_LABEL)
        labels.append("루프백 IP")
    elif any(address in network for network in _PRIVATE_NETWORKS):
        labels.append(INTERNAL_IP_LABEL)
    elif address.is_link_local or address.is_unspecified or address.is_multicast:
        labels.append(INTERNAL_IP_LABEL)
    elif any(address in network for network in _DOC_NETWORKS):
        labels.append(DOC_IP_LABEL)
    return labels


def safe_identifier(value, pattern: re.Pattern, limit: int = 64) -> str | None:
    """화이트리스트 패턴을 통과한 식별자만 돌려준다 (아니면 None)."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or len(text) > limit:
        return None
    if ".." in text:
        return None
    if pattern.match(text) is None:
        return None
    return text


def safe_user(value) -> str | None:
    return safe_identifier(value, _USER_RE)


def safe_domain(value) -> str | None:
    return safe_identifier(value, _DOMAIN_RE, limit=253)


def safe_filename(value) -> str | None:
    return safe_identifier(value, _FILE_RE, limit=100)


def safe_token_id(value) -> str | None:
    return safe_identifier(value, _TOKEN_RE, limit=32)


def safe_port(value) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if not _PORT_RE.match(text):
        return None
    number = int(text)
    if not 1 <= number <= 65535:
        return None
    return number


def env_name_from_sample(sample) -> str | None:
    """`.env` 근거 줄(`AWS_SECRET_ACCESS_KEY=***`)에서 변수 이름만 뽑는다."""
    if sample is None:
        return None
    match = _ENV_LINE_RE.match(str(sample).strip())
    if not match:
        return None
    return match.group(1)


def command_is_safe(text: str) -> bool:
    """권고 명령 문자열 자체 점검 (줄바꿈·백틱·명령 치환 금지)."""
    return bool(text) and _UNSAFE_COMMAND_RE.search(text) is None


# ---------------------------------------------------------------------------
# 명령 세트
# ---------------------------------------------------------------------------
def _cmd(tool: str, label: str, command: str) -> dict:
    return {"tool": tool, "label": label, "command": command}


def block_ip_commands(ip: str) -> list[dict]:
    """IP 차단 — 같은 뜻의 명령을 UFW · iptables · Nginx 로 함께 준다."""
    return [
        _cmd("ufw", "UFW", f"ufw deny from {ip}"),
        _cmd("iptables", "iptables", f"iptables -A INPUT -s {ip} -j DROP"),
        _cmd("nginx", "Nginx", f"deny {ip};"),
    ]


def block_ip_undo(ip: str) -> list[str]:
    return [
        f"ufw delete deny from {ip}",
        f"iptables -D INPUT -s {ip} -j DROP",
        "# Nginx 설정에서 위 deny 줄을 지우고 설정 다시 읽기",
    ]


def lock_account_commands(user: str) -> list[dict]:
    return [
        _cmd("lock", "계정 잠금", f"passwd -l {user}"),
        _cmd("session", "열린 세션 종료", f"pkill -KILL -u {user}"),
        _cmd("unlock", "잠금 해제(확인 후)", f"passwd -u {user}"),
    ]


def rotate_secret_commands(env_name: str | None = None) -> list[dict]:
    commands = [
        _cmd(
            "revoke",
            "폐기·재발급 절차",
            "# 1) 콘솔·CLI 에서 기존 값 폐기  2) 새 값 발급  3) 서비스에 반영",
        ),
        _cmd("restart", "서비스 반영", "systemctl restart <서비스명>"),
    ]
    if env_name:
        commands.append(
            _cmd("verify", "남은 값 확인", f"grep -n '{env_name}' .env")
        )
    return commands


def close_port_commands(port: int) -> list[dict]:
    return [
        _cmd("ufw", "UFW", f"ufw deny {port}/tcp"),
        _cmd("iptables", "iptables", f"iptables -A INPUT -p tcp --dport {port} -j DROP"),
        _cmd(
            "bind",
            "서비스 바인딩",
            "# 바인딩을 로컬로 제한 (예: redis.conf → bind 127.0.0.1 ::1)",
        ),
        _cmd(
            "nginx",
            "Nginx",
            f"# 프록시를 쓴다면: proxy_pass http://127.0.0.1:{port}; 외부 listen 제거",
        ),
    ]


def quarantine_mail_commands(domain: str, attachments: list[str] | None = None,
                             *, include_quarantine: bool = True) -> list[dict]:
    commands = [
        _cmd(
            "gateway",
            "메일 게이트웨이",
            "# Postfix 예: echo '" + domain + " REJECT 피싱 의심' >> /etc/postfix/sender_access"
            " && postmap /etc/postfix/sender_access",
        ),
    ]
    if not include_quarantine:
        return commands
    commands.append(_cmd("quarantine", "격리 폴더", "mkdir -p /var/quarantine/phishing"))
    for name in (attachments or [])[:3]:
        commands.append(
            _cmd("quarantine", "첨부 격리", f"mv {name} /var/quarantine/phishing/")
        )
    if not attachments:
        commands.append(
            _cmd("quarantine", "첨부 격리", "mv <첨부파일> /var/quarantine/phishing/")
        )
    return commands


# ---------------------------------------------------------------------------
# 권고안
# ---------------------------------------------------------------------------
@dataclass
class MitigationProposal:
    """분석에서 도출한 방어 조치 티켓 하나 (승인 전에는 아무 일도 하지 않는다)."""

    id: str
    kind: str
    title: str
    target: str
    severity: str
    reason: str
    commands: list[dict] = field(default_factory=list)
    status: str = STATUS_PENDING
    decided_at: str | None = None
    note: str = ""
    labels: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    undo: list[str] = field(default_factory=list)
    created_at: str = ""

    @property
    def kind_label(self) -> str:
        return KIND_LABELS.get(self.kind, self.kind)

    @property
    def status_label(self) -> str:
        return STATUS_LABELS.get(self.status, self.status)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "kind_label": self.kind_label,
            "kind_hint": KIND_HINTS.get(self.kind, ""),
            "title": self.title,
            "target": self.target,
            "severity": self.severity,
            "severity_class": SEVERITY_CLASS.get(self.severity, "info"),
            "reason": self.reason,
            "commands": [dict(item) for item in self.commands],
            "command_count": len(self.commands),
            "status": self.status,
            "status_label": self.status_label,
            "decided_at": self.decided_at,
            "note": self.note,
            "labels": list(self.labels),
            "rules": list(self.rules),
            "undo": list(self.undo),
            "created_at": self.created_at,
        }


class _Builder:
    """같은 (종류, 대상) 권고는 하나로 합치고, 위험도는 높은 쪽을 남긴다."""

    def __init__(self) -> None:
        self.items: list[MitigationProposal] = []
        self._index: dict[tuple[str, str], MitigationProposal] = {}
        self._counter = 0

    def _next_id(self, kind: str, target: str) -> str:
        self._counter += 1
        digest = hashlib.sha1(
            f"{kind}|{target}|{self._counter}".encode("utf-8")
        ).hexdigest()
        return "MIT-" + digest[:8].upper()

    def add(
        self,
        *,
        kind: str,
        title: str,
        target: str,
        severity: str,
        reason: str,
        commands: list[dict],
        rule: str = "",
        labels: list[str] | None = None,
        undo: list[str] | None = None,
    ) -> MitigationProposal | None:
        if kind not in MITIGATION_KINDS:
            return None
        target = _short(target, 120)
        if not target:
            return None
        safe_commands = [
            dict(item)
            for item in commands
            if isinstance(item, dict)
            and isinstance(item.get("command"), str)
            and command_is_safe(item["command"])
        ]
        if not safe_commands:
            return None

        key = (kind, target)
        existing = self._index.get(key)
        if existing is not None:
            if rule and rule not in existing.rules:
                existing.rules.append(rule)
            for label in labels or []:
                if label not in existing.labels:
                    existing.labels.append(label)
            if SEVERITY_ORDER.get(severity, 9) < SEVERITY_ORDER.get(existing.severity, 9):
                existing.severity = severity
            return existing

        if len(self.items) >= MAX_PROPOSALS:
            return None

        proposal = MitigationProposal(
            id=self._next_id(kind, target),
            kind=kind,
            title=_short(title, 120),
            target=target,
            severity=severity,
            reason=_short(reason, 400),
            commands=safe_commands,
            labels=list(labels or []),
            rules=[rule] if rule else [],
            undo=[str(item) for item in (undo or []) if command_is_safe(str(item))],
            created_at=_now_iso(),
        )
        self.items.append(proposal)
        self._index[key] = proposal
        return proposal


#: 출발지 IP 차단으로 이어지는 규칙
_BLOCK_RULES = {
    "login_burst",
    "login_spray",
    "success_after_burst",
    "enumeration",
    "http_burst",
    "exfiltration",
    "canary_token",
    "honeypot_path",
}
#: 값이 새어 나간 뒤 자격증명 교체가 필요한 규칙
_ROTATE_RULES = {"canary_token", "ioc_string", "exfiltration"}
#: 설정 경보 → 공개 포트로 옮겨야 하는 포트
_CONFIG_PORTS = {"redis_bind_all": 6379, "postgres_trust": 5432}
#: 피싱 메일에서 도메인 차단으로 이어지는 규칙
_DOMAIN_RULES = {
    "lookalike_domain",
    "brand_in_subdomain",
    "punycode_domain",
    "link_brand_disguise",
    "link_risky_tld",
}

MODE_LABELS = {
    "log": "로그 분석",
    "exposure": "노출면 점검",
    "phishing": "피싱 메일 분석",
}


def _internal_note(labels: list[str]) -> str:
    if INTERNAL_IP_LABEL in labels:
        return (
            " 사설·루프백 주소라면 실제 공격 출발지가 아닐 수 있으니 내부 테스트 장비인지 먼저 확인하세요."
        )
    if DOC_IP_LABEL in labels:
        return " 문서·예제용 대역(TEST-NET) 주소입니다 — 실제 운영 로그라면 대역을 다시 확인하세요."
    return ""


def _build_log(analysis, builder: _Builder) -> None:
    for alert in analysis.alerts:
        ip = normalize_ip(alert.ip)
        if alert.rule in _BLOCK_RULES and ip:
            labels = ip_labels(ip)
            builder.add(
                kind=KIND_BLOCK_IP,
                title=f"{ip} 출발지 차단",
                target=ip,
                severity=alert.severity,
                reason=(
                    f"{alert.reason} 이 출발지에서 들어오는 연결을 방화벽에서 막으세요."
                    f"{_internal_note(labels)}"
                ),
                commands=block_ip_commands(ip),
                undo=block_ip_undo(ip),
                rule=alert.rule,
                labels=labels,
            )

        if alert.rule == "success_after_burst":
            user = safe_user(alert.user)
            if user:
                builder.add(
                    kind=KIND_LOCK_ACCOUNT,
                    title=f"계정 '{user}' 임시 잠금",
                    target=user,
                    severity=alert.severity,
                    reason=(
                        f"무차별 대입 직후 '{user}' 로그인에 성공했습니다. 비밀번호를 교체하는 동안 "
                        "이 계정을 잠그고 열린 세션을 끊으세요."
                    ),
                    commands=lock_account_commands(user),
                    undo=[f"passwd -u {user}"],
                    rule=alert.rule,
                )

        if alert.rule in _ROTATE_RULES:
            token = safe_token_id(alert.target)
            if token:
                builder.add(
                    kind=KIND_ROTATE_SECRET,
                    title=f"미끼 발동 토큰 {token} 회수 · 자격증명 재발급",
                    target=token,
                    severity=alert.severity,
                    reason=(
                        f"가짜 미끼 파일의 토큰 {token} 이(가) 읽혔습니다. 미끼를 읽은 계정이 실제로 "
                        "쓰는 자격증명(SSH 키·클라우드 키·DB 비밀번호)을 모두 폐기하고 새로 발급하세요."
                    ),
                    commands=rotate_secret_commands(),
                    rule=alert.rule,
                )
            elif alert.rule == "ioc_string":
                builder.add(
                    kind=KIND_ROTATE_SECRET,
                    title="침해 지표 프로세스 실행 — 호스트 자격증명 교체",
                    target="호스트 자격증명",
                    severity=alert.severity,
                    reason=(
                        f"{alert.reason} 실행 계정으로 쓰인 자격증명을 모두 교체하고, 같은 계정이 "
                        "다른 서버에서도 쓰이는지 확인하세요."
                    ),
                    commands=rotate_secret_commands(),
                    rule=alert.rule,
                )


def _build_exposure(analysis, builder: _Builder) -> None:
    details = analysis.details or {}
    alerts = list(analysis.alerts)
    rules = {alert.rule: alert for alert in alerts}

    for item in details.get("ports") or []:
        port = safe_port(item.get("port"))
        if port is None or not item.get("external"):
            continue
        alert = rules.get(f"port_open_{port}")
        if alert is None:
            continue
        service = _short(item.get("service") or "기타", 30)
        note = ""
        if port == 22:
            note = (
                " SSH 라면 관리 접속 IP를 먼저 허용(예: ufw allow from <관리망 IP> to any port 22)하지 않고 "
                "막으면 자신도 들어갈 수 없게 됩니다."
            )
        builder.add(
            kind=KIND_CLOSE_PORT,
            title=f"{port}/tcp ({service}) 외부 접근 차단",
            target=f"{port}/tcp",
            severity=alert.severity,
            reason=(
                f"{alert.reason} 방화벽에서 이 포트를 막고, 서비스 설정의 바인딩을 "
                f"127.0.0.1 로 제한하세요.{note}"
            ),
            commands=close_port_commands(port),
            undo=[f"ufw delete deny {port}/tcp", f"iptables -D INPUT -p tcp --dport {port} -j DROP"],
            rule=alert.rule,
        )

    for rule, port in _CONFIG_PORTS.items():
        alert = rules.get(rule)
        if alert is None:
            continue
        if any(item.kind == KIND_CLOSE_PORT and item.target == f"{port}/tcp" for item in builder.items):
            continue
        builder.add(
            kind=KIND_CLOSE_PORT,
            title=f"{port}/tcp 전체 바인딩 제한",
            target=f"{port}/tcp",
            severity=alert.severity,
            reason=f"{alert.reason} 설정에서 전체 인터페이스 바인딩을 없애고 방화벽으로도 막으세요.",
            commands=close_port_commands(port),
            undo=[f"ufw delete deny {port}/tcp", f"iptables -D INPUT -p tcp --dport {port} -j DROP"],
            rule=alert.rule,
        )

    secrets = details.get("secrets") or []
    for alert in alerts:
        if not alert.rule.startswith("secret_"):
            continue
        env = None
        for item in secrets:
            if item.get("rule") == alert.rule:
                env = env_name_from_sample(item.get("sample"))
                break
        target = env or _short(alert.label or "노출된 시크릿", 60)
        builder.add(
            kind=KIND_ROTATE_SECRET,
            title=f"{alert.label or '시크릿'} 폐기·재발급",
            target=target,
            severity=alert.severity,
            reason=(
                f"{alert.reason} 이 값은 이미 파일에 평문으로 남았으므로 폐기하고 새 값으로 "
                "교체해야 합니다(값 자체는 화면·보고서에 남기지 않습니다)."
            ),
            commands=rotate_secret_commands(env),
            rule=alert.rule,
        )


def _build_phishing(analysis, builder: _Builder) -> None:
    details = analysis.details or {}
    alerts = list(analysis.alerts)
    if not alerts:
        # 기준을 넘은 위장 징후가 없는 메일에서는 아무 것도 막지 않는다 (오탐 방지)
        return
    by_rule: dict[str, list] = {}
    for alert in alerts:
        by_rule.setdefault(alert.rule, []).append(alert)

    attachments: list[str] = []
    for item in details.get("attachments") or []:
        name = safe_filename(item.get("name"))
        if name:
            attachments.append(name)

    primary = safe_domain(details.get("from_domain"))
    #: (도메인, 왜 차단하는지) — 회신·반송·링크 도메인을 구분해 표시한다
    extra: list[tuple[str, str]] = []
    seen_extra: set[str] = set()

    def add_extra(domain: str | None, kind: str) -> None:
        if not domain or domain == primary or domain in seen_extra:
            return
        seen_extra.add(domain)
        extra.append((domain, kind))

    add_extra(safe_domain(details.get("reply_domain")), "reply")
    add_extra(safe_domain(details.get("return_path_domain")), "return")
    for rule in _DOMAIN_RULES:
        for alert in by_rule.get(rule, []):
            add_extra(safe_domain(alert.target), "link")

    extra_titles = {
        "reply": "회신(Reply-To) 도메인 {domain} 차단",
        "return": "반송(Return-Path) 도메인 {domain} 차단",
        "link": "사칭 명의 링크 도메인 {domain} 차단",
    }
    extra_reasons = {
        "reply": (
            "발신자와 다른 회신 주소입니다. 답장이 이 주소로 가면 추가 피해가 생기므로 "
            "메일 게이트웨이 차단 목록에 넣으세요."
        ),
        "return": (
            "발신자와 다른 반송 경로입니다. 대량 발송 도구로 보이며, 같은 도메인으로 오는 "
            "다른 메일도 함께 막으세요."
        ),
        "link": (
            "본문 링크가 가리키는 유사·위장 도메인입니다. 사내 프록시·DNS 차단 목록에 넣고 "
            "사용자가 열지 않았는지 확인하세요."
        ),
    }

    def severity_for(rule_names: tuple[str, ...], default: str = "주의") -> str:
        ranks = [a.severity for name in rule_names for a in by_rule.get(name, [])]
        if not ranks:
            return default
        return sorted(ranks, key=lambda value: SEVERITY_ORDER.get(value, 9))[0]

    if primary:
        builder.add(
            kind=KIND_QUARANTINE_MAIL,
            title=f"발신 도메인 {primary} 차단 · 첨부 격리",
            target=primary,
            severity=severity_for(
                ("lookalike_domain", "display_name_spoof", "sender_missing", "auth_fail")
            ),
            reason=(
                f"사칭·위장 메일의 발신 도메인입니다. 메일 게이트웨이에서 이 도메인을 막고, "
                f"같은 메일로 받은 첨부 {len(attachments)}개를 격리한 뒤 원본은 삭제하세요."
            ),
            commands=quarantine_mail_commands(primary, attachments),
            rule="lookalike_domain" if "lookalike_domain" in by_rule else "quarantine",
        )

    for domain, origin in extra[:4]:
        builder.add(
            kind=KIND_QUARANTINE_MAIL,
            title=extra_titles[origin].format(domain=domain),
            target=domain,
            severity=severity_for(("lookalike_domain", "brand_in_subdomain", "reply_to_mismatch")),
            reason=extra_reasons[origin],
            commands=quarantine_mail_commands(domain, include_quarantine=False),
            rule="reply_to_mismatch" if origin != "link" else "brand_in_subdomain",
        )

    for item in details.get("links") or []:
        host = normalize_ip(item.get("host"))
        if not host:
            continue
        labels = ip_labels(host)
        builder.add(
            kind=KIND_BLOCK_IP,
            title=f"{host} 링크 호스팅 주소 차단",
            target=host,
            severity=severity_for(("link_ip", "link_brand_disguise"), "주의"),
            reason=(
                "메일 본문 링크가 도메인이 아니라 IP 주소를 직접 가리킵니다. 사내 프록시·방화벽에서 "
                f"이 주소를 막고, 열지 않았는지 사용자에게 확인하세요.{_internal_note(labels)}"
            ),
            commands=block_ip_commands(host),
            undo=block_ip_undo(host),
            rule="link_ip",
            labels=labels,
        )


def build_mitigations(analysis, *, limit: int = MAX_PROPOSALS) -> list[MitigationProposal]:
    """분석 결과 하나에서 수동 승인 대기 차단 권고안을 만든다.

    로그·노출면·피싱·카나리 결과를 모두 받는다. 만들어지는 것은 **티켓과 명령 텍스트**뿐이며,
    어떤 명령도 실행되지 않는다.
    """
    builder = _Builder()
    mode = getattr(analysis, "mode", "log") or "log"
    if mode == "exposure":
        _build_exposure(analysis, builder)
    elif mode == "phishing":
        _build_phishing(analysis, builder)
    else:
        _build_log(analysis, builder)
    return builder.items[:limit]


# ---------------------------------------------------------------------------
# 수동 승인 대기열
# ---------------------------------------------------------------------------
def _clean_note(value) -> str:
    if value is None:
        return ""
    text = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = "".join(ch for ch in text if ch >= " " or ch == " ")
    return text.strip()[:MAX_NOTE]


class MitigationQueue:
    """권고안 목록 + 승인·거절 감사 기록 (메모리에만 존재한다)."""

    def __init__(
        self,
        proposals: list[MitigationProposal] | None = None,
        *,
        source: str = "",
        mode: str = "log",
    ) -> None:
        self.source = _short(source, 200)
        self.mode = mode if mode in MODE_LABELS else "log"
        self.created_at = _now_iso()
        self._lock = threading.Lock()
        self._items: list[MitigationProposal] = list(proposals or [])
        self._index: dict[str, MitigationProposal] = {item.id: item for item in self._items}
        self.audit: list[dict] = []
        if self._items:
            self._log("build", None, None, f"{len(self._items)}건 권고 생성", target="", kind="")

    @classmethod
    def build(cls, analysis) -> "MitigationQueue":
        return cls(
            build_mitigations(analysis),
            source=getattr(analysis, "source", "") or "",
            mode=getattr(analysis, "mode", "log") or "log",
        )

    # -- 조회 ------------------------------------------------------------
    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self):
        return iter(list(self._items))

    def proposals(self, status: str | None = None) -> list[MitigationProposal]:
        if status is None:
            return list(self._items)
        return [item for item in self._items if item.status == status]

    def get(self, proposal_id: str) -> MitigationProposal | None:
        return self._index.get(str(proposal_id or ""))

    def to_list(self) -> list[dict]:
        return [item.to_dict() for item in self._items]

    def summary(self) -> dict:
        counts = {status: 0 for status in STATUSES}
        by_kind = {kind: 0 for kind in MITIGATION_KINDS}
        for item in self._items:
            counts[item.status] = counts.get(item.status, 0) + 1
            by_kind[item.kind] = by_kind.get(item.kind, 0) + 1
        return {
            "total": len(self._items),
            "pending": counts[STATUS_PENDING],
            "approved": counts[STATUS_APPROVED],
            "dismissed": counts[STATUS_DISMISSED],
            "by_kind": by_kind,
        }

    # -- 결정 ------------------------------------------------------------
    def _log(self, action: str, item, before, note: str, *, target: str | None = None,
             kind: str | None = None) -> None:
        self.audit.append(
            {
                "at": _now_iso(),
                "action": action,
                "id": item.id if item is not None else "",
                "kind": item.kind if item is not None else (kind or ""),
                "target": item.target if item is not None else (target or ""),
                "from": before or "",
                "to": item.status if item is not None else "",
                "note": note,
            }
        )
        if len(self.audit) > 200:
            del self.audit[:-200]

    def decide(self, proposal_id: str, decision: str, note: str = "") -> MitigationProposal:
        """`approve` / `dismiss` 로 상태를 바꾸고 감사 기록을 남긴다 (명령 실행 없음)."""
        key = str(proposal_id or "").strip()
        item = self._index.get(key)
        if item is None:
            raise MitigationError(f"알 수 없는 차단 권고 ID 입니다: {_short(key) or '(빈 값)'}")
        status = DECISIONS.get(str(decision or "").strip().lower())
        if status is None:
            raise MitigationError("결정은 approve 또는 dismiss 중 하나여야 합니다.")
        note_text = _clean_note(note)
        with self._lock:
            before = item.status
            item.status = status
            item.decided_at = _now_iso()
            item.note = note_text
            self._log(str(decision).strip().lower(), item, before, note_text)
        return item

    def approve(self, proposal_id: str, note: str = "") -> MitigationProposal:
        return self.decide(proposal_id, "approve", note)

    def dismiss(self, proposal_id: str, note: str = "") -> MitigationProposal:
        return self.decide(proposal_id, "dismiss", note)

    def reset(self) -> "MitigationQueue":
        """모든 결정을 대기중으로 되돌린다 (감사 기록은 남긴다)."""
        with self._lock:
            changed = 0
            for item in self._items:
                if item.status != STATUS_PENDING:
                    changed += 1
                item.status = STATUS_PENDING
                item.decided_at = None
                item.note = ""
            self._log("reset", None, None, f"{changed}건 상태 초기화", target=self.source, kind="")
        return self

    # -- 내보내기 --------------------------------------------------------
    def export_approved_script(self) -> str:
        """승인된 조치만 모은 **읽기용** 셸 스크립트 텍스트 (파일 쓰기·실행 없음)."""
        approved = self.proposals(STATUS_APPROVED)
        recheck = "# ⚠ 실행 전에 대상 IP·계정·포트가 지금도 맞는지 다시 확인하세요."
        lines = [
            "#!/usr/bin/env bash",
            "# " + "─" * 62,
            "# HawkEye 6단계 — 승인된 방어 조치 실행 스크립트 (읽기용)",
            f"# 생성: {_now_iso()} (KST)",
            f"# 분석 대상: {self.source or '—'} · {MODE_LABELS.get(self.mode, self.mode)}",
            f"# 승인된 조치: {len(approved)}건 / 전체 {len(self._items)}건",
            "#",
            "# ⚠ 이 파일은 HawkEye가 만들기만 했고 실행하지 않았습니다.",
            "# ⚠ 아래 명령은 사람이 한 줄씩 검토한 뒤 직접 실행하세요.",
            recheck,
            "# " + "─" * 62,
            "set -u",
            "",
        ]
        if not approved:
            lines += [
                "# 승인된 조치가 없습니다. 대시보드의 '차단 권고 · 알림' 탭에서 승인한 뒤 다시 내보내세요.",
                "",
                "# 끝.",
                "",
            ]
            return "\n".join(lines)

        for item in approved:
            reason = _clean_note(item.reason)
            lines.append(f"# ── [{item.id}] {item.kind_label} · {item.target} · {item.severity} ──")
            lines.append(f"# {item.title}")
            lines.append(f"# 이유: {reason}")
            decided = f"# 승인: {item.decided_at}" if item.decided_at else "# 승인 시각: —"
            if item.note:
                decided += f" — 메모: {_clean_note(item.note)}"
            lines.append(decided)
            lines.append("")
            for command in item.commands:
                lines.append(f"# [{command['label']}]")
                lines.append(command["command"])
                lines.append("")
            if item.undo:
                lines.append("# 되돌리기 (문제가 생기면):")
                for undo in item.undo:
                    lines.append(f"#   {_clean_note(undo)}")
                lines.append("")
        lines.append("# 끝 — 실행 결과는 운영 기록(티켓·로그)에 남기세요.")
        return "\n".join(lines) + "\n"

    # -- 화면·API --------------------------------------------------------
    def state(self) -> dict:
        approved_script = self.export_approved_script()
        return {
            "ok": True,
            "source": self.source,
            "mode": self.mode,
            "mode_label": MODE_LABELS.get(self.mode, self.mode),
            "created_at": self.created_at,
            "notice": MANUAL_APPROVAL_NOTICE,
            "summary": self.summary(),
            "count": len(self._items),
            "proposals": self.to_list(),
            "audit": list(self.audit[-60:]),
            "script": approved_script,
            "approved_count": len(self.proposals(STATUS_APPROVED)),
            "kinds": [
                {"value": kind, "label": KIND_LABELS[kind], "hint": KIND_HINTS[kind]}
                for kind in MITIGATION_KINDS
            ],
            "statuses": [
                {"value": status, "label": STATUS_LABELS[status]} for status in STATUSES
            ],
            "channels": [
                {"value": channel, "label": CHANNEL_LABELS[channel]}
                for channel in ALERT_CHANNELS
            ],
            "limit": MAX_PROPOSALS,
        }


def empty_mitigation_state(note: str = "아직 분석한 결과가 없습니다. 먼저 로그·노출면·피싱 메일을 분석하세요.") -> dict:
    """분석 전 화면이 쓸 빈 상태 (같은 모양을 유지한다)."""
    queue = MitigationQueue()
    state = queue.state()
    state["note"] = note
    return state


# ---------------------------------------------------------------------------
# 알림 페이로드 (외부 전송 없음 — 복사해서 직접 보내는 본문)
# ---------------------------------------------------------------------------
def _version() -> str:
    try:
        from hawkeye import __version__

        return __version__
    except Exception:  # noqa: BLE001 - 버전을 못 읽어도 알림은 만든다
        return ""


def _trim(value, limit: int) -> str:
    text = _clean_note(value)
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def alert_data(analysis, queue: MitigationQueue | None = None) -> dict:
    """알림 채널들이 함께 쓰는 중간 표현."""
    from hawkeye.report import RULE_LABELS  # 순환 임포트 방지 (report → response)

    mode = getattr(analysis, "mode", "log") or "log"
    queue = queue if queue is not None else MitigationQueue.build(analysis)
    proposals = queue.proposals()[:MAX_ALERTS_IN_ALERT]
    summary = queue.summary()
    return {
        "title": f"HawkEye {MODE_LABELS.get(mode, mode)} 알림",
        "mode": mode,
        "mode_label": MODE_LABELS.get(mode, mode),
        "source": _short(getattr(analysis, "source", "") or "—", 160),
        "verdict": analysis.verdict,
        "score": analysis.score,
        "summary": _trim(summary_reason(analysis) or "", 600),
        "generated_at": _now_iso(),
        "version": _version(),
        "alert_total": len(analysis.alerts),
        "alerts": [
            {
                "label": alert.label or RULE_LABELS.get(alert.rule, alert.rule),
                "rule": alert.rule,
                "severity": alert.severity,
                "count": alert.count,
                "reason": _trim(alert.reason, 220),
            }
            for alert in analysis.alerts[:MAX_ALERTS_IN_ALERT]
        ],
        "mitigations": {
            "total": summary["total"],
            "pending": summary["pending"],
            "approved": summary["approved"],
            "dismissed": summary["dismissed"],
            "items": [
                {
                    "id": item.id,
                    "title": item.title,
                    "target": item.target,
                    "kind": item.kind,
                    "kind_label": item.kind_label,
                    "severity": item.severity,
                    "status_label": item.status_label,
                    "commands": [dict(command) for command in item.commands[:3]],
                }
                for item in proposals
            ],
        },
        "notice": "수동 승인 전용 — HawkEye는 어떤 차단도 자동 실행하지 않습니다.",
    }


_DISCORD_COLORS = {"위험": 0xF85149, "주의": 0xD29922, "안전": 0x2EA043}


def _slack_payload(data: dict) -> dict:
    blocks: list[dict] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"🛡️ HawkEye {data['verdict']} 알림 — {data['score']}/100"},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*판정*\n{data['verdict']} ({data['score']}/100)"},
                {"type": "mrkdwn", "text": f"*분석 종류*\n{data['mode_label']}"},
                {"type": "mrkdwn", "text": f"*대상*\n{data['source']}"},
                {"type": "mrkdwn", "text": f"*생성*\n{data['generated_at']}"},
            ],
        },
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*요약*\n{data['summary']}"}},
    ]

    for alert in data["alerts"]:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*[{alert['severity']}]* {alert['label']} (`{alert['rule']}` · {alert['count']}건)\n"
                        f"{alert['reason']}"
                    ),
                },
            }
        )

    mitigations = data["mitigations"]
    if mitigations["items"]:
        lines = [
            f"차단 권고 {mitigations['total']}건 — 대기 {mitigations['pending']} · "
            f"승인 {mitigations['approved']} · 거절 {mitigations['dismissed']}"
        ]
        for item in mitigations["items"]:
            command = item["commands"][0]["command"] if item["commands"] else ""
            lines.append(
                f"• [{item['status_label']}] {item['title']} — `{command}`"
            )
        blocks.append({"type": "divider"})
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}})

    blocks.append(
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": (
                        f"HawkEye {data['version']} · {data['notice']} "
                        "승인·거절은 로컬 대시보드에서 기록하세요."
                    ).strip(),
                }
            ],
        }
    )
    return {
        "text": f"[HawkEye] {data['verdict']} {data['score']}/100 — {data['source']}",
        "blocks": blocks,
    }


def _discord_payload(data: dict) -> dict:
    fields = [
        {"name": "판정", "value": f"{data['verdict']} ({data['score']}/100)", "inline": True},
        {"name": "분석 종류", "value": data["mode_label"], "inline": True},
        {"name": "대상", "value": data["source"], "inline": False},
        {"name": "요약", "value": data["summary"] or "—", "inline": False},
    ]
    if data["alerts"]:
        lines = [
            f"{index}. [{alert['severity']}] {alert['label']} ({alert['rule']} · {alert['count']}건) — "
            f"{alert['reason']}"
            for index, alert in enumerate(data["alerts"], start=1)
        ]
        fields.append({"name": "탐지 근거", "value": _trim("\n".join(lines), 1024), "inline": False})

    mitigations = data["mitigations"]
    if mitigations["items"]:
        lines = [
            f"• [{item['status_label']}] {item['title']}"
            + (f" — `{item['commands'][0]['command']}`" if item["commands"] else "")
            for item in mitigations["items"]
        ]
        header = (
            f"차단 권고 {mitigations['total']}건 — 대기 {mitigations['pending']} · "
            f"승인 {mitigations['approved']} · 거절 {mitigations['dismissed']}"
        )
        fields.append(
            {"name": header, "value": _trim("\n".join(lines), 1024), "inline": False}
        )

    return {
        "content": f"[HawkEye] {data['verdict']} {data['score']}/100 — {data['source']}",
        "embeds": [
            {
                "title": f"🛡️ HawkEye {data['verdict']} 알림",
                "description": data["summary"] or "요약이 없습니다.",
                "color": _DISCORD_COLORS.get(data["verdict"], 0x58A6FF),
                "fields": fields,
                "footer": {
                    "text": f"HawkEye {data['version']} · 수동 승인 전용 · {data['generated_at']}".strip()
                },
            }
        ],
    }


def _email_text(data: dict) -> str:
    lines = [
        f"제목: [HawkEye][{data['verdict']}] {data['mode_label']} — 위험도 {data['score']}/100 ({data['source']})",
        "",
        "HawkEye 방어 알림 (수동 승인 전용 · 자동 차단 없음)",
        f"대상: {data['source']}",
        f"판정: {data['verdict']} ({data['score']}/100)",
        f"분석 종류: {data['mode_label']}",
        f"생성: {data['generated_at']} (KST)",
        "",
        "요약",
        f"  {data['summary'] or '—'}",
        "",
        f"탐지 근거 {data['alert_total']}건",
    ]
    if data["alerts"]:
        for index, alert in enumerate(data["alerts"], start=1):
            lines.append(
                f"  {index}. [{alert['severity']}] {alert['label']} ({alert['rule']} · {alert['count']}건)"
            )
            lines.append(f"     - {alert['reason']}")
    else:
        lines.append("  - 기준을 넘은 탐지 근거가 없습니다.")

    mitigations = data["mitigations"]
    lines += [
        "",
        f"차단 권고 {mitigations['total']}건 — 대기 {mitigations['pending']} · "
        f"승인 {mitigations['approved']} · 거절 {mitigations['dismissed']}",
    ]
    if mitigations["items"]:
        for index, item in enumerate(mitigations["items"], start=1):
            lines.append(
                f"  {index}. ({item['id']}) {item['title']} · {item['kind_label']} · [{item['status_label']}]"
            )
            for command in item["commands"]:
                lines.append(f"       {command['label']}: {command['command']}")
    else:
        lines.append("  - 자동으로 도출된 차단 권고가 없습니다.")

    lines += [
        "",
        "※ 이 알림은 HawkEye가 보내지 않았습니다. 위 내용을 복사해 직접 전송하세요.",
        "※ 승인·거절은 로컬 대시보드 '차단 권고 · 알림' 탭에서 기록합니다.",
        f"※ {data['notice']}",
        f"※ HawkEye {data['version']}".rstrip(),
        "",
    ]
    return "\n".join(lines)


def format_alert_payload(analysis, channel: str = "slack",
                         queue: MitigationQueue | None = None) -> str:
    """알림 본문 텍스트를 만든다 (전송하지 않음).

    * `slack`   — Block Kit JSON (Webhook 에 그대로 붙여 넣는 본문)
    * `discord` — Embed JSON (Webhook 에 그대로 붙여 넣는 본문)
    * `email`   — 제목 + 본문 텍스트
    """
    name = str(channel or "").strip().lower()
    if name not in ALERT_CHANNELS:
        raise MitigationError(
            f"지원하지 않는 알림 채널입니다: {_short(name) or '(빈 값)'} — "
            "slack · discord · email 중 하나를 쓰세요."
        )
    data = alert_data(analysis, queue)
    if name == "email":
        return _email_text(data)
    if name == "slack":
        return json.dumps(_slack_payload(data), ensure_ascii=False, indent=2)
    return json.dumps(_discord_payload(data), ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# 콘솔 출력 (CLI --mitigate)
# ---------------------------------------------------------------------------
def mitigation_lines(analysis, *, limit: int = 0) -> list[str]:
    """CLI 가 그대로 찍을 수 있는 차단 권고 줄 목록."""
    proposals = build_mitigations(analysis)
    if limit:
        proposals = proposals[:limit]
    if not proposals:
        return ["    ✅ 자동으로 도출된 차단 권고가 없습니다."]
    lines: list[str] = []
    for index, item in enumerate(proposals, start=1):
        lines.append(
            f"  {index}. [{item.severity}] {item.title} "
            f"({item.kind} · {item.id}) · 대상 {item.target}"
        )
        if item.labels:
            lines.append(f"     라벨: {' · '.join(item.labels)}")
        lines.append(f"     이유: {_trim(item.reason, 300)}")
        for command in item.commands:
            lines.append(f"     {command['label']:<12} {command['command']}")
    return lines
