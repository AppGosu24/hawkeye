"""HawkEye 로그 파서.

지원 형식
---------
1. 구조화 로그(JSONL): 한 줄에 JSON 객체 하나. 필드 이름은 흔한 별칭을 폭넓게 인식한다.
2. 표준 텍스트 로그
   - sshd / auth.log  : ``Dec 14 10:20:31 host sshd[1234]: Failed password for root from 203.0.113.7 port 22 ssh2``
   - nginx / apache   : ``203.0.113.7 - - [14/Dec/2026:10:20:31 +0900] "GET /admin/ HTTP/1.1" 404 162 "-" "curl/8.4.0"``
   - ISO 접두 텍스트  : ``2026-12-14T10:20:31+09:00 Failed password for ...``

파서는 읽기만 한다. 파일을 쓰거나, 네트워크로 무엇도 보내지 않는다.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hawkeye.models import (
    KIND_AUTH_FAIL,
    KIND_AUTH_SUCCESS,
    KIND_NETWORK,
    KIND_OTHER,
    KIND_PROCESS,
    KIND_WEB,
    Event,
)

# ---------------------------------------------------------------------------
# 시각 파싱
# ---------------------------------------------------------------------------
# 로그에 시간대가 없는 경우(예: sshd syslog)의 기본 시간대.
# 한국 서버 로그를 기준으로 하며, 필요하면 이 값을 바꾸면 된다.
DEFAULT_TIMEZONE = timezone(timedelta(hours=9), "KST")

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

_NGINX_TS_RE = re.compile(
    r"^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-])(\d{2}):?(\d{2}))?$"
)
_SYSLOG_TS_RE = re.compile(r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$")

TS_KEYS = ("timestamp", "ts", "time", "@timestamp", "datetime",
           "event_time", "event.created", "date", "logged_at")


def _tz_from_offset(sign: str, hh: str, mm: str):
    offset = (int(hh) * 60 + int(mm)) * (1 if sign == "+" else -1)
    return timezone(timedelta(minutes=offset))


def parse_timestamp(value) -> datetime | None:
    """여러 표기법의 시각을 datetime으로 바꾼다. 실패하면 None.

    시간대가 없는 표기는 DEFAULT_TIMEZONE(기본 KST)으로 해석해,
    한 파일 안의 모든 이벤트가 같은 기준으로 비교되게 한다.
    """
    parsed = _parse_timestamp(value)
    if parsed is not None and parsed.tzinfo is None:
        return parsed.replace(tzinfo=DEFAULT_TIMEZONE)
    return parsed


def _parse_timestamp(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e11:      # 밀리초 단위
            seconds /= 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None

    text = str(value).strip().strip('"')
    if not text:
        return None
    if re.fullmatch(r"\d{9,13}", text):
        return _parse_timestamp(int(text))

    m = _NGINX_TS_RE.match(text)
    if m:
        day, mon, year, hh, mm, ss, sign, off_h, off_m = m.groups()
        month = _MONTHS.get(mon.lower())
        if month:
            tz = _tz_from_offset(sign, off_h, off_m) if sign else None
            try:
                return datetime(int(year), month, int(day), int(hh), int(mm), int(ss), tzinfo=tz)
            except ValueError:
                return None

    m = _SYSLOG_TS_RE.match(text)
    if m:
        mon, day, hh, mm, ss = m.groups()
        month = _MONTHS.get(mon.lower())
        if month:
            try:
                return datetime(datetime.now().year, month, int(day), int(hh), int(mm), int(ss))
            except ValueError:
                return None

    iso = text
    if iso.endswith("Z") or iso.endswith("z"):
        iso = iso[:-1] + "+00:00"
    iso = iso.replace("/", "-") if re.match(r"^\d{4}/\d{2}/\d{2}", iso) else iso
    try:
        return datetime.fromisoformat(iso)
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
                "%d %b %Y %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# JSON 레코드 → Event
# ---------------------------------------------------------------------------
IP_KEYS = ("src_ip", "source_ip", "client_ip", "ip", "remote_addr",
           "remote_ip", "source.ip", "client.ip", "source.address",
           "client.address", "src")
USER_KEYS = ("user", "username", "user.name", "account", "principal",
             "auth_user", "target_user", "user_id")
PATH_KEYS = ("path", "url", "uri", "request_uri", "target", "endpoint",
             "url.path", "http.request.uri", "request")
METHOD_KEYS = ("method", "http_method", "http.request.method", "verb")
STATUS_KEYS = ("status", "status_code", "http.response.status_code", "response_code", "code")
HOST_KEYS = ("host", "domain", "dst", "dst_host", "destination", "destination_host",
             "server_name", "hostname", "url.host", "http.host", "remote_host")
PROCESS_KEYS = ("cmdline", "command", "command_line", "process", "process.command_line",
                "process_name", "argv", "executable", "proc", "image")
UA_KEYS = ("user_agent", "ua", "http.user_agent", "agent", "useragent")
TYPE_KEYS = ("event", "event_type", "type", "action", "category", "event.action",
             "event.category", "log_type", "kind")
MSG_KEYS = ("message", "msg", "detail", "description", "text", "log")

_AUTH_WORDS = ("login", "logon", "auth", "password", "passwd", "ssh", "session",
               "signin", "sign-in", "sso", "credential", "pam")
_FAIL_WORDS = ("fail", "failed", "failure", "denied", "invalid", "reject",
               "blocked", "bad password", "incorrect")
_OK_WORDS = ("success", "succeeded", "accepted", "granted", "ok", "allowed",
             "login_ok", "pass")


def _get(record: dict, *keys):
    """여러 별칭 중 처음 발견되는 값을 돌려준다. 점 표기 중첩 키도 지원."""
    for key in keys:
        current = record
        found = True
        for part in key.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                found = False
                break
        if not found or current is None:
            continue
        if isinstance(current, dict):
            for sub in ("name", "id", "address", "email"):
                if sub in current:
                    return current[sub]
            continue
        if isinstance(current, list):
            if current:
                return current[0]
            continue
        return current
    return None


def _as_str(value) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text or None


def _as_int(value) -> int | None:
    text = _as_str(value)
    if text is None:
        return None
    m = re.search(r"\b(\d{3})\b", text)
    if m:
        return int(m.group(1))
    if text.isdigit():
        return int(text)
    return None


def _split_request(value: str | None) -> tuple[str | None, str | None]:
    """'GET /admin/x HTTP/1.1' 또는 전체 URL을 (메서드, 경로)로 나눈다."""
    if not value:
        return None, None
    text = value.strip()
    method = None
    m = re.match(r"^([A-Z]{3,8})\s+(\S+)", text)
    if m:
        method, text = m.group(1), m.group(2)
    return method, text


def _split_url(value: str | None) -> tuple[str | None, str | None]:
    """URL에서 (호스트, 경로)를 뽑는다."""
    if not value:
        return None, None
    text = value.strip()
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/\s]+)(\S*)?$", text)
    if m:
        return m.group(1).split("@")[-1].split(":")[0], (m.group(2) or "/")
    return None, text


def _looks_auth(text: str) -> bool:
    return any(word in text for word in _AUTH_WORDS)


def _classify_record(record: dict) -> str:
    type_text = " ".join(
        str(_get(record, key) or "") for key in TYPE_KEYS
    ).lower()
    flat = " ".join(
        str(v) for v in record.values() if isinstance(v, (str, int, float))
    ).lower()
    probe = f"{type_text} {flat}"

    if _get(record, *PROCESS_KEYS) is not None and _get(record, "path", "url", "uri") is None:
        return KIND_PROCESS

    auth_context = _looks_auth(probe)
    if auth_context and any(word in probe for word in _FAIL_WORDS):
        return KIND_AUTH_FAIL
    if auth_context and any(word in probe for word in _OK_WORDS):
        # 'password' 가 들어간 일반 웹 요청(/password-reset 등)은 웹으로 둔다.
        if _get(record, "path", "url", "uri", "request") is None:
            return KIND_AUTH_SUCCESS

    if _get(record, *PATH_KEYS) is not None:
        return KIND_WEB
    if any(word in probe for word in ("http", "request", "access", "web")):
        return KIND_WEB
    if any(word in probe for word in ("dns", "connect", "outbound", "egress",
                                      "network", "flow", "socket", "proxy")):
        return KIND_NETWORK
    return KIND_OTHER


def _event_from_record(record: dict, raw: str, line_no: int) -> Event:
    kind = _classify_record(record)

    raw_path = _as_str(_get(record, *PATH_KEYS))
    method = _as_str(_get(record, *METHOD_KEYS))
    path_method, path = _split_request(raw_path)
    method = method or path_method

    url_host, maybe_path = _split_url(path)
    if url_host:
        path = maybe_path

    host = _as_str(_get(record, *HOST_KEYS)) or url_host
    if host:
        host = host.split(":")[0].lower()

    process = _as_str(_get(record, *PROCESS_KEYS))
    if isinstance(process, dict):
        process = None

    event = Event(
        line_no=line_no,
        raw=raw,
        ts=parse_timestamp(_get(record, *TS_KEYS)),
        kind=kind,
        src_ip=_as_str(_get(record, *IP_KEYS)),
        user=_as_str(_get(record, *USER_KEYS)),
        method=method,
        path=path,
        status=_as_int(_get(record, *STATUS_KEYS)),
        host=host,
        process=process,
        ua=_as_str(_get(record, *UA_KEYS)),
    )

    # 분류되지 않았지만 message 안에 인증 로그 문장이 들어 있는 경우
    if kind == KIND_OTHER:
        message = _as_str(_get(record, *MSG_KEYS))
        auth_event = _auth_from_message(message, event)
        if auth_event is not None:
            return auth_event
    return event


# ---------------------------------------------------------------------------
# 텍스트 로그
# ---------------------------------------------------------------------------
_NGINX_RE = re.compile(
    r'^(?P<ip>[0-9A-Fa-f:.]+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]{3,8})\s+(?P<path>[^\s"]+)(?:\s+[^"]*)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[A-Za-z0-9_.\-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

_ISO_PREFIX_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.*)$"
)

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_USER_FROM_RE = re.compile(r"for (?:invalid user )?(?P<user>[^\s]+) from (?P<ip>\S+)")


def _auth_from_message(message: str | None, base: Event) -> Event | None:
    """sshd 스타일 문장에서 인증 이벤트를 만든다."""
    if not message:
        return None
    text = message.strip()
    lowered = text.lower()

    if "failed password" in lowered or "failed publickey" in lowered \
            or "authentication failure" in lowered or "invalid user" in lowered \
            or "failed keyboard" in lowered:
        user_match = re.search(r"user[= ](?P<user>[^\s,;]+)", text, re.IGNORECASE)
        from_match = _USER_FROM_RE.search(text)
        ip = from_match.group("ip") if from_match else None
        if ip is None:
            ip_match = _IP_RE.search(text)
            ip = ip_match.group(1) if ip_match else None
        user = None
        if from_match:
            user = from_match.group("user")
        if user is None and user_match:
            user = user_match.group("user")
        base.kind = KIND_AUTH_FAIL
        base.user = (user or base.user)
        base.src_ip = ip or base.src_ip
        return base

    if "accepted " in lowered or "session opened for user" in lowered:
        from_match = _USER_FROM_RE.search(text)
        ip = from_match.group("ip") if from_match else None
        if ip is None:
            ip_match = _IP_RE.search(text)
            ip = ip_match.group(1) if ip_match else None
        base.kind = KIND_AUTH_SUCCESS
        if from_match:
            base.user = from_match.group("user")
        base.src_ip = ip or base.src_ip
        return base

    return None


def _event_from_nginx(match: re.Match, raw: str, line_no: int) -> Event:
    status = int(match.group("status"))
    return Event(
        line_no=line_no,
        raw=raw,
        ts=parse_timestamp(match.group("ts")),
        kind=KIND_WEB,
        src_ip=match.group("ip"),
        method=match.group("method"),
        path=match.group("path"),
        status=status,
        ua=match.group("ua"),
    )


def _event_from_syslog(match: re.Match, raw: str, line_no: int) -> Event:
    message = match.group("msg")
    event = Event(
        line_no=line_no,
        raw=raw,
        ts=parse_timestamp(match.group("ts")),
        kind=KIND_OTHER,
    )
    auth_event = _auth_from_message(message, event)
    if auth_event is not None:
        return auth_event
    ip_match = _IP_RE.search(message)
    if ip_match:
        event.src_ip = ip_match.group(1)
    if re.search(r"\b(exec|cmdline|command|process)\b", message, re.IGNORECASE):
        event.kind = KIND_PROCESS
        event.process = message
    elif re.search(r"\b(connect|outbound|dns|curl|wget)\b", message, re.IGNORECASE):
        event.kind = KIND_NETWORK
    return event


def parse_text_line(raw: str, line_no: int) -> Event | None:
    """한 줄을 해석한다. 해석할 수 없으면 None."""
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        return None

    if stripped.startswith("{"):
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError:
            record = None
        if isinstance(record, dict):
            return _event_from_record(record, raw, line_no)

    match = _NGINX_RE.match(stripped)
    if match:
        return _event_from_nginx(match, raw, line_no)

    match = _SYSLOG_RE.match(stripped)
    if match:
        return _event_from_syslog(match, raw, line_no)

    match = _ISO_PREFIX_RE.match(stripped)
    if match:
        rest = match.group("rest")
        event = Event(
            line_no=line_no,
            raw=raw,
            ts=parse_timestamp(match.group("ts")),
            kind=KIND_OTHER,
        )
        auth_event = _auth_from_message(rest, event)
        if auth_event is not None:
            return auth_event
        ip_match = _IP_RE.search(rest)
        if ip_match:
            event.src_ip = ip_match.group(1)
        request_match = re.search(r'"(?P<method>[A-Z]{3,8})\s+(?P<path>\S+)', rest)
        if request_match:
            event.kind = KIND_WEB
            event.method = request_match.group("method")
            event.path = request_match.group("path")
            status_match = re.search(r'"\s+(\d{3})\b', rest)
            if status_match:
                event.status = int(status_match.group(1))
            return event
        if re.search(r"\b(exec|cmdline|command|process)\b", rest, re.IGNORECASE):
            event.kind = KIND_PROCESS
            event.process = rest
            return event
        if re.search(r"\b(connect|outbound|dns|curl|wget|http)\b", rest, re.IGNORECASE):
            event.kind = KIND_NETWORK
            return event
        return event

    return None


def parse_text(text: str) -> tuple[list[Event], list[str]]:
    """텍스트 전체를 (이벤트 목록, 해석 실패 줄 목록)으로 바꾼다."""
    events: list[Event] = []
    unparsed: list[str] = []
    for index, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        if raw.lstrip().startswith("#"):
            continue
        event = parse_text_line(raw, index)
        if event is None:
            unparsed.append(raw)
        else:
            events.append(event)
    return events, unparsed


def parse_file(path: str | Path) -> tuple[list[Event], list[str]]:
    """로그 파일을 읽어 (이벤트 목록, 해석 실패 줄 목록)을 돌려준다."""
    file_path = Path(path)
    data = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_text(data)
