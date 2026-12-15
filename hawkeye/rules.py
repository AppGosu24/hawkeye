"""HawkEye 보안 룰 엔진 (3단계): Sigma · YARA 하위 집합 파서·평가기.

표준 라이브러리만 쓴다. `PyYAML` 이나 `yara-python` 같은 외부 패키지가 없어도
Sigma(YAML) 룰과 YARA 룰을 읽어 로그 이벤트에 적용할 수 있게 만든 **순수 파이썬**
구현이다.

역할
----
- Sigma 룰: `detection` 의 필드 매칭(+`|contains` 등 수정자)과 `condition` 식을
  HawkEye 의 정규화 이벤트 필드(`ip`/`user`/`path`/`status`/`process`/`message` …)에 적용한다.
- YARA 룰: `strings`(문자열·정규식·16진수)와 `condition` 식을 로그 **한 줄** 단위로 적용한다.

안전 원칙
---------
- 방어 전용: 룰은 이미 수집된 로그를 '읽어서' 판정하는 데만 쓰인다.
  스캔·공격·역추적 기능은 없다.
- 읽기 전용: 룰 파일을 읽기만 한다. 룰을 디스크에 쓰지 않는다
  (웹 대시보드에서 추가한 룰도 서버 메모리에만 남는다).
- 로컬 전용: 어떤 네트워크 통신도 하지 않는다.
- 문법 오류는 예외 대신 한국어 메시지(줄 번호 포함)로 돌려주고, 한 파일이
  깨져도 나머지 룰·분석은 계속 진행한다.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Sequence

from hawkeye.models import (
    KIND_AUTH_FAIL,
    KIND_AUTH_SUCCESS,
    KIND_NETWORK,
    KIND_OTHER,
    KIND_PROCESS,
    KIND_WEB,
    SEVERITY_CAUTION,
    SEVERITY_DANGER,
    SEVERITY_INFO,
    Event,
)

# ---------------------------------------------------------------------------
# 공용 상수
# ---------------------------------------------------------------------------
DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
RULE_SUFFIXES = (".yml", ".yaml", ".yar", ".yara")
MAX_RULES = 200                      # 메모리에 올리는 룰 최대 개수
MAX_RULE_TEXT_BYTES = 256 * 1024     # 룰 텍스트 한 번에 받는 최대 크기 (256KB)

# 심각도(level) → HawkEye 3단계 등급/점수
# 점수와 등급이 어긋나지 않게 models.severity_for_score 의 30/70 경계와 맞춘다.
_LEVEL_ALIASES = {
    "critical": "critical", "치명": "critical", "심각": "critical",
    "high": "high", "높음": "high", "상": "high",
    "medium": "medium", "moderate": "medium", "보통": "medium", "중": "medium",
    "low": "low", "낮음": "low", "하": "low",
    "informational": "informational", "info": "informational",
    "참고": "informational", "정보": "informational",
}
LEVEL_SEVERITY = {
    "critical": SEVERITY_DANGER,
    "high": SEVERITY_DANGER,
    "medium": SEVERITY_CAUTION,
    "low": SEVERITY_INFO,
    "informational": SEVERITY_INFO,
}
LEVEL_SCORE = {
    "critical": 85,
    "high": 75,
    "medium": 50,
    "low": 25,
    "informational": 10,
}
LEVEL_KO = {
    "critical": "치명",
    "high": "높음",
    "medium": "보통",
    "low": "낮음",
    "informational": "참고",
}


def normalize_level(value: object, default: str = "medium") -> str:
    """`critical`/`high`/`치명` 같은 표기를 표준 level 로 바꾼다."""
    if value is None:
        return default
    key = str(value).strip().lower()
    return _LEVEL_ALIASES.get(key, default)


# ---------------------------------------------------------------------------
# 오류
# ---------------------------------------------------------------------------
class RuleError(Exception):
    """사용자에게 그대로 보여 줄 수 있는 룰 문법 오류 (한국어)."""

    def __init__(self, message: str, *, line: int | None = None, source: str | None = None) -> None:
        self.message = message
        self.line = line
        self.source = source
        super().__init__(self.__str__())

    def __str__(self) -> str:  # pragma: no cover - 표시용
        parts = []
        if self.source:
            parts.append(str(self.source))
        if self.line:
            parts.append(f"줄 {self.line}")
        prefix = " · ".join(parts)
        return f"{prefix} — {self.message}" if prefix else self.message


@dataclass(frozen=True)
class RuleIssue:
    """룰 하나를 건너뛴 이유 (분석은 계속 진행한다)."""

    source: str
    message: str
    line: int | None = None

    def __str__(self) -> str:
        where = self.source or "<메모리>"
        if self.line:
            where = f"{where} · 줄 {self.line}"
        return f"{where} — {self.message}"

    def to_dict(self) -> dict:
        return {"source": self.source, "message": self.message, "line": self.line}


# ---------------------------------------------------------------------------
# 아주 작은 YAML 하위 집합 파서 (Sigma 룰용)
#   - 블록 매핑 / 블록 목록 / 인라인 목록·매핑 / 따옴표 문자열 / 블록 스칼라(|, >)
#   - 주석(#) 처리. 탭 들여쓰기는 오류로 알려 준다.
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _YamlLine:
    indent: int
    text: str
    no: int


def _strip_yaml_comment(text: str) -> str:
    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or text[i - 1] in " \t"):
            break
        out.append(ch)
        i += 1
    return "".join(out).rstrip()


def _yaml_lines(text: str, source: str) -> list[_YamlLine]:
    lines: list[_YamlLine] = []
    for no, raw in enumerate(text.splitlines(), start=1):
        leading = raw[: len(raw) - len(raw.lstrip())]
        if "\t" in leading:
            raise RuleError("들여쓰기에 탭(TAB)을 쓸 수 없습니다. 공백으로 바꾸세요.", line=no, source=source)
        stripped = _strip_yaml_comment(raw)
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append(_YamlLine(indent, stripped.strip(), no))
    return lines


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """따옴표·괄호 안을 건너뛰며 최상위 구분자로 나눈다."""
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    depth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            current.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(text):
                current.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            current.append(ch)
            i += 1
            continue
        if ch in "[{(":
            depth += 1
            current.append(ch)
            i += 1
            continue
        if ch in "]})":
            depth -= 1
            current.append(ch)
            i += 1
            continue
        if ch == sep and depth == 0:
            parts.append("".join(current).strip())
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    tail = "".join(current).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _unquote(text: str, no: int, source: str) -> str:
    text = text.strip()
    if len(text) < 2 or text[0] not in "'\"" or text[-1] != text[0]:
        raise RuleError(f"따옴표가 올바르게 닫히지 않았습니다: {text[:40]}", line=no, source=source)
    body = text[1:-1]
    if text[0] == "'":
        return body.replace("''", "'")
    out: list[str] = []
    i = 0
    escapes = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "/": "/", " ": " "}
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt == "x" and i + 3 < len(body):
                try:
                    out.append(chr(int(body[i + 2:i + 4], 16)))
                except ValueError:
                    out.append(ch)
                    out.append(nxt)
                    i += 2
                    continue
                i += 4
                continue
            out.append(escapes.get(nxt, nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_inline_list(text: str, no: int, source: str) -> list:
    if not text.rstrip().endswith("]"):
        raise RuleError(f"인라인 목록이 ']' 로 닫히지 않았습니다: {text[:40]}", line=no, source=source)
    inner = text.strip()[1:-1].strip()
    if not inner:
        return []
    return [_parse_scalar(part, no, source) for part in _split_top_level(inner)]


def _parse_inline_map(text: str, no: int, source: str) -> dict:
    if not text.rstrip().endswith("}"):
        raise RuleError(f"인라인 매핑이 '}}' 로 닫히지 않았습니다: {text[:40]}", line=no, source=source)
    inner = text.strip()[1:-1].strip()
    result: dict = {}
    if not inner:
        return result
    for part in _split_top_level(inner):
        if ":" not in part:
            raise RuleError(f"인라인 매핑에 ':' 가 없습니다: {part[:40]}", line=no, source=source)
        key, value = part.split(":", 1)
        result[key.strip().strip("'\"")] = _parse_scalar(value.strip(), no, source)
    return result


def _parse_scalar(text: str, no: int, source: str):
    text = text.strip()
    if not text:
        return None
    if text[0] in "'\"":
        return _unquote(text, no, source)
    if text[0] == "[":
        return _parse_inline_list(text, no, source)
    if text[0] == "{":
        return _parse_inline_map(text, no, source)
    lowered = text.lower()
    if lowered in ("null", "~"):
        return None
    if lowered in ("true", "false"):
        return lowered == "true"
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def _split_key(text: str, no: int, source: str) -> tuple[str, str | None]:
    index = text.find(":")
    if index <= 0:
        raise RuleError(f"'키: 값' 형태가 아닙니다: {text[:40]}", line=no, source=source)
    key = text[:index].strip().strip("'\"")
    rest = text[index + 1:].strip()
    return key, (rest or None)


def _parse_block(lines: list[_YamlLine], start: int, indent: int, source: str):
    if start >= len(lines) or lines[start].indent < indent:
        return None, start
    if lines[start].text == "-" or lines[start].text.startswith("- "):
        return _parse_list(lines, start, lines[start].indent, source)
    return _parse_map(lines, start, lines[start].indent, source)


def _parse_map(lines: list[_YamlLine], start: int, indent: int, source: str):
    result: dict = {}
    i = start
    while i < len(lines):
        line = lines[i]
        if line.indent < indent:
            break
        if line.indent > indent:
            raise RuleError(
                f"들여쓰기가 올바르지 않습니다: '{line.text[:40]}'", line=line.no, source=source
            )
        if line.text == "-" or line.text.startswith("- "):
            raise RuleError("목록 항목(-)의 들여쓰기를 확인하세요.", line=line.no, source=source)
        key, rest = _split_key(line.text, line.no, source)
        if rest is None:
            if i + 1 < len(lines) and lines[i + 1].indent > indent:
                value, i = _parse_block(lines, i + 1, lines[i + 1].indent, source)
            else:
                value = None
                i += 1
        elif rest[:1] in ("|", ">"):
            value, i = _parse_block_scalar(lines, i + 1, indent, rest, source)
        else:
            value = _parse_scalar(rest, line.no, source)
            i += 1
        if key in result:
            raise RuleError(f"같은 키가 두 번 나옵니다: '{key}'", line=line.no, source=source)
        result[key] = value
    return result, i


def _parse_block_scalar(lines: list[_YamlLine], start: int, indent: int, marker: str, source: str):
    style = marker[0]
    chomp = "-" if "-" in marker[1:] else ""
    collected: list[tuple[int, str]] = []
    i = start
    base: int | None = None
    while i < len(lines) and lines[i].indent > indent:
        if base is None:
            base = lines[i].indent
        collected.append((lines[i].indent, lines[i].text))
        i += 1
    if not collected:
        return "", i
    if style == "|":
        text = "\n".join(" " * max(0, ind - (base or 0)) + body for ind, body in collected)
    else:
        text = " ".join(body for _, body in collected)
    if chomp != "-":
        text += "\n"
    return text.rstrip("\n") if chomp == "-" else text.strip(), i


def _parse_list(lines: list[_YamlLine], start: int, indent: int, source: str):
    items: list = []
    i = start
    while i < len(lines):
        line = lines[i]
        if line.indent < indent:
            break
        if line.indent > indent:
            raise RuleError(
                f"목록 항목의 들여쓰기가 올바르지 않습니다: '{line.text[:40]}'", line=line.no, source=source
            )
        if not (line.text == "-" or line.text.startswith("- ")):
            raise RuleError(f"목록 항목(-)이 아닙니다: '{line.text[:40]}'", line=line.no, source=source)
        body = line.text[1:].strip()
        if not body:
            if i + 1 < len(lines) and lines[i + 1].indent > indent:
                value, i = _parse_block(lines, i + 1, lines[i + 1].indent, source)
                items.append(value)
            else:
                items.append(None)
                i += 1
            continue
        if re.match(r"^[^\s:][^:]*:(?:\s|$)", body):
            sub = [_YamlLine(indent + 2, body, line.no)]
            j = i + 1
            while j < len(lines) and lines[j].indent > indent:
                sub.append(lines[j])
                j += 1
            value, _ = _parse_map(sub, 0, indent + 2, source)
            items.append(value)
            i = j
            continue
        items.append(_parse_scalar(body, line.no, source))
        i += 1
    return items, i


def parse_yaml(text: str, source: str = "<메모리>") -> object:
    """YAML 하위 집합을 파이썬 객체로 바꾼다. 문법 오류는 `RuleError`."""
    lines = _yaml_lines(text, source)
    if not lines:
        raise RuleError("룰 내용이 비어 있습니다.", source=source)
    value, index = _parse_block(lines, 0, lines[0].indent, source)
    if index < len(lines):
        line = lines[index]
        raise RuleError(f"해석하지 못한 줄입니다: '{line.text[:40]}'", line=line.no, source=source)
    return value


# ---------------------------------------------------------------------------
# 이벤트 필드 매핑 (Sigma 필드 이름 → HawkEye 이벤트 값)
# ---------------------------------------------------------------------------
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "ip": ("ip", "src_ip", "source_ip", "client_ip", "remote_addr", "remote_ip",
           "src", "source.address", "client.address"),
    "user": ("user", "username", "user.name", "account", "principal", "auth_user", "target_user"),
    "path": ("path", "uri", "url", "request", "request_uri", "target", "endpoint",
             "url.path", "http.request.uri"),
    "method": ("method", "http_method", "http.request.method", "verb"),
    "status": ("status", "status_code", "http.response.status_code", "code", "response_code"),
    "host": ("host", "domain", "dst", "destination", "server_name", "hostname",
             "url.host", "http.host"),
    "process": ("process", "cmdline", "command", "command_line", "process.command_line",
                "process_name", "image", "executable", "argv"),
    "ua": ("ua", "user_agent", "http.user_agent", "agent"),
    "message": ("message", "msg", "detail", "description", "text", "log"),
    "raw": ("raw", "line", "log_line"),
    "event": ("event", "event_type", "type", "action", "kind", "category"),
}

_KIND_TOKENS: dict[str, tuple[str, ...]] = {
    KIND_AUTH_FAIL: ("auth_fail", "login_failed", "authentication_failure"),
    KIND_AUTH_SUCCESS: ("auth_success", "login_success", "authentication_success"),
    KIND_WEB: ("web_request", "http_request", "web"),
    KIND_PROCESS: ("process", "process_start", "process_creation"),
    KIND_NETWORK: ("network", "http_outbound", "outbound", "exfiltration"),
    KIND_OTHER: ("other",),
}

# Sigma 룰에서 자주 쓰는 별칭이 아닌 필드도 대소문자만 무시하고 찾을 수 있게 한다.


def event_field_map(event: Event) -> dict[str, tuple[str, ...]]:
    """이벤트 하나를 '필드 이름 → 값들' 사전으로 바꾼다 (대소문자 무시 별칭 포함)."""
    raw = event.raw.rstrip("\r\n")
    base: dict[str, str] = {}
    if event.src_ip:
        base["ip"] = event.src_ip
    if event.user:
        base["user"] = event.user
    if event.path:
        base["path"] = event.path
    if event.method:
        base["method"] = event.method
    if event.status is not None:
        base["status"] = str(event.status)
    if event.host:
        base["host"] = event.host
    if event.process:
        base["process"] = event.process
    if event.ua:
        base["ua"] = event.ua
    base["message"] = raw
    base["raw"] = raw

    fields: dict[str, tuple[str, ...]] = {}
    for group, aliases in _FIELD_ALIASES.items():
        if group == "event":
            continue
        value = base.get(group)
        if value is None:
            continue
        for alias in aliases:
            fields[alias] = (value,)
    tokens = _KIND_TOKENS.get(event.kind, (event.kind,))
    for alias in _FIELD_ALIASES["event"]:
        fields[alias] = tokens
    return fields


# ---------------------------------------------------------------------------
# 값 매칭 (Sigma 수정자)
# ---------------------------------------------------------------------------
_SUPPORTED_MODIFIERS = ("contains", "startswith", "endswith", "re", "all", "exists", "cidr")


def _wildcard_regex(pattern: str, mods: Sequence[str]) -> re.Pattern:
    escaped = re.escape(pattern)
    escaped = escaped.replace("\\*", ".*").replace("\\?", ".")
    if "contains" in mods:
        body = escaped
    elif "startswith" in mods:
        body = "^" + escaped
    elif "endswith" in mods:
        body = escaped + "$"
    else:
        body = "^" + escaped + "$"
    return re.compile(body, re.IGNORECASE | re.DOTALL)


def _value_text(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    return str(value)


def _make_value_matcher(mods: Sequence[str], value: object, source: str) -> Callable[[tuple[str, ...]], bool]:
    """값 하나를 검사하는 함수 (필드 값들 중 하나라도 맞으면 True).

    정규식·CIDR 은 파싱 단계에서 미리 컴파일해, 잘못된 룰을 불러올 때 바로 알린다.
    """
    if "re" in mods:
        pattern = _value_text(value)
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise RuleError(f"정규식이 올바르지 않습니다: {exc}", source=source) from None
        return lambda targets: any(regex.search(target) for target in targets)

    if "cidr" in mods:
        text = _value_text(value)
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise RuleError(f"CIDR 표기가 올바르지 않습니다: {text}", source=source) from None

        def cidr_matcher(targets: tuple[str, ...]) -> bool:
            for target in targets:
                try:
                    if ipaddress.ip_address(target) in network:
                        return True
                except ValueError:
                    continue
            return False

        return cidr_matcher

    regex = _wildcard_regex(_value_text(value), mods)
    return lambda targets: any(regex.search(target) for target in targets)


def _compile_field_match(spec: str, value: object, source: str) -> Callable[[dict, str], bool]:
    parts = [part.strip() for part in str(spec).split("|")]
    field_name = parts[0].strip()
    mods = [part.lower() for part in parts[1:] if part]
    if not field_name:
        raise RuleError("매칭 항목에 필드 이름이 비어 있습니다.", source=source)
    unsupported = [mod for mod in mods if mod not in _SUPPORTED_MODIFIERS]
    if unsupported:
        raise RuleError(
            f"지원하지 않는 Sigma 수정자입니다: |{unsupported[0]} "
            f"(지원: {', '.join('|' + m for m in _SUPPORTED_MODIFIERS)})",
            source=source,
        )
    field_key = field_name.lower()

    if "exists" in mods:
        want = bool(value) if not isinstance(value, list) else bool(value[0] if value else True)

        def exists_matcher(fields: dict, _raw: str) -> bool:
            return (field_key in fields) == want

        return exists_matcher

    values = value if isinstance(value, list) else [value]
    if not values:
        raise RuleError(f"'{field_name}' 필드의 비교 값이 비어 있습니다.", source=source)
    matchers = [_make_value_matcher(mods, item, source) for item in values]
    require_all = "all" in mods
    combine = all if require_all else any

    def matcher(fields: dict, _raw: str) -> bool:
        targets = fields.get(field_key)
        if not targets:
            return False
        return combine(check(targets) for check in matchers)

    return matcher


def _compile_detection(name: str, value: object, source: str) -> Callable[[dict, str], bool]:
    """Sigma 의 탐지 항목 하나(`selection`, `filter_...`)를 검사 함수로 바꾼다."""
    if isinstance(value, dict):
        if not value:
            raise RuleError(f"'{name}' 탐지 항목이 비어 있습니다.", source=source)
        matchers = [_compile_field_match(spec, item, source) for spec, item in value.items()]

        def dict_matcher(fields: dict, raw: str) -> bool:
            return all(matcher(fields, raw) for matcher in matchers)

        return dict_matcher

    if isinstance(value, list):
        if not value:
            raise RuleError(f"'{name}' 탐지 항목이 비어 있습니다.", source=source)
        if all(isinstance(item, dict) for item in value):
            group = [_compile_detection(name, item, source) for item in value]

            def any_dict_matcher(fields: dict, raw: str) -> bool:
                return any(matcher(fields, raw) for matcher in group)

            return any_dict_matcher
        keywords = [_wildcard_regex(_value_text(item), ("contains",)) for item in value]

        def keyword_list_matcher(fields: dict, raw: str) -> bool:
            haystack = _search_text(fields, raw)
            return any(regex.search(haystack) for regex in keywords)

        return keyword_list_matcher

    if isinstance(value, str):
        regex = _wildcard_regex(value, ("contains",))

        def keyword_matcher(fields: dict, raw: str) -> bool:
            return bool(regex.search(_search_text(fields, raw)))

        return keyword_matcher

    raise RuleError(f"'{name}' 탐지 항목의 형식({type(value).__name__})을 알 수 없습니다.", source=source)


def _search_text(fields: dict, raw: str) -> str:
    """키워드 검색용 텍스트 (원본 로그 한 줄 + 파싱된 필드 값)."""
    extra = [fields[key][0] for key in ("path", "process", "host", "user") if key in fields]
    return raw if not extra else raw + " " + " ".join(extra)


# ---------------------------------------------------------------------------
# condition 식 파서 (Sigma / YARA 공용)
# ---------------------------------------------------------------------------
_COND_TOKEN_RE = re.compile(r"\s*(>=|<=|==|!=|\(|\)|\$[A-Za-z0-9_]*\*?|#[A-Za-z0-9_]+|[A-Za-z0-9_.\-]+\*?|\*|>|<|\|)")

_COUNT_OPS = {
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
}


def _tokenize_condition(expr: str, source: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    text = expr.strip()
    while pos < len(text):
        match = _COND_TOKEN_RE.match(text, pos)
        if not match or match.end() == pos:
            snippet = text[pos:pos + 12]
            raise RuleError(f"조건식에 해석할 수 없는 부분이 있습니다: '{snippet}'", source=source)
        tokens.append(match.group(1))
        pos = match.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    if not tokens:
        raise RuleError("조건식이 비어 있습니다.", source=source)
    return tokens


class _ConditionParser:
    """`and`/`or`/`not`/괄호/`N of ...` 를 지원하는 작은 재귀 하강 파서."""

    def __init__(self, tokens: list[str], names: Sequence[str], source: str, *, style: str) -> None:
        self.tokens = tokens
        self.names = list(names)
        self.source = source
        self.style = style          # "sigma" | "yara"
        self.pos = 0

    # -- 도우미 -----------------------------------------------------------
    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def peek_lower(self) -> str | None:
        token = self.peek()
        return token.lower() if token is not None else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise RuleError("조건식이 예상보다 일찍 끝났습니다.", source=self.source)
        self.pos += 1
        return token

    def expect(self, value: str) -> None:
        token = self.take()
        if token != value:
            raise RuleError(f"조건식에 '{value}' 가 필요합니다 (지금: '{token}')", source=self.source)

    # -- 문법 -------------------------------------------------------------
    def parse(self):
        node = self.parse_or()
        leftover = self.peek()
        if leftover is not None:
            raise RuleError(f"조건식 뒤에 남는 표현이 있습니다: '{leftover}'", source=self.source)
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek_lower() == "or":
            self.pos += 1
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek_lower() == "and":
            self.pos += 1
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek_lower() == "not":
            self.pos += 1
            return ("not", self.parse_not())
        return self.parse_primary()

    def _is_quantifier(self) -> bool:
        token = self.peek_lower()
        if token is None:
            return False
        if token not in ("any", "all") and not token.isdigit():
            return False
        nxt = self.tokens[self.pos + 1].lower() if self.pos + 1 < len(self.tokens) else None
        return nxt == "of"

    def parse_primary(self):
        token = self.peek()
        if token is None:
            raise RuleError("조건식이 예상보다 일찍 끝났습니다.", source=self.source)
        if token == "(":
            self.pos += 1
            node = self.parse_or()
            if self.peek() != ")":
                raise RuleError("조건식의 괄호 '(' 가 닫히지 않았습니다.", source=self.source)
            self.pos += 1
            return node
        if token == ")":
            raise RuleError("조건식에 짝이 맞지 않는 ')' 가 있습니다.", source=self.source)
        if self._is_quantifier():
            prefix = self.take().lower()
            self.expect("of")
            return self._quantified(prefix)
        if token.startswith("#") and self.style == "yara":
            return self._count_compare()
        if token.startswith("$"):
            name = self.take()
            if name.endswith("*"):
                raise RuleError("'$prefix*' 는 'N of ($prefix*)' 형태로만 쓸 수 있습니다.", source=self.source)
            if name == "$":
                raise RuleError("이름 없는 문자열($)은 조건식에서 쓸 수 없습니다.", source=self.source)
            if name not in self.names:
                raise RuleError(f"조건식이 가리키는 문자열 '{name}' 이(가) strings 에 없습니다.", source=self.source)
            return ("ref", name)
        lowered = token.lower()
        if lowered in ("true", "false"):
            self.pos += 1
            return ("const", lowered == "true")
        if re.fullmatch(r"[A-Za-z0-9_.\-]+\*?", token) and self.style == "sigma":
            self.pos += 1
            if token.endswith("*"):
                raise RuleError(
                    f"'*' 는 'N of {token}' 처럼 'of' 와 함께 써야 합니다.", source=self.source
                )
            if token not in self.names:
                raise RuleError(
                    f"조건식이 가리키는 탐지 항목 '{token}' 이(가) detection 에 없습니다.", source=self.source
                )
            return ("ref", token)
        raise RuleError(f"조건식에 알 수 없는 표현이 있습니다: '{token}'", source=self.source)

    def _name_set(self, token: str) -> list[str]:
        if token.startswith("$") and self.style == "yara":
            if token.endswith("*"):
                prefix = token[:-1]
                matched = [name for name in self.names if name.startswith(prefix)]
                if not matched:
                    raise RuleError(f"'{token}' 에 해당하는 문자열이 없습니다.", source=self.source)
                return matched
            if token not in self.names:
                raise RuleError(f"'{token}' 이(가) strings 에 없습니다.", source=self.source)
            return [token]
        if self.style == "sigma":
            if token.endswith("*"):
                prefix = token[:-1]
                matched = [name for name in self.names if name.startswith(prefix)]
                if not matched:
                    raise RuleError(f"'{token}' 에 해당하는 탐지 항목이 없습니다.", source=self.source)
                return matched
            if token not in self.names:
                raise RuleError(f"'{token}' 이(가) detection 에 없습니다.", source=self.source)
            return [token]
        raise RuleError(f"'of' 뒤의 대상 '{token}' 을(를) 해석할 수 없습니다.", source=self.source)

    def _quantified(self, prefix: str):
        token = self.peek()
        if token is None:
            raise RuleError("'of' 뒤에 올 대상이 없습니다.", source=self.source)
        if token.lower() == "them":
            self.pos += 1
            names = list(self.names)
            if not names:
                raise RuleError("'them' 이 가리킬 항목이 없습니다.", source=self.source)
        elif token == "(":
            self.pos += 1
            inner = self.take()
            names = self._name_set(inner)
            if self.peek() != ")":
                raise RuleError("'of (' 의 괄호가 닫히지 않았습니다.", source=self.source)
            self.pos += 1
        else:
            self.pos += 1
            names = self._name_set(token)
        if prefix == "any":
            return ("count", tuple(names), 1)
        if prefix == "all":
            return ("count", tuple(names), len(names))
        try:
            needed = int(prefix)
        except ValueError:
            raise RuleError(f"'N of' 의 N 이 올바르지 않습니다: '{prefix}'", source=self.source) from None
        if needed < 1:
            raise RuleError("'N of' 의 N 은 1 이상이어야 합니다.", source=self.source)
        return ("count", tuple(names), needed)

    def _count_compare(self):
        token = self.take()
        name = "$" + token[1:]
        if name not in self.names:
            raise RuleError(f"'{token}' 이(가) strings 에 없습니다.", source=self.source)
        op = self.take()
        if op not in _COUNT_OPS:
            raise RuleError(f"'{name}' 뒤에 비교 연산자가 필요합니다 (지금: '{op}')", source=self.source)
        value_token = self.take()
        try:
            value = int(value_token)
        except ValueError:
            raise RuleError(f"비교할 숫자가 아닙니다: '{value_token}'", source=self.source) from None
        return ("count_cmp", name, op, value)


def _eval_condition(node, results: dict[str, bool], counts: dict[str, int] | None = None) -> bool:
    op = node[0]
    if op == "and":
        return _eval_condition(node[1], results, counts) and _eval_condition(node[2], results, counts)
    if op == "or":
        return _eval_condition(node[1], results, counts) or _eval_condition(node[2], results, counts)
    if op == "not":
        return not _eval_condition(node[1], results, counts)
    if op == "const":
        return bool(node[1])
    if op == "ref":
        return bool(results.get(node[1]))
    if op == "count":
        names, needed = node[1], node[2]
        return sum(1 for name in names if results.get(name)) >= needed
    if op == "count_cmp":
        _, name, comparison, value = node
        actual = (counts or {}).get(name, 0)
        return _COUNT_OPS[comparison](actual, value)
    raise RuleError(f"조건식 노드를 해석할 수 없습니다: {op}")


# ---------------------------------------------------------------------------
# 룰 모델
# ---------------------------------------------------------------------------
@dataclass
class RuleMatch:
    """룰 하나가 이벤트 하나에 일치한 결과."""

    event: Event
    details: tuple[str, ...] = ()


@dataclass
class Rule:
    """Sigma 또는 YARA 룰 하나 (컴파일된 검사 함수 포함)."""

    kind: str                     # "Sigma" | "YARA"
    name: str                     # 화면에 보여줄 이름 (title / rule 이름)
    rule_id: str                  # 경보 식별자 (sigma:... / yara:...)
    level: str = "medium"
    description: str = ""
    source: str = "<메모리>"
    tags: tuple[str, ...] = ()
    author: str = ""
    references: tuple[str, ...] = ()
    text: str = ""
    matcher: Callable[[Event], RuleMatch | None] | None = field(default=None, repr=False)

    @property
    def severity(self) -> str:
        return LEVEL_SEVERITY[self.level]

    @property
    def score(self) -> int:
        return LEVEL_SCORE[self.level]

    @property
    def level_label(self) -> str:
        return LEVEL_KO[self.level]

    def match(self, event: Event) -> RuleMatch | None:
        if self.matcher is None:
            return None
        return self.matcher(event)

    def to_dict(self) -> dict:
        return {
            "id": self.rule_id,
            "name": self.name,
            "type": self.kind,
            "level": self.level,
            "level_label": self.level_label,
            "severity": self.severity,
            "score": self.score,
            "description": self.description,
            "source": display_source(self.source),
            "tags": list(self.tags),
            "author": self.author,
        }


def _slug(text: str) -> str:
    cleaned = re.sub(r"\s+", "_", text.strip().lower())
    cleaned = re.sub(r"[^0-9a-z가-힣_\-]", "", cleaned)
    return cleaned.strip("_") or "rule"


_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def display_source(source: str) -> str:
    """룰 출처 경로를 HawkEye 폴더 기준 상대 경로로 줄인다 (화면·CLI 표시용)."""
    try:
        path = Path(source)
        if path.is_absolute():
            return str(path.resolve().relative_to(_PROJECT_ROOT))
    except (ValueError, OSError):
        pass
    return source


def _one_line(value: str) -> str:
    return " ".join(str(value).split())


# ---------------------------------------------------------------------------
# Sigma 룰 파서
# ---------------------------------------------------------------------------
def parse_sigma(text: str, source: str = "<붙여넣기>") -> Rule:
    """Sigma 룰(YAML) 하나를 `Rule` 로 만든다."""
    data = parse_yaml(text, source)
    if not isinstance(data, dict):
        raise RuleError("Sigma 룰은 '키: 값' 형태의 YAML 이어야 합니다.", source=source)

    detection = data.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("Sigma 룰에 'detection' 블록이 없습니다.", source=source)
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        raise RuleError("detection 안에 'condition' 식이 필요합니다.", source=source)

    selections = {key: value for key, value in detection.items() if key != "condition"}
    if not selections:
        raise RuleError("detection 에 탐지 항목(selection 등)이 없습니다.", source=source)

    compiled: dict[str, Callable[[dict, str], bool]] = {}
    for name, value in selections.items():
        if not isinstance(name, str) or not name:
            raise RuleError("탐지 항목 이름이 올바르지 않습니다.", source=source)
        compiled[name] = _compile_detection(name, value, source)

    tree = _ConditionParser(_tokenize_condition(condition, source), list(compiled), source, style="sigma").parse()

    title = _one_line(str(data.get("title") or data.get("id") or "이름 없는 Sigma 룰"))
    description = _one_line(str(data.get("description") or ""))
    level = normalize_level(data.get("level"), "medium")

    tags_value = data.get("tags")
    if isinstance(tags_value, str):
        tags = tuple(tag.strip() for tag in tags_value.split(",") if tag.strip())
    elif isinstance(tags_value, list):
        tags = tuple(str(tag) for tag in tags_value if str(tag).strip())
    else:
        tags = ()

    references = data.get("references")
    if isinstance(references, str):
        refs = (references,)
    elif isinstance(references, list):
        refs = tuple(str(ref) for ref in references)
    else:
        refs = ()

    def matcher(event: Event) -> RuleMatch | None:
        fields = event_field_map(event)
        raw = event.raw.rstrip("\r\n")
        results = {name: bool(func(fields, raw)) for name, func in compiled.items()}
        if not _eval_condition(tree, results):
            return None
        details = tuple(name for name in compiled if results.get(name))
        return RuleMatch(event, details)

    return Rule(
        kind="Sigma",
        name=title,
        rule_id=f"sigma:{_slug(title)}",
        level=level,
        description=description,
        source=source,
        tags=tags,
        author=str(data.get("author") or ""),
        references=refs,
        text=text,
        matcher=matcher,
    )


# ---------------------------------------------------------------------------
# YARA 룰 파서
# ---------------------------------------------------------------------------
_YARA_RULE_RE = re.compile(
    r"(?<![A-Za-z0-9_])rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::([^{]*?))?\{"
)
_YARA_SECTION_RE = re.compile(r"[ \t]*:")
_SECTION_KEYWORDS = ("meta", "strings", "condition")


def _find_sections(code: str, start: int, end: int) -> list[tuple[str, int, int]]:
    """YARA 본문에서 `meta:` `strings:` `condition:` 의 위치를 찾는다.

    문자열·정규식 안의 글자는 건너뛰므로 한 줄에 몰아 쓴 룰도 읽을 수 있다.
    돌려주는 값: (섹션 이름, 값 시작 위치, 키워드 시작 위치)
    """
    found: list[tuple[str, int, int]] = []
    i = start
    prev_sig = "{"
    boundary = True
    while i < end:
        ch = code[i]
        if ch == '"':
            i = _skip_quoted(code, i)
            prev_sig = '"'
            boundary = False
            continue
        if ch == "/" and prev_sig in ("=", "(", ",", "~"):
            i = _skip_regex(code, i)
            while i < end and code[i] in "is":
                i += 1
            prev_sig = "/"
            boundary = False
            continue
        hit: tuple[str, int] | None = None
        if boundary:
            for keyword in _SECTION_KEYWORDS:
                if code.startswith(keyword, i):
                    after = i + len(keyword)
                    match = _YARA_SECTION_RE.match(code, after, end)
                    if match:
                        hit = (keyword, match.end())
                        break
        if hit is not None:
            found.append((hit[0], hit[1], i))
            i = hit[1]
            prev_sig = ":"
            boundary = False
            continue
        boundary = ch.isspace() or ch in "{};:,(="
        if not ch.isspace():
            prev_sig = ch
        i += 1
    return found


def _line_at(code: str, index: int) -> int:
    return code.count("\n", 0, index) + 1


def _skip_quoted(code: str, index: int) -> int:
    i = index + 1
    while i < len(code):
        if code[i] == "\\":
            i += 2
            continue
        if code[i] == '"':
            return i + 1
        i += 1
    return len(code)


def _skip_regex(code: str, index: int) -> int:
    i = index + 1
    while i < len(code):
        ch = code[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            i += 1
            while i < len(code) and code[i] != "]":
                if code[i] == "\\":
                    i += 1
                i += 1
            i += 1
            continue
        if ch == "/":
            return i + 1
        i += 1
    return len(code)


def _strip_yara_comments(text: str, source: str) -> str:
    """`//` 와 `/* */` 주석을 공백으로 바꾼다 (문자열·정규식 안은 건드리지 않음, 길이 유지)."""
    out: list[str] = []
    i = 0
    prev_sig = ""
    while i < len(text):
        ch = text[i]
        if ch == '"':
            end = _skip_quoted(text, i)
            out.append(text[i:end])
            prev_sig = '"'
            i = end
            continue
        if ch == "/" and prev_sig in ("=", "(", ",", "~", ""):
            end = _skip_regex(text, i)
            out.append(text[i:end])
            prev_sig = "/"
            i = end
            continue
        if text.startswith("//", i):
            end = text.find("\n", i)
            if end == -1:
                end = len(text)
            out.append(" " * (end - i))
            i = end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end == -1:
                raise RuleError("YARA 주석 '/*' 가 닫히지 않았습니다.", line=_line_at(text, i), source=source)
            chunk = text[i:end + 2]
            out.append("".join("\n" if c == "\n" else " " for c in chunk))
            i = end + 2
            continue
        out.append(ch)
        if not ch.isspace():
            prev_sig = ch
        i += 1
    return "".join(out)


def _find_block_end(code: str, open_index: int, source: str) -> int:
    depth = 0
    i = open_index
    prev_sig = "="
    while i < len(code):
        ch = code[i]
        if ch == '"':
            i = _skip_quoted(code, i)
            prev_sig = '"'
            continue
        if ch == "/" and prev_sig in ("=", "(", ",", "~"):
            i = _skip_regex(code, i)
            prev_sig = "/"
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        if not ch.isspace():
            prev_sig = ch
        i += 1
    raise RuleError("YARA 룰의 '{' 가 닫히지 않았습니다.", line=_line_at(code, open_index), source=source)


def _read_yara_quoted(code: str, index: int, source: str) -> tuple[str, int]:
    out: list[str] = []
    i = index + 1
    escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "0": "\0"}
    while i < len(code):
        ch = code[i]
        if ch == "\\":
            if i + 1 >= len(code):
                break
            nxt = code[i + 1]
            if nxt == "x" and i + 3 < len(code):
                try:
                    out.append(chr(int(code[i + 2:i + 4], 16)))
                except ValueError:
                    raise RuleError(
                        "\\x 이스케이프가 올바르지 않습니다.", line=_line_at(code, i), source=source
                    ) from None
                i += 4
                continue
            out.append(escapes.get(nxt, nxt))
            i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise RuleError("YARA 문자열(\")이 닫히지 않았습니다.", line=_line_at(code, index), source=source)


def _read_yara_regex(code: str, index: int, source: str) -> tuple[str, str, int]:
    i = index + 1
    body: list[str] = []
    while i < len(code):
        ch = code[i]
        if ch == "\\":
            body.append(code[i:i + 2])
            i += 2
            continue
        if ch == "[":
            while i < len(code) and code[i] != "]":
                if code[i] == "\\":
                    body.append(code[i])
                    i += 1
                    continue
                body.append(code[i])
                i += 1
            if i < len(code):
                body.append("]")
                i += 1
            continue
        if ch == "/":
            i += 1
            flags: list[str] = []
            while i < len(code) and code[i] in "is":
                flags.append(code[i])
                i += 1
            return "".join(body), "".join(flags), i
        body.append(ch)
        i += 1
    raise RuleError("YARA 정규식이 닫히지 않았습니다.", line=_line_at(code, index), source=source)


def _read_yara_hex(code: str, index: int, source: str) -> tuple[str, int]:
    i = index + 1
    body: list[str] = []
    while i < len(code):
        if code[i] == "}":
            return "".join(body), i + 1
        body.append(code[i])
        i += 1
    raise RuleError("YARA 16진수 문자열이 '}' 로 닫히지 않았습니다.", line=_line_at(code, index), source=source)


def _read_modifiers(code: str, index: int, end: int, source: str) -> tuple[list[str], int]:
    """문자열 정의 뒤 한 줄에 붙는 수정자(nocase wide ascii fullword)를 읽는다.

    한 줄에 여러 문자열·섹션이 이어지는 압축 표기를 만나면 그 직전에서 멈춘다.
    """
    stop = code.find("\n", index)
    if stop == -1 or stop > end:
        stop = end
    segment = code[index:stop]
    cut = re.search(r"\$[A-Za-z0-9_]*\s*=|(?<![A-Za-z0-9_])(?:meta|strings|condition)\s*:", segment)
    if cut is not None:
        stop = index + cut.start()
        segment = segment[:cut.start()]
    segment = segment.strip()
    if not segment:
        return [], index
    mods: list[str] = []
    for token in segment.split():
        lowered = token.lower()
        if lowered in ("nocase", "wide", "ascii", "fullword", "private"):
            if lowered != "private":
                mods.append(lowered)
            continue
        if lowered.startswith("xor"):
            raise RuleError("YARA 'xor' 수정자는 지원하지 않습니다.", line=_line_at(code, index), source=source)
        raise RuleError(
            f"알 수 없는 YARA 문자열 수정자입니다: '{token}' "
            "(지원: nocase, wide, ascii, fullword)",
            line=_line_at(code, index),
            source=source,
        )
    return mods, stop


def _hex_pattern(hex_text: str, source: str, line: int) -> bytes:
    raw = re.sub(r"\s+", "", hex_text)
    parts: list[bytes] = []
    i = 0
    hexdigits = "0123456789abcdefABCDEF"
    while i < len(raw):
        ch = raw[i]
        if ch == "[":
            end = raw.find("]", i)
            if end == -1:
                raise RuleError("16진수 점프 범위 '[' 가 닫히지 않았습니다.", line=line, source=source)
            inner = raw[i + 1:end]
            if "-" in inner:
                low, high = inner.split("-", 1)
                if not (low.isdigit() and high.isdigit()):
                    raise RuleError(f"점프 범위가 올바르지 않습니다: [{inner}]", line=line, source=source)
                parts.append(f"[\\s\\S]{{{int(low)},{int(high)}}}".encode("ascii"))
            elif inner.isdigit():
                parts.append(f"[\\s\\S]{{{int(inner)}}}".encode("ascii"))
            else:
                raise RuleError(f"점프 범위가 올바르지 않습니다: [{inner}]", line=line, source=source)
            i = end + 1
            continue
        if ch == "?":
            if i + 1 < len(raw) and raw[i + 1] == "?":
                parts.append(b"[\\s\\S]")
                i += 2
                continue
            if i + 1 < len(raw) and raw[i + 1] in hexdigits:
                low = int(raw[i + 1], 16)
                values = bytes([high * 16 + low for high in range(16)])
                parts.append(_byte_class(values))
                i += 2
                continue
            raise RuleError("16진수 와일드카드 '?' 표기가 올바르지 않습니다.", line=line, source=source)
        if ch in hexdigits:
            if i + 1 < len(raw) and raw[i + 1] in hexdigits:
                parts.append(re.escape(bytes([int(raw[i:i + 2], 16)])))
                i += 2
                continue
            if i + 1 < len(raw) and raw[i + 1] == "?":
                high = int(ch, 16)
                values = bytes([high * 16 + low for low in range(16)])
                parts.append(_byte_class(values))
                i += 2
                continue
            raise RuleError("16진수 바이트는 두 자리(예: 4D)로 적어야 합니다.", line=line, source=source)
        raise RuleError(f"16진수 문자열에 알 수 없는 문자 '{ch}' 가 있습니다.", line=line, source=source)
    if not parts:
        raise RuleError("16진수 문자열이 비어 있습니다.", line=line, source=source)
    return b"".join(parts)


def _byte_class(values: bytes) -> bytes:
    return b"[" + b"".join(re.escape(bytes([value])) for value in values) + b"]"


@dataclass
class _YaraString:
    name: str
    kind: str                 # "text" | "regex" | "hex"
    value: str
    mods: tuple[str, ...] = ()
    regex: re.Pattern | None = None
    byte_regex: re.Pattern | None = None

    def match(self, text: str, data: bytes) -> bool:
        return self.count(text, data) > 0

    def count(self, text: str, data: bytes) -> int:
        """문자열이 몇 번 나타나는지 센다 (`#a` 조건용)."""
        if self.kind == "hex":
            return len(self.byte_regex.findall(data)) if self.byte_regex else 0
        if self.kind == "regex":
            return len(self.regex.findall(text)) if self.regex else 0
        needles = [self.value]
        if "wide" in self.mods:
            wide = "\x00".join(self.value) + "\x00"
            needles = [wide]
            if "ascii" in self.mods:
                needles.append(self.value)
        return sum(_count_needle(text, needle, self.mods) for needle in needles)


def _count_needle(haystack: str, needle: str, mods: Sequence[str]) -> int:
    if not needle:
        return 0
    hay = haystack.lower() if "nocase" in mods else haystack
    pin = needle.lower() if "nocase" in mods else needle
    total = 0
    start = 0
    while True:
        index = hay.find(pin, start)
        if index == -1:
            return total
        if "fullword" in mods:
            before = hay[index - 1] if index > 0 else ""
            after = hay[index + len(pin)] if index + len(pin) < len(hay) else ""
            if _is_word_char(before) or _is_word_char(after):
                start = index + 1
                continue
        total += 1
        start = index + len(pin)


def _is_word_char(ch: str) -> bool:
    return bool(ch) and (ch.isalnum() or ch == "_")


def _compile_yara_string(spec: str, value: str, mods: tuple[str, ...], source: str, line: int) -> _YaraString:
    if spec == "text":
        return _YaraString(name="", kind="text", value=value, mods=mods)
    if spec == "regex":
        flags = 0
        if "i" in mods:
            flags |= re.IGNORECASE
        if "s" in mods:
            flags |= re.DOTALL
        try:
            regex = re.compile(value, flags)
        except re.error as exc:
            raise RuleError(f"YARA 정규식이 올바르지 않습니다: {exc}", line=line, source=source) from None
        return _YaraString(name="", kind="regex", value=value, regex=regex)
    pattern = _hex_pattern(value, source, line)
    try:
        byte_regex = re.compile(pattern, re.DOTALL)
    except re.error as exc:
        raise RuleError(f"16진수 패턴을 만들 수 없습니다: {exc}", line=line, source=source) from None
    return _YaraString(name="", kind="hex", value=value, byte_regex=byte_regex)


def _parse_yara_strings(code: str, start: int, end: int, source: str) -> list[_YaraString]:
    section = code[start:end]
    strings: list[_YaraString] = []
    pattern = re.compile(r"\$([A-Za-z0-9_]*)\s*=\s*")
    pos = 0
    while True:
        match = pattern.search(section, pos)
        if not match:
            break
        name = "$" + match.group(1)
        absolute = start + match.start()
        line = _line_at(code, absolute)
        if not match.group(1):
            raise RuleError("이름 없는 문자열($)은 지원하지 않습니다.", line=line, source=source)
        i = match.end()
        if section.startswith('"', i):
            value, nxt = _read_yara_quoted(section, i, source)
            mods, stop = _read_modifiers(section, nxt, len(section), source)
            compiled = _compile_yara_string("text", value, tuple(mods), source, line)
        elif section.startswith("/", i):
            value, flags, nxt = _read_yara_regex(section, i, source)
            mods, stop = _read_modifiers(section, nxt, len(section), source)
            compiled = _compile_yara_string("regex", value, tuple(mods + list(flags)), source, line)
        elif section.startswith("{", i):
            value, nxt = _read_yara_hex(section, i, source)
            mods, stop = _read_modifiers(section, nxt, len(section), source)
            compiled = _compile_yara_string("hex", value, tuple(mods), source, line)
        else:
            raise RuleError(
                "문자열 정의는 \"문자열\", /정규식/, { 16진수 } 중 하나여야 합니다.",
                line=line,
                source=source,
            )
        compiled.name = name
        strings.append(compiled)
        pos = max(stop, match.end())
    if not strings:
        raise RuleError("YARA 'strings' 블록에 문자열이 없습니다.", line=_line_at(code, start), source=source)
    return strings


def _parse_yara_meta(code: str, start: int, end: int, source: str) -> dict:
    """`key = value` 쌍을 줄·한 줄 압축 표기 모두에서 읽는다."""
    meta: dict[str, object] = {}
    references: list[str] = []
    pattern = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("(?:[^"\\]|\\.)*(?:"|$)|[^\s,}]+)')
    for match in pattern.finditer(code, start, end):
        key = match.group(1).lower()
        raw = match.group(2).strip()
        if raw.startswith('"'):
            try:
                value, _ = _read_yara_quoted(raw, 0, source)
            except RuleError:
                value = raw.strip('"')
        elif raw.lower() in ("true", "false"):
            value = raw.lower() == "true"
        elif re.fullmatch(r"-?\d+", raw):
            value = int(raw)
        else:
            value = raw.rstrip(",")
        if key in ("reference", "references"):
            references.append(str(value))
        meta.setdefault(key, value)
    if references:
        meta["__references__"] = references
    return meta


def parse_yara(text: str, source: str = "<붙여넣기>") -> list[Rule]:
    """YARA 룰 파일(여러 룰 포함 가능)을 `Rule` 목록으로 만든다."""
    code = _strip_yara_comments(text, source)
    if re.search(r"(?m)^[ \t]*import\b", code):
        line = _line_at(code, re.search(r"(?m)^[ \t]*import\b", code).start())  # type: ignore[union-attr]
        raise RuleError("YARA 'import' 모듈 문은 지원하지 않습니다.", line=line, source=source)

    rules: list[Rule] = []
    cursor = 0
    while True:
        match = _YARA_RULE_RE.search(code, cursor)
        if not match:
            break
        name = match.group(1)
        tags_raw = match.group(2) or ""
        tags = tuple(tag for tag in re.split(r"[\s]+", tags_raw.strip()) if tag)
        open_index = match.end() - 1
        close_index = _find_block_end(code, open_index, source)
        body_start = match.end()
        body_end = close_index
        header_line = _line_at(code, match.start())

        sections: list[tuple[str, int, int]] = []
        found = _find_sections(code, body_start, body_end)
        for index, item in enumerate(found):
            name_of_section, value_start, _keyword_at = item
            value_end = found[index + 1][2] if index + 1 < len(found) else body_end
            sections.append((name_of_section, value_start, value_end))

        section_map = {item[0]: item for item in sections}
        if "condition" not in section_map:
            raise RuleError(
                f"YARA 룰 '{name}' 에 'condition' 블록이 없습니다.", line=header_line, source=source
            )
        strings: list[_YaraString] = []
        if "strings" in section_map:
            _, s_start, s_end = section_map["strings"]
            strings = _parse_yara_strings(code, s_start, s_end, source)
        meta: dict = {}
        if "meta" in section_map:
            _, m_start, m_end = section_map["meta"]
            meta = _parse_yara_meta(code, m_start, m_end, source)

        _, c_start, c_end = section_map["condition"]
        condition = code[c_start:c_end].strip()
        if not condition:
            raise RuleError(
                f"YARA 룰 '{name}' 의 'condition' 이 비어 있습니다.", line=header_line, source=source
            )
        names = [item.name for item in strings]
        if not names:
            raise RuleError(
                f"YARA 룰 '{name}' 에 문자열이 없습니다.", line=header_line, source=source
            )
        tree = _ConditionParser(
            _tokenize_condition(condition, source), names, source, style="yara"
        ).parse()

        description = _one_line(str(meta.get("description") or ""))
        level = normalize_level(meta.get("severity", meta.get("level")), "medium")
        author = str(meta.get("author") or "")
        references = tuple(str(ref) for ref in meta.get("__references__", []) or [])
        compiled_strings = tuple(strings)

        def make_matcher(items: tuple[_YaraString, ...], node):
            def matcher(event: Event) -> RuleMatch | None:
                target = event.raw.rstrip("\r\n")
                try:
                    data = target.encode("latin-1")
                except UnicodeEncodeError:
                    data = target.encode("utf-8", "replace")
                hits: dict[str, bool] = {}
                counts: dict[str, int] = {}
                for item in items:
                    occurrences = item.count(target, data)
                    hits[item.name] = occurrences > 0
                    counts[item.name] = occurrences
                if not _eval_condition(node, hits, counts):
                    return None
                details = tuple(name for name in hits if hits[name])
                return RuleMatch(event, details)

            return matcher

        rules.append(
            Rule(
                kind="YARA",
                name=name,
                rule_id=f"yara:{name}",
                level=level,
                description=description,
                source=source,
                tags=tags,
                author=author,
                references=references,
                text=text,
                matcher=make_matcher(compiled_strings, tree),
            )
        )
        cursor = close_index + 1

    if not rules:
        raise RuleError(
            "YARA 룰을 찾지 못했습니다. 'rule 이름 { ... }' 형식인지 확인하세요.",
            source=source,
        )
    return rules


# ---------------------------------------------------------------------------
# 룰 엔진
# ---------------------------------------------------------------------------
class RuleEngine:
    """메모리에 올린 Sigma·YARA 룰 묶음. 파일을 쓰지 않는다."""

    def __init__(self, rules: Iterable[Rule] | None = None) -> None:
        self._rules: list[Rule] = []
        self._index: dict[str, int] = {}
        self.issues: list[RuleIssue] = []
        for rule in rules or ():
            self.add(rule)

    # -- 조회 -------------------------------------------------------------
    def __len__(self) -> int:
        return len(self._rules)

    def __iter__(self):
        return iter(self._rules)

    @property
    def rules(self) -> tuple[Rule, ...]:
        return tuple(self._rules)

    def clear(self) -> None:
        self._rules.clear()
        self._index.clear()

    def summary(self) -> dict:
        sigma = sum(1 for rule in self._rules if rule.kind == "Sigma")
        yara = len(self._rules) - sigma
        return {"total": len(self._rules), "sigma": sigma, "yara": yara}

    def export(self) -> list[dict]:
        return [rule.to_dict() for rule in self._rules]

    def get(self, rule_id: str) -> Rule | None:
        index = self._index.get(rule_id)
        return self._rules[index] if index is not None else None

    # -- 추가 -------------------------------------------------------------
    def add(self, rule: Rule) -> Rule:
        existing = self._index.get(rule.rule_id)
        if existing is not None:
            self._rules[existing] = rule
            return rule
        if len(self._rules) >= MAX_RULES:
            raise RuleError(f"룰은 최대 {MAX_RULES}개까지 올릴 수 있습니다. 오래된 룰을 지우고 다시 시도하세요.")
        self._index[rule.rule_id] = len(self._rules)
        self._rules.append(rule)
        return rule

    def load_text(self, text: str, source: str = "<붙여넣기>", kind: str = "auto") -> list[Rule]:
        """룰 텍스트 하나를 파싱해 엔진에 추가한다 (문법 오류는 `RuleError`)."""
        if not isinstance(text, str) or not text.strip():
            raise RuleError("룰 내용이 비어 있습니다.", source=source)
        if len(text.encode("utf-8")) > MAX_RULE_TEXT_BYTES:
            raise RuleError(
                f"룰 텍스트가 너무 큽니다 (최대 {MAX_RULE_TEXT_BYTES // 1024}KB).", source=source
            )
        chosen = (kind or "auto").strip().lower()
        if chosen in ("auto", "", None):
            chosen = _detect_kind(text)
            if not chosen:
                raise RuleError(
                    "룰 형식을 알 수 없습니다. Sigma 는 'detection:' 블록이, "
                    "YARA 는 'rule 이름 { ... }' 형식이 필요합니다.",
                    source=source,
                )
        if chosen == "sigma":
            parsed = [parse_sigma(text, source)]
        elif chosen == "yara":
            parsed = parse_yara(text, source)
        else:
            raise RuleError(f"룰 유형은 auto·sigma·yara 중 하나여야 합니다 (지금: {chosen})", source=source)
        for rule in parsed:
            self.add(rule)
        return parsed

    def load_file(self, path: str | Path) -> list[Rule]:
        """룰 파일 하나를 읽어 추가한다."""
        file_path = Path(path).expanduser()
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise RuleError(f"룰 파일을 읽지 못했습니다: {exc.strerror or exc}", source=str(file_path)) from None
        suffix = file_path.suffix.lower()
        kind = "sigma" if suffix in (".yml", ".yaml") else ("yara" if suffix in (".yar", ".yara") else "auto")
        return self.load_text(text, source=str(file_path), kind=kind)

    def load_path(self, path: str | Path) -> list[Rule]:
        """파일 또는 디렉터리에서 룰을 읽는다. 깨진 파일은 `issues` 에 남기고 계속한다."""
        target = Path(path).expanduser()
        if not target.exists():
            raise RuleError(f"룰 경로를 찾을 수 없습니다: {target}", source=str(target))
        if target.is_file():
            if target.suffix.lower() not in RULE_SUFFIXES:
                raise RuleError(
                    "룰 파일 확장자는 .yml · .yaml · .yar · .yara 중 하나여야 합니다.",
                    source=str(target),
                )
            try:
                return self.load_file(target)
            except RuleError as exc:
                self.issues.append(RuleIssue(source=exc.source or str(target), message=exc.message, line=exc.line))
                return []
        loaded: list[Rule] = []
        for child in sorted(target.rglob("*")):
            if not child.is_file() or child.suffix.lower() not in RULE_SUFFIXES:
                continue
            if any(part.startswith(".") for part in child.relative_to(target).parts):
                continue
            try:
                loaded.extend(self.load_file(child))
            except RuleError as exc:
                self.issues.append(
                    RuleIssue(source=exc.source or str(child), message=exc.message, line=exc.line)
                )
        return loaded


def _detect_kind(text: str) -> str:
    if re.search(r"(?m)^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*\s*(?::|\{)", text):
        return "yara"
    if re.search(r"(?m)^\s*detection\s*:", text):
        return "sigma"
    return ""


def load_default_rules(engine: RuleEngine | None = None, directory: str | Path | None = None) -> RuleEngine:
    """함께 제공되는 샘플 룰(`rules/`)을 엔진에 올린다."""
    engine = engine if engine is not None else RuleEngine()
    target = Path(directory) if directory else DEFAULT_RULES_DIR
    try:
        engine.load_path(target)
    except RuleError as exc:
        engine.issues.append(RuleIssue(source=exc.source or str(target), message=exc.message, line=exc.line))
    return engine
