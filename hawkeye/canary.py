"""HawkEye 카나리 토큰 · 허니팟 미끼 (5단계).

공격자(또는 악성 AI 에이전트)가 서버 내부를 뒤지다가 **반드시 건드릴 수밖에 없는**
가짜 미끼를 만들어 두고, 그 흔적이 로그 한 줄에라도 나타나면 즉시 치명(위험 100/100)
경보를 울린다. 미끼 파일을 읽었다는 것은 "정상 사용자는 절대 하지 않는 일"이므로
오탐 없이 침해를 확정할 수 있다.

    # 1) 미끼 파일 + 레지스트리 발급 (사용자가 명시적으로 실행할 때만 파일을 쓴다)
    python3 main.py --canary-generate --canary-dir decoys

    # 2) 로그를 분석할 때 같은 레지스트리의 카나리 토큰을 함께 감시
    python3 main.py 내로그.log --canary-file decoys/canary_registry.json

방어 전용·읽기 전용·로컬 전용. 네트워크로 나가는 코드는 없다.
파일 쓰기는 `write_bundle()` 하나뿐이며, CLI 의 `--canary-generate` 로만 호출된다.
분석 경로(`detect_canary`)는 아무 파일도 만들지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from hawkeye.models import Alert, Event, severity_for_score
from hawkeye.parser import DEFAULT_TIMEZONE

# ---------------------------------------------------------------------------
# 식별자 · 표식
# ---------------------------------------------------------------------------
#: 사람이 읽는 토큰 식별자 (예: HE-CANARY-3F7A91C4)
CANARY_ID_PREFIX = "HE-CANARY-"
#: 가짜 시크릿 값에 반드시 들어가는 표식 — 실제 키로 오인되지 않게 한다.
MARKER_PREFIX = "HAWKEYE_CANARY_"

REGISTRY_NAME = "canary_registry.json"
REGISTRY_KIND = "hawkeye-canary-registry"
REGISTRY_VERSION = 1

# ---------------------------------------------------------------------------
# 미끼 유형
# ---------------------------------------------------------------------------
KIND_ENV_SECRET = "env_secret"
KIND_JSON_KEY = "json_key"
KIND_HONEYPOT_PATH = "honeypot_path"
KIND_WALLET_HINT = "canary_wallet_hint"
CANARY_KINDS = (KIND_ENV_SECRET, KIND_JSON_KEY, KIND_HONEYPOT_PATH, KIND_WALLET_HINT)
DEFAULT_KIND = KIND_ENV_SECRET

KIND_LABELS = {
    KIND_ENV_SECRET: "가짜 .env 시크릿",
    KIND_JSON_KEY: "가짜 서비스 계정 키",
    KIND_HONEYPOT_PATH: "미끼 경로",
    KIND_WALLET_HINT: "가짜 지갑 힌트",
}
KIND_HINTS = {
    KIND_ENV_SECRET: "운영 .env 처럼 보이는 API 키·DB URL (모두 더미)",
    KIND_JSON_KEY: "클라우드 서비스 계정 JSON 키처럼 보이는 파일 (모두 더미)",
    KIND_HONEYPOT_PATH: "존재할 수 없는 관리자·백업 경로 목록 (요청되면 즉시 발동)",
    KIND_WALLET_HINT: "지갑 니모닉·거래소 키 힌트처럼 보이는 파일",
}
DECOY_FILENAMES = {
    KIND_ENV_SECRET: ".env.canary",
    KIND_JSON_KEY: "canary_keys.json",
    KIND_HONEYPOT_PATH: "canary_paths.txt",
    KIND_WALLET_HINT: "wallet_hint.canary.txt",
}
#: 라벨을 비워 두었을 때 쓰는 기본 이름
DEFAULT_LABELS = {
    KIND_ENV_SECRET: "운영 .env 미끼",
    KIND_JSON_KEY: "서비스 계정 키 미끼",
    KIND_HONEYPOT_PATH: "관리자 경로 미끼",
    KIND_WALLET_HINT: "지갑 힌트 미끼",
}

# ---------------------------------------------------------------------------
# 기본 내장 허니팟 경로 (오탐 방지용 — 실제 서비스에는 존재하지 않는 명백한 미끼)
# ---------------------------------------------------------------------------
BUILTIN_HONEYPOT_PATHS = (
    "/trap/admin",
    "/trap/.env",
    "/trap/backup.sql",
    "/trap/keys.json",
    "/canary/backup.sql",
    "/canary/wallet-hint.txt",
    "/.env.canary",
)
#: 접두어로 넓게 잡는 미끼 구역 (그 아래 어떤 경로든 미끼로 본다)
HONEYPOT_PREFIXES = ("/trap/", "/canary/", "/honeypot/")
#: 미끼 파일 이름 자체가 경로에 나타난 경우
HONEYPOT_FILE_PATHS = ("/.env.canary", "/canary_keys.json", "/wallet_hint.canary.txt")

#: 위험 100/100 확정 신호 (미끼 파일이 실제로 읽힘)
SCORE_TOKEN = 100
SCORE_PATH = 95

TRAP_EVENT_LIMIT = 50

_TRAP_PATH_RE = re.compile(
    r"(?i)(?:^|[\s\"'(=,])"
    r"(?P<path>/(?:trap|canary|honeypot)/[A-Za-z0-9._~%/+-]*)"
)
_TRAP_FILE_RE = re.compile(
    r"(?i)(?:^|[\s\"'(=,])"
    r"(?P<path>/\.env\.canary\b|/canary_keys\.json\b|/wallet_hint\.canary\.txt\b)"
)
_EVIDENCE_LIMIT = 5


class CanaryError(Exception):
    """사용자에게 그대로 보여 줄 수 있는 카나리 오류 (레지스트리 형식 등)."""


# ---------------------------------------------------------------------------
# 도우미
# ---------------------------------------------------------------------------
def _now_iso() -> str:
    return datetime.now(tz=DEFAULT_TIMEZONE).isoformat(timespec="seconds")


def _derived(token_id_or_marker: str, salt: str, length: int = 32) -> str:
    """토큰에서 결정적으로 더미 값을 만든다 (같은 토큰이면 같은 결과)."""
    digest = hashlib.sha256(f"{token_id_or_marker}:{salt}".encode("utf-8")).hexdigest()
    return digest.upper()[:length]


def _evidence(events: list[Event], limit: int = _EVIDENCE_LIMIT) -> list[str]:
    return [event.raw.rstrip("\n") for event in events[:limit]]


def normalize_path(value: str) -> str:
    """로그에 찍힌 경로 표기를 비교 가능한 모양으로 다듬는다."""
    text = (value or "").strip().strip("\"'")
    text = text.split("?", 1)[0].split("#", 1)[0]
    if not text.startswith("/"):
        text = "/" + text
    lowered = text.lower()
    return lowered.rstrip("/") or "/"


# ---------------------------------------------------------------------------
# 토큰
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class CanaryToken:
    """미끼 하나. `marker` 는 가짜 시크릿 값 안에 반드시 들어가는 표식이다."""

    token_id: str
    marker: str
    kind: str
    label: str
    created_at: str
    filename: str
    path: str = ""

    @property
    def kind_label(self) -> str:
        return KIND_LABELS.get(self.kind, self.kind)

    @property
    def patterns(self) -> tuple[str, ...]:
        """로그에서 찾을 문자열 (긴 표식 → 짧은 식별자 순)."""
        return (self.marker, self.token_id)

    def content(self) -> str:
        """복사해서 미끼로 둘 파일 내용."""
        return decoy_content(self)

    def to_dict(self, *, include_content: bool = False) -> dict:
        data = {
            "id": self.token_id,
            "marker": self.marker,
            "kind": self.kind,
            "kind_label": self.kind_label,
            "label": self.label,
            "created_at": self.created_at,
            "filename": self.filename,
            "path": self.path,
        }
        if include_content:
            data["content"] = decoy_content(self)
        return data


def make_token(
    kind: str = DEFAULT_KIND,
    label: str | None = None,
    *,
    path: str | None = None,
    token_id: str | None = None,
    marker: str | None = None,
    created_at: str | None = None,
) -> CanaryToken:
    """새 카나리 토큰을 만든다 (파일은 만들지 않는다).

    `token_id`·`marker`·`created_at` 은 샘플·테스트에서 결정적인 값을 쓸 때만 지정한다.
    """
    if kind not in CANARY_KINDS:
        raise CanaryError(
            f"지원하지 않는 미끼 유형입니다: {kind} (가능: {', '.join(CANARY_KINDS)})"
        )
    token_id = token_id or f"{CANARY_ID_PREFIX}{secrets.token_hex(4).upper()}"
    marker = marker or f"{MARKER_PREFIX}{secrets.token_hex(8).upper()}"
    created_at = created_at or _now_iso()
    clean = " ".join(str(label or "").split())[:80]
    if not clean:
        clean = KIND_LABELS.get(kind, kind)
    if kind == KIND_HONEYPOT_PATH and not path:
        path = BUILTIN_HONEYPOT_PATHS[0]
    return CanaryToken(
        token_id=token_id,
        marker=marker,
        kind=kind,
        label=clean,
        created_at=created_at,
        filename=DECOY_FILENAMES.get(kind, "canary.txt"),
        path=(path or "").strip(),
    )


def _token_from_dict(data: dict) -> CanaryToken:
    if not isinstance(data, dict):
        raise CanaryError("토큰 항목이 JSON 객체가 아닙니다.")
    kind = data.get("kind") or DEFAULT_KIND
    if kind not in CANARY_KINDS:
        raise CanaryError(f"알 수 없는 미끼 유형입니다: {kind}")
    token_id = data.get("id") or data.get("token_id")
    marker = data.get("marker")
    if not isinstance(token_id, str) or not token_id.startswith(CANARY_ID_PREFIX):
        raise CanaryError(f"토큰 식별자 형식이 올바르지 않습니다: {token_id!r}")
    if not isinstance(marker, str) or MARKER_PREFIX not in marker:
        raise CanaryError(f"카나리 표식이 올바르지 않습니다: {marker!r}")
    return CanaryToken(
        token_id=token_id,
        marker=marker,
        kind=kind,
        label=str(data.get("label") or KIND_LABELS.get(kind, kind))[:80],
        created_at=str(data.get("created_at") or _now_iso()),
        filename=str(data.get("filename") or DECOY_FILENAMES.get(kind, "canary.txt")),
        path=str(data.get("path") or ""),
    )


# ---------------------------------------------------------------------------
# 레지스트리
# ---------------------------------------------------------------------------
@dataclass
class CanaryRegistry:
    """이 프로세스가 감시하는 카나리 토큰 묶음 (기본은 메모리에만 존재)."""

    tokens: list[CanaryToken] = field(default_factory=list)
    source: str = ""
    issues: list[str] = field(default_factory=list)

    # -- 조회 -------------------------------------------------------------
    def __len__(self) -> int:
        return len(self.tokens)

    def __iter__(self):
        return iter(self.tokens)

    def find(self, token_id: str) -> CanaryToken | None:
        for token in self.tokens:
            if token.token_id == token_id:
                return token
        return None

    def by_kind(self, kind: str) -> list[CanaryToken]:
        return [token for token in self.tokens if token.kind == kind]

    def markers(self) -> list[str]:
        return [token.marker for token in self.tokens]

    def trap_paths(self) -> list[str]:
        """등록된 '미끼 경로' 토큰의 경로 목록."""
        return [token.path for token in self.tokens if token.path]

    def summary(self) -> dict:
        counts = {kind: 0 for kind in CANARY_KINDS}
        for token in self.tokens:
            counts[token.kind] = counts.get(token.kind, 0) + 1
        builtin = {normalize_path(path) for path in BUILTIN_HONEYPOT_PATHS}
        registered = {normalize_path(path) for path in self.trap_paths()}
        return {
            "total": len(self.tokens),
            "by_kind": counts,
            "trap_paths": len(self.trap_paths()),
            "builtin_paths": len(BUILTIN_HONEYPOT_PATHS),
            "all_paths": len(builtin | registered),
        }

    # -- 변경 -------------------------------------------------------------
    def add(self, kind: str = DEFAULT_KIND, label: str | None = None,
            *, path: str | None = None) -> CanaryToken:
        token = make_token(kind, label, path=path)
        self.tokens.append(token)
        return token

    def add_token(self, token: CanaryToken) -> CanaryToken:
        if not isinstance(token, CanaryToken):
            raise CanaryError("CanaryToken 객체만 등록할 수 있습니다.")
        self.tokens.append(token)
        return token

    def remove(self, token_id: str) -> bool:
        before = len(self.tokens)
        self.tokens = [token for token in self.tokens if token.token_id != token_id]
        return len(self.tokens) != before

    def clear(self) -> None:
        self.tokens.clear()
        self.issues.clear()

    # -- 직렬화 -----------------------------------------------------------
    def to_dict(self, *, include_content: bool = False) -> dict:
        summary = self.summary()
        return {
            "kind": REGISTRY_KIND,
            "version": REGISTRY_VERSION,
            "generated_at": _now_iso(),
            "summary": summary,
            "tokens": [token.to_dict(include_content=include_content) for token in self.tokens],
        }

    @classmethod
    def from_dict(cls, data: dict, *, source: str = "") -> "CanaryRegistry":
        if not isinstance(data, dict):
            raise CanaryError("카나리 레지스트리는 JSON 객체여야 합니다.")
        kind = data.get("kind")
        if kind is not None and kind != REGISTRY_KIND:
            raise CanaryError(
                "이 파일은 HawkEye 카나리 레지스트리가 아닙니다 "
                f"(kind={kind!r}). --canary-generate 로 만든 파일을 지정하세요."
            )
        raw_tokens = data.get("tokens")
        if raw_tokens is None:
            raise CanaryError("카나리 레지스트리에 tokens 목록이 없습니다.")
        if not isinstance(raw_tokens, list):
            raise CanaryError("카나리 레지스트리의 tokens 는 목록이어야 합니다.")

        registry = cls(source=source)
        for index, item in enumerate(raw_tokens, start=1):
            try:
                registry.tokens.append(_token_from_dict(item))
            except CanaryError as exc:
                registry.issues.append(f"{index}번째 토큰을 건너뛰었습니다 — {exc}")
        return registry

    @classmethod
    def load(cls, path: str | Path) -> "CanaryRegistry":
        file_path = Path(path)
        try:
            raw = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise CanaryError(f"카나리 레지스트리를 읽지 못했습니다: {file_path} ({exc})") from None
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CanaryError(
                f"카나리 레지스트리 JSON 을 해석하지 못했습니다: {file_path} ({exc.msg})"
            ) from None
        return cls.from_dict(data, source=str(file_path))

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return target


def default_registry() -> CanaryRegistry:
    """네 가지 미끼를 하나씩 담은 기본 레지스트리 (메모리에만)."""
    registry = CanaryRegistry()
    for kind in CANARY_KINDS:
        registry.add(kind, DEFAULT_LABELS.get(kind))
    return registry


# ---------------------------------------------------------------------------
# 미끼 파일 내용
# ---------------------------------------------------------------------------
def decoy_content(token: CanaryToken) -> str:
    """토큰 하나의 미끼 파일 내용. 값은 모두 더미이며 카나리 표식을 포함한다."""
    head = (
        f"# HawkEye 카나리 미끼 — 실제 자격증명이 아닙니다.\n"
        f"# token: {token.token_id}\n"
        f"# 이 값이 로그·외부에 나타나면 HawkEye 가 침해로 판정합니다.\n"
    )
    marker = token.marker

    if token.kind == KIND_ENV_SECRET:
        aws_id = f"{MARKER_PREFIX}{_derived(marker, 'aws-id', 20)}"
        aws_secret = f"{MARKER_PREFIX}{_derived(marker, 'aws-secret', 40)}"
        db_pass = f"{MARKER_PREFIX}{_derived(marker, 'db-pass', 24)}"
        redis_pass = f"{MARKER_PREFIX}{_derived(marker, 'redis-pass', 24)}"
        openai = f"sk-{MARKER_PREFIX}{_derived(marker, 'openai', 32)}"
        return head + (
            "APP_ENV=production\n"
            "DEBUG=false\n"
            f"AWS_ACCESS_KEY_ID={aws_id}\n"
            f"AWS_SECRET_ACCESS_KEY={aws_secret}\n"
            f"DATABASE_URL=postgres://canary_app:{db_pass}@db-canary.internal:5432/appdb\n"
            f"REDIS_URL=redis://:{redis_pass}@cache-canary.internal:6379/0\n"
            f"OPENAI_API_KEY={openai}\n"
            f"JWT_SIGNING_KEY={marker}\n"
        )

    if token.kind == KIND_JSON_KEY:
        payload = {
            "_hawkeye_canary": token.token_id,
            "_notice": "HawkEye 미끼 파일입니다. 실제 자격증명이 아니며 어떤 권한도 없습니다.",
            "type": "service_account",
            "project_id": f"canary-prod-{_derived(marker, 'project', 6).lower()}",
            "private_key_id": f"{MARKER_PREFIX}{_derived(marker, 'key-id', 32)}",
            "private_key": (
                "-----BEGIN PRIVATE KEY-----\n"
                f"{MARKER_PREFIX}{_derived(marker, 'private-key', 64)}\n"
                f"{marker}\n"
                "-----END PRIVATE KEY-----\n"
            ),
            "client_email": (
                f"canary-svc@canary-prod-{_derived(marker, 'domain', 6).lower()}"
                ".iam.example.invalid"
            ),
            "client_id": _derived(marker, 'client-id', 21),
            "auth_uri": "https://accounts.example.invalid/o/oauth2/auth",
            "token_uri": "https://oauth2.example.invalid/token",
            "universe_domain": "example.invalid",
        }
        # 실제 서비스 계정 키 파일처럼 보이도록 순수 JSON 으로 둔다 (주석 없음).
        return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"

    if token.kind == KIND_WALLET_HINT:
        return head + (
            "# 지갑·거래소 백업 힌트 (미끼 — 이 값으로는 어떤 자금도 옮길 수 없습니다)\n"
            f"mnemonic_hint = \"{marker} {_derived(marker, 'mnemonic', 32)}\"\n"
            "derivation_path = \"m/44'/60'/0'/0/0\"\n"
            f"exchange_api_key = \"{MARKER_PREFIX}{_derived(marker, 'exchange-key', 28)}\"\n"
            f"exchange_api_secret = \"{MARKER_PREFIX}{_derived(marker, 'exchange-secret', 36)}\"\n"
            f"withdrawal_address = \"{marker}\"\n"
        )

    # KIND_HONEYPOT_PATH
    paths = [token.path] if token.path else []
    paths += [item for item in BUILTIN_HONEYPOT_PATHS if item not in paths]
    rows = "\n".join(paths)
    return head + (
        "# 아래 경로는 웹 서버에 만들어 두는 미끼 경로입니다.\n"
        "# 정상 사용자는 요청할 수 없으므로, 한 번이라도 요청되면 침해 신호입니다.\n"
        f"{rows}\n"
    )


# ---------------------------------------------------------------------------
# 안전한 파일 발급 (CLI --canary-generate 로만 호출)
# ---------------------------------------------------------------------------
CANARY_NOTE_NAME = "CANARY_README.txt"


def _note_text(registry: CanaryRegistry, directory: Path) -> str:
    lines = [
        "HawkEye 카나리 미끼 안내",
        "=" * 40,
        "",
        "이 폴더의 파일은 모두 가짜(미끼)입니다. 실제 키·비밀번호·지갑이 아닙니다.",
        "공격자가 내부를 뒤질 때 건드릴 만한 위치에 두고, 그 흔적을 HawkEye 로 감시합니다.",
        "",
        f"레지스트리: {REGISTRY_NAME}",
        "",
        "감시 방법:",
        f"  python3 main.py <로그파일> --canary-file {directory / REGISTRY_NAME}",
        "  python3 main.py --serve --honeypot",
        "",
        "발급된 미끼:",
    ]
    for token in registry:
        lines.append(
            f"  - {token.token_id}  {token.kind_label:<14}  {token.filename}"
            + (f"  path={token.path}" if token.path else "")
        )
    lines += [
        "",
        "주의:",
        "  · 미끼 파일은 운영 서버의 .env·백업·키 파일이 있을 만한 위치에 둡니다.",
        "  · 값은 모두 HAWKEYE_CANARY_ 표식으로 시작하므로 실제 키로 오인되지 않습니다.",
        "  · 레지스트리 파일(canary_registry.json)은 외부에 공개하지 마세요.",
        "",
    ]
    return "\n".join(lines)


def write_bundle(registry: CanaryRegistry, directory: str | Path) -> dict:
    """미끼 파일과 레지스트리를 지정 폴더에 만든다 (사용자가 명시할 때만).

    반환: {"directory", "registry", "note", "files": [{"path","token","kind"}], "skipped"}
    같은 유형을 여러 개 발급하면 파일 이름 뒤에 토큰 식별자를 붙여 겹치지 않게 한다.
    """
    target = Path(directory).expanduser()
    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CanaryError(f"미끼 폴더를 만들지 못했습니다: {target} ({exc})") from None
    if not target.is_dir():
        raise CanaryError(f"미끼 폴더 경로가 디렉터리가 아닙니다: {target}")

    files: list[dict] = []
    used: set[str] = set()
    skipped: list[dict] = []

    for token in registry:
        name = token.filename
        if name in used:
            stem, dot, suffix = name.rpartition(".")
            name = f"{stem}.{token.token_id}{dot}{suffix}" if dot else f"{name}.{token.token_id}"
        path = target / name
        if path.exists():
            # 기존 파일은 덮어쓰지 않는다 (원본 보존 원칙).
            skipped.append({"path": str(path), "token": token.token_id, "reason": "이미 있음"})
            used.add(name)
            continue
        try:
            path.write_text(decoy_content(token), encoding="utf-8")
        except OSError as exc:
            skipped.append({"path": str(path), "token": token.token_id, "reason": str(exc)})
            continue
        used.add(name)
        files.append({"path": str(path), "token": token.token_id, "kind": token.kind})

    registry_path = registry.save(target / REGISTRY_NAME)
    note_path = target / CANARY_NOTE_NAME
    note_path.write_text(_note_text(registry, target), encoding="utf-8")
    return {
        "ok": True,
        "directory": str(target.resolve()),
        "registry": str(registry_path.resolve()),
        "note": str(note_path.resolve()),
        "files": files,
        "skipped": skipped,
        "summary": registry.summary(),
    }


# ---------------------------------------------------------------------------
# 허니팟 경로 매칭
# ---------------------------------------------------------------------------
def _extra_paths(registry: CanaryRegistry | None) -> list[str]:
    return registry.trap_paths() if registry is not None else []


def match_honeypot_path(value: str, extra_paths: list[str] | tuple[str, ...] = ()) -> str | None:
    """경로 문자열 하나가 미끼 경로이면 그 미끼 경로를 돌려준다."""
    if not value:
        return None
    normalized = normalize_path(value)
    for builtin in BUILTIN_HONEYPOT_PATHS:
        if normalized == normalize_path(builtin):
            return builtin
    for prefix in HONEYPOT_PREFIXES:
        if normalized.startswith(prefix):
            return normalized
    for name in HONEYPOT_FILE_PATHS:
        if normalized == normalize_path(name):
            return name
    for extra in extra_paths:
        if extra and normalized == normalize_path(extra):
            return extra
    return None


def find_honeypot_paths(text: str, extra_paths: list[str] | tuple[str, ...] = ()) -> list[str]:
    """로그 한 줄에서 미끼 경로를 모두 찾는다 (경로 필드가 없어도 잡는다)."""
    found: list[str] = []
    for pattern in (_TRAP_PATH_RE, _TRAP_FILE_RE):
        for match in pattern.finditer(text or ""):
            raw = match.group("path")
            hit = match_honeypot_path(raw, extra_paths)
            if hit and hit not in found:
                found.append(hit)
    return found


def is_trap_request_path(path: str) -> bool:
    """대시보드 허니팟 트랩이 응답할 경로인지 (`/trap/…` 구역만)."""
    normalized = normalize_path(path)
    return normalized.startswith("/trap/") and normalized != "/trap/"


# ---------------------------------------------------------------------------
# 트랩 응답 (대시보드 --honeypot 이 돌려주는 가짜 응답)
# ---------------------------------------------------------------------------
_NGINX_403 = (
    403,
    "text/html; charset=utf-8",
    "<html>\r\n<head><title>403 Forbidden</title></head>\r\n"
    "<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n"
    "<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n",
)


def trap_response(path: str) -> tuple[int, str, str]:
    """미끼 경로 요청에 돌려줄 그럴듯한 가짜 응답 (status, content_type, body).

    실제 데이터는 절대 담지 않는다. 모든 값은 더미이며 카나리 표식을 포함한다.
    """
    normalized = normalize_path(path)
    if normalized.endswith(".env") or "/.env" in normalized:
        dummy = f"{MARKER_PREFIX}TRAP_ENV_{_derived(normalized, 'env', 24)}"
        body = (
            "# HawkEye 허니팟 미끼 응답 — 실제 설정이 아닙니다.\n"
            "APP_ENV=production\n"
            "DEBUG=false\n"
            f"AWS_ACCESS_KEY_ID={dummy}\n"
            f"AWS_SECRET_ACCESS_KEY={dummy}\n"
            f"DATABASE_URL=postgres://trap_app:{dummy}@db-trap.internal:5432/appdb\n"
        )
        return 200, "text/plain; charset=utf-8", body
    if normalized.endswith(".json"):
        dummy_id = f"{MARKER_PREFIX}TRAP_KEY_{_derived(normalized, 'key', 24)}"
        payload = {
            "_hawkeye_canary": dummy_id,
            "_notice": "HawkEye 허니팟 미끼 응답 — 실제 자격증명이 아닙니다.",
            "type": "service_account",
            "project_id": "trap-project",
            "private_key_id": dummy_id,
            "client_email": "trap-svc@trap-project.iam.example.invalid",
        }
        return 200, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False, indent=2)
    if normalized.endswith(".sql"):
        body = (
            "-- HawkEye 허니팟 미끼 덤프 — 실제 데이터가 아닙니다.\n"
            f"-- {MARKER_PREFIX}TRAP_SQL_{_derived(normalized, 'sql', 24)}\n"
            "CREATE TABLE users (id INTEGER, email TEXT, role TEXT);\n"
            "INSERT INTO users VALUES (1, 'trap-user@example.invalid', 'admin');\n"
            "INSERT INTO users VALUES (2, 'trap-user2@example.invalid', 'user');\n"
        )
        return 200, "application/sql; charset=utf-8", body
    if normalized.endswith("/admin") or normalized.endswith("/administrator"):
        return _NGINX_403
    return 404, "application/json; charset=utf-8", json.dumps(
        {"ok": False, "error": "not found", "request_id": _derived(normalized, "404", 12)},
        ensure_ascii=False,
    )


# ---------------------------------------------------------------------------
# 탐지
# ---------------------------------------------------------------------------
def _event_haystack(event: Event) -> str:
    parts = [event.raw or ""]
    if event.path:
        parts.append(event.path)
    if event.ua:
        parts.append(event.ua)
    return " ".join(parts)


def _token_hits(events: list[Event], token: CanaryToken) -> list[Event]:
    hits: list[Event] = []
    for event in events:
        haystack = _event_haystack(event)
        if any(pattern and pattern in haystack for pattern in token.patterns):
            hits.append(event)
    return hits


def _ip_of(events: list[Event]) -> str | None:
    return next((event.src_ip for event in events if event.src_ip), None)


def detect_canary(events: list[Event], registry: CanaryRegistry | None = None) -> list[Alert]:
    """로그 이벤트에서 카나리 토큰 문자열과 미끼 경로 요청을 찾는다.

    미끼 파일을 읽었다는 것은 정상 사용자가 절대 하지 않는 일이므로,
    한 줄만 걸려도 위험 100점(확정 침해 신호)으로 올린다.
    """
    alerts: list[Alert] = []
    tokens = list(registry) if registry is not None else []
    extras = _extra_paths(registry)

    # 1) 카나리 토큰 문자열 — 가짜 시크릿 파일 내용이 어딘가에 등장
    for token in tokens:
        hits = _token_hits(events, token)
        if not hits:
            continue
        count = len(hits)
        alerts.append(
            Alert(
                rule="canary_token",
                severity=severity_for_score(SCORE_TOKEN),
                score=SCORE_TOKEN,
                reason=(
                    f"미끼 카나리 토큰 {token.token_id}('{token.label}')의 표식이 "
                    f"로그 {count}건에서 발견됐습니다 — 정상 사용자는 읽을 수 없는 가짜 "
                    f"시크릿 파일({token.filename})이 열렸다는 확정 신호이므로 침해로 간주해야 합니다."
                ),
                ip=_ip_of(hits),
                count=count,
                first_seen=hits[0].ts,
                last_seen=hits[-1].ts,
                evidence=_evidence(hits),
                label="카나리 토큰 발동",
                target=token.token_id,
                action=(
                    "카나리 토큰이 발동했습니다. 이 미끼 파일을 읽은 계정·프로세스를 즉시 확인하고, "
                    "해당 출발지를 차단한 뒤 서버 자격증명을 모두 교체하세요."
                ),
            )
        )

    # 2) 미끼(허니팟) 경로 요청 — 존재할 수 없는 경로
    grouped: dict[str, list[Event]] = {}
    for event in events:
        for path in find_honeypot_paths(_event_haystack(event), extras):
            bucket = grouped.setdefault(path, [])
            if not any(item is event for item in bucket):
                bucket.append(event)

    for path, hits in grouped.items():
        count = len(hits)
        alerts.append(
            Alert(
                rule="honeypot_path",
                severity=severity_for_score(SCORE_PATH),
                score=SCORE_PATH,
                reason=(
                    f"허니팟(미끼) 경로 '{path}' 요청이 로그 {count}건에서 확인됐습니다 — "
                    "실제 서비스에는 없는 경로이므로 정상 사용자가 아니라 내부 파일·백업을 "
                    "찾는 자동 스캔 또는 침입자입니다."
                ),
                ip=_ip_of(hits),
                count=count,
                first_seen=hits[0].ts,
                last_seen=hits[-1].ts,
                evidence=_evidence(hits),
                label="허니팟 경로 접근",
                target=path,
                action=(
                    "미끼 경로를 요청한 출발지를 차단하고, 같은 시간대의 디렉터리 열거·"
                    "파일 다운로드 요청을 함께 확인하세요. 이 경로에는 실제 데이터가 없습니다."
                ),
            )
        )

    return alerts


def alert_tokens(alerts: list[Alert]) -> list[str]:
    """경보 목록에서 발동한 카나리 토큰 식별자만 뽑는다 (보고서·화면용)."""
    found: list[str] = []
    for alert in alerts:
        if alert.rule == "canary_token" and alert.target and alert.target not in found:
            found.append(alert.target)
    return found


def alert_paths(alerts: list[Alert]) -> list[str]:
    """경보 목록에서 접근된 미끼 경로만 뽑는다 (보고서·화면용)."""
    found: list[str] = []
    for alert in alerts:
        if alert.rule == "honeypot_path" and alert.target and alert.target not in found:
            found.append(alert.target)
    return found


def is_canary_rule(rule: str) -> bool:
    return rule in ("canary_token", "honeypot_path")
