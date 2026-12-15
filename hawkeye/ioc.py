"""HawkEye 침해 지표(IOC) 목록.

방어 목적의 '탐지 사전'일 뿐이며, 어떤 공격 기법이나 도구 사용법도 담지 않는다.
목록은 사용자가 직접 늘릴 수 있다 (README 참고).
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Indicator:
    name: str          # 화면에 보여줄 이름
    pattern: re.Pattern  # 탐지 정규식
    note: str          # 근거 문구에 덧붙일 설명


# ARTEX / ARTX 계열 자동 침투 도구의 문자열 지표 (프로세스 명령줄·경로에서 탐지)
STRING_INDICATORS: tuple[Indicator, ...] = (
    Indicator(
        name="ARTEX",
        pattern=re.compile(r"(?i)\bartex\b"),
        note="LLM 다중 에이전트 기반 자동 침투 도구의 이름",
    ),
    Indicator(
        name="ARTX",
        pattern=re.compile(r"(?i)\bartx\b"),
        note="ARTEX 계열 도구의 축약 지표",
    ),
    Indicator(
        name="ARTEX agent 파일",
        pattern=re.compile(r"(?i)\bartex[-_ ]?(agent|framework|runner|cli)\b"),
        note="ARTEX 에이전트 실행 파일/모듈 이름",
    ),
)

# 데이터 유출(exfiltration)에 흔히 쓰이는 외부 수집 서비스 도메인
EXFIL_DOMAINS: tuple[str, ...] = (
    "webhook.site",
    "requestbin.net",
    "requestbin.io",
    "requestcatcher.com",
    "pipedream.net",
    "interact.sh",
    "oast.fun",
    "oast.me",
    "oast.pro",
    "burpcollaborator.net",
    "canarytokens.com",
    "canarytokens.org",
    "hookbin.com",
    "beeceptor.com",
    "transfer.sh",
    "paste.rs",
    "0x0.st",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
)

# 알려진 악성 출발지 IP (사용자가 직접 채워 넣는 자리, 기본값은 비어 있음)
KNOWN_BAD_IPS: tuple[str, ...] = ()


def match_string_indicators(text: str | None) -> list[Indicator]:
    """문자열에서 IOC를 찾는다."""
    if not text:
        return []
    return [ind for ind in STRING_INDICATORS if ind.pattern.search(text)]


def match_exfil_domain(text: str | None) -> str | None:
    """문자열에 외부 수집 서비스 도메인이 있으면 그 도메인을 돌려준다."""
    if not text:
        return None
    lowered = text.lower()
    for domain in EXFIL_DOMAINS:
        if domain in lowered:
            return domain
    return None
