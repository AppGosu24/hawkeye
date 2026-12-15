"""HawkEye 피싱 메일 분석 엔진 (4단계).

표준 라이브러리 `email` 로 `.eml` 파일이나 붙여넣은 메일 원문을 **오프라인**으로
해석해 피싱 징후를 찾는다. 어떤 링크도 열지 않고, 첨부파일도 실행·저장하지 않는다.

점검 항목
---------
1. 발신자 위장 — `From` · `Reply-To` · `Return-Path` 도메인 불일치, 유명 서비스 유사 도메인
   (`paypa1.com`, `naverr.com`, `naver.com.security-check.top` …)
2. 인증 헤더 — `Authentication-Results` · `Received-SPF` 의 spf/dkim/dmarc 실패
3. 본문 링크 — 표시된 주소와 실제 `href` 불일치, IP 직접 링크, 단축 URL, 위험 TLD, 실행 파일 경로
4. 위험 첨부 — 실행 파일·매크로 문서·이중 확장자·HTML 첨부
5. 사회공학 문구 — 계정 정지·비밀번호 재설정·즉시 송금·인증번호 요구 (한국어·영어)

방어 전용·읽기 전용·로컬 전용. 네트워크로 나가는 코드는 없다.
"""

from __future__ import annotations

import html as html_lib
import ipaddress
import re
from dataclasses import dataclass
from email import policy
from email.message import Message
from email.parser import BytesParser, Parser
from pathlib import Path

from hawkeye.models import (
    SEVERITY_ORDER,
    Alert,
    Analysis,
    Event,
    severity_for_score,
    verdict_for_score,
)

MODE = "phishing"

_EVIDENCE_LIMIT = 5
_DETAIL_LIMIT = 12


class PhishingParseError(ValueError):
    """메일 원문을 해석하지 못했을 때 (한국어 메시지를 그대로 보여 준다)."""


# ---------------------------------------------------------------------------
# 1) 유명 서비스 · 유사 도메인
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Brand:
    """피싱이 가장 많이 사칭하는 서비스."""

    key: str
    domains: tuple[str, ...]
    names: tuple[str, ...] = ()


BRANDS: tuple[Brand, ...] = (
    Brand("paypal", ("paypal.com",), ("paypal", "페이팔")),
    Brand("naver", ("naver.com",), ("naver", "네이버")),
    Brand("kakao", ("kakao.com", "kakaocorp.com", "kakaopay.com"), ("kakao", "카카오")),
    Brand("google", ("google.com", "gmail.com", "youtube.com"), ("google", "구글")),
    Brand("microsoft", ("microsoft.com", "outlook.com", "office.com", "live.com"),
          ("microsoft", "마이크로소프트", "outlook")),
    Brand("apple", ("apple.com", "icloud.com"), ("apple", "애플")),
    Brand("amazon", ("amazon.com", "amazon.co.kr"), ("amazon", "아마존")),
    Brand("netflix", ("netflix.com",), ("netflix", "넷플릭스")),
    Brand("github", ("github.com",), ("github", "깃허브")),
    Brand("coupang", ("coupang.com",), ("coupang", "쿠팡")),
    Brand("samsung", ("samsung.com",), ("samsung", "삼성")),
    Brand("shinhan", ("shinhan.com",), ("shinhan", "신한은행", "신한카드")),
    Brand("woori", ("wooribank.com",), ("우리은행", "woori")),
    Brand("kb", ("kbcard.com", "kbank.com", "kbstar.com"), ("kb국민", "국민카드", "kbcard")),
    Brand("dropbox", ("dropbox.com",), ("dropbox", "드롭박스")),
    Brand("instagram", ("instagram.com",), ("instagram", "인스타그램")),
    Brand("facebook", ("facebook.com",), ("facebook", "페이스북", "meta")),
    Brand("dhl", ("dhl.com",), ("dhl",)),
    Brand("cj", ("cjlogistics.com",), ("cj대한통운", "대한통운")),
)

#: 두 글자 브랜드는 부분 문자열 오탐이 많아 '정확한 도메인' 판정에만 쓴다.
_MIN_TOKEN_LEN = 4

#: 단축 URL 서비스
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cut.ly", "cutt.ly", "rb.gy", "shorturl.at", "s.id", "han.gl", "me2.do",
    "vo.la", "url.kr", "buly.kr", "abit.ly", "t.ly", "lnkd.in", "tiny.cc",
}

#: 피싱에 자주 쓰이는 위험 최상위 도메인
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "ml", "cf", "ga",
    "work", "loan", "rest", "cam", "sbs", "icu", "buzz", "monster", "quest",
    "cyou", "cfd", "support", "review", "country", "stream", "download",
    "racing", "win", "bid", "date", "faith", "accountant", "science", "party",
    "trade", "webcam", "kim", "men", "icu",
}

EXECUTABLE_EXT = {
    "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "lnk", "iso", "img", "jar", "msi", "ps1", "reg", "cpl", "dll",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam", "xltm", "potm"}
HTML_EXT = {"html", "htm", "xhtml", "svg", "mhtml"}
ARCHIVE_EXT = {"zip", "rar", "7z", "cab", "gz", "tar", "ace", "arj"}
DOUBLE_EXT_RE = re.compile(
    r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv|zip|hwp|hwpx)"
    r"\.(?:exe|scr|js|jse|vbs|bat|cmd|lnk|iso|hta|com|pif)$"
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
ANCHOR_RE = re.compile(
    r"<a\b[^>]*?href\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
TAG_RE = re.compile(r"<[^>]+>")


@dataclass(frozen=True, slots=True)
class Phrase:
    """사회공학 문구 묶음."""

    label: str
    pattern: re.Pattern
    score: int


SOCIAL_PATTERNS: tuple[Phrase, ...] = (
    Phrase(
        "긴급·시간 압박",
        re.compile(
            r"(?i)긴급|즉시|지금\s*바로|24\s*시간|48\s*시간|당일|마감|최종\s*통보|"
            r"마지막\s*기회|오늘\s*안으로|urgent|immediately|within\s+24\s*hours|"
            r"final\s+(?:notice|warning)|last\s+(?:chance|warning)|act\s+now"
        ),
        20,
    ),
    Phrase(
        "계정 정지·제한 위협",
        re.compile(
            r"(?i)계정[이가은을]?\s*(?:정지|제한|잠김|차단|휴면|비활성)|이용이\s*제한|"
            r"정지될|차단될|본인\s*인증이\s*필요|계정을\s*확인|"
            r"account\s+(?:has\s+been|will\s+be)?\s*(?:suspended|locked|disabled|limited)|"
            r"unusual\s+(?:sign-?in|activity)|verify\s+your\s+account|"
            r"confirm\s+your\s+identity"
        ),
        30,
    ),
    Phrase(
        "비밀번호·인증정보 요구",
        re.compile(
            r"(?i)비밀번호[를을]?\s*(?:재설정|변경|입력|알려|회신)|아이디[를을]?\s*확인|"
            r"인증번호|보안\s*코드|일회용\s*번호|reset\s+your\s+password|"
            r"update\s+your\s+password|click\s+here\s+to\s+(?:verify|confirm|log\s*in)|"
            r"verification\s+code|one-?time\s+(?:code|password)|share\s+your\s+password"
        ),
        30,
    ),
    Phrase(
        "송금·결제 유도",
        re.compile(
            r"(?i)즉시\s*송금|송금해|입금해|계좌로\s*이체|결제가\s*(?:실패|취소)|"
            r"청구서|미납|환불|상품권|기프트\s*카드|wire\s+transfer|gift\s+card|"
            r"payment\s+(?:failed|overdue)|invoice\s+attached|bank\s+details"
        ),
        25,
    ),
    Phrase(
        "첨부·링크 실행 유도",
        re.compile(
            r"(?i)첨부(?:된|파일)[을를]?\s*(?:열|실행|확인)|아래\s*링크[를을]?\s*클릭|"
            r"클릭하(?:세요|시면)|download\s+and\s+(?:open|run)|"
            r"enable\s+(?:macros|editing)|open\s+the\s+attached"
        ),
        25,
    ),
)


# ---------------------------------------------------------------------------
# 2) 도메인 도우미
# ---------------------------------------------------------------------------
_SECOND_LEVEL = {"co", "or", "ne", "go", "ac", "re", "pe", "gov", "edu", "com", "net", "org"}


def _registered_label(domain: str) -> str:
    """`a.b.example.co.kr` → `example` (대략적인 등록 도메인 이름)."""
    labels = [part for part in domain.lower().split(".") if part]
    if len(labels) <= 1:
        return labels[0] if labels else ""
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL:
        return labels[-3]
    return labels[-2]


def _normalize_lookalike(label: str) -> str:
    """숫자·글자 바꿔치기(paypa1→paypal, rn→m)를 되돌린다."""
    text = label.lower()
    for source, target in (("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"),
                           ("5", "s"), ("7", "t"), ("8", "b"), ("9", "g")):
        text = text.replace(source, target)
    return text.replace("rn", "m").replace("vv", "w").replace("ii", "i").replace("-", "")


def _edit_distance(left: str, right: str, limit: int = 2) -> int:
    """작은 문자열용 편집 거리 (limit 을 넘으면 limit+1 을 돌려준다)."""
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    previous = list(range(len(right) + 1))
    for i, char_left in enumerate(left, start=1):
        current = [i]
        for j, char_right in enumerate(right, start=1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (char_left != char_right),
            ))
        previous = current
    return min(previous[-1], limit + 1)


def _domain_of(value: str) -> str | None:
    """헤더 값에서 마지막 이메일 주소의 도메인을 뽑는다."""
    matches = [match.group(1).lower().strip(".") for match in EMAIL_RE.finditer(str(value or ""))]
    return matches[-1] if matches else None


def _looks_like_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _url_host(url: str) -> str:
    text = html_lib.unescape(str(url or "")).strip()
    match = re.match(r"(?i)^(?:[a-z][a-z0-9+.\-]*:)?//([^/?#\s]+)", text)
    if not match:
        return ""
    host = match.group(1).rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[:host.find("]") + 1].lower() if "]" in host else host.lower()
    return host.split(":")[0].lower().strip(".")


def _display_domain(text: str) -> str:
    """표시 텍스트에서 도메인처럼 보이는 부분을 뽑는다 (`nid.naver.com`)."""
    cleaned = html_lib.unescape(TAG_RE.sub(" ", str(text or ""))).strip()
    match = re.search(
        r"(?i)\b((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
        r"(?:com|net|org|co\.kr|kr|io|me|dev|app|shop|site|online|xyz|top|info|biz|go\.kr|or\.kr))\b",
        cleaned,
    )
    return match.group(1).lower() if match else ""


def _brand_for_domain(domain: str) -> Brand | None:
    lowered = domain.lower().lstrip(".")
    for brand in BRANDS:
        if any(lowered == known or lowered.endswith("." + known) for known in brand.domains):
            return brand
    return None


# ---------------------------------------------------------------------------
# 3) 메일 해석
# ---------------------------------------------------------------------------
def _clean_header(value) -> str:
    if value is None:
        return ""
    text = str(value)
    return re.sub(r"\s+", " ", text).strip()


def _parse_message(text: str) -> Message:
    if not text.strip():
        raise PhishingParseError("메일 원문이 비어 있습니다. .eml 파일을 지정하거나 메일 원문을 붙여넣으세요.")
    try:
        message = Parser(policy=policy.default).parsestr(text)
    except Exception as exc:  # noqa: BLE001 - email 모듈이 던지는 예외를 한 곳에서 처리
        raise PhishingParseError(f"메일 헤더를 해석하지 못했습니다: {exc}") from None
    if not message.keys():
        raise PhishingParseError(
            "메일 헤더를 찾지 못했습니다. `From:`·`Subject:` 같은 헤더가 있는 .eml 원문을 넣어 주세요."
        )
    return message


def _parse_bytes(data: bytes) -> Message:
    try:
        return BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # noqa: BLE001
        raise PhishingParseError(f"메일 파일을 해석하지 못했습니다: {exc}") from None


def _headers(message: Message) -> dict:
    return {
        "From": _clean_header(message.get("From")),
        "Reply-To": _clean_header(message.get("Reply-To")),
        "Return-Path": _clean_header(message.get("Return-Path")),
        "Subject": _clean_header(message.get("Subject")),
        "Date": _clean_header(message.get("Date")),
        "Message-ID": _clean_header(message.get("Message-ID")),
        "To": _clean_header(message.get("To")),
        "X-Mailer": _clean_header(message.get("X-Mailer")),
        "Authentication-Results": _clean_header(message.get("Authentication-Results")),
        "Received-SPF": _clean_header(message.get("Received-SPF")),
    }


def _part_bytes(part: Message) -> bytes:
    """파트의 원본 바이트.

    `get_payload(decode=True)` 는 CTE 가 8bit·7bit 일 때 비ASCII 문자를
    `raw-unicode-escape` 로 바꿔 버려 한글이 깨진다. 그래서 그런 경우는
    원문 문자열을 그대로 UTF-8 로 인코딩해 쓴다.
    """
    cte = str(part.get("Content-Transfer-Encoding") or "").strip().lower()
    if cte in ("", "7bit", "8bit", "binary"):
        raw = part.get_payload(decode=False)
        if isinstance(raw, str):
            return raw.encode("utf-8", "replace")
        return bytes(raw or b"")
    try:
        return part.get_payload(decode=True) or b""
    except Exception:  # noqa: BLE001 - 깨진 파트는 빈 값으로 본다
        return b""


def _part_text(part: Message) -> str:
    """파트 본문을 문자열로 (charset 을 지키며)."""
    cte = str(part.get("Content-Transfer-Encoding") or "").strip().lower()
    if cte in ("", "7bit", "8bit", "binary"):
        raw = part.get_payload(decode=False)
        return raw if isinstance(raw, str) else str(raw or "")
    charset = part.get_content_charset() or "utf-8"
    try:
        return _part_bytes(part).decode(charset, errors="replace")
    except LookupError:
        return _part_bytes(part).decode("utf-8", errors="replace")


def _body_texts(message: Message) -> tuple[str, str]:
    """(일반 텍스트, HTML) 본문을 모은다. 첨부는 제외한다."""
    plains: list[str] = []
    htmls: list[str] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        if part.get_filename():
            continue
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        body = _part_text(part)
        (htmls if content_type == "text/html" else plains).append(body)
    return "\n".join(plains), "\n".join(htmls)


def _attachments(message: Message) -> list[dict]:
    found: list[dict] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = None
        try:
            filename = part.get_filename()
        except Exception:  # noqa: BLE001
            filename = None
        disposition = (part.get("Content-Disposition") or "").lower()
        if not filename and "attachment" not in disposition:
            continue
        try:
            size = len(_part_bytes(part))
        except Exception:  # noqa: BLE001
            size = 0
        found.append(
            {
                "name": filename or "(이름 없는 첨부)",
                "type": part.get_content_type(),
                "size": size,
            }
        )
    return found


def _auth_status(message: Message) -> dict:
    results = " ".join(_clean_header(item) for item in (message.get_all("Authentication-Results") or []))
    received_spf = " ".join(_clean_header(item) for item in (message.get_all("Received-SPF") or []))
    haystack = f"{results} {received_spf}"

    def status(key: str) -> str:
        match = re.search(rf"(?i)\b{key}\s*=\s*([A-Za-z]+)", haystack)
        return match.group(1).lower() if match else ""

    spf = status("spf")
    if not spf and re.match(r"(?i)\s*(fail|softfail|permerror)", received_spf):
        spf = re.match(r"(?i)\s*(\w+)", received_spf).group(1).lower()
    return {
        "spf": spf or "none",
        "dkim": status("dkim") or "none",
        "dmarc": status("dmarc") or "none",
        "source": "Authentication-Results" if results else ("Received-SPF" if received_spf else "없음"),
        "raw": results or received_spf,
    }


# ---------------------------------------------------------------------------
# 4) 점검 규칙
# ---------------------------------------------------------------------------
_FAIL_VALUES = {"fail", "softfail", "permerror", "temperror"}


def _auth_alerts(auth: dict) -> list[Alert]:
    failed = []
    if auth["spf"] in _FAIL_VALUES:
        failed.append(f"SPF {auth['spf']}")
    if auth["dkim"] in _FAIL_VALUES:
        failed.append(f"DKIM {auth['dkim']}")
    if auth["dmarc"] in _FAIL_VALUES:
        failed.append(f"DMARC {auth['dmarc']}")
    if not failed:
        return []

    if auth["dmarc"] in _FAIL_VALUES:
        score = 70
        note = "DMARC 실패는 발신 도메인이 이 메일을 보냈다는 것을 인정하지 않는다는 뜻입니다."
    elif len(failed) >= 2:
        score = 50
        note = "인증이 여러 항목에서 실패했습니다 — 발신자 주소가 위조됐을 가능성이 높습니다."
    else:
        score = 40
        note = "발신 서버가 도메인 소유자로 인증되지 않았습니다."
    return [
        Alert(
            rule="auth_fail",
            severity=severity_for_score(score),
            score=score,
            reason=(
                f"메일 인증 결과가 실패했습니다 ({', '.join(failed)}) — {note} "
                f"(출처: {auth['source']})"
            ),
            target=auth["source"],
            count=len(failed),
            evidence=[auth["raw"][:300]] if auth["raw"] else [],
            label="발신 인증 실패",
            action="이 메일을 열지 말고 삭제하고, 필요하면 서비스 공식 앱·주소로 직접 접속해 확인하세요.",
        )
    ]


def _sender_alerts(headers: dict) -> list[Alert]:
    alerts: list[Alert] = []
    from_domain = _domain_of(headers.get("From", ""))
    reply_domain = _domain_of(headers.get("Reply-To", ""))
    return_domain = _domain_of(headers.get("Return-Path", ""))

    if not from_domain:
        alerts.append(
            Alert(
                rule="sender_missing",
                severity=severity_for_score(35),
                score=35,
                reason=(
                    "발신자(From) 주소를 확인할 수 없습니다 — 정상 메일이라면 반드시 있어야 하는 정보입니다."
                ),
                target="From",
                count=1,
                evidence=[headers.get("From") or "(From 헤더 없음)"],
                label="발신자 정보 없음",
                action="발신자를 확인할 수 없는 메일은 첨부·링크를 열지 말고 삭제하세요.",
            )
        )
        return alerts

    if reply_domain and reply_domain != from_domain:
        alerts.append(
            Alert(
                rule="reply_to_mismatch",
                severity=severity_for_score(35),
                score=35,
                reason=(
                    f"표시된 발신 도메인({from_domain})과 회신 주소 도메인({reply_domain})이 다릅니다 — "
                    "회신을 유도해 대화를 가로채는 전형적인 수법입니다."
                ),
                target=reply_domain,
                count=1,
                evidence=[f"From: {headers.get('From')}", f"Reply-To: {headers.get('Reply-To')}"],
                label="회신 주소 불일치",
                action="회신하지 말고, 서비스 공식 고객센터 주소로 직접 문의하세요.",
            )
        )

    if return_domain and return_domain != from_domain:
        alert_score = 20
        alerts.append(
            Alert(
                rule="return_path_mismatch",
                severity=severity_for_score(alert_score),
                score=alert_score,
                reason=(
                    f"발신 도메인({from_domain})과 반송 주소 도메인({return_domain})이 다릅니다 — "
                    "대량 발송 대행을 거친 메일이거나 위조된 메일일 수 있습니다."
                ),
                target=return_domain,
                count=1,
                evidence=[f"From: {headers.get('From')}", f"Return-Path: {headers.get('Return-Path')}"],
                label="반송 주소 불일치",
                action="발신 도메인과 반송 주소가 다른 메일은 링크·첨부를 열지 마세요.",
            )
        )

    # 표시 이름이 유명 서비스를 사칭하는데 도메인이 다르면 강한 신호
    display = headers.get("From", "")
    display_text = display.split("<", 1)[0].strip().strip('"').lower()
    lower_display = display_text.replace(" ", "")
    for brand in BRANDS:
        if len(brand.key) < _MIN_TOKEN_LEN:
            continue
        claims = any(name in lower_display for name in brand.names if len(name) >= 3)
        if not claims:
            continue
        if _brand_for_domain(from_domain):
            continue
        alerts.append(
            Alert(
                rule="display_name_spoof",
                severity=severity_for_score(45),
                score=45,
                reason=(
                    f"표시 이름은 '{display_text[:40]}'인데 실제 발신 도메인은 {from_domain} 입니다 — "
                    "유명 서비스 이름만 빌려 온 위장 메일입니다."
                ),
                target=from_domain,
                count=1,
                evidence=[f"From: {display}"],
                label="표시 이름 위장",
                action="표시 이름이 아니라 실제 도메인을 기준으로 판단하고, 공식 앱에서 직접 확인하세요.",
            )
        )
        break
    return alerts


def _domain_alerts(domains: dict[str, str]) -> list[Alert]:
    """도메인 → 출처(From·Reply-To·링크 …) 매핑에서 유사 도메인을 찾는다."""
    alerts: list[Alert] = []
    for domain, where in domains.items():
        if not domain or "." not in domain:
            continue
        if _brand_for_domain(domain):
            continue
        label = _registered_label(domain)
        normalized = _normalize_lookalike(label)
        for brand in BRANDS:
            brand_key = brand.key
            if len(brand_key) < _MIN_TOKEN_LEN:
                continue
            brand_norm = _normalize_lookalike(brand_key)
            score = 0
            reason = ""
            if normalized == brand_norm and label != brand_key:
                score = 75
                reason = f"'{label}' 는 '{brand_key}' 의 글자를 숫자·비슷한 글자로 바꾼 유사 도메인입니다"
            elif _edit_distance(normalized, brand_norm, 1) <= 1 and len(label) >= _MIN_TOKEN_LEN:
                score = 75
                reason = f"'{label}' 는 '{brand_key}' 와 한 글자 차이인 유사 도메인입니다"
            elif (
                brand_norm in normalized
                and normalized != brand_norm
                and ("-" in label or "_" in label or len(normalized) - len(brand_norm) <= 2)
            ):
                score = 60
                reason = f"'{label}' 안에 '{brand_key}' 가 들어간 유사 도메인입니다"
            if score:
                alerts.append(
                    Alert(
                        rule="lookalike_domain",
                        severity=severity_for_score(score),
                        score=score,
                        reason=(
                            f"{reason} ({domain}, {where}) — 공식 도메인이 아닙니다."
                        ),
                        target=domain,
                        count=1,
                        evidence=[f"{where}: {domain}"],
                        label="유사 도메인",
                        action=(
                            "공식 도메인을 주소창에서 직접 확인하세요. 유사 도메인의 링크는 열지 말고 "
                            "계정 정보를 입력하지 마세요."
                        ),
                    )
                )
                break
            # 유명 브랜드가 하위 도메인에만 붙은 경우 (naver.com.security-check.top)
            if brand_key in domain and not domain.endswith("." + brand.domains[0]):
                token_parts = domain.split(".")[:-2] if len(domain.split(".")) > 2 else []
                if any(brand_key in part for part in token_parts):
                    alerts.append(
                        Alert(
                            rule="brand_in_subdomain",
                            severity=severity_for_score(65),
                            score=65,
                            reason=(
                                f"'{brand_key}' 이름이 하위 도메인에만 붙어 있습니다 ({domain}, {where}) — "
                                "실제 등록 도메인은 다른 곳입니다."
                            ),
                            target=domain,
                            count=1,
                            evidence=[f"{where}: {domain}"],
                            label="브랜드 하위 도메인 위장",
                            action="표시된 주소의 오른쪽(등록 도메인)을 확인하세요. 공식 도메인이 아닙니다.",
                        )
                    )
                    break
        if domain.startswith("xn--") or ".xn--" in domain:
            alerts.append(
                Alert(
                    rule="punycode_domain",
                    severity=severity_for_score(45),
                    score=45,
                    reason=(
                        f"퓨니코드(xn--) 국제화 도메인이 쓰였습니다 ({domain}, {where}) — "
                        "비슷한 글자로 유명 서비스를 흉내 낼 수 있습니다."
                    ),
                    target=domain,
                    count=1,
                    evidence=[f"{where}: {domain}"],
                    label="퓨니코드 도메인",
                    action="주소를 그대로 신뢰하지 말고 공식 앱에서 직접 확인하세요.",
                )
            )
    return alerts


def _link_issues(host: str, url: str) -> list[tuple[str, int, str, str]]:
    """URL 하나의 위험 요소를 (규칙, 점수, 근거, 권고) 목록으로 돌려준다."""
    issues: list[tuple[str, int, str, str]] = []
    if not host:
        return issues
    if _looks_like_ip(host):
        issues.append((
            "link_ip", 45,
            f"IP 주소를 직접 가리키는 링크입니다 ({host}) — 정상 서비스는 도메인을 씁니다.",
            "IP 주소 링크는 열지 마세요.",
        ))
    if host in SHORTENERS:
        issues.append((
            "link_shortener", 30,
            f"단축 URL({host})이라 실제 목적지를 알 수 없습니다.",
            "단축 URL은 실제 주소를 확인할 수 없으니 열지 마세요.",
        ))
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in RISKY_TLDS:
        issues.append((
            "link_risky_tld", 25,
            f"피싱에 자주 쓰이는 위험 최상위 도메인(.{tld})입니다.",
            f".{tld} 도메인의 링크는 신뢰하지 마세요.",
        ))
    path = re.sub(r"(?i)^(?:[a-z][a-z0-9+.\-]*:)?//[^/?#]*", "", html_lib.unescape(url))
    if re.search(r"(?i)\.(?:exe|scr|js|vbs|bat|cmd|lnk|iso|hta|msi|jar|ps1)(?:$|\?)", path):
        issues.append((
            "link_executable", 55,
            "링크가 실행 파일을 내려받게 되어 있습니다.",
            "실행 파일 다운로드 링크는 절대 열지 마세요.",
        ))
    if url.lower().startswith("http://"):
        issues.append((
            "link_plain_http", 15,
            "암호화되지 않은 HTTP 링크입니다.",
            "로그인·결제 정보를 입력하기 전에 주소가 https 인지 확인하세요.",
        ))
    return issues


def _link_alerts(plain: str, html_body: str) -> tuple[list[dict], list[Alert]]:
    links: list[dict] = []
    seen_urls: set[str] = set()
    category_hits: dict[str, list[dict]] = {}

    def record(url: str, text: str) -> None:
        cleaned = html_lib.unescape(url).strip().rstrip(".,;)")
        if not cleaned or cleaned.lower().startswith(("mailto:", "tel:", "#")):
            return
        if cleaned in seen_urls:
            return
        seen_urls.add(cleaned)
        host = _url_host(cleaned)
        display = _display_domain(text)
        issues = _link_issues(host, cleaned)
        if display and host and display != host:
            issues.append((
                "link_text_mismatch", 45,
                f"표시된 주소({display})와 실제 링크({host})가 다릅니다.",
                "표시된 주소만 믿지 말고 링크의 실제 주소를 확인하세요.",
            ))
        brand_display = next(
            (brand for brand in BRANDS
             if any(name in text.lower() for name in brand.names if len(name) >= 3)),
            None,
        )
        if brand_display and host and not _brand_for_domain(host):
            issues.append((
                "link_brand_disguise", 55,
                f"'{brand_display.key}' 관련 문구의 링크가 공식 도메인이 아닌 {host} 로 연결됩니다.",
                "공식 앱이나 주소를 직접 입력해 접속하세요.",
            ))
        item = {
            "href": cleaned[:300],
            "text": TAG_RE.sub(" ", text).strip()[:120],
            "domain": host,
            "display": display,
            "issues": [code for code, _, _, _ in issues],
        }
        if len(links) < _DETAIL_LIMIT:
            links.append(item)
        for code, score, why, action in issues:
            category_hits.setdefault(code, []).append(
                {"score": score, "why": why, "action": action, "url": cleaned[:200], "host": host}
            )

    for match in ANCHOR_RE.finditer(html_body or ""):
        href = match.group(1) or match.group(2) or match.group(3) or ""
        record(href, match.group(4) or "")
    for match in URL_RE.finditer(plain or ""):
        record(match.group(0), "")

    labels = {
        "link_ip": "IP 주소 직접 링크",
        "link_shortener": "단축 URL",
        "link_risky_tld": "위험 TLD 링크",
        "link_executable": "실행 파일 링크",
        "link_text_mismatch": "표시 주소와 실제 링크 불일치",
        "link_brand_disguise": "브랜드 사칭 링크",
        "link_plain_http": "암호화 없는 링크",
    }
    actions = {
        "link_ip": "IP 주소로 연결되는 링크는 열지 마세요.",
        "link_shortener": "단축 URL은 실제 목적지를 알 수 없으니 열지 마세요.",
        "link_risky_tld": "위험 최상위 도메인 링크는 열지 마세요.",
        "link_executable": "실행 파일을 내려받는 링크는 절대 열지 마세요.",
        "link_text_mismatch": "표시된 주소와 실제 링크가 다릅니다 — 링크를 누르지 말고 공식 앱에서 확인하세요.",
        "link_brand_disguise": "브랜드를 사칭한 링크입니다 — 공식 앱·주소로 직접 접속하세요.",
        "link_plain_http": "암호화되지 않은 링크에는 어떤 정보도 입력하지 마세요.",
    }

    alerts: list[Alert] = []
    for code, hits in category_hits.items():
        score = max(hit["score"] for hit in hits)
        if code == "link_text_mismatch" and len(hits) >= 2:
            score = max(score, 55)
        alerts.append(
            Alert(
                rule=code,
                severity=severity_for_score(score),
                score=score,
                reason=(
                    f"{labels.get(code, code)} {len(hits)}건 — {hits[0]['why']} "
                    f"(예: {hits[0]['url'][:80]})"
                ),
                target=hits[0]["host"],
                count=len(hits),
                evidence=[hit["url"] for hit in hits[:_EVIDENCE_LIMIT]],
                label=labels.get(code, code),
                action=actions.get(code, "의심스러운 링크는 열지 마세요."),
            )
        )
    alerts.sort(key=lambda alert: -alert.score)
    return links, alerts


def _attachment_alerts(attachments: list[dict]) -> list[Alert]:
    alerts: list[Alert] = []
    risky: list[tuple[str, int, str, str]] = []

    for item in attachments:
        name = item["name"]
        lower = name.lower()
        suffix = lower.rsplit(".", 1)[-1] if "." in lower else ""
        if DOUBLE_EXT_RE.search(lower):
            risky.append((name, 85, "정상 문서처럼 보이지만 실제로는 실행 파일인 이중 확장자입니다.",
                          "이중 확장자 첨부는 절대 열지 말고 즉시 삭제하세요."))
        elif suffix in EXECUTABLE_EXT:
            risky.append((name, 75, f"실행 파일(.{suffix})이 첨부돼 있습니다.",
                          "실행 파일 첨부는 열지 말고 발신자에게 다른 경로로 확인하세요."))
        elif suffix in MACRO_EXT:
            risky.append((name, 55, f"매크로가 들어갈 수 있는 문서(.{suffix})입니다.",
                          "매크로 실행을 허용하지 말고, 필요하면 문서를 신뢰할 수 있는 경로로 다시 받으세요."))
        elif suffix in HTML_EXT:
            risky.append((name, 45, f"HTML 첨부(.{suffix})는 가짜 로그인 화면일 수 있습니다.",
                          "HTML 첨부는 브라우저로 열지 말고 삭제하세요."))
        elif suffix in ARCHIVE_EXT:
            risky.append((name, 30, f"압축 파일(.{suffix})은 내부 실행 파일을 숨길 수 있습니다.",
                          "출처가 확실하지 않은 압축 첨부는 열지 마세요."))

    if not risky:
        return alerts
    best = max(score for _, score, _, _ in risky)
    by_score = sorted(risky, key=lambda item: -item[1])
    alerts.append(
        Alert(
            rule="dangerous_attachment",
            severity=severity_for_score(best),
            score=best,
            reason=(
                f"위험한 첨부파일 {len(risky)}개가 있습니다 — "
                + "; ".join(f"'{name}' ({why})" for name, _, why, _ in by_score[:3])
            ),
            target=by_score[0][0],
            count=len(risky),
            evidence=[f"첨부: {name}" for name, _, _, _ in by_score[:_EVIDENCE_LIMIT]],
            label="위험 첨부파일",
            action=by_score[0][3],
        )
    )
    return alerts


def _phrase_alerts(text: str) -> tuple[list[str], list[Alert]]:
    matched: list[tuple[str, int, list[str]]] = []
    for phrase in SOCIAL_PATTERNS:
        found = []
        for match in phrase.pattern.finditer(text or ""):
            word = match.group(0).strip()
            if word and word not in found:
                found.append(word)
            if len(found) >= 3:
                break
        if found:
            matched.append((phrase.label, phrase.score, found))

    if not matched:
        return [], []
    total = min(sum(score for _, score, _ in matched), 60)
    return (
        [label for label, _, _ in matched],
        [
            Alert(
                rule="social_engineering",
                severity=severity_for_score(total),
                score=total,
                reason=(
                    f"사회공학 문구 {len(matched)}종이 발견됐습니다 — "
                    + "; ".join(f"{label}({', '.join(words)})" for label, _, words in matched)
                ),
                target=matched[0][0],
                count=len(matched),
                evidence=[f"{label}: {', '.join(words)}" for label, _, words in matched[:_EVIDENCE_LIMIT]],
                label="사회공학 문구",
                action=(
                    "메일이 요구하는 링크·회신·송금은 하지 말고, 서비스 공식 앱이나 대표번호로 직접 확인하세요."
                ),
            )
        ],
    )


# ---------------------------------------------------------------------------
# 5) 전체 분석
# ---------------------------------------------------------------------------
def _stats(lines: int, links: list[dict], attachments: list[dict],
           auth: dict, domains: int, phrases: list[str]) -> dict:
    failed = sum(1 for key in ("spf", "dkim", "dmarc") if auth.get(key) in _FAIL_VALUES)
    external = sum(1 for link in links if link.get("domain"))
    return {
        "lines": lines,
        "events": 0,
        "unparsed": 0,
        "auth_fail": 0,
        "auth_success": 0,
        "web": 0,
        "process": 0,
        "network": 0,
        "other": 0,
        "unique_ips": 0,
        "unique_users": 0,
        "top_ip": (None, 0),
        "first_ts": None,
        "last_ts": None,
        # 피싱 메일 분석 전용
        "links": len(links),
        "external_links": external,
        "attachments": len(attachments),
        "auth_headers_failed": failed,
        "suspicious_domains": domains,
        "phrases": len(phrases),
        "subject": "",
    }


def _summary(alerts: list[Alert], stats: dict) -> str:
    if alerts:
        return alerts[0].reason
    return (
        "발신 도메인·인증 결과·본문 링크·첨부파일에서 위장 징후가 발견되지 않았습니다 "
        f"(링크 {stats['links']}개, 첨부 {stats['attachments']}개, SPF/DKIM/DMARC 실패 0건)."
    )


def _analyze(message: Message, text: str, source: str) -> Analysis:
    headers = _headers(message)
    plain, html_body = _body_texts(message)
    attachments = _attachments(message)
    auth = _auth_status(message)

    from_domain = _domain_of(headers.get("From", "")) or ""
    reply_domain = _domain_of(headers.get("Reply-To", "")) or ""
    return_domain = _domain_of(headers.get("Return-Path", "")) or ""
    links, link_alerts = _link_alerts(plain, html_body)
    phrases, phrase_alerts = _phrase_alerts(f"{plain}\n{TAG_RE.sub(' ', html_body)}")

    domain_map: dict[str, str] = {}
    for label, domain in (
        ("From", from_domain),
        ("Reply-To", reply_domain),
        ("Return-Path", return_domain),
    ):
        if domain and domain not in domain_map:
            domain_map[domain] = label
    for link in links:
        host = link.get("domain") or ""
        if host and host not in domain_map and not _looks_like_ip(host):
            domain_map[host] = "본문 링크"

    alerts: list[Alert] = []
    alerts += _sender_alerts(headers)
    alerts += _auth_alerts(auth)
    alerts += _domain_alerts(domain_map)
    alerts += link_alerts
    alerts += _attachment_alerts(attachments)
    alerts += phrase_alerts

    alerts.sort(key=lambda alert: (SEVERITY_ORDER[alert.severity], -alert.score, alert.rule))
    score = min(100, sum(alert.score for alert in alerts))
    lines = len(text.splitlines()) if text else 0
    stats = _stats(lines, links, attachments, auth, len(domain_map), phrases)
    stats["subject"] = headers.get("Subject", "")[:120]

    attachment_view = [
        {
            "name": item["name"][:120],
            "type": item["type"],
            "size": item["size"],
        }
        for item in attachments[:_DETAIL_LIMIT]
    ]

    return Analysis(
        source=source,
        events=[
            Event(line_no=index, raw=line, ts=None, kind="other")
            for index, line in enumerate((text or "").splitlines(), start=1)
        ],
        alerts=alerts,
        score=score,
        verdict=verdict_for_score(score),
        stats=stats,
        unparsed=[],
        rules=[],
        mode=MODE,
        summary=_summary(alerts, stats),
        details={
            "headers": headers,
            "auth": {key: auth[key] for key in ("spf", "dkim", "dmarc", "source")},
            "from_domain": from_domain,
            "reply_domain": reply_domain,
            "return_path_domain": return_domain,
            "links": links,
            "attachments": attachment_view,
            "phrases": phrases,
        },
    )


def analyze_phishing_text(text: str, source: str = "<메모리>") -> Analysis:
    """메일 원문 텍스트를 분석한다 (링크를 열지 않는다)."""
    return _analyze(_parse_message(text), text, source)


def analyze_phishing_file(path: str | Path) -> Analysis:
    """`.eml` 파일 하나를 읽어 분석한다 (원본은 수정하지 않는다)."""
    file_path = Path(path)
    data = file_path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    message = _parse_bytes(data)
    if not message.keys():
        raise PhishingParseError(
            "메일 헤더를 찾지 못했습니다. `From:`·`Subject:` 같은 헤더가 있는 .eml 파일인지 확인하세요."
        )
    return _analyze(message, text, str(file_path))
