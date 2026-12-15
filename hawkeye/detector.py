"""HawkEye 행동 이상 탐지 엔진.

방어 전용·읽기 전용이다. 로그를 해석해 기계 속도 행동을 찾아내고,
사람이 읽을 수 있는 한국어 근거와 3단계 판정(안전/주의/위험)을 돌려준다.
공격, 스캔, 역추적 기능은 존재하지 않는다.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from hawkeye import ioc
from hawkeye.canary import CanaryRegistry, detect_canary
from hawkeye.models import (
    KIND_AUTH_FAIL,
    KIND_AUTH_SUCCESS,
    KIND_NETWORK,
    KIND_PROCESS,
    KIND_WEB,
    Alert,
    Analysis,
    Event,
    SEVERITY_ORDER,
    severity_for_score,
    verdict_for_score,
)
from hawkeye.parser import DEFAULT_TIMEZONE, parse_file, parse_text
from hawkeye.rules import LEVEL_KO, RuleEngine, RuleMatch

# ---------------------------------------------------------------------------
# 탐지 파라미터
# ---------------------------------------------------------------------------
LOGIN_WINDOW_S = 10.0          # 로그인 실패를 묶어 보는 시간 창
LOGIN_GAP_S = 2.5              # 이 간격 이하로 이어지면 '연속된 자동 시도'로 본다
LOGIN_BURST_MIN = 5            # 창 안에서 이 횟수 이상이면 경보
SPRAY_USER_MIN = 5             # 창 안에서 이 수 이상의 서로 다른 계정이면 스프레이

ENUM_WINDOW_S = 10.0           # 경로 열거를 묶어 보는 시간 창
ENUM_MIN = 10                  # 창 안 민감 경로 조회가 이 횟수 이상이면 경보
ENUM_HIGH = 30                 # 이 이상이면 강한 열거 스캔
ENUM_MID = 20

HTTP_BURST_WINDOW_S = 5.0      # 일반 요청 폭주
HTTP_BURST_MIN = 50

SUCCESS_LOOKAHEAD_S = 600.0    # 무차별 대입 이후 성공을 찾는 시간

# 관리자·설정·백업·자격증명 등 '열거 스캔'의 표적이 되는 경로
SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|/)"
    r"(?:admin|administrator|adminer|wp-admin|wp-login\.php|wp-config\.php|"
    r"phpmyadmin|pma|\.git|\.env|\.aws|\.ssh|\.svn|backup|backups|db|database|"
    r"dump|config|console|manager|actuator|server-status|server-info|cgi-bin|"
    r"shell|setup|install|xmlrpc\.php|phpinfo\.php|vendor)"
    r"(?:[/?.]|$)"
    r"|\.(?:bak|sql|zip|tar|gz|old|swp|env|ini|conf|key|pem|passwd|shadow)$"
    r"|(?:etc/passwd|etc/shadow|proc/self|\.\./)"
)

_EVIDENCE_LIMIT = 5


def _epoch(ts: datetime | None) -> float | None:
    if ts is None:
        return None
    if ts.tzinfo is None:
        return ts.replace(tzinfo=DEFAULT_TIMEZONE).timestamp()
    return ts.timestamp()


def _best_window(times: list[float], window_s: float) -> tuple[int, int]:
    """정렬된 시각 목록에서 가장 많이 몰린 구간 (start, end) 인덱스를 찾는다."""
    count = len(times)
    best = (0, 0)
    end = 0
    for start in range(count):
        if end < start:
            end = start
        while end < count and times[end] - times[start] <= window_s:
            end += 1
        if end - start > best[1] - best[0]:
            best = (start, end)
    return best


def _fmt_seconds(value: float) -> str:
    if value >= 60:
        return f"{value / 60:.1f}분"
    return f"{value:.1f}초"


_DIGIT_WITH_BATCHIM = set("013678")   # 영·일·삼·육·칠·팔 → 받침 있음


def _with_iga(word: str) -> str:
    """숫자·한글 단어 뒤에 알맞은 주격 조사(이/가)를 붙인다."""
    if not word:
        return word
    last = word[-1]
    if last.isdigit():
        return word + ("이" if last in _DIGIT_WITH_BATCHIM else "가")
    code = ord(last)
    if 0xAC00 <= code <= 0xD7A3:
        return word + ("이" if (code - 0xAC00) % 28 else "가")
    return word + "이"


def _evidence(events: list[Event], limit: int = _EVIDENCE_LIMIT) -> list[str]:
    return [e.raw.rstrip("\n") for e in events[:limit]]


def _path_matches_sensitive(event: Event) -> bool:
    if not event.path:
        return False
    return bool(SENSITIVE_PATH_RE.search(event.path))


# ---------------------------------------------------------------------------
# 규칙 1: 짧은 시간에 반복되는 로그인 실패 (무차별 대입 / 패스워드 스프레이)
# ---------------------------------------------------------------------------
def _best_login_run(pairs: list[tuple[float, Event]]) -> tuple[list[Event], float]:
    """가장 강한 로그인 실패 묶음을 (이벤트들, 길이)로 돌려준다.

    두 가지를 모두 본다.
    - 연쇄(chain): 앞 시도와의 간격이 LOGIN_GAP_S 이하로 이어지는 구간
      → '1초 간격 24회' 같은 기계 속도 패턴을 창 크기와 무관하게 잡는다.
    - 창(window): 고정 시간 창 안에 몰린 횟수 (불규칙하지만 잦은 시도)
    """
    if not pairs:
        return [], 0.0
    pairs = sorted(pairs, key=lambda pair: pair[0])
    times = [pair[0] for pair in pairs]

    best_chain = [pairs[0]]
    chain = [pairs[0]]
    for previous, current in zip(pairs, pairs[1:]):
        if current[0] - previous[0] <= LOGIN_GAP_S:
            chain.append(current)
        else:
            chain = [current]
        if len(chain) > len(best_chain):
            best_chain = list(chain)

    start, end = _best_window(times, LOGIN_WINDOW_S)
    window = pairs[start:end]

    chosen = best_chain if len(best_chain) >= len(window) else window
    span = max(chosen[-1][0] - chosen[0][0], 0.0)
    return [event for _, event in chosen], span


def _detect_login_burst(events: list[Event]) -> list[Alert]:
    alerts: list[Alert] = []
    by_ip: dict[str, list[tuple[float, Event]]] = defaultdict(list)
    for event in events:
        if event.kind == KIND_AUTH_FAIL and event.src_ip and event.ts is not None:
            by_ip[event.src_ip].append((_epoch(event.ts), event))

    for ip, pairs in by_ip.items():
        window_events, span = _best_login_run(pairs)
        count = len(window_events)
        if count < LOGIN_BURST_MIN:
            continue

        interval = span / (count - 1) if count > 1 else 0.0
        users = sorted({e.user for e in window_events if e.user})
        user_text = f" (계정 {len(users)}개)" if users else ""

        if count >= 20:
            score = 75
        elif count >= 10:
            score = 55
        else:
            score = 30

        speed = f"평균 {interval:.1f}초 간격" if interval else "한순간에"
        if interval and interval <= 3:
            tail = "사람이 낼 수 없는 기계 속도의 무차별 대입·패스워드 스프레이입니다."
        else:
            tail = "짧은 시간에 몰린 반복 로그인으로, 자동화된 대입 시도가 의심됩니다."

        alerts.append(
            Alert(
                rule="login_burst",
                severity=severity_for_score(score),
                score=score,
                reason=(
                    f"{ip}에서 로그인 실패 {count}건이 {_fmt_seconds(span)} 동안 "
                    f"{speed}으로 반복됐습니다{user_text}. {tail}"
                ),
                ip=ip,
                count=count,
                first_seen=window_events[0].ts,
                last_seen=window_events[-1].ts,
                evidence=_evidence(window_events),
            )
        )

        # 같은 창에서 여러 계정을 훑었는지 = 패스워드 스프레이
        if len(users) >= SPRAY_USER_MIN:
            spray_score = 15
            alerts.append(
                Alert(
                    rule="login_spray",
                    severity=severity_for_score(spray_score),
                    score=spray_score,
                    reason=(
                        f"같은 시간대에 서로 다른 계정 {len(users)}개로 로그인을 시도했습니다 — "
                        "한 계정이 아닌 전체 계정을 노리는 패스워드 스프레이 패턴입니다."
                    ),
                    ip=ip,
                    count=len(users),
                    first_seen=window_events[0].ts,
                    last_seen=window_events[-1].ts,
                    evidence=_evidence(window_events),
                )
            )
    return alerts


# ---------------------------------------------------------------------------
# 규칙 2: 짧은 시간에 몰리는 관리자·설정 경로 조회 (디렉터리 열거 스캔)
# ---------------------------------------------------------------------------
def _detect_enumeration(events: list[Event]) -> list[Alert]:
    alerts: list[Alert] = []
    by_ip: dict[str, list[tuple[float, Event]]] = defaultdict(list)
    for event in events:
        if event.kind == KIND_WEB and event.src_ip and _path_matches_sensitive(event) and event.ts is not None:
            by_ip[event.src_ip].append((_epoch(event.ts), event))

    for ip, pairs in by_ip.items():
        pairs.sort(key=lambda pair: pair[0])
        times = [pair[0] for pair in pairs]
        start, end = _best_window(times, ENUM_WINDOW_S)
        count = end - start
        if count < ENUM_MIN:
            continue

        window_events = [pair[1] for pair in pairs[start:end]]
        span = max(times[end - 1] - times[start], 1.0)
        rate = count / span
        not_found = sum(1 for e in window_events if e.status in (403, 404))
        paths = []
        for event in window_events:
            if event.path and event.path not in paths:
                paths.append(event.path)

        if count >= ENUM_HIGH:
            score = 65
        elif count >= ENUM_MID:
            score = 45
        else:
            score = 30

        missing = f" (그중 {not_found}건이 403/404 응답)" if not_found else ""
        sample_paths = ", ".join(paths[:3])
        alerts.append(
            Alert(
                rule="enumeration",
                severity=severity_for_score(score),
                score=score,
                reason=(
                    f"{_with_iga(ip)} {_fmt_seconds(span)} 동안 관리자·설정·백업 경로를 {count}건 조회했습니다"
                    f"{missing} — 초당 {rate:.1f}건의 자동 디렉터리·권한 열거 스캔입니다. "
                    f"(예: {sample_paths})"
                ),
                ip=ip,
                count=count,
                first_seen=window_events[0].ts,
                last_seen=window_events[-1].ts,
                evidence=_evidence(window_events),
            )
        )
    return alerts


# ---------------------------------------------------------------------------
# 규칙 3: 짧은 시간의 대량 일반 요청 (자동화 폭주)
# ---------------------------------------------------------------------------
def _detect_http_burst(events: list[Event]) -> list[Alert]:
    alerts: list[Alert] = []
    by_ip: dict[str, list[tuple[float, Event]]] = defaultdict(list)
    for event in events:
        if event.kind == KIND_WEB and event.src_ip and not _path_matches_sensitive(event) and event.ts is not None:
            by_ip[event.src_ip].append((_epoch(event.ts), event))

    for ip, pairs in by_ip.items():
        pairs.sort(key=lambda pair: pair[0])
        times = [pair[0] for pair in pairs]
        start, end = _best_window(times, HTTP_BURST_WINDOW_S)
        count = end - start
        if count < HTTP_BURST_MIN:
            continue
        window_events = [pair[1] for pair in pairs[start:end]]
        span = max(times[end - 1] - times[start], 1.0)
        score = 20
        alerts.append(
            Alert(
                rule="http_burst",
                severity=severity_for_score(score),
                score=score,
                reason=(
                    f"{_with_iga(ip)} {_fmt_seconds(span)}에 일반 요청 {count}건(초당 {count / span:.1f}건)을 보냈습니다 — "
                    "브라우저 사용자가 아닌 자동화된 대량 요청으로 보입니다."
                ),
                ip=ip,
                count=count,
                first_seen=window_events[0].ts,
                last_seen=window_events[-1].ts,
                evidence=_evidence(window_events),
            )
        )
    return alerts


# ---------------------------------------------------------------------------
# 규칙 4: 외부 데이터 수집 서비스로의 반복 전송 (유출 경로)
# ---------------------------------------------------------------------------
def _detect_exfiltration(events: list[Event]) -> list[Alert]:
    hits: list[Event] = []
    domains: Counter[str] = Counter()

    for event in events:
        haystack = " ".join(
            part for part in (event.host, event.path, event.process) if part
        )
        if event.kind == KIND_NETWORK:
            haystack = f"{haystack} {event.raw}"
        domain = ioc.match_exfil_domain(haystack)
        if domain:
            hits.append(event)
            domains[domain] += 1

    if not hits:
        return []

    hits.sort(key=lambda event: _epoch(event.ts) or 0.0)
    count = len(hits)
    score = 70 if count >= 3 else 45
    top_domain = domains.most_common(1)[0][0]
    alerts = [
        Alert(
            rule="exfiltration",
            severity=severity_for_score(score),
            score=score,
            reason=(
                f"외부 데이터 수집 사이트 '{top_domain}'로 {count}건 전송됐습니다 — "
                "내부 데이터를 외부로 빼돌리는 통로가 열렸을 수 있습니다."
            ),
            ip=hits[0].src_ip,
            count=count,
            first_seen=hits[0].ts,
            last_seen=hits[-1].ts,
            evidence=_evidence(hits),
        )
    ]

    hosts = [h for h in domains if h != top_domain]
    if hosts:
        alerts.append(
            Alert(
                rule="exfiltration_domain",
                severity=severity_for_score(20),
                score=20,
                reason=(
                    f"추가 외부 수집 사이트({', '.join(hosts[:3])})로도 전송이 확인됐습니다 — "
                    "같은 유출 시도의 일부일 수 있습니다."
                ),
                ip=hits[0].src_ip,
                count=sum(domains[h] for h in hosts),
                first_seen=hits[0].ts,
                last_seen=hits[-1].ts,
                evidence=_evidence(hits),
            )
        )
    return alerts


# ---------------------------------------------------------------------------
# 규칙 5: 알려진 침해 지표(IOC) 문자열 탐지
# ---------------------------------------------------------------------------
def _detect_ioc(events: list[Event]) -> list[Alert]:
    matches: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        haystack = " ".join(
            part for part in (event.process, event.path, event.host) if part
        )
        if event.kind == KIND_PROCESS:
            haystack = f"{haystack} {event.raw}"
        for indicator in ioc.match_string_indicators(haystack):
            matches[indicator.name].append(event)

    if not matches:
        return []

    names = list(matches)
    hits = [event for events_by_name in matches.values() for event in events_by_name]
    hits.sort(key=lambda e: _epoch(e.ts) or 0.0)
    score = 70
    first = ioc.STRING_INDICATORS[0]
    alert = Alert(
        rule="ioc_string",
        severity=severity_for_score(score),
        score=score,
        reason=(
            f"프로세스 명령줄·경로에서 알려진 침해 지표({', '.join(names)})가 발견됐습니다 — "
            f"{first.note}이며, 기계 속도 자동 침투가 이미 실행 중일 수 있습니다."
        ),
        ip=next((e.src_ip for e in hits if e.src_ip), None),
        count=len(hits),
        first_seen=hits[0].ts,
        last_seen=hits[-1].ts,
        evidence=_evidence(hits),
    )
    return [alert]


# ---------------------------------------------------------------------------
# 규칙 6: 무차별 대입 직후 같은 출발지의 로그인 성공 (침해 가능성)
# ---------------------------------------------------------------------------
def _detect_success_after_burst(events: list[Event]) -> list[Alert]:
    alerts: list[Alert] = []

    fails: dict[str, list[tuple[float, Event]]] = defaultdict(list)
    for event in events:
        if event.kind == KIND_AUTH_FAIL and event.src_ip and event.ts is not None:
            fails[event.src_ip].append((_epoch(event.ts), event))

    successes: dict[str, list[tuple[float, Event]]] = defaultdict(list)
    for event in events:
        if event.kind == KIND_AUTH_SUCCESS and event.src_ip and event.ts is not None:
            successes[event.src_ip].append((_epoch(event.ts), event))

    for ip, fail_pairs in fails.items():
        burst_events, _ = _best_login_run(fail_pairs)
        if len(burst_events) < LOGIN_BURST_MIN:
            continue
        burst_start = _epoch(burst_events[0].ts)
        burst_end = _epoch(burst_events[-1].ts)

        for when, success in sorted(successes.get(ip, []), key=lambda p: p[0]):
            if burst_start <= when <= burst_end + SUCCESS_LOOKAHEAD_S:
                success_user = success.user or "알 수 없는 계정"
                alerts.append(
                    Alert(
                        rule="success_after_burst",
                        severity=severity_for_score(55),
                        score=55,
                        reason=(
                            f"무차별 대입이 있은 직후 같은 출발지({ip})에서 '{success_user}' 계정 로그인에 성공했습니다 — "
                            "계정이 실제로 뚫렸을 가능성이 있으니 즉시 비밀번호 변경과 세션 점검이 필요합니다."
                        ),
                        ip=ip,
                        user=success.user,
                        count=1,
                        first_seen=success.ts,
                        last_seen=success.ts,
                        evidence=[success.raw.rstrip("\n")],
                    )
                )
                break
    return alerts


# ---------------------------------------------------------------------------
# 규칙 7: 사용자·기본 제공 Sigma / YARA 룰 (3단계)
# ---------------------------------------------------------------------------
def _detect_rule_engine(events: list[Event], engine: RuleEngine | None) -> list[Alert]:
    """Sigma/YARA 룰을 이벤트에 적용해 경보를 만든다.

    룰은 hawkeye/rules.py 의 순수 파이썬 평가기가 읽는다. 룰 하나가 여러 줄에
    걸리면 경보 하나로 묶고, 원본 로그 근거(최대 5줄)를 함께 남긴다.
    """
    if engine is None or not len(engine):
        return []

    alerts: list[Alert] = []
    for rule in engine:
        matches: list[RuleMatch] = []
        for event in events:
            result = rule.match(event)
            if result is not None:
                matches.append(result)
        if not matches:
            continue

        matches.sort(key=lambda item: _epoch(item.event.ts) or 0.0)
        first = matches[0].event
        last = matches[-1].event
        reason = (
            f"{rule.kind} 룰 '{rule.name}'에 로그 {len(matches)}건이 일치했습니다 "
            f"(심각도 {LEVEL_KO.get(rule.level, rule.level)})"
        )
        if rule.description:
            reason += f" — {rule.description}"
        details: list[str] = []
        for item in matches:
            for detail in item.details:
                if detail not in details:
                    details.append(detail)
        if details:
            shown = ", ".join(details[:3])
            if len(details) > 3:
                shown += f" 외 {len(details) - 3}개"
            reason += f" (일치 항목: {shown})"

        alerts.append(
            Alert(
                rule=rule.rule_id,
                severity=rule.severity,
                score=rule.score,
                reason=reason,
                ip=next((m.event.src_ip for m in matches if m.event.src_ip), None),
                user=next((m.event.user for m in matches if m.event.user), None),
                count=len(matches),
                first_seen=first.ts,
                last_seen=last.ts,
                evidence=_evidence([m.event for m in matches]),
                label=rule.name,
                rule_type=rule.kind,
                rule_source=rule.source,
            )
        )
    return alerts


# ---------------------------------------------------------------------------
# 전체 분석
# ---------------------------------------------------------------------------
def _build_stats(events: list[Event], unparsed: list[str]) -> dict:
    kinds = Counter(event.kind for event in events)
    ips = Counter(event.src_ip for event in events if event.src_ip)
    users = {event.user for event in events if event.user}
    timed = [event.ts for event in events if event.ts is not None]
    timed.sort(key=_epoch)
    return {
        "lines": len(events) + len(unparsed),
        "events": len(events),
        "unparsed": len(unparsed),
        "auth_fail": kinds.get(KIND_AUTH_FAIL, 0),
        "auth_success": kinds.get(KIND_AUTH_SUCCESS, 0),
        "web": kinds.get(KIND_WEB, 0),
        "process": kinds.get(KIND_PROCESS, 0),
        "network": kinds.get(KIND_NETWORK, 0),
        "other": kinds.get("other", 0),
        "unique_ips": len(ips),
        "unique_users": len(users),
        "top_ip": ips.most_common(1)[0] if ips else (None, 0),
        "first_ts": timed[0] if timed else None,
        "last_ts": timed[-1] if timed else None,
    }


def analyze_events(events: list[Event], source: str = "<메모리>",
                   unparsed: list[str] | None = None,
                   rules: RuleEngine | None = None,
                   canary: CanaryRegistry | None = None) -> Analysis:
    """정규화된 이벤트 목록을 분석해 판정을 만든다.

    `rules` 로 Sigma/YARA 룰 엔진을 넘기면 기본 탐지 규칙에 더해
    사용자 정의 룰까지 함께 적용한다.
    `canary` 로 카나리 레지스트리(5단계)를 넘기면 등록된 미끼 토큰·경로를
    함께 감시한다 (미끼가 한 번이라도 보이면 위험 100점).
    """
    unparsed = unparsed or []
    alerts: list[Alert] = []
    alerts += _detect_login_burst(events)
    alerts += _detect_success_after_burst(events)
    alerts += _detect_enumeration(events)
    alerts += _detect_http_burst(events)
    alerts += _detect_exfiltration(events)
    alerts += _detect_ioc(events)
    alerts += detect_canary(events, canary)
    alerts += _detect_rule_engine(events, rules)

    alerts.sort(key=lambda a: (SEVERITY_ORDER[a.severity], -a.score, a.rule))

    score = min(100, sum(alert.score for alert in alerts))
    return Analysis(
        source=source,
        events=events,
        alerts=alerts,
        score=score,
        verdict=verdict_for_score(score),
        stats=_build_stats(events, unparsed),
        unparsed=unparsed,
        rules=rules.export() if rules is not None else [],
    )


def analyze_file(path: str | Path, rules: RuleEngine | None = None,
                 canary: CanaryRegistry | None = None) -> Analysis:
    """로그 파일 하나를 분석한다."""
    file_path = Path(path)
    events, unparsed = parse_file(file_path)
    return analyze_events(
        events, source=str(file_path), unparsed=unparsed, rules=rules, canary=canary
    )


def analyze_text(text: str, source: str = "<메모리>", rules: RuleEngine | None = None,
                 canary: CanaryRegistry | None = None) -> Analysis:
    """로그 텍스트를 분석한다 (테스트·파이프 입력용)."""
    events, unparsed = parse_text(text)
    return analyze_events(events, source=source, unparsed=unparsed, rules=rules, canary=canary)


def summary_reason(analysis: Analysis) -> str:
    """판정 한 줄 요약. 경보가 없으면 안전 근거를 만들어 준다.

    4단계 분석기(노출면·피싱)는 `analysis.summary` 에 자기 맥락의 요약을 담아 둔다.
    """
    if analysis.summary:
        return analysis.summary
    if analysis.alerts:
        return analysis.alerts[0].reason
    stats = analysis.stats
    return (
        f"기계 속도 로그인 반복·대량 경로 열거·외부 유출 징후가 모두 임계값 아래입니다 "
        f"(로그인 실패 {stats['auth_fail']}건, 웹 요청 {stats['web']}건, 출발지 {stats['unique_ips']}곳)."
    )
