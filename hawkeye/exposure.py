"""HawkEye 노출면 점검 엔진 (4단계).

실제 포트 스캔·접속은 하지 않는다. 사용자가 이미 받아 둔
`ss` · `netstat` · `lsof` 출력 텍스트와 `.env` · `nginx.conf` ·
`docker-compose.yml` 같은 설정 파일만 읽어서

- 바깥 인터페이스(`0.0.0.0` / `::` / `*`)에 열린 DB·캐시·관리 포트
- 운영에 그대로 두면 위험한 설정(디버그 모드, 과도한 허용, 취약 TLS …)
- 파일에 평문으로 남은 시크릿·API 키·비밀번호

를 찾아 한국어 근거와 3단계 판정(안전/주의/위험)으로 돌려준다.
시크릿 값은 리포트에 그대로 남기지 않고 앞뒤 일부만 남겨 `***` 로 가린다.

방어 전용·읽기 전용·로컬 전용. 네트워크로 나가는 코드는 없다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from hawkeye.models import (
    KIND_OTHER,
    SEVERITY_ORDER,
    Alert,
    Analysis,
    Event,
    severity_for_score,
    verdict_for_score,
)

MODE = "exposure"

_EVIDENCE_LIMIT = 5
_DETAIL_LIMIT = 24

# ---------------------------------------------------------------------------
# 1) 포트 덤프 분석
# ---------------------------------------------------------------------------
#: `0.0.0.0:3306`, `[::]:6379`, `:::22`, `*:8080`, `127.0.0.1:8000`,
#: `0.0.0.0:2375->2375/tcp` 같은 표기를 잡는다.
SOCKET_RE = re.compile(
    r"(?P<host>\[[0-9A-Fa-f:.]+\]|(?:\d{1,3}\.){3}\d{1,3}|::[0-9A-Fa-f:]*|\*)"
    r":(?P<port>\d{1,5})"
)

WILDCARD_HOSTS = {"0.0.0.0", "::", "[::]", "*", "", ":::"}
LOOPBACK_PREFIXES = ("127.", "::1", "[::1]", "localhost")

#: 포트 덤프의 상태 표기 (대문자만 — nginx 의 `listen` 지시어와 구분한다)
LISTEN_RE = re.compile(r"\bLISTEN(?:ING)?\b")


@dataclass(frozen=True, slots=True)
class PortService:
    """포트 하나의 의미와 기본 위험도."""

    name: str
    score: int
    note: str
    action: str


#: 잘 알려진 DB·캐시·관리 포트. 여기 없는 포트는 '기타 공개 포트'로 묶어 정보 등급으로만 알린다.
PORT_SERVICES: dict[int, PortService] = {
    21: PortService(
        "FTP", 55,
        "FTP는 아이디·비밀번호와 파일 내용이 암호화 없이 오갑니다.",
        "FTP를 끄고 SFTP/FTPS로 바꾸거나, 꼭 필요하면 허용 IP만 접속하도록 제한하세요.",
    ),
    22: PortService(
        "SSH", 30,
        "SSH가 바깥에 열려 있으면 비밀번호 대입 공격의 표적이 됩니다.",
        "SSH는 키 인증만 허용하고(PasswordAuthentication no), 가능하면 허용 IP 대역으로 제한하세요.",
    ),
    23: PortService(
        "Telnet", 80,
        "Telnet은 모든 내용이 평문으로 오가 도청·변조에 그대로 노출됩니다.",
        "Telnet을 즉시 끄고 SSH로 교체하세요.",
    ),
    2375: PortService(
        "Docker API", 90,
        "인증 없는 Docker API는 호스트의 root 권한과 같습니다 — 누구나 컨테이너를 띄워 서버를 장악할 수 있습니다.",
        "2375 를 즉시 닫고, 원격 제어가 필요하면 TLS(2376)와 인증서·방화벽으로만 허용하세요.",
    ),
    2376: PortService(
        "Docker API(TLS)", 55,
        "Docker API가 외부에 열려 있습니다. TLS 인증서가 유출되면 호스트 권한이 그대로 넘어갑니다.",
        "Docker API는 로컬 소켓만 쓰고, 원격은 VPN·방화벽 뒤로 제한하세요.",
    ),
    3306: PortService(
        "MySQL", 65,
        "MySQL이 바깥에 열려 있으면 계정 대입·데이터 탈취 시도가 바로 들어옵니다.",
        "MySQL 을 내부 주소(127.0.0.1·사설 대역)에만 바인딩하고, 계정별 접속 호스트를 제한하세요.",
    ),
    5432: PortService(
        "PostgreSQL", 65,
        "PostgreSQL이 바깥에 열려 있으면 계정 대입·데이터 탈취 시도가 바로 들어옵니다.",
        "PostgreSQL 을 사설 주소에만 바인딩하고 pg_hba.conf 의 허용 대역을 최소화하세요.",
    ),
    6379: PortService(
        "Redis", 80,
        "Redis는 기본 설정에 인증이 없어, 열려 있으면 누구나 데이터를 읽고 쓸 수 있고 설정에 따라 명령 실행까지 가능합니다.",
        "Redis 를 127.0.0.1 에만 바인딩하고 requirepass(또는 ACL)와 방화벽을 함께 적용하세요.",
    ),
    27017: PortService(
        "MongoDB", 80,
        "MongoDB가 인증 없이 바깥에 열려 있으면 전체 데이터베이스를 그대로 내려받을 수 있습니다.",
        "MongoDB 에 인증을 켜고 바인딩을 사설 주소로 제한하세요.",
    ),
    9200: PortService(
        "Elasticsearch", 80,
        "Elasticsearch 는 기본 설정에서 인증이 없어, 열려 있으면 전체 색인을 읽거나 삭제할 수 있습니다.",
        "Elasticsearch 앞에 인증 프록시를 두고 외부 접근을 차단하세요.",
    ),
    9300: PortService(
        "Elasticsearch 전송", 65,
        "Elasticsearch 노드 간 전송 포트가 외부에 열려 있습니다.",
        "전송 포트(9300)는 클러스터 내부에서만 열리도록 방화벽을 설정하세요.",
    ),
    11211: PortService(
        "Memcached", 75,
        "Memcached 는 인증이 없고, UDP 증폭 공격의 대표적인 발원지로 악용됩니다.",
        "Memcached 를 127.0.0.1 에만 바인딩하고 UDP 를 끄세요.",
    ),
    1433: PortService(
        "MS SQL", 65,
        "MS SQL 이 바깥에 열려 있으면 계정 대입·데이터 탈취 시도가 들어옵니다.",
        "MS SQL 을 내부 주소에만 바인딩하고 sa 계정을 비활성화하세요.",
    ),
    1521: PortService(
        "Oracle", 65,
        "Oracle 리스너가 바깥에 열려 있습니다.",
        "리스너를 내부 주소에만 바인딩하고 허용 IP 를 제한하세요.",
    ),
    2181: PortService(
        "ZooKeeper", 65,
        "ZooKeeper 는 기본 설정에 인증이 없어 클러스터 구성 정보가 노출됩니다.",
        "ZooKeeper 를 내부 네트워크로 제한하고 ACL 을 설정하세요.",
    ),
    5672: PortService(
        "RabbitMQ", 50,
        "RabbitMQ AMQP 포트가 외부에 열려 있습니다.",
        "RabbitMQ 를 내부로 제한하고 기본 guest 계정을 삭제하세요.",
    ),
    5900: PortService(
        "VNC", 65,
        "VNC 는 세션 암호화가 약해 열려 있으면 화면이 그대로 노출될 수 있습니다.",
        "VNC 를 끄고 SSH 터널이나 VPN 뒤에서만 쓰세요.",
    ),
    5984: PortService(
        "CouchDB", 70,
        "CouchDB 관리 포트가 외부에 열려 있습니다.",
        "CouchDB 를 내부로 제한하고 관리자 계정과 CORS 설정을 점검하세요.",
    ),
    6443: PortService(
        "Kubernetes API", 50,
        "Kubernetes API 서버가 외부에 열려 있습니다.",
        "API 서버는 사설 대역·VPN 에서만 접근하도록 제한하고 익명 인증을 끄세요.",
    ),
    8086: PortService(
        "InfluxDB", 55,
        "InfluxDB HTTP API 가 외부에 열려 있습니다.",
        "InfluxDB 를 내부로 제한하고 인증을 켜세요.",
    ),
    8500: PortService(
        "Consul", 75,
        "Consul 은 기본 설정에 ACL 이 없으면 서비스 설정을 바꿀 수 있습니다.",
        "Consul 을 내부로 제한하고 ACL 을 켜세요.",
    ),
    9000: PortService(
        "Portainer/PHP-FPM", 45,
        "관리 UI·PHP-FPM 포트가 외부에 열려 있습니다.",
        "관리 UI 는 VPN 뒤로 옮기고, PHP-FPM 은 웹 서버에서만 접근하도록 하세요.",
    ),
    9092: PortService(
        "Kafka", 60,
        "Kafka 브로커가 인증 없이 외부에 열려 있으면 토픽을 읽고 쓸 수 있습니다.",
        "Kafka 를 내부로 제한하고 SASL/TLS 인증을 켜세요.",
    ),
    10250: PortService(
        "kubelet API", 80,
        "kubelet API 가 외부에 열려 있으면 노드에서 명령을 실행할 수 있습니다.",
        "kubelet 을 내부로 제한하고 익명 인증·권한 없는 읽기를 끄세요.",
    ),
    15672: PortService(
        "RabbitMQ 관리 UI", 60,
        "RabbitMQ 관리 UI 가 외부에 열려 있습니다.",
        "관리 UI 를 내부로 제한하고 기본 guest 계정을 삭제하세요.",
    ),
    3389: PortService(
        "RDP", 60,
        "RDP 가 바깥에 열려 있으면 랜섬웨어의 주요 침입 경로가 됩니다.",
        "RDP 를 VPN·점프 호스트 뒤로 옮기고 다중 인증을 켜세요.",
    ),
    5601: PortService(
        "Kibana", 60,
        "Kibana 대시보드가 외부에 열려 있으면 로그·데이터가 그대로 노출됩니다.",
        "Kibana 를 내부로 제한하고 인증을 켜세요.",
    ),
}

#: 노출된 '기타' 포트는 정보 등급으로만 알린다 (목록에 없는 서비스).
UNKNOWN_PORT_SCORE = 10


@dataclass(slots=True)
class ListeningSocket:
    host: str
    port: int
    line_no: int
    raw: str

    @property
    def external(self) -> bool:
        host = self.host.lower()
        if host in WILDCARD_HOSTS:
            return True
        if any(host.startswith(prefix) for prefix in LOOPBACK_PREFIXES):
            return False
        return True


def _parse_sockets(events: list[Event]) -> tuple[list[ListeningSocket], set[int]]:
    """LISTEN 상태 줄에서 (주소, 포트)를 뽑는다.

    포트 덤프(`ss`·`netstat`·`lsof`)는 `LISTEN`·`LISTENING` 을 **대문자**로 찍는다.
    nginx 의 `listen 80;` 같은 설정 지시어와 섞이지 않도록 대소문자를 구분한다.
    """
    sockets: list[ListeningSocket] = []
    port_lines: set[int] = set()
    for event in events:
        if not LISTEN_RE.search(event.raw):
            continue
        matched = False
        for match in SOCKET_RE.finditer(event.raw):
            port = int(match.group("port"))
            if not 0 < port <= 65535:
                continue
            host = match.group("host")
            # netstat 의 로컬 주소가 `:::22` 처럼 나오면 host 는 `::` 로 잡힌다.
            sockets.append(ListeningSocket(host=host, port=port, line_no=event.line_no, raw=event.raw))
            matched = True
        if matched:
            port_lines.add(event.line_no)
    return sockets, port_lines


def _port_alerts(sockets: list[ListeningSocket]) -> list[Alert]:
    alerts: list[Alert] = []
    external_by_port: dict[int, list[ListeningSocket]] = {}
    unknown: list[ListeningSocket] = []

    for socket in sockets:
        if not socket.external:
            continue
        if socket.port in PORT_SERVICES:
            external_by_port.setdefault(socket.port, []).append(socket)
        else:
            unknown.append(socket)

    for port in sorted(external_by_port):
        service = PORT_SERVICES[port]
        hits = external_by_port[port]
        hosts: list[str] = []
        for hit in hits:
            if hit.host not in hosts:
                hosts.append(hit.host)
        shown_hosts = ", ".join(hosts[:3])
        if len(hosts) > 3:
            shown_hosts += f" 외 {len(hosts) - 3}곳"
        wildcard = any(hit.host.lower() in WILDCARD_HOSTS for hit in hits)
        where = "모든 인터페이스(0.0.0.0/::)" if wildcard else shown_hosts
        alerts.append(
            Alert(
                rule=f"port_open_{port}",
                severity=severity_for_score(service.score),
                score=service.score,
                reason=(
                    f"{service.name}({port}/TCP)이 {where}에 열려 있습니다 — {service.note}"
                ),
                target=f"{hosts[0]}:{port}",
                count=len(hits),
                evidence=[hit.raw for hit in hits[:_EVIDENCE_LIMIT]],
                label=f"열린 {service.name} ({port})",
                action=service.action,
            )
        )

    if unknown:
        ports = sorted({hit.port for hit in unknown})
        shown = ", ".join(str(port) for port in ports[:6])
        if len(ports) > 6:
            shown += f" 외 {len(ports) - 6}개"
        alerts.append(
            Alert(
                rule="port_open_other",
                severity=severity_for_score(UNKNOWN_PORT_SCORE),
                score=UNKNOWN_PORT_SCORE,
                reason=(
                    f"목록에 없는 포트 {len(ports)}개({shown})가 바깥 인터페이스에 열려 있습니다 — "
                    "의도한 서비스인지, 불필요하게 열려 있는지 확인이 필요합니다."
                ),
                target=f"{unknown[0].host}:{unknown[0].port}",
                count=len(unknown),
                evidence=[hit.raw for hit in unknown[:_EVIDENCE_LIMIT]],
                label="기타 공개 포트",
                action="열려 있는 포트가 정말 필요한지 확인하고, 불필요하면 방화벽에서 닫으세요.",
            )
        )
    return alerts


# ---------------------------------------------------------------------------
# 2) 설정 파일 분석
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ConfigRule:
    """설정 파일 한 줄에서 찾는 위험 패턴."""

    rule: str
    label: str
    pattern: re.Pattern
    score: int
    reason: str
    action: str
    secret_group: int = 0      # 0 이면 줄 전체가 아니라 매치 전체를 뜻한다


@dataclass(frozen=True, slots=True)
class SecretRule:
    """평문 시크릿 패턴. 매치 값을 가려서 근거에 남긴다."""

    rule: str
    label: str
    pattern: re.Pattern
    score: int
    note: str
    action: str


CONFIG_RULES: tuple[ConfigRule, ...] = (
    ConfigRule(
        rule="debug_on",
        label="운영 환경 디버그 모드",
        pattern=re.compile(
            r"(?i)\b(?:DEBUG|DJANGO_DEBUG|FLASK_DEBUG|APP_DEBUG)\s*[=:]\s*"
            r"(?:true|1|yes|on)\b"
        ),
        score=55,
        reason=(
            "디버그 모드가 켜져 있습니다 — 오류 화면에 소스·설정·환경 변수가 그대로 노출되고, "
            "디버거가 원격 코드 실행 통로가 될 수 있습니다."
        ),
        action="DEBUG 를 False 로 바꾸고 운영 환경 변수로 다시 배포하세요.",
    ),
    ConfigRule(
        rule="dev_mode",
        label="개발용 실행 모드",
        pattern=re.compile(
            r"(?i)\b(?:FLASK_ENV|APP_ENV|SERVER_ENV|NODE_ENV|ENVIRONMENT)\s*[=:]\s*"
            r"['\"]?(?:development|dev|local)['\"]?"
        ),
        score=30,
        reason=(
            "개발 모드로 실행되고 있습니다 — 개발 모드는 보안 검사·캐시·오류 숨김이 "
            "운영과 달라 실제보다 많은 정보가 드러납니다."
        ),
        action="운영 환경에서는 production 모드로 실행하세요.",
    ),
    ConfigRule(
        rule="cors_wildcard",
        label="CORS 전체 허용",
        pattern=re.compile(r"(?i)Access-Control-Allow-Origin\s*[:=]\s*['\"]?\*"),
        score=40,
        reason=(
            "모든 사이트에서 이 서버의 응답을 읽을 수 있게 허용했습니다(Access-Control-Allow-Origin: *) — "
            "로그인된 사용자의 브라우저를 통해 데이터가 빠져나갈 수 있습니다."
        ),
        action="허용할 출처를 명시적으로 나열하고, 자격 증명을 함께 쓰지 마세요.",
    ),
    ConfigRule(
        rule="ssh_root_login",
        label="SSH root 직접 로그인",
        pattern=re.compile(r"(?i)^\s*PermitRootLogin\s+(?:yes|without-password|prohibit-password)"),
        score=55,
        reason=(
            "root 계정으로 SSH 직접 로그인이 허용돼 있습니다 — 대입 공격이 성공하면 "
            "곧바로 서버 전체 권한이 넘어갑니다."
        ),
        action="PermitRootLogin no 로 바꾸고, 일반 계정으로 접속한 뒤 sudo 를 쓰세요.",
    ),
    ConfigRule(
        rule="ssh_password_auth",
        label="SSH 비밀번호 로그인 허용",
        pattern=re.compile(r"(?i)^\s*PasswordAuthentication\s+yes"),
        score=30,
        reason=(
            "SSH 비밀번호 로그인이 허용돼 있습니다 — 자동화된 대입 공격(무차별 대입)의 표적이 됩니다."
        ),
        action="PasswordAuthentication no 로 바꾸고 키 인증만 사용하세요.",
    ),
    ConfigRule(
        rule="docker_privileged",
        label="컨테이너 특권 모드",
        pattern=re.compile(r"(?i)^\s*privileged\s*:\s*true"),
        score=60,
        reason=(
            "컨테이너를 특권(privileged) 모드로 띄웁니다 — 컨테이너가 뚫리면 호스트 전체 권한으로 이어집니다."
        ),
        action="privileged: true 를 지우고 필요한 최소 권한(cap_add)만 부여하세요.",
    ),
    ConfigRule(
        rule="docker_socket",
        label="Docker 소켓 마운트",
        pattern=re.compile(r"/var/run/docker\.sock"),
        score=65,
        reason=(
            "컨테이너에 Docker 소켓을 넘겼습니다 — 그 컨테이너는 사실상 호스트 root 권한을 가집니다."
        ),
        action="Docker 소켓 마운트를 제거하고, 필요하면 전용 프록시로 권한을 나누세요.",
    ),
    ConfigRule(
        rule="docker_host_network",
        label="호스트 네트워크 공유",
        pattern=re.compile(r"(?i)^\s*network_mode\s*:\s*['\"]?host"),
        score=35,
        reason=(
            "컨테이너가 호스트 네트워크를 그대로 씁니다 — 서비스가 의도치 않게 모든 인터페이스에 노출될 수 있습니다."
        ),
        action="필요한 포트만 명시적으로 publish 하고 기본 브리지 네트워크를 쓰세요.",
    ),
    ConfigRule(
        rule="cap_sys_admin",
        label="과도한 커널 권한",
        pattern=re.compile(r"(?i)SYS_ADMIN|SYS_PTRACE"),
        score=40,
        reason=(
            "컨테이너에 SYS_ADMIN·SYS_PTRACE 같은 강한 커널 권한을 줬습니다 — 격리가 크게 약해집니다."
        ),
        action="꼭 필요한 권한만 남기고 나머지는 제거하세요.",
    ),
    ConfigRule(
        rule="weak_tls",
        label="취약 TLS 버전 허용",
        pattern=re.compile(r"(?i)ssl_protocols[^;\n]*(?:TLSv1(?!\.2|\.3)|\.0|SSLv3)"),
        score=45,
        reason=(
            "TLS 1.0/1.1 같은 취약한 암호화 버전을 허용합니다 — 통신 내용이 복호화될 수 있습니다."
        ),
        action="ssl_protocols TLSv1.2 TLSv1.3 으로 제한하세요.",
    ),
    ConfigRule(
        rule="autoindex_on",
        label="디렉터리 목록 노출",
        pattern=re.compile(r"(?i)^\s*autoindex\s+on\s*;"),
        score=25,
        reason=(
            "웹 서버가 디렉터리 파일 목록을 그대로 보여 줍니다 — 백업·설정 파일까지 노출될 수 있습니다."
        ),
        action="autoindex off 로 바꾸세요.",
    ),
    ConfigRule(
        rule="world_writable",
        label="모든 사용자 쓰기 권한",
        pattern=re.compile(r"(?i)(?:chmod\s+)?0?777\b"),
        score=40,
        reason=(
            "파일·디렉터리에 모든 사용자 쓰기 권한(777)이 지정돼 있습니다 — 누구나 내용을 바꿀 수 있습니다."
        ),
        action="최소 권한(예: 640/750)으로 바꾸고 소유자를 서비스 계정으로 지정하세요.",
    ),
    ConfigRule(
        rule="allowed_hosts_wildcard",
        label="호스트 검사 전체 허용",
        pattern=re.compile(r"(?i)ALLOWED_HOSTS\s*[=:]\s*\[?\s*['\"]?\*"),
        score=45,
        reason=(
            "Django ALLOWED_HOSTS 가 모든 호스트를 허용합니다 — 호스트 헤더 조작 공격에 노출됩니다."
        ),
        action="실제 서비스 도메인만 ALLOWED_HOSTS 에 나열하세요.",
    ),
    ConfigRule(
        rule="redis_bind_all",
        label="Redis 전체 인터페이스 바인딩",
        pattern=re.compile(r"(?i)^\s*bind\s+0\.0\.0\.0"),
        score=60,
        reason=(
            "Redis 가 모든 인터페이스에 바인딩돼 있습니다 — 인증이 없으면 외부에서 바로 접근됩니다."
        ),
        action="bind 127.0.0.1 ::1 로 바꾸고 requirepass 를 설정하세요.",
    ),
    ConfigRule(
        rule="postgres_trust",
        label="DB 무조건 신뢰 접속",
        pattern=re.compile(r"(?i)^\s*host\s+all\s+all\s+0\.0\.0\.0/0\s+trust"),
        score=75,
        reason=(
            "pg_hba.conf 가 모든 주소에서 비밀번호 없이 접속(trust)하도록 허용합니다 — DB 전체가 열린 것과 같습니다."
        ),
        action="trust 를 scram-sha-256 으로 바꾸고 허용 대역을 좁히세요.",
    ),
    ConfigRule(
        rule="plain_http",
        label="암호화 없는 HTTP",
        pattern=re.compile(r"(?i)^\s*listen\s+(?:80|\[::\]:80)\b(?!\s+ssl)"),
        score=20,
        reason=(
            "80 포트(HTTP)로 서비스합니다 — 암호화가 없어 로그인 정보·쿠키가 평문으로 오갑니다."
        ),
        action="HTTPS 로 리다이렉트하고 HSTS 를 켜세요.",
    ),
)

#: 시크릿 값이 그대로 리포트에 남지 않도록 가린다.
SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule="secret_aws",
        label="AWS 비밀 키",
        pattern=re.compile(r"(?i)\bAWS_SECRET_ACCESS_KEY\b\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{16,})"),
        score=85,
        note="AWS 비밀 키가 파일에 평문으로 남아 있으면 클라우드 계정 전체가 탈취될 수 있습니다.",
        action="AWS 키를 즉시 폐기·재발급하고, 코드·설정 파일 대신 비밀 관리 서비스에 보관하세요.",
    ),
    SecretRule(
        rule="secret_aws_id",
        label="AWS 액세스 키",
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        score=70,
        note="AWS 액세스 키 ID 가 파일에 남아 있습니다.",
        action="해당 액세스 키를 폐기하고 새 키로 교체하세요.",
    ),
    SecretRule(
        rule="secret_private_key",
        label="개인 키(PRIVATE KEY)",
        pattern=re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"),
        score=85,
        note="개인 키가 파일에 그대로 들어 있습니다 — 서버 접속·서명 위조에 쓰일 수 있습니다.",
        action="키를 폐기·재발급하고 파일 권한을 600 으로 제한하세요.",
    ),
    SecretRule(
        rule="secret_jwt",
        label="JWT/세션 시크릿",
        pattern=re.compile(
            r"(?i)\b(?:JWT_SECRET|JWT_SECRET_KEY|SECRET_KEY|DJANGO_SECRET_KEY|SESSION_SECRET)\b"
            r"\s*[=:]\s*['\"]?([^\s'\"#]{8,})"
        ),
        score=70,
        note="세션·토큰 서명 키가 평문으로 노출되면 공격자가 로그인 토큰을 위조할 수 있습니다.",
        action="시크릿을 교체하고 환경 변수·비밀 관리 서비스로 옮기세요. 기존 세션은 모두 만료시키세요.",
    ),
    SecretRule(
        rule="secret_openai",
        label="OpenAI API 키",
        pattern=re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})"),
        score=75,
        note="AI 서비스 API 키가 노출되면 요금이 대신 청구되거나 데이터가 사용될 수 있습니다.",
        action="해당 키를 폐기·재발급하고 사용량 한도를 설정하세요.",
    ),
    SecretRule(
        rule="secret_github",
        label="GitHub 토큰",
        pattern=re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})"),
        score=80,
        note="GitHub 토큰이 노출되면 저장소 코드·설정·배포 권한이 넘어갈 수 있습니다.",
        action="토큰을 즉시 폐기하고 저장소 권한을 최소화한 새 토큰으로 교체하세요.",
    ),
    SecretRule(
        rule="secret_slack",
        label="Slack 토큰",
        pattern=re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})"),
        score=70,
        note="Slack 토큰이 노출되면 대화 내용 열람·메시지 발송이 가능합니다.",
        action="토큰을 폐기하고 새로 발급하세요.",
    ),
    SecretRule(
        rule="secret_stripe",
        label="Stripe 비밀 키",
        pattern=re.compile(r"\b(sk_live_[A-Za-z0-9]{10,})"),
        score=80,
        note="결제 서비스 비밀 키가 노출되면 결제·환불 조작이 가능합니다.",
        action="키를 즉시 폐기(roll)하고 서버 환경 변수로만 주입하세요.",
    ),
    SecretRule(
        rule="secret_google",
        label="Google API 키",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{30,})"),
        score=65,
        note="Google API 키가 파일에 남아 있습니다.",
        action="키를 폐기·재발급하고 사용 API·출처를 제한하세요.",
    ),
    SecretRule(
        rule="secret_db_url",
        label="DB 접속 문자열 비밀번호",
        pattern=re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/]+:"
            r"([^\s@/]{3,})@"
        ),
        score=70,
        note="데이터베이스 접속 문자열에 비밀번호가 그대로 들어 있습니다.",
        action="비밀번호를 교체하고 접속 정보는 환경 변수·비밀 관리 서비스로 옮기세요.",
    ),
    SecretRule(
        rule="secret_password",
        label="평문 비밀번호 설정",
        pattern=re.compile(
            r"(?i)\b(?:PASSWORD|PASSWD|DB_PASSWORD|REDIS_PASSWORD|SMTP_PASSWORD|MYSQL_ROOT_PASSWORD)\b"
            r"\s*[=:]\s*['\"]?([^\s'\"#]{6,})"
        ),
        score=60,
        note="비밀번호가 설정 파일에 평문으로 남아 있습니다.",
        action="비밀번호를 교체하고 비밀 관리 서비스·환경 변수로 옮기세요.",
    ),
    SecretRule(
        rule="secret_generic_api_key",
        label="API 키",
        pattern=re.compile(
            r"(?i)\b(?:API_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|CLIENT_?SECRET)\b"
            r"\s*[=:]\s*['\"]?([A-Za-z0-9_\-./+=]{12,})"
        ),
        score=60,
        note="API 키·토큰이 설정 파일에 평문으로 남아 있습니다.",
        action="키를 교체하고 서버 환경 변수로만 주입하세요.",
    ),
)

#: 관리자 화면이 그대로 열려 있는지 보는 경로
ADMIN_LOCATION_RE = re.compile(
    r"(?i)^\s*location\s+[~^=]*\s*['\"]?/(?:admin|administrator|phpmyadmin|pma|swagger|"
    r"api-docs|console|actuator|manager|server-status)",
)
ADMIN_GUARD_RE = re.compile(r"(?i)allow\s|deny\s|auth_basic|internal;|returns?\s+40[13]")


def mask_secret(value: str) -> str:
    """시크릿 값을 앞뒤 일부만 남기고 가린다 (전체 값은 절대 남기지 않는다)."""
    text = value.strip().strip("'\"")
    if not text:
        return "***"
    if len(text) <= 4:
        return text[:1] + "***"
    if len(text) <= 8:
        return text[:2] + "***"
    if len(text) <= 16:
        return text[:3] + "***" + text[-2:]
    return text[:4] + "***" + text[-4:]


def _mask_in_line(line: str, start: int, end: int, masked: str) -> str:
    return line[:start] + masked + line[end:]


def _secret_alerts(events: list[Event]) -> tuple[list[Alert], list[dict]]:
    hits: dict[str, list[tuple[Event, str, str]]] = {}
    found: list[dict] = []

    for event in events:
        for rule in SECRET_RULES:
            for match in rule.pattern.finditer(event.raw):
                group_index = 1 if rule.pattern.groups else 0
                value = match.group(group_index) or match.group(0)
                start, end = match.span(group_index)
                if not value:
                    value = match.group(0)
                    start, end = match.span(0)
                masked = mask_secret(value)
                safe_line = _mask_in_line(event.raw, start, end, masked)
                bucket = hits.setdefault(rule.rule, [])
                if any(existing[0].line_no == event.line_no for existing in bucket):
                    continue
                bucket.append((event, safe_line, masked))
                if len(found) < _DETAIL_LIMIT:
                    found.append(
                        {
                            "rule": rule.rule,
                            "label": rule.label,
                            "line": event.line_no,
                            "masked": masked,
                            "sample": safe_line.strip(),
                        }
                    )

    alerts: list[Alert] = []
    for rule in SECRET_RULES:
        bucket = hits.get(rule.rule)
        if not bucket:
            continue
        alerts.append(
            Alert(
                rule=rule.rule,
                severity=severity_for_score(rule.score),
                score=rule.score,
                reason=(
                    f"{rule.label} {len(bucket)}건이 파일에 평문으로 남아 있습니다 "
                    f"({', '.join(f'{masked}' for _, _, masked in bucket[:3])}) — {rule.note}"
                ),
                target=bucket[0][2],
                count=len(bucket),
                evidence=[safe_line for _, safe_line, _ in bucket[:_EVIDENCE_LIMIT]],
                label=rule.label,
                action=rule.action,
            )
        )
    return alerts, found


def _config_alerts(events: list[Event], skip_lines: set[int]) -> tuple[list[Alert], list[dict]]:
    hits: dict[str, list[Event]] = {}
    found: list[dict] = []

    for event in events:
        if event.line_no in skip_lines:
            continue
        stripped = event.raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        for rule in CONFIG_RULES:
            if rule.rule in hits and any(item.line_no == event.line_no for item in hits[rule.rule]):
                continue
            if rule.pattern.search(event.raw):
                hits.setdefault(rule.rule, []).append(event)
                if len(found) < _DETAIL_LIMIT:
                    found.append(
                        {
                            "rule": rule.rule,
                            "label": rule.label,
                            "line": event.line_no,
                            "sample": stripped[:160],
                        }
                    )

    alerts: list[Alert] = []
    for rule in CONFIG_RULES:
        bucket = hits.get(rule.rule)
        if not bucket:
            continue
        alerts.append(
            Alert(
                rule=rule.rule,
                severity=severity_for_score(rule.score),
                score=rule.score,
                reason=f"{rule.label} — {rule.reason}",
                target=f"{bucket[0].line_no}번째 줄",
                count=len(bucket),
                evidence=[item.raw.rstrip() for item in bucket[:_EVIDENCE_LIMIT]],
                label=rule.label,
                action=rule.action,
            )
        )
    return alerts, found


def _admin_location_alerts(events: list[Event]) -> list[Alert]:
    """nginx 설정에서 보호 장치 없는 관리자 경로를 찾는다."""
    alerts: list[Alert] = []
    for index, event in enumerate(events):
        if not ADMIN_LOCATION_RE.search(event.raw):
            continue
        block: list[Event] = []
        depth = event.raw.count("{") - event.raw.count("}")
        for block_event in events[index:index + 12]:
            block.append(block_event)
            if block_event is not event:
                depth += block_event.raw.count("{") - block_event.raw.count("}")
            if depth <= 0 and block_event is not event:
                break
        text = "\n".join(item.raw for item in block)
        if ADMIN_GUARD_RE.search(text):
            continue
        alerts.append(
            Alert(
                rule="admin_path_open",
                severity=severity_for_score(30),
                score=30,
                reason=(
                    f"관리자 경로({event.raw.strip()[:60]})가 접근 제한 없이 열려 있습니다 — "
                    "allow·auth_basic 같은 보호 설정이 없습니다."
                ),
                target=f"{event.line_no}번째 줄",
                count=1,
                evidence=[event.raw.rstrip()],
                label="관리자 경로 개방",
                action="관리자 경로에 허용 IP(allow/deny) 또는 인증(auth_basic)을 설정하세요.",
            )
        )
    return alerts


# ---------------------------------------------------------------------------
# 점수 · 통계 · 요약
# ---------------------------------------------------------------------------
def _stats(events: list[Event], sockets: list[ListeningSocket],
           secrets: list[dict], issues: list[dict]) -> dict:
    external = [item for item in sockets if item.external]
    sensitive = [item for item in external if item.port in PORT_SERVICES]
    return {
        "lines": len(events),
        "events": len(events),
        "unparsed": 0,
        "auth_fail": 0,
        "auth_success": 0,
        "web": 0,
        "process": 0,
        "network": 0,
        "other": len(events),
        "unique_ips": 0,
        "unique_users": 0,
        "top_ip": (None, 0),
        "first_ts": None,
        "last_ts": None,
        # 노출면 점검 전용
        "listeners": len(sockets),
        "external": len(external),
        "sensitive": len(sensitive),
        "ports": len({item.port for item in sockets}),
        "secrets": len(secrets),
        "issues": len(issues),
    }


def _summary(alerts: list[Alert], stats: dict) -> str:
    if alerts:
        return alerts[0].reason
    return (
        "외부 인터페이스에 열린 DB·캐시·관리 포트가 없고, 평문 시크릿·위험 설정도 "
        f"발견되지 않았습니다 (검사한 줄 {stats['lines']}개, LISTEN 소켓 {stats['listeners']}개)."
    )


def analyze_exposure_text(text: str, source: str = "<메모리>") -> Analysis:
    """포트 덤프·설정 파일 텍스트를 분석한다 (메모리 안에서만)."""
    lines = text.splitlines()
    events = [
        Event(line_no=index, raw=line, ts=None, kind=KIND_OTHER)
        for index, line in enumerate(lines, start=1)
    ]

    sockets, port_lines = _parse_sockets(events)
    port_alerts = _port_alerts(sockets)
    secret_alerts, secrets = _secret_alerts(events)
    config_alerts, issues = _config_alerts(events, port_lines)
    admin_alerts = _admin_location_alerts(events)

    alerts = port_alerts + secret_alerts + config_alerts + admin_alerts
    alerts.sort(key=lambda alert: (SEVERITY_ORDER[alert.severity], -alert.score, alert.rule))
    score = min(100, sum(alert.score for alert in alerts))
    stats = _stats(events, sockets, secrets, issues)

    ports_view: list[dict] = []
    for socket in sockets[:_DETAIL_LIMIT]:
        service = PORT_SERVICES.get(socket.port)
        ports_view.append(
            {
                "port": socket.port,
                "service": service.name if service else "기타",
                "address": f"{socket.host}:{socket.port}",
                "external": socket.external,
                "line": socket.line_no,
            }
        )

    return Analysis(
        source=source,
        events=events,
        alerts=alerts,
        score=score,
        verdict=verdict_for_score(score),
        stats=stats,
        unparsed=[],
        rules=[],
        mode=MODE,
        summary=_summary(alerts, stats),
        details={
            "ports": ports_view,
            "secrets": secrets,
            "config": issues,
            "has_listen": bool(sockets),
        },
    )


def analyze_exposure_file(path: str | Path) -> Analysis:
    """노출면 점검 대상 파일 하나를 읽어 분석한다 (원본은 수정하지 않는다)."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return analyze_exposure_text(text, source=str(file_path))
