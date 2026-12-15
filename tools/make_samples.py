#!/usr/bin/env python3
"""HawkEye 샘플 로그 생성 스크립트 (개발 참고용, 실행에는 필요 없음)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

KST = timezone(timedelta(hours=9))
BASE = Path(__file__).resolve().parent.parent

UA_CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
UA_SAFARI = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) "
             "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")


def nginx(ip: str, dt: datetime, method: str, path: str, status: int,
          size: int, ua: str) -> str:
    stamp = dt.strftime("%d/%b/%Y:%H:%M:%S %z")
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'


def sshd(dt: datetime, pid: int, message: str) -> str:
    return f'{dt.strftime("%b %d %H:%M:%S")} web01 sshd[{pid}]: {message}'


# ---------------------------------------------------------------------------
# normal.log — 정상적인 하루 트래픽 (안전이어야 함)
# ---------------------------------------------------------------------------
def build_normal() -> str:
    entries: list[tuple[datetime, str]] = []
    day = datetime(2026, 12, 14, tzinfo=KST)

    entries.append((day.replace(hour=8, minute=1, second=12),
                    sshd(day.replace(hour=8, minute=1, second=12), 2201,
                         "Accepted publickey for parksehyeog from 192.0.2.44 port 51234 ssh2")))
    entries.append((day.replace(hour=8, minute=1, second=12),
                    sshd(day.replace(hour=8, minute=1, second=12), 2201,
                         "pam_unix(sshd:session): session opened for user parksehyeog by (uid=0)")))

    visits = [
        (8, 2, 10, "/", 200, 5123, UA_CHROME),
        (8, 2, 41, "/assets/app.css", 200, 9412, UA_CHROME),
        (8, 3, 5, "/api/v1/notices", 200, 812, UA_CHROME),
        (8, 11, 22, "/login", 200, 2210, UA_CHROME),
        (8, 11, 48, "/api/v1/users/me", 200, 640, UA_CHROME),
        (8, 24, 3, "/dashboard", 200, 7310, UA_CHROME),
        (8, 39, 55, "/api/v1/reports?month=12", 200, 15420, UA_CHROME),
        (9, 5, 17, "/notice/118", 200, 3320, UA_SAFARI),
        (9, 5, 19, "/assets/app.js", 200, 21033, UA_SAFARI),
        (9, 12, 2, "/mypage", 200, 4010, UA_SAFARI),
        (9, 47, 30, "/api/v1/notices", 200, 795, UA_CHROME),
        (10, 3, 8, "/admin/", 200, 5120, UA_CHROME),
        (10, 3, 25, "/admin/members", 200, 18400, UA_CHROME),
        (10, 18, 44, "/login", 200, 2210, UA_SAFARI),
        (10, 19, 2, "/api/v1/users/me", 200, 640, UA_SAFARI),
        (10, 22, 5, "/api/v1/notices", 201, 388, UA_CHROME),
        (10, 42, 11, "/api/v1/reports/2026-11", 200, 22105, UA_CHROME),
        (11, 2, 33, "/notice/117", 200, 3105, UA_CHROME),
        (11, 20, 6, "/assets/app.css", 200, 9412, UA_SAFARI),
        (11, 33, 47, "/api/v1/notices", 200, 830, UA_CHROME),
        (11, 51, 9, "/dashboard", 200, 7288, UA_CHROME),
    ]
    for hour, minute, second, path, status, size, ua in visits:
        ip = "192.0.2.44" if ua == UA_CHROME else "192.0.2.61"
        method = "POST" if status == 201 else "GET"
        entries.append((day.replace(hour=hour, minute=minute, second=second),
                        nginx(ip, day.replace(hour=hour, minute=minute, second=second),
                              method, path, status, size, ua)))

    # 담당자가 비밀번호를 한 번 잘못 입력 (정상 범위의 실수)
    entries.append((day.replace(hour=8, minute=11, second=40),
                    sshd(day.replace(hour=8, minute=11, second=40), 2288,
                         "Failed password for parksehyeog from 192.0.2.44 port 51240 ssh2")))
    entries.append((day.replace(hour=8, minute=11, second=52),
                    sshd(day.replace(hour=8, minute=11, second=52), 2289,
                         "Accepted password for parksehyeog from 192.0.2.44 port 51244 ssh2")))
    # 오래된 계정으로 두 번 실패 (간격이 길어 기계 속도가 아님)
    entries.append((day.replace(hour=9, minute=2, second=14),
                    sshd(day.replace(hour=9, minute=2, second=14), 2410,
                         "Failed password for invalid user oldtest from 192.0.2.88 port 40122 ssh2")))
    entries.append((day.replace(hour=9, minute=38, second=51),
                    sshd(day.replace(hour=9, minute=38, second=51), 2432,
                         "Failed password for invalid user oldtest from 192.0.2.88 port 40318 ssh2")))
    entries.append((day.replace(hour=18, minute=7, second=2),
                    sshd(day.replace(hour=18, minute=7, second=2), 3311,
                         "Disconnected from user parksehyeog 192.0.2.44 port 51244")))

    entries.sort(key=lambda pair: pair[0])
    return "\n".join(line for _, line in entries) + "\n"


# ---------------------------------------------------------------------------
# attack_spray.log — 1초 간격 24회 로그인 시도 (위험이어야 함)
# ---------------------------------------------------------------------------
def build_attack_spray() -> str:
    start = datetime(2026, 12, 14, 2, 14, 3, tzinfo=KST)
    users = ["root", "admin", "oracle", "test", "ubuntu", "postgres",
             "deploy", "git", "jenkins", "support", "backup", "www-data"]
    records: list[dict] = []

    def add(dt: datetime, event: str, **fields) -> None:
        record = {"timestamp": dt.isoformat(), "event": event,
                  "service": "sshd", "src_ip": "203.0.113.77"}
        record.update(fields)
        records.append(record)

    add(start - timedelta(minutes=6), "http_request", path="/", method="GET", status=200,
        user="guest", note="정상 방문")
    add(start - timedelta(minutes=5), "http_request", path="/login", method="GET", status=200,
        user="guest", note="로그인 페이지 조회")

    for index in range(24):
        user = users[index % len(users)]
        add(start + timedelta(seconds=index), "login_failed", user=user,
            message=f"Failed password for {user} from 203.0.113.77 port {40000 + index} ssh2")
    add(start + timedelta(seconds=24), "login_success", user="deploy",
        message="Accepted password for deploy from 203.0.113.77 port 40024 ssh2")
    add(start + timedelta(seconds=26), "http_request", path="/admin/members", method="GET",
        status=200, user="deploy", note="침해 계정으로 관리자 화면 조회")

    return "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n"


# ---------------------------------------------------------------------------
# suspicious_enum.log — 수 초 안에 관리자·설정 경로 수십 건 조회 (주의)
# ---------------------------------------------------------------------------
def build_enum() -> str:
    start = datetime(2026, 12, 14, 3, 14, 2, tzinfo=KST)
    paths = [
        "/admin", "/admin/login", "/administrator", "/wp-login.php", "/wp-admin/",
        "/wp-config.php", "/.env", "/.git/config", "/.aws/credentials", "/.ssh/id_rsa",
        "/phpmyadmin/", "/pma/", "/adminer.php", "/backup.zip", "/backup.sql",
        "/db.sql", "/dump.sql", "/config.php.bak", "/actuator/env", "/actuator/health",
        "/server-status", "/server-info", "/cgi-bin/luci", "/xmlrpc.php",
        "/phpinfo.php", "/vendor/phpunit/phpunit.xml", "/setup", "/install",
        "/console", "/manager/html", "/etc/passwd", "/../../etc/shadow",
        "/index.php?option=com_admin", "/api/v1/config",
    ]
    uas = ["python-requests/2.31.0", "curl/8.4.0", "Mozilla/5.0 (compatible; Nmap Scripting Engine)"]
    lines = []
    for index, path in enumerate(paths):
        dt = start + timedelta(milliseconds=180 * index)
        status = 404 if index % 4 else 403
        lines.append(nginx("198.51.100.23", dt, "GET", path, status,
                           162 if status == 404 else 199, uas[index % 3]))
    # 이 IP의 마지막 정상 요청 (스캔 이전)
    lines.insert(0, nginx("198.51.100.23", start - timedelta(minutes=4), "GET", "/",
                          200, 5123, UA_CHROME))
    lines.sort(key=lambda line: line.split("[")[1])
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# mixed_artex.log — 침해 지표 + 외부 유출 (위험)
# ---------------------------------------------------------------------------
def build_mixed() -> str:
    start = datetime(2026, 12, 14, 4, 2, 10, tzinfo=KST)
    records: list[dict] = [
        {"timestamp": start.isoformat(), "event": "process_start",
         "host": "build01", "user": "svc-deploy", "src_ip": "10.0.4.21",
         "cmdline": "python3 /opt/tools/artex_agent.py --target 10.0.0.0/24"},
        {"timestamp": (start + timedelta(seconds=18)).isoformat(), "event": "process_start",
         "host": "build01", "user": "svc-deploy", "src_ip": "10.0.4.21",
         "cmdline": "bash -c 'tar czf /tmp/reports.tgz /srv/app/reports'"},
    ]
    for index in range(4):
        records.append({
            "timestamp": (start + timedelta(seconds=40 + index * 20)).isoformat(),
            "event": "http_outbound",
            "src_ip": "10.0.4.21",
            "host": "webhook.site",
            "url": f"https://webhook.site/9f2c1d4e/reports-{index}",
            "method": "POST", "status": 200, "bytes": 48213 * (index + 1),
        })
    records.append({
        "timestamp": (start + timedelta(minutes=3)).isoformat(),
        "event": "http_request", "src_ip": "192.0.2.44", "path": "/dashboard",
        "method": "GET", "status": 200, "user": "parksehyeog",
    })
    return "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n"


if __name__ == "__main__":
    samples = BASE / "samples"
    samples.mkdir(exist_ok=True)
    (samples / "normal.log").write_text(build_normal(), encoding="utf-8")
    (samples / "attack_spray.log").write_text(build_attack_spray(), encoding="utf-8")
    (samples / "suspicious_enum.log").write_text(build_enum(), encoding="utf-8")
    (samples / "mixed_artex.log").write_text(build_mixed(), encoding="utf-8")
    for name in ("normal.log", "attack_spray.log", "suspicious_enum.log", "mixed_artex.log"):
        print(name, len((samples / name).read_text(encoding="utf-8").splitlines()), "lines")
