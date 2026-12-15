#!/usr/bin/env python3
"""HawkEye 4단계 샘플 생성 스크립트 (개발 참고용, 실행에는 필요 없음).

`hawkeye/samples/` 에 노출면 점검·피싱 메일 분석용 샘플을 다시 만든다.
모든 시크릿·주소는 문서용으로만 쓰이는 **가짜 플레이스홀더**다.
"""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
SAMPLES = BASE / "samples"

EXPOSURE_SAFE = """\
# HawkEye 노출면 점검 — 안전한 예시 (테스트용 설정)
user www-data;
worker_processes auto;

events { worker_connections 1024; }

http {
    server_tokens off;
    autoindex off;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate     /etc/ssl/certs/example.pem;
    ssl_certificate_key /etc/ssl/private/example.key;

    server {
        listen 127.0.0.1:8443 ssl;
        server_name app.internal.example;

        location /admin/ {
            allow 10.20.0.0/16;
            deny all;
            auth_basic "restricted";
            auth_basic_user_file /etc/nginx/.htpasswd;
        }

        location / {
            proxy_pass http://127.0.0.1:9001;
        }
    }
}
"""

EXPOSURE_RISKY = """\
# HawkEye 노출면 점검 — 위험한 예시 (값은 모두 가짜 플레이스홀더)
APP_ENV=development
DEBUG=True
ALLOWED_HOSTS=*
Access-Control-Allow-Origin: *

DATABASE_URL=postgres://app:S3cr3tPassw0rd@db.internal:5432/app
REDIS_PASSWORD=redisdevpass123
JWT_SECRET=jwt-dev-secret-please-change-0001
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
OPENAI_API_KEY=sk-test-1234567890abcdefghijklmnop
GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz
SMTP_PASSWORD=mailpass1234
"""

EXPOSURE_PORTS = """\
# HawkEye 노출면 점검 — 포트 덤프 예시 (ss -tlnp 출력 형식)
State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
LISTEN 0      128          0.0.0.0:3306       0.0.0.0:*     users:(("mysqld",pid=1121,fd=21))
LISTEN 0      128          0.0.0.0:6379       0.0.0.0:*     users:(("redis-server",pid=1188,fd=6))
LISTEN 0      511          0.0.0.0:80         0.0.0.0:*     users:(("nginx",pid=900,fd=6))
LISTEN 0      128             [::]:27017         [::]:*     users:(("mongod",pid=1202,fd=11))
LISTEN 0      4096      127.0.0.1:8000       0.0.0.0:*     users:(("python3",pid=2044,fd=3))
LISTEN 0      128             [::]:22            [::]:*     users:(("sshd",pid=701,fd=3))
"""


def build_phishing_safe() -> bytes:
    message = EmailMessage()
    message["From"] = "HawkEye News <news@hawkeye-example.com>"
    message["To"] = "parksehyeog54@example.com"
    message["Reply-To"] = "news@hawkeye-example.com"
    message["Return-Path"] = "<bounce@hawkeye-example.com>"
    message["Subject"] = "[HawkEye] 12월 둘째 주 보안 공지"
    message["Date"] = "Mon, 14 Dec 2026 08:30:00 +0900"
    message["Message-ID"] = "<20261214083000.9a1c@hawkeye-example.com>"
    message["Authentication-Results"] = (
        "mx.example.com; spf=pass smtp.mailfrom=hawkeye-example.com; "
        "dkim=pass header.d=hawkeye-example.com; dmarc=pass header.from=hawkeye-example.com"
    )
    message["Received-SPF"] = "Pass (domain of hawkeye-example.com designates 192.0.2.10 as permitted sender)"
    message.set_content(
        "안녕하세요, HawkEye 운영팀입니다.\n\n"
        "이번 주 공지사항이 홈페이지에 올라왔습니다. 자세한 내용은 공지 페이지에서 보실 수 있습니다.\n"
        "https://hawkeye-example.com/notices/42\n\n"
        "문의는 이 메일에 회신해 주세요.\n"
        "HawkEye 운영팀\n"
    )
    message.add_alternative(
        """\
<html><body>
<p>안녕하세요, HawkEye 운영팀입니다.</p>
<p>이번 주 공지사항이 홈페이지에 올라왔습니다.</p>
<p><a href="https://hawkeye-example.com/notices/42">공지사항 보기</a></p>
<p>문의는 이 메일에 회신해 주세요.<br>HawkEye 운영팀</p>
</body></html>
""",
        subtype="html",
    )
    return message.as_bytes()


def build_phishing_attack() -> bytes:
    message = EmailMessage()
    message["From"] = "네이버 고객센터 <security@naverr.com>"
    message["To"] = "parksehyeog54@example.com"
    message["Reply-To"] = "support@paypa1-secure.com"
    message["Return-Path"] = "<bounce@mail-bulk-delivery.top>"
    message["Subject"] = "[긴급] 회원님의 계정이 정지될 예정입니다 — 24시간 내 본인 인증 필요"
    message["Date"] = "Mon, 14 Dec 2026 09:12:44 +0900"
    message["Message-ID"] = "<20261214091244.7f3a@mail-bulk-delivery.top>"
    message["Authentication-Results"] = (
        "mx.example.com; spf=fail smtp.mailfrom=naverr.com; "
        "dkim=fail header.d=naverr.com; dmarc=fail header.from=naverr.com"
    )
    message["Received-SPF"] = (
        "Fail (domain of naverr.com does not designate 203.0.113.55 as permitted sender) "
        "client-ip=203.0.113.55"
    )
    message["X-Mailer"] = "PHPMailer 6.8.0"
    message.set_content(
        "안녕하세요, 네이버 고객센터입니다.\n\n"
        "회원님의 계정에서 비정상 로그인이 감지되어 24시간 내에 본인 인증이 필요합니다.\n"
        "지금 확인하지 않으면 계정이 정지됩니다.\n\n"
        "계정 확인: https://nid.naver.com/login (실제 링크: http://203.0.113.55/naver-login/verify)\n"
        "계정 확인하기: https://bit.ly/3xNaverCheck\n"
        "문의: https://naver.com.security-check.top/help\n\n"
        "인증번호와 비밀번호를 회신해 주시면 확인해 드리겠습니다.\n"
        "첨부된 거래명세서를 열어 확인해 주세요.\n"
    )
    message.add_alternative(
        """\
<html><body>
<p>안녕하세요, 네이버 고객센터입니다.</p>
<p>회원님의 계정에서 비정상 로그인이 감지되어 <b>24시간 내</b>에 본인 인증이 필요합니다.
지금 확인하지 않으면 계정이 정지됩니다.</p>
<p><a href="http://203.0.113.55/naver-login/verify">https://nid.naver.com/login</a></p>
<p><a href="https://bit.ly/3xNaverCheck">계정 확인하기</a></p>
<p>문의: <a href="https://naver.com.security-check.top/help">고객센터</a></p>
<p>인증번호와 비밀번호를 회신해 주시면 확인해 드리겠습니다.
첨부된 거래명세서를 열어 확인해 주세요.</p>
</body></html>
""",
        subtype="html",
    )
    message.add_attachment(
        b"MZ\x90\x00" + b"\x00" * 64 + b"hawkeye-sample-placeholder",
        maintype="application",
        subtype="octet-stream",
        filename="invoice_2026.pdf.exe",
    )
    return message.as_bytes()


def main() -> None:
    SAMPLES.mkdir(parents=True, exist_ok=True)
    (SAMPLES / "exposure_safe.conf").write_text(EXPOSURE_SAFE, encoding="utf-8")
    (SAMPLES / "exposure_risky.env").write_text(EXPOSURE_RISKY, encoding="utf-8")
    (SAMPLES / "exposure_open_ports.txt").write_text(EXPOSURE_PORTS, encoding="utf-8")
    (SAMPLES / "phishing_safe.eml").write_bytes(build_phishing_safe())
    (SAMPLES / "phishing_attack.eml").write_bytes(build_phishing_attack())
    for name in ("exposure_safe.conf", "exposure_risky.env", "exposure_open_ports.txt",
                 "phishing_safe.eml", "phishing_attack.eml"):
        print("작성:", SAMPLES / name)


if __name__ == "__main__":
    main()
