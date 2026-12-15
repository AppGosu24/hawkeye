"""HawkEye 4단계 테스트 — 노출면 점검 · 피싱 메일 분석 (표준 라이브러리 unittest만 사용).

실행:
    cd hawkeye
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import http.client
import json
import subprocess
import sys
import threading
import unittest
from email.message import EmailMessage
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hawkeye import web  # noqa: E402
from hawkeye.exposure import (  # noqa: E402
    analyze_exposure_file,
    analyze_exposure_text,
    mask_secret,
)
from hawkeye.models import (  # noqa: E402
    VERDICT_CAUTION,
    VERDICT_DANGER,
    VERDICT_SAFE,
)
from hawkeye.phishing import (  # noqa: E402
    PhishingParseError,
    analyze_phishing_file,
    analyze_phishing_text,
)

SAMPLES = PROJECT_ROOT / "samples"


# ---------------------------------------------------------------------------
# 도우미
# ---------------------------------------------------------------------------
def rules_of(analysis) -> set[str]:
    return {alert.rule for alert in analysis.alerts}


def alert_for(analysis, rule: str):
    for alert in analysis.alerts:
        if alert.rule == rule:
            return alert
    return None


def make_mail(headers: dict, text: str = "", html_body: str | None = None,
              attachments: tuple[tuple[str, bytes, str], ...] = ()) -> str:
    """테스트용 .eml 원문을 만든다."""
    message = EmailMessage()
    for key, value in headers.items():
        message[key] = value
    message.set_content(text or "본문입니다.")
    if html_body is not None:
        message.add_alternative(html_body, subtype="html")
    for filename, payload, maintype in attachments:
        message.add_attachment(
            payload, maintype="application", subtype="octet-stream", filename=filename
        )
    return message.as_bytes().decode("utf-8", errors="replace")


BASE_HEADERS = {
    "From": "HawkEye News <news@hawkeye-example.com>",
    "To": "user@example.com",
    "Subject": "12월 공지",
    "Date": "Mon, 14 Dec 2026 08:30:00 +0900",
    "Message-ID": "<1@hawkeye-example.com>",
    "Authentication-Results": (
        "mx.example.com; spf=pass smtp.mailfrom=hawkeye-example.com; "
        "dkim=pass header.d=hawkeye-example.com; dmarc=pass header.from=hawkeye-example.com"
    ),
}


# ---------------------------------------------------------------------------
# 1) 포트 덤프
# ---------------------------------------------------------------------------
SS_DUMP = """\
State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
LISTEN 0      128          0.0.0.0:3306       0.0.0.0:*     users:(("mysqld",pid=1,fd=21))
LISTEN 0      128          0.0.0.0:6379       0.0.0.0:*     users:(("redis-server",pid=2,fd=6))
LISTEN 0      4096      127.0.0.1:8000       0.0.0.0:*     users:(("python3",pid=3,fd=3))
LISTEN 0      128             [::]:27017         [::]:*     users:(("mongod",pid=4,fd=11))
"""

NETSTAT_DUMP = """\
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1234/sshd
tcp6       0      0 :::6379                 :::*                    LISTEN      1188/redis-server
tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      1121/mysqld
tcp        0      0 10.0.4.5:443            203.0.113.9:51234       ESTABLISHED 999/nginx
"""

LSOF_DUMP = """\
COMMAND  PID USER   FD   TYPE  DEVICE SIZE/OFF NODE NAME
nginx    900 root    6u  IPv4   12345      0t0  TCP *:80 (LISTEN)
mongod  1202 mongod 11u  IPv6   23456      0t0  TCP *:27017 (LISTEN)
python  2044 user    3u  IPv4   34567      0t0  TCP 127.0.0.1:8000 (LISTEN)
"""


class ExposurePortTest(unittest.TestCase):
    """포트 덤프에서 외부에 열린 DB·캐시·관리 포트를 찾는다."""

    def test_ss_dump_detects_database_ports(self) -> None:
        analysis = analyze_exposure_text(SS_DUMP)
        rules = rules_of(analysis)
        self.assertIn("port_open_3306", rules)
        self.assertIn("port_open_6379", rules)
        self.assertIn("port_open_27017", rules)

    def test_loopback_only_port_is_not_flagged(self) -> None:
        analysis = analyze_exposure_text(SS_DUMP)
        self.assertNotIn("port_open_8000", rules_of(analysis))
        self.assertEqual(analysis.stats["listeners"], 4)
        self.assertEqual(analysis.stats["external"], 3)

    def test_redis_and_mongo_are_danger(self) -> None:
        analysis = analyze_exposure_text(SS_DUMP)
        self.assertEqual(analysis.verdict, VERDICT_DANGER)
        self.assertGreaterEqual(analysis.score, 70)
        redis = alert_for(analysis, "port_open_6379")
        self.assertIsNotNone(redis)
        self.assertEqual(redis.severity, VERDICT_DANGER)
        self.assertIn("Redis", redis.reason)
        self.assertIn("모든 인터페이스", redis.reason)

    def test_netstat_format(self) -> None:
        analysis = analyze_exposure_text(NETSTAT_DUMP)
        rules = rules_of(analysis)
        self.assertIn("port_open_22", rules)
        self.assertIn("port_open_6379", rules)
        self.assertNotIn("port_open_3306", rules)      # 127.0.0.1 에만 열림

    def test_lsof_format_and_unknown_port(self) -> None:
        analysis = analyze_exposure_text(LSOF_DUMP)
        rules = rules_of(analysis)
        self.assertIn("port_open_27017", rules)
        self.assertIn("port_open_other", rules)
        other = alert_for(analysis, "port_open_other")
        self.assertEqual(other.severity, "정보")
        self.assertIn("80", other.reason)

    def test_established_connection_is_ignored(self) -> None:
        analysis = analyze_exposure_text(NETSTAT_DUMP)
        self.assertEqual(analysis.stats["ports"], 3)

    def test_nginx_listen_directive_is_not_a_socket(self) -> None:
        analysis = analyze_exposure_text("server { listen 0.0.0.0:80; }\n")
        self.assertEqual(analysis.stats["listeners"], 0)

    def test_all_interfaces_only_affect_wildcard_text(self) -> None:
        specific = analyze_exposure_text(
            "LISTEN 0 128 203.0.113.10:5432 0.0.0.0:* users:((\"postgres\",pid=9,fd=5))\n"
        )
        postgres = alert_for(specific, "port_open_5432")
        self.assertIsNotNone(postgres)
        self.assertIn("203.0.113.10", postgres.reason)
        self.assertNotIn("모든 인터페이스", postgres.reason)

    def test_evidence_is_limited_to_five_lines(self) -> None:
        dump = "\n".join(
            f"LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* line{index}" for index in range(9)
        )
        analysis = analyze_exposure_text(dump)
        redis = alert_for(analysis, "port_open_6379")
        self.assertEqual(redis.count, 9)
        self.assertLessEqual(len(redis.evidence), 5)


# ---------------------------------------------------------------------------
# 2) 시크릿 마스킹
# ---------------------------------------------------------------------------
class ExposureSecretTest(unittest.TestCase):
    """평문 시크릿을 찾되, 값 전체는 리포트에 남기지 않는다."""

    SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    def test_aws_secret_is_detected(self) -> None:
        analysis = analyze_exposure_text(f"AWS_SECRET_ACCESS_KEY={self.SECRET}\n")
        self.assertIn("secret_aws", rules_of(analysis))
        self.assertEqual(analysis.verdict, VERDICT_DANGER)

    def test_secret_value_is_masked_everywhere(self) -> None:
        analysis = analyze_exposure_text(
            f"AWS_SECRET_ACCESS_KEY={self.SECRET}\n"
            "JWT_SECRET=jwt-dev-secret-please-change-0001\n"
        )
        serialized = json.dumps(
            {
                "alerts": [alert.reason for alert in analysis.alerts]
                + [line for alert in analysis.alerts for line in alert.evidence],
                "details": analysis.details,
                "summary": analysis.summary,
            },
            ensure_ascii=False,
        )
        self.assertNotIn(self.SECRET, serialized)
        self.assertNotIn("jwt-dev-secret-please-change-0001", serialized)
        self.assertIn("***", serialized)

    def test_mask_keeps_only_edges(self) -> None:
        masked = mask_secret(self.SECRET)
        self.assertTrue(masked.startswith(self.SECRET[:4]))
        self.assertTrue(masked.endswith(self.SECRET[-4:]))
        self.assertIn("***", masked)
        self.assertNotIn(self.SECRET, masked)

    def test_mask_handles_short_values(self) -> None:
        self.assertEqual(mask_secret("abc"), "a***")
        self.assertEqual(mask_secret("'quotedpass'"), "quo***ss")
        self.assertIn("***", mask_secret(""))

    def test_private_key_header_is_detected(self) -> None:
        analysis = analyze_exposure_text(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n"
        )
        self.assertIn("secret_private_key", rules_of(analysis))
        self.assertGreaterEqual(alert_for(analysis, "secret_private_key").score, 70)

    def test_database_url_password_is_detected(self) -> None:
        analysis = analyze_exposure_text(
            "DATABASE_URL=postgres://app:S3cr3tPassw0rd@db.internal:5432/app\n"
        )
        self.assertIn("secret_db_url", rules_of(analysis))
        joined = " ".join(alert.reason for alert in analysis.alerts)
        self.assertNotIn("S3cr3tPassw0rd", joined)

    def test_token_patterns(self) -> None:
        text = (
            "OPENAI_API_KEY=sk-test-1234567890abcdefghijklmnop\n"
            "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n"
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        )
        rules = rules_of(analyze_exposure_text(text))
        self.assertIn("secret_openai", rules)
        self.assertIn("secret_github", rules)
        self.assertIn("secret_aws_id", rules)

    def test_safe_config_has_no_secret_alerts(self) -> None:
        analysis = analyze_exposure_file(SAMPLES / "exposure_safe.conf")
        self.assertEqual(analysis.stats["secrets"], 0)
        self.assertEqual(analysis.score, 0)

    def test_risky_env_sample_is_danger(self) -> None:
        analysis = analyze_exposure_file(SAMPLES / "exposure_risky.env")
        self.assertEqual(analysis.verdict, VERDICT_DANGER)
        rules = rules_of(analysis)
        self.assertIn("debug_on", rules)
        self.assertIn("cors_wildcard", rules)
        self.assertIn("secret_aws", rules)
        self.assertGreaterEqual(analysis.stats["secrets"], 5)


# ---------------------------------------------------------------------------
# 3) 위험 설정
# ---------------------------------------------------------------------------
class ExposureConfigTest(unittest.TestCase):
    """운영에 그대로 두면 위험한 설정을 찾는다."""

    def test_debug_true(self) -> None:
        analysis = analyze_exposure_text("DEBUG = True\n")
        alert = alert_for(analysis, "debug_on")
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, VERDICT_CAUTION)
        self.assertIn("디버그", alert.reason)
        self.assertTrue(alert.action)

    def test_development_mode(self) -> None:
        self.assertIn("dev_mode", rules_of(analyze_exposure_text("FLASK_ENV=development\n")))

    def test_cors_wildcard(self) -> None:
        analysis = analyze_exposure_text("Access-Control-Allow-Origin: *\n")
        self.assertIn("cors_wildcard", rules_of(analysis))

    def test_ssh_root_login_and_password_auth(self) -> None:
        analysis = analyze_exposure_text(
            "PermitRootLogin yes\nPasswordAuthentication yes\n"
        )
        rules = rules_of(analysis)
        self.assertIn("ssh_root_login", rules)
        self.assertIn("ssh_password_auth", rules)

    def test_docker_privileged_and_socket(self) -> None:
        analysis = analyze_exposure_text(
            "services:\n  db:\n    privileged: true\n    volumes:\n"
            "      - /var/run/docker.sock:/var/run/docker.sock\n"
        )
        rules = rules_of(analysis)
        self.assertIn("docker_privileged", rules)
        self.assertIn("docker_socket", rules)

    def test_weak_tls_but_not_modern_tls(self) -> None:
        weak = analyze_exposure_text("ssl_protocols TLSv1 TLSv1.1;\n")
        self.assertIn("weak_tls", rules_of(weak))
        modern = analyze_exposure_text("ssl_protocols TLSv1.2 TLSv1.3;\n")
        self.assertNotIn("weak_tls", rules_of(modern))

    def test_redis_bind_all_and_postgres_trust(self) -> None:
        redis = analyze_exposure_text("bind 0.0.0.0\n")
        self.assertIn("redis_bind_all", rules_of(redis))
        pg = analyze_exposure_text("host all all 0.0.0.0/0 trust\n")
        self.assertIn("postgres_trust", rules_of(pg))

    def test_admin_location_without_guard(self) -> None:
        open_admin = analyze_exposure_text(
            "server {\n  location /admin/ {\n    proxy_pass http://app;\n  }\n}\n"
        )
        self.assertIn("admin_path_open", rules_of(open_admin))
        guarded = analyze_exposure_text(
            "server {\n  location /admin/ {\n    allow 10.0.0.0/8;\n    deny all;\n  }\n}\n"
        )
        self.assertNotIn("admin_path_open", rules_of(guarded))

    def test_comments_are_ignored(self) -> None:
        analysis = analyze_exposure_text("# DEBUG=True 는 예시일 뿐입니다\n")
        self.assertNotIn("debug_on", rules_of(analysis))

    def test_world_writable_and_allowed_hosts(self) -> None:
        analysis = analyze_exposure_text("chmod 777 /var/www\nALLOWED_HOSTS=*\n")
        rules = rules_of(analysis)
        self.assertIn("world_writable", rules)
        self.assertIn("allowed_hosts_wildcard", rules)

    def test_every_config_alert_carries_action(self) -> None:
        analysis = analyze_exposure_file(SAMPLES / "exposure_risky.env")
        for alert in analysis.alerts:
            self.assertTrue(alert.action, alert.rule)
            self.assertTrue(alert.reason.strip())


# ---------------------------------------------------------------------------
# 4) 분석 모델 호환성
# ---------------------------------------------------------------------------
class ExposureAnalysisTest(unittest.TestCase):
    """Analysis 모델·직렬화와 호환되어야 한다."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.analysis = analyze_exposure_file(SAMPLES / "exposure_open_ports.txt")

    def test_mode_and_exit_code(self) -> None:
        self.assertEqual(self.analysis.mode, "exposure")
        self.assertEqual(self.analysis.exit_code(), 2)

    def test_stats_carry_required_keys(self) -> None:
        for key in ("lines", "events", "unparsed", "auth_fail", "web", "unique_ips",
                    "top_ip", "first_ts", "last_ts", "listeners", "external"):
            self.assertIn(key, self.analysis.stats)

    def test_summary_is_korean_and_specific(self) -> None:
        self.assertIn("열려", self.analysis.summary)
        self.assertEqual(self.analysis.summary, self.analysis.alerts[0].reason)

    def test_details_expose_ports(self) -> None:
        ports = {item["port"] for item in self.analysis.details["ports"]}
        self.assertIn(6379, ports)
        self.assertIn(3306, ports)
        self.assertTrue(any(item["external"] for item in self.analysis.details["ports"]))

    def test_safe_sample_summary(self) -> None:
        safe = analyze_exposure_file(SAMPLES / "exposure_safe.conf")
        self.assertEqual(safe.verdict, VERDICT_SAFE)
        self.assertEqual(safe.alerts, [])
        self.assertIn("발견되지 않았습니다", safe.summary)


# ---------------------------------------------------------------------------
# 5) 피싱: 발신자 위장
# ---------------------------------------------------------------------------
class PhishingSenderTest(unittest.TestCase):
    """From·Reply-To·Return-Path 위장과 유사 도메인."""

    def test_reply_to_mismatch(self) -> None:
        mail = make_mail({
            **BASE_HEADERS,
            "From": "HawkEye News <news@hawkeye-example.com>",
            "Reply-To": "help@other-domain.com",
        })
        analysis = analyze_phishing_text(mail)
        self.assertIn("reply_to_mismatch", rules_of(analysis))

    def test_return_path_mismatch(self) -> None:
        mail = make_mail({**BASE_HEADERS, "Return-Path": "<bounce@mail-bulk.top>"})
        analysis = analyze_phishing_text(mail)
        self.assertIn("return_path_mismatch", rules_of(analysis))

    def test_lookalike_paypal_domain(self) -> None:
        mail = make_mail({**BASE_HEADERS, "From": "PayPal <service@paypa1.com>"})
        analysis = analyze_phishing_text(mail)
        alert = alert_for(analysis, "lookalike_domain")
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, VERDICT_DANGER)
        self.assertIn("paypa1", alert.reason)

    def test_lookalike_typo_domain(self) -> None:
        mail = make_mail({**BASE_HEADERS, "From": "네이버 <security@naverr.com>"})
        self.assertIn("lookalike_domain", rules_of(analyze_phishing_text(mail)))

    def test_brand_in_subdomain(self) -> None:
        mail = make_mail({
            **BASE_HEADERS,
            "From": "고객센터 <help@naver.com.security-check.top>",
        })
        analysis = analyze_phishing_text(mail)
        self.assertIn("brand_in_subdomain", rules_of(analysis))

    def test_display_name_spoof(self) -> None:
        mail = make_mail({**BASE_HEADERS, "From": "네이버 고객센터 <notice@random-host.com>"})
        self.assertIn("display_name_spoof", rules_of(analyze_phishing_text(mail)))

    def test_punycode_domain(self) -> None:
        mail = make_mail({**BASE_HEADERS, "From": "service@xn--pypal-4ve.com"})
        self.assertIn("punycode_domain", rules_of(analyze_phishing_text(mail)))

    def test_official_domain_is_not_flagged(self) -> None:
        analysis = analyze_phishing_text(make_mail(BASE_HEADERS))
        self.assertNotIn("lookalike_domain", rules_of(analysis))
        self.assertNotIn("reply_to_mismatch", rules_of(analysis))

    def test_legit_corporate_domain_is_not_flagged(self) -> None:
        # 브랜드 이름으로 시작하는 정식 기업 도메인은 유사 도메인으로 보지 않는다
        for domain in ("navercorp.com", "microsoftonline.com", "appleid.apple.com"):
            analysis = analyze_phishing_text(
                make_mail({**BASE_HEADERS, "From": f"x <notice@{domain}>"})
            )
            self.assertNotIn("lookalike_domain", rules_of(analysis), domain)

    def test_brand_with_separator_is_flagged(self) -> None:
        analysis = analyze_phishing_text(
            make_mail({**BASE_HEADERS, "From": "x <support@naver-login.com>"})
        )
        self.assertIn("lookalike_domain", rules_of(analysis))

    def test_missing_from_header(self) -> None:
        mail = "Subject: 제목만 있는 메일\n\n본문\n"
        analysis = analyze_phishing_text(mail)
        self.assertIn("sender_missing", rules_of(analysis))


# ---------------------------------------------------------------------------
# 6) 피싱: 인증 헤더
# ---------------------------------------------------------------------------
class PhishingAuthTest(unittest.TestCase):
    """SPF·DKIM·DMARC 결과를 읽는다."""

    def test_all_fail_is_danger(self) -> None:
        mail = make_mail({
            **BASE_HEADERS,
            "Authentication-Results": (
                "mx.example.com; spf=fail smtp.mailfrom=a.com; dkim=fail; dmarc=fail"
            ),
        })
        analysis = analyze_phishing_text(mail)
        alert = alert_for(analysis, "auth_fail")
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, VERDICT_DANGER)
        self.assertIn("DMARC fail", alert.reason)
        self.assertEqual(alert.count, 3)

    def test_softfail_alone_is_caution(self) -> None:
        mail = make_mail({
            **BASE_HEADERS,
            "Authentication-Results": "mx.example.com; spf=softfail smtp.mailfrom=a.com",
        })
        alert = alert_for(analyze_phishing_text(mail), "auth_fail")
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, VERDICT_CAUTION)

    def test_received_spf_fail(self) -> None:
        mail = make_mail({
            **BASE_HEADERS,
            "Received-SPF": "Fail (domain of a.com does not designate 203.0.113.9)",
        })
        mail = mail.replace("Authentication-Results:", "X-Ignored:")
        alert = alert_for(analyze_phishing_text(mail), "auth_fail")
        self.assertIsNotNone(alert)
        self.assertIn("SPF fail", alert.reason)

    def test_pass_has_no_auth_alert(self) -> None:
        analysis = analyze_phishing_text(make_mail(BASE_HEADERS))
        self.assertNotIn("auth_fail", rules_of(analysis))
        self.assertEqual(analysis.details["auth"]["spf"], "pass")


# ---------------------------------------------------------------------------
# 7) 피싱: 본문 링크
# ---------------------------------------------------------------------------
class PhishingLinkTest(unittest.TestCase):
    """표시 주소와 실제 링크, IP·단축·위험 TLD·실행 파일 링크."""

    def _analysis(self, html_body: str, text: str = "본문") -> object:
        return analyze_phishing_text(make_mail(BASE_HEADERS, text=text, html_body=html_body))

    def test_display_text_mismatch(self) -> None:
        analysis = self._analysis(
            '<p><a href="http://203.0.113.55/login">https://nid.naver.com/login</a></p>'
        )
        self.assertIn("link_text_mismatch", rules_of(analysis))
        self.assertIn("link_ip", rules_of(analysis))

    def test_brand_disguise_link(self) -> None:
        analysis = self._analysis(
            '<p><a href="https://evil.example.net/x">네이버 계정 확인</a></p>'
        )
        self.assertIn("link_brand_disguise", rules_of(analysis))

    def test_shortener(self) -> None:
        analysis = self._analysis('<a href="https://bit.ly/3abc">확인</a>')
        self.assertIn("link_shortener", rules_of(analysis))

    def test_risky_tld(self) -> None:
        analysis = self._analysis('<a href="https://promo.example.zip/a">이벤트</a>')
        self.assertIn("link_risky_tld", rules_of(analysis))

    def test_executable_link(self) -> None:
        analysis = self._analysis('<a href="https://example.com/files/setup.exe">받기</a>')
        self.assertIn("link_executable", rules_of(analysis))

    def test_plain_text_url_is_scanned(self) -> None:
        analysis = analyze_phishing_text(
            make_mail(BASE_HEADERS, text="여기서 확인: http://203.0.113.9/verify")
        )
        self.assertIn("link_ip", rules_of(analysis))

    def test_matching_link_is_clean(self) -> None:
        analysis = self._analysis(
            '<a href="https://hawkeye-example.com/notices/42">공지사항 보기</a>'
        )
        rules = rules_of(analysis)
        self.assertNotIn("link_text_mismatch", rules)
        self.assertNotIn("link_brand_disguise", rules)

    def test_link_details_are_recorded(self) -> None:
        analysis = self._analysis('<a href="https://bit.ly/3abc">확인</a>')
        links = analysis.details["links"]
        self.assertTrue(links)
        self.assertEqual(links[0]["domain"], "bit.ly")
        self.assertIn("link_shortener", links[0]["issues"])


# ---------------------------------------------------------------------------
# 8) 피싱: 첨부파일
# ---------------------------------------------------------------------------
class PhishingAttachmentTest(unittest.TestCase):
    """실행 파일·매크로·이중 확장자·HTML 첨부."""

    def test_executable_attachment(self) -> None:
        mail = make_mail(BASE_HEADERS, attachments=(("setup.exe", b"MZ", "application"),))
        analysis = analyze_phishing_text(mail)
        alert = alert_for(analysis, "dangerous_attachment")
        self.assertIsNotNone(alert)
        self.assertEqual(alert.severity, VERDICT_DANGER)

    def test_double_extension_is_most_dangerous(self) -> None:
        mail = make_mail(
            BASE_HEADERS, attachments=(("invoice.pdf.exe", b"MZ\x90\x00", "application"),)
        )
        alert = alert_for(analyze_phishing_text(mail), "dangerous_attachment")
        self.assertGreaterEqual(alert.score, 80)
        self.assertIn("이중 확장자", alert.reason)

    def test_macro_document(self) -> None:
        mail = make_mail(BASE_HEADERS, attachments=(("report.docm", b"PK", "application"),))
        alert = alert_for(analyze_phishing_text(mail), "dangerous_attachment")
        self.assertIsNotNone(alert)
        self.assertIn("매크로", alert.reason)

    def test_html_attachment(self) -> None:
        mail = make_mail(BASE_HEADERS, attachments=(("login.html", b"<html>", "text"),))
        self.assertIn("dangerous_attachment", rules_of(analyze_phishing_text(mail)))

    def test_archive_attachment(self) -> None:
        mail = make_mail(BASE_HEADERS, attachments=(("files.zip", b"PK", "application"),))
        self.assertIn("dangerous_attachment", rules_of(analyze_phishing_text(mail)))

    def test_normal_pdf_attachment_is_clean(self) -> None:
        mail = make_mail(BASE_HEADERS, attachments=(("notice.pdf", b"%PDF-1.4", "application"),))
        analysis = analyze_phishing_text(mail)
        self.assertNotIn("dangerous_attachment", rules_of(analysis))
        self.assertEqual(analysis.stats["attachments"], 1)


# ---------------------------------------------------------------------------
# 9) 피싱: 사회공학 문구
# ---------------------------------------------------------------------------
class PhishingPhraseTest(unittest.TestCase):
    """한국어·영어 사회공학 문구."""

    def test_korean_account_suspension(self) -> None:
        analysis = analyze_phishing_text(
            make_mail(BASE_HEADERS, text="회원님의 계정이 정지될 예정입니다. 24시간 내 확인하세요.")
        )
        alert = alert_for(analysis, "social_engineering")
        self.assertIsNotNone(alert)
        self.assertIn("계정 정지", alert.reason)
        self.assertIn("긴급", alert.reason)

    def test_english_phrases(self) -> None:
        analysis = analyze_phishing_text(
            make_mail(BASE_HEADERS, text="Urgent: your account will be suspended. Click here to verify.")
        )
        self.assertIn("social_engineering", rules_of(analysis))

    def test_payment_lure(self) -> None:
        analysis = analyze_phishing_text(
            make_mail(BASE_HEADERS, text="송금이 필요합니다. 아래 계좌로 즉시 송금해 주세요.")
        )
        self.assertIn("social_engineering", rules_of(analysis))

    def test_safe_newsletter_has_no_phrase_alert(self) -> None:
        analysis = analyze_phishing_file(SAMPLES / "phishing_safe.eml")
        self.assertNotIn("social_engineering", rules_of(analysis))


# ---------------------------------------------------------------------------
# 10) 피싱: 샘플·모델
# ---------------------------------------------------------------------------
class PhishingSampleTest(unittest.TestCase):
    """샘플 메일의 판정과 상세 정보."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.attack = analyze_phishing_file(SAMPLES / "phishing_attack.eml")
        cls.safe = analyze_phishing_file(SAMPLES / "phishing_safe.eml")

    def test_attack_is_danger(self) -> None:
        self.assertEqual(self.attack.verdict, VERDICT_DANGER)
        self.assertEqual(self.attack.score, 100)
        self.assertEqual(self.attack.exit_code(), 2)

    def test_attack_covers_all_categories(self) -> None:
        rules = rules_of(self.attack)
        for rule in ("dangerous_attachment", "lookalike_domain", "auth_fail",
                     "social_engineering", "link_text_mismatch", "reply_to_mismatch"):
            self.assertIn(rule, rules)

    def test_safe_is_safe(self) -> None:
        self.assertEqual(self.safe.verdict, VERDICT_SAFE)
        self.assertEqual(self.safe.score, 0)
        self.assertEqual(self.safe.alerts, [])
        self.assertEqual(self.safe.exit_code(), 0)

    def test_details_include_headers_links_attachments(self) -> None:
        details = self.attack.details
        self.assertEqual(details["from_domain"], "naverr.com")
        self.assertEqual(details["auth"]["dmarc"], "fail")
        self.assertTrue(details["links"])
        self.assertEqual(details["attachments"][0]["name"], "invoice_2026.pdf.exe")
        self.assertIn("Subject", details["headers"])

    def test_summary_and_actions(self) -> None:
        self.assertTrue(self.attack.summary.strip())
        self.assertTrue(any("첨부" in alert.action for alert in self.attack.alerts))

    def test_empty_or_non_mail_text_is_rejected(self) -> None:
        with self.assertRaises(PhishingParseError):
            analyze_phishing_text("   ")
        with self.assertRaises(PhishingParseError):
            analyze_phishing_text("그냥 문장입니다. 헤더가 없습니다.")

    def test_stats_keys(self) -> None:
        for key in ("links", "attachments", "auth_headers_failed", "suspicious_domains",
                    "phrases", "lines"):
            self.assertIn(key, self.attack.stats)
        self.assertEqual(self.attack.stats["auth_headers_failed"], 3)


# ---------------------------------------------------------------------------
# 11) CLI
# ---------------------------------------------------------------------------
class CliStep4Test(unittest.TestCase):
    """--exposure / --phishing 플래그와 종료 코드."""

    def _run(self, *args: str):
        return subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "main.py"), *args],
            capture_output=True, text=True, timeout=90,
        )

    def test_exposure_danger_exit_2(self) -> None:
        result = self._run("--exposure", str(SAMPLES / "exposure_open_ports.txt"), "--no-color")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("노출면 점검", result.stdout)
        self.assertIn("판정: 위험", result.stdout)
        self.assertIn("Redis", result.stdout)
        self.assertIn("권고 조치", result.stdout)

    def test_exposure_safe_exit_0(self) -> None:
        result = self._run("--exposure", str(SAMPLES / "exposure_safe.conf"), "--no-color")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("판정: 안전", result.stdout)

    def test_exposure_quiet_masks_secret(self) -> None:
        result = self._run(
            "--exposure", str(SAMPLES / "exposure_risky.env"), "--quiet"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("***", result.stdout)
        self.assertNotIn("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", result.stdout)

    def test_phishing_danger_exit_2(self) -> None:
        result = self._run("--phishing", str(SAMPLES / "phishing_attack.eml"), "--no-color")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("피싱 메일 분석", result.stdout)
        self.assertIn("판정: 위험", result.stdout)
        self.assertIn("SPF fail", result.stdout)

    def test_phishing_safe_exit_0(self) -> None:
        result = self._run("--phishing", str(SAMPLES / "phishing_safe.eml"), "--no-color")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("판정: 안전", result.stdout)

    def test_phishing_json_and_html(self) -> None:
        with _tempdir() as tmp:
            json_path = Path(tmp) / "result.json"
            html_path = Path(tmp) / "report.html"
            result = self._run(
                "--phishing", str(SAMPLES / "phishing_attack.eml"),
                "--json", str(json_path), "--html", str(html_path), "--quiet",
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["mode"], "phishing")
            self.assertEqual(data["verdict"], "위험")
            self.assertTrue(data["actions"])
            page = html_path.read_text(encoding="utf-8")
            self.assertIn("피싱 메일 분석 보고서", page)
            self.assertIn("invoice_2026.pdf.exe", page)

    def test_exposure_stdin(self) -> None:
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "main.py"), "--exposure", "-", "--no-color"],
            input="LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* redis\n",
            capture_output=True, text=True, timeout=90,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("표준 입력", result.stdout)

    def test_missing_file_exit_3(self) -> None:
        result = self._run("--exposure", str(SAMPLES / "없는파일.env"))
        self.assertEqual(result.returncode, 3)
        self.assertIn("찾을 수 없습니다", result.stderr)

    def test_both_modes_exit_3(self) -> None:
        result = self._run(
            "--exposure", str(SAMPLES / "exposure_safe.conf"),
            "--phishing", str(SAMPLES / "phishing_safe.eml"),
        )
        self.assertEqual(result.returncode, 3)
        self.assertIn("한 번에 하나만", result.stderr)

    def test_logfile_with_mode_exit_3(self) -> None:
        result = self._run(
            str(SAMPLES / "normal.log"), "--exposure", str(SAMPLES / "exposure_safe.conf")
        )
        self.assertEqual(result.returncode, 3)
        self.assertIn("함께 지정할 수 없습니다", result.stderr)

    def test_broken_mail_exit_3(self) -> None:
        with _tempdir() as tmp:
            broken = Path(tmp) / "broken.eml"
            broken.write_text("헤더가 없는 그냥 텍스트", encoding="utf-8")
            result = self._run("--phishing", str(broken))
        self.assertEqual(result.returncode, 3)
        self.assertIn("메일 헤더", result.stderr)

    def test_serve_with_mode_exit_3(self) -> None:
        result = self._run("--serve", "--exposure", str(SAMPLES / "exposure_safe.conf"))
        self.assertEqual(result.returncode, 3)
        self.assertIn("--serve", result.stderr)


@contextlib.contextmanager
def _tempdir():
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        yield tmp


# ---------------------------------------------------------------------------
# 12) 웹 대시보드
# ---------------------------------------------------------------------------
@contextlib.contextmanager
def running_server(**kwargs):
    server = web.create_server(port=0, **kwargs)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        yield server, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def request_json(port: int, method: str, path: str, body=None, raw: bytes | None = None,
                 headers: dict | None = None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    send_headers = dict(headers or {})
    payload = raw
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        send_headers["Content-Type"] = "application/json"
    try:
        connection.request(method, path, body=payload, headers=send_headers)
        response = connection.getresponse()
        data = response.read()
        try:
            return response.status, json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return response.status, None
    finally:
        connection.close()


def request_text(port: int, path: str) -> tuple[int, str, str]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read().decode("utf-8")
        return response.status, body, response.getheader("Content-Security-Policy") or ""
    finally:
        connection.close()


class WebStep4Test(unittest.TestCase):
    """모드 탭과 4단계 API."""

    @classmethod
    def setUpClass(cls) -> None:
        stack = contextlib.ExitStack()
        cls.server, cls.port = stack.enter_context(
            running_server(sample_dir=SAMPLES, default_source=SAMPLES / "normal.log")
        )
        cls.addClassCleanup(stack.close)

    def test_page_has_three_mode_tabs(self) -> None:
        status, page, _ = request_text(self.port, "/")
        self.assertEqual(status, 200)
        self.assertIn("로그 분석", page)
        self.assertIn("노출면 점검", page)
        self.assertIn("피싱 메일 분석", page)
        self.assertIn('data-mode="exposure"', page)
        self.assertIn('id="panel-phishing"', page)

    def test_page_has_mode_inputs(self) -> None:
        _, page, _ = request_text(self.port, "/")
        for needle in ('id="exposure-sample"', 'id="exposure-text"', 'id="exposure-file"',
                       'id="phishing-sample"', 'id="phishing-text"', 'id="phishing-file"',
                       'id="details-section"'):
            self.assertIn(needle, page)

    def test_csp_is_unchanged(self) -> None:
        _, _, csp = request_text(self.port, "/")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'self'", csp)

    def test_state_lists_new_samples(self) -> None:
        status, data = request_json(self.port, "GET", "/api/state")
        self.assertEqual(status, 200)
        exposure = [item["name"] for item in data["exposure_samples"]]
        phishing = [item["name"] for item in data["phishing_samples"]]
        self.assertIn("exposure_risky.env", exposure)
        self.assertIn("phishing_attack.eml", phishing)
        self.assertEqual(data["exposure_default"], exposure[0])
        self.assertEqual(data["phishing_default"], phishing[0])

        status, samples = request_json(self.port, "GET", "/api/samples")
        self.assertEqual(status, 200)
        self.assertIn("exposure_samples", samples)
        self.assertIn("phishing_samples", samples)
        self.assertIn("normal.log", [item["name"] for item in samples["samples"]])

    def test_analyze_exposure_sample(self) -> None:
        status, data = request_json(
            self.port, "POST", "/api/analyze-exposure", {"sample": "exposure_open_ports.txt"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "exposure")
        self.assertEqual(data["verdict"], "위험")
        self.assertTrue(data["alerts"])
        self.assertEqual(data["sample"], "exposure_open_ports.txt")
        self.assertTrue(data["actions"])

    def test_analyze_exposure_text(self) -> None:
        status, data = request_json(
            self.port, "POST", "/api/analyze-exposure",
            {"text": "DEBUG=True\n", "source": "내설정.env"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["source_label"], "업로드 · 내설정.env")
        rules = {alert["rule"] for alert in data["alerts"]}
        self.assertIn("debug_on", rules)
        self.assertEqual(data["stat_defs"][0][0], "lines")

    def test_analyze_phishing_sample(self) -> None:
        status, data = request_json(
            self.port, "POST", "/api/analyze-phishing", {"sample": "phishing_attack.eml"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "phishing")
        self.assertEqual(data["verdict"], "위험")
        self.assertIn("headers", data["details"])
        self.assertTrue(data["details"]["attachments"])

    def test_analyze_phishing_text(self) -> None:
        mail = make_mail(
            {**BASE_HEADERS, "From": "PayPal <service@paypa1.com>"},
            text="Urgent: verify your account now",
        )
        status, data = request_json(
            self.port, "POST", "/api/analyze-phishing", {"text": mail}
        )
        self.assertEqual(status, 200)
        rules = {alert["rule"] for alert in data["alerts"]}
        self.assertIn("lookalike_domain", rules)
        self.assertEqual(data["source_label"], "붙여넣은 메일")

    def test_empty_text_is_400(self) -> None:
        status, data = request_json(self.port, "POST", "/api/analyze-exposure", {"text": "  "})
        self.assertEqual(status, 400)
        self.assertIn("비어 있습니다", data["error"])

    def test_unknown_sample_is_404(self) -> None:
        status, data = request_json(
            self.port, "POST", "/api/analyze-phishing", {"sample": "없는메일.eml"}
        )
        self.assertEqual(status, 404)
        self.assertIn("알 수 없는 샘플", data["error"])

    def test_broken_mail_is_400(self) -> None:
        status, data = request_json(
            self.port, "POST", "/api/analyze-phishing", {"text": "헤더 없는 텍스트"}
        )
        self.assertEqual(status, 400)
        self.assertIn("메일 헤더", data["error"])

    def test_unknown_payload_is_400(self) -> None:
        status, data = request_json(self.port, "POST", "/api/analyze-exposure", {"nothing": 1})
        self.assertEqual(status, 400)
        self.assertIn("sample 또는 text", data["error"])

    def test_body_limit_is_413(self) -> None:
        with running_server(sample_dir=SAMPLES, max_body=512) as (_, port):
            status, data = request_json(
                port, "POST", "/api/analyze-exposure", {"text": "x" * 4096}
            )
        self.assertEqual(status, 413)
        self.assertIn("너무 큽니다", data["error"])

    def test_mode_alert_fields(self) -> None:
        _, data = request_json(
            self.port, "POST", "/api/analyze-exposure", {"sample": "exposure_risky.env"}
        )
        alert = data["alerts"][0]
        self.assertTrue(alert["target"])
        self.assertTrue(alert["action"])
        self.assertTrue(alert["evidence"])
        self.assertTrue(alert["label"])


class WebStep4EscapingTest(unittest.TestCase):
    """4단계 결과도 화면에서 HTML 이스케이프되어야 한다."""

    def test_config_line_with_script_is_escaped(self) -> None:
        app = web.HawkEyeApp(sample_dir=SAMPLES)
        payload = app.handle_exposure({
            "text": "DEBUG=True  # <script>alert(1)</script>\n",
        })
        page = web.render_dashboard(app.state(), payload)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("노출면 점검", page)

    def test_phishing_subject_with_script_is_escaped(self) -> None:
        app = web.HawkEyeApp(sample_dir=SAMPLES)
        mail = make_mail({
            **BASE_HEADERS,
            "Subject": "<script>alert('x')</script> 계정 정지",
            "From": "네이버 <security@naverr.com>",
        }, text="계정이 정지됩니다")
        payload = app.handle_phishing({"text": mail})
        page = web.render_dashboard(app.state(), payload)
        self.assertNotIn("<script>alert('x')</script>", page)
        self.assertIn("\\u003cscript\\u003e", page)

    def test_boot_json_never_contains_raw_script(self) -> None:
        app = web.HawkEyeApp(sample_dir=SAMPLES)
        payload = app.handle_phishing({
            "text": make_mail(
                {**BASE_HEADERS, "Subject": "</script><script>alert(1)</script>"},
                text="본문",
            )
        })
        page = web.render_dashboard(app.state(), payload)
        self.assertNotIn("</script><script>alert", page)


if __name__ == "__main__":
    unittest.main(verbosity=2)
