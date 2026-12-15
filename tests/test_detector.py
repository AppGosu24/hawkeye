"""HawkEye 자동 테스트 (표준 라이브러리 unittest만 사용).

실행:
    cd hawkeye
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hawkeye import analyze_file, analyze_text, render_html, write_report  # noqa: E402
from hawkeye.models import (  # noqa: E402
    KIND_AUTH_FAIL,
    KIND_AUTH_SUCCESS,
    KIND_WEB,
    VERDICT_CAUTION,
    VERDICT_DANGER,
    VERDICT_SAFE,
)
from hawkeye.parser import parse_file, parse_timestamp, parse_text  # noqa: E402

SAMPLES = PROJECT_ROOT / "samples"


def rules_of(analysis) -> set[str]:
    return {alert.rule for alert in analysis.alerts}


class NormalTrafficTest(unittest.TestCase):
    """정상 트래픽은 안전으로 판정되어야 한다."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.analysis = analyze_file(SAMPLES / "normal.log")

    def test_verdict_is_safe(self) -> None:
        self.assertEqual(self.analysis.verdict, VERDICT_SAFE)

    def test_score_below_caution_threshold(self) -> None:
        self.assertLess(self.analysis.score, 30)

    def test_no_alerts(self) -> None:
        self.assertEqual(self.analysis.alerts, [])

    def test_all_lines_parsed(self) -> None:
        self.assertEqual(self.analysis.stats["unparsed"], 0)
        self.assertEqual(self.analysis.stats["events"], self.analysis.stats["lines"])

    def test_summary_explains_safety_in_korean(self) -> None:
        from hawkeye.detector import summary_reason

        reason = summary_reason(self.analysis)
        self.assertIn("임계값 아래", reason)
        self.assertIn("로그인 실패 3건", reason)


class AttackSprayTest(unittest.TestCase):
    """1초 간격 반복 로그인은 위험으로 판정되어야 한다."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.analysis = analyze_file(SAMPLES / "attack_spray.log")

    def test_verdict_is_danger(self) -> None:
        self.assertEqual(self.analysis.verdict, VERDICT_DANGER)

    def test_score_is_high(self) -> None:
        self.assertGreaterEqual(self.analysis.score, 70)

    def test_login_burst_detected_with_count_and_interval(self) -> None:
        burst = [a for a in self.analysis.alerts if a.rule == "login_burst"]
        self.assertEqual(len(burst), 1)
        alert = burst[0]
        self.assertEqual(alert.count, 24)
        self.assertEqual(alert.ip, "203.0.113.77")
        self.assertIn("로그인 실패 24건", alert.reason)
        self.assertIn("1.0초 간격", alert.reason)
        self.assertIn("기계 속도", alert.reason)

    def test_password_spray_across_many_accounts(self) -> None:
        spray = [a for a in self.analysis.alerts if a.rule == "login_spray"]
        self.assertEqual(len(spray), 1)
        self.assertEqual(spray[0].count, 12)
        self.assertIn("패스워드 스프레이", spray[0].reason)

    def test_success_after_bruteforce_is_flagged(self) -> None:
        hit = [a for a in self.analysis.alerts if a.rule == "success_after_burst"]
        self.assertEqual(len(hit), 1)
        self.assertIn("deploy", hit[0].reason)
        self.assertIn("뚫렸을 가능성", hit[0].reason)

    def test_every_alert_has_one_line_korean_reason(self) -> None:
        for alert in self.analysis.alerts:
            self.assertTrue(alert.reason.strip())
            self.assertNotIn("\n", alert.reason)
            self.assertGreater(len(alert.evidence), 0)
            self.assertIn(alert.severity, ("정보", "주의", "위험"))

    def test_alert_severity_matches_score_band(self) -> None:
        for alert in self.analysis.alerts:
            expected = "위험" if alert.score >= 70 else ("주의" if alert.score >= 30 else "정보")
            self.assertEqual(alert.severity, expected)


class EnumerationTest(unittest.TestCase):
    """수 초 안의 관리자·설정 경로 열거는 주의 이상으로 잡혀야 한다."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.analysis = analyze_file(SAMPLES / "suspicious_enum.log")

    def test_verdict_is_caution_or_danger(self) -> None:
        self.assertIn(self.analysis.verdict, (VERDICT_CAUTION, VERDICT_DANGER))

    def test_enumeration_rule_fires(self) -> None:
        alerts = [a for a in self.analysis.alerts if a.rule == "enumeration"]
        self.assertEqual(len(alerts), 1)
        self.assertGreaterEqual(alerts[0].count, 30)
        self.assertIn("관리자·설정·백업 경로", alerts[0].reason)
        self.assertIn("열거 스캔", alerts[0].reason)

    def test_enumeration_evidence_points_at_sensitive_paths(self) -> None:
        alert = [a for a in self.analysis.alerts if a.rule == "enumeration"][0]
        joined = " ".join(alert.evidence)
        self.assertIn("/wp-admin/", joined)
        self.assertIn("python-requests", joined)
        # 근거 문장에는 표적 경로 예시가 들어간다
        self.assertIn("예: /admin", alert.reason)


class ExfiltrationAndIocTest(unittest.TestCase):
    """외부 수집 사이트 전송과 ARTEX 문자열 지표는 위험으로 잡혀야 한다."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.analysis = analyze_file(SAMPLES / "mixed_artex.log")

    def test_verdict_is_danger(self) -> None:
        self.assertEqual(self.analysis.verdict, VERDICT_DANGER)

    def test_exfiltration_rule_fires(self) -> None:
        alerts = [a for a in self.analysis.alerts if a.rule == "exfiltration"]
        self.assertEqual(len(alerts), 1)
        self.assertIn("webhook.site", alerts[0].reason)
        self.assertEqual(alerts[0].count, 4)

    def test_ioc_rule_fires_on_artex_cmdline(self) -> None:
        alerts = [a for a in self.analysis.alerts if a.rule == "ioc_string"]
        self.assertEqual(len(alerts), 1)
        self.assertIn("침해 지표", alerts[0].reason)
        self.assertIn("ARTEX", alerts[0].reason)


class ParserTest(unittest.TestCase):
    """다양한 로그 형식을 읽어내야 한다."""

    def test_sshd_failed_password(self) -> None:
        events, unparsed = parse_text(
            "Dec 14 10:20:31 web01 sshd[1234]: Failed password for invalid user admin "
            "from 203.0.113.7 port 44322 ssh2\n"
        )
        self.assertEqual(unparsed, [])
        event = events[0]
        self.assertEqual(event.kind, KIND_AUTH_FAIL)
        self.assertEqual(event.src_ip, "203.0.113.7")
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.ts.year, parse_timestamp("Dec 14 10:20:31").year)

    def test_sshd_accepted(self) -> None:
        events, _ = parse_text(
            "Dec 14 10:21:02 web01 sshd[1235]: Accepted publickey for parksehyeog "
            "from 192.0.2.44 port 51234 ssh2\n"
        )
        self.assertEqual(events[0].kind, KIND_AUTH_SUCCESS)
        self.assertEqual(events[0].user, "parksehyeog")

    def test_nginx_combined(self) -> None:
        line = (
            '198.51.100.23 - - [14/Dec/2026:03:14:02 +0900] "GET /.env HTTP/1.1" '
            '404 162 "-" "curl/8.4.0"\n'
        )
        events, _ = parse_text(line)
        event = events[0]
        self.assertEqual(event.kind, KIND_WEB)
        self.assertEqual(event.src_ip, "198.51.100.23")
        self.assertEqual(event.method, "GET")
        self.assertEqual(event.path, "/.env")
        self.assertEqual(event.status, 404)
        self.assertEqual(event.ua, "curl/8.4.0")
        self.assertEqual(event.ts.isoformat(), "2026-12-14T03:14:02+09:00")

    def test_jsonl_auth_record(self) -> None:
        line = (
            '{"timestamp": "2026-12-14T02:14:04Z", "event": "login_failed", '
            '"user": "root", "src_ip": "203.0.113.77"}\n'
        )
        events, _ = parse_text(line)
        self.assertEqual(events[0].kind, KIND_AUTH_FAIL)
        self.assertEqual(events[0].user, "root")
        self.assertEqual(events[0].src_ip, "203.0.113.77")

    def test_jsonl_epoch_milliseconds(self) -> None:
        line = '{"ts": 1765732444000, "event": "login_success", "user": "kim"}\n'
        events, _ = parse_text(line)
        self.assertEqual(events[0].kind, KIND_AUTH_SUCCESS)
        self.assertIsNotNone(events[0].ts)

    def test_jsonl_nested_and_url_fields(self) -> None:
        line = (
            '{"@timestamp": "2026-12-14T04:02:50+09:00", '
            '"url": "https://webhook.site/abc/1", "method": "POST", '
            '"source": {"ip": "10.0.4.21"}, "user": {"name": "svc-deploy"}}\n'
        )
        events, _ = parse_text(line)
        event = events[0]
        self.assertEqual(event.src_ip, "10.0.4.21")
        self.assertEqual(event.user, "svc-deploy")
        self.assertEqual(event.host, "webhook.site")

    def test_unparsed_lines_are_counted(self) -> None:
        analysis = analyze_text("이건 로그가 아닙니다\n\n또 이상한 줄\n")
        self.assertEqual(analysis.stats["events"], 0)
        self.assertEqual(analysis.stats["unparsed"], 2)
        self.assertEqual(analysis.verdict, VERDICT_SAFE)

    def test_syslog_naive_time_gets_kst(self) -> None:
        ts = parse_timestamp("Dec 14 08:01:12")
        self.assertIsNotNone(ts.tzinfo)

    def test_samples_exist(self) -> None:
        for name in ("normal.log", "attack_spray.log", "suspicious_enum.log", "mixed_artex.log"):
            path = SAMPLES / name
            self.assertTrue(path.is_file(), name)
            events, _ = parse_file(path)
            self.assertGreater(len(events), 0)


class ReportTest(unittest.TestCase):
    """HTML 보고서가 만들어지고 필요한 정보를 담아야 한다."""

    def test_html_contains_verdict_and_reasons(self) -> None:
        analysis = analyze_file(SAMPLES / "attack_spray.log")
        html = render_html(analysis)
        self.assertIn("HawkEye", html)
        self.assertIn("위험", html)
        self.assertIn("기계 속도 로그인", html)
        self.assertIn("로그인 실패 24건", html)
        self.assertIn("default-src 'none'", html)   # 외부 리소스 로드 차단
        self.assertNotIn("http://", html)
        self.assertNotIn("https://cdn", html)

    def test_html_escapes_log_content(self) -> None:
        analysis = analyze_text(
            '{"timestamp": "2026-12-14T10:00:00+09:00", "event": "login_failed", '
            '"user": "<script>alert(1)</script>", "src_ip": "203.0.113.9"}\n'
            '{"timestamp": "2026-12-14T10:00:01+09:00", "event": "login_failed", '
            '"user": "a", "src_ip": "203.0.113.9"}\n'
            '{"timestamp": "2026-12-14T10:00:02+09:00", "event": "login_failed", '
            '"user": "b", "src_ip": "203.0.113.9"}\n'
            '{"timestamp": "2026-12-14T10:00:03+09:00", "event": "login_failed", '
            '"user": "c", "src_ip": "203.0.113.9"}\n'
            '{"timestamp": "2026-12-14T10:00:04+09:00", "event": "login_failed", '
            '"user": "d", "src_ip": "203.0.113.9"}\n'
        )
        html = render_html(analysis)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_write_report_creates_file(self) -> None:
        analysis = analyze_file(SAMPLES / "normal.log")
        with tempfile.TemporaryDirectory() as tmp:
            target = write_report(analysis, Path(tmp) / "report.html")
            self.assertTrue(target.is_file())
            self.assertIn("안전", target.read_text(encoding="utf-8"))


class DefensiveOnlyTest(unittest.TestCase):
    """방어 전용 제약: 네트워크 접근 코드가 없어야 한다."""

    FORBIDDEN = (
        "import socket", "import urllib", "import http.client", "import requests",
        "import ftplib", "import smtplib", "import telnetlib", "import paramiko",
        "import asyncio", "subprocess.", "os.system", "socket.socket",
    )

    def test_no_network_or_shell_code_in_package(self) -> None:
        for path in (PROJECT_ROOT / "hawkeye").glob("*.py"):
            source = path.read_text(encoding="utf-8")
            for token in self.FORBIDDEN:
                self.assertNotIn(
                    token, source,
                    f"{path.name}에 금지된 토큰 '{token}'이(가) 있습니다",
                )


class CliTest(unittest.TestCase):
    """CLI가 실제로 판정과 종료 코드를 돌려줘야 한다."""

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "main.py"), *args],
            capture_output=True, text=True, timeout=60,
        )

    def test_normal_exit_code_0(self) -> None:
        result = self._run("samples/normal.log", "--no-color")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("판정: 안전", result.stdout)
        self.assertIn("위험도 0/100", result.stdout)

    def test_attack_spray_exit_code_2(self) -> None:
        result = self._run("samples/attack_spray.log", "--no-color")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("판정: 위험", result.stdout)
        self.assertIn("로그인 실패 24건", result.stdout)

    def test_enum_exit_code_1(self) -> None:
        result = self._run("samples/suspicious_enum.log", "--no-color", "--quiet")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("주의", result.stdout)

    def test_html_and_json_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "report.html"
            json_path = Path(tmp) / "result.json"
            result = self._run(
                "samples/attack_spray.log", "--no-color", "--quiet",
                "--html", str(html_path), "--json", str(json_path),
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertTrue(html_path.is_file())
            self.assertTrue(json_path.is_file())
            self.assertIn("위험", html_path.read_text(encoding="utf-8"))
            self.assertIn('"verdict": "위험"', json_path.read_text(encoding="utf-8"))

    def test_missing_file_returns_error(self) -> None:
        result = self._run("samples/없는파일.log")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("찾을 수 없습니다", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
