"""HawkEye 2단계 웹 대시보드 테스트 (표준 라이브러리 unittest만 사용).

실행:
    cd hawkeye
    python3 -m unittest discover -s tests -v

실제 HTTP 서버를 임의 포트(127.0.0.1:0)에 띄워서 엔드포인트를 검사한다.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hawkeye import web  # noqa: E402

SAMPLES = PROJECT_ROOT / "samples"


@contextlib.contextmanager
def running_server(**kwargs):
    """127.0.0.1 의 빈 포트에 대시보드를 띄우고 (서버, 포트)를 넘긴다."""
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


def request(port: int, method: str, path: str, body=None, headers=None, raw: bytes | None = None):
    """(상태 코드, 헤더, 본문 bytes) — 매번 새 연결을 쓴다."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    send_headers = dict(headers or {})
    payload = raw
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        send_headers["Content-Type"] = "application/json"
    try:
        connection.request(method, path, body=payload, headers=send_headers)
        response = connection.getresponse()
        return response.status, response, response.read()
    finally:
        connection.close()


def request_json(port: int, method: str, path: str, body=None, headers=None, raw=None):
    status, response, data = request(port, method, path, body=body, headers=headers, raw=raw)
    try:
        return status, response, json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return status, response, None


class DashboardPageTest(unittest.TestCase):
    """GET / — 대시보드 HTML."""

    @classmethod
    def setUpClass(cls) -> None:
        stack = contextlib.ExitStack()
        cls.server, cls.port = stack.enter_context(
            running_server(sample_dir=SAMPLES, default_source=SAMPLES / "normal.log")
        )
        cls.addClassCleanup(stack.close)

    def test_index_returns_dashboard_html(self) -> None:
        status, response, body = request(self.port, "GET", "/")
        text = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("text/html", response.getheader("Content-Type"))
        self.assertIn("HawkEye", text)
        self.assertIn("대시보드", text)
        self.assertIn("127.0.0.1", text)
        self.assertIn("샘플 로그", text)          # 샘플 선택기
        self.assertIn("로그 붙여넣기", text)       # 붙여넣기/업로드 영역
        self.assertIn('type="file"', text)

    def test_index_blocks_external_resources(self) -> None:
        _, response, body = request(self.port, "GET", "/")
        csp = response.getheader("Content-Security-Policy") or ""
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'self'", csp)
        text = body.decode("utf-8")
        self.assertNotIn('src="http', text)       # 외부 스크립트·이미지 없음
        self.assertNotIn('href="http', text)      # 외부 스타일·폰트 없음

    def test_index_renders_initial_verdict_and_boot_data(self) -> None:
        _, _, body = request(self.port, "GET", "/")
        text = body.decode("utf-8")
        self.assertIn('id="verdict-badge" class="badge safe">안전<', text)
        self.assertIn("샘플 · normal.log", text)
        self.assertIn("임계값을 넘은 위험 행동이 없습니다", text)
        self.assertIn('id="boot"', text)

    def test_page_carries_boot_json_with_samples(self) -> None:
        _, _, body = request(self.port, "GET", "/")
        text = body.decode("utf-8")
        start = text.index('<script type="application/json" id="boot">') + len(
            '<script type="application/json" id="boot">'
        )
        end = text.index("</script>", start)
        boot = json.loads(text[start:end])
        self.assertEqual(boot["initial"]["verdict"], "안전")
        names = [item["name"] for item in boot["state"]["samples"]]
        self.assertIn("attack_spray.log", names)

    def test_only_loopback_binding(self) -> None:
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        with self.assertRaises(ValueError):
            web.create_server(port=0, host="0.0.0.0")

    def test_unknown_path_is_404(self) -> None:
        status, _, data = request_json(self.port, "GET", "/nope")
        self.assertEqual(status, 404)
        self.assertFalse(data["ok"])

    def test_unsupported_method_is_405(self) -> None:
        status, _, data = request_json(self.port, "PUT", "/api/analyze")
        self.assertEqual(status, 405)
        self.assertIn("GET · POST", data["error"])

    def test_foreign_host_header_is_rejected(self) -> None:
        status, _, data = request_json(self.port, "GET", "/", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)
        self.assertIn("Host", data["error"])


class ApiTest(unittest.TestCase):
    """JSON API — 샘플 목록과 분석."""

    @classmethod
    def setUpClass(cls) -> None:
        stack = contextlib.ExitStack()
        cls.server, cls.port = stack.enter_context(
            running_server(sample_dir=SAMPLES, default_source=SAMPLES / "normal.log")
        )
        cls.addClassCleanup(stack.close)

    def test_samples_lists_all_four_logs(self) -> None:
        status, _, data = request_json(self.port, "GET", "/api/samples")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        names = [item["name"] for item in data["samples"]]
        for name in ("normal.log", "attack_spray.log", "suspicious_enum.log", "mixed_artex.log"):
            self.assertIn(name, names)
        first = data["samples"][0]
        self.assertTrue(first["path"].endswith(".log"))
        self.assertGreater(first["bytes"], 0)

    def test_state_reports_watch_and_limit(self) -> None:
        status, _, data = request_json(self.port, "GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertIsNone(data["watch"]["path"])
        self.assertEqual(data["limit_mb"], 8)
        self.assertEqual(data["default"], "normal.log")

    def test_analyze_normal_is_safe(self) -> None:
        status, _, data = request_json(self.port, "POST", "/api/analyze", {"sample": "normal.log"})
        self.assertEqual(status, 200)
        self.assertEqual(data["verdict"], "안전")
        self.assertEqual(data["score"], 0)
        self.assertEqual(data["alerts"], [])
        self.assertEqual(data["sample"], "normal.log")
        self.assertIn("임계값 아래", data["summary"])

    def test_analyze_attack_is_danger(self) -> None:
        status, _, data = request_json(self.port, "POST", "/api/analyze", {"sample": "attack_spray.log"})
        self.assertEqual(status, 200)
        self.assertEqual(data["verdict"], "위험")
        self.assertGreaterEqual(data["score"], 70)
        rules = {alert["rule"] for alert in data["alerts"]}
        self.assertIn("login_burst", rules)
        self.assertIn("success_after_burst", rules)

    def test_alert_has_korean_reason_and_raw_evidence(self) -> None:
        _, _, data = request_json(self.port, "POST", "/api/analyze", {"sample": "attack_spray.log"})
        alert = data["alerts"][0]
        self.assertTrue(alert["reason"].strip())
        self.assertEqual(alert["label"], "기계 속도 로그인")
        self.assertGreater(len(alert["evidence"]), 0)
        self.assertIn("login_failed", " ".join(alert["evidence"]))

    def test_timeline_covers_all_timed_events(self) -> None:
        _, _, data = request_json(self.port, "POST", "/api/analyze", {"sample": "mixed_artex.log"})
        timeline = data["timeline"]
        self.assertIsNotNone(timeline)
        self.assertEqual(sum(timeline["counts"]), timeline["total"])
        self.assertEqual(len(timeline["counts"]), len(timeline["hot"]))
        self.assertTrue(any(timeline["hot"]), "경보 구간이 표시되어야 한다")
        self.assertIn("간격", timeline["step_label"])

    def test_recommended_actions_follow_detected_rules(self) -> None:
        _, _, data = request_json(self.port, "POST", "/api/analyze", {"sample": "attack_spray.log"})
        actions = " ".join(data["actions"])
        self.assertIn("비밀번호", actions)
        self.assertIn("읽기 전용", actions)

    def test_analyze_pasted_text(self) -> None:
        lines = []
        for index in range(6):
            lines.append(
                '{"timestamp": "2026-12-14T10:00:%02d+09:00", "event": "login_failed", '
                '"user": "root", "src_ip": "203.0.113.42"}' % index
            )
        status, _, data = request_json(
            self.port, "POST", "/api/analyze",
            {"text": "\n".join(lines), "source": "붙여넣기.log"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["verdict"], "주의")
        self.assertEqual(data["alerts"][0]["rule"], "login_burst")
        self.assertEqual(data["source_label"], "업로드 · 붙여넣기.log")

    def test_analyze_empty_text_is_rejected(self) -> None:
        status, _, data = request_json(self.port, "POST", "/api/analyze", {"text": "   \n\n"})
        self.assertEqual(status, 400)
        self.assertIn("비어 있습니다", data["error"])

    def test_analyze_unknown_sample_is_404(self) -> None:
        status, _, data = request_json(self.port, "POST", "/api/analyze", {"sample": "없는샘플.log"})
        self.assertEqual(status, 404)
        self.assertIn("알 수 없는 샘플", data["error"])

    def test_analyze_unknown_payload_is_400(self) -> None:
        status, _, data = request_json(self.port, "POST", "/api/analyze", {"nothing": 1})
        self.assertEqual(status, 400)
        self.assertIn("지정하세요", data["error"])

    def test_analyze_broken_json_is_400(self) -> None:
        status, _, data = request_json(
            self.port, "POST", "/api/analyze", raw=b"{not json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertIn("JSON", data["error"])

    def test_analyze_empty_body_is_400(self) -> None:
        status, _, data = request_json(self.port, "POST", "/api/analyze", raw=b"")
        self.assertEqual(status, 400)

    def test_no_watch_configured_is_404(self) -> None:
        status, _, data = request_json(self.port, "GET", "/api/watch")
        self.assertEqual(status, 404)
        self.assertIn("--watch", data["error"])


class PageContractTest(unittest.TestCase):
    """페이지와 스크립트가 같은 문서를 보고 있는지 (id 오타 방지)."""

    def test_every_dom_id_used_by_script_exists(self) -> None:
        with running_server(sample_dir=SAMPLES, default_source=SAMPLES / "normal.log") as (_, port):
            status, _, body = request(port, "GET", "/")
        self.assertEqual(status, 200)
        page = body.decode("utf-8")
        page_ids = set(re.findall(r'id="([^"]+)"', page))
        script_ids = set(re.findall(r"\$\('([A-Za-z0-9_-]+)'\)", page))
        script_ids |= set(re.findall(r"getElementById\('([A-Za-z0-9_-]+)'\)", page))
        self.assertGreater(len(script_ids), 15)
        self.assertEqual(sorted(script_ids - page_ids), [], "스크립트가 없는 id를 참조합니다")

    def test_script_has_balanced_brackets(self) -> None:
        script = web._JS
        pairs = {")": "(", "]": "[", "}": "{"}
        stack: list[str] = []
        index = 0
        while index < len(script):
            char = script[index]
            if char in "'\"":
                quote = char
                index += 1
                while index < len(script) and script[index] != quote:
                    index += 2 if script[index] == "\\" else 1
                index += 1
                continue
            if char in "([{":
                stack.append(char)
            elif char in ")]}":
                self.assertTrue(stack, f"짝이 맞지 않는 '{char}'")
                self.assertEqual(stack.pop(), pairs[char])
            index += 1
        self.assertEqual(stack, [])


class UploadLimitTest(unittest.TestCase):
    """본문 크리 상한 (413)."""

    def test_large_body_is_refused(self) -> None:
        with running_server(sample_dir=SAMPLES, max_body=1024) as (_, port):
            big = {"text": "x" * 4096}
            status, _, data = request_json(port, "POST", "/api/analyze", big)
            self.assertEqual(status, 413)
            self.assertIn("너무 큽니다", data["error"])


class EscapingTest(unittest.TestCase):
    """로그에 섞인 스크립트가 페이지에서 실행되지 않아야 한다."""

    def test_log_text_is_escaped_in_page(self) -> None:
        payload = [
            '{"timestamp": "2026-12-14T10:00:00+09:00", "event": "login_failed", '
            '"user": "<script>alert(1)</script>", "src_ip": "203.0.113.9"}'
        ]
        payload += [
            '{"timestamp": "2026-12-14T10:00:%02d+09:00", "event": "login_failed", '
            '"user": "u%d", "src_ip": "203.0.113.9"}' % (index, index)
            for index in range(1, 6)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "xss.log"
            log_path.write_text("\n".join(payload) + "\n", encoding="utf-8")
            with running_server(sample_dir=SAMPLES, default_source=log_path) as (_, port):
                status, _, body = request(port, "GET", "/")
                text = body.decode("utf-8")
                self.assertEqual(status, 200)
                self.assertNotIn("<script>alert(1)</script>", text)
                self.assertIn("&lt;script&gt;", text)      # 서버 렌더링 영역
                self.assertIn("\\u003cscript\\u003e", text)  # 부트 JSON 영역
                self.assertNotIn("</script><script>alert", text)


class WatchTest(unittest.TestCase):
    """--watch 파일 감시 API."""

    def test_watch_reports_mtime_and_reanalyses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "live.log"
            log_path.write_text(
                "Dec 14 10:00:01 web01 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n",
                encoding="utf-8",
            )
            with running_server(sample_dir=SAMPLES, watch_path=log_path) as (_, port):
                status, _, data = request_json(port, "GET", "/api/watch")
                self.assertEqual(status, 200)
                self.assertTrue(data["ok"])
                self.assertEqual(data["payload"]["verdict"], "안전")
                first_mtime = data["mtime"]
                self.assertIsInstance(first_mtime, int)

                # 파일이 자란 뒤 다시 물어보면 같은 mtime 이 아니어야 한다
                with log_path.open("a", encoding="utf-8") as handle:
                    for index in range(6):
                        handle.write(
                            "Dec 14 10:00:%02d web01 sshd[1]: Failed password for root "
                            "from 203.0.113.7 port %d ssh2\n" % (index + 2, index + 2)
                        )
                time.sleep(0.01)
                status, _, data = request_json(port, "GET", "/api/watch")
                self.assertEqual(status, 200)
                self.assertNotEqual(data["mtime"], first_mtime)
                self.assertEqual(data["payload"]["verdict"], "주의")

    def test_watch_missing_file_reports_404(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "gone.log"
            with running_server(sample_dir=SAMPLES, watch_path=missing) as (_, port):
                status, _, data = request_json(port, "GET", "/api/watch")
                self.assertEqual(status, 404)
                self.assertIn("찾을 수 없습니다", data["error"])


class ServeCliTest(unittest.TestCase):
    """`python3 main.py --serve` 가 실제로 뜨는지 (별도 프로세스)."""

    def _free_port(self) -> int:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def test_serve_starts_and_answers(self) -> None:
        port = self._free_port()
        process = subprocess.Popen(
            [sys.executable, str(PROJECT_ROOT / "main.py"), "--serve", "--port", str(port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            data = None
            deadline = time.time() + 20
            while time.time() < deadline:
                try:
                    _, _, data = request_json(port, "GET", "/api/state")
                    break
                except OSError:
                    time.sleep(0.2)
            self.assertIsNotNone(data, "대시보드 서버가 응답하지 않았습니다")
            self.assertTrue(data["ok"])
            self.assertEqual(data["default"], "normal.log")
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
            for pipe in (process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()

    def test_serve_with_missing_watch_file_exits_3(self) -> None:
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "main.py"), "--serve", "--watch", "samples/없는파일.log"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 3)
        self.assertIn("감시할 로그 파일을 찾을 수 없습니다", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
