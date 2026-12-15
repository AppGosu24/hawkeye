"""HawkEye 5단계 테스트 — 허니팟 트랩 · 카나리 토큰 (표준 라이브러리 unittest만 사용).

실행:
    cd hawkeye
    python3 -m unittest discover -s tests -v

검증 범위
--------
* 카나리 토큰 생성(4유형) · 미끼 파일 내용 · 안전한 파일 발급 · 레지스트리 로드/저장
* 로그 안의 카나리 발동(위험 100점) · 허니팟 경로 탐지 · 정상 로그 오탐 0건
* CLI `--canary-generate` · `--canary-file` · `--honeypot`(잘못된 조합 포함)
* 대시보드 `/api/canary` · `POST /api/canary` · `reset` · `/trap/*` 기록·응답·한도
* XSS/HTML 이스케이프 · Host 헤더 차단 · 네트워크/셸 코드 부재
"""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hawkeye import __version__, web  # noqa: E402
from hawkeye.canary import (  # noqa: E402
    BUILTIN_HONEYPOT_PATHS,
    CANARY_ID_PREFIX,
    CANARY_KINDS,
    DECOY_FILENAMES,
    KIND_ENV_SECRET,
    KIND_HONEYPOT_PATH,
    KIND_JSON_KEY,
    KIND_WALLET_HINT,
    MARKER_PREFIX,
    REGISTRY_NAME,
    CanaryError,
    CanaryRegistry,
    decoy_content,
    default_registry,
    detect_canary,
    find_honeypot_paths,
    is_trap_request_path,
    make_token,
    match_honeypot_path,
    trap_response,
    write_bundle,
)
from hawkeye.detector import analyze_file, analyze_text  # noqa: E402
from hawkeye.models import VERDICT_DANGER, VERDICT_SAFE  # noqa: E402
from hawkeye.report import analysis_to_dict, render_html  # noqa: E402

SAMPLES = PROJECT_ROOT / "samples"
REGISTRY_SAMPLE = SAMPLES / "canary_registry.sample.json"
TRIGGER_SAMPLE = SAMPLES / "canary_triggered.log"


# ---------------------------------------------------------------------------
# 도우미
# ---------------------------------------------------------------------------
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
    """(상태 코드, 응답 객체, 본문 bytes) — 매번 새 연결."""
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


def rules_of(analysis) -> set[str]:
    return {alert.rule for alert in analysis.alerts}


def alert_for(analysis, rule: str):
    for alert in analysis.alerts:
        if alert.rule == rule:
            return alert
    return None


def cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "main.py"), *args],
        capture_output=True, text=True, timeout=90, cwd=str(PROJECT_ROOT),
    )


def log_line(marker: str, index: int = 0) -> str:
    return (
        '{"timestamp": "2026-12-14T22:40:%02d+09:00", "event": "file_access", '
        '"user": "www-data", "src_ip": "203.0.113.77", "process": "python3 agent_scan.py", '
        '"path": "/opt/app/.env.canary", "detail": "%s"}' % (index, marker)
    )


# ---------------------------------------------------------------------------
# 1) 토큰 생성
# ---------------------------------------------------------------------------
class TokenGenerationTest(unittest.TestCase):
    def test_default_registry_has_all_four_kinds(self) -> None:
        registry = default_registry()
        self.assertEqual(len(registry), len(CANARY_KINDS))
        self.assertEqual([token.kind for token in registry], list(CANARY_KINDS))
        summary = registry.summary()
        self.assertEqual(summary["total"], len(CANARY_KINDS))
        self.assertEqual(summary["builtin_paths"], len(BUILTIN_HONEYPOT_PATHS))

    def test_token_id_and_marker_formats(self) -> None:
        token = make_token(KIND_ENV_SECRET, "테스트")
        self.assertTrue(token.token_id.startswith(CANARY_ID_PREFIX))
        self.assertRegex(token.token_id, r"^HE-CANARY-[0-9A-F]{8}$")
        self.assertTrue(token.marker.startswith(MARKER_PREFIX))
        self.assertGreaterEqual(len(token.marker), len(MARKER_PREFIX) + 8)
        self.assertEqual(token.filename, ".env.canary")
        self.assertEqual(token.label, "테스트")

    def test_tokens_are_unique(self) -> None:
        ids = {make_token().token_id for _ in range(60)}
        markers = {make_token().marker for _ in range(60)}
        self.assertEqual(len(ids), 60)
        self.assertEqual(len(markers), 60)

    def test_unsupported_kind_is_rejected(self) -> None:
        with self.assertRaises(CanaryError):
            make_token("wallet_seed")
        with self.assertRaises(CanaryError):
            default_registry().add("nope")

    def test_honeypot_kind_gets_a_default_path(self) -> None:
        token = make_token(KIND_HONEYPOT_PATH)
        self.assertTrue(token.path.startswith("/trap/"))

    def test_every_kind_has_a_decoy_filename(self) -> None:
        for kind in CANARY_KINDS:
            self.assertIn(kind, DECOY_FILENAMES)
            self.assertEqual(make_token(kind).filename, DECOY_FILENAMES[kind])

    def test_labels_label_defaults_are_korean(self) -> None:
        for token in default_registry():
            self.assertTrue(token.label)
            self.assertTrue(token.kind_label)


class DecoyContentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = default_registry()

    def test_env_decoy_looks_like_a_dotenv_and_carries_marker(self) -> None:
        token = self.registry.by_kind(KIND_ENV_SECRET)[0]
        content = decoy_content(token)
        self.assertIn("AWS_ACCESS_KEY_ID=", content)
        self.assertIn("DATABASE_URL=", content)
        self.assertIn("OPENAI_API_KEY=", content)
        self.assertIn(token.marker, content)
        self.assertIn(token.token_id, content)
        # 실제 키로 오인되지 않도록 비밀 값에는 카나리 표식이 붙는다
        for line in content.splitlines():
            if line.startswith("#") or "=" not in line:
                continue
            key = line.split("=", 1)[0]
            if key in ("APP_ENV", "DEBUG"):
                continue
            self.assertIn(MARKER_PREFIX, line, key)

    def test_json_decoy_is_valid_json_with_canary_fields(self) -> None:
        token = self.registry.by_kind(KIND_JSON_KEY)[0]
        data = json.loads(decoy_content(token))
        self.assertEqual(data["type"], "service_account")
        self.assertIn("private_key", data)
        self.assertEqual(data["_hawkeye_canary"], token.token_id)
        self.assertIn(token.marker, json.dumps(data))

    def test_wallet_decoy_mentions_mnemonic_hint(self) -> None:
        token = self.registry.by_kind(KIND_WALLET_HINT)[0]
        content = decoy_content(token)
        self.assertIn("mnemonic_hint", content)
        self.assertIn("exchange_api_key", content)
        self.assertIn(token.marker, content)

    def test_path_decoy_lists_trap_paths(self) -> None:
        token = self.registry.by_kind(KIND_HONEYPOT_PATH)[0]
        content = decoy_content(token)
        self.assertIn("/trap/admin", content)
        self.assertIn(token.token_id, content)

    def test_content_is_deterministic(self) -> None:
        token = make_token(KIND_ENV_SECRET, "고정")
        self.assertEqual(decoy_content(token), decoy_content(token))

    def test_no_real_network_or_shell_text_in_decoys(self) -> None:
        for token in self.registry:
            content = decoy_content(token)
            self.assertNotIn("socket", content)
            self.assertNotIn("subprocess", content)


# ---------------------------------------------------------------------------
# 2) 안전한 파일 발급
# ---------------------------------------------------------------------------
class WriteBundleTest(unittest.TestCase):
    def test_bundle_writes_decoys_and_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "decoys"
            result = write_bundle(default_registry(), target)
            self.assertTrue(result["ok"])
            names = {Path(item["path"]).name for item in result["files"]}
            self.assertEqual(
                names,
                {DECOY_FILENAMES[kind] for kind in CANARY_KINDS},
            )
            registry_path = Path(result["registry"])
            self.assertEqual(registry_path.name, REGISTRY_NAME)
            self.assertTrue(registry_path.is_file())
            self.assertTrue((target / "CANARY_README.txt").is_file())
            content = (target / ".env.canary").read_text(encoding="utf-8")
            self.assertIn(MARKER_PREFIX, content)
            self.assertIn("카나리", content)

    def test_registry_round_trips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "decoys"
            write_bundle(default_registry(), target)
            loaded = CanaryRegistry.load(target / REGISTRY_NAME)
            self.assertEqual(len(loaded), len(CANARY_KINDS))
            self.assertFalse(loaded.issues)
            for token in loaded:
                self.assertTrue(token.token_id.startswith(CANARY_ID_PREFIX))
                self.assertTrue(token.marker.startswith(MARKER_PREFIX))

    def test_existing_file_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "decoys"
            target.mkdir()
            keep = target / ".env.canary"
            keep.write_text("원본 보존 확인\n", encoding="utf-8")
            result = write_bundle(default_registry(), target)
            self.assertEqual(keep.read_text(encoding="utf-8"), "원본 보존 확인\n")
            skipped = {Path(item["path"]).name for item in result["skipped"]}
            self.assertIn(".env.canary", skipped)

    def test_duplicate_kind_gets_distinct_filenames(self) -> None:
        registry = CanaryRegistry()
        registry.add(KIND_ENV_SECRET, "첫 번째")
        registry.add(KIND_ENV_SECRET, "두 번째")
        with tempfile.TemporaryDirectory() as tmp:
            result = write_bundle(registry, Path(tmp) / "decoys")
            names = [Path(item["path"]).name for item in result["files"]]
            self.assertEqual(len(names), 2)
            self.assertEqual(len(set(names)), 2)

    def test_write_bundle_rejects_file_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "not-a-dir"
            blocker.write_text("x", encoding="utf-8")
            with self.assertRaises(CanaryError):
                write_bundle(default_registry(), blocker)


class RegistryLoadTest(unittest.TestCase):
    def test_sample_registry_loads(self) -> None:
        registry = CanaryRegistry.load(REGISTRY_SAMPLE)
        self.assertEqual(len(registry), 3)
        self.assertEqual(registry.source, str(REGISTRY_SAMPLE))
        kinds = {token.kind for token in registry}
        self.assertIn(KIND_ENV_SECRET, kinds)
        self.assertIn(KIND_HONEYPOT_PATH, kinds)

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(CanaryError):
            CanaryRegistry.load(PROJECT_ROOT / "samples" / "없는레지스트리.json")

    def test_broken_json_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(CanaryError):
                CanaryRegistry.load(path)

    def test_wrong_kind_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "other.json"
            path.write_text(json.dumps({"kind": "something-else", "tokens": []}), encoding="utf-8")
            with self.assertRaises(CanaryError):
                CanaryRegistry.load(path)

    def test_invalid_tokens_are_skipped_with_issue(self) -> None:
        payload = {
            "kind": "hawkeye-canary-registry",
            "version": 1,
            "tokens": [
                {"id": "BAD-ID", "marker": "HAWKEYE_CANARY_AAAA", "kind": KIND_ENV_SECRET},
                {"id": "HE-CANARY-11112222", "marker": "HAWKEYE_CANARY_BBBB", "kind": "nope"},
                {"id": "HE-CANARY-33334444", "marker": "HAWKEYE_CANARY_CCCC", "kind": KIND_JSON_KEY},
            ],
        }
        registry = CanaryRegistry.from_dict(payload, source="<테스트>")
        self.assertEqual(len(registry), 1)
        self.assertEqual(len(registry.issues), 2)
        self.assertEqual(registry.tokens[0].token_id, "HE-CANARY-33334444")

    def test_to_dict_has_no_secret_values(self) -> None:
        data = default_registry().to_dict()
        self.assertEqual(data["kind"], "hawkeye-canary-registry")
        self.assertNotIn("content", json.dumps(data))


# ---------------------------------------------------------------------------
# 3) 경로 매칭
# ---------------------------------------------------------------------------
class HoneypotPathMatchTest(unittest.TestCase):
    def test_builtin_paths_are_recognized(self) -> None:
        for path in BUILTIN_HONEYPOT_PATHS:
            self.assertIsNotNone(match_honeypot_path(path), path)

    def test_query_string_case_and_trailing_slash(self) -> None:
        self.assertIsNotNone(match_honeypot_path("/Trap/Admin/?x=1"))
        self.assertIsNotNone(match_honeypot_path("/trap/backup.sql"))
        self.assertIsNotNone(match_honeypot_path("/.env.canary"))

    def test_normal_paths_are_not_matched(self) -> None:
        for path in (
            "/", "/index.html", "/admin/", "/canary-report", "/admin/canary",
            "/assets/app.css", "/api/v1/notices", "/.env", "/backup.sql",
        ):
            self.assertIsNone(match_honeypot_path(path), path)

    def test_registered_path_is_matched(self) -> None:
        registry = CanaryRegistry()
        registry.add(KIND_HONEYPOT_PATH, "커스텀 미끼", path="/secret-trap/root")
        self.assertEqual(
            match_honeypot_path("/secret-trap/root", registry.trap_paths()),
            "/secret-trap/root",
        )

    def test_line_search_finds_paths_in_raw_log(self) -> None:
        line = '1.2.3.4 - - [14/Dec/2026:22:39:02 +0900] "GET /trap/backup.sql HTTP/1.1" 404'
        self.assertEqual(find_honeypot_paths(line), ["/trap/backup.sql"])

    def test_trap_request_path_only_covers_trap_zone(self) -> None:
        self.assertTrue(is_trap_request_path("/trap/admin"))
        self.assertTrue(is_trap_request_path("/trap/anything"))
        self.assertFalse(is_trap_request_path("/trap/"))
        self.assertFalse(is_trap_request_path("/canary/backup.sql"))
        self.assertFalse(is_trap_request_path("/"))

    def test_trap_response_is_fake(self) -> None:
        status, content_type, body = trap_response("/trap/keys.json")
        self.assertEqual(status, 200)
        self.assertIn("json", content_type)
        payload = json.loads(body)
        self.assertIn(MARKER_PREFIX, payload["_hawkeye_canary"])
        self.assertEqual(trap_response("/trap/admin")[0], 403)
        self.assertEqual(trap_response("/trap/backup.sql")[0], 200)
        self.assertIn(MARKER_PREFIX, trap_response("/trap/.env")[2])


# ---------------------------------------------------------------------------
# 4) 로그 탐지
# ---------------------------------------------------------------------------
class CanaryDetectionTest(unittest.TestCase):
    def test_marker_in_log_is_danger_100(self) -> None:
        registry = default_registry()
        token = registry.by_kind(KIND_ENV_SECRET)[0]
        analysis = analyze_text(log_line(token.marker), canary=registry)
        self.assertEqual(analysis.verdict, VERDICT_DANGER)
        self.assertEqual(analysis.score, 100)
        alert = alert_for(analysis, "canary_token")
        self.assertIsNotNone(alert)
        self.assertEqual(alert.score, 100)
        self.assertEqual(alert.target, token.token_id)
        self.assertEqual(alert.label, "카나리 토큰 발동")
        self.assertTrue(alert.action)
        self.assertIn("HE-CANARY", alert.reason)
        self.assertEqual(analysis.exit_code(), 2)

    def test_token_id_alone_also_triggers(self) -> None:
        registry = default_registry()
        token = registry.by_kind(KIND_JSON_KEY)[0]
        analysis = analyze_text(
            '{"timestamp": "2026-12-14T22:40:00+09:00", "process": "cat", '
            f'"detail": "{token.token_id}"}}',
            canary=registry,
        )
        self.assertEqual(analysis.verdict, VERDICT_DANGER)

    def test_clean_log_has_no_false_positive(self) -> None:
        registry = default_registry()
        analysis = analyze_file(SAMPLES / "normal.log", canary=registry)
        self.assertEqual(analysis.verdict, VERDICT_SAFE)
        self.assertEqual(analysis.alerts, [])
        self.assertEqual(analysis.score, 0)

    def test_normal_log_without_registry_stays_safe(self) -> None:
        analysis = analyze_file(SAMPLES / "normal.log")
        self.assertNotIn("honeypot_path", rules_of(analysis))
        self.assertNotIn("canary_token", rules_of(analysis))

    def test_other_samples_do_not_trip_canary(self) -> None:
        for name in ("attack_spray.log", "suspicious_enum.log", "mixed_artex.log"):
            analysis = analyze_file(SAMPLES / name, canary=default_registry())
            self.assertNotIn("canary_token", rules_of(analysis), name)
            self.assertNotIn("honeypot_path", rules_of(analysis), name)

    def test_honeypot_path_without_registry_is_danger(self) -> None:
        analysis = analyze_text(
            '1.2.3.4 - - [14/Dec/2026:22:39:02 +0900] "GET /trap/admin HTTP/1.1" 404 0 "-" "curl"'
        )
        alert = alert_for(analysis, "honeypot_path")
        self.assertIsNotNone(alert)
        self.assertEqual(alert.score, 95)
        self.assertEqual(alert.target, "/trap/admin")
        self.assertEqual(analysis.verdict, VERDICT_DANGER)

    def test_triggered_sample_report(self) -> None:
        registry = CanaryRegistry.load(REGISTRY_SAMPLE)
        analysis = analyze_file(TRIGGER_SAMPLE, canary=registry)
        self.assertEqual(analysis.verdict, VERDICT_DANGER)
        self.assertEqual(analysis.score, 100)
        rules = rules_of(analysis)
        self.assertIn("canary_token", rules)
        self.assertIn("honeypot_path", rules)
        token_alert = alert_for(analysis, "canary_token")
        self.assertEqual(token_alert.target, "HE-CANARY-7C4A19E2")
        self.assertGreater(token_alert.count, 0)
        summary = analysis.summary if analysis.summary else analysis.alerts[0].reason
        self.assertIn("카나리", summary)

    def test_repeated_token_lines_are_counted_and_evidence_limited(self) -> None:
        registry = default_registry()
        token = registry.by_kind(KIND_ENV_SECRET)[0]
        text = "\n".join(log_line(token.marker, index % 60) for index in range(9))
        analysis = analyze_text(text, canary=registry)
        alert = alert_for(analysis, "canary_token")
        self.assertEqual(alert.count, 9)
        self.assertLessEqual(len(alert.evidence), 5)
        self.assertIn(token.marker, " ".join(alert.evidence))

    def test_detect_canary_returns_nothing_without_hits(self) -> None:
        events = []
        self.assertEqual(detect_canary(events, default_registry()), [])

    def test_analysis_does_not_write_files(self) -> None:
        registry = CanaryRegistry.load(REGISTRY_SAMPLE)
        with tempfile.TemporaryDirectory() as tmp:
            before = set(Path(tmp).iterdir())
            text = TRIGGER_SAMPLE.read_text(encoding="utf-8")
            analysis = analyze_text(text, canary=registry)
            self.assertEqual(analysis.verdict, VERDICT_DANGER)
            self.assertEqual(set(Path(tmp).iterdir()), before)

    def test_canary_alerts_come_first(self) -> None:
        registry = CanaryRegistry.load(REGISTRY_SAMPLE)
        analysis = analyze_file(TRIGGER_SAMPLE, canary=registry)
        self.assertEqual(analysis.alerts[0].score, 100)
        self.assertIn(analysis.alerts[0].rule, ("canary_token", "honeypot_path"))


# ---------------------------------------------------------------------------
# 5) 보고서 연동
# ---------------------------------------------------------------------------
class CanaryReportTest(unittest.TestCase):
    def test_json_carries_canary_summary(self) -> None:
        registry = CanaryRegistry.load(REGISTRY_SAMPLE)
        analysis = analyze_file(TRIGGER_SAMPLE, canary=registry)
        data = analysis_to_dict(analysis, include_evidence=True)
        self.assertTrue(data["canary"]["triggered"])
        self.assertIn("HE-CANARY-7C4A19E2", data["canary"]["tokens"])
        self.assertIn("/trap/admin", data["canary"]["paths"])
        labels = {alert["label"] for alert in data["alerts"]}
        self.assertIn("카나리 토큰 발동", labels)

    def test_safe_analysis_has_no_canary_banner(self) -> None:
        analysis = analyze_file(SAMPLES / "normal.log", canary=default_registry())
        data = analysis_to_dict(analysis)
        self.assertFalse(data["canary"]["triggered"])
        html = render_html(analysis)
        self.assertNotIn("카나리·허니팟 발동", html)

    def test_html_report_shows_banner(self) -> None:
        registry = CanaryRegistry.load(REGISTRY_SAMPLE)
        analysis = analyze_file(TRIGGER_SAMPLE, canary=registry)
        html = render_html(analysis)
        self.assertIn("카나리·허니팟 발동", html)
        self.assertIn("HE-CANARY-7C4A19E2", html)
        self.assertIn("canary-alert", html)

    def test_html_report_escapes_hostile_evidence(self) -> None:
        registry = default_registry()
        token = registry.by_kind(KIND_ENV_SECRET)[0]
        text = log_line(f"{token.marker}<script>alert(1)</script>")
        analysis = analyze_text(text, canary=registry)
        html = render_html(analysis)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)


# ---------------------------------------------------------------------------
# 6) CLI
# ---------------------------------------------------------------------------
class CanaryCliTest(unittest.TestCase):
    def test_canary_generate_creates_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "decoys"
            result = cli("--canary-generate", "--canary-dir", str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("카나리 미끼 발급", result.stdout)
            self.assertTrue((target / ".env.canary").is_file())
            self.assertTrue((target / "canary_keys.json").is_file())
            self.assertTrue((target / REGISTRY_NAME).is_file())
            loaded = CanaryRegistry.load(target / REGISTRY_NAME)
            self.assertEqual(len(loaded), len(CANARY_KINDS))

    def test_default_canary_dir_is_created_in_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, str(PROJECT_ROOT / "main.py"), "--canary-generate"],
                capture_output=True, text=True, timeout=90, cwd=tmp,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            target = Path(tmp) / "canary_decoys"
            self.assertTrue(target.is_dir())
            self.assertIn("canary_decoys", result.stdout)
            self.assertTrue((target / REGISTRY_NAME).is_file())

    def test_generated_registry_detects_generated_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "decoys"
            self.assertEqual(cli("--canary-generate", "--canary-dir", str(target)).returncode, 0)
            registry = CanaryRegistry.load(target / REGISTRY_NAME)
            marker = registry.by_kind(KIND_ENV_SECRET)[0].marker
            log_path = Path(tmp) / "leak.log"
            log_path.write_text(log_line(marker) + "\n", encoding="utf-8")
            result = cli(str(log_path), "--canary-file", str(target / REGISTRY_NAME), "--no-color")
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("카나리 토큰 발동", result.stdout)
            self.assertIn("카나리 감시", result.stdout)

    def test_triggered_sample_exit_code_2(self) -> None:
        result = cli(
            str(TRIGGER_SAMPLE), "--canary-file", str(REGISTRY_SAMPLE), "--no-color", "--quiet"
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("위험", result.stdout)
        self.assertIn("카나리", result.stdout)

    def test_missing_registry_exits_3(self) -> None:
        result = cli(str(SAMPLES / "normal.log"), "--canary-file", "samples/없는레지스트리.json")
        self.assertEqual(result.returncode, 3)
        self.assertIn("카나리 레지스트리를 찾을 수 없습니다", result.stderr)

    def test_broken_registry_exits_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.json"
            path.write_text("{", encoding="utf-8")
            result = cli(str(SAMPLES / "normal.log"), "--canary-file", str(path))
            self.assertEqual(result.returncode, 3)
            self.assertIn("해석하지 못했습니다", result.stderr)

    def test_honeypot_without_serve_exits_3(self) -> None:
        result = cli("--honeypot")
        self.assertEqual(result.returncode, 3)
        self.assertIn("--serve", result.stderr)

    def test_canary_file_with_exposure_exits_3(self) -> None:
        result = cli(
            "--exposure", "samples/exposure_risky.env",
            "--canary-file", str(REGISTRY_SAMPLE),
        )
        self.assertEqual(result.returncode, 3)
        self.assertIn("로그 분석에서만", result.stderr)

    def test_generate_with_logfile_exits_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = cli(
                str(SAMPLES / "normal.log"),
                "--canary-generate", "--canary-dir", str(Path(tmp) / "x"),
            )
            self.assertEqual(result.returncode, 3)
            self.assertIn("--canary-generate", result.stderr)

    def test_html_and_json_export_marks_canary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "canary.html"
            json_path = Path(tmp) / "canary.json"
            result = cli(
                str(TRIGGER_SAMPLE), "--canary-file", str(REGISTRY_SAMPLE), "--no-color",
                "--html", str(html_path), "--json", str(json_path),
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("카나리·허니팟 발동", html)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertTrue(data["canary"]["triggered"])


# ---------------------------------------------------------------------------
# 7) 대시보드 API · 허니팟 트랩
# ---------------------------------------------------------------------------
class CanaryApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        stack = contextlib.ExitStack()
        cls.server, cls.port = stack.enter_context(
            running_server(sample_dir=SAMPLES, default_source=SAMPLES / "normal.log")
        )
        cls.addClassCleanup(stack.close)

    def setUp(self) -> None:
        request_json(self.port, "POST", "/api/canary/reset")

    def test_state_reports_canary_block(self) -> None:
        status, _, data = request_json(self.port, "GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertIn("canary", data)
        self.assertFalse(data["canary"]["honeypot"]["enabled"])
        self.assertEqual(data["canary"]["count"], 0)

    def test_get_canary_empty(self) -> None:
        status, _, data = request_json(self.port, "GET", "/api/canary")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["tokens"], [])
        self.assertEqual(data["honeypot"]["events"], [])
        self.assertIn("/trap/admin", data["honeypot"]["paths"])

    def test_issue_canary_returns_decoy_content(self) -> None:
        status, _, data = request_json(
            self.port, "POST", "/api/canary", {"kind": KIND_JSON_KEY, "label": "테스트 키"}
        )
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        token = data["token"]
        self.assertTrue(token["id"].startswith(CANARY_ID_PREFIX))
        self.assertEqual(token["kind"], KIND_JSON_KEY)
        self.assertEqual(token["label"], "테스트 키")
        self.assertIn(MARKER_PREFIX, token["content"])
        json.loads(token["content"])          # 복사할 내용이 유효한 JSON
        self.assertEqual(data["count"], 1)
        self.assertEqual(len(data["tokens"]), 1)

    def test_invalid_kind_is_400(self) -> None:
        status, _, data = request_json(self.port, "POST", "/api/canary", {"kind": "wallet"})
        self.assertEqual(status, 400)
        self.assertIn("미끼 유형", data["error"])

    def test_reset_clears_tokens(self) -> None:
        request_json(self.port, "POST", "/api/canary", {"kind": KIND_ENV_SECRET})
        status, _, data = request_json(self.port, "POST", "/api/canary/reset")
        self.assertEqual(status, 200)
        self.assertEqual(data["count"], 0)
        self.assertEqual(data["tokens"], [])
        self.assertEqual(data["honeypot"]["events"], [])

    def test_registered_token_is_watched_by_log_analysis(self) -> None:
        _, _, issued = request_json(self.port, "POST", "/api/canary", {"kind": KIND_ENV_SECRET})
        marker = issued["token"]["marker"]
        status, _, data = request_json(
            self.port, "POST", "/api/analyze", {"text": log_line(marker), "source": "leak.log"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["verdict"], VERDICT_DANGER)
        self.assertEqual(data["score"], 100)
        self.assertTrue(data["canary"]["triggered"])
        labels = {alert["label"] for alert in data["alerts"]}
        self.assertIn("카나리 토큰 발동", labels)

    def test_registered_token_does_not_flag_normal_log(self) -> None:
        request_json(self.port, "POST", "/api/canary", {"kind": KIND_ENV_SECRET})
        status, _, data = request_json(
            self.port, "POST", "/api/analyze", {"sample": "normal.log"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["verdict"], VERDICT_SAFE)
        self.assertFalse(data["canary"]["triggered"])

    def test_page_shows_canary_tab_and_tokens(self) -> None:
        _, _, issued = request_json(
            self.port, "POST", "/api/canary", {"kind": KIND_HONEYPOT_PATH, "label": "미끼 경로"}
        )
        token_id = issued["token"]["id"]
        status, _, body = request(self.port, "GET", "/")
        page = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn('data-mode="canary"', page)
        self.assertIn("허니팟 · 카나리", page)
        self.assertIn("카나리 토큰 발급", page)
        self.assertIn(token_id, page)

    def test_token_label_is_escaped_in_page(self) -> None:
        request_json(
            self.port, "POST", "/api/canary",
            {"kind": KIND_ENV_SECRET, "label": "<script>alert(1)</script>"},
        )
        _, _, body = request(self.port, "GET", "/")
        page = body.decode("utf-8")
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)


class HoneypotTrapTest(unittest.TestCase):
    def test_trap_paths_are_served_and_recorded(self) -> None:
        with running_server(
            sample_dir=SAMPLES, default_source=SAMPLES / "normal.log", honeypot=True
        ) as (_, port):
            status, _, body = request(
                port, "GET", "/trap/admin", headers={"User-Agent": "python-requests/2.31.0"}
            )
            self.assertEqual(status, 403)
            self.assertIn("Forbidden", body.decode("utf-8"))

            status, response, body = request(port, "GET", "/trap/keys.json")
            self.assertEqual(status, 200)
            self.assertIn("application/json", response.getheader("Content-Type"))
            payload = json.loads(body.decode("utf-8"))
            self.assertIn(MARKER_PREFIX, payload["_hawkeye_canary"])

            status, _, body = request(port, "GET", "/trap/.env")
            self.assertEqual(status, 200)
            self.assertIn(MARKER_PREFIX, body.decode("utf-8"))

            status, _, _ = request(port, "POST", "/trap/backup.sql", raw=b"x=1")
            self.assertEqual(status, 200)

            _, _, data = request_json(port, "GET", "/api/canary")
            self.assertTrue(data["honeypot"]["enabled"])
            self.assertEqual(data["honeypot"]["count"], 4)
            paths = [event["path"] for event in data["honeypot"]["events"]]
            self.assertEqual(
                set(paths), {"/trap/admin", "/trap/keys.json", "/trap/.env", "/trap/backup.sql"}
            )
            latest = data["honeypot"]["events"][0]
            self.assertEqual(latest["method"], "POST")
            self.assertTrue(latest["at"])
            self.assertEqual(latest["ip"], "127.0.0.1")

            admin = [event for event in data["honeypot"]["events"] if event["path"] == "/trap/admin"][0]
            self.assertIn("python-requests", admin["ua"])

    def test_trap_is_off_by_default(self) -> None:
        with running_server(sample_dir=SAMPLES, default_source=SAMPLES / "normal.log") as (_, port):
            status, _, data = request_json(port, "GET", "/trap/admin")
            self.assertEqual(status, 404)
            self.assertFalse(data["ok"])
            _, _, canary = request_json(port, "GET", "/api/canary")
            self.assertEqual(canary["honeypot"]["events"], [])

    def test_trap_rejects_foreign_host_header(self) -> None:
        with running_server(sample_dir=SAMPLES, honeypot=True) as (_, port):
            status, _, data = request_json(
                port, "GET", "/trap/admin", headers={"Host": "evil.example"}
            )
            self.assertEqual(status, 403)
            self.assertIn("Host", data["error"])
            _, _, canary = request_json(port, "GET", "/api/canary")
            self.assertEqual(canary["honeypot"]["events"], [])

    def test_trap_events_are_capped(self) -> None:
        with running_server(sample_dir=SAMPLES, honeypot=True) as (_, port):
            for _ in range(55):
                request(port, "GET", "/trap/admin")
            _, _, data = request_json(port, "GET", "/api/canary")
            self.assertEqual(data["honeypot"]["count"], data["honeypot"]["limit"])
            self.assertEqual(len(data["honeypot"]["events"]), data["honeypot"]["limit"])

    def test_trap_records_hostile_user_agent_safely(self) -> None:
        with running_server(
            sample_dir=SAMPLES, default_source=SAMPLES / "normal.log", honeypot=True
        ) as (_, port):
            request(
                port, "GET", "/trap/admin",
                headers={"User-Agent": "<script>alert('xss')</script>"},
            )
            _, _, body = request(port, "GET", "/")
            page = body.decode("utf-8")
            self.assertNotIn("<script>alert('xss')</script>", page)
            self.assertIn("&lt;script&gt;", page)
            self.assertIn('\\u003cscript\\u003e', page)   # 부트 JSON 영역도 이스케이프

    def test_trap_page_has_no_external_resources(self) -> None:
        with running_server(sample_dir=SAMPLES, honeypot=True) as (_, port):
            request(port, "GET", "/trap/admin")
            status, response, body = request(port, "GET", "/")
            self.assertEqual(status, 200)
            csp = response.getheader("Content-Security-Policy") or ""
            self.assertIn("default-src 'none'", csp)
            page = body.decode("utf-8")
            self.assertNotIn('src="http', page)
            self.assertNotIn('href="http', page)

    def test_trap_paths_do_not_break_other_endpoints(self) -> None:
        with running_server(sample_dir=SAMPLES, honeypot=True) as (_, port):
            status, _, data = request_json(port, "GET", "/api/state")
            self.assertEqual(status, 200)
            self.assertTrue(data["ok"])
            status, _, data = request_json(port, "POST", "/api/analyze", {"sample": "normal.log"})
            self.assertEqual(status, 200)
            self.assertEqual(data["verdict"], VERDICT_SAFE)


# ---------------------------------------------------------------------------
# 8) 설계 제약
# ---------------------------------------------------------------------------
class Step5ConstraintTest(unittest.TestCase):
    FORBIDDEN = (
        "import socket", "import urllib", "import http.client", "import requests",
        "import ftplib", "import smtplib", "import telnetlib", "import paramiko",
        "import asyncio", "subprocess.", "os.system", "socket.socket", "os.popen",
    )

    def test_canary_module_has_no_network_or_shell_code(self) -> None:
        source = (PROJECT_ROOT / "hawkeye" / "canary.py").read_text(encoding="utf-8")
        for token in self.FORBIDDEN:
            self.assertNotIn(token, source, f"canary.py 에 금지된 토큰 '{token}'")

    def test_whole_package_has_no_network_or_shell_code(self) -> None:
        for path in (PROJECT_ROOT / "hawkeye").glob("*.py"):
            source = path.read_text(encoding="utf-8")
            for token in self.FORBIDDEN:
                self.assertNotIn(token, source, f"{path.name} 에 금지된 토큰 '{token}'")

    def test_version_is_1_5_0(self) -> None:
        # 6단계(차단 권고·알림)에서 버전이 1.5.0 으로 올라갔다.
        self.assertEqual(__version__, "1.5.0")

    def test_readme_documents_step5(self) -> None:
        readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("카나리", readme)
        self.assertIn("허니팟", readme)
        self.assertIn("--canary-generate", readme)
        self.assertIn("--honeypot", readme)

    def test_static_dashboard_snapshot_has_canary_tab(self) -> None:
        page = (PROJECT_ROOT / "dashboard.html").read_text(encoding="utf-8")
        self.assertIn('data-mode="canary"', page)
        self.assertIn("허니팟 · 카나리", page)

    def test_page_script_ids_exist(self) -> None:
        with running_server(sample_dir=SAMPLES, honeypot=True) as (_, port):
            _, _, body = request(port, "GET", "/")
        page = body.decode("utf-8")
        page_ids = set(re.findall(r'id="([^"]+)"', page))
        script_ids = set(re.findall(r"\$\('([A-Za-z0-9_-]+)'\)", page))
        script_ids |= set(re.findall(r"getElementById\('([A-Za-z0-9_-]+)'\)", page))
        self.assertIn("canary-generate", script_ids)
        self.assertEqual(sorted(script_ids - page_ids), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
