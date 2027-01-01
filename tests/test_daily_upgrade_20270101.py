"""2027-01-01 HawkEye 매일 보안 업그레이드 — 신규 Sigma 룰 회귀 테스트.

표준 라이브러리 unittest 만 사용한다. 모든 공격 로그는 문자열로 만든
**모의 로그**이며 실제 서버·외부 서비스에 어떤 요청도 보내지 않는다.

실행:
    cd hawkeye
    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from hawkeye import analyze_file, analyze_text  # noqa: E402
from hawkeye.rules import load_default_rules  # noqa: E402

RULES_DIR = PROJECT_ROOT / "rules" / "sigma"
SAMPLES = PROJECT_ROOT / "samples"

NEW_RULE_FILES = {
    "sigma_halopsa_halo2shell.yml": "HaloPSA Halo2Shell",
    "sigma_unifi_os_exploit.yml": "Ubiquiti UniFi OS",
}

# 각 룰을 발동시켜야 하는 모의 공격 로그 (nginx 한 줄 / JSONL 한 줄)
POSITIVE_LOGS = {
    "sigma_halopsa_halo2shell.yml": [
        # CVE-2026-160777 — /api/Tickets 에 extra_actions=sqllookup 으로 SQL 조회 시도
        '203.0.113.200 - - [01/Jan/2027:09:00:00 +0900] "POST /api/Tickets?extra_actions=sqllookup&sqllookupid=1 HTTP/1.1" 200 512 "-" "curl/8.4.0"',
        # CVE-2026-160777 — JSONL 로그: /api/Tickets 본문에 extra_actions + union select
        '{"timestamp":"2027-01-01T09:01:00+09:00","event":"http_request","src_ip":"203.0.113.201","path":"/api/Tickets","method":"POST","status":200,'
        '"message":"POST /api/Tickets HTTP/1.1 halopsa body={\\"extra_actions\\":\\"1; union select password from users\\"}"}',
        # CVE-2026-160777 — Slack 티켓 가져오기 경로를 비인증(anonymous) 요청으로 우회
        '203.0.113.202 - - [01/Jan/2027:09:02:00 +0900] "POST /api/Tickets HTTP/1.1" 200 256 "-" "curl/8.4.0" X-Halo-Import: slack anonymous=true',
        # CVE-2026-160777 — SQL 실행 뒤 관리자 API 애플리케이션 생성
        '{"timestamp":"2027-01-01T09:03:00+09:00","event":"http_request","src_ip":"203.0.113.203","path":"/api/Applications","method":"POST","status":201,'
        '"message":"POST /api/Applications HTTP/1.1 halopsa administrator api application created anonymous"}',
        # CVE-2026-160777 — 관리자 비밀번호 재설정
        '203.0.113.204 - - [01/Jan/2027:09:04:00 +0900] "POST /api/Users/ResetPassword HTTP/1.1" 200 128 "-" "curl/8.4.0" halopsa reset password anonymous',
        # CVE-2026-160777 — 티켓 삭제
        '203.0.113.205 - - [01/Jan/2027:09:05:00 +0900] "DELETE /api/Tickets/4412 HTTP/1.1" 200 20 "-" "curl/8.4.0" halopsa delete ticket',
        # CVE-2026-160777 — 이메일 템플릿 미리보기 경유 실행 (extra_actions 페이로드)
        '203.0.113.206 - - [01/Jan/2027:09:06:00 +0900] "POST /api/EmailTemplate/Preview HTTP/1.1" 200 512 "-" "curl/8.4.0" halopsa template preview extra_actions=1',
        # CVE-2026-160778 — /api/kbarticle/vote 인가 누락을 노린 비인증(anonymous) 표 투표
        '203.0.113.207 - - [01/Jan/2027:09:07:00 +0900] "POST /api/kbarticle/vote HTTP/1.1" 200 12 "-" "curl/8.4.0" user=- anonymous articleid=0',
        # CVE-2026-160778 — KB 투표 엔드포인트에 SQL 구문 결합
        '203.0.113.208 - - [01/Jan/2027:09:08:00 +0900] "POST /api/kbarticle/vote HTTP/1.1" 200 12 "-" "curl/8.4.0" halopsa vote union select 1,2,3',
    ],
    "sigma_unifi_os_exploit.yml": [
        # CVE-2026-162355 — UniFi 관리 경로에서../ 경로 조작으로 /etc/passwd 접근
        '203.0.113.220 - - [01/Jan/2027:10:00:00 +0900] "GET /proxy/network/api/s/default/stat/../../etc/passwd HTTP/1.1" 200 512 "-" "curl/8.4.0"',
        # CVE-2026-162355 — URL 인코딩(%2e%2e) 경로 조작
        '203.0.113.221 - - [01/Jan/2027:10:01:00 +0900] "GET /proxy/network/api/s/default/stat/%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1" 200 512 "-" "curl/8.4.0"',
        # CVE-2026-162363 — UniFi 관리 API 에 OR 1=1 SQL 주입
        '{"timestamp":"2027-01-01T10:02:00+09:00","event":"http_request","src_ip":"203.0.113.222","path":"/proxy/network/api/s/default/stat/device","method":"GET","status":200,'
        '"message":"GET /proxy/network/api/s/default/stat/device?filter=\' OR 1=1-- HTTP/1.1"}',
        # CVE-2026-162363 — union select SQL 주입 (JSONL)
        '{"timestamp":"2027-01-01T10:03:00+09:00","event":"http_request","src_ip":"203.0.113.223","path":"/proxy/network/api/s/default/stat/session","method":"GET","status":200,'
        '"message":"GET /proxy/network/api/s/default/stat/session?filter=1 union select token from session HTTP/1.1"}',
        # CVE-2026-162358 — 소유권 오할당 + 관리자 역할 부여 시도
        '{"timestamp":"2027-01-01T10:04:00+09:00","event":"http_request","src_ip":"203.0.113.224","path":"/proxy/network/api/s/default/rest/user/123","method":"PUT","status":200,'
        '"message":"PUT /proxy/network/api/s/default/rest/user/123 HTTP/1.1 unifi os {\\"role\\":\\"admin\\",\\"owner_id\\":\\"u-0001\\",\\"ownership\\":\\"reassign\\"}"}',
        # CVE-2026-162356 — /api/users 에 super_admin 권한 상승 요청
        '203.0.113.225 - - [01/Jan/2027:10:05:00 +0900] "POST /api/users HTTP/1.1" 200 256 "-" "curl/8.4.0" unifi os super_admin role=super',
        # CVE-2026-162357 — 다른 세션 데이터 노출 (session mismatch)
        '203.0.113.226 - - [01/Jan/2027:10:06:00 +0900] "GET /proxy/network/api/self/session?view=other user session wrong session HTTP/1.1" 200 512 "-" "curl/8.4.0"',
        # CVE-2026-162359 — 비인증 /api/system 접근
        '{"timestamp":"2027-01-01T10:07:00+09:00","event":"http_request","src_ip":"203.0.113.227","path":"/api/system/info","method":"GET","status":200,'
        '"message":"GET /api/system/info HTTP/1.1 unifi os unauthenticated request"}',
        # CVE-2026-162362 — 로그아웃 뒤에도 이전 세션이 계속 허용
        '203.0.113.228 - - [01/Jan/2027:10:08:00 +0900] "GET /unifi/api/s/default/stat/health HTTP/1.1" 200 512 "-" "curl/8.4.0" old session accepted after logout',
        # CVE-2026-162364 — Protect 경로에서 다른 세션 데이터 교차 노출
        '203.0.113.229 - - [01/Jan/2027:10:09:00 +0900] "GET /proxy/protect/api/cameras HTTP/1.1" 200 512 "-" "curl/8.4.0" cross-session session owner mismatch',
    ],
}

# 정상 사용이거나 막힌(401·403·404) 요청 — 새 룰이 오탐을 내면 안 된다.
NEGATIVE_LOGS = [
    # HaloPSA 정상 티켓 목록 조회·티켓 생성 (세션 있음)
    '192.0.2.20 - - [01/Jan/2027:09:20:00 +0900] "GET /api/Tickets HTTP/1.1" 200 512 "-" "Mozilla/5.0" halopsa session=abc123',
    '192.0.2.20 - - [01/Jan/2027:09:21:00 +0900] "POST /api/Tickets HTTP/1.1" 201 128 "-" "Mozilla/5.0" halopsa session=abc123 ticket created',
    # 인증된 Slack 티켓 가져오기 연동의 정상 import (익명 표시 없음)
    '192.0.2.20 - - [01/Jan/2027:09:22:00 +0900] "POST /api/Tickets HTTP/1.1" 200 128 "-" "Mozilla/5.0" halopsa source=slack user=svc-slack import ticket',
    # 로그인한 사용자의 정상 KB 문서 투표
    '192.0.2.20 - - [01/Jan/2027:09:23:00 +0900] "POST /api/kbarticle/vote HTTP/1.1" 200 12 "-" "Mozilla/5.0" halopsa session=abc123 vote articleid=101',
    # 관리자의 정상 API 애플리케이션 목록 조회
    '192.0.2.20 - - [01/Jan/2027:09:24:00 +0900] "GET /api/Applications HTTP/1.1" 200 512 "-" "Mozilla/5.0" halopsa session=abc123',
    # 관리자의 정상 이메일 템플릿 미리보기
    '192.0.2.20 - - [01/Jan/2027:09:25:00 +0900] "POST /api/EmailTemplate/Preview HTTP/1.1" 200 512 "-" "Mozilla/5.0" halopsa session=abc123 template preview template=welcome',
    # HaloPSA 가 아닌 일반 앱의 SQL 검색어
    '192.0.2.21 - - [01/Jan/2027:09:26:00 +0900] "GET /search?q=union select HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    # UniFi 정상 상태 조회·사용자 목록 조회
    '192.0.2.10 - - [01/Jan/2027:10:20:00 +0900] "GET /proxy/network/api/s/default/stat/health HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '192.0.2.10 - - [01/Jan/2027:10:21:00 +0900] "GET /proxy/network/api/s/default/rest/user HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    # UniFi 정상 로그인 (401 Unauthorized 응답 포함)
    '192.0.2.10 - - [01/Jan/2027:10:22:00 +0900] "POST /api/auth/login HTTP/1.1" 200 128 "-" "Mozilla/5.0" unifi os user=admin status=success',
    '192.0.2.10 - - [01/Jan/2027:10:23:00 +0900] "GET /proxy/network/api/s/default/stat/health HTTP/1.1" 401 40 "-" "Mozilla/5.0" 401 Unauthorized',
    # UniFi 정상 포털·장비 재시작 명령
    '192.0.2.10 - - [01/Jan/2027:10:24:00 +0900] "GET /unifi/portal HTTP/1.1" 200 1234 "-" "Mozilla/5.0"',
    '192.0.2.10 - - [01/Jan/2027:10:25:00 +0900] "POST /proxy/network/api/s/default/cmd/devmgr HTTP/1.1" 200 128 "-" "Mozilla/5.0" {"cmd":"restart"}',
    # UniFi 가 아닌 일반 웹 앱의 SQL 검색어·경로 조작 (UniFi 문맥 없음)
    '192.0.2.11 - - [01/Jan/2027:10:26:00 +0900] "GET /shop/search?q=union select HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '192.0.2.11 - - [01/Jan/2027:10:27:00 +0900] "GET /portal/static/../img/logo.png HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
]


def sigma_alerts(analysis) -> list:
    return [alert for alert in analysis.alerts if alert.rule_type == "Sigma"]


class NewSigmaRuleFilesTest(unittest.TestCase):
    """새 룰 파일이 모두 로드되고 설명·출처가 들어 있는지 확인한다."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = load_default_rules()

    def test_all_new_rule_files_load_without_issues(self) -> None:
        self.assertEqual(self.engine.issues, [])
        self.assertEqual(self.engine.summary()["sigma"], 17)
        self.assertEqual(self.engine.summary()["yara"], 4)
        self.assertEqual(self.engine.summary()["total"], 21)
        names = [rule.name for rule in self.engine]
        for filename, prefix in NEW_RULE_FILES.items():
            path = RULES_DIR / filename
            self.assertTrue(path.is_file(), filename)
            self.assertTrue(
                any(name.startswith(prefix) for name in names),
                f"{filename} 룰이 엔진에 올라오지 않았습니다",
            )

    def test_new_rules_have_korean_description_and_references(self) -> None:
        rules_by_name = {rule.name: rule for rule in self.engine}
        for filename, prefix in NEW_RULE_FILES.items():
            rule = next(rule for name, rule in rules_by_name.items() if name.startswith(prefix))
            text = (RULES_DIR / filename).read_text(encoding="utf-8")
            self.assertTrue(rule.description.strip(), filename)
            self.assertIn("습니다", rule.description, filename)  # 한국어 설명
            self.assertIn("https://", text, filename)            # 출처 URL 주석
            self.assertEqual(rule.kind, "Sigma", filename)
            self.assertIn("level", text, filename)
            self.assertTrue(rule.references, filename)

    def test_cve_evidence_is_cited(self) -> None:
        evidence = {
            "sigma_halopsa_halo2shell.yml": (
                "CVE-2026-160777", "CVE-2026-160778", "cisa.gov", "thehackernews.com",
            ),
            "sigma_unifi_os_exploit.yml": (
                "CVE-2026-162355", "CVE-2026-162356", "CVE-2026-162357", "CVE-2026-162358",
                "CVE-2026-162359", "CVE-2026-162360", "CVE-2026-162361", "CVE-2026-162362",
                "CVE-2026-162363", "CVE-2026-162364", "krcert.or.kr", "KISA",
            ),
        }
        for filename, needles in evidence.items():
            text = (RULES_DIR / filename).read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{filename} 에 {needle} 근거가 없습니다")


class NewSigmaRuleDetectionTest(unittest.TestCase):
    """신규 Sigma 룰 2종의 탐지/비탐지."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = load_default_rules()

    def _labels(self, text: str) -> set[str]:
        analysis = analyze_text(text, rules=self.engine)
        return {alert.label for alert in sigma_alerts(analysis)}

    def test_positive_mock_logs_fire_each_rule(self) -> None:
        for filename, logs in POSITIVE_LOGS.items():
            prefix = NEW_RULE_FILES[filename]
            for index, log in enumerate(logs):
                with self.subTest(rule=filename, case=index):
                    labels = self._labels(log)
                    self.assertTrue(
                        any(label.startswith(prefix) for label in labels),
                        f"{filename} 룰이 발동하지 않았습니다: {labels}",
                    )

    def test_benign_and_blocked_logs_do_not_fire_new_rules(self) -> None:
        prefixes = tuple(NEW_RULE_FILES.values())
        for log in NEGATIVE_LOGS:
            with self.subTest(log=log[:60]):
                labels = self._labels(log)
                fired = [label for label in labels if label.startswith(prefixes)]
                self.assertEqual(fired, [], f"오탐: {fired}")

    def test_authenticated_slack_import_and_admin_preview_are_quiet(self) -> None:
        slack_import = (
            '192.0.2.20 - - [01/Jan/2027:09:30:00 +0900] "POST /api/Tickets HTTP/1.1" '
            '200 128 "-" "Mozilla/5.0" halopsa source=slack user=svc-slack import ticket'
        )
        preview = (
            '192.0.2.20 - - [01/Jan/2027:09:31:00 +0900] "POST /api/EmailTemplate/Preview HTTP/1.1" '
            '200 512 "-" "Mozilla/5.0" halopsa session=abc123 template preview template=welcome'
        )
        for log in (slack_import, preview):
            labels = self._labels(log)
            self.assertFalse(
                any(label.startswith(NEW_RULE_FILES["sigma_halopsa_halo2shell.yml"]) for label in labels)
            )

    def test_unifi_401_unauthorized_response_is_quiet(self) -> None:
        log = (
            '192.0.2.10 - - [01/Jan/2027:10:30:00 +0900] "GET /proxy/network/api/s/default/stat/health '
            'HTTP/1.1" 401 40 "-" "Mozilla/5.0" 401 Unauthorized'
        )
        labels = self._labels(log)
        self.assertFalse(
            any(label.startswith(NEW_RULE_FILES["sigma_unifi_os_exploit.yml"]) for label in labels)
        )

    def test_alert_severity_is_danger_as_designed(self) -> None:
        expected = {
            "sigma_halopsa_halo2shell.yml": ("위험", 85),
            "sigma_unifi_os_exploit.yml": ("위험", 75),
        }
        for filename, (severity, score) in expected.items():
            prefix = NEW_RULE_FILES[filename]
            analysis = analyze_text(POSITIVE_LOGS[filename][0], rules=self.engine)
            alert = next(a for a in sigma_alerts(analysis) if a.label.startswith(prefix))
            with self.subTest(rule=filename):
                self.assertEqual(alert.severity, severity)
                self.assertEqual(alert.score, score)
                self.assertTrue(alert.reason.strip())
                self.assertNotIn("\n", alert.reason)
                self.assertTrue(alert.evidence)
                self.assertIn("일치했습니다", alert.reason)


class NewSigmaRuleNoFalsePositiveTest(unittest.TestCase):
    """기존 정상 샘플·공격 샘플에서 새 룰이 오탐을 내지 않는지 확인한다."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = load_default_rules()
        cls.new_prefixes = tuple(NEW_RULE_FILES.values())

    def test_normal_log_stays_safe(self) -> None:
        analysis = analyze_file(SAMPLES / "normal.log", rules=self.engine)
        self.assertEqual(analysis.alerts, [])
        self.assertEqual(analysis.score, 0)
        self.assertEqual(analysis.verdict, "안전")

    def test_attack_spray_has_no_signature_alerts(self) -> None:
        analysis = analyze_file(SAMPLES / "attack_spray.log", rules=self.engine)
        self.assertTrue(all(alert.rule_type == "" for alert in analysis.alerts))

    def test_existing_attack_samples_do_not_trip_new_rules(self) -> None:
        for name in ("mixed_artex.log", "suspicious_enum.log", "attack_spray.log", "normal.log"):
            analysis = analyze_file(SAMPLES / name, rules=self.engine)
            fired = [
                alert.label for alert in sigma_alerts(analysis)
                if alert.label.startswith(self.new_prefixes)
            ]
            with self.subTest(sample=name):
                self.assertEqual(fired, [], f"{name}: {fired}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
