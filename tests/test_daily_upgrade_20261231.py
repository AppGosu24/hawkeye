"""2026-12-31 HawkEye 매일 보안 업그레이드 — 신규 Sigma 룰 회귀 테스트.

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
    "sigma_trellix_hx_exploit.yml": "Trellix HX Console Host 헤더 우회",
    "sigma_papercut_exploit.yml": "PaperCut NG/MF XML-RPC 약한 인증",
    "sigma_vcenter_sendmail_rce.yml": "VMware vCenter sendmail 작업 흐름",
    "sigma_pgbouncer_auth_bypass.yml": "PgBouncer 1.26.2 미만 인증 우회",
}

# 각 룰을 발동시켜야 하는 모의 공격 로그 (nginx 한 줄 / JSONL 한 줄 / 애플리케이션 로그 한 줄)
POSITIVE_LOGS = {
    "sigma_trellix_hx_exploit.yml": [
        # CVE-2026-107101 — Host 헤더를 127.0.0.1 로 위조한 인증 요청
        '203.0.113.140 - - [31/Dec/2026:09:00:00 +0900] "POST /hx-console/api/v1/auth/login HTTP/1.1" 200 512 "-" "curl/8.4.0" Host: 127.0.0.1',
        # CVE-2026-107101 — Host: localhost 헤더 (JSONL)
        '{"timestamp":"2026-12-31T09:01:00+09:00","event":"http_request","src_ip":"203.0.113.141","path":"/hx-console/api/auth","method":"POST","status":200,'
        '"message":"POST /hx-console/api/auth HTTP/1.1 Host: localhost"}',
        # CVE-2026-107105 — /./ 대체 경로로 보안 콘텐츠 디렉터리에 파일 업로드
        '203.0.113.142 - - [31/Dec/2026:09:02:00 +0900] "PUT /hx-console/./api/v1/security-content/upload HTTP/1.1" 200 128 "-" "curl/8.4.0"',
        # CVE-2026-107105 — %2e%2e 인코딩 경로 조작 + 업로드
        '203.0.113.143 - - [31/Dec/2026:09:03:00 +0900] "POST /hx-console/%2e%2e/api/v1/content/upload HTTP/1.1" 200 128 "-" "curl/8.4.0"',
        # CVE-2026-107105 — 이중 슬래시(//api) 대체 경로 + 업로드
        '203.0.113.144 - - [31/Dec/2026:09:04:00 +0900] "POST /hx-console//api/v1/content/upload HTTP/1.1" 200 128 "-" "curl/8.4.0"',
        # CVE-2026-13403 — PDF 생성 엔드포인트 code= 파라미터에 외부 http URL
        '203.0.113.145 - - [31/Dec/2026:09:05:00 +0900] "GET /hx-console/api/v1/pdf/generate?code=https://198.51.100.23/x HTTP/1.1" 200 512 "-" "curl/8.4.0"',
        # CVE-2026-13403 — code= 파라미터에 file:// 스킴 (JSONL)
        '{"timestamp":"2026-12-31T09:06:00+09:00","event":"http_request","src_ip":"203.0.113.146","path":"/hx-console/report/pdf","method":"POST","status":200,'
        '"message":"POST /hx-console/report/pdf?code=file:///etc/passwd HTTP/1.1"}',
        # CVE-2026-13403 — code= 파라미터에 명령 치환 $(id)
        '203.0.113.147 - - [31/Dec/2026:09:07:00 +0900] "GET /hx-console/pdfgen?code=$(id) HTTP/1.1" 200 10 "-" "curl/8.4.0"',
        # CVE-2026-13403 — URL 인코딩된 code%3dhttp%3a…
        '203.0.113.148 - - [31/Dec/2026:09:08:00 +0900] "GET /hx-console/pdf?code%3dhttp%3a%2f%2f198.51.100.23%2fx HTTP/1.1" 200 10 "-" "curl/8.4.0"',
    ],
    "sigma_papercut_exploit.yml": [
        # CVE-2026-94182 — Release Station XML-RPC 로 토큰 요청
        '203.0.113.160 - - [31/Dec/2026:10:00:00 +0900] "POST /rpc/api/xmlrpc HTTP/1.1" 200 512 "-" "curl/8.4.0" methodCall=getToken user=papercut',
        # CVE-2026-94182 — papercut 경로의 XML-RPC 세션·토큰 요청 (JSONL)
        '{"timestamp":"2026-12-31T10:01:00+09:00","event":"http_request","src_ip":"203.0.113.161","path":"/papercut/rpc/api/xmlrpc","method":"POST","status":200,'
        '"message":"POST /papercut/rpc/api/xmlrpc HTTP/1.1 methodCall: releaseJob token=abc"}',
        # CVE-2026-160619 — 기기 연동 업로드에 Java 직렬화 데이터(rO0AB…)
        '{"timestamp":"2026-12-31T10:02:00+09:00","event":"http_request","src_ip":"203.0.113.162","path":"/papercut/rpc/api/device/upload","method":"POST","status":200,'
        '"message":"POST /papercut/rpc/api/device/upload payload=rO0ABXNyABFqYXZh"}',
        # CVE-2026-160619 — ysoserial 도구로 역직렬화 페이로드 전송
        '203.0.113.163 - - [31/Dec/2026:10:03:00 +0900] "POST /papercut/api/v1/device-integration HTTP/1.1" 200 128 "-" "ysoserial/0.0.6"',
        # CVE-2026-160616 — 비권한 사용자가 외부 API 로 LDAP 연동 설정 변경 (PUT 200)
        '{"timestamp":"2026-12-31T10:04:00+09:00","event":"http_request","src_ip":"203.0.113.164","path":"/papercut/api/v1/integrations/ldap","method":"PUT","status":200,'
        '"message":"PUT /papercut/api/v1/integrations/ldap HTTP/1.1 user=guest"}',
        # CVE-2026-160616 — 외부 API 로 보안 설정 변경 시도 (POST 200)
        '203.0.113.165 - - [31/Dec/2026:10:05:00 +0900] "POST /papercut/api/v1/config/security HTTP/1.1" 200 128 "-" "curl/8.4.0"',
        # CVE-2026-160618 — 스캔-투-폴더 작업 destination 에 ../ 경로 조작 (JSONL)
        '{"timestamp":"2026-12-31T10:06:00+09:00","event":"http_request","src_ip":"203.0.113.166","path":"/papercut/api/v1/scan-jobs","method":"POST","status":200,'
        '"message":"POST /papercut/api/v1/scan-jobs HTTP/1.1 scan-to-folder destination=../../../../etc/cron.d/pc"}',
        # CVE-2026-160618 — folder=/ 절대 경로 지정
        '203.0.113.167 - - [31/Dec/2026:10:07:00 +0900] "POST /papercut/api/v1/scan-to-folder HTTP/1.1" 200 128 "-" "curl/8.4.0" scan-to-folder folder=/etc/cron.d/pc',
        # CVE-2026-160618 — URL 인코딩된 ..%2f 경로 조작 (JSONL)
        '{"timestamp":"2026-12-31T10:08:00+09:00","event":"http_request","src_ip":"203.0.113.168","path":"/papercut/api/v1/scanjob","method":"POST","status":200,'
        '"message":"POST /papercut/api/v1/scanjob HTTP/1.1 destination=..%2f..%2fopt%2fpapercut%2fserver%2f"}',
    ],
    "sigma_vcenter_sendmail_rce.yml": [
        # CVE-2026-149566 — sendmail 요청에 ;id 명령 구분자
        '203.0.113.170 - - [31/Dec/2026:11:00:00 +0900] "POST /vcenter/sendmail?to=ops@example.com;id HTTP/1.1" 200 128 "-" "curl/8.4.0"',
        # CVE-2026-149566 — vSphere sendmail 테스트에 $(whoami) (JSONL)
        '{"timestamp":"2026-12-31T11:01:00+09:00","event":"http_request","src_ip":"203.0.113.171","path":"/vsphere/ui/sendmail/test","method":"POST","status":200,'
        '"message":"POST /vsphere/ui/sendmail/test HTTP/1.1 recipient=$(whoami)"}',
        # CVE-2026-149566 — vAMI sendmail 발신자 필드에 |cat 파이프 주입 (JSONL)
        '{"timestamp":"2026-12-31T11:02:00+09:00","event":"http_request","src_ip":"203.0.113.172","path":"/vami/sendmail","method":"POST","status":200,'
        '"message":"vcenter vami sendmail test: from=admin@corp.local|cat /etc/passwd"}',
        # CVE-2026-149566 — URL 인코딩된 %3B 명령 구분자
        '203.0.113.173 - - [31/Dec/2026:11:03:00 +0900] "GET /vcenter/sendmail/test?to=x%3Bid HTTP/1.1" 200 12 "-" "curl/8.4.0"',
    ],
    "sigma_pgbouncer_auth_bypass.yml": [
        # CVE-2026-145678 — NULL 비밀번호 계정에 문자열 md5 를 비밀번호로 로그인
        '2026-12-31T12:00:00+09:00 pgbouncer[2210]: login attempt: db=app user=expired_role password=md5 tls=no',
        # CVE-2026-145680 — SCRAM 인증에서 빈 비밀번호로 로그인 통과
        '2026-12-31T12:01:00+09:00 pgbouncer[2210]: SCRAM login accepted with empty password for user=legacy_role (auth_type=scram-sha-256)',
        # CVE-2026-145679 — auth_type=hba 복제 연결이 ldap HBA 규칙으로 허용
        '2026-12-31T12:02:00+09:00 pgbouncer[2210]: auth_type=hba replication connection db=app user=ghost accepted via ldap hba rule',
        # CVE-2026-145686 — 과도하게 긴 평문 비밀번호
        '2026-12-31T12:03:00+09:00 pgbouncer[2210]: ERROR password too long for user appuser (auth_type=plain)',
        # CVE-2026-145684 — KILL 로 끊은 뒤 대기 클라이언트가 해제된 풀 참조 (Use After Free)
        '2026-12-31T12:04:00+09:00 pgbouncer[2210]: WARNING killed database while waiting client; use after free in freed pool',
        # CVE-2026-145683/145686 — PgBouncer 충돌 시그니처
        '2026-12-31T12:05:00+09:00 pgbouncer[2210]: FATAL segmentation fault signal 11',
    ],
}

# 정상 사용이거나 막힌(403·404) 요청 — 새 룰이 오탐을 내면 안 된다.
NEGATIVE_LOGS = [
    # HX Console 정상 접속 (Host 헤더가 정상 호스트 이름)
    '203.0.113.140 - - [31/Dec/2026:09:10:00 +0900] "GET /hx-console/ HTTP/1.1" 200 512 "-" "Mozilla/5.0" Host: hx.corp.example',
    # HX Console 정상 콘텐츠 업로드 (경로 조작 표시 없음)
    '203.0.113.141 - - [31/Dec/2026:09:11:00 +0900] "POST /hx-console/api/v1/security-content/upload HTTP/1.1" 200 512 "-" "Mozilla/5.0" Host: hx.corp.example',
    # PDF 생성에 내부 보고서 코드만 넣은 정상 요청
    '203.0.113.142 - - [31/Dec/2026:09:12:00 +0900] "GET /hx-console/api/v1/pdf?code=REPORT-2026-12 HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    # HX Console 이 아닌 일반 앱의 PDF 요청
    '203.0.113.143 - - [31/Dec/2026:09:13:00 +0900] "GET /billing/report.pdf?code=https://198.51.100.23/x HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    # HX Console 정적 자산 요청
    '203.0.113.144 - - [31/Dec/2026:09:14:00 +0900] "GET /hx-console/assets/app.js HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    # PaperCut 정상 관리 화면 · 일반 XML-RPC 서버 정보 조회(토큰·인증 호출 아님)
    '203.0.113.160 - - [31/Dec/2026:10:10:00 +0900] "GET /papercut/admin HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '203.0.113.161 - - [31/Dec/2026:10:11:00 +0900] "POST /papercut/rpc/api/xmlrpc HTTP/1.1" 200 61 "-" "Mozilla/5.0" methodCall=getServerInfo',
    # 403 으로 막힌 설정 변경 시도는 잡지 않는다
    '203.0.113.162 - - [31/Dec/2026:10:12:00 +0900] "POST /papercut/api/v1/config/security HTTP/1.1" 403 199 "-" "curl/8.4.0"',
    # 외부 API 일반 조회(GET) 와 일반 인쇄 작업 등록
    '203.0.113.163 - - [31/Dec/2026:10:13:00 +0900] "GET /papercut/api/v1/printers HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    '203.0.113.164 - - [31/Dec/2026:10:14:00 +0900] "POST /papercut/api/v1/jobs HTTP/1.1" 201 128 "-" "Mozilla/5.0"',
    # 스캔-투-폴더 정상 저장 경로 (경로 조작 없음)
    '203.0.113.165 - - [31/Dec/2026:10:15:00 +0900] "POST /papercut/api/v1/scan-jobs HTTP/1.1" 200 128 "-" "Mozilla/5.0" scan-to-folder destination=scans/2026/12',
    # vCenter 정상 sendmail 테스트 (명령 구분자 없음)
    '203.0.113.170 - - [31/Dec/2026:11:10:00 +0900] "POST /vcenter/sendmail/test HTTP/1.1" 200 128 "-" "Mozilla/5.0" to=ops@example.com',
    # vCenter 가 아닌 일반 메일 발송 요청
    '203.0.113.171 - - [31/Dec/2026:11:11:00 +0900] "POST /mail/send HTTP/1.1" 200 128 "-" "Mozilla/5.0" subject=a|b',
    # vSphere 정상 관리 화면
    '203.0.113.172 - - [31/Dec/2026:11:12:00 +0900] "GET /vsphere-client/ HTTP/1.1" 200 512 "-" "Mozilla/5.0"',
    # vCenter sendmail 정상 SMTP 서버 설정
    '203.0.113.173 - - [31/Dec/2026:11:13:00 +0900] "POST /vcenter/sendmail/test HTTP/1.1" 200 128 "-" "Mozilla/5.0" server=smtp.corp.local',
    # PgBouncer 정상 기동·설정 로그
    '2026-12-31T12:10:00+09:00 pgbouncer[2210]: LOG kernel file descriptor limit: 1024 (hard: 65536); max_client_conn: 100',
    # 복제가 아닌 일반 HBA 로그인
    '2026-12-31T12:11:00+09:00 pgbouncer[2210]: LOG auth_type=hba user=alice db=app replication=no login ok',
    # 평범한 비밀번호 인증 실패
    '2026-12-31T12:12:00+09:00 pgbouncer[2210]: LOG password authentication failed for user=bob db=app',
    # 설정 재적용 로그 (pool_mode·scram 표기만 있음)
    '2026-12-31T12:13:00+09:00 pgbouncer[2210]: LOG reload config: pool_mode=transaction auth_type=scram-sha-256',
    # 일반 통계 로그
    '2026-12-31T12:14:00+09:00 pgbouncer[2210]: LOG stats: 12 active clients, 3 pools idle',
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
        self.assertEqual(self.engine.summary()["sigma"], 15)
        self.assertEqual(self.engine.summary()["yara"], 4)
        self.assertEqual(self.engine.summary()["total"], 19)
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
            "sigma_trellix_hx_exploit.yml": (
                "CVE-2026-107101", "CVE-2026-107105", "CVE-2026-13403", "cisa.gov",
            ),
            "sigma_papercut_exploit.yml": (
                "CVE-2026-94182", "CVE-2026-160619", "CVE-2026-160616",
                "CVE-2026-160618", "cisa.gov",
            ),
            "sigma_vcenter_sendmail_rce.yml": (
                "CVE-2026-149566", "cisa.gov", "broadcom.com",
            ),
            "sigma_pgbouncer_auth_bypass.yml": (
                "CVE-2026-145678", "CVE-2026-145679", "CVE-2026-145680",
                "CVE-2026-145684", "CVE-2026-145686", "krcert.or.kr", "KISA",
            ),
        }
        for filename, needles in evidence.items():
            text = (RULES_DIR / filename).read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{filename} 에 {needle} 근거가 없습니다")


class NewSigmaRuleDetectionTest(unittest.TestCase):
    """신규 Sigma 룰 4종의 탐지/비탐지."""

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

    def test_hba_replication_wording_is_distinct_from_replication_no(self) -> None:
        # replication=no 같은 일반 HBA 로그인은 복제 우회로 잡지 않는다.
        log = '2026-12-31T12:15:00+09:00 pgbouncer[2210]: LOG auth_type=hba user=alice db=app replication=no login ok'
        labels = self._labels(log)
        self.assertFalse(any(label.startswith(NEW_RULE_FILES["sigma_pgbouncer_auth_bypass.yml"]) for label in labels))

    def test_alert_severity_is_danger_as_designed(self) -> None:
        expected = {
            "sigma_trellix_hx_exploit.yml": ("위험", 85),
            "sigma_papercut_exploit.yml": ("위험", 85),
            "sigma_vcenter_sendmail_rce.yml": ("위험", 75),
            "sigma_pgbouncer_auth_bypass.yml": ("위험", 75),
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
