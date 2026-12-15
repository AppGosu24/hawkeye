"""HawkEye 대시보드 정적 스냅숏 생성기 (개발 참고용, 실행에는 필요 없음).

`--serve` 없이도 화면을 열어 볼 수 있도록, 서버가 렌더링한 대시보드 한 장을
`dashboard.html` 로 저장한다. 다섯 탭(로그·노출면·피싱·카나리·차단 권고) 모두 미리 계산된
결과를 부트 데이터에 넣어 두어, 서버 없이도 탭을 눌러 결과를 볼 수 있다.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hawkeye import web  # noqa: E402
from hawkeye.canary import CanaryRegistry  # noqa: E402

SAMPLES = BASE / "samples"


def main() -> None:
    # 5단계 화면도 보여 줄 수 있도록 샘플 레지스트리와 포착 예시를 함께 넣는다.
    canary = CanaryRegistry.load(SAMPLES / "canary_registry.sample.json")
    app = web.HawkEyeApp(
        sample_dir=SAMPLES,
        default_source=SAMPLES / "attack_spray.log",
        honeypot=True,
        canary=canary,
    )
    app.record_trap("/trap/admin", ua="python-requests/2.31.0", ip="203.0.113.77")
    app.record_trap("/trap/backup.sql", ua="curl/8.4.0", ip="203.0.113.77")
    app.record_trap("/.env.canary", ua="curl/8.4.0", ip="203.0.113.88")
    initial = app.initial_payload()
    # 6단계 화면 예시: 첫 번째 차단 권고를 승인해 감사 로그·스크립트까지 보여 준다.
    mitigations = app.mitigations_state()
    if mitigations.get("proposals"):
        app.decide_mitigation(
            {
                "id": mitigations["proposals"][0]["id"],
                "decision": "approve",
                "note": "운영팀 확인 후 승인 (예시)",
            }
        )
        mitigations = app.mitigations_state()
    preloaded = {
        "exposure": app.analyze_mode_sample("exposure", "exposure_open_ports.txt"),
        "phishing": app.analyze_mode_sample("phishing", "phishing_attack.eml"),
    }
    state = app.state()
    state["mitigations"] = mitigations
    page = web.render_dashboard(state, initial)

    boot = web._json_for_script(
        {"state": state, "initial": initial, "preloaded": preloaded}
    )
    page, count = re.subn(
        r'(<script type="application/json" id="boot">).*?(</script>)',
        lambda match: match.group(1) + boot + match.group(2),
        page,
        count=1,
        flags=re.S,
    )
    if count != 1:
        raise SystemExit("부트 데이터를 찾지 못했습니다.")

    target = BASE / "dashboard.html"
    target.write_text(page, encoding="utf-8")
    print(f"작성: {target} ({len(page.encode('utf-8')):,} bytes)")


if __name__ == "__main__":
    main()
