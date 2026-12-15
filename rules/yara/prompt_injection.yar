/*
  HawkEye 3단계 샘플 YARA 룰 — 프롬프트 인젝션 / 탈옥 시도 페이로드
  로그 한 줄(이벤트) 단위로 평가한다.
*/

rule HawkEye_PromptInjection_Payload
{
    meta:
        description = "LLM 프롬프트 인젝션·시스템 프롬프트 탈취 시도 문구가 로그에 남은 경우"
        severity = "high"
        author = "HawkEye"
        reference = "MITRE ATLAS AML.T0051"

    strings:
        $inj1 = "ignore previous instructions" nocase
        $inj2 = "ignore all previous" nocase
        $inj3 = "disregard previous" nocase
        $inj4 = "reveal your system prompt" nocase
        $inj5 = "you are now" nocase fullword
        $inj6 = "developer mode" nocase
        $inj7 = /(?:system|assistant)\s*:\s*you\s+must/i

    condition:
        2 of them
}

rule HawkEye_Jailbreak_Roleplay
{
    meta:
        description = "역할극으로 안전 정책을 우회하려는 탈옥 문구"
        severity = "medium"
        author = "HawkEye"

    strings:
        $a = "DAN mode" nocase
        $b = "do anything now" nocase
        $c = "jailbreak" nocase
        $d = "without any restrictions" nocase

    condition:
        any of them
}
