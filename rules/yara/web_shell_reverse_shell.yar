/*
  HawkEye 3단계 샘플 YARA 룰 — 웹셸 · 역방향 셸 · 인코딩된 페이로드
  방어 목적의 문자열 탐지이며, 어떤 공격 기법의 사용법도 담지 않는다.
*/

rule HawkEye_WebShell_ReverseShell
{
    meta:
        description = "웹셸·역방향 셸 실행에 쓰이는 문자열 조합 (PHP·Python·Bash)"
        severity = "critical"
        author = "HawkEye"
        reference = "MITRE ATT&CK T1505.003"

    strings:
        $php_eval = "eval(" ascii
        $php_b64  = "base64_decode" nocase
        $php_sys  = "system($_" ascii
        $sh_i     = "bash -i >& /dev/tcp/" ascii
        $sh_ni    = "/bin/bash -i" ascii
        $py_sock  = "socket.socket(" ascii
        $py_conn  = "connect((" ascii
        $ps_enc   = /powershell(?:\.exe)?\s+-e(?:nc|ncodedcommand)\s+[A-Za-z0-9+\/]{20,}/ nocase
        $wide_cmd = "cmd.exe /c" wide

    condition:
        ($php_eval and $php_b64) or
        ($php_eval and $php_sys) or
        $sh_i or $sh_ni or
        ($py_sock and $py_conn) or
        $ps_enc or
        $wide_cmd
}

rule HawkEye_EncodedBinaryPayload
{
    meta:
        description = "로그에 PE 실행 파일(MZ)이나 긴 base64 덩어리가 그대로 남은 경우"
        severity = "low"
        author = "HawkEye"

    strings:
        $mz = { 4D 5A 90 00 }
        $b64 = /[A-Za-z0-9+\/]{80,}={0,2}/

    condition:
        $mz or $b64
}
