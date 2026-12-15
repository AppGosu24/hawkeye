"""`python3 -m hawkeye <로그파일>` · `python3 -m hawkeye --serve` 실행 진입점."""

from __future__ import annotations

from hawkeye.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
