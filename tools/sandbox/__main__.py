"""檔案用途：讓使用者可直接透過 python3 -m tools.sandbox 呼叫沙盒設定檔產生器與分類器 CLI。所在層：沙盒工具。主要關聯：tools/sandbox/profile_generator.py。"""
import sys

from .profile_generator import main

if __name__ == "__main__":
    sys.exit(main())
