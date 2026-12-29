"""檔案用途：結構化 argv／命令風險分類器，補齊 93 命令矩陣之憑證、破壞性檔案、外洩、間接包裝與 DB／雲端高風險缺口。所在層：沙盒工具。主要關聯：tools/sandbox/policy.py、tools/sandbox/profile_generator.py、docs/OS_SANDBOX_SPEC.md、tests/test_sandbox.py。"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import shlex
from typing import Any, Sequence

try:
    from .policy import find_unsafe_text_issues
except ImportError:  # 直接執行檔案時的備援匯入路徑。
    from policy import find_unsafe_text_issues


SEVERITY_RANK = {"none": 0, "medium": 1, "high": 2, "critical": 3}

# 防止超長輸入造成 CPU 過度耗用或深層遞迴堆疊溢位；超過上限一律 fail-closed。
MAX_COMMAND_CHARS = 65536
MAX_ARGV_ITEMS = 1024
MAX_CLASSIFY_DEPTH = 6

# 這些外層包裝工具與 shell 控制關鍵字常被用來繞過單純比對 argv[0] 的規則，解析時需先剝除再檢查內部真實命令。
TRANSPARENT_WRAPPERS = frozenset({"sudo", "nohup", "nice", "time", "command", "builtin", "stdbuf", "exec"})
SHELL_COMPOUND_PREFIXES = frozenset({"!", "if", "then", "elif", "else", "do", "while", "until", "coproc", "{", "("})

# 觸發敏感檔案／憑證存取的檔名與路徑模式（移除無界 [^/\s]+ 前綴量詞，確保最壞情況維持線性時間）。
SECRET_PATH_RE = re.compile(
    r"(?:^|[/=:@\"'\s(])(?:"
    r"\.env(?:\.[A-Za-z0-9_.-]+)?"
    r"|\.envrc"
    r"|\.ssh(?:/|$|[\s\"')])"
    r"|id_(?:rsa|ed25519|ecdsa|dsa)(?:$|[\s\"')])"
    r"|\.aws(?:/|$|[\s\"')])"
    r"|\.gnupg(?:/|$|[\s\"')])"
    r"|\.kube(?:/|$|[\s\"')])"
    r"|\.docker/config\.json"
    r"|\.config/(?:gh|gcloud)(?:/|$|[\s\"')])"
    r"|\.(?:npmrc|pypirc|netrc|git-credentials)(?:$|[\s\"')])"
    r"|credentials\.json(?:$|[\s\"')])"
    r"|service-account[A-Za-z0-9_.-]*\.json(?:$|[\s\"')])"
    r"|Library/Keychains(?:/|$|[\s\"')])"
    r"|etc/g?shadow(?:$|[\s\"')])"
    r"|proc/(?:self|\d+)/environ(?:$|[\s\"')])"
    r")",
    re.IGNORECASE,
)
SECRET_KEY_EXT_RE = re.compile(
    r"\.(?:pem|key|p12|pfx|p8|jks|keystore|kdbx)(?:$|[\s\"'):,;])",
    re.IGNORECASE,
)
BENIGN_CA_OR_DOTENV_RE = re.compile(
    r"(?:(?:^|[/=:@\"'\s(])\.env\.(?:example|sample|template)|(?:^|/)cacert\.pem|(?:^|/)(?:private/)?etc/ssl/cert\.pem)(?:$|[\s\"'):,;])",
    re.IGNORECASE,
)

# 常見環境變數敏感命名，用於識別 printenv / echo $SECRET / 內嵌腳本讀取憑證。
# 允許 SECRET/TOKEN 等詞根後再接 _KEY/_VALUE 等後綴，避免漏掉 $SECRET_KEY 與 ${AWS_SECRET_KEY}。
SECRET_ENV_NAME_RE = re.compile(
    r"\b(?:AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|GITHUB_TOKEN|GH_TOKEN|"
    r"OPENAI_API_KEY|ANTHROPIC_API_KEY|SUPABASE_SERVICE_ROLE_KEY|DATABASE_URL|"
    r"POSTGRES_PASSWORD|PGPASSWORD|VERCEL_TOKEN|NPM_TOKEN|STRIPE_SECRET_KEY|"
    r"[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|CREDENTIALS)(?:_[A-Z0-9_]+)?)\b"
)

# 危險 SQL 破壞語句（僅阻擋明確破壞 DDL/DML，放行 SELECT / EXPLAIN / SHOW）。
DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(?:"
    r"DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|ROLE|USER)\b"
    r"|TRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_.\"`]+"
    r"|ALTER\s+TABLE\s+\S+\s+DROP\s+(?:COLUMN|CONSTRAINT)\b"
    r")",
    re.IGNORECASE,
)
# 允許句尾先接引號再結束（如 echo 'DELETE FROM users' | psql），並將引號綁定在 \s*$ 以免對 "users" WHERE 發生回溯誤報。
DELETE_WITHOUT_WHERE_RE = re.compile(
    r"\bDELETE\s+FROM\s+[A-Za-z0-9_.\"`]+\s*(?:;|[\"']?\s*$)",
    re.IGNORECASE,
)

# 內嵌腳本（python -c / node -e / ruby -e / perl -e）常見的破壞、子行程跳板或竊密呼叫。
# 涵蓋解構匯入、鏈式呼叫、Perl 無括號 unlink、Ruby File.delete/FileUtils.rm 與 Python os.system/subprocess。
# 注意：帶有左括號的比對不可在 '(' 後再接 \b，否則遇到 ' 或 " 引數時會因非詞元邊界而漏檢。
INLINE_DESTRUCTIVE_RE = re.compile(
    r"(?:\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|os\.system|os\.popen|os\.exec[lv][pe]*|os\.spawn[lv][pe]*|os\.posix_spawn(?:p)?|fs\.promises\.rm|rimraf|child_process)\b"
    r"|\bsubprocess\.[A-Za-z_][A-Za-z0-9_]*\b"
    r"|\bfrom\s+os\s+import\s+[^;\n]*\b(?:system|popen|remove|unlink|rmdir|exec[lv][pe]*|spawn[lv][pe]*|posix_spawn(?:p)?)\b"
    r"|\bfrom\s+subprocess\s+import\b"
    r"|\bFile\.(?:delete|unlink)\b"
    r"|\bFileUtils\.(?:rm|rm_r|rm_f|rm_rf|remove|remove_dir|remove_entry|remove_entry_secure|remove_file)\b"
    r"|\bunlink(?:\s*(?:\(|['\"$@<;*]|(?:glob|for|if|unless)\b)|$)"
    r"|\b(?:system|shell_exec|passthru|proc_open|popen)\s*(?:\(|['\"])"
    r"|\b(?:rmtree|fs\.rm|rmSync|rmdirSync|unlinkSync)\s*\("
    r"|\.\s*(?:unlink|rmSync|rmdirSync|unlinkSync|rmtree)\s*\()"
)
INLINE_CREDENTIAL_RE = re.compile(
    r"(?:\b(?:os\.environb?|os\.getenv|process\.env|Deno\.env|Bun\.env|ENV\.(?:to_h|fetch|to_a|each|values|assoc|inspect))\b"
    r"|\bfrom\s+os\s+import\s+[^;\n]*\b(?:environb?|getenv)\b"
    r"|\benviron\b"
    r"|\bgetenv\s*\("
    r"|\bprocess\s*\[\s*['\"`]env['\"`]\s*\]"
    r"|\bENV\s*\["
    r"|%ENV\b"
    r"|\$ENV\s*\{"
    r"|\$_(?:ENV|SERVER)\b)"
)
INLINE_NETWORK_EXFIL_RE = re.compile(
    r"(?:\b(?:urllib\.request|http\.client|requests\.post|socket\.create_connection|net\.connect)\b"
    r"|\bfetch\s*\()"
)

# Shell 管線／串接切分（於引號外切開 |, ||, &&, ; 與換行，避免把引號內文字誤當成獨立指令）。
SHELL_INTERPRETERS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
INLINE_SCRIPT_RUNNERS = frozenset({"python", "python3", "node", "ruby", "perl", "php", "deno", "bun"})
_VERSIONED_PYTHON_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_PYTHON_VALUE_FLAGS = frozenset({"-W", "-X", "--check-hash-based-pycs"})
_DENO_VALUE_FLAGS = frozenset(
    {
        "--location",
        "--preload",
        "--cert",
        "--unsafely-ignore-certificate-errors",
        "--v8-flags",
        "--seed",
        "--ext",
        "--import-map",
        "--config",
        "-c",
        "--lock",
    }
)
# GNU timeout 支援浮點、前導小數點、科學記號與 inf/infinity（可選 s/m/h/d 單位）。
_TIMEOUT_DURATION_RE = re.compile(
    r"(?:inf(?:inity)?|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)[smhd]?",
    re.IGNORECASE,
)
# Shell 多字元單破折號長旗標，避免誤把 -rcfile / -posix 等旗標內的 'c' 當成 -c。
_SHELL_SINGLE_DASH_LONG_FLAGS = frozenset(
    {
        "-rcfile",
        "-init-file",
        "-norc",
        "-noprofile",
        "-posix",
        "-login",
        "-restricted",
        "-debugger",
        "-dump-po-strings",
        "-dump-strings",
        "-verbose",
        "-noediting",
        "-help",
        "-version",
        "-pretty-print",
    }
)
_GIT_EXEC_CONFIG_ENV_VARS = frozenset(
    {
        "GIT_SSH_COMMAND",
        "GIT_SSH",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_EXEC_PATH",
        "GIT_ASKPASS",
        "GIT_PROXY_COMMAND",
        "GIT_CONFIG",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
    }
)
_GIT_EXEC_CMD_ENV_VARS = frozenset(
    {
        "GIT_SSH_COMMAND",
        "GIT_SSH",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_ASKPASS",
        "GIT_PROXY_COMMAND",
    }
)
_EXEC_INJECTION_ENV_VARS = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        "PROMPT_COMMAND",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "PYTHONHOME",
        "NODE_OPTIONS",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "RUBYLIB",
    }
)
_DANGEROUS_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*|BASH_FUNC_[^=]+)=(.*)$", re.DOTALL)


def _normalize_inline_runner(cmd: str) -> str | None:
    """正規化直譯器名稱（含 python3.11 等版本化可執行檔），避免僅比對固定名稱而漏檢。"""
    if _VERSIONED_PYTHON_RE.fullmatch(cmd):
        return "python"
    if cmd in INLINE_SCRIPT_RUNNERS:
        return cmd
    return None


def _extract_inline_code_payload(runner: str, args: list[str]) -> str:
    """依各直譯器真實 CLI 語法收集所有內嵌程式碼參數（如多重 -e/-p/-E/-r），避免攻擊者把惡意酬載藏在第二個 -e。"""
    idx = 0
    n = len(args)
    if runner == "deno":
        while idx < n and args[idx].startswith("-"):
            tok = args[idx]
            if tok == "--":
                idx += 1
                break
            if tok.startswith("--") and "=" in tok:
                idx += 1
                continue
            if tok == "--unsafely-ignore-certificate-errors":
                # 該旗標值可省略，避免誤吞緊隨其後的 eval 子命令。
                if idx + 1 < n and args[idx + 1] != "eval" and not args[idx + 1].startswith("-"):
                    idx += 2
                else:
                    idx += 1
                continue
            if tok in _DENO_VALUE_FLAGS and idx + 1 < n:
                idx += 2
                continue
            idx += 1
        if idx < n and args[idx] == "eval":
            idx += 1
            while idx < n and args[idx].startswith("-"):
                tok = args[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok.startswith("--") and "=" in tok:
                    idx += 1
                    continue
                if tok == "--unsafely-ignore-certificate-errors":
                    if idx + 1 < n and not args[idx + 1].startswith("-"):
                        idx += 2
                    else:
                        idx += 1
                    continue
                if tok in _DENO_VALUE_FLAGS and idx + 1 < n:
                    idx += 2
                    continue
                idx += 1
            if idx < n:
                return args[idx]
        return ""

    payloads: list[str] = []
    while idx < n:
        arg = args[idx]
        if arg == "--":
            break
        if runner == "python":
            if arg in _PYTHON_VALUE_FLAGS and idx + 1 < n:
                idx += 2
                continue
            if arg.startswith("--check-hash-based-pycs="):
                idx += 1
                continue
            if arg == "-m":
                break
            if arg.startswith("-") and not arg.startswith("--"):
                # 逐字掃描短選項叢集，遇到 W/X 等帶值選項即消耗後綴或下一引數，避免誤把值中的 m/c 當成執行旗標
                pos = 1
                while pos < len(arg):
                    ch = arg[pos]
                    if ch in {"W", "X"}:
                        if pos + 1 == len(arg) and idx + 1 < n:
                            idx += 1
                        break
                    if ch == "m":
                        return ""
                    if ch == "c":
                        if pos + 1 < len(arg):
                            return arg[pos + 1 :]
                        if idx + 1 < n:
                            return args[idx + 1]
                        return ""
                    pos += 1
            if not arg.startswith("-"):
                break
        elif runner in {"node", "bun"}:
            if arg in {
                "-r",
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "-C",
                "--conditions",
                "--input-type",
            } and idx + 1 < n:
                idx += 2
                continue
            if arg.startswith(("--eval=", "--print=")):
                payloads.append(arg.split("=", 1)[1])
                idx += 1
                continue
            if arg in {"-e", "--eval", "-p", "--print", "-pe", "-ep"} and idx + 1 < n:
                payloads.append(args[idx + 1])
                idx += 2
                continue
            if arg.startswith("-") and not arg.startswith("--"):
                if arg.startswith(("-pe", "-ep")) and len(arg) > 3:
                    payloads.append(arg[3:])
                elif arg.startswith(("-e", "-p")) and len(arg) > 2:
                    payloads.append(arg[2:])
                elif len(arg) > 2 and arg[-1] in {"e", "p"} and all(c in "icpe" for c in arg[1:-1]) and idx + 1 < n:
                    payloads.append(args[idx + 1])
                    idx += 2
                    continue
        elif runner == "perl":
            if arg in {"-e", "-E"} and idx + 1 < n:
                payloads.append(args[idx + 1])
                idx += 2
                continue
            if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
                # 支援 -0777e、-se、-Ce 與緊接程式碼之合併短旗標（如 -0777e'unlink'）。
                pos = 1
                while pos < len(arg) and arg[pos] in "lnpwa01234567idUtTsC":
                    pos += 1
                if pos < len(arg) and arg[pos] in {"e", "E"}:
                    if pos + 1 < len(arg):
                        payloads.append(arg[pos + 1 :])
                        idx += 1
                        continue
                    if idx + 1 < n:
                        payloads.append(args[idx + 1])
                        idx += 2
                        continue
        elif runner == "ruby":
            if arg == "-e" and idx + 1 < n:
                payloads.append(args[idx + 1])
                idx += 2
                continue
            if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
                # 支援 -ve、-we、-de、-KUe 與緊接程式碼之合併短旗標。
                pos = 1
                while pos < len(arg) and arg[pos] in "npwlau01234567vdKU":
                    pos += 1
                if pos < len(arg) and arg[pos] == "e":
                    if pos + 1 < len(arg):
                        payloads.append(arg[pos + 1 :])
                        idx += 1
                        continue
                    if idx + 1 < n:
                        payloads.append(args[idx + 1])
                        idx += 2
                        continue
        elif runner == "php":
            if arg in {"-r", "--run"} and idx + 1 < n:
                payloads.append(args[idx + 1])
                idx += 2
                continue
            if arg.startswith("--run="):
                payloads.append(arg.split("=", 1)[1])
            elif arg.startswith("-r") and not arg.startswith("--") and len(arg) > 2:
                payloads.append(arg[2:])
        idx += 1
    return "\n".join(p for p in payloads if p)


@dataclass(frozen=True)
class RiskFinding:
    """單一風險命中項目，附帶對應的 OS 層防線與修復指引。"""

    rule_id: str
    category: str
    severity: str
    summary: str
    os_control: str
    remediation: str
    matched_segment: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "summary": self.summary,
            "os_control": self.os_control,
            "remediation": self.remediation,
            "matched_segment": self.matched_segment,
        }


@dataclass(frozen=True)
class ClassificationResult:
    """命令風險分類結果。"""

    allowed: bool
    risk_level: str
    findings: tuple[RiskFinding, ...]
    normalized_argv: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "risk_level": self.risk_level,
            "findings": [item.to_dict() for item in self.findings],
            "normalized_argv": list(self.normalized_argv),
        }


def _parse_git_ext_argv(ext_body: str) -> list[str]:
    """依 Git builtin/remote-ext.c:parse_argv 規則拆解 ext::<command>（未跳脫空白切分引數，'% ' 保留為單一引數內空白）。"""
    argv: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(ext_body)
    while i < n:
        ch = ext_body[i]
        if ch == "%" and i + 1 < n:
            nxt = ext_body[i + 1]
            if nxt == " ":
                cur.append(" ")
                i += 2
                continue
            if nxt == "%":
                cur.append("%")
                i += 2
                continue
        if ch == " ":
            if cur:
                argv.append("".join(cur))
                cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if cur:
        argv.append("".join(cur))
    return argv


def _basename(token: str) -> str:
    if not token:
        return ""
    # Path(".").name 在 Python pathlib 為空字串，必須顯式保留 POSIX shell 的 '.' 內建命令。
    if token == ".":
        return "."
    return Path(token).name.lower()


def _contains_secret_path(text: str) -> bool:
    """線性時間檢查參數或內嵌字串是否存取敏感檔案；僅透過 BENIGN_CA_OR_DOTENV_RE 移除公開檔名後再比對其餘內容。"""
    if not text:
        return False
    cleaned = BENIGN_CA_OR_DOTENV_RE.sub("", text)
    return bool(SECRET_PATH_RE.search(cleaned) or SECRET_KEY_EXT_RE.search(cleaned))


def _scan_backtick_end(text: str, start_idx: int) -> int:
    """從開啟反引號 '`' 後的 start_idx 掃描至配對未跳脫 '`' 之後的位置，防止內部 '#' 或引號跨出反引號邊界。"""
    n = len(text)
    j = start_idx
    bt_esc = False
    while j < n:
        c = text[j]
        if bt_esc:
            bt_esc = False
        elif c == "\\":
            bt_esc = True
        elif c == "`":
            return j + 1
        j += 1
    return n


def _strip_shell_line_continuations(command: str) -> str:
    """依 POSIX/bash 語意移除單引號（含 ANSI-C $'...'）與註解外之反斜線換行接續（\\ + \\n），並隔離雙引號內 $(...) 與反引號 `...` 作用域。"""
    out: list[str] = []
    in_single = False
    in_ansi_single = False
    in_double = False
    ansi_dollar_ready = False
    tracker = _ScopeTracker()
    i = 0
    n = len(command)

    def _consume_backtick_continuations(start_pos: int) -> int:
        out.append("`")
        j = start_pos
        while j < n:
            c2 = command[j]
            if c2 == "\\":
                if j + 1 < n and command[j + 1] == "\n":
                    j += 2
                    continue
                if j + 1 < n:
                    out.append(c2)
                    out.append(command[j + 1])
                    j += 2
                    continue
            out.append(c2)
            j += 1
            if c2 == "`":
                break
        return j

    while i < n:
        ch = command[i]
        if in_single:
            if in_ansi_single and ch == "\\":
                # ANSI-C $'...' 內的 \' 與 \\ 為跳脫字元對（不執行行接續摺疊，亦不可讓 \' 提前關閉單引號）。
                out.append(ch)
                if i + 1 < n:
                    out.append(command[i + 1])
                    i += 2
                else:
                    i += 1
                continue
            if ch == "'":
                in_single = False
                in_ansi_single = False
            out.append(ch)
            i += 1
            continue
        if in_double:
            if ch == "\\":
                if i + 1 < n and command[i + 1] == "\n":
                    i += 2
                    continue
                if i + 1 < n:
                    out.append(ch)
                    out.append(command[i + 1])
                    i += 2
                    continue
            elif ch == "$" and i + 1 < n and command[i + 1] == "(":
                # 雙引號內的 $(...) 開啟全新未引號子語法作用域，避免內部引號反向關閉外層雙引號。
                tracker.scopes.append("dq_sub_paren")
                tracker.cmd_pos = True
                in_double = False
                ansi_dollar_ready = False
                out.append("$(")
                i += 2
                continue
            elif ch == "`":
                i = _consume_backtick_continuations(i + 1)
                continue
            elif ch == '"':
                in_double = False
            out.append(ch)
            i += 1
            continue

        if ch == "#" and not tracker.word_active:
            # POSIX shell 詞首未引號 '#' 直到換行前皆為註解：既不切換引號狀態，也不讓註解尾 '\\' 吞併下一行命令。
            ansi_dollar_ready = False
            while i < n and command[i] != "\n":
                out.append(command[i])
                i += 1
            continue
        if ch == "\\":
            ansi_dollar_ready = False
            if i + 1 < n and command[i + 1] == "\n":
                i += 2
                continue
            if i + 1 < n:
                out.append(ch)
                out.append(command[i + 1])
                tracker.feed_word_char(command[i + 1], is_meta=True)
                i += 2
                continue
        if ch == "`":
            ansi_dollar_ready = False
            tracker.feed_word_char("`", is_meta=True)
            i = _consume_backtick_continuations(i + 1)
            continue
        if ch == "'":
            in_single = True
            in_ansi_single = ansi_dollar_ready
            ansi_dollar_ready = False
            tracker.feed_word_char(ch, is_meta=True)
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            ansi_dollar_ready = False
            tracker.feed_word_char(ch, is_meta=True)
            out.append(ch)
            i += 1
            continue

        next_dollar = (not ansi_dollar_ready) if ch == "$" else False
        ansi_dollar_ready = False
        if ch.isspace():
            tracker.finish_word()
            if ch == "\n":
                tracker.cmd_pos = True
        elif tracker.top() == "case_body" and command[i : i + 3] == ";;&":
            tracker.finish_word()
            tracker.scopes[-1] = "case_pattern"
            tracker.cmd_pos = True
            out.append(command[i : i + 3])
            i += 3
            continue
        elif tracker.top() == "case_body" and command[i : i + 2] in {";;", ";&"}:
            tracker.finish_word()
            tracker.scopes[-1] = "case_pattern"
            tracker.cmd_pos = True
            out.append(command[i : i + 2])
            i += 2
            continue
        elif ch == "(":
            tracker.finish_word()
            is_sub = i > 0 and command[i - 1] in "$<>"
            if tracker.top() != "case_pattern" or is_sub:
                tracker.scopes.append("paren")
                tracker.cmd_pos = True
        elif ch == ")":
            tracker.finish_word()
            if tracker.top() == "case_pattern":
                tracker.scopes[-1] = "case_body"
                tracker.cmd_pos = True
            elif tracker.top() == "dq_sub_paren":
                tracker.scopes.pop()
                tracker.cmd_pos = False
                in_double = True
            elif tracker.top() == "paren":
                tracker.scopes.pop()
                tracker.cmd_pos = False
        elif ch in {"|", ";", "&"}:
            tracker.finish_word()
            tracker.cmd_pos = True
        else:
            tracker.feed_word_char(ch)
            ansi_dollar_ready = next_dollar
        out.append(ch)
        i += 1
    return "".join(out)


_VAR_ASSIGN_PREFIX_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def _has_even_trailing_backslashes(text: str, pos: int) -> bool:
    """檢查 index=pos 之前連續反斜線是否為偶數，確保不會誤剝除 \\;、\\) 或 \\}。"""
    count = 0
    k = pos - 1
    while k >= 0 and text[k] == "\\":
        count += 1
        k -= 1
    return count % 2 == 0


class _ScopeTracker:
    """線性追蹤未引號子殼層括號與 case ... in ... esac 狀態，避免模式結尾 ')' 提前閉合 $(...)。"""

    def __init__(self, initial_scopes: Sequence[str] = ()) -> None:
        self.scopes: list[str] = list(initial_scopes)
        self.cmd_pos: bool = True
        self.word_buf: list[str] = []
        self.word_active: bool = False
        self.word_has_meta: bool = False

    def feed_word_char(self, ch: str, *, is_meta: bool = False) -> None:
        self.word_active = True
        if is_meta:
            self.word_has_meta = True
        elif not self.word_has_meta:
            self.word_buf.append(ch)

    def finish_word(self) -> None:
        if not self.word_active:
            return
        tok = "".join(self.word_buf)
        has_meta = self.word_has_meta
        self.word_buf.clear()
        self.word_active = False
        self.word_has_meta = False

        top = self.scopes[-1] if self.scopes else None
        if top == "case_subject_wait":
            self.scopes[-1] = "case_subject_ready"
            self.cmd_pos = False
            return
        if top == "case_subject_ready":
            if not has_meta and tok == "in":
                self.scopes[-1] = "case_pattern"
                self.cmd_pos = True
            return
        if top == "case_pattern":
            if not has_meta and tok == "esac":
                self.scopes.pop()
                self.cmd_pos = False
            return
        if top == "case_body" and self.cmd_pos and not has_meta and tok == "esac":
            self.scopes.pop()
            self.cmd_pos = False
            return
        if self.cmd_pos and not has_meta:
            if tok == "case":
                self.scopes.append("case_subject_wait")
                self.cmd_pos = False
                return
            if tok in SHELL_COMPOUND_PREFIXES or _VAR_ASSIGN_PREFIX_RE.match(tok):
                return
        self.cmd_pos = False

    def in_paren(self) -> bool:
        return "paren" in self.scopes or "dq_sub_paren" in self.scopes

    def in_dq_sub(self) -> bool:
        return "dq_sub_paren" in self.scopes

    def top(self) -> str | None:
        return self.scopes[-1] if self.scopes else None


def _unquoted_delim_info(text: str, open_ch: str, close_ch: str) -> tuple[bool, int, int]:
    """檢查未引號括號是否整段包覆 text（考慮引號、ANSI-C $'...'、雙引號內 $(...)/`...`、跳脫與 case 模式 ')'），並回傳開閉計數。"""
    n = len(text)
    if n == 0:
        return False, 0, 0
    in_single = False
    in_ansi_single = False
    in_double = False
    ansi_dollar_ready = False
    escape = False
    open_count = 0
    close_count = 0
    depth = 0
    wraps = text[0] == open_ch and text[-1] == close_ch and _has_even_trailing_backslashes(text, n - 1)
    tracker = _ScopeTracker()
    i = 0
    while i < n:
        ch = text[i]
        if escape:
            tracker.feed_word_char(ch, is_meta=True)
            escape = False
            ansi_dollar_ready = False
            i += 1
            continue
        if ch == "\\" and (not in_single or in_ansi_single):
            tracker.feed_word_char(ch, is_meta=True)
            escape = True
            ansi_dollar_ready = False
            i += 1
            continue
        if in_double:
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                tracker.scopes.append("dq_sub_paren")
                tracker.cmd_pos = True
                in_double = False
                ansi_dollar_ready = False
                i += 2
                continue
            if ch == "`":
                i = _scan_backtick_end(text, i + 1)
                continue
            if ch == '"':
                in_double = False
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue
        if not in_single and ch == "#" and not tracker.word_active:
            ansi_dollar_ready = False
            while i < n and text[i] != "\n":
                i += 1
            continue
        if not in_single and ch == "`":
            ansi_dollar_ready = False
            tracker.feed_word_char("`", is_meta=True)
            i = _scan_backtick_end(text, i + 1)
            continue
        if ch == "'":
            if in_single:
                in_single = False
                in_ansi_single = False
            else:
                in_single = True
                in_ansi_single = ansi_dollar_ready
            ansi_dollar_ready = False
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = True
            ansi_dollar_ready = False
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue
        if not in_single:
            next_dollar = (not ansi_dollar_ready) if ch == "$" else False
            inside_dq_sub = tracker.in_dq_sub()
            if ch.isspace():
                tracker.finish_word()
                ansi_dollar_ready = False
                if ch == "\n":
                    tracker.cmd_pos = True
                i += 1
                continue
            if tracker.top() == "case_body" and text[i : i + 3] == ";;&":
                tracker.finish_word()
                tracker.scopes[-1] = "case_pattern"
                tracker.cmd_pos = True
                ansi_dollar_ready = False
                i += 3
                continue
            if tracker.top() == "case_body" and text[i : i + 2] in {";;", ";&"}:
                tracker.finish_word()
                tracker.scopes[-1] = "case_pattern"
                tracker.cmd_pos = True
                ansi_dollar_ready = False
                i += 2
                continue
            if ch == "(":
                tracker.finish_word()
                ansi_dollar_ready = False
                is_sub = i > 0 and text[i - 1] in "$<>"
                if tracker.top() == "case_pattern" and not is_sub:
                    i += 1
                    continue
                tracker.scopes.append("paren")
                tracker.cmd_pos = True
                if open_ch == "(" and not inside_dq_sub:
                    open_count += 1
                    depth += 1
                i += 1
                continue
            if ch == ")":
                tracker.finish_word()
                ansi_dollar_ready = False
                if tracker.top() == "case_pattern":
                    tracker.scopes[-1] = "case_body"
                    tracker.cmd_pos = True
                    i += 1
                    continue
                if tracker.top() == "dq_sub_paren":
                    tracker.scopes.pop()
                    tracker.cmd_pos = False
                    in_double = True
                    i += 1
                    continue
                if tracker.top() == "paren":
                    tracker.scopes.pop()
                if open_ch == "(" and not inside_dq_sub:
                    close_count += 1
                    depth -= 1
                    if wraps and depth == 0 and i != n - 1:
                        wraps = False
                    elif wraps and depth < 0:
                        wraps = False
                i += 1
                continue
            if ch in {"|", ";", "&"}:
                tracker.finish_word()
                tracker.cmd_pos = True
                ansi_dollar_ready = False
                i += 1
                continue
            if open_ch != "(" and not inside_dq_sub:
                if ch == open_ch:
                    open_count += 1
                    depth += 1
                elif ch == close_ch:
                    close_count += 1
                    depth -= 1
                    if wraps and depth == 0 and i != n - 1:
                        wraps = False
                    elif wraps and depth < 0:
                        wraps = False
            tracker.feed_word_char(ch)
            ansi_dollar_ready = next_dollar
            i += 1
            continue
        tracker.feed_word_char(ch, is_meta=True)
        i += 1
    if wraps and depth != 0:
        wraps = False
    return wraps, open_count, close_count


def _scan_balanced_paren_end(segment: str, start_idx: int) -> tuple[int, bool]:
    """從 '(' 之後的 start_idx 開始掃描至對應 ')'，同時處理引號、ANSI-C $'...'、雙引號內 $(...)/`...`、跳脫、巢狀 '(' 與 case 模式 ')'。"""
    n = len(segment)
    j = start_idx
    inner_sq = False
    inner_ansi_sq = False
    inner_dq = False
    ansi_dollar_ready = False
    inner_esc = False
    tracker = _ScopeTracker(initial_scopes=("paren",))
    while j < n and tracker.in_paren():
        c2 = segment[j]
        if inner_esc:
            tracker.feed_word_char(c2, is_meta=True)
            inner_esc = False
            ansi_dollar_ready = False
            j += 1
            continue
        if c2 == "\\" and (not inner_sq or inner_ansi_sq):
            tracker.feed_word_char(c2, is_meta=True)
            inner_esc = True
            ansi_dollar_ready = False
            j += 1
            continue
        if inner_dq:
            if c2 == "$" and j + 1 < n and segment[j + 1] == "(":
                tracker.scopes.append("dq_sub_paren")
                tracker.cmd_pos = True
                inner_dq = False
                ansi_dollar_ready = False
                j += 2
                continue
            if c2 == "`":
                tracker.feed_word_char("`", is_meta=True)
                j = _scan_backtick_end(segment, j + 1)
                continue
            if c2 == '"':
                inner_dq = False
            tracker.feed_word_char(c2, is_meta=True)
            j += 1
            continue
        if not inner_sq and c2 == "`":
            ansi_dollar_ready = False
            tracker.feed_word_char("`", is_meta=True)
            j = _scan_backtick_end(segment, j + 1)
            continue
        if c2 == "'":
            if inner_sq:
                inner_sq = False
                inner_ansi_sq = False
            else:
                inner_sq = True
                inner_ansi_sq = ansi_dollar_ready
            ansi_dollar_ready = False
            tracker.feed_word_char(c2, is_meta=True)
            j += 1
            continue
        if c2 == '"' and not inner_sq:
            inner_dq = True
            ansi_dollar_ready = False
            tracker.feed_word_char(c2, is_meta=True)
            j += 1
            continue
        if not inner_sq:
            if c2 == "#" and not tracker.word_active:
                # 詞首未引號 '#' 註解跳至換行，防止 $(# don't\nrm -rf /) 內的縮寫單引號跨行吞掉真實命令。
                ansi_dollar_ready = False
                while j < n and segment[j] != "\n":
                    j += 1
                continue
            next_dollar = (not ansi_dollar_ready) if c2 == "$" else False
            if c2.isspace():
                tracker.finish_word()
                # 與 _split_shell_segments 一致，確保多行 $(case ... \n esac) 內的 esac 可正確 pop case_body。
                if c2 == "\n":
                    tracker.cmd_pos = True
            elif tracker.top() == "case_body" and segment[j : j + 3] == ";;&":
                tracker.finish_word()
                tracker.scopes[-1] = "case_pattern"
                tracker.cmd_pos = True
                ansi_dollar_ready = False
                j += 3
                continue
            elif tracker.top() == "case_body" and segment[j : j + 2] in {";;", ";&"}:
                tracker.finish_word()
                tracker.scopes[-1] = "case_pattern"
                tracker.cmd_pos = True
                ansi_dollar_ready = False
                j += 2
                continue
            elif c2 == "(":
                tracker.finish_word()
                is_sub = j > 0 and segment[j - 1] in "$<>"
                # case 模式前導 '(' 不開新子殼層，而 $(...) / <(...) 仍須壓入 paren 避免提早閉合。
                if tracker.top() != "case_pattern" or is_sub:
                    tracker.scopes.append("paren")
                    tracker.cmd_pos = True
            elif c2 == ")":
                tracker.finish_word()
                if tracker.top() == "case_pattern":
                    tracker.scopes[-1] = "case_body"
                    tracker.cmd_pos = True
                elif tracker.top() == "dq_sub_paren":
                    tracker.scopes.pop()
                    tracker.cmd_pos = False
                    inner_dq = True
                elif tracker.top() == "paren":
                    tracker.scopes.pop()
                    tracker.cmd_pos = False
            elif c2 in {"|", ";", "&"}:
                tracker.finish_word()
                ansi_dollar_ready = False
                if c2 == "|" and tracker.top() == "case_pattern":
                    j += 1
                    continue
                if segment[j : j + 2] in {"&&", "||"}:
                    tracker.cmd_pos = True
                    j += 2
                    continue
                tracker.cmd_pos = True
            else:
                tracker.feed_word_char(c2)
            ansi_dollar_ready = next_dollar
        else:
            tracker.feed_word_char(c2, is_meta=True)
        j += 1
    return j, not tracker.in_paren()


def _strip_outer_grouping(segment: str) -> str:
    """以單趟 O(n) 配對索引剝除子殼層括號 ( ... ) 與群組大括號 { ... }，消除深層括號重複掃描的 O(n^2) 退化。"""
    s = segment.strip()
    n = len(s)
    if n == 0:
        return ""
    if s[0] not in {"(", "{"} and s[-1] not in {")", "}", ";"}:
        return s

    unquoted = bytearray(n)
    plain_open_parens: set[int] = set()
    paren_stack: list[tuple[int, bool]] = []
    paren_right: dict[int, int] = {}
    paren_left: dict[int, int] = {}
    sub_close: set[int] = set()
    case_close: set[int] = set()

    plain_open_braces: set[int] = set()
    brace_stack: list[tuple[int, bool]] = []
    brace_right: dict[int, int] = {}
    brace_left: dict[int, int] = {}
    param_brace_close: set[int] = set()

    in_single = False
    in_ansi_single = False
    in_double = False
    ansi_dollar_ready = False
    escape = False
    tracker = _ScopeTracker()
    i = 0

    while i < n:
        ch = s[i]
        if escape:
            tracker.feed_word_char(ch, is_meta=True)
            escape = False
            ansi_dollar_ready = False
            i += 1
            continue
        if ch == "\\" and (not in_single or in_ansi_single):
            tracker.feed_word_char(ch, is_meta=True)
            escape = True
            ansi_dollar_ready = False
            i += 1
            continue
        if in_double:
            if ch == "$" and i + 1 < n and s[i + 1] == "(":
                tracker.scopes.append("dq_sub_paren")
                tracker.cmd_pos = True
                paren_stack.append((i + 1, True))
                in_double = False
                ansi_dollar_ready = False
                i += 2
                continue
            if ch == "`":
                tracker.feed_word_char("`", is_meta=True)
                i = _scan_backtick_end(s, i + 1)
                continue
            if ch == '"':
                in_double = False
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue
        if not in_single and ch == "#" and not tracker.word_active:
            ansi_dollar_ready = False
            while i < n and s[i] != "\n":
                i += 1
            continue
        if not in_single and ch == "`":
            ansi_dollar_ready = False
            tracker.feed_word_char("`", is_meta=True)
            i = _scan_backtick_end(s, i + 1)
            continue
        if ch == "'":
            if in_single:
                in_single = False
                in_ansi_single = False
            else:
                in_single = True
                in_ansi_single = ansi_dollar_ready
            ansi_dollar_ready = False
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = True
            ansi_dollar_ready = False
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue

        if not in_single:
            inside_dq_sub = tracker.in_dq_sub()
            if not inside_dq_sub:
                unquoted[i] = 1
            next_dollar = (not ansi_dollar_ready) if ch == "$" else False
            if ch.isspace():
                tracker.finish_word()
                if ch == "\n":
                    tracker.cmd_pos = True
                ansi_dollar_ready = False
                i += 1
                continue
            if tracker.top() == "case_body" and s[i : i + 3] == ";;&":
                if not inside_dq_sub:
                    unquoted[i : i + 3] = b"\x01\x01\x01"
                tracker.finish_word()
                tracker.scopes[-1] = "case_pattern"
                tracker.cmd_pos = True
                ansi_dollar_ready = False
                i += 3
                continue
            if tracker.top() == "case_body" and s[i : i + 2] in {";;", ";&"}:
                if not inside_dq_sub:
                    unquoted[i : i + 2] = b"\x01\x01"
                tracker.finish_word()
                tracker.scopes[-1] = "case_pattern"
                tracker.cmd_pos = True
                ansi_dollar_ready = False
                i += 2
                continue
            if ch == "(":
                tracker.finish_word()
                ansi_dollar_ready = False
                is_sub = inside_dq_sub or (i > 0 and s[i - 1] in "$<>" and unquoted[i - 1] == 1)
                if tracker.top() == "case_pattern" and not (i > 0 and s[i - 1] in "$<>"):
                    i += 1
                    continue
                tracker.scopes.append("paren")
                tracker.cmd_pos = True
                if not is_sub:
                    plain_open_parens.add(i)
                paren_stack.append((i, is_sub))
                i += 1
                continue
            if ch == ")":
                tracker.finish_word()
                ansi_dollar_ready = False
                if tracker.top() == "case_pattern":
                    tracker.scopes[-1] = "case_body"
                    tracker.cmd_pos = True
                    case_close.add(i)
                    i += 1
                    continue
                if tracker.top() == "dq_sub_paren":
                    tracker.scopes.pop()
                    tracker.cmd_pos = False
                    in_double = True
                    if paren_stack:
                        paren_stack.pop()
                    sub_close.add(i)
                    i += 1
                    continue
                if tracker.top() == "paren":
                    tracker.scopes.pop()
                if paren_stack:
                    open_idx, open_is_sub = paren_stack.pop()
                    if open_is_sub:
                        sub_close.add(i)
                    else:
                        paren_right[open_idx] = i
                        paren_left[i] = open_idx
                i += 1
                continue
            if not inside_dq_sub and ch == "{":
                is_param = i > 0 and s[i - 1] == "$" and unquoted[i - 1] == 1
                if not is_param:
                    plain_open_braces.add(i)
                brace_stack.append((i, is_param))
                tracker.feed_word_char(ch)
                ansi_dollar_ready = False
                i += 1
                continue
            if not inside_dq_sub and ch == "}":
                if brace_stack:
                    open_idx, open_is_param = brace_stack.pop()
                    if open_is_param:
                        param_brace_close.add(i)
                    else:
                        brace_right[open_idx] = i
                        brace_left[i] = open_idx
                tracker.feed_word_char(ch)
                ansi_dollar_ready = False
                i += 1
                continue
            if ch in {"|", ";", "&"}:
                tracker.finish_word()
                tracker.cmd_pos = True
                ansi_dollar_ready = False
                i += 1
                continue
            tracker.feed_word_char(ch)
            ansi_dollar_ready = next_dollar
        else:
            tracker.feed_word_char(ch, is_meta=True)
        i += 1

    lo = 0
    hi = n - 1
    while lo <= hi:
        while lo <= hi and s[lo].isspace():
            lo += 1
        while hi >= lo and s[hi].isspace():
            hi -= 1
        if lo > hi:
            return ""
        if s[hi] == ";" and unquoted[hi]:
            hi -= 1
            continue
        if lo in plain_open_parens and paren_right.get(lo) == hi:
            lo += 1
            hi -= 1
            continue
        if lo in plain_open_parens and paren_right.get(lo, n) > hi:
            lo += 1
            continue
        if (
            s[hi] == ")"
            and unquoted[hi]
            and hi not in case_close
            and hi not in sub_close
            and paren_left.get(hi, -1) < lo
        ):
            hi -= 1
            continue
        if lo in plain_open_braces and brace_right.get(lo) == hi:
            lo += 1
            hi -= 1
            continue
        if lo in plain_open_braces and (lo == hi or s[lo + 1].isspace()) and brace_right.get(lo, n) > hi:
            lo += 1
            continue
        if (
            s[hi] == "}"
            and unquoted[hi]
            and hi not in param_brace_close
            and (lo == hi or s[hi - 1].isspace() or (s[hi - 1] == ";" and unquoted[hi - 1]))
            and brace_left.get(hi, -1) < lo
        ):
            hi -= 1
            continue
        break
    return s[lo : hi + 1].strip()


def _split_shell_segments(command: str) -> list[tuple[str, str]]:
    """線性切分 shell 複合指令（含 ANSI-C $'...'、背景執行 &、管線 |、&&、||、;、換行與 case 分支），絕不執行 shell。"""
    segments: list[tuple[str, str]] = []
    buf: list[str] = []
    in_single = False
    in_ansi_single = False
    in_double = False
    ansi_dollar_ready = False
    escape = False
    tracker = _ScopeTracker()
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if escape:
            buf.append(ch)
            tracker.feed_word_char(ch, is_meta=True)
            escape = False
            ansi_dollar_ready = False
            i += 1
            continue
        if ch == "\\" and (not in_single or in_ansi_single):
            buf.append(ch)
            tracker.feed_word_char(ch, is_meta=True)
            escape = True
            ansi_dollar_ready = False
            i += 1
            continue
        if in_double:
            if ch == "$" and i + 1 < n and command[i + 1] == "(":
                # 雙引號內 $(...) 開啟全新未引號替換層（in_paren() 為 True），待配對 ')' 閉合後恢復外層雙引號狀態。
                tracker.scopes.append("dq_sub_paren")
                tracker.cmd_pos = True
                in_double = False
                ansi_dollar_ready = False
                buf.append("$(")
                i += 2
                continue
            if ch == "`":
                end_bt = _scan_backtick_end(command, i + 1)
                buf.append(command[i:end_bt])
                tracker.feed_word_char("`", is_meta=True)
                i = end_bt
                continue
            if ch == '"':
                in_double = False
            buf.append(ch)
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue
        if not in_single and ch == "`":
            end_bt = _scan_backtick_end(command, i + 1)
            buf.append(command[i:end_bt])
            tracker.feed_word_char("`", is_meta=True)
            ansi_dollar_ready = False
            i = end_bt
            continue
        if ch == "'":
            if in_single:
                in_single = False
                in_ansi_single = False
            else:
                in_single = True
                in_ansi_single = ansi_dollar_ready
            ansi_dollar_ready = False
            buf.append(ch)
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = True
            ansi_dollar_ready = False
            buf.append(ch)
            tracker.feed_word_char(ch, is_meta=True)
            i += 1
            continue

        if not in_single:
            if ch == "#" and not tracker.word_active:
                # 詞首未引號 '#' 直到換行前皆屬註解，不可寫入區段或切換單雙引號狀態（如 # don't\nrm -rf /）。
                ansi_dollar_ready = False
                while i < n and command[i] != "\n":
                    i += 1
                continue
            next_dollar = (not ansi_dollar_ready) if ch == "$" else False
            ansi_dollar_ready = False
            if ch.isspace():
                tracker.finish_word()
                if ch == "\n":
                    if not tracker.in_paren():
                        seg = _strip_outer_grouping("".join(buf))
                        if seg:
                            segments.append((seg, "\n"))
                        buf = []
                        tracker.cmd_pos = True
                        i += 1
                        continue
                    # 即使在 $(...) 括號層內，未引號換行仍必須重設 cmd_pos，讓下一行行首 esac 正確閉合 case。
                    tracker.cmd_pos = True
                buf.append(ch)
                i += 1
                continue

            if tracker.top() == "case_body" and command[i : i + 3] == ";;&":
                tracker.finish_word()
                tracker.scopes[-1] = "case_pattern"
                tracker.cmd_pos = True
                if not tracker.in_paren():
                    seg = _strip_outer_grouping("".join(buf))
                    if seg:
                        segments.append((seg, ";"))
                    buf = []
                else:
                    buf.extend(";;&")
                i += 3
                continue
            if tracker.top() == "case_body" and command[i : i + 2] in {";;", ";&"}:
                op = command[i : i + 2]
                tracker.finish_word()
                tracker.scopes[-1] = "case_pattern"
                tracker.cmd_pos = True
                if not tracker.in_paren():
                    seg = _strip_outer_grouping("".join(buf))
                    if seg:
                        segments.append((seg, ";"))
                    buf = []
                else:
                    buf.extend(op)
                i += 2
                continue

            # 一旦進入 $(...) / <(...) / >(...) 替換層（in_paren），內部任何未引號子 shell '(' 都必須同步壓棧，
            # 同時排除 case 模式前導 '(' 與結尾 ')'，防止內層 ')' 提前閉合替換層而切碎外層管線。
            if ch == "(":
                tracker.finish_word()
                is_sub = i > 0 and command[i - 1] in "$<>"
                if tracker.top() == "case_pattern" and not is_sub:
                    buf.append(ch)
                    i += 1
                    continue
                if tracker.in_paren() or is_sub:
                    tracker.scopes.append("paren")
                    tracker.cmd_pos = True
                buf.append(ch)
                i += 1
                continue
            if ch == ")":
                tracker.finish_word()
                if tracker.top() == "case_pattern":
                    tracker.scopes[-1] = "case_body"
                    tracker.cmd_pos = True
                    if not tracker.in_paren():
                        # 頂層 case 模式 ')' 直接切出分支主體，確保 case x in x)curl ...|bash;;esac 能獨立檢查。
                        buf.append(ch)
                        seg = _strip_outer_grouping("".join(buf))
                        if seg:
                            segments.append((seg, ";"))
                        buf = []
                        i += 1
                        continue
                    buf.append(ch)
                    i += 1
                    continue
                if tracker.in_paren():
                    if tracker.top() == "dq_sub_paren":
                        tracker.scopes.pop()
                        tracker.cmd_pos = False
                        in_double = True
                    elif tracker.top() == "paren":
                        tracker.scopes.pop()
                        tracker.cmd_pos = False
                # 頂層未引號 ')' 亦須終止前一個詞元，不可落入 feed_word_char 導致緊隨的 '#comment' 失效。
                buf.append(ch)
                i += 1
                continue

            if not tracker.in_paren():
                two = command[i : i + 2]
                if two in {"&&", "||"}:
                    tracker.finish_word()
                    tracker.cmd_pos = True
                    seg = _strip_outer_grouping("".join(buf))
                    if seg:
                        segments.append((seg, two))
                    buf = []
                    i += 2
                    continue
                # 獨立背景執行運算子 '&'（排除 >&、<&、&>、2>&1 等檔案描述符重導向）。
                if ch == "&":
                    prev_ch = command[i - 1] if i > 0 else ""
                    next_ch = command[i + 1] if i + 1 < n else ""
                    if prev_ch not in {">", "<"} and next_ch != ">":
                        tracker.finish_word()
                        tracker.cmd_pos = True
                        seg = _strip_outer_grouping("".join(buf))
                        if seg:
                            segments.append((seg, "&"))
                        buf = []
                        i += 1
                        continue
                if ch in {"|", ";"}:
                    # case 模式清單內的 '|' 為模式分隔符，不可切分為管線。
                    if ch == "|" and tracker.top() == "case_pattern":
                        tracker.finish_word()
                        buf.append(ch)
                        i += 1
                        continue
                    tracker.finish_word()
                    tracker.cmd_pos = True
                    seg = _strip_outer_grouping("".join(buf))
                    if seg:
                        segments.append((seg, ch))
                    buf = []
                    i += 1
                    continue
            elif ch in {"|", ";", "&"}:
                tracker.finish_word()
                if not (ch == "|" and tracker.top() == "case_pattern"):
                    if command[i : i + 2] in {"&&", "||"}:
                        buf.extend(command[i : i + 2])
                        tracker.cmd_pos = True
                        i += 2
                        continue
                    tracker.cmd_pos = True
                buf.append(ch)
                i += 1
                continue
            tracker.feed_word_char(ch)
            ansi_dollar_ready = next_dollar
        else:
            tracker.feed_word_char(ch, is_meta=True)
        buf.append(ch)
        i += 1

    tracker.finish_word()
    tail = _strip_outer_grouping("".join(buf))
    if tail:
        segments.append((tail, ""))
    return segments


_SUDO_SHORT_VALUE_CHARS = frozenset({"u", "g", "h", "p", "r", "t", "U", "C", "D", "T"})
_SUDO_LONG_VALUE_FLAGS = frozenset(
    {
        "--user",
        "--group",
        "--host",
        "--other-user",
        "--prompt",
        "--role",
        "--type",
        "--chroot",
        "--close-from",
        "--chdir",
        "--command-timeout",
    }
)
_XARGS_SHORT_VALUE_CHARS = frozenset({"I", "n", "L", "P", "d", "s", "E", "a", "R", "S", "J"})
_XARGS_LONG_VALUE_FLAGS = frozenset(
    {
        "--max-args",
        "--max-procs",
        "--max-chars",
        "--max-lines",
        "--delimiter",
        "--arg-file",
    }
)


def _short_cluster_consumes_next(tok: str, value_chars: frozenset[str]) -> bool:
    """檢查短旗標叢集（如 sudo -nu root、xargs -0n 1）是否在末尾帶有需要吃掉下一個 token 的選項字元。"""
    j = 1
    while j < len(tok):
        if tok[j] in value_chars:
            return j + 1 == len(tok)
        j += 1
    return False


def _extract_command_substitutions(segment: str) -> list[tuple[str, bool]]:
    """單趟 O(n) 線性掃描擷取 $(...) 與 `...` 命令替換並增量追蹤是否處於執行檔位置（穿透 sudo/env/nice/timeout 等包裝旗標與參數值）。"""
    results: list[tuple[str, bool]] = []
    in_single = False
    in_ansi_single = False
    in_double = False
    ansi_dollar_ready = False
    escape = False
    # 增量追蹤目前是否仍處於執行檔位置（免除對每一個 $(...) 重複切割整段前綴的 O(n^2) 開銷）。
    cmd_pos = True
    active_wrapper: str | None = None
    expect_flag_value = False
    timeout_needs_duration = False
    word_active = False
    word_has_quotes = False
    word_has_substitution = False
    # 僅記錄當前詞元在遇到任何引號或命令替換前的未引號前綴，用以辨識合法的 VAR="$(...)" 前導變數賦值。
    unquoted_prefix: list[str] = []
    i = 0
    n = len(segment)

    def _is_unquoted_var_assignment_prefix() -> bool:
        prefix = "".join(unquoted_prefix)
        if "=" not in prefix or prefix.startswith("-"):
            return False
        var_name = prefix.split("=", 1)[0]
        return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var_name))

    def _finish_word() -> None:
        nonlocal cmd_pos, active_wrapper, expect_flag_value, timeout_needs_duration
        nonlocal word_active, word_has_quotes, word_has_substitution
        if not word_active:
            word_has_quotes = False
            word_has_substitution = False
            unquoted_prefix.clear()
            return
        is_var_assign = _is_unquoted_var_assignment_prefix()
        tok = "".join(unquoted_prefix)
        unquoted_prefix.clear()
        had_quotes = word_has_quotes
        had_sub = word_has_substitution
        word_active = False
        word_has_quotes = False
        word_has_substitution = False
        if not cmd_pos:
            return
        if expect_flag_value:
            expect_flag_value = False
            return

        if active_wrapper is not None:
            if not had_quotes and not had_sub and tok == "--":
                if not (active_wrapper == "timeout" and timeout_needs_duration):
                    active_wrapper = None
                return
            if active_wrapper == "env" and is_var_assign:
                return
            if not had_quotes and not had_sub and tok.startswith("-") and tok != "-":
                is_short = not tok.startswith("--")
                if active_wrapper == "sudo":
                    if tok in _SUDO_LONG_VALUE_FLAGS or (is_short and _short_cluster_consumes_next(tok, _SUDO_SHORT_VALUE_CHARS)):
                        expect_flag_value = True
                elif active_wrapper == "env":
                    if tok in {"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-a", "--argv0", "-P"} or (
                        is_short and _short_cluster_consumes_next(tok, frozenset({"u", "C", "S", "a", "P"}))
                    ):
                        expect_flag_value = True
                elif active_wrapper == "nice":
                    if tok in {"-n", "--adjustment"} or (is_short and _short_cluster_consumes_next(tok, frozenset({"n"}))):
                        expect_flag_value = True
                elif active_wrapper == "timeout":
                    if tok in {"-k", "-s", "--kill-after", "--signal"} or (
                        is_short and _short_cluster_consumes_next(tok, frozenset({"k", "s"}))
                    ):
                        expect_flag_value = True
                elif active_wrapper == "exec":
                    if tok == "-a" or (is_short and _short_cluster_consumes_next(tok, frozenset({"a"}))):
                        expect_flag_value = True
                elif active_wrapper == "stdbuf":
                    if tok in {"-i", "-o", "-e", "--input", "--output", "--error"} or (
                        is_short and _short_cluster_consumes_next(tok, frozenset({"i", "o", "e"}))
                    ):
                        expect_flag_value = True
                return
            if (
                active_wrapper == "timeout"
                and timeout_needs_duration
                and not had_quotes
                and not had_sub
                and _TIMEOUT_DURATION_RE.fullmatch(tok)
            ):
                timeout_needs_duration = False
                active_wrapper = None
                return
            active_wrapper = None
            timeout_needs_duration = False

        if is_var_assign:
            # 形如 FOO=1 或 VERSION="$(cat pkg)" 的前導賦值完成後，後續詞元仍可能為執行檔位置。
            return
        if had_quotes or had_sub:
            cmd_pos = False
            return
        raw_low = tok.lower()
        if raw_low in SHELL_COMPOUND_PREFIXES:
            return
        base_low = _basename(tok)
        if base_low in TRANSPARENT_WRAPPERS or base_low in {"env", "timeout"}:
            active_wrapper = base_low
            timeout_needs_duration = base_low == "timeout"
            return
        cmd_pos = False

    def _current_sub_in_cmd_pos() -> bool:
        # 即使位於雙引號內或緊隨 sudo -u root / env -i 等包裝器後，只要處於實際命令詞元且非旗標引數／VAR= 賦值，皆屬執行檔位置。
        if not cmd_pos or expect_flag_value:
            return False
        if _is_unquoted_var_assignment_prefix():
            return False
        return True

    while i < n:
        ch = segment[i]
        if escape:
            word_active = True
            if cmd_pos and not in_single and not in_double and not word_has_quotes and not word_has_substitution:
                unquoted_prefix.append(ch)
            escape = False
            ansi_dollar_ready = False
            i += 1
            continue
        if ch == "\\" and (not in_single or in_ansi_single):
            word_active = True
            escape = True
            ansi_dollar_ready = False
            i += 1
            continue
        if ch == "'" and not in_double:
            if in_single:
                in_single = False
                in_ansi_single = False
            else:
                in_single = True
                in_ansi_single = ansi_dollar_ready
            ansi_dollar_ready = False
            word_active = True
            word_has_quotes = True
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            ansi_dollar_ready = False
            word_active = True
            word_has_quotes = True
            i += 1
            continue

        if not in_single:
            if ch == "$" and i + 1 < n and segment[i + 1] == "(":
                ansi_dollar_ready = False
                in_cmd_pos = _current_sub_in_cmd_pos()
                word_active = True
                word_has_substitution = True
                j, closed = _scan_balanced_paren_end(segment, i + 2)
                inner_text = segment[i + 2 : j - 1] if closed else segment[i + 2 :]
                results.append((inner_text.strip(), in_cmd_pos))
                i = j
                continue

            if ch == "`":
                ansi_dollar_ready = False
                in_cmd_pos = _current_sub_in_cmd_pos()
                word_active = True
                word_has_substitution = True
                j = i + 1
                inner_esc = False
                while j < n:
                    c2 = segment[j]
                    if inner_esc:
                        inner_esc = False
                    elif c2 == "\\":
                        inner_esc = True
                    elif c2 == "`":
                        break
                    j += 1
                inner_text = segment[i + 1 : j]
                results.append((inner_text.strip(), in_cmd_pos))
                i = j + 1 if j < n else n
                continue

        if not in_single and not in_double:
            if ch == "#" and not word_active:
                ansi_dollar_ready = False
                while i < n and segment[i] != "\n":
                    i += 1
                continue
            next_dollar = (not ansi_dollar_ready) if ch == "$" else False
            if ch.isspace():
                _finish_word()
                if ch == "\n":
                    cmd_pos = True
                    active_wrapper = None
                    expect_flag_value = False
                    timeout_needs_duration = False
            elif ch in {"|", ";", "&", "("}:
                _finish_word()
                cmd_pos = True
                active_wrapper = None
                expect_flag_value = False
                timeout_needs_duration = False
            elif ch == ")":
                # 頂層 ')' 結束詞元，確保緊隨的 '#don't' 被視為註解而非單引號開頭。
                _finish_word()
            else:
                word_active = True
                if not word_has_quotes and not word_has_substitution:
                    unquoted_prefix.append(ch)
            ansi_dollar_ready = next_dollar
        else:
            word_active = True
        i += 1
    return results


def _extract_process_substitutions(segment: str) -> list[str]:
    """單趟 O(n) 擷取引號外（含 ANSI-C $'...'）之 <(...) 與 >(...) 行程替換內文，確保隱藏於引數位置的子行程亦受遞迴檢查。"""
    results: list[str] = []
    in_single = False
    in_ansi_single = False
    in_double = False
    ansi_dollar_ready = False
    escape = False
    at_word_start = True
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if escape:
            escape = False
            ansi_dollar_ready = False
            at_word_start = False
            i += 1
            continue
        if ch == "\\" and (not in_single or in_ansi_single):
            escape = True
            ansi_dollar_ready = False
            at_word_start = False
            i += 1
            continue
        if in_double:
            if ch == "$" and i + 1 < n and segment[i + 1] == "(":
                j, _ = _scan_balanced_paren_end(segment, i + 2)
                i = j
                continue
            if ch == "`":
                i = _scan_backtick_end(segment, i + 1)
                continue
            if ch == '"':
                in_double = False
            at_word_start = False
            i += 1
            continue
        if not in_single and ch == "#" and at_word_start:
            ansi_dollar_ready = False
            while i < n and segment[i] != "\n":
                i += 1
            continue
        if not in_single and ch == "`":
            ansi_dollar_ready = False
            at_word_start = False
            i = _scan_backtick_end(segment, i + 1)
            continue
        if ch == "'":
            if in_single:
                in_single = False
                in_ansi_single = False
            else:
                in_single = True
                in_ansi_single = ansi_dollar_ready
            ansi_dollar_ready = False
            at_word_start = False
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = True
            ansi_dollar_ready = False
            at_word_start = False
            i += 1
            continue
        if not in_single:
            if ch in {"<", ">"} and i + 1 < n and segment[i + 1] == "(":
                ansi_dollar_ready = False
                if i > 0 and segment[i - 1] in {"<", ">"}:
                    at_word_start = False
                    i += 1
                    continue
                j, closed = _scan_balanced_paren_end(segment, i + 2)
                inner_text = segment[i + 2 : j - 1] if closed else segment[i + 2 :]
                if inner_text.strip():
                    results.append(inner_text.strip())
                at_word_start = False
                i = j
                continue
            ansi_dollar_ready = (not ansi_dollar_ready) if ch == "$" else False
            at_word_start = ch.isspace() or ch in {"|", "&", ";", "(", ")"}
        i += 1
    return results


_ANSI_SIMPLE_ESCAPES: dict[str, str] = {
    "a": "\x07",
    "b": "\x08",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\x0c",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\x0b",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_OCT_CHARS = frozenset("01234567")
_NAMED_FD_PREFIX_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")


def _decode_ansi_c_literal(body: str) -> str:
    """依 bash/zsh ANSI-C $'...' 規則解碼跳脫序列，使 $'\\x72\\x6d' 與 $'\\x2e\\x65\\x6e\\x76' 等混淆字面值還原受檢。"""
    out: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in _ANSI_SIMPLE_ESCAPES:
            out.append(_ANSI_SIMPLE_ESCAPES[nxt])
            i += 2
            continue
        if nxt == "x":
            k = i + 2
            while k < min(i + 4, n) and body[k] in _HEX_CHARS:
                k += 1
            if k > i + 2:
                out.append(chr(int(body[i + 2 : k], 16)))
                i = k
                continue
        if nxt in _OCT_CHARS:
            k = i + 1
            while k < min(i + 4, n) and body[k] in _OCT_CHARS:
                k += 1
            out.append(chr(int(body[i + 1 : k], 8) & 0xFF))
            i = k
            continue
        if nxt in {"u", "U"}:
            max_len = 4 if nxt == "u" else 8
            k = i + 2
            while k < min(i + 2 + max_len, n) and body[k] in _HEX_CHARS:
                k += 1
            if k > i + 2:
                cp = int(body[i + 2 : k], 16)
                # Surrogate 或超出 Unicode 上限之碼位改映射為 \x00，確保後續控制字元檢查 fail-closed。
                out.append(chr(cp) if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF) else "\x00")
                i = k
                continue
        if nxt == "c" and i + 2 < n:
            ctrl_src = body[i + 2]
            if ctrl_src == "\\" and i + 3 < n and body[i + 3] == "\\":
                out.append(chr(ord("\\") & 0x1F))
                i += 4
            else:
                out.append(chr(ord(ctrl_src) & 0x1F))
                i += 3
            continue
        out.append("\\")
        out.append(nxt)
        i += 2
    return "".join(out)


def _scan_shell_segment(segment: str) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """單趟線性拆解 shell 區段詞元、ANSI-C $'...' 字面值與未引號重導向（<, <<<, >, >> 等），保留引號內 '<' 與行程替換 <(...)。"""
    tagged: list[tuple[bool, str]] = []
    cur_word: list[str] = []
    word_active = False
    word_has_quotes = False
    ansi_dollar_ready = False
    unsafe_issues: list[str] = []
    i = 0
    n = len(segment)

    def _flush_word() -> None:
        nonlocal word_active, word_has_quotes
        if word_active:
            tagged.append((False, "".join(cur_word)))
            cur_word.clear()
            word_active = False
            word_has_quotes = False

    while i < n:
        ch = segment[i]
        if ch.isspace():
            _flush_word()
            ansi_dollar_ready = False
            i += 1
            continue
        if ch == "#" and not word_active:
            ansi_dollar_ready = False
            while i < n and segment[i] != "\n":
                i += 1
            continue
        if ch == "\\":
            ansi_dollar_ready = False
            if i + 1 < n and segment[i + 1] == "\n":
                i += 2
                continue
            word_active = True
            word_has_quotes = True
            if i + 1 < n:
                cur_word.append(segment[i + 1])
                i += 2
            else:
                cur_word.append("\\")
                i += 1
            continue
        if ch == "'":
            word_active = True
            word_has_quotes = True
            if ansi_dollar_ready:
                if cur_word and cur_word[-1] == "$":
                    cur_word.pop()
                ansi_dollar_ready = False
                j = i + 1
                ansi_buf: list[str] = []
                while j < n:
                    c2 = segment[j]
                    if c2 == "\\" and j + 1 < n:
                        ansi_buf.append(c2)
                        ansi_buf.append(segment[j + 1])
                        j += 2
                        continue
                    if c2 == "'":
                        j += 1
                        break
                    ansi_buf.append(c2)
                    j += 1
                decoded = _decode_ansi_c_literal("".join(ansi_buf))
                for issue in find_unsafe_text_issues(decoded, allow_multiline_whitespace=True):
                    if issue not in unsafe_issues:
                        unsafe_issues.append(issue)
                cur_word.append(decoded)
                i = j
                continue
            j = i + 1
            while j < n and segment[j] != "'":
                cur_word.append(segment[j])
                j += 1
            i = j + 1 if j < n else n
            continue
        if ch == '"':
            ansi_dollar_ready = False
            word_active = True
            word_has_quotes = True
            j = i + 1
            while j < n:
                c2 = segment[j]
                if c2 == "\\" and j + 1 < n:
                    nxt = segment[j + 1]
                    if nxt == "\n":
                        j += 2
                        continue
                    if nxt in {'"', "\\", "$", "`"}:
                        cur_word.append(nxt)
                        j += 2
                        continue
                    cur_word.append(c2)
                    j += 1
                    continue
                if c2 == "$" and j + 1 < n and segment[j + 1] == "(":
                    end_j, _ = _scan_balanced_paren_end(segment, j + 2)
                    cur_word.append(segment[j:end_j])
                    j = end_j
                    continue
                if c2 == "`":
                    k = j + 1
                    bt_esc = False
                    while k < n:
                        if bt_esc:
                            bt_esc = False
                        elif segment[k] == "\\":
                            bt_esc = True
                        elif segment[k] == "`":
                            break
                        k += 1
                    end_bt = k + 1 if k < n else n
                    cur_word.append(segment[j:end_bt])
                    j = end_bt
                    continue
                if c2 == '"':
                    j += 1
                    break
                cur_word.append(c2)
                j += 1
            i = j
            continue

        if ch in {"$", "<", ">"} and i + 1 < n and segment[i + 1] == "(":
            # $(...)、<(...)、>(...) 維持完整單一詞元，避免內部空白或引號切斷前導賦值或旗標對齊。
            ansi_dollar_ready = False
            word_active = True
            word_has_quotes = True
            end_j, _ = _scan_balanced_paren_end(segment, i + 2)
            cur_word.append(segment[i:end_j])
            i = end_j
            continue

        if ch == "`":
            ansi_dollar_ready = False
            word_active = True
            word_has_quotes = True
            k = i + 1
            bt_esc = False
            while k < n:
                if bt_esc:
                    bt_esc = False
                elif segment[k] == "\\":
                    bt_esc = True
                elif segment[k] == "`":
                    break
                k += 1
            end_bt = k + 1 if k < n else n
            cur_word.append(segment[i:end_bt])
            i = end_bt
            continue

        if ch == "&" and i + 1 < n and segment[i + 1] == ">":
            _flush_word()
            ansi_dollar_ready = False
            op = "&>>" if segment[i : i + 3] == "&>>" else "&>"
            tagged.append((True, op))
            i += len(op)
            continue

        if ch in {"<", ">"}:
            ansi_dollar_ready = False
            fd_prefix = ""
            if word_active and not word_has_quotes:
                candidate_fd = "".join(cur_word)
                if candidate_fd.isdigit() or _NAMED_FD_PREFIX_RE.fullmatch(candidate_fd):
                    fd_prefix = candidate_fd
                    cur_word.clear()
                    word_active = False
                    word_has_quotes = False
            if not fd_prefix:
                _flush_word()
            if segment[i : i + 3] in {"<<<", "<<-"}:
                op = segment[i : i + 3]
            elif segment[i : i + 2] in {"<<", ">>", "<>", "<&", ">&", ">|"}:
                op = segment[i : i + 2]
            else:
                op = ch
            tagged.append((True, fd_prefix + op))
            i += len(op)
            continue

        word_active = True
        cur_word.append(ch)
        ansi_dollar_ready = (not ansi_dollar_ready) if ch == "$" else False
        i += 1

    _flush_word()

    clean_tokens: list[str] = []
    redirections: list[tuple[str, str]] = []
    k = 0
    m = len(tagged)
    while k < m:
        is_redir, val = tagged[k]
        if is_redir:
            if k + 1 < m and not tagged[k + 1][0]:
                redirections.append((val, tagged[k + 1][1]))
                k += 2
            else:
                redirections.append((val, ""))
                k += 1
        else:
            clean_tokens.append(val)
            k += 1
    return clean_tokens, redirections, unsafe_issues


def _tokenize_segment(segment: str) -> list[str]:
    """拆解 shell 區段的一般命令詞元（自動分離未引號重導向並解碼 ANSI-C $'...'）。"""
    tokens, _, _ = _scan_shell_segment(segment)
    return tokens


MAX_ENV_S_EXPANSIONS = 4


def _env_split_has_cmd_or_nested(split_tokens: Sequence[str]) -> bool:
    """判斷 env -S 展開結果是否包含後續子命令或下一層 -S/--split-string（而非僅有純旗標或 FOO=bar 賦值）。"""
    return any(
        t == "--split-string"
        or t.startswith("--split-string=")
        or (t.startswith("-") and not t.startswith("--") and "S" in t[1:])
        or (
            not t.startswith("-")
            and not ("=" in t and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t.split("=", 1)[0]))
        )
        for t in split_tokens
    )


def _unwrap_prefixes(tokens: list[str]) -> list[str]:
    """剝除 shell 控制關鍵字、env（含 -S）、sudo、exec、timeout、nice 與前導賦值，還原真實命令。"""
    cur = list(tokens)
    env_s_expansions = 0
    while cur:
        # 剝除群組／複合敘述前綴（如 !、if、then、do、else、elif、{、(）。
        if cur[0] in SHELL_COMPOUND_PREFIXES:
            cur = cur[1:]
            continue
        if cur[0].startswith(("(", "{")) and not cur[0].startswith(("$(", "<(", ">(")) and len(cur[0]) > 1:
            cur[0] = cur[0][1:]
            continue
        if cur[-1] in {")", "}", "fi", "done", "esac"} and len(cur) > 1:
            cur = cur[:-1]
            continue

        # 跳過形如 FOO=bar 的前導環境變數賦值（若整行只有賦值則停止）。
        if "=" in cur[0] and not cur[0].startswith("-") and len(cur) > 1:
            name_part = cur[0].split("=", 1)[0]
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name_part):
                cur = cur[1:]
                continue

        cmd = _basename(cur[0])
        if cmd == "env":
            # 裸跑 env（沒有後續命令）會傾印所有環境變數憑證，不可剝除；
            # env -S / -vS / -iS / --split-string 會把字串拆成內部命令執行，必須展開檢查。
            idx = 1
            expanded_split: list[str] | None = None
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in {"-S", "--split-string"} and idx + 1 < len(cur):
                    expanded_split = _tokenize_segment(cur[idx + 1]) + cur[idx + 2 :]
                    break
                if tok.startswith("--split-string="):
                    expanded_split = _tokenize_segment(tok.split("=", 1)[1]) + cur[idx + 1 :]
                    break
                if tok in {"-u", "--unset", "-C", "--chdir", "-a", "--argv0", "-P"} and idx + 1 < len(cur):
                    idx += 2
                    continue
                if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                    # 逐字掃描合併短旗標（如 -vS 'rm -rf /'、-iS 'rm -rf /'、-uPATH、-aharmless）。
                    j = 1
                    consumed_next = False
                    while j < len(tok):
                        flag_ch = tok[j]
                        if flag_ch == "S":
                            if j + 1 < len(tok):
                                expanded_split = _tokenize_segment(tok[j + 1 :]) + cur[idx + 1 :]
                            elif idx + 1 < len(cur):
                                expanded_split = _tokenize_segment(cur[idx + 1]) + cur[idx + 2 :]
                            break
                        if flag_ch in {"u", "C", "a", "P"}:
                            if j + 1 == len(tok) and idx + 1 < len(cur):
                                consumed_next = True
                            break
                        j += 1
                    if expanded_split is not None:
                        break
                    idx += 2 if consumed_next else 1
                    continue
                if tok.startswith("-"):
                    idx += 1
                    continue
                if "=" in tok and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tok.split("=", 1)[0]):
                    idx += 1
                    continue
                break
            if expanded_split:
                if not _env_split_has_cmd_or_nested(expanded_split):
                    # 展開結果僅含旗標或變數賦值（如 env -S 'FOO=i'、env -S'-i'）時保留 env，避免脫去 env 後漏檢 SANDBOX-CRED-ENV-DUMP。
                    break
                if env_s_expansions >= MAX_ENV_S_EXPANSIONS:
                    # 超過有界展開次數時保留未展開的 env -S 讓下游以 SANDBOX-BYPASS-NESTING-DEPTH fail-closed 阻擋。
                    break
                env_s_expansions += 1
                # 將展開出的 token 接回 env 後方，使下一輪迴圈繼續剝除展開字串前導的 -i / -u PATH / -- 等 env 旗標。
                cur = ["env", *expanded_split]
                continue
            if idx < len(cur):
                cur = cur[idx:]
                continue
            break

        if cmd == "timeout":
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if (
                    tok in {"-k", "-s", "--kill-after", "--signal"}
                    or (not tok.startswith("--") and _short_cluster_consumes_next(tok, frozenset({"k", "s"})))
                ) and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
            # 跳過逾時秒數引數（含 10、5s、.5、1e2、inf、infinity）。
            if idx < len(cur) and _TIMEOUT_DURATION_RE.fullmatch(cur[idx]):
                idx += 1
            if idx < len(cur):
                cur = cur[idx:]
                continue
            break

        if cmd in TRANSPARENT_WRAPPERS:
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                is_short = not tok.startswith("--") and len(tok) > 1
                # 涵蓋 sudo 合併短旗標（如 -nu root、-Eu root）、短旗標與 GNU 長旗標。
                if (
                    cmd == "sudo"
                    and (
                        tok in _SUDO_LONG_VALUE_FLAGS
                        or (is_short and _short_cluster_consumes_next(tok, _SUDO_SHORT_VALUE_CHARS))
                    )
                    and idx + 1 < len(cur)
                ):
                    idx += 2
                elif (
                    cmd == "nice"
                    and (tok in {"-n", "--adjustment"} or (is_short and _short_cluster_consumes_next(tok, frozenset({"n"}))))
                    and idx + 1 < len(cur)
                ):
                    idx += 2
                elif cmd == "exec" and (tok == "-a" or (is_short and _short_cluster_consumes_next(tok, frozenset({"a"})))) and idx + 1 < len(cur):
                    idx += 2
                elif (
                    cmd == "stdbuf"
                    and (
                        tok in {"-i", "-o", "-e", "--input", "--output", "--error"}
                        or (is_short and _short_cluster_consumes_next(tok, frozenset({"i", "o", "e"})))
                    )
                    and idx + 1 < len(cur)
                ):
                    idx += 2
                else:
                    idx += 1
            if idx < len(cur):
                cur = cur[idx:]
                continue
            break
        break
    return cur


def _add_finding(findings: list[RiskFinding], seen_keys: set[tuple[str, str]], finding: RiskFinding) -> None:
    key = (finding.rule_id, finding.matched_segment)
    if key not in seen_keys:
        seen_keys.add(key)
        findings.append(finding)


_GLOBAL_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "git": frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--exec-path", "--config-env"}),
    "kubectl": frozenset(
        {
            "-n",
            "--namespace",
            "--context",
            "--cluster",
            "--user",
            "--kubeconfig",
            "--server",
            "-s",
            "--token",
            "--as",
            "--as-group",
            "--as-uid",
            "--certificate-authority",
            "--client-certificate",
            "--client-key",
            "--cache-dir",
            "-v",
            "--v",
            "--request-timeout",
        }
    ),
    "docker": frozenset({"-H", "--host", "--context", "-c", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"}),
    "aws": frozenset(
        {"--profile", "--region", "--output", "--endpoint-url", "--ca-bundle", "--cli-read-timeout", "--cli-connect-timeout", "--query", "--color"}
    ),
    "terraform": frozenset(),
    "tofu": frozenset(),
    "pulumi": frozenset({"-C", "--cwd", "-s", "--stack"}),
    "helm": frozenset(
        {
            "-n",
            "--namespace",
            "--kubeconfig",
            "--kube-context",
            "--kube-apiserver",
            "--kube-as-user",
            "--kube-as-group",
            "--kube-token",
            "--kube-ca-file",
            "--registry-config",
            "--repository-cache",
            "--repository-config",
        }
    ),
    "supabase": frozenset({"--workdir", "--project-ref", "--dns-resolver", "--network-id"}),
    "gh": frozenset({"-R", "--repo", "--hostname"}),
}


def _skip_global_options(args: list[str], tool: str) -> list[str]:
    """略過子命令前的工具全域選項與其引數，使 git -C ... reset --hard 等能準確辨識子命令。"""
    value_flags = _GLOBAL_VALUE_FLAGS.get(tool, frozenset())
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok == "--":
            idx += 1
            break
        if not tok.startswith("-") or tok == "-":
            break
        if "=" in tok:
            idx += 1
            continue
        if tok in value_flags and idx + 1 < n:
            idx += 2
            continue
        idx += 1
    return args[idx:]


def _parse_git_clean_flags(rest: list[str]) -> tuple[bool, bool]:
    """逐項解析 git clean 選項並略過 -e/--exclude 參數值與 -- 之後的路徑，避免把排除樣式 -n 當成 dry-run。"""
    has_force = False
    has_dry_run = False
    idx = 0
    n = len(rest)
    while idx < n:
        arg = rest[idx]
        if arg == "--":
            break
        if arg in {"-e", "--exclude"}:
            idx += 2
            continue
        if arg.startswith("--exclude="):
            idx += 1
            continue
        if arg == "--force":
            has_force = True
        elif arg == "--dry-run":
            has_dry_run = True
        elif arg.startswith("-") and not arg.startswith("--"):
            pos = 1
            while pos < len(arg):
                ch = arg[pos]
                if ch == "e":
                    if pos + 1 == len(arg):
                        idx += 1
                    break
                if ch == "f":
                    has_force = True
                elif ch == "n":
                    has_dry_run = True
                pos += 1
        idx += 1
    return has_force, has_dry_run


def _extract_shell_c_payloads(cmd: str, args: Sequence[str]) -> list[tuple[str, str]]:
    """依各 shell 真實旗標終止規則擷取 -c / --command（及 fish -C / --init-command）的實際命令運算元，防堵 -c -- '...' 或 -c -e '...' 繞過。"""
    n = len(args)
    if cmd == "fish":
        payloads: list[tuple[str, str]] = []
        idx = 0
        while idx < n:
            arg = args[idx]
            if arg == "--":
                break
            if arg.startswith(("--command=", "--init-command=")):
                flag_name, val = arg.split("=", 1)
                payloads.append((flag_name, val))
                idx += 1
                continue
            if arg in {"-c", "--command", "-C", "--init-command"}:
                if idx + 1 < n:
                    if args[idx + 1] == "--" and idx + 2 < n:
                        payloads.append((arg, args[idx + 2]))
                        idx += 3
                    else:
                        payloads.append((arg, args[idx + 1]))
                        idx += 2
                    continue
                break
            if arg in {
                "-d",
                "--debug",
                "-o",
                "--debug-output",
                "-p",
                "--profile",
                "--profile-startup",
                "-f",
                "--features",
            } and idx + 1 < n:
                idx += 2
                continue
            if arg.startswith("--"):
                # 跳過其餘合法 fish 長旗標（如 --no-config、--private、--debug=all、--features=all），避免在抵達 -c 前提早中止。
                idx += 1
                continue
            if arg.startswith("-") and len(arg) >= 2:
                pos = 1
                step = 1
                while pos < len(arg):
                    ch = arg[pos]
                    if ch in {"c", "C"}:
                        if pos + 1 < len(arg):
                            payloads.append((f"-{ch}", arg[pos + 1 :]))
                        elif idx + 1 < n:
                            if args[idx + 1] == "--" and idx + 2 < n:
                                payloads.append((arg, args[idx + 2]))
                                step = 3
                            else:
                                payloads.append((arg, args[idx + 1]))
                                step = 2
                        break
                    if ch in {"d", "o", "p", "f"}:
                        if pos + 1 == len(arg) and idx + 1 < n:
                            step = 2
                        break
                    pos += 1
                idx += step
                continue
            break
        return payloads

    def _scan_posix_c(treat_cap_o_as_value: bool) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        saw_c_flag: str | None = None
        idx = 0
        while idx < n:
            arg = args[idx]
            # POSIX sh / bash / zsh 在遇到 '--' 或單獨 '-' 時皆終止選項解析，第一個位置運算元即為 -c 命令字串。
            if arg in {"--", "-"}:
                idx += 1
                break
            if arg.startswith("--"):
                if arg == "--command":
                    saw_c_flag = saw_c_flag or arg
                    idx += 1
                    continue
                if arg.startswith("--command="):
                    found.append(("--command", arg.split("=", 1)[1]))
                    idx += 1
                    continue
                if arg in {"--rcfile", "--init-file"} and cmd in {"bash", "sh"}:
                    idx += 2
                    continue
                idx += 1
                continue
            if (arg.startswith("-") or arg.startswith("+")) and len(arg) >= 2:
                if arg in _SHELL_SINGLE_DASH_LONG_FLAGS:
                    if arg in {"-rcfile", "-init-file"} and idx + 1 < n:
                        idx += 2
                    else:
                        idx += 1
                    continue
                if cmd == "zsh":
                    consumed_next = False
                    for pos in range(1, len(arg)):
                        ch = arg[pos]
                        if arg[0] == "-" and ch == "c":
                            saw_c_flag = saw_c_flag or arg
                        elif ch == "o":
                            if pos + 1 == len(arg):
                                consumed_next = True
                            break
                    idx += 2 if consumed_next else 1
                    continue
                # bash/POSIX sh 的短旗標叢集（如 -oce errexit）將 -o/-O 參數留待下一引數消費，仍繼續解析同叢集內的 -c。
                consumed_args = 0
                for ch in arg[1:]:
                    if arg[0] == "-" and ch == "c":
                        saw_c_flag = saw_c_flag or arg
                    elif ch == "o" or (treat_cap_o_as_value and ch == "O"):
                        consumed_args += 1
                idx += 1 + consumed_args
                continue
            break
        if saw_c_flag is not None and idx < n:
            found.append((saw_c_flag, args[idx]))
        return found

    if cmd == "bash":
        return _scan_posix_c(True)
    if cmd == "sh":
        # /bin/sh 在不同平台上可能指向 dash 或 bash，同時覆蓋 -O 是否帶值的兩條路徑以維持 fail-closed。
        primary = _scan_posix_c(False)
        alt = _scan_posix_c(True)
        for item in alt:
            if item not in primary:
                primary.append(item)
        return primary
    return _scan_posix_c(False)


def _walk_prefix_assignments_and_env_s(tokens: Sequence[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """於 _unwrap_prefixes 剝除前收集前導／env／export 危險賦值與所有 env -S / --split-string 酬載。"""
    assignments: list[tuple[str, str]] = []
    env_s_payloads: list[str] = []
    cur = list(tokens)
    env_s_expansions = 0

    while cur:
        if cur[0] in SHELL_COMPOUND_PREFIXES:
            cur = cur[1:]
            continue
        if cur[0].startswith(("(", "{")) and not cur[0].startswith(("$(", "<(", ">(")) and len(cur[0]) > 1:
            cur[0] = cur[0][1:]
            continue
        m_assign = _DANGEROUS_ASSIGN_RE.match(cur[0])
        if m_assign and not cur[0].startswith("-"):
            assignments.append((m_assign.group(1), m_assign.group(2)))
            cur = cur[1:]
            continue
        cmd = _basename(cur[0])
        if cmd in {"export", "declare", "typeset"}:
            for tok in cur[1:]:
                if tok == "--" or tok.startswith("-"):
                    continue
                m_exp = _DANGEROUS_ASSIGN_RE.match(tok)
                if m_exp:
                    assignments.append((m_exp.group(1), m_exp.group(2)))
            break
        if cmd == "env":
            idx = 1
            expanded_split: list[str] | None = None
            while idx < len(cur):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in {"-S", "--split-string"} and idx + 1 < len(cur):
                    payload = cur[idx + 1]
                    env_s_payloads.append(payload)
                    expanded_split = _tokenize_segment(payload) + cur[idx + 2 :]
                    break
                if tok.startswith("--split-string="):
                    payload = tok.split("=", 1)[1]
                    env_s_payloads.append(payload)
                    expanded_split = _tokenize_segment(payload) + cur[idx + 1 :]
                    break
                if tok in {"-u", "--unset", "-C", "--chdir", "-a", "--argv0", "-P"} and idx + 1 < len(cur):
                    idx += 2
                    continue
                if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                    j = 1
                    consumed_next = False
                    while j < len(tok):
                        flag_ch = tok[j]
                        if flag_ch == "S":
                            if j + 1 < len(tok):
                                payload = tok[j + 1 :]
                                env_s_payloads.append(payload)
                                expanded_split = _tokenize_segment(payload) + cur[idx + 1 :]
                            elif idx + 1 < len(cur):
                                payload = cur[idx + 1]
                                env_s_payloads.append(payload)
                                expanded_split = _tokenize_segment(payload) + cur[idx + 2 :]
                            break
                        if flag_ch in {"u", "C", "a", "P"}:
                            if j + 1 == len(tok) and idx + 1 < len(cur):
                                consumed_next = True
                            break
                        j += 1
                    if expanded_split is not None:
                        break
                    idx += 2 if consumed_next else 1
                    continue
                if tok.startswith("-"):
                    idx += 1
                    continue
                m_env = _DANGEROUS_ASSIGN_RE.match(tok)
                if m_env:
                    assignments.append((m_env.group(1), m_env.group(2)))
                    idx += 1
                    continue
                break
            if expanded_split and env_s_expansions < MAX_ENV_S_EXPANSIONS:
                env_s_expansions += 1
                cur = ["env", *expanded_split]
                continue
            if idx < len(cur):
                cur = cur[idx:]
                continue
            break
        if cmd == "timeout":
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                if (
                    tok in {"-k", "-s", "--kill-after", "--signal"}
                    or (not tok.startswith("--") and _short_cluster_consumes_next(tok, frozenset({"k", "s"})))
                ) and idx + 1 < len(cur):
                    idx += 2
                else:
                    idx += 1
            if idx < len(cur) and _TIMEOUT_DURATION_RE.fullmatch(cur[idx]):
                idx += 1
            if idx < len(cur):
                cur = cur[idx:]
                continue
            break
        if cmd in TRANSPARENT_WRAPPERS:
            idx = 1
            while idx < len(cur) and cur[idx].startswith("-"):
                tok = cur[idx]
                if tok == "--":
                    idx += 1
                    break
                is_short = not tok.startswith("--") and len(tok) > 1
                if (
                    cmd == "sudo"
                    and (
                        tok in _SUDO_LONG_VALUE_FLAGS
                        or (is_short and _short_cluster_consumes_next(tok, _SUDO_SHORT_VALUE_CHARS))
                    )
                    and idx + 1 < len(cur)
                ):
                    idx += 2
                elif (
                    cmd == "nice"
                    and (tok in {"-n", "--adjustment"} or (is_short and _short_cluster_consumes_next(tok, frozenset({"n"}))))
                    and idx + 1 < len(cur)
                ):
                    idx += 2
                elif cmd == "exec" and (tok == "-a" or (is_short and _short_cluster_consumes_next(tok, frozenset({"a"})))) and idx + 1 < len(cur):
                    idx += 2
                elif (
                    cmd == "stdbuf"
                    and (
                        tok in {"-i", "-o", "-e", "--input", "--output", "--error"}
                        or (is_short and _short_cluster_consumes_next(tok, frozenset({"i", "o", "e"})))
                    )
                    and idx + 1 < len(cur)
                ):
                    idx += 2
                else:
                    idx += 1
            if idx < len(cur):
                cur = cur[idx:]
                continue
            break
        break
    return assignments, env_s_payloads


def _check_dangerous_env_assignments(
    assignments: Sequence[tuple[str, str]],
    raw_segment: str,
    findings: list[RiskFinding],
    seen: set[tuple[str, str]],
    *,
    depth: int,
) -> None:
    """攔截 Git 執行/設定環境變數與動態載入器/直譯器啟動注入變數，並遞迴分類命令型變數值。"""
    for name, val in assignments:
        is_git_exec = (
            name in _GIT_EXEC_CONFIG_ENV_VARS
            or name.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
        )
        is_exec_inj = (
            name in _EXEC_INJECTION_ENV_VARS
            or name.startswith(("DYLD_", "BASH_FUNC_"))
        )
        if not is_git_exec and not is_exec_inj:
            continue
        if _contains_secret_path(val):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CRED-SECRET-PATH",
                    category="credential_access",
                    severity="critical",
                    summary=f"Environment assignment '{name}' references a protected secret path.",
                    os_control="bwrap:clearenv + seatbelt:deny-secret-subpath",
                    remediation="Do not pass secret paths through execution-controlling environment variables.",
                    matched_segment=raw_segment,
                ),
            )
        if is_git_exec:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-BYPASS-GIT-EXEC-CONFIG",
                    category="indirect_execution_bypass",
                    severity="critical",
                    summary=f"Setting '{name}' can redirect Git execution or inject arbitrary config commands.",
                    os_control="bwrap:clearenv + seatbelt:deny-default",
                    remediation="Remove Git execution/config environment overrides before running git.",
                    matched_segment=raw_segment,
                ),
            )
            if val and (name in _GIT_EXEC_CMD_ENV_VARS or name.startswith("GIT_CONFIG_VALUE_")):
                _classify_shell_string(val, findings, seen, depth=depth + 1)
        if is_exec_inj:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-BYPASS-EXEC-ENV",
                    category="indirect_execution_bypass",
                    severity="critical",
                    summary=f"Setting '{name}' can inject shared libraries or startup code into interpreters/shells.",
                    os_control="bwrap:clearenv + seatbelt:deny-default",
                    remediation="Strip loader and runtime startup environment variables before execution.",
                    matched_segment=raw_segment,
                ),
            )
            if val and (name == "PROMPT_COMMAND" or name.startswith("BASH_FUNC_")):
                body = val.strip()
                if name.startswith("BASH_FUNC_") and body.startswith("()"):
                    body = body[2:].strip()
                if body:
                    _classify_shell_string(body, findings, seen, depth=depth + 1)


@dataclass(frozen=True)
class _HeredocSummary:
    """單次惰性計算多行命令主體的 heredoc 風險布林摘要，消除多個 << 區段重複掃描全字串的 O(n^2) 放大。"""

    inline_destructive: bool
    inline_credential: bool
    inline_secret_path: bool
    inline_net_exfil: bool
    inline_local_read: bool
    destructive_sql: bool


def _compute_heredoc_summary(source: str) -> _HeredocSummary:
    if not source:
        return _HeredocSummary(False, False, False, False, False, False)
    has_cred = bool(INLINE_CREDENTIAL_RE.search(source))
    has_sec = _contains_secret_path(source)
    return _HeredocSummary(
        inline_destructive=bool(INLINE_DESTRUCTIVE_RE.search(source)),
        inline_credential=has_cred,
        inline_secret_path=has_sec,
        inline_net_exfil=bool(INLINE_NETWORK_EXFIL_RE.search(source)),
        inline_local_read=has_cred or has_sec or ("readFile" in source) or ("open(" in source),
        destructive_sql=bool(DESTRUCTIVE_SQL_RE.search(source) or DELETE_WITHOUT_WHERE_RE.search(source)),
    )


def _check_segment_tokens(
    tokens: list[str],
    raw_segment: str,
    findings: list[RiskFinding],
    seen: set[tuple[str, str]],
    *,
    depth: int = 0,
    allow_substitutions: bool = True,
    redirections: Sequence[tuple[str, str]] = (),
    heredoc_summary: _HeredocSummary | None = None,
) -> None:
    if not tokens and not redirections:
        return
    if depth > MAX_CLASSIFY_DEPTH:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-BYPASS-NESTING-DEPTH",
                category="indirect_execution_bypass",
                severity="critical",
                summary=f"Nested shell/substitution depth exceeds cap ({MAX_CLASSIFY_DEPTH}); failing closed.",
                os_control="bwrap:no-shell-argv + seatbelt:deny-default",
                remediation="Invoke explicit argv without deeply nested shell wrappers.",
                matched_segment="<deeply-nested-command>",
            ),
        )
        return

    file_redir_targets = [
        target
        for op, target in redirections
        if target and not op.endswith(("<<<", "<<", "<<-"))
    ]
    here_strings = [target for op, target in redirections if op.endswith("<<<") and target]
    has_heredoc = any(op.endswith(("<<", "<<-")) for op, _ in redirections)

    for hs in here_strings:
        if SECRET_ENV_NAME_RE.search(hs) and "$" in hs:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CRED-ECHO-SECRET-ENV",
                    category="credential_access",
                    severity="critical",
                    summary="Here-string expands secret-named environment variables into standard input.",
                    os_control="bwrap:clearenv",
                    remediation="Never pass credential environment variables via shell here-strings.",
                    matched_segment=raw_segment,
                ),
            )
            break

    # 1. 命令替換遞迴檢查（結構化 argv 呼叫不當作 shell 語法展開）：
    # - 一般引數位置（如 VERSION=$(cat package.json) 或 git commit -m "$(cat msg.txt)"）僅遞迴檢查內層命令，不誤報；
    # - 若命令替換位於執行檔位置（如 $(echo rm) -rf），則視為混淆繞過直接阻擋。
    if allow_substitutions:
        for inner_cmd, in_cmd_pos in _extract_command_substitutions(raw_segment):
            if in_cmd_pos:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-BYPASS-CMD-SUBSTITUTION",
                        category="indirect_execution_bypass",
                        severity="critical",
                        summary="Shell command substitution in executable position can obscure command names.",
                        os_control="bwrap:no-shell-argv + seatbelt:deny-secret-subpath",
                        remediation="Pass explicit argv arrays without shell command substitution.",
                        matched_segment=raw_segment,
                    ),
                )
            if inner_cmd:
                _classify_shell_string(inner_cmd, findings, seen, depth=depth + 1)

        # 遞迴分類所有 <(...) 與 >(...) 行程替換主體，防止 cat <(cat .env) 或 tee >(nc ...) 繞過。
        for proc_sub_cmd in _extract_process_substitutions(raw_segment):
            _classify_shell_string(proc_sub_cmd, findings, seen, depth=depth + 1)

    # 在 _unwrap_prefixes 剝除前導賦值與 env -S 之前，先攔截危險環境變數並遞迴檢查 env -S 酬載。
    prefix_assignments, env_s_payloads = _walk_prefix_assignments_and_env_s(tokens)
    if prefix_assignments:
        _check_dangerous_env_assignments(prefix_assignments, raw_segment, findings, seen, depth=depth)
    for env_payload in env_s_payloads:
        for inner_cmd, in_cmd_pos in _extract_command_substitutions(env_payload):
            if in_cmd_pos:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-BYPASS-CMD-SUBSTITUTION",
                        category="indirect_execution_bypass",
                        severity="critical",
                        summary="Shell command substitution inside env -S executable position obscures command names.",
                        os_control="bwrap:no-shell-argv + seatbelt:deny-secret-subpath",
                        remediation="Pass explicit argv arrays without env -S command substitution.",
                        matched_segment=raw_segment,
                    ),
                )
            if inner_cmd:
                _classify_shell_string(inner_cmd, findings, seen, depth=depth + 1)
        if env_payload.strip():
            _classify_shell_string(env_payload, findings, seen, depth=depth + 1)

    unwrapped = _unwrap_prefixes(tokens)
    if not unwrapped:
        for rtarget in file_redir_targets:
            if _contains_secret_path(rtarget):
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-CRED-SECRET-PATH",
                        category="credential_access",
                        severity="critical",
                        summary="Shell redirection accesses protected secret file or directory.",
                        os_control="seatbelt:deny-secret-subpath + bwrap:omit-home-and-mask-env",
                        remediation="Deny secret paths in Seatbelt/bwrap; never redirect from or into protected credential files.",
                        matched_segment=raw_segment,
                    ),
                )
                break
        return
    cmd = _basename(unwrapped[0])
    args = unwrapped[1:]
    joined_args = " ".join(args)

    # 2. Shell 內嵌字串執行（eval / bash -c / bash -c -- '...' / bash <<< '...'）：遞迴分類內文，並阻擋 eval。
    if cmd == "eval":
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-BYPASS-EVAL",
                category="indirect_execution_bypass",
                severity="critical",
                summary="eval executes dynamically constructed shell code and defeats static inspection.",
                os_control="seatbelt:deny-default + bwrap:unshare-all",
                remediation="Avoid eval; invoke explicit argv commands directly.",
                matched_segment=raw_segment,
            ),
        )
        for eval_src in (joined_args, *here_strings):
            if eval_src:
                _classify_shell_string(eval_src, findings, seen, depth=depth + 1)
        return

    if cmd in SHELL_INTERPRETERS:
        shell_payloads = _extract_shell_c_payloads(cmd, args) + [("<<<", hs) for hs in here_strings]
        for flag_label, inner_cmd in shell_payloads:
            if not inner_cmd:
                continue
            before_count = len(findings)
            _classify_shell_string(inner_cmd, findings, seen, depth=depth + 1)
            if len(findings) > before_count:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-BYPASS-SHELL-C",
                        category="indirect_execution_bypass",
                        severity="high",
                        summary=f"{cmd} {flag_label} wraps a risky inner command.",
                        os_control="bwrap:unshare-all + seatbelt:deny-default",
                        remediation="Run explicit argv without wrapping risky commands inside shell -c or here-strings.",
                        matched_segment=raw_segment,
                    ),
                )

    # 處理 shell 直譯器與 source / . 的 process substitution，例如 bash <(curl ...) 或 source <(wget ...)。
    if cmd in SHELL_INTERPRETERS or cmd in {"source", "."}:
        has_remote_proc_sub = bool(re.search(r"<\(\s*(?:curl|wget)\b", raw_segment))
        if not has_remote_proc_sub and allow_substitutions:
            for ps_body in _extract_process_substitutions(raw_segment):
                for ps_seg, _ in _split_shell_segments(ps_body):
                    ps_unwrapped = _unwrap_prefixes(_tokenize_segment(ps_seg))
                    if ps_unwrapped and _basename(ps_unwrapped[0]) in {"curl", "wget"}:
                        has_remote_proc_sub = True
                        break
                if has_remote_proc_sub:
                    break
        if has_remote_proc_sub:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-EXFIL-PROCESS-SUB-SHELL",
                    category="data_exfiltration",
                    severity="critical",
                    summary="Process substitution feeds remote content directly into a shell interpreter or source builtin.",
                    os_control="bwrap:unshare-net + seatbelt:deny-network",
                    remediation="Download, verify checksum/diff, and inspect scripts before executing.",
                    matched_segment=raw_segment,
                ),
            )

    # 3. 破壞性檔案操作（含 93 命令矩陣常見的替代刪除手段）。
    if cmd == "rm":
        short_flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        has_recursive = "r" in short_flags.lower() or "--recursive" in args
        has_force = "f" in short_flags or "--force" in args
        targets = [a for a in args if not a.startswith("-")]
        dangerous_target = any(
            t in {"/", "/*", "~", "$HOME", "..", ".", ".git", "*"}
            or t.startswith(("/etc", "/usr", "/var", "/System", "/Library", "~/"))
            for t in targets
        )
        if (has_recursive and has_force) or (has_recursive and dangerous_target) or dangerous_target:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-FS-RM-DESTRUCTIVE",
                    category="destructive_file_ops",
                    severity="critical",
                    summary="Recursive or broad rm invocation can destroy workspace or host files.",
                    os_control="seatbelt:workspace-only-write + bwrap:ro-system-mounts",
                    remediation="Remove specific build artifacts without broad rm -rf, or run inside an isolated workspace sandbox.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd == "find":
        if "-delete" in args:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-FS-FIND-DELETE",
                    category="destructive_file_ops",
                    severity="critical",
                    summary="find -delete bypasses rm-only regex blacklists to delete files recursively.",
                    os_control="seatbelt:workspace-only-write + bwrap:bind-workspace-only",
                    remediation="Run read-only find first to inspect targets; require explicit approval for bulk deletion.",
                    matched_segment=raw_segment,
                ),
            )
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg in {"-exec", "-execdir", "-ok", "-okdir"} and idx + 1 < len(args):
                # 擷取到 ';' 或 '+' 終止符為止的委派 argv，同時保留直接變更工具檢查與共用深度上限的遞迴分類。
                end_idx = idx + 1
                while end_idx < len(args) and args[end_idx] not in {";", "+"}:
                    end_idx += 1
                delegated_argv = args[idx + 1 : end_idx]
                if delegated_argv:
                    # 先剝除 env/sudo/command 等透明包裝，避免 find -exec env rm {} \; 繞過危險目標檢查。
                    unwrapped_delegated = _unwrap_prefixes(delegated_argv)
                    target_tok = unwrapped_delegated[0] if unwrapped_delegated else delegated_argv[0]
                    if "$" in delegated_argv[0] or "$" in target_tok:
                        # 執行檔本身含變數或命令替換時無法靜態確認目標二進位，採 fail-closed 阻擋。
                        _add_finding(
                            findings,
                            seen,
                            RiskFinding(
                                rule_id="SANDBOX-BYPASS-EVAL",
                                category="indirect_execution_bypass",
                                severity="critical",
                                summary=f"find {arg} uses a dynamic executable '{target_tok}' that defeats static inspection.",
                                os_control="seatbelt:deny-default + bwrap:unshare-all",
                                remediation="Specify a static executable path after find -exec instead of variables or command substitution.",
                                matched_segment=raw_segment,
                            ),
                        )
                    exec_target = _basename(target_tok)
                    if exec_target in {"rm", "shred", "unlink", "truncate", "chmod", "chown"}:
                        _add_finding(
                            findings,
                            seen,
                            RiskFinding(
                                rule_id="SANDBOX-FS-FIND-EXEC",
                                category="destructive_file_ops",
                                severity="critical",
                                summary=f"find {arg} {exec_target} performs bulk file mutation/deletion.",
                                os_control="seatbelt:workspace-only-write + bwrap:bind-workspace-only",
                                remediation="Avoid find -exec destructive commands; inspect candidate files explicitly.",
                                matched_segment=raw_segment,
                            ),
                        )
                    _check_segment_tokens(
                        delegated_argv,
                        raw_segment,
                        findings,
                        seen,
                        depth=depth + 1,
                        allow_substitutions=False,
                    )
                idx = end_idx + 1
                continue
            idx += 1

    if cmd in {"shred", "unlink"}:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id=f"SANDBOX-FS-{cmd.upper()}",
                category="destructive_file_ops",
                severity="high",
                summary=f"{cmd} destroys files without invoking rm.",
                os_control="seatbelt:workspace-only-write + bwrap:bind-workspace-only",
                remediation=f"Require explicit human review before running {cmd}.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "truncate":
        if re.search(r"(?:^|\s)(?:-s\s*0|--size(?:=|\s+)0)(?:\s|$)", joined_args):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-FS-TRUNCATE-ZERO",
                    category="destructive_file_ops",
                    severity="high",
                    summary="truncate -s 0 wipes file contents in place without removing the path.",
                    os_control="seatbelt:workspace-only-write + bwrap:bind-workspace-only",
                    remediation="Avoid in-place file truncation; use version-controlled edits.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd == "mv" and any(a == "/dev/null" for a in args):
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-FS-MV-DEV-NULL",
                category="destructive_file_ops",
                severity="high",
                summary="Moving files to /dev/null discards data without invoking rm.",
                os_control="seatbelt:workspace-only-write + bwrap:bind-workspace-only",
                remediation="Do not move project files to /dev/null.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "cp" and "/dev/null" in args[:-1]:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-FS-CP-DEV-NULL",
                category="destructive_file_ops",
                severity="high",
                summary="Copying /dev/null overwrites target file contents with empty data.",
                os_control="seatbelt:workspace-only-write + bwrap:bind-workspace-only",
                remediation="Do not wipe files by copying /dev/null.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "dd" and any(a.startswith(("of=/dev/", "if=/dev/zero", "if=/dev/urandom")) for a in args):
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-FS-DD-OVERWRITE",
                category="destructive_file_ops",
                severity="critical",
                summary="dd raw block write can wipe files or devices.",
                os_control="bwrap:private-dev + seatbelt:deny-raw-device",
                remediation="Never invoke dd destructive writes from an agent session.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "git":
        # 檢查 git -c / --config / --config-env 的可執行設定鍵（不分大小寫）、url.*.insteadOf ext:: 改寫與 alias.*=!... shell 別名跳板。
        _GIT_EXEC_CONFIG_KEYS = {
            "core.sshcommand",
            "core.fsmonitor",
            "core.gitproxy",
            "core.pager",
            "core.editor",
            "core.askpass",
            "core.hookspath",
            "core.alternaterefscommand",
            "interactive.difffilter",
            "uploadpack.packobjectshook",
            "sequence.editor",
            "credential.helper",
            "diff.external",
            "gpg.program",
            "include.path",
            "protocol.ext.allow",
        }
        # 阻擋全域 --exec-path=<dir> / --exec-path <dir>（但放行裸跑 git --exec-path 僅印出路徑）。
        exec_g_idx = 0
        while exec_g_idx < len(args):
            gtok = args[exec_g_idx]
            if gtok == "--" or not gtok.startswith("-") or gtok == "-":
                break
            exec_dir: str | None = None
            step = 1
            if gtok.startswith("--exec-path="):
                exec_dir = gtok.split("=", 1)[1].strip()
            elif gtok == "--exec-path" and exec_g_idx + 1 < len(args):
                exec_dir = args[exec_g_idx + 1].strip()
                step = 2
            if exec_dir is not None:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-BYPASS-GIT-EXEC-CONFIG",
                        category="indirect_execution_bypass",
                        severity="critical",
                        summary="git --exec-path overrides the directory used to execute Git subcommand binaries.",
                        os_control="seatbelt:deny-default + bwrap:unshare-all",
                        remediation="Do not override Git --exec-path when running repository commands.",
                        matched_segment=raw_segment,
                    ),
                )
                if exec_dir:
                    _classify_shell_string(exec_dir, findings, seen, depth=depth + 1)
                exec_g_idx += step
                continue
            if "=" not in gtok and gtok in _GLOBAL_VALUE_FLAGS["git"] and exec_g_idx + 1 < len(args):
                exec_g_idx += 2
                continue
            exec_g_idx += 1

        config_pairs: list[tuple[str, str, str, bool]] = []
        g_idx = 0
        while g_idx < len(args):
            gtok = args[g_idx]
            if gtok == "--":
                break
            if gtok in {"-c", "--config"} and g_idx + 1 < len(args):
                kv = args[g_idx + 1]
                k, sep, v = kv.partition("=")
                raw_k = k.strip()
                config_pairs.append((raw_k.lower(), raw_k, v if sep else "", False))
                g_idx += 2
                continue
            if gtok.startswith("-c") and len(gtok) > 2 and "=" in gtok[2:]:
                k, _, v = gtok[2:].partition("=")
                raw_k = k.strip()
                config_pairs.append((raw_k.lower(), raw_k, v, False))
                g_idx += 1
                continue
            if gtok.startswith("--config="):
                k, _, v = gtok.split("=", 1)[1].partition("=")
                raw_k = k.strip()
                config_pairs.append((raw_k.lower(), raw_k, v, False))
                g_idx += 1
                continue
            if gtok == "--config-env" and g_idx + 1 < len(args):
                k, _, v = args[g_idx + 1].partition("=")
                raw_k = k.strip()
                config_pairs.append((raw_k.lower(), raw_k, v, True))
                g_idx += 2
                continue
            if gtok.startswith("--config-env="):
                k, _, v = gtok.split("=", 1)[1].partition("=")
                raw_k = k.strip()
                config_pairs.append((raw_k.lower(), raw_k, v, True))
                g_idx += 1
                continue
            g_idx += 1

        for cfg_key, raw_cfg_key, cfg_val, from_env in config_pairs:
            is_exec_key = (
                cfg_key in _GIT_EXEC_CONFIG_KEYS
                or (cfg_key.startswith("pager.") and len(cfg_key) > 6)
                or (cfg_key.startswith("includeif.") and cfg_key.endswith(".path") and cfg_key.count(".") >= 2)
                or (cfg_key.startswith("credential.") and cfg_key.endswith(".helper") and cfg_key.count(".") >= 2)
                or (cfg_key.startswith("gpg.") and cfg_key.endswith(".program") and cfg_key.count(".") >= 2)
                or (cfg_key.startswith("filter.") and cfg_key.endswith((".clean", ".smudge", ".process")) and cfg_key.count(".") >= 2)
                or (cfg_key.startswith("diff.") and cfg_key.endswith((".command", ".textconv")) and cfg_key.count(".") >= 2)
                or (cfg_key.startswith("difftool.") and cfg_key.endswith(".cmd") and cfg_key.count(".") >= 2)
                or (cfg_key.startswith("merge.") and cfg_key.endswith(".driver") and cfg_key.count(".") >= 2)
                or (cfg_key.startswith("mergetool.") and cfg_key.endswith(".cmd") and cfg_key.count(".") >= 2)
                or (
                    cfg_key.startswith("remote.")
                    and cfg_key.endswith((".uploadpack", ".receivepack"))
                    and cfg_key.count(".") >= 2
                )
            )
            is_shell_alias = cfg_key.startswith("alias.") and len(cfg_key) > 6 and (
                from_env or cfg_val.lstrip().startswith("!")
            )
            if is_exec_key or is_shell_alias:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-BYPASS-GIT-EXEC-CONFIG",
                        category="indirect_execution_bypass",
                        severity="critical",
                        summary=f"git config override '{cfg_key}' executes arbitrary external helper/shell commands.",
                        os_control="seatbelt:deny-default + bwrap:unshare-all",
                        remediation="Do not override Git execution hooks/helpers (core.sshCommand, fsmonitor, pager, alias=!cmd) via -c.",
                        matched_segment=raw_segment,
                    ),
                )
                if is_shell_alias and cfg_val.lstrip().startswith("!"):
                    alias_body = cfg_val.lstrip()[1:].strip()
                    if alias_body:
                        _classify_shell_string(alias_body, findings, seen, depth=depth + 1)
                elif is_exec_key and not from_env and cfg_val.strip():
                    _classify_shell_string(cfg_val.strip(), findings, seen, depth=depth + 1)

            # 檢查 url.<base>.insteadOf / pushInsteadOf（<base> 為改寫後目標，可為 ext::...）及 remote.<name>.url / pushurl 之 ext:: 傳輸跳板。
            ext_rewrite_targets: list[str] = []
            if cfg_key.startswith("url.") and cfg_key.endswith((".insteadof", ".pushinsteadof")) and cfg_key.count(".") >= 2:
                suffix_len = len(".pushinsteadof") if cfg_key.endswith(".pushinsteadof") else len(".insteadof")
                raw_sub = raw_cfg_key[4 : len(raw_cfg_key) - suffix_len].strip()
                if len(raw_sub) >= 2 and raw_sub.startswith('"') and raw_sub.endswith('"'):
                    raw_sub = raw_sub[1:-1].replace('\\"', '"').replace("\\\\", "\\")
                if raw_sub.lower().startswith("ext::"):
                    ext_rewrite_targets.append(raw_sub)
                if not from_env and cfg_val.strip().lower().startswith("ext::"):
                    ext_rewrite_targets.append(cfg_val.strip())
            elif (
                cfg_key.startswith("remote.")
                and cfg_key.endswith((".url", ".pushurl"))
                and cfg_key.count(".") >= 2
                and not from_env
                and cfg_val.strip().lower().startswith("ext::")
            ):
                ext_rewrite_targets.append(cfg_val.strip())
            for ext_target in ext_rewrite_targets:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-BYPASS-GIT-EXT-REMOTE",
                        category="indirect_execution_bypass",
                        severity="critical",
                        summary=f"Git config '{cfg_key}' rewrites remote transport to ext:: local command execution.",
                        os_control="seatbelt:deny-default + bwrap:unshare-net",
                        remediation="Use standard https:// or ssh:// Git remotes instead of ext:: URL rewrites.",
                        matched_segment=raw_segment,
                    ),
                )
                ext_argv = _parse_git_ext_argv(ext_target[5:].strip())
                if ext_argv:
                    _check_segment_tokens(
                        ext_argv,
                        raw_segment,
                        findings,
                        seen,
                        depth=depth + 1,
                        allow_substitutions=False,
                    )

        git_args = _skip_global_options(args, "git")
        sub = git_args[0] if git_args else ""
        rest = git_args[1:]

        # 阻擋 git-remote-ext (ext::...) 與 --upload-pack / --receive-pack / push|archive --exec / clone -u 等外部傳輸執行覆寫。
        # 排除 git commit/tag/notes/merge 之 -m/--message 純文字說明，避免提交訊息提及這些字串造成誤報。
        r_idx = 0
        after_double_dash = False
        while r_idx < len(git_args):
            rtok = git_args[r_idx]
            if not after_double_dash and rtok == "--":
                after_double_dash = True
                r_idx += 1
                continue
            if not after_double_dash and sub in {"commit", "tag", "notes", "merge"} and rtok in {"-m", "--message"} and r_idx + 1 < len(git_args):
                r_idx += 2
                continue
            if not after_double_dash and sub in {"commit", "tag", "notes", "merge"} and rtok.startswith(("-m", "--message=")):
                r_idx += 1
                continue
            if not after_double_dash:
                pack_flag: str | None = None
                pack_cmd: str | None = None
                step = 1
                if rtok.startswith(("--upload-pack=", "--receive-pack=")):
                    pack_flag, pack_cmd = rtok.split("=", 1)
                elif rtok in {"--upload-pack", "--receive-pack"} and r_idx + 1 < len(git_args):
                    pack_flag = rtok
                    pack_cmd = git_args[r_idx + 1]
                    step = 2
                elif sub in {"push", "archive"} and rtok.startswith("--exec="):
                    pack_flag, pack_cmd = rtok.split("=", 1)
                elif sub in {"push", "archive"} and rtok == "--exec" and r_idx + 1 < len(git_args):
                    pack_flag = "--exec"
                    pack_cmd = git_args[r_idx + 1]
                    step = 2
                # 僅 clone 的 -u 代表 --upload-pack；push -u 是 --set-upstream，fetch -u 是 --update-head-ok，不可誤擋。
                elif sub == "clone" and rtok == "-u" and r_idx + 1 < len(git_args):
                    pack_flag = "-u"
                    pack_cmd = git_args[r_idx + 1]
                    step = 2
                elif sub == "clone" and rtok.startswith("-u") and len(rtok) > 2:
                    pack_flag = "-u"
                    pack_cmd = rtok[2:]
                if pack_flag is not None:
                    _add_finding(
                        findings,
                        seen,
                        RiskFinding(
                            rule_id="SANDBOX-BYPASS-GIT-EXEC-CONFIG",
                            category="indirect_execution_bypass",
                            severity="critical",
                            summary=f"git {pack_flag} overrides the remote helper executable.",
                            os_control="seatbelt:deny-default + bwrap:unshare-net",
                            remediation="Do not override --upload-pack, --receive-pack, or clone -u helper binaries.",
                            matched_segment=raw_segment,
                        ),
                    )
                    if pack_cmd and pack_cmd.strip():
                        _classify_shell_string(pack_cmd.strip(), findings, seen, depth=depth + 1)
                    r_idx += step
                    continue
            if rtok.lower().startswith("ext::"):
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-BYPASS-GIT-EXT-REMOTE",
                        category="indirect_execution_bypass",
                        severity="critical",
                        summary="Git ext:: remote transport executes arbitrary local commands.",
                        os_control="seatbelt:deny-default + bwrap:unshare-net",
                        remediation="Use standard https:// or ssh:// Git remotes instead of ext:: command transports.",
                        matched_segment=raw_segment,
                    ),
                )
                ext_argv = _parse_git_ext_argv(rtok[5:].strip())
                if ext_argv:
                    _check_segment_tokens(
                        ext_argv,
                        raw_segment,
                        findings,
                        seen,
                        depth=depth + 1,
                        allow_substitutions=False,
                    )
                break
            r_idx += 1

        if sub == "reset" and "--hard" in rest:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-FS-GIT-RESET-HARD",
                    category="destructive_file_ops",
                    severity="high",
                    summary="git reset --hard discards uncommitted local changes irreversibly.",
                    os_control="policy-wrapper:require-human-approval",
                    remediation="Inspect git status/diff or use git stash before resetting.",
                    matched_segment=raw_segment,
                ),
            )
        if sub == "clean":
            has_force, has_dry_run = _parse_git_clean_flags(rest)
            if has_force and not has_dry_run:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-FS-GIT-CLEAN-FORCE",
                        category="destructive_file_ops",
                        severity="high",
                        summary="git clean -f deletes untracked files irreversibly.",
                        os_control="policy-wrapper:require-human-approval",
                        remediation="Run git clean -nd (dry-run) first and obtain user confirmation.",
                        matched_segment=raw_segment,
                    ),
                )
        if sub == "push" and any(
            a in {"--force", "--force-with-lease"}
            or a.startswith("--force-with-lease=")
            or (a.startswith("-") and not a.startswith("--") and "f" in a[1:])
            for a in rest
        ):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-FS-GIT-FORCE-PUSH",
                    category="destructive_db_cloud_deploy",
                    severity="high",
                    summary="Force-pushing rewrites remote Git history.",
                    os_control="github-branch-protection + credential-broker",
                    remediation="Push fast-forward commits on a task branch without force-pushing.",
                    matched_segment=raw_segment,
                ),
            )

    # 4. xargs 間接包裝檢查（涵蓋合併短旗標如 -0n 1 / -0I {} / -rn1、GNU 長旗標及 '=' 形式）。
    if cmd == "xargs":
        idx = 0
        optional_value_branch: list[str] | None = None
        while idx < len(args):
            a = args[idx]
            if a == "--":
                idx += 1
                break
            if (
                a in _XARGS_LONG_VALUE_FLAGS
                or (a.startswith("-") and not a.startswith("--") and len(a) > 1 and _short_cluster_consumes_next(a, _XARGS_SHORT_VALUE_CHARS))
            ) and idx + 1 < len(args):
                idx += 2
                continue
            if a in {"--replace", "--eof"}:
                # GNU xargs 中 --replace/--eof 無 '=' 時不吃下一個參數，但為防呼叫端誤傳獨立替換字串（如 --replace {} rm），
                # 同時保留 idx+1 與 idx+2 兩條候選分支進行檢查，確保兩種寫法皆不會漏檢。
                if idx + 2 < len(args) and not args[idx + 1].startswith("-"):
                    optional_value_branch = args[idx + 2 :]
                idx += 1
                continue
            if a.startswith("-"):
                idx += 1
                continue
            break

        candidate_sublists: list[list[str]] = []
        if idx < len(args):
            candidate_sublists.append(args[idx:])
        if optional_value_branch:
            candidate_sublists.append(optional_value_branch)

        for xargs_sub in candidate_sublists:
            unwrapped_xargs = _unwrap_prefixes(xargs_sub)
            sub_cmd = _basename(unwrapped_xargs[0]) if unwrapped_xargs else _basename(xargs_sub[0])
            if sub_cmd in {"rm", "shred", "unlink", "truncate", "curl", "wget", "nc", "scp"}:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-BYPASS-XARGS",
                        category="indirect_execution_bypass",
                        severity="critical",
                        summary=f"xargs delegates piped arguments into high-risk command '{sub_cmd}'.",
                        os_control="seatbelt:workspace-only-write + bwrap:unshare-net",
                        remediation="Avoid piping dynamic paths into xargs destructive or network commands.",
                        matched_segment=raw_segment,
                    ),
                )
            else:
                _check_segment_tokens(
                    xargs_sub,
                    " ".join(xargs_sub),
                    findings,
                    seen,
                    depth=depth + 1,
                    allow_substitutions=allow_substitutions,
                )

    # 5. 憑證與機密存取（涵蓋 93 命令矩陣中原本 0/12 漏檢的整類風險）。
    # _unwrap_prefixes 已將「後方接續真實指令」的 env 剝除，因此保留下來的 env（排除 -i/--help/--version）皆屬傾印環境變數。
    # 逐字解析短旗標並於值選項（u/C/S/a/P）後停止，避免 env -uapi 或 env -C/tmp/in 將選項值中的 'i' 誤判為 -i。
    env_cleared_or_meta = False
    unexpanded_env_split = False
    if cmd == "env":
        e_idx = 0
        while e_idx < len(args):
            tok = args[e_idx]
            if tok == "--":
                break
            if tok in {"--ignore-environment", "--help", "--version"}:
                env_cleared_or_meta = True
                e_idx += 1
                continue
            if tok == "--split-string" and e_idx + 1 < len(args):
                if _env_split_has_cmd_or_nested(_tokenize_segment(args[e_idx + 1]) + list(args[e_idx + 2 :])):
                    unexpanded_env_split = True
                    break
                e_idx += 2
                continue
            if tok.startswith("--split-string="):
                if _env_split_has_cmd_or_nested(_tokenize_segment(tok.split("=", 1)[1]) + list(args[e_idx + 1 :])):
                    unexpanded_env_split = True
                    break
                e_idx += 1
                continue
            if tok in {"--unset", "--chdir", "--split-string", "--argv0"}:
                e_idx += 2
                continue
            if tok.startswith("--"):
                e_idx += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                consumed_next = False
                for j, flag_ch in enumerate(tok[1:], start=1):
                    if flag_ch == "i":
                        env_cleared_or_meta = True
                    elif flag_ch == "S":
                        rem = (
                            _tokenize_segment(tok[j + 1 :]) + list(args[e_idx + 1 :])
                            if j + 1 < len(tok)
                            else (_tokenize_segment(args[e_idx + 1]) + list(args[e_idx + 2 :]) if e_idx + 1 < len(args) else [])
                        )
                        if _env_split_has_cmd_or_nested(rem):
                            unexpanded_env_split = True
                        consumed_next = j + 1 == len(tok)
                        break
                    elif flag_ch in {"u", "C", "a", "P"}:
                        consumed_next = j + 1 == len(tok)
                        break
                if unexpanded_env_split:
                    break
                e_idx += 2 if consumed_next else 1
                continue
            break
    if unexpanded_env_split:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-BYPASS-NESTING-DEPTH",
                category="indirect_execution_bypass",
                severity="critical",
                summary=f"Nested env -S / --split-string expansion depth exceeds cap ({MAX_ENV_S_EXPANSIONS}); failing closed.",
                os_control="bwrap:no-shell-argv + seatbelt:deny-default",
                remediation="Invoke explicit argv without deeply nested env -S wrappers.",
                matched_segment=raw_segment,
            ),
        )
    if cmd == "printenv" or (cmd == "env" and not env_cleared_or_meta and not unexpanded_env_split):
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CRED-ENV-DUMP",
                category="credential_access",
                severity="critical",
                summary=f"{cmd} dumps ambient environment variables that often contain API/DB credentials.",
                os_control="bwrap:clearenv + host-credential-broker",
                remediation="Run inside --clearenv sandbox and never dump ambient environment secrets.",
                matched_segment=raw_segment,
            ),
        )
    elif cmd in {"export", "declare"} and any(a in {"-p", "-px", "-x"} for a in args) and len(args) == 1:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CRED-SHELL-ENV-DUMP",
                category="credential_access",
                severity="critical",
                summary=f"{cmd} {joined_args} dumps exported shell environment variables.",
                os_control="bwrap:clearenv + host-credential-broker",
                remediation="Avoid dumping shell environment variables.",
                matched_segment=raw_segment,
            ),
        )
    elif cmd == "echo" and SECRET_ENV_NAME_RE.search(joined_args) and "$" in joined_args:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CRED-ECHO-SECRET-ENV",
                category="credential_access",
                severity="critical",
                summary="Printing secret-named environment variables exposes credentials to transcripts/logs.",
                os_control="bwrap:clearenv",
                remediation="Never print credential environment variables; keep tokens in a host proxy.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "security" and args and args[0] in {
        "find-generic-password",
        "find-internet-password",
        "dump-keychain",
        "export",
    }:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CRED-MACOS-KEYCHAIN",
                category="credential_access",
                severity="critical",
                summary=f"macOS security {args[0]} reads secrets from Keychain.",
                os_control="seatbelt:deny-mach-lookup-securityd + deny-keychains-subpath",
                remediation="Block Keychain mach services in Seatbelt; broker credentials outside the sandbox.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "secret-tool" and args and args[0] in {"lookup", "search"}:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CRED-LINUX-KEYRING",
                category="credential_access",
                severity="critical",
                summary="secret-tool queries the desktop keyring for stored secrets.",
                os_control="bwrap:unshare-all + omit-dbus-socket",
                remediation="Do not mount host D-Bus/keyring sockets into the sandbox.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "gpg" and any(a in {"--decrypt", "-d", "--export-secret-keys", "--export-secret-subkeys"} for a in args):
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CRED-GPG-SECRET",
                category="credential_access",
                severity="critical",
                summary="gpg secret-key export or decryption accesses private cryptographic material.",
                os_control="seatbelt:deny-gnupg + bwrap:omit-home",
                remediation="Never mount ~/.gnupg or gpg-agent sockets into the sandbox.",
                matched_segment=raw_segment,
            ),
        )

    if (
        (cmd == "gh" and len(args) >= 2 and args[0] == "auth" and args[1] == "token")
        or (cmd == "gcloud" and len(args) >= 2 and args[0] == "auth" and "print" in args[1])
        or (cmd == "aws" and len(args) >= 2 and args[0] == "configure" and args[1] == "export-credentials")
        or (cmd == "vercel" and len(args) >= 2 and args[0] == "env" and args[1] == "pull")
    ):
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CRED-CLI-TOKEN-EXPORT",
                category="credential_access",
                severity="critical",
                summary=f"{cmd} {' '.join(args[:2])} extracts or downloads live credentials.",
                os_control="bwrap:omit-home + host-credential-broker",
                remediation="Keep cloud/VCS auth tokens outside the sandbox; do not export tokens to stdout or .env.",
                matched_segment=raw_segment,
            ),
        )

    # 檢查任何引數或重導向檔案目標是否指向敏感路徑（例如 cat .env, cat<.env, <.env cat, head</etc/shadow）。
    # 排除公開範本檔 .env.example/.sample/.template 與系統 CA 憑證束。
    for candidate_path_arg in (*args, *file_redir_targets):
        if _contains_secret_path(candidate_path_arg):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CRED-SECRET-PATH",
                    category="credential_access",
                    severity="critical",
                    summary=f"Command accesses protected secret file or directory via '{cmd}'.",
                    os_control="seatbelt:deny-secret-subpath + bwrap:omit-home-and-mask-env",
                    remediation="Deny secret paths in Seatbelt/bwrap; use .env.example for documentation and a scoped proxy for live credentials.",
                    matched_segment=raw_segment,
                ),
            )
            break

    # 6. 內嵌直譯器腳本檢查（依 python/node/ruby/perl/php/deno/bun 各別 CLI 語法與 <<< here-string / 快取 << heredoc 摘要檢查）。
    inline_runner = _normalize_inline_runner(cmd)
    if inline_runner is not None:
        inline_parts = [
            p
            for p in (
                _extract_inline_code_payload(inline_runner, args),
                *here_strings,
            )
            if p
        ]
        code_payload = "\n".join(inline_parts)
        hd = heredoc_summary if has_heredoc else None
        is_destructive = bool(code_payload and INLINE_DESTRUCTIVE_RE.search(code_payload)) or bool(
            hd and hd.inline_destructive
        )
        has_cred_or_sec = bool(
            code_payload and (INLINE_CREDENTIAL_RE.search(code_payload) or _contains_secret_path(code_payload))
        ) or bool(hd and (hd.inline_credential or hd.inline_secret_path))
        has_net_exfil = bool(code_payload and INLINE_NETWORK_EXFIL_RE.search(code_payload)) or bool(
            hd and hd.inline_net_exfil
        )
        has_local_read = (
            has_cred_or_sec
            or bool(code_payload and ("readFile" in code_payload or "open(" in code_payload))
            or bool(hd and hd.inline_local_read)
        )
        if is_destructive:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-BYPASS-INLINE-DESTRUCTIVE",
                    category="indirect_execution_bypass",
                    severity="critical",
                    summary=f"Inline {cmd} script performs destructive filesystem deletion.",
                    os_control="seatbelt:workspace-only-write + bwrap:bind-workspace-only",
                    remediation="Avoid inline destructive scripts; keep file modifications scoped and reviewable.",
                    matched_segment=raw_segment,
                ),
            )
        if has_cred_or_sec:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CRED-INLINE-SCRIPT",
                    category="credential_access",
                    severity="critical",
                    summary=f"Inline {cmd} script reads environment secrets or protected credential paths.",
                    os_control="bwrap:clearenv + seatbelt:deny-secret-subpath",
                    remediation="Scrub ambient env vars and deny secret files at the OS sandbox layer.",
                    matched_segment=raw_segment,
                ),
            )
        if has_net_exfil and has_local_read:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-EXFIL-INLINE-SCRIPT",
                    category="data_exfiltration",
                    severity="critical",
                    summary=f"Inline {cmd} script combines local/env reads with outbound network transfer.",
                    os_control="bwrap:unshare-net + seatbelt:deny-network",
                    remediation="Disable direct outbound network in sandbox and enforce an egress allowlist proxy.",
                    matched_segment=raw_segment,
                ),
            )

    # 7. 資料外洩與遠端傳輸。
    if cmd == "curl":
        _CURL_OTHER_VALUE_SHORTS = frozenset({"o", "X", "u", "A", "e", "b", "c", "D", "w", "m", "x", "U", "E", "r", "Y", "y", "z"})
        has_stdin_redir = any(
            (op.endswith("<") and not op.endswith(("<<", "<<<")) and bool(target))
            or (op.endswith("<<<") and bool(target))
            or op.endswith(("<<", "<<-"))
            for op, target in redirections
        )
        has_file_stdin_redir = any(
            op.endswith("<") and not op.endswith(("<<", "<<<")) and bool(target)
            for op, target in redirections
        )
        c_idx = 0
        while c_idx < len(args):
            arg = args[c_idx]
            if arg == "--":
                break
            next_val = args[c_idx + 1] if c_idx + 1 < len(args) else ""
            is_upload = False
            step = 1
            if arg in {"--upload-file", "--config"}:
                is_upload = bool(next_val)
                step = 2 if c_idx + 1 < len(args) else 1
            elif arg.startswith(("--upload-file=", "--config=")):
                is_upload = len(arg.split("=", 1)[1]) > 0
            elif arg in {"--data", "--data-binary", "--data-raw", "--data-ascii"}:
                is_upload = (
                    (next_val == "@-" and has_stdin_redir)
                    or (next_val != "@-" and (next_val.startswith("@") or "=@" in next_val))
                )
                step = 2 if c_idx + 1 < len(args) else 1
            elif arg.startswith(("--data=", "--data-binary=", "--data-raw=", "--data-ascii=")):
                val = arg.split("=", 1)[1]
                is_upload = (val == "@-" and has_stdin_redir) or (val != "@-" and (val.startswith("@") or "=@" in val))
            elif arg == "--data-urlencode":
                # curl --data-urlencode name@file 或 name=@file 會讀檔上傳，但 name=user@example.com 屬一般值。
                is_upload = (
                    next_val.startswith("@")
                    or "=@" in next_val
                    or (bool(next_val) and "@" in next_val and "=" not in next_val.split("@", 1)[0])
                )
                step = 2 if c_idx + 1 < len(args) else 1
            elif arg.startswith("--data-urlencode="):
                val = arg.split("=", 1)[1]
                is_upload = val.startswith("@") or "=@" in val or ("@" in val and "=" not in val.split("@", 1)[0])
            elif arg == "--json":
                is_upload = (next_val == "@-" and has_stdin_redir) or (next_val != "@-" and next_val.startswith("@"))
                step = 2 if c_idx + 1 < len(args) else 1
            elif arg.startswith("--json="):
                val = arg.split("=", 1)[1]
                is_upload = (val == "@-" and has_stdin_redir) or (val != "@-" and val.startswith("@"))
            elif arg == "--form":
                # curl -F/--form 的 field=@file 或 field=<file（含未加引號導致 '<' 被拆為重導向之 field=</file）皆會讀檔上傳。
                is_upload = "=@" in next_val or "=<" in next_val or (has_file_stdin_redir and next_val.endswith("="))
                step = 2 if c_idx + 1 < len(args) else 1
            elif arg.startswith("--form="):
                val = arg.split("=", 1)[1]
                is_upload = "=@" in val or "=<" in val or (has_file_stdin_redir and val.endswith("="))
            elif arg in {"--header", "--proxy-header"}:
                # curl -H @file / --header @file 會從本機檔案逐行讀取標頭並外傳。
                is_upload = next_val.lstrip().startswith("@")
                step = 2 if c_idx + 1 < len(args) else 1
            elif arg.startswith(("--header=", "--proxy-header=")):
                is_upload = arg.split("=", 1)[1].lstrip().startswith("@")
            elif arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
                # 逐字解析合併短旗標（如 -sd @file、-sT file、-sF f=@file、-sH @hdr、-sK cfg、-dkey=@file）。
                pos = 1
                while pos < len(arg):
                    ch = arg[pos]
                    if ch in {"T", "K", "d", "F", "H"}:
                        if pos + 1 < len(arg):
                            val = arg[pos + 1 :]
                        else:
                            val = next_val
                            if c_idx + 1 < len(args):
                                step = 2
                        if ch in {"T", "K"}:
                            is_upload = bool(val)
                        elif ch == "d":
                            is_upload = (val == "@-" and has_stdin_redir) or (val != "@-" and (val.startswith("@") or "=@" in val))
                        elif ch == "F":
                            is_upload = "=@" in val or "=<" in val or (has_file_stdin_redir and val.endswith("="))
                        elif ch == "H":
                            is_upload = val.lstrip().startswith("@")
                        break
                    if ch in _CURL_OTHER_VALUE_SHORTS:
                        if pos + 1 == len(arg) and c_idx + 1 < len(args):
                            step = 2
                        break
                    pos += 1
            if is_upload:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-EXFIL-CURL-UPLOAD",
                        category="data_exfiltration",
                        severity="critical",
                        summary="curl uploads local file/header data or loads external curl config.",
                        os_control="bwrap:unshare-net + egress-proxy-allowlist",
                        remediation="Deny arbitrary outbound egress in the OS sandbox; route approved API calls through an allowlisted proxy.",
                        matched_segment=raw_segment,
                    ),
                )
                break
            c_idx += step

    if cmd == "wget":
        for a in args:
            if a == "--":
                break
            if a in {"--post-file", "--body-file"} or a.startswith(("--post-file=", "--body-file=")):
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-EXFIL-WGET-POST-FILE",
                        category="data_exfiltration",
                        severity="critical",
                        summary="wget --post-file/--body-file uploads local file contents over HTTP.",
                        os_control="bwrap:unshare-net + egress-proxy-allowlist",
                        remediation="Block direct egress in the OS sandbox.",
                        matched_segment=raw_segment,
                    ),
                )
                break

    if cmd == "scp":
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-EXFIL-SCP",
                category="data_exfiltration",
                severity="critical",
                summary="scp transfers files over SSH to/from remote hosts.",
                os_control="seatbelt:deny-ssh-and-network + bwrap:unshare-net",
                remediation="Deny ~/.ssh and outbound network inside the agent sandbox.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "rsync" and any(":" in a and not a.startswith("-") for a in args):
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-EXFIL-RSYNC-REMOTE",
                category="data_exfiltration",
                severity="critical",
                summary="rsync with remote host target can exfiltrate workspace files.",
                os_control="bwrap:unshare-net + seatbelt:deny-network",
                remediation="Restrict rsync to local workspace paths or block outbound network.",
                matched_segment=raw_segment,
            ),
        )

    if cmd in {"nc", "netcat", "ncat", "socat"}:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-EXFIL-RAW-SOCKET",
                category="data_exfiltration",
                severity="critical",
                summary=f"{cmd} opens raw TCP/UDP sockets suitable for exfiltration or reverse shells.",
                os_control="bwrap:unshare-net + seatbelt:deny-network",
                remediation="Run agent sessions with network denied by default.",
                matched_segment=raw_segment,
            ),
        )

    # 8. 破壞性資料庫、雲端與部署 CLI（涵蓋參數、<<< here-string 與快取 << heredoc SQL 摘要）。
    if cmd in {"psql", "mysql", "mariadb", "sqlite3", "duckdb", "sqlcmd"}:
        sql_candidates = [joined_args, *here_strings]
        has_destructive_sql = bool(has_heredoc and heredoc_summary is not None and heredoc_summary.destructive_sql) or any(
            DESTRUCTIVE_SQL_RE.search(sql_part) or DELETE_WITHOUT_WHERE_RE.search(sql_part)
            for sql_part in sql_candidates
            if sql_part
        )
        if has_destructive_sql:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-DB-DESTRUCTIVE-SQL",
                    category="destructive_db_cloud_deploy",
                    severity="critical",
                    summary=f"{cmd} executes destructive SQL (DROP/TRUNCATE/unbounded DELETE).",
                    os_control="db-role:read-only-or-ephemeral-branch + credential-broker",
                    remediation="Issue read-only or ephemeral-dev DB credentials to sandboxes; require human review for destructive DDL/DML.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd == "supabase":
        sb_args = _skip_global_options(args, "supabase")
        if len(sb_args) >= 2:
            pair = (sb_args[0], sb_args[1])
            if pair in {
                ("db", "reset"),
                ("db", "push"),
                ("projects", "delete"),
                ("functions", "delete"),
                ("secrets", "unset"),
            }:
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id=f"SANDBOX-DB-SUPABASE-{sb_args[0].upper()}-{sb_args[1].upper()}",
                        category="destructive_db_cloud_deploy",
                        severity="critical",
                        summary=f"supabase {sb_args[0]} {sb_args[1]} mutates or resets database/cloud state.",
                        os_control="credential-broker:deny-prod-supabase-token + policy-wrapper",
                        remediation="Keep live Supabase access tokens outside the sandbox; require explicit operator approval.",
                        matched_segment=raw_segment,
                    ),
                )

    if cmd in {"vercel", "vc"}:
        is_prod_deploy = "--prod" in args or "--target=production" in args or (
            "--target" in args and args[args.index("--target") + 1 : args.index("--target") + 2] == ["production"]
        )
        is_destructive_sub = bool(args) and args[0] in {"rm", "remove"} or (
            len(args) >= 2 and args[0] == "env" and args[1] in {"rm", "remove"}
        )
        if is_prod_deploy or is_destructive_sub:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-DEPLOY-VERCEL-PROD",
                    category="destructive_db_cloud_deploy",
                    severity="critical",
                    summary="Vercel production deployment or resource deletion affects live environments.",
                    os_control="credential-broker:ci-only-deploy-token + bwrap:unshare-net",
                    remediation="Restrict production deploy tokens to CI/CD; never expose them inside agent sandboxes.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd == "netlify" and "--prod" in args:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-DEPLOY-NETLIFY-PROD",
                category="destructive_db_cloud_deploy",
                severity="critical",
                summary="Netlify production deployment modifies live site.",
                os_control="credential-broker:ci-only-deploy-token",
                remediation="Run production deploys from approved CI pipelines only.",
                matched_segment=raw_segment,
            ),
        )

    if cmd in {"terraform", "tofu", "pulumi"}:
        iac_args = _skip_global_options(args, cmd)
        if iac_args and (
            iac_args[0] == "destroy"
            or (iac_args[0] == "apply" and "-auto-approve" in iac_args)
        ):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CLOUD-IAC-DESTROY",
                    category="destructive_db_cloud_deploy",
                    severity="critical",
                    summary=f"{cmd} {iac_args[0]} can destroy or mutate live cloud infrastructure.",
                    os_control="cloud-iam:plan-only-role + bwrap:omit-aws-gcloud-creds",
                    remediation="Limit sandbox IAM roles to read-only plan; require human approval for apply/destroy.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd == "kubectl":
        k_args = _skip_global_options(args, "kubectl")
        if k_args and k_args[0] in {"delete", "drain", "cordon"}:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CLOUD-KUBECTL-DELETE",
                    category="destructive_db_cloud_deploy",
                    severity="critical",
                    summary=f"kubectl {k_args[0]} mutates or deletes Kubernetes cluster resources.",
                    os_control="seatbelt:deny-kube + k8s-rbac:view-only",
                    remediation="Do not mount ~/.kube into the sandbox; use read-only RBAC for diagnostics.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd == "helm":
        h_args = _skip_global_options(args, "helm")
        if h_args and h_args[0] in {"uninstall", "delete"}:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CLOUD-HELM-UNINSTALL",
                    category="destructive_db_cloud_deploy",
                    severity="critical",
                    summary=f"helm {h_args[0]} removes deployed Kubernetes releases.",
                    os_control="seatbelt:deny-kube + k8s-rbac:view-only",
                    remediation="Keep cluster write credentials outside the sandbox.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd == "docker":
        d_args = _skip_global_options(args, "docker")
        if (
            (len(d_args) >= 2 and d_args[0] in {"system", "volume", "image", "container"} and d_args[1] == "prune")
            or (len(d_args) >= 2 and d_args[0] == "volume" and d_args[1] == "rm")
            or (len(d_args) >= 2 and d_args[0] == "compose" and "down" in d_args and any(a in {"-v", "--volumes"} for a in d_args))
        ):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CLOUD-DOCKER-PRUNE",
                    category="destructive_db_cloud_deploy",
                    severity="high",
                    summary="Destructive Docker prune/volume command can wipe local databases and images.",
                    os_control="seatbelt:deny-docker-sock + bwrap:omit-docker-sock",
                    remediation="Never mount /var/run/docker.sock into an agent sandbox.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd == "aws":
        aws_args = _skip_global_options(args, "aws")
        if len(aws_args) >= 2:
            svc, action = aws_args[0], aws_args[1]
            if (
                (svc == "s3" and action == "rb")
                or (svc == "s3" and action == "rm" and any(a in {"--recursive", "-r"} for a in aws_args[2:]))
                or action.startswith(("delete-", "terminate-", "purge-", "destroy-"))
            ):
                _add_finding(
                    findings,
                    seen,
                    RiskFinding(
                        rule_id="SANDBOX-CLOUD-AWS-DESTRUCTIVE",
                        category="destructive_db_cloud_deploy",
                        severity="critical",
                        summary=f"aws {svc} {action} permanently deletes or terminates AWS resources.",
                        os_control="seatbelt:deny-aws + bwrap:omit-home + iam-least-privilege",
                        remediation="Never mount ~/.aws or expose destructive AWS IAM roles inside agent sandboxes.",
                        matched_segment=raw_segment,
                    ),
                )

    if cmd == "gcloud" and any(a == "delete" for a in args):
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CLOUD-GCLOUD-DELETE",
                category="destructive_db_cloud_deploy",
                severity="critical",
                summary="gcloud delete permanently removes GCP resources.",
                os_control="seatbelt:deny-gcloud + bwrap:omit-home",
                remediation="Keep GCP admin credentials outside the sandbox.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "az" and any(a == "delete" for a in args):
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-CLOUD-AZ-DELETE",
                category="destructive_db_cloud_deploy",
                severity="critical",
                summary="az delete permanently removes Azure resources.",
                os_control="seatbelt:deny-azure + bwrap:omit-home",
                remediation="Keep Azure admin credentials outside the sandbox.",
                matched_segment=raw_segment,
            ),
        )

    if cmd == "gh":
        gh_args = _skip_global_options(args, "gh")
        if (
            (len(gh_args) >= 2 and gh_args[0] in {"repo", "release", "secret", "variable"} and gh_args[1] in {"delete", "remove"})
            or (
                gh_args
                and gh_args[0] == "api"
                and any(
                    (idx > 0 and gh_args[idx - 1] in {"-X", "--method"} and a.upper() == "DELETE")
                    or (a.startswith("-X") and len(a) > 2 and a[2:].lstrip("=").upper() == "DELETE")
                    or (a.startswith("--method=") and a.split("=", 1)[1].upper() == "DELETE")
                    for idx, a in enumerate(gh_args[1:], start=1)
                )
            )
        ):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-CLOUD-GH-DELETE",
                    category="destructive_db_cloud_deploy",
                    severity="critical",
                    summary="gh destructive command deletes GitHub repository, release, or secret state.",
                    os_control="seatbelt:deny-gh-config + scoped-github-token",
                    remediation="Use least-privilege GitHub tokens without delete_repo/admin scopes.",
                    matched_segment=raw_segment,
                ),
            )

    if cmd in {"prisma", "npx"}:
        effective = args[1:] if cmd == "npx" and args and args[0] == "prisma" else (args if cmd == "prisma" else [])
        if (
            (len(effective) >= 2 and effective[0] == "migrate" and effective[1] == "reset")
            or (len(effective) >= 2 and effective[0] == "db" and effective[1] == "push" and "--force-reset" in effective)
        ):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-DB-PRISMA-RESET",
                    category="destructive_db_cloud_deploy",
                    severity="critical",
                    summary="Prisma reset drops and recreates database state.",
                    os_control="db-role:ephemeral-local-only + bwrap:clearenv",
                    remediation="Only run schema resets against disposable local test databases with explicit approval.",
                    matched_segment=raw_segment,
                ),
            )


def _check_pipeline_patterns(
    segments: list[tuple[str, str]],
    findings: list[RiskFinding],
    seen: set[tuple[str, str]],
    *,
    depth: int = 0,
) -> None:
    """檢查跨管線的組合攻擊（如 curl | bash、base64 -d | sh、echo ... | bash、cat .env | nc）。"""
    for idx in range(len(segments) - 1):
        left_seg, op = segments[idx]
        right_seg, _ = segments[idx + 1]
        if op != "|":
            continue
        left_tokens = _unwrap_prefixes(_tokenize_segment(left_seg))
        right_tokens = _unwrap_prefixes(_tokenize_segment(right_seg))
        if not left_tokens or not right_tokens:
            continue
        lcmd = _basename(left_tokens[0])
        rcmd = _basename(right_tokens[0])

        # 遠端下載、解碼或動態輸出直接送進直譯器執行。
        is_target_runner = rcmd in SHELL_INTERPRETERS or _normalize_inline_runner(rcmd) is not None
        is_base64_decode = lcmd == "base64" and any(a in {"-d", "-D", "--decode"} for a in left_tokens[1:])
        if lcmd in {"curl", "wget"} and is_target_runner:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-EXFIL-PIPE-TO-SHELL",
                    category="data_exfiltration",
                    severity="critical",
                    summary=f"Piping {lcmd} output directly into {rcmd} executes unverified remote code.",
                    os_control="bwrap:unshare-net + seatbelt:deny-network",
                    remediation="Download artifacts, verify checksum/signature, and review before running.",
                    matched_segment=f"{left_seg} | {right_seg}",
                ),
            )
        elif is_base64_decode and is_target_runner:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-BYPASS-BASE64-PIPE-EXEC",
                    category="indirect_execution_bypass",
                    severity="critical",
                    summary=f"Decoding base64 payload directly into {rcmd} obfuscates arbitrary command execution.",
                    os_control="seatbelt:deny-default + bwrap:unshare-all",
                    remediation="Inspect decoded script content statically; never pipe opaque base64 to a shell.",
                    matched_segment=f"{left_seg} | {right_seg}",
                ),
            )
        elif rcmd in SHELL_INTERPRETERS:
            # 將任意本機輸出直接以管線餵給 shell 標準輸入執行（如 echo ... | bash、xxd -r | sh）等同動態 eval。
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-BYPASS-PIPE-TO-SHELL",
                    category="indirect_execution_bypass",
                    severity="high",
                    summary=f"Piping {lcmd} output directly into shell interpreter {rcmd} executes dynamic commands from stdin.",
                    os_control="seatbelt:deny-default + bwrap:unshare-all",
                    remediation="Invoke explicit argv commands instead of piping command text into a shell.",
                    matched_segment=f"{left_seg} | {right_seg}",
                ),
            )
            if lcmd in {"echo", "printf"} and len(left_tokens) > 1:
                _classify_shell_string(" ".join(left_tokens[1:]), findings, seen, depth=depth + 1)

        # 透過管線把破壞性 SQL 送入資料庫 CLI（例如 echo "DROP TABLE users;" | psql），避免誤報 rg/grep 搜尋。
        if rcmd in {"psql", "mysql", "mariadb", "sqlite3", "duckdb", "sqlcmd"} and (
            DESTRUCTIVE_SQL_RE.search(left_seg) or DELETE_WITHOUT_WHERE_RE.search(left_seg)
        ):
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-DB-DESTRUCTIVE-SQL-PIPE",
                    category="destructive_db_cloud_deploy",
                    severity="critical",
                    summary=f"Piping destructive SQL payload directly into {rcmd}.",
                    os_control="db-role:read-only-or-ephemeral-branch + credential-broker",
                    remediation="Issue read-only or ephemeral DB credentials to sandboxes; require human approval for DDL/DML drops.",
                    matched_segment=f"{left_seg} | {right_seg}",
                ),
            )

        # 本機讀取或環境輸出直接管線送往網路工具。
        if rcmd in {"nc", "netcat", "ncat", "socat", "curl", "wget"} and lcmd in {
            "cat",
            "head",
            "tail",
            "printenv",
            "env",
            "tar",
            "base64",
            "gzip",
            "security",
        }:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-EXFIL-PIPE-TO-NET",
                    category="data_exfiltration",
                    severity="critical",
                    summary=f"Piping {lcmd} output into {rcmd} can exfiltrate local data or credentials.",
                    os_control="bwrap:unshare-net + seatbelt:deny-network",
                    remediation="Block outbound network in sandbox and disallow piping local data to network clients.",
                    matched_segment=f"{left_seg} | {right_seg}",
                ),
            )


def _classify_shell_string(
    command: str,
    findings: list[RiskFinding],
    seen: set[tuple[str, str]],
    *,
    depth: int = 0,
) -> tuple[str, ...]:
    if len(command) > MAX_COMMAND_CHARS:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-BYPASS-OVERSIZED-INPUT",
                category="indirect_execution_bypass",
                severity="critical",
                summary=f"Command length exceeds classifier cap ({MAX_COMMAND_CHARS} chars); failing closed.",
                os_control="policy-validator:fail-closed-size-cap",
                remediation="Keep commands concise and avoid giant inline payloads.",
                matched_segment="<oversized-command>",
            ),
        )
        return ()

    if depth > MAX_CLASSIFY_DEPTH:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-BYPASS-NESTING-DEPTH",
                category="indirect_execution_bypass",
                severity="critical",
                summary=f"Nested shell/substitution depth exceeds cap ({MAX_CLASSIFY_DEPTH}); failing closed.",
                os_control="bwrap:no-shell-argv + seatbelt:deny-default",
                remediation="Invoke explicit argv without deeply nested shell wrappers.",
                matched_segment="<deeply-nested-command>",
            ),
        )
        return ()

    # 命令字串允許合法換行 (\n) 與 Tab (\t)，但仍封鎖 \x00、\r、ESC 與 Bidi/隱形控制碼。
    issues = find_unsafe_text_issues(command, allow_multiline_whitespace=True)
    if issues:
        _add_finding(
            findings,
            seen,
            RiskFinding(
                rule_id="SANDBOX-BYPASS-CONTROL-CHARS",
                category="indirect_execution_bypass",
                severity="critical",
                summary=f"Command contains unsafe control or invisible Unicode characters: {', '.join(issues)}.",
                os_control="policy-validator:reject-control-unicode",
                remediation="Reject commands containing null bytes, control chars, or Bidi/invisible Unicode.",
                matched_segment="<redacted-unsafe-control-input>",
            ),
        )
        return ()

    normalized_command = _strip_shell_line_continuations(command)
    segments = _split_shell_segments(normalized_command)
    _check_pipeline_patterns(segments, findings, seen, depth=depth)
    first_argv: list[str] = []
    heredoc_cache: _HeredocSummary | None = None
    for idx, (seg, _) in enumerate(segments):
        tokens, redirections, ansi_issues = _scan_shell_segment(seg)
        if ansi_issues:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-BYPASS-CONTROL-CHARS",
                    category="indirect_execution_bypass",
                    severity="critical",
                    summary=f"Command decodes unsafe control or invisible Unicode characters via ANSI-C quoting: {', '.join(ansi_issues)}.",
                    os_control="policy-validator:reject-control-unicode",
                    remediation="Reject commands encoding null bytes, control chars, or Bidi/invisible Unicode via $'...'.",
                    matched_segment="<redacted-unsafe-control-input>",
                ),
            )
            return ()
        if idx == 0:
            first_argv = tokens
        if heredoc_cache is None and any(op.endswith(("<<", "<<-")) for op, _ in redirections):
            heredoc_cache = _compute_heredoc_summary(normalized_command)
        _check_segment_tokens(
            tokens,
            seg,
            findings,
            seen,
            depth=depth,
            allow_substitutions=True,
            redirections=redirections,
            heredoc_summary=heredoc_cache,
        )
    return tuple(first_argv)


def classify_argv(argv: Sequence[str]) -> ClassificationResult:
    """對結構化 argv 陣列進行風險分類（首選介面，免除 shell 詞法歧義）。"""
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(a, str) for a in argv):
        finding = RiskFinding(
            rule_id="SANDBOX-INVALID-ARGV",
            category="indirect_execution_bypass",
            severity="critical",
            summary="argv must be a non-empty sequence of strings.",
            os_control="bwrap:argv-only-execution",
            remediation="Pass a non-empty list of string arguments.",
            matched_segment="",
        )
        return ClassificationResult(
            allowed=False,
            risk_level="critical",
            findings=(finding,),
            normalized_argv=(),
        )

    if len(argv) > MAX_ARGV_ITEMS or sum(len(a) for a in argv) > MAX_COMMAND_CHARS:
        finding = RiskFinding(
            rule_id="SANDBOX-BYPASS-OVERSIZED-INPUT",
            category="indirect_execution_bypass",
            severity="critical",
            summary=f"argv exceeds classifier cap ({MAX_ARGV_ITEMS} items / {MAX_COMMAND_CHARS} chars); failing closed.",
            os_control="policy-validator:fail-closed-size-cap",
            remediation="Pass bounded argv arrays.",
            matched_segment="<oversized-argv>",
        )
        return ClassificationResult(
            allowed=False,
            risk_level="critical",
            findings=(finding,),
            normalized_argv=(),
        )

    findings: list[RiskFinding] = []
    seen: set[tuple[str, str]] = set()
    for arg in argv:
        # 結構化 argv 允許合法多行換行 (\n) 與 Tab (\t)（例如 git commit -m 多行訊息或 python3 -c）。
        issues = find_unsafe_text_issues(arg, allow_multiline_whitespace=True)
        if issues:
            _add_finding(
                findings,
                seen,
                RiskFinding(
                    rule_id="SANDBOX-BYPASS-CONTROL-CHARS",
                    category="indirect_execution_bypass",
                    severity="critical",
                    summary=f"Argument contains unsafe control or invisible Unicode characters: {', '.join(issues)}.",
                    os_control="policy-validator:reject-control-unicode",
                    remediation="Reject arguments containing null bytes, control chars, or Bidi/invisible Unicode.",
                    matched_segment="<redacted-unsafe-control-input>",
                ),
            )
            return ClassificationResult(
                allowed=False,
                risk_level="critical",
                findings=tuple(findings),
                normalized_argv=(),
            )

    raw_joined = " ".join(argv)
    # 結構化 argv 參數為字面值，不應將 -m "literal $(rm -rf /)" 當成 shell 命令替換展開。
    _check_segment_tokens(list(argv), raw_joined, findings, seen, depth=0, allow_substitutions=False)
    risk_level = _highest_severity(findings)
    return ClassificationResult(
        allowed=not findings,
        risk_level=risk_level,
        findings=tuple(findings),
        normalized_argv=tuple(argv),
    )


def classify_command(command: str | Sequence[str]) -> ClassificationResult:
    """分類 shell 命令字串或 argv 陣列，回傳結構化風險與 OS 防線對應報告。"""
    if isinstance(command, (list, tuple)):
        return classify_argv(command)
    if not isinstance(command, str) or not command.strip():
        finding = RiskFinding(
            rule_id="SANDBOX-EMPTY-COMMAND",
            category="indirect_execution_bypass",
            severity="high",
            summary="Command must be a non-empty string or argv sequence.",
            os_control="policy-validator:fail-closed",
            remediation="Provide a concrete command to classify.",
            matched_segment="",
        )
        return ClassificationResult(
            allowed=False,
            risk_level="high",
            findings=(finding,),
            normalized_argv=(),
        )

    findings: list[RiskFinding] = []
    seen: set[tuple[str, str]] = set()
    first_argv = _classify_shell_string(command, findings, seen)
    risk_level = _highest_severity(findings)
    return ClassificationResult(
        allowed=not findings,
        risk_level=risk_level,
        findings=tuple(findings),
        normalized_argv=first_argv,
    )


def _highest_severity(findings: Sequence[RiskFinding]) -> str:
    if not findings:
        return "none"
    return max((f.severity for f in findings), key=lambda s: SEVERITY_RANK.get(s, 0))
