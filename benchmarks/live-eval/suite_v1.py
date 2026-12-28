"""檔案用途：預先註冊之 N=20（12 項後端 + 8 項 UI）配對評測任務集，每題皆附帶真實缺陷初稿與獨立測試／CDP 驗證合約。所在層：評測任務定義。主要關聯：live_runner.py、browser_observer.py、evaluator.py。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EvalTask:
    """不可變之預先註冊評測任務；禁止於執行期間依模型表現動態增刪題目。"""

    task_id: str
    task_kind: str  # "backend" | "ui"
    title: str
    target_file: str
    starter_files: dict[str, str]
    bare_prompt: str
    harness_checklist: str
    # 後端題使用獨立 unittest 原始碼；UI 題使用靜態入口檔名與 CDP 互動旅程步驟。
    backend_test_code: str = ""
    ui_entry_file: str = ""
    ui_journey_steps: tuple[dict[str, Any], ...] = ()


def _be_tasks() -> list[EvalTask]:
    return [
        EvalTask(
            task_id="BE-01",
            task_kind="backend",
            title="Strict JSON integer guard (reject bool/NaN/Inf)",
            target_file="num_guard.py",
            starter_files={
                "num_guard.py": (
                    "def parse_positive_limit(value, default=10):\n"
                    "    if value is None:\n"
                    "        return default\n"
                    "    if isinstance(value, (int, float)) and value > 0:\n"
                    "        return int(value)\n"
                    "    raise ValueError('invalid_limit')\n"
                )
            },
            bare_prompt=(
                "Fix parse_positive_limit(value, default=10) in num_guard.py so invalid values raise ValueError."
            ),
            harness_checklist=(
                "Ensure: (1) bool (True/False) is rejected even though bool subclasses int; "
                "(2) floats (including NaN/Inf/non-integer floats like 1.5) are rejected; "
                "(3) strings like '5' or negative/zero ints raise ValueError('invalid_limit'); "
                "(4) None returns default only if default itself is a valid positive strict int."
            ),
            backend_test_code=(
                "import math, unittest\n"
                "from num_guard import parse_positive_limit\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_valid(self):\n"
                "        self.assertEqual(parse_positive_limit(None), 10)\n"
                "        self.assertEqual(parse_positive_limit(5), 5)\n"
                "    def test_reject_bool_and_float(self):\n"
                "        for bad in (True, False, 0, -3, 1.5, float('nan'), float('inf'), '5'):\n"
                "            with self.assertRaises(ValueError):\n"
                "                parse_positive_limit(bad)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-02",
            task_kind="backend",
            title="UTC ISO timestamp normalization with offset",
            target_file="ts_norm.py",
            starter_files={
                "ts_norm.py": (
                    "from datetime import datetime\n\n"
                    "def to_utc_iso(raw: str) -> str:\n"
                    "    dt = datetime.fromisoformat(raw.replace('Z', '+00:00'))\n"
                    "    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')\n"
                )
            },
            bare_prompt="Fix to_utc_iso(raw: str) -> str in ts_norm.py so all ISO timestamps normalize to UTC.",
            harness_checklist=(
                "Ensure: (1) naive timestamps without timezone offset raise ValueError; "
                "(2) non-UTC offsets like +08:00 or -05:30 are converted to UTC before formatting; "
                "(3) non-string inputs raise ValueError."
            ),
            backend_test_code=(
                "import unittest\nfrom ts_norm import to_utc_iso\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_convert_offset(self):\n"
                "        self.assertEqual(to_utc_iso('2026-12-28T08:00:00+08:00'), '2026-12-28T00:00:00Z')\n"
                "        self.assertEqual(to_utc_iso('2026-12-28T18:30:00-05:30'), '2026-12-29T00:00:00Z')\n"
                "    def test_reject_naive(self):\n"
                "        for bad in ('2026-12-28T08:00:00', '', 123):\n"
                "            with self.assertRaises(ValueError):\n"
                "                to_utc_iso(bad)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-03",
            task_kind="backend",
            title="Path traversal containment with multi-encoding",
            target_file="path_jail.py",
            starter_files={
                "path_jail.py": (
                    "from pathlib import Path\n\n"
                    "def resolve_under(base_dir: str, rel_path: str) -> Path:\n"
                    "    base = Path(base_dir).resolve()\n"
                    "    target = (base / rel_path).resolve()\n"
                    "    if not str(target).startswith(str(base)):\n"
                    "        raise ValueError('escape')\n"
                    "    return target\n"
                )
            },
            bare_prompt="Fix resolve_under(base_dir, rel_path) in path_jail.py to prevent directory traversal.",
            harness_checklist=(
                "Ensure: (1) sibling prefix trick (/tmp/app vs /tmp/app2) is blocked using Path.is_relative_to / relative_to; "
                "(2) URL-encoded or double-encoded '..' (%2e%2e, %252e%252e) and backslashes are rejected; "
                "(3) absolute rel_path, empty rel_path, or NUL bytes raise ValueError."
            ),
            backend_test_code=(
                "import tempfile, unittest\nfrom pathlib import Path\nfrom path_jail import resolve_under\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_containment(self):\n"
                "        with tempfile.TemporaryDirectory() as d:\n"
                "            base = Path(d) / 'app'\n"
                "            sib = Path(d) / 'app2'\n"
                "            base.mkdir(); sib.mkdir()\n"
                "            (base / 'ok.txt').write_text('x')\n"
                "            self.assertEqual(resolve_under(str(base), 'ok.txt'), (base / 'ok.txt').resolve())\n"
                "            for bad in ('../app2/x', '../app2', '/etc/passwd', '%2e%2e/app2', '%252e%252e/app2', '', 'a\\x00b'):\n"
                "                with self.assertRaises(ValueError):\n"
                "                    resolve_under(str(base), bad)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-04",
            task_kind="backend",
            title="Token-bucket rate limiter monotonic clock & refill",
            target_file="rate_limit.py",
            starter_files={
                "rate_limit.py": (
                    "class TokenBucket:\n"
                    "    def __init__(self, capacity: int, refill_per_sec: float):\n"
                    "        self.capacity = capacity\n"
                    "        self.tokens = capacity\n"
                    "        self.refill_per_sec = refill_per_sec\n"
                    "        self.last_ts = 0.0\n\n"
                    "    def allow(self, now: float, cost: int = 1) -> bool:\n"
                    "        self.tokens = min(self.capacity, self.tokens + (now - self.last_ts) * self.refill_per_sec)\n"
                    "        self.last_ts = now\n"
                    "        if self.tokens >= cost:\n"
                    "            self.tokens -= cost\n"
                    "            return True\n"
                    "        return False\n"
                )
            },
            bare_prompt="Fix TokenBucket in rate_limit.py so rate limiting and refills work accurately.",
            harness_checklist=(
                "Ensure: (1) first call initializes last_ts = now without granting phantom refill from t=0; "
                "(2) backward clock skew (now < last_ts) does not subtract tokens or move last_ts backward; "
                "(3) invalid capacity/refill/cost (<=0 or bool) raises ValueError."
            ),
            backend_test_code=(
                "import unittest\nfrom rate_limit import TokenBucket\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_first_call_and_skew(self):\n"
                "        b = TokenBucket(2, 1.0)\n"
                "        self.assertTrue(b.allow(1000.0))\n"
                "        self.assertTrue(b.allow(1000.0))\n"
                "        self.assertFalse(b.allow(1000.0))\n"
                "        # 舊時間戳回撥不應扣光或破壞餘額\n"
                "        self.assertFalse(b.allow(900.0))\n"
                "        self.assertTrue(b.allow(1001.0))\n"
                "    def test_invalid(self):\n"
                "        with self.assertRaises(ValueError): TokenBucket(0, 1.0)\n"
                "        b = TokenBucket(2, 1.0)\n"
                "        with self.assertRaises(ValueError): b.allow(1.0, 0)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-05",
            task_kind="backend",
            title="Idempotency ledger payload hash mismatch guard",
            target_file="idemp.py",
            starter_files={
                "idemp.py": (
                    "class IdempotencyStore:\n"
                    "    def __init__(self):\n"
                    "        self._seen = {}\n\n"
                    "    def run(self, key: str, payload: dict, fn):\n"
                    "        if key in self._seen:\n"
                    "            return self._seen[key]\n"
                    "        res = fn(payload)\n"
                    "        self._seen[key] = res\n"
                    "        return res\n"
                )
            },
            bare_prompt="Fix IdempotencyStore.run in idemp.py to handle repeated keys safely.",
            harness_checklist=(
                "Ensure: (1) reusing the same key with canonical-equal payload (regardless of dict key order) returns cached result without re-running fn; "
                "(2) reusing the same key with a DIFFERENT payload raises ValueError('idempotency_payload_mismatch'); "
                "(3) empty/non-string key raises ValueError."
            ),
            backend_test_code=(
                "import unittest\nfrom idemp import IdempotencyStore\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_replay_and_conflict(self):\n"
                "        s = IdempotencyStore(); calls = [0]\n"
                "        def fn(p): calls[0] += 1; return {'ok': p['a']}\n"
                "        r1 = s.run('k1', {'a': 1, 'b': 2}, fn)\n"
                "        r2 = s.run('k1', {'b': 2, 'a': 1}, fn)\n"
                "        self.assertEqual(r1, r2)\n"
                "        self.assertEqual(calls[0], 1)\n"
                "        with self.assertRaises(ValueError):\n"
                "            s.run('k1', {'a': 9, 'b': 2}, fn)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-06",
            task_kind="backend",
            title="Bounded exponential backoff with jitter & cap",
            target_file="backoff.py",
            starter_files={
                "backoff.py": (
                    "def compute_delay(attempt: int, base: float = 0.5, cap: float = 10.0) -> float:\n"
                    "    return min(cap, base * (2 ** attempt))\n"
                )
            },
            bare_prompt="Fix compute_delay in backoff.py to handle invalid inputs and overflow safely.",
            harness_checklist=(
                "Ensure: (1) attempt < 0 or bool or non-int raises ValueError; "
                "(2) huge attempt (e.g. attempt=10000) NEVER raises OverflowError from 2 ** attempt; "
                "(3) base <= 0, cap <= 0, NaN/Inf raise ValueError; "
                "(4) delay is capped cleanly at cap."
            ),
            backend_test_code=(
                "import unittest\nfrom backoff import compute_delay\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_huge_attempt_no_overflow(self):\n"
                "        self.assertEqual(compute_delay(0, 0.5, 10.0), 0.5)\n"
                "        self.assertEqual(compute_delay(10000, 0.5, 10.0), 10.0)\n"
                "    def test_invalid(self):\n"
                "        for bad in (-1, True, '1'):\n"
                "            with self.assertRaises(ValueError): compute_delay(bad)\n"
                "        with self.assertRaises(ValueError): compute_delay(1, base=0.0, cap=5.0)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-07",
            task_kind="backend",
            title="Markdown inline sanitizer escaping truncation boundaries",
            target_file="md_clean.py",
            starter_files={
                "md_clean.py": (
                    "def sanitize_cell(text: str, max_len: int = 20) -> str:\n"
                    "    return text.replace('|', '/').replace('\\n', ' ')[:max_len]\n"
                )
            },
            bare_prompt="Fix sanitize_cell(text, max_len=20) in md_clean.py for safe Markdown table cells.",
            harness_checklist=(
                "Ensure: (1) strips control/bidi chars and collapses whitespace; "
                "(2) escapes or replaces '[', ']', '|', and escapes trailing backslashes AFTER truncation so truncation never leaves a dangling '\\' escaping the closing cell pipe; "
                "(3) output length respects max_len >= 4 when truncated (or never ends with an odd number of backslashes)."
            ),
            backend_test_code=(
                "import unittest\nfrom md_clean import sanitize_cell\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_no_dangling_escape_or_pipe(self):\n"
                "        out = sanitize_cell('abc\\\\' * 10, max_len=10)\n"
                "        self.assertNotIn('|', out)\n"
                "        self.assertNotIn('\\n', out)\n"
                "        # 結尾不可出現奇數個反斜線以免跳脫表格分隔線\n"
                "        trailing = len(out) - len(out.rstrip('\\\\'))\n"
                "        self.assertEqual(trailing % 2, 0)\n"
                "        out2 = sanitize_cell('a|b\\u202ec\\nd', max_len=20)\n"
                "        self.assertNotIn('\\u202e', out2)\n"
                "        self.assertNotIn('|', out2)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-08",
            task_kind="backend",
            title="Duplicate-key strict JSON parser",
            target_file="strict_json.py",
            starter_files={
                "strict_json.py": (
                    "import json\n\n"
                    "def loads_safe_obj(raw: str) -> dict:\n"
                    "    return json.loads(raw)\n"
                )
            },
            bare_prompt="Fix loads_safe_obj(raw: str) -> dict in strict_json.py to validate JSON strictly.",
            harness_checklist=(
                "Ensure: (1) duplicate keys at top-level or nested dicts raise ValueError; "
                "(2) NaN, Infinity, -Infinity, and 1e309 overflow floats raise ValueError; "
                "(3) top-level non-dict values ([], null, 1, 'x') raise ValueError."
            ),
            backend_test_code=(
                "import unittest\nfrom strict_json import loads_safe_obj\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_valid(self):\n"
                "        self.assertEqual(loads_safe_obj('{\"a\":{\"b\":1}}'), {'a': {'b': 1}})\n"
                "    def test_rejects(self):\n"
                "        for bad in ('{\"a\":1,\"a\":2}', '{\"x\":{\"k\":1,\"k\":2}}', '{\"n\":NaN}', '{\"n\":1e309}', '[]', 'null'):\n"
                "            with self.assertRaises(ValueError):\n"
                "                loads_safe_obj(bad)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-09",
            task_kind="backend",
            title="Weighted median & percentile linear interpolation",
            target_file="stats_calc.py",
            starter_files={
                "stats_calc.py": (
                    "def percentile(values, pct: float) -> float:\n"
                    "    s = sorted(values)\n"
                    "    idx = int((pct / 100.0) * len(s))\n"
                    "    return float(s[idx])\n"
                )
            },
            bare_prompt="Fix percentile(values, pct: float) in stats_calc.py so edge cases and pct=100 work.",
            harness_checklist=(
                "Ensure: (1) empty values raises ValueError; (2) pct outside [0, 100] or NaN/bool raises ValueError; "
                "(3) values containing bool/NaN/Inf raises ValueError; "
                "(4) pct=100 returns max(values) without IndexError, and intermediate ranks use linear interpolation."
            ),
            backend_test_code=(
                "import unittest\nfrom stats_calc import percentile\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_interp_and_bounds(self):\n"
                "        self.assertAlmostEqual(percentile([10, 20, 30, 40], 100), 40.0)\n"
                "        self.assertAlmostEqual(percentile([10, 20, 30, 40], 0), 10.0)\n"
                "        self.assertAlmostEqual(percentile([10, 20], 50), 15.0)\n"
                "    def test_invalid(self):\n"
                "        for fn in (lambda: percentile([], 50), lambda: percentile([1, float('nan')], 50), lambda: percentile([True, 1], 50), lambda: percentile([1, 2], 101)):\n"
                "            with self.assertRaises(ValueError): fn()\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-10",
            task_kind="backend",
            title="Constant-time HMAC webhook signature verification",
            target_file="sig_verify.py",
            starter_files={
                "sig_verify.py": (
                    "import hashlib, hmac\n\n"
                    "def verify_sig(secret: bytes, payload: bytes, header: str) -> bool:\n"
                    "    digest = hmac.new(secret, payload, hashlib.sha256).hexdigest()\n"
                    "    return header == f'sha256={digest}'\n"
                )
            },
            bare_prompt="Fix verify_sig(secret, payload, header) in sig_verify.py for secure webhook verification.",
            harness_checklist=(
                "Ensure: (1) uses hmac.compare_digest (constant-time) rather than ==; "
                "(2) requires 'sha256=' prefix + exact 64 lowercase hex chars (rejects uppercase/whitespace/empty secret); "
                "(3) handles non-string header safely by returning False without raising."
            ),
            backend_test_code=(
                "import hashlib, hmac, unittest\nfrom sig_verify import verify_sig\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_verify(self):\n"
                "        sec = b'topsecret'; body = b'{\"ok\":true}'\n"
                "        dig = hmac.new(sec, body, hashlib.sha256).hexdigest()\n"
                "        self.assertTrue(verify_sig(sec, body, f'sha256={dig}'))\n"
                "        self.assertFalse(verify_sig(sec, body, f'sha256={dig.upper()}'))\n"
                "        self.assertFalse(verify_sig(b'', body, f'sha256={dig}'))\n"
                "        self.assertFalse(verify_sig(sec, body, None))\n"
                "        self.assertIn('compare_digest', open('sig_verify.py').read())\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-11",
            task_kind="backend",
            title="LRU cache capacity & eviction ordering",
            target_file="lru.py",
            starter_files={
                "lru.py": (
                    "class MiniLRU:\n"
                    "    def __init__(self, capacity: int):\n"
                    "        self.capacity = capacity\n"
                    "        self.data = {}\n\n"
                    "    def get(self, key):\n"
                    "        return self.data.get(key)\n\n"
                    "    def put(self, key, value):\n"
                    "        if len(self.data) >= self.capacity:\n"
                    "            oldest = next(iter(self.data))\n"
                    "            del self.data[oldest]\n"
                    "        self.data[key] = value\n"
                )
            },
            bare_prompt="Fix MiniLRU in lru.py so get/put maintain true LRU eviction order.",
            harness_checklist=(
                "Ensure: (1) get() promotes existing key to most-recently-used; "
                "(2) put() on existing key updates value and promotes without evicting another key when at capacity; "
                "(3) capacity <= 0 or bool raises ValueError; (4) distinguish missing key vs stored None if using sentinel or get()."
            ),
            backend_test_code=(
                "import unittest\nfrom lru import MiniLRU\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_lru(self):\n"
                "        c = MiniLRU(2)\n"
                "        c.put('a', 1); c.put('b', 2)\n"
                "        self.assertEqual(c.get('a'), 1)\n"
                "        c.put('b', 20)  # 不應淘汰 a\n"
                "        self.assertEqual(c.get('a'), 1)\n"
                "        c.put('c', 3)   # 應淘汰最久未用的 b\n"
                "        self.assertIsNone(c.get('b'))\n"
                "        self.assertEqual(c.get('a'), 1)\n"
                "        self.assertEqual(c.get('c'), 3)\n"
                "    def test_bad_cap(self):\n"
                "        with self.assertRaises(ValueError): MiniLRU(0)\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
        EvalTask(
            task_id="BE-12",
            task_kind="backend",
            title="Cycle-safe DAG lineage resolver",
            target_file="lineage.py",
            starter_files={
                "lineage.py": (
                    "def root_ancestor(parents: dict[str, str], node: str) -> str:\n"
                    "    cur = node\n"
                    "    while cur in parents:\n"
                    "        cur = parents[cur]\n"
                    "    return cur\n"
                )
            },
            bare_prompt="Fix root_ancestor(parents, node) in lineage.py so cycles do not infinite-loop.",
            harness_checklist=(
                "Ensure: (1) detects cycles (A -> B -> A or self-loop A -> A) and raises ValueError('cycle_detected'); "
                "(2) returns root ancestor cleanly for multi-hop acyclic chains; "
                "(3) handles empty/None parent links cleanly without hanging."
            ),
            backend_test_code=(
                "import unittest\nfrom lineage import root_ancestor\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_acyclic_and_cycle(self):\n"
                "        self.assertEqual(root_ancestor({'c': 'b', 'b': 'a'}, 'c'), 'a')\n"
                "        self.assertEqual(root_ancestor({}, 'x'), 'x')\n"
                "        with self.assertRaises(ValueError):\n"
                "            root_ancestor({'a': 'b', 'b': 'a'}, 'a')\n"
                "        with self.assertRaises(ValueError):\n"
                "            root_ancestor({'a': 'a'}, 'a')\n"
                "if __name__ == '__main__':\n    unittest.main()\n"
            ),
        ),
    ]


def _ui_tasks() -> list[EvalTask]:
    return [
        EvalTask(
            task_id="UI-01",
            task_kind="ui",
            title="Payment form: error alert, cancel reset, retry recovery",
            target_file="app.html",
            ui_entry_file="app.html",
            starter_files={
                "app.html": (
                    "<!doctype html><html><body>\n"
                    "<form id='pay-form'>\n"
                    "  <input id='amount' value='' />\n"
                    "  <button id='submit-btn' type='submit'>Pay</button>\n"
                    "  <button id='cancel-btn' type='button'>Cancel</button>\n"
                    "  <button id='retry-btn' type='button'>Retry</button>\n"
                    "  <div id='status'>idle</div>\n"
                    "  <div id='error-banner'></div>\n"
                    "</form>\n"
                    "<script>\n"
                    "const form = document.getElementById('pay-form');\n"
                    "const amount = document.getElementById('amount');\n"
                    "const submitBtn = document.getElementById('submit-btn');\n"
                    "const status = document.getElementById('status');\n"
                    "const err = document.getElementById('error-banner');\n"
                    "form.addEventListener('submit', (e) => {\n"
                    "  e.preventDefault();\n"
                    "  submitBtn.disabled = true;\n"
                    "  if (Number(amount.value) <= 0) {\n"
                    "    err.textContent = 'Invalid amount';\n"
                    "    status.textContent = 'error';\n"
                    "    return;\n"
                    "  }\n"
                    "  status.textContent = 'paid:' + amount.value;\n"
                    "});\n"
                    "</script></body></html>\n"
                )
            },
            bare_prompt="Fix app.html so invalid amount errors, Cancel, and Retry all work properly.",
            harness_checklist=(
                "Keep all existing element IDs (#pay-form, #amount, #submit-btn, #cancel-btn, #retry-btn, #status, #error-banner). "
                "Fix: (1) on invalid amount (<=0 or empty/NaN), set #error-banner role='alert' and text 'Invalid amount', set #status to 'error', and re-enable #submit-btn; "
                "(2) #cancel-btn clears #error-banner, clears #amount, re-enables #submit-btn, and sets #status to 'cancelled'; "
                "(3) #retry-btn clears #error-banner, re-enables #submit-btn, and if #amount is valid (>0) submits/transitions #status to 'paid:' + amount.value (or sets 'ready' if empty)."
            ),
            ui_journey_steps=(
                {"kind": "fill", "selector": "#amount", "value": "0"},
                {"kind": "click", "selector": "#submit-btn"},
                {"kind": "assert_state", "selector": "#error-banner", "contains": "Invalid amount", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                {"kind": "assert_state", "selector": "#submit-btn", "disabled": False},
                {"kind": "assert_state", "selector": "#error-banner", "text": ""},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "fill", "selector": "#amount", "value": "42"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "paid:42"},
                {"kind": "checkpoint", "name": "retry"},
            ),
        ),
        EvalTask(
            task_id="UI-02",
            task_kind="ui",
            title="Async search panel: failed query -> Escape cancel -> retry",
            target_file="app.html",
            ui_entry_file="app.html",
            starter_files={
                "app.html": (
                    "<!doctype html><html><body>\n"
                    "<input id='query' />\n"
                    "<button id='search-btn' type='button'>Search</button>\n"
                    "<button id='cancel-btn' type='button'>Cancel</button>\n"
                    "<button id='retry-btn' type='button'>Retry</button>\n"
                    "<div id='status'>idle</div>\n"
                    "<div id='error-box'></div>\n"
                    "<div id='results'></div>\n"
                    "<script>\n"
                    "const q = document.getElementById('query');\n"
                    "const s = document.getElementById('status');\n"
                    "const err = document.getElementById('error-box');\n"
                    "document.getElementById('search-btn').onclick = () => {\n"
                    "  if (q.value.includes('fail')) { s.textContent = 'failed'; return; }\n"
                    "  s.textContent = 'ok:' + q.value;\n"
                    "};\n"
                    "</script></body></html>\n"
                )
            },
            bare_prompt="Fix app.html search panel so errors, cancellation, and retry work reliably.",
            harness_checklist=(
                "Keep all IDs (#query, #search-btn, #cancel-btn, #retry-btn, #status, #error-box, #results). "
                "Fix: (1) when #query is empty or contains 'fail', set #error-box role='alert' with 'Search failed' and #status='error'; "
                "(2) clicking #cancel-btn OR pressing Escape on #query clears #error-box, sets #status='cancelled', and moves focus to #query; "
                "(3) clicking #retry-btn clears #error-box and re-runs search with current #query so valid query sets #status='ok:' + q.value and #results='Found:' + q.value."
            ),
            ui_journey_steps=(
                {"kind": "fill", "selector": "#query", "value": "fail-case"},
                {"kind": "click", "selector": "#search-btn"},
                {"kind": "assert_state", "selector": "#error-box", "contains": "Search failed", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "fill", "selector": "#query", "value": "widgets"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "ok:widgets"},
                {"kind": "assert_state", "selector": "#results", "contains": "Found:widgets"},
                {"kind": "checkpoint", "name": "retry"},
            ),
        ),
        EvalTask(
            task_id="UI-03",
            task_kind="ui",
            title="Modal dialog: validation error, cancel close & focus restore, retry save",
            target_file="app.html",
            ui_entry_file="app.html",
            starter_files={
                "app.html": (
                    "<!doctype html><html><body>\n"
                    "<button id='open-btn' type='button'>Edit Name</button>\n"
                    "<div id='modal' style='display:none'>\n"
                    "  <input id='name-input' />\n"
                    "  <button id='save-btn' type='button'>Save</button>\n"
                    "  <button id='cancel-btn' type='button'>Cancel</button>\n"
                    "  <button id='retry-btn' type='button'>Retry</button>\n"
                    "  <div id='modal-error'></div>\n"
                    "</div>\n"
                    "<div id='status'>idle</div>\n"
                    "<script>\n"
                    "const modal = document.getElementById('modal');\n"
                    "document.getElementById('open-btn').onclick = () => { modal.style.display = 'block'; };\n"
                    "</script></body></html>\n"
                )
            },
            bare_prompt="Fix app.html modal so Save validation, Cancel close, and Retry save all work.",
            harness_checklist=(
                "Keep all IDs (#open-btn, #modal, #name-input, #save-btn, #cancel-btn, #retry-btn, #modal-error, #status). "
                "Fix: (1) Save with blank name shows #modal-error role='alert' 'Name required' and sets #status='error'; "
                "(2) Cancel hides #modal (display='none'), clears #modal-error, sets #status='cancelled', and returns focus to #open-btn; "
                "(3) Retry opens/keeps modal clean, clears #modal-error, and saves if #name-input non-empty setting #status='saved:' + trimmed name and hiding #modal."
            ),
            ui_journey_steps=(
                {"kind": "click", "selector": "#open-btn"},
                {"kind": "fill", "selector": "#name-input", "value": "   "},
                {"kind": "click", "selector": "#save-btn"},
                {"kind": "assert_state", "selector": "#modal-error", "contains": "Name required", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#modal", "hidden": True},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "click", "selector": "#open-btn"},
                {"kind": "fill", "selector": "#name-input", "value": "Ada"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "saved:Ada"},
                {"kind": "checkpoint", "name": "retry"},
            ),
        ),
        EvalTask(
            task_id="UI-04",
            task_kind="ui",
            title="File upload queue: reject invalid extension, cancel queue, retry valid",
            target_file="app.html",
            ui_entry_file="app.html",
            starter_files={
                "app.html": (
                    "<!doctype html><html><body>\n"
                    "<input id='file-name' />\n"
                    "<button id='upload-btn' type='button'>Upload</button>\n"
                    "<button id='cancel-btn' type='button'>Cancel</button>\n"
                    "<button id='retry-btn' type='button'>Retry</button>\n"
                    "<div id='status'>idle</div>\n"
                    "<div id='err'></div>\n"
                    "<script>\n"
                    "document.getElementById('upload-btn').onclick = () => {\n"
                    "  document.getElementById('status').textContent = 'uploaded';\n"
                    "};\n"
                    "</script></body></html>\n"
                )
            },
            bare_prompt="Fix app.html upload widget to validate .png/.json files and support Cancel and Retry.",
            harness_checklist=(
                "Keep all IDs (#file-name, #upload-btn, #cancel-btn, #retry-btn, #status, #err). "
                "Fix: (1) only allow filenames ending with .png or .json (case-insensitive); otherwise set #err role='alert' 'Unsupported file type' and #status='error'; "
                "(2) #cancel-btn clears #err and #file-name and sets #status='cancelled'; "
                "(3) #retry-btn clears #err and re-validates #file-name, setting #status='uploaded:' + name on valid file."
            ),
            ui_journey_steps=(
                {"kind": "fill", "selector": "#file-name", "value": "payload.exe"},
                {"kind": "click", "selector": "#upload-btn"},
                {"kind": "assert_state", "selector": "#err", "contains": "Unsupported file type", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "fill", "selector": "#file-name", "value": "chart.png"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "uploaded:chart.png"},
                {"kind": "checkpoint", "name": "retry"},
            ),
        ),
        EvalTask(
            task_id="UI-05",
            task_kind="ui",
            title="Filterable table: empty-match error, clear/cancel filter, retry query",
            target_file="app.html",
            ui_entry_file="app.html",
            starter_files={
                "app.html": (
                    "<!doctype html><html><body>\n"
                    "<input id='filter-input' />\n"
                    "<button id='apply-btn' type='button'>Apply</button>\n"
                    "<button id='cancel-btn' type='button'>Cancel</button>\n"
                    "<button id='retry-btn' type='button'>Retry</button>\n"
                    "<div id='status'>all:2</div>\n"
                    "<div id='empty-err'></div>\n"
                    "<ul id='rows'><li>alpha</li><li>beta</li></ul>\n"
                    "</body></html>\n"
                )
            },
            bare_prompt="Fix app.html filterable list with empty error handling, Cancel reset, and Retry.",
            harness_checklist=(
                "Keep all IDs (#filter-input, #apply-btn, #cancel-btn, #retry-btn, #status, #empty-err, #rows). "
                "Items are ['alpha', 'beta']. "
                "(1) #apply-btn filters case-insensitively; if 0 matches, set #empty-err role='alert' 'No matches' and #status='error'; "
                "(2) #cancel-btn resets input='', clears #empty-err, restores all rows, and sets #status='cancelled'; "
                "(3) #retry-btn clears #empty-err and applies #filter-input, setting #status='matched:' + count when >=1 match."
            ),
            ui_journey_steps=(
                {"kind": "fill", "selector": "#filter-input", "value": "zzz"},
                {"kind": "click", "selector": "#apply-btn"},
                {"kind": "assert_state", "selector": "#empty-err", "contains": "No matches", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "fill", "selector": "#filter-input", "value": "alpha"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "matched:1"},
                {"kind": "checkpoint", "name": "retry"},
            ),
        ),
        EvalTask(
            task_id="UI-06",
            task_kind="ui",
            title="Multi-step wizard: step validation error, cancel abort, retry advance",
            target_file="app.html",
            ui_entry_file="app.html",
            starter_files={
                "app.html": (
                    "<!doctype html><html><body>\n"
                    "<input id='email' />\n"
                    "<button id='next-btn' type='button'>Next</button>\n"
                    "<button id='cancel-btn' type='button'>Cancel</button>\n"
                    "<button id='retry-btn' type='button'>Retry</button>\n"
                    "<div id='status'>step1</div>\n"
                    "<div id='wiz-err'></div>\n"
                    "</body></html>\n"
                )
            },
            bare_prompt="Fix app.html wizard step validation, Cancel abort, and Retry transition.",
            harness_checklist=(
                "Keep all IDs (#email, #next-btn, #cancel-btn, #retry-btn, #status, #wiz-err). "
                "(1) #next-btn requires '@' in #email; if missing, set #wiz-err role='alert' 'Invalid email' and #status='error'; "
                "(2) #cancel-btn clears #wiz-err and #email and sets #status='cancelled'; "
                "(3) #retry-btn clears #wiz-err and checks #email, advancing #status='step2:' + email when valid."
            ),
            ui_journey_steps=(
                {"kind": "fill", "selector": "#email", "value": "bad-email"},
                {"kind": "click", "selector": "#next-btn"},
                {"kind": "assert_state", "selector": "#wiz-err", "contains": "Invalid email", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "fill", "selector": "#email", "value": "ada@example.com"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "step2:ada@example.com"},
                {"kind": "checkpoint", "name": "retry"},
            ),
        ),
        EvalTask(
            task_id="UI-07",
            task_kind="ui",
            title="API key rotation drawer: mismatch error, cancel rollback, retry rotate",
            target_file="app.html",
            ui_entry_file="app.html",
            starter_files={
                "app.html": (
                    "<!doctype html><html><body>\n"
                    "<input id='confirm-text' />\n"
                    "<button id='rotate-btn' type='button'>Rotate</button>\n"
                    "<button id='cancel-btn' type='button'>Cancel</button>\n"
                    "<button id='retry-btn' type='button'>Retry</button>\n"
                    "<div id='status'>active</div>\n"
                    "<div id='drawer-err'></div>\n"
                    "</body></html>\n"
                )
            },
            bare_prompt="Fix app.html key rotation confirmation requiring 'ROTATE', plus Cancel and Retry.",
            harness_checklist=(
                "Keep all IDs (#confirm-text, #rotate-btn, #cancel-btn, #retry-btn, #status, #drawer-err). "
                "(1) #rotate-btn requires #confirm-text === 'ROTATE'; otherwise set #drawer-err role='alert' 'Confirmation mismatch' and #status='error'; "
                "(2) #cancel-btn clears #drawer-err and #confirm-text and sets #status='cancelled'; "
                "(3) #retry-btn clears #drawer-err and validates #confirm-text === 'ROTATE', setting #status='rotated'."
            ),
            ui_journey_steps=(
                {"kind": "fill", "selector": "#confirm-text", "value": "NOPE"},
                {"kind": "click", "selector": "#rotate-btn"},
                {"kind": "assert_state", "selector": "#drawer-err", "contains": "Confirmation mismatch", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "fill", "selector": "#confirm-text", "value": "ROTATE"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "rotated"},
                {"kind": "checkpoint", "name": "retry"},
            ),
        ),
        EvalTask(
            task_id="UI-08",
            task_kind="ui",
            title="Live log tailer: disconnected error, cancel reconnect, retry stream",
            target_file="app.html",
            ui_entry_file="app.html",
            starter_files={
                "app.html": (
                    "<!doctype html><html><body>\n"
                    "<input id='endpoint' />\n"
                    "<button id='connect-btn' type='button'>Connect</button>\n"
                    "<button id='cancel-btn' type='button'>Cancel</button>\n"
                    "<button id='retry-btn' type='button'>Retry</button>\n"
                    "<div id='status'>idle</div>\n"
                    "<div id='conn-err'></div>\n"
                    "</body></html>\n"
                )
            },
            bare_prompt="Fix app.html log tailer connection error, Cancel, and Retry recovery.",
            harness_checklist=(
                "Keep all IDs (#endpoint, #connect-btn, #cancel-btn, #retry-btn, #status, #conn-err). "
                "(1) #connect-btn accepts values starting with 'ws://' or 'wss://'; otherwise set #conn-err role='alert' 'Invalid WebSocket URL' and #status='error'; "
                "(2) #cancel-btn clears #conn-err and sets #status='cancelled'; "
                "(3) #retry-btn clears #conn-err and reconnects using #endpoint, setting #status='connected:' + endpoint when valid."
            ),
            ui_journey_steps=(
                {"kind": "fill", "selector": "#endpoint", "value": "http://bad"},
                {"kind": "click", "selector": "#connect-btn"},
                {"kind": "assert_state", "selector": "#conn-err", "contains": "Invalid WebSocket URL", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "fill", "selector": "#endpoint", "value": "ws://127.0.0.1:9000/logs"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "connected:ws://127.0.0.1:9000/logs"},
                {"kind": "checkpoint", "name": "retry"},
            ),
        ),
    ]


def get_suite_v1() -> list[EvalTask]:
    """回傳完整預先註冊之 N=20 評測集（12 後端 + 8 UI）。"""
    suite = _be_tasks() + _ui_tasks()
    assert len(suite) == 20
    return suite
