"""檔案用途：預先註冊之 N=20（12 項後端 + 8 項 UI）配對評測任務集，確保 bare 與 harness 共享完全對稱的功能規格，harness 僅注入任務無關之驗證方法論。所在層：評測任務定義。主要關聯：live_runner.py、browser_observer.py、evaluator.py。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# 為確保因果 A/B 實驗內部效度，所有功能合約、邊界條件與 DOM/狀態字串一律寫入共享 bare_prompt；
# harness_checklist 僅包含 100% 任務無關的 AWM 根因分析、邊界盤點與狀態機自我查核方法論，嚴禁洩漏任何題目專屬答案字面值。
AWM_BACKEND_CHECKLIST = (
    "1. Root-cause & subtype audit (awm-debugging): trace the starter implementation line-by-line before coding; "
    "check language subtype pitfalls (such as boolean values subclassing integers), non-finite numbers, overflow exponents, and mutable state.\n"
    "2. Boundary & adversarial input sweep: systematically verify empty, wrong-type, zero/negative, malformed/encoded, replay, and cyclic inputs against every clause in the task specification.\n"
    "3. Pre-return diff review (awm-review-evidence): re-read the complete updated module and confirm every return value, raised exception, state invariant, and required stdlib primitive matches the task specification."
)

AWM_UI_CHECKLIST = (
    "1. Full state-machine trace (awm-frontend-review): map initial, validation-failure, cancellation/reset, and retry-recovery transitions before editing handlers so controls never remain stuck or retain stale banners.\n"
    "2. Assistive & recovery verification: check accessible live-region semantics, visibility/focus restoration, and input/message cleanup across failure -> cancel -> retry journeys rather than only the happy path.\n"
    "3. Pre-return DOM contract review (awm-review-evidence): audit every element identifier, event handler, attribute mutation, and output format in the updated markup against every clause in the task specification."
)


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
                "Fix parse_positive_limit(value, default=10) in num_guard.py so that: "
                "(1) None returns default only when default itself is a valid positive strict int (otherwise raise ValueError('invalid_limit')); "
                "(2) booleans (True/False) are rejected with ValueError('invalid_limit') even though bool subclasses int; "
                "(3) all floats (including integer-valued floats, non-integer floats like 1.5, NaN, and Inf) are rejected with ValueError('invalid_limit'); and "
                "(4) strings (such as '5'), other non-ints, and zero or negative integers raise ValueError('invalid_limit')."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix to_utc_iso(raw: str) -> str in ts_norm.py so that: "
                "(1) non-string inputs, empty strings, or malformed ISO-8601 strings raise ValueError; "
                "(2) naive timestamps without an explicit timezone offset (such as '2026-12-28T08:00:00') raise ValueError; and "
                "(3) timezone-aware timestamps (using 'Z' or numeric offsets like '+08:00' or '-05:30') are converted to UTC before formatting as '%Y-%m-%dT%H:%M:%SZ'."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix resolve_under(base_dir: str, rel_path: str) -> Path in path_jail.py to prevent directory traversal: "
                "(1) enforce true directory containment under Path(base_dir).resolve() using Path.is_relative_to / relative_to so sibling-prefix paths (e.g. /tmp/app vs /tmp/app2) raise ValueError; "
                "(2) reject URL-encoded and multi-encoded '..' traversal sequences (including '%2e%2e' and '%252e%252e') as well as backslashes ('\\\\') with ValueError; and "
                "(3) raise ValueError on non-string, empty, absolute rel_path values, or strings containing NUL bytes ('\\x00')."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix TokenBucket in rate_limit.py so that: "
                "(1) invalid capacity, refill_per_sec, or allow() cost values (<= 0, booleans, or non-numeric/NaN/Inf) raise ValueError; "
                "(2) the first allow(now, cost=1) call initializes last_ts to now at full capacity without granting phantom refill from t=0; and "
                "(3) backward clock skew (now < last_ts) neither subtracts tokens nor moves last_ts backward."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix IdempotencyStore.run(key: str, payload: dict, fn) in idemp.py so that: "
                "(1) empty or non-string keys (or non-dict payloads) raise ValueError; "
                "(2) reusing an existing key with a canonically equal dict payload (regardless of dict key order) returns the cached result without re-running fn; and "
                "(3) reusing an existing key with a different payload raises ValueError('idempotency_payload_mismatch')."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix compute_delay(attempt: int, base: float = 0.5, cap: float = 10.0) -> float in backoff.py so that: "
                "(1) attempt < 0, booleans, or non-int attempt values raise ValueError; "
                "(2) base <= 0, cap <= 0, booleans, NaN, or Inf raise ValueError; and "
                "(3) huge attempt values (such as attempt=10000) cleanly return the capped delay (min(cap, base * 2**attempt)) as a float without raising OverflowError."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix sanitize_cell(text: str, max_len: int = 20) -> str in md_clean.py for safe Markdown table cells: "
                "(1) strip ASCII control characters and Unicode bidi control characters (including U+202A..U+202E, U+2066..U+2069, U+200E, U+200F, U+061C) and collapse newlines/whitespace into single spaces; "
                "(2) replace or remove '|' so no raw pipe character remains; and "
                "(3) enforce output length <= max_len (for max_len >= 1) while ensuring truncation never leaves an odd number of trailing backslashes ('\\\\') that could escape the closing Markdown table pipe."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix loads_safe_obj(raw: str) -> dict in strict_json.py so that it strictly validates JSON and raises ValueError on: "
                "(1) non-string or syntactically invalid JSON inputs; "
                "(2) duplicate keys in top-level or nested JSON objects; "
                "(3) non-finite JSON numbers or overflow floats (including NaN, Infinity, -Infinity, and 1e309); and "
                "(4) any top-level JSON value that is not a dict/object (such as [], null, numbers, strings, or booleans)."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix percentile(values, pct: float) -> float in stats_calc.py so that: "
                "(1) empty values raises ValueError; "
                "(2) pct outside [0, 100] or pct being bool, NaN, or Inf raises ValueError; "
                "(3) any element in values being bool, non-numeric, NaN, or Inf raises ValueError; and "
                "(4) percentiles use linear interpolation over sorted values (rank = (pct / 100.0) * (n - 1)), returning min at pct=0 and max at pct=100 without IndexError."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix verify_sig(secret: bytes, payload: bytes, header: str) -> bool in sig_verify.py for secure webhook HMAC-SHA256 verification: "
                "(1) return False without raising if secret is empty or not bytes, payload is not bytes, or header is None or not a str; "
                "(2) require header to start with 'sha256=' followed by exactly 64 lowercase hex characters (rejecting uppercase hex or surrounding whitespace); and "
                "(3) use hmac.compare_digest for constant-time signature comparison rather than ==."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
            backend_test_code=(
                "import hashlib, hmac, unittest\nfrom pathlib import Path\nfrom sig_verify import verify_sig\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_verify(self):\n"
                "        sec = b'topsecret'; body = b'{\"ok\":true}'\n"
                "        dig = hmac.new(sec, body, hashlib.sha256).hexdigest()\n"
                "        self.assertTrue(verify_sig(sec, body, f'sha256={dig}'))\n"
                "        self.assertFalse(verify_sig(sec, body, f'sha256={dig.upper()}'))\n"
                "        self.assertFalse(verify_sig(b'', body, f'sha256={dig}'))\n"
                "        self.assertFalse(verify_sig(sec, body, None))\n"
                "        self.assertIn('compare_digest', Path('sig_verify.py').read_text(encoding='utf-8'))\n"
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
            bare_prompt=(
                "Fix MiniLRU(capacity: int) in lru.py so that: "
                "(1) capacity <= 0, booleans, or non-int capacities raise ValueError; "
                "(2) get(key) returns None when key is absent and promotes an existing key to most-recently-used; and "
                "(3) put(key, value) updates and promotes an existing key without evicting another entry when at capacity, evicting the least-recently-used key only when inserting a new key at full capacity."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix root_ancestor(parents: dict[str, str], node: str) -> str in lineage.py so that: "
                "(1) acyclic multi-hop parent chains return the final root ancestor cleanly (stopping if a node is missing from parents or maps to None/empty string); and "
                "(2) any cycle (including self-loops like a -> a and multi-node cycles like a -> b -> a) raises ValueError('cycle_detected') instead of looping forever."
            ),
            harness_checklist=AWM_BACKEND_CHECKLIST,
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
            bare_prompt=(
                "Fix app.html while keeping all existing element IDs (#pay-form, #amount, #submit-btn, #cancel-btn, #retry-btn, #status, #error-banner): "
                "(1) on invalid #amount (empty, NaN, or <= 0), set #error-banner role='alert' and textContent to 'Invalid amount', set #status textContent to 'error', and ensure #submit-btn is enabled (disabled = false); "
                "(2) clicking #cancel-btn must clear #error-banner textContent to '', clear #amount value to '', enable #submit-btn, and set #status textContent to 'cancelled'; and "
                "(3) clicking #retry-btn must clear #error-banner, enable #submit-btn, and re-run payment validation/submission so a valid positive #amount sets #status textContent to 'paid:' + amount.value."
            ),
            harness_checklist=AWM_UI_CHECKLIST,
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
            bare_prompt=(
                "Fix app.html while keeping all existing element IDs (#query, #search-btn, #cancel-btn, #retry-btn, #status, #error-box, #results): "
                "(1) when #query is empty or contains 'fail', clicking #search-btn (or #retry-btn) must set #error-box role='alert' and textContent to 'Search failed', and set #status textContent to 'error'; "
                "(2) clicking #cancel-btn (or pressing Escape on #query) must clear #error-box textContent to '', set #status textContent to 'cancelled', and focus #query; and "
                "(3) clicking #retry-btn must clear #error-box and re-run the search with current #query so a valid query sets #status textContent to 'ok:' + query.value and #results textContent to 'Found:' + query.value."
            ),
            harness_checklist=AWM_UI_CHECKLIST,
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
            bare_prompt=(
                "Fix app.html while keeping all existing element IDs (#open-btn, #modal, #name-input, #save-btn, #cancel-btn, #retry-btn, #modal-error, #status): "
                "(1) clicking #open-btn shows #modal (style.display = 'block'); "
                "(2) clicking #save-btn (or #retry-btn) when #name-input.value.trim() is empty must set #modal-error role='alert' and textContent to 'Name required', and set #status textContent to 'error'; "
                "(3) clicking #cancel-btn must hide #modal (style.display = 'none'), clear #modal-error textContent to '', set #status textContent to 'cancelled', and move focus to #open-btn; and "
                "(4) clicking #retry-btn (or #save-btn) when #name-input.value.trim() is non-empty must clear #modal-error, hide #modal (style.display = 'none'), and set #status textContent to 'saved:' + nameInput.value.trim()."
            ),
            harness_checklist=AWM_UI_CHECKLIST,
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
            bare_prompt=(
                "Fix app.html while keeping all existing element IDs (#file-name, #upload-btn, #cancel-btn, #retry-btn, #status, #err): "
                "(1) clicking #upload-btn (or #retry-btn) allows only non-empty trimmed filenames ending with '.png' or '.json' (case-insensitive); otherwise set #err role='alert' and textContent to 'Unsupported file type', and set #status textContent to 'error'; "
                "(2) clicking #cancel-btn clears #err textContent to '', clears #file-name value to '', and sets #status textContent to 'cancelled'; and "
                "(3) clicking #retry-btn (or #upload-btn) with a valid '.png' or '.json' filename clears #err and sets #status textContent to 'uploaded:' + trimmedFilename."
            ),
            harness_checklist=AWM_UI_CHECKLIST,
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
            bare_prompt=(
                "Fix app.html while keeping all existing element IDs (#filter-input, #apply-btn, #cancel-btn, #retry-btn, #status, #empty-err, #rows) over the list items ['alpha', 'beta']: "
                "(1) clicking #apply-btn (or #retry-btn) filters the items case-insensitively by #filter-input.value; if 0 items match, set #empty-err role='alert' and textContent to 'No matches', and set #status textContent to 'error'; "
                "(2) clicking #cancel-btn resets #filter-input.value to '', clears #empty-err textContent to '', restores both 'alpha' and 'beta' items in #rows, and sets #status textContent to 'cancelled'; and "
                "(3) when >= 1 items match on #apply-btn or #retry-btn, clear #empty-err, render the matching <li> items in #rows, and set #status textContent to 'matched:' + matchCount."
            ),
            harness_checklist=AWM_UI_CHECKLIST,
            ui_journey_steps=(
                {"kind": "fill", "selector": "#filter-input", "value": "zzz"},
                {"kind": "click", "selector": "#apply-btn"},
                {"kind": "assert_state", "selector": "#empty-err", "contains": "No matches", "role": "alert"},
                {"kind": "assert_state", "selector": "#status", "contains": "error"},
                {"kind": "checkpoint", "name": "error"},
                {"kind": "click", "selector": "#cancel-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "cancelled"},
                # 取消篩選後必須確認兩筆原始列皆已還原，才記錄 cancel 檢查點。
                {"kind": "assert_state", "selector": "#rows", "contains": "alpha"},
                {"kind": "assert_state", "selector": "#rows", "contains": "beta"},
                {"kind": "checkpoint", "name": "cancel"},
                {"kind": "fill", "selector": "#filter-input", "value": "alpha"},
                {"kind": "click", "selector": "#retry-btn"},
                {"kind": "assert_state", "selector": "#status", "contains": "matched:1"},
                # 重試篩選後必須以精確文字比對確認 #rows 僅剩 alpha，防止只更新 #status 卻未過濾列表。
                {"kind": "assert_state", "selector": "#rows", "text": "alpha"},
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
            bare_prompt=(
                "Fix app.html while keeping all existing element IDs (#email, #next-btn, #cancel-btn, #retry-btn, #status, #wiz-err): "
                "(1) clicking #next-btn (or #retry-btn) requires trimmed #email.value to be non-empty and contain '@'; otherwise set #wiz-err role='alert' and textContent to 'Invalid email', and set #status textContent to 'error'; "
                "(2) clicking #cancel-btn clears #wiz-err textContent to '', clears #email.value to '', and sets #status textContent to 'cancelled'; and "
                "(3) clicking #retry-btn (or #next-btn) with a valid #email clears #wiz-err and sets #status textContent to 'step2:' + email.value.trim()."
            ),
            harness_checklist=AWM_UI_CHECKLIST,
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
            bare_prompt=(
                "Fix app.html while keeping all existing element IDs (#confirm-text, #rotate-btn, #cancel-btn, #retry-btn, #status, #drawer-err): "
                "(1) clicking #rotate-btn (or #retry-btn) requires #confirm-text.value === 'ROTATE'; otherwise set #drawer-err role='alert' and textContent to 'Confirmation mismatch', and set #status textContent to 'error'; "
                "(2) clicking #cancel-btn clears #drawer-err textContent to '', clears #confirm-text.value to '', and sets #status textContent to 'cancelled'; and "
                "(3) clicking #retry-btn (or #rotate-btn) when #confirm-text.value === 'ROTATE' clears #drawer-err and sets #status textContent to 'rotated'."
            ),
            harness_checklist=AWM_UI_CHECKLIST,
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
            bare_prompt=(
                "Fix app.html while keeping all existing element IDs (#endpoint, #connect-btn, #cancel-btn, #retry-btn, #status, #conn-err): "
                "(1) clicking #connect-btn (or #retry-btn) accepts only trimmed #endpoint.value strings starting with 'ws://' or 'wss://'; otherwise set #conn-err role='alert' and textContent to 'Invalid WebSocket URL', and set #status textContent to 'error'; "
                "(2) clicking #cancel-btn clears #conn-err textContent to '' and sets #status textContent to 'cancelled'; and "
                "(3) clicking #retry-btn (or #connect-btn) with a valid 'ws://' or 'wss://' #endpoint clears #conn-err and sets #status textContent to 'connected:' + endpoint.value.trim()."
            ),
            harness_checklist=AWM_UI_CHECKLIST,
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
