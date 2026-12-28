#!/usr/bin/env node
/**
 * 檔案用途：零外部相依之 Chrome DevTools Protocol (CDP) 瀏覽器驅動腳本，使用 Node 22+ 內建 WebSocket 執行真實 DOM 互動並產出實測檢查點與截圖。
 * 所在層：即時瀏覽器觀測。主要關聯：browser_observer.py、suite_v1.py、live_runner.py。
 */

import fs from "node:fs";

function parseArgs(argv) {
  const args = {};
  for (let i = 2; i < argv.length; i += 1) {
    const key = argv[i];
    if (key.startsWith("--") && i + 1 < argv.length) {
      args[key.slice(2)] = argv[i + 1];
      i += 1;
    }
  }
  return args;
}

function assertLoopbackUrl(raw, expectedProtocol, flagName) {
  // 嚴格限制僅能連線至本機 127.0.0.1 合法連接埠，阻擋 file:// 本機檔案讀取、帳密跳板（127.0.0.1@evil）與外部主機外連。
  if (typeof raw !== "string" || !raw.startsWith(`${expectedProtocol}//127.0.0.1:`)) {
    throw new Error(`invalid_${flagName}_origin`);
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`invalid_${flagName}_url`);
  }
  if (
    parsed.protocol !== expectedProtocol ||
    parsed.hostname !== "127.0.0.1" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    !/^\d+$/.test(parsed.port)
  ) {
    throw new Error(`invalid_${flagName}_origin`);
  }
  const portNum = Number(parsed.port);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error(`invalid_${flagName}_port`);
  }
  return parsed.toString();
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.ws = null;
    this.closedReason = null;
  }

  _rejectAllPending(reason) {
    // 連線中斷或收到損毀 JSON 時立即拒絕所有等待中的 RPC，避免傻等 8 秒逾時卡死。
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject(new Error(reason));
    }
  }

  async connect() {
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          reject(new Error("cdp_connect_timeout"));
        }
      }, 8000);
      ws.addEventListener("open", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      });
      ws.addEventListener("error", (err) => {
        const reason = `cdp_ws_error:${err?.message || "unknown"}`;
        this.closedReason = reason;
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(reason));
        }
        this._rejectAllPending(reason);
      });
      ws.addEventListener("close", (evt) => {
        const reason = `cdp_ws_closed:${evt?.code ?? 0}`;
        this.closedReason = reason;
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(reason));
        }
        this._rejectAllPending(reason);
      });
      ws.addEventListener("message", (evt) => {
        let msg;
        try {
          msg = JSON.parse(String(evt.data));
        } catch (err) {
          const reason = `cdp_invalid_json:${err?.message || "parse_error"}`;
          this.closedReason = reason;
          this._rejectAllPending(reason);
          this.close();
          return;
        }
        if (typeof msg.id === "number" && this.pending.has(msg.id)) {
          const entry = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(entry.timer);
          if (msg.error) {
            entry.reject(new Error(`cdp_rpc_error:${msg.error.code}:${msg.error.message}`));
          } else {
            entry.resolve(msg.result || {});
          }
        } else if (msg.method) {
          this.events.push({ method: msg.method, params: msg.params || {} });
        }
      });
    });
  }

  send(method, params = {}, timeoutMs = 8000) {
    if (this.closedReason || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error(this.closedReason || "cdp_ws_not_open"));
    }
    const id = this.nextId;
    this.nextId += 1;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`cdp_timeout:${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.ws.send(JSON.stringify({ id, method, params }));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new Error(`cdp_send_failed:${err?.message || "unknown"}`));
      }
    });
  }

  async evalJs(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      const text =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        "runtime_exception";
      throw new Error(`dom_eval_exception:${text}`);
    }
    return res.result ? res.result.value : undefined;
  }

  close() {
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // 關閉連線時忽略已斷線錯誤，確保清理流程不中斷。
      }
    }
  }
}

async function waitForPageLoad(client, url) {
  await client.send("Page.enable");
  await client.send("Runtime.enable");
  await client.send("Page.navigate", { url });
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    const ready = await client.evalJs("document.readyState");
    if (ready === "complete" || ready === "interactive") {
      await new Promise((r) => setTimeout(r, 80));
      return;
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error("page_load_timeout");
}

async function runSteps(client, steps) {
  const stepLog = [];
  const checkpoints = [];
  const domAssertions = [];
  let passed = true;
  let failureReason = null;

  for (const step of steps) {
    const kind = step.kind;
    try {
      if (kind === "fill") {
        const res = await client.evalJs(`(() => {
          const el = document.querySelector(${JSON.stringify(step.selector)});
          if (!el) return { ok: false, err: "missing_element" };
          el.focus();
          el.value = ${JSON.stringify(step.value)};
          el.dispatchEvent(new Event("input", { bubbles: true }));
          el.dispatchEvent(new Event("change", { bubbles: true }));
          return { ok: true };
        })()`);
        if (!res?.ok) throw new Error(res?.err || "fill_failed");
        stepLog.push({ kind, selector: step.selector, ok: true });
      } else if (kind === "click") {
        const res = await client.evalJs(`(() => {
          const el = document.querySelector(${JSON.stringify(step.selector)});
          if (!el) return { ok: false, err: "missing_element" };
          if (el.disabled) return { ok: false, err: "element_disabled" };
          el.click();
          return { ok: true };
        })()`);
        if (!res?.ok) throw new Error(res?.err || "click_failed");
        stepLog.push({ kind, selector: step.selector, ok: true });
      } else if (kind === "keydown") {
        const res = await client.evalJs(`(() => {
          const el = document.querySelector(${JSON.stringify(step.selector || "body")});
          if (!el) return { ok: false, err: "missing_element" };
          el.dispatchEvent(new KeyboardEvent("keydown", { key: ${JSON.stringify(step.key)}, bubbles: true }));
          return { ok: true };
        })()`);
        if (!res?.ok) throw new Error(res?.err || "keydown_failed");
        stepLog.push({ kind, key: step.key, ok: true });
      } else if (kind === "sleep") {
        await new Promise((r) => setTimeout(r, Number(step.ms || 50)));
        stepLog.push({ kind, ms: Number(step.ms || 50), ok: true });
      } else if (kind === "wait_text") {
        const timeoutMs = Number(step.timeout_ms || 3000);
        const deadline = Date.now() + timeoutMs;
        let matched = false;
        let observed = "";
        while (Date.now() < deadline) {
          const out = await client.evalJs(`(() => {
            const el = document.querySelector(${JSON.stringify(step.selector)});
            return el ? (el.textContent || "").trim() : null;
          })()`);
          observed = out === null ? "<missing>" : String(out);
          if (out !== null && String(out).includes(step.contains)) {
            matched = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 40));
        }
        domAssertions.push({
          selector: step.selector,
          expected_contains: step.contains,
          observed,
          ok: matched,
        });
        if (!matched) throw new Error(`wait_text_mismatch:${step.selector}:${observed}`);
        stepLog.push({ kind, selector: step.selector, ok: true });
      } else if (kind === "assert_state") {
        const res = await client.evalJs(`(() => {
          const el = document.querySelector(${JSON.stringify(step.selector)});
          if (!el) return { exists: false };
          return {
            exists: true,
            text: (el.textContent || "").trim(),
            disabled: Boolean(el.disabled),
            hidden: Boolean(el.hidden) || getComputedStyle(el).display === "none",
            role: el.getAttribute("role") || "",
            ariaInvalid: el.getAttribute("aria-invalid") || "",
            value: "value" in el ? String(el.value) : "",
            activeId: document.activeElement ? document.activeElement.id : "",
          };
        })()`);
        let ok = Boolean(res?.exists);
        if (ok && step.text !== undefined) ok = res.text === step.text;
        if (ok && step.contains !== undefined) ok = res.text.includes(step.contains);
        if (ok && step.disabled !== undefined) ok = res.disabled === step.disabled;
        if (ok && step.hidden !== undefined) ok = res.hidden === step.hidden;
        if (ok && step.role !== undefined) ok = res.role === step.role;
        if (ok && step.aria_invalid !== undefined) ok = res.ariaInvalid === step.aria_invalid;
        if (ok && step.value !== undefined) ok = res.value === step.value;
        if (ok && step.active_id !== undefined) ok = res.activeId === step.active_id;
        domAssertions.push({ selector: step.selector, expected: step, observed: res, ok });
        if (!ok) throw new Error(`assert_state_failed:${step.selector}:${JSON.stringify(res)}`);
        stepLog.push({ kind, selector: step.selector, ok: true });
      } else if (kind === "checkpoint") {
        // 僅在該階段所有前置 DOM 斷言皆真實通過後，才記錄錯誤/取消/重試檢查點。
        checkpoints.push(step.name);
        stepLog.push({ kind, name: step.name, ok: true });
      } else {
        // 未知步驟型別必須顯式失敗（fail-closed），避免拼字錯誤導致斷言被靜默跳過。
        throw new Error(`unknown_step_kind:${String(kind)}`);
      }
    } catch (err) {
      passed = false;
      failureReason = err?.message || String(err);
      stepLog.push({ kind, ok: false, error: failureReason });
      break;
    }
  }

  return { passed, failureReason, checkpoints, domAssertions, stepLog };
}

async function main() {
  const args = parseArgs(process.argv);
  if (!args.plan || !args.ws || !args.url || !args.out) {
    throw new Error("missing_required_args");
  }
  const safeWsUrl = assertLoopbackUrl(args.ws, "ws:", "ws");
  const safeTargetUrl = assertLoopbackUrl(args.url, "http:", "url");
  const plan = JSON.parse(fs.readFileSync(args.plan, "utf-8"));
  const client = new CdpClient(safeWsUrl);
  try {
    await client.connect();
    await waitForPageLoad(client, safeTargetUrl);
    const result = await runSteps(client, plan.steps || []);
    let screenshotB64 = "";
    try {
      const shot = await client.send("Page.captureScreenshot", { format: "png" });
      screenshotB64 = shot.data || "";
    } catch {
      screenshotB64 = "";
    }
    if (args.screenshot && screenshotB64) {
      fs.writeFileSync(args.screenshot, Buffer.from(screenshotB64, "base64"));
    }
    fs.writeFileSync(
      args.out,
      JSON.stringify(
        {
          passed: result.passed,
          failure_reason: result.failureReason,
          checkpoints: result.checkpoints,
          dom_assertions: result.domAssertions,
          steps: result.stepLog,
          screenshot_bytes: screenshotB64 ? Buffer.from(screenshotB64, "base64").length : 0,
        },
        null,
        2,
      ),
    );
  } finally {
    client.close();
  }
}

main().catch((err) => {
  process.stderr.write(String(err?.stack || err) + "\n");
  process.exit(1);
});
