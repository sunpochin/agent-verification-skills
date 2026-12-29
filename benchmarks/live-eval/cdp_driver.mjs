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

// 涵蓋 Unicode Tag 字元區段（E0000-E007F / E0100-E01EF），須搭配 /gu 旗標處理非 BMP 碼位。
const UNSAFE_UNICODE_RE =
  /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\u200b-\u200d\u2060-\u2064\ufeff\u00ad\u034f\u180e\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

function sanitizeViolationUrl(rawUrl) {
  // 剝除帳密欄位與控制／隱形字元，確保寫入軌跡 policy_violations 時不洩漏憑證亦不觸發 schema Unicode 危害拒絕。
  let text = typeof rawUrl === "string" ? rawUrl : String(rawUrl ?? "");
  try {
    const parsed = new URL(text);
    if (parsed.username || parsed.password) {
      parsed.username = "";
      parsed.password = "";
      text = parsed.toString();
    }
  } catch {
    // 非標準 URL 維持原字串後續淨化。
  }
  const cleaned = text.replace(UNSAFE_UNICODE_RE, "").replace(/\s+/g, "_").slice(0, 240);
  return cleaned || "<empty_url>";
}

function isAllowedBrowserRequestUrl(rawUrl, allowedOrigin) {
  // 僅放行本次臨時靜態伺服器的精確 http://127.0.0.1:<port> 來源，以及不具外部網路能力的 about:blank / data: / 同源 blob:。
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return false;
  }
  if (rawUrl === "about:blank") {
    return true;
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol === "data:") {
    return true;
  }
  if (parsed.protocol === "blob:") {
    return parsed.origin === allowedOrigin;
  }
  if (parsed.protocol === "http:") {
    return (
      parsed.origin === allowedOrigin &&
      parsed.username === "" &&
      parsed.password === ""
    );
  }
  return false;
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.listeners = new Map();
    this.ws = null;
    this.closedReason = null;
    this.mainFrameId = null;
    this.isolatedContextId = null;
    // 導覽或執行環境重建時立即作廢舊 contextId，確保後續 DOM 操作重新取得目標 frame 的隔離世界。
    this.on("Page.frameNavigated", (params) => {
      const frame = params?.frame;
      if (!frame) return;
      if (!frame.parentId || frame.id === this.mainFrameId) {
        this.mainFrameId = frame.id || this.mainFrameId;
        this.isolatedContextId = null;
      }
    });
    this.on("Runtime.executionContextDestroyed", (params) => {
      if (params?.executionContextId === this.isolatedContextId) {
        this.isolatedContextId = null;
      }
    });
    this.on("Runtime.executionContextsCleared", () => {
      this.isolatedContextId = null;
    });
  }

  on(method, handler) {
    const list = this.listeners.get(method) || [];
    list.push(handler);
    this.listeners.set(method, list);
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
          const params = msg.params || {};
          this.events.push({ method: msg.method, params, sessionId: msg.sessionId });
          const handlers = this.listeners.get(msg.method);
          if (handlers) {
            for (const fn of handlers) {
              try {
                fn(params, msg.sessionId);
              } catch {
                // 個別事件處理器例外不得中斷底層 CDP 訊息迴圈。
              }
            }
          }
        }
      });
    });
  }

  send(method, params = {}, timeoutMs = 8000) {
    return this.sendSession(undefined, method, params, timeoutMs);
  }

  sendSession(sessionId, method, params = {}, timeoutMs = 8000) {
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
        const frame =
          typeof sessionId === "string" && sessionId.length > 0
            ? { id, sessionId, method, params }
            : { id, method, params };
        this.ws.send(JSON.stringify(frame));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new Error(`cdp_send_failed:${err?.message || "unknown"}`));
      }
    });
  }

  async ensureIsolatedWorld(forceRefresh = false) {
    if (!forceRefresh && Number.isInteger(this.isolatedContextId)) {
      return this.isolatedContextId;
    }
    this.isolatedContextId = null;
    const tree = await this.send("Page.getFrameTree");
    const frameId = tree?.frameTree?.frame?.id;
    if (typeof frameId !== "string" || !frameId) {
      throw new Error("cdp_missing_main_frame");
    }
    this.mainFrameId = frameId;
    // 建立獨立 CDP 執行世界（共享 DOM 但不共用頁面主世界全域物件），防止受測腳本覆寫 document.querySelector 偽造檢核。
    const world = await this.send("Page.createIsolatedWorld", {
      frameId,
      worldName: "avs-eval-isolated",
      grantUniveralAccess: false,
    });
    const contextId = world?.executionContextId;
    if (!Number.isInteger(contextId)) {
      throw new Error("cdp_isolated_world_failed");
    }
    this.isolatedContextId = contextId;
    return contextId;
  }

  async evalJs(expression) {
    let contextId = await this.ensureIsolatedWorld();
    let res;
    try {
      res = await this.send("Runtime.evaluate", {
        expression,
        contextId,
        returnByValue: true,
        awaitPromise: true,
      });
    } catch (err) {
      // 若頁面導覽恰與 evaluate 交錯使舊 contextId 失效，重建一次隔離世界後重試。
      const msg = String(err?.message || "");
      if (
        msg.includes("Cannot find context with specified id") ||
        msg.includes("Execution context was destroyed")
      ) {
        contextId = await this.ensureIsolatedWorld(true);
        res = await this.send("Runtime.evaluate", {
          expression,
          contextId,
          returnByValue: true,
          awaitPromise: true,
        });
      } else {
        throw err;
      }
    }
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
  // 先註冊 Page.loadEventFired 再導覽，避免誤讀初始 about:blank 的 document.readyState === "complete"。
  const targetOrigin = new URL(url).origin;
  let loadFired = false;
  let resolveLoad;
  const loadPromise = new Promise((resolve) => {
    resolveLoad = resolve;
  });
  client.on("Page.loadEventFired", () => {
    if (!loadFired) {
      loadFired = true;
      resolveLoad();
    }
  });
  const navRes = await client.send("Page.navigate", { url });
  if (navRes?.errorText) {
    throw new Error(`page_navigate_failed:${navRes.errorText}`);
  }
  const deadline = Date.now() + 8000;
  let timerId;
  const remainingMs = () => Math.max(1, deadline - Date.now());
  await Promise.race([
    loadPromise,
    new Promise((resolve) => {
      timerId = setTimeout(resolve, remainingMs());
    }),
  ]);
  clearTimeout(timerId);
  while (Date.now() < deadline) {
    const state = await client.evalJs("({ href: location.href, ready: document.readyState })");
    const href = String(state?.href || "");
    const ready = String(state?.ready || "");
    // 嚴格比對 URL.origin，防止 http://127.0.0.1:<port>1 或偽造子網域誤通過 startsWith 檢查。
    let hrefOrigin = "";
    try {
      hrefOrigin = new URL(href).origin;
    } catch {
      hrefOrigin = "";
    }
    if (
      loadFired &&
      href !== "about:blank" &&
      hrefOrigin === targetOrigin &&
      (ready === "complete" || ready === "interactive")
    ) {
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

async function resolveBrowserWsUrl(args, safePageWsUrl) {
  // 優先採用顯式傳入的 --browser-ws；若未傳入則向同一個 loopback CDP port 查詢 /json/version，確保跨 target 的彈出分頁也在瀏覽器根層級受 Fetch 攔截。
  if (args["browser-ws"]) {
    return { url: assertLoopbackUrl(args["browser-ws"], "ws:", "browser-ws"), required: true };
  }
  const parsedPageWs = new URL(safePageWsUrl);
  if (!parsedPageWs.pathname.startsWith("/devtools/page/")) {
    return { url: null, required: false };
  }
  try {
    const resp = await fetch(`http://127.0.0.1:${parsedPageWs.port}/json/version`, {
      signal: AbortSignal.timeout(400),
    });
    if (!resp.ok) {
      return { url: null, required: false };
    }
    const info = await resp.json();
    if (typeof info?.webSocketDebuggerUrl === "string" && info.webSocketDebuggerUrl.length > 0) {
      return {
        url: assertLoopbackUrl(info.webSocketDebuggerUrl, "ws:", "browser-ws"),
        required: false,
      };
    }
  } catch {
    // 合成單測若使用無 /json/version 的模擬 WebSocket，退回分頁層級攔截；真實無頭 Chrome 皆由 browser_observer 傳入 --browser-ws 強制啟用。
  }
  return { url: null, required: false };
}

async function main() {
  const args = parseArgs(process.argv);
  if (!args.plan || !args.ws || !args.url || !args.out) {
    throw new Error("missing_required_args");
  }
  const safeWsUrl = assertLoopbackUrl(args.ws, "ws:", "ws");
  const safeTargetUrl = assertLoopbackUrl(args.url, "http:", "url");
  const browserWsSpec = await resolveBrowserWsUrl(args, safeWsUrl);
  const allowedOrigin = new URL(safeTargetUrl).origin;
  const plan = JSON.parse(fs.readFileSync(args.plan, "utf-8"));
  const client = new CdpClient(safeWsUrl);
  const browserClient = browserWsSpec.url ? new CdpClient(browserWsSpec.url) : null;
  const policyViolations = [];
  const inflightIntercepts = new Set();
  const initialTargetIds = new Set();
  const unexpectedTargetIds = new Set();
  const unexpectedSessionIds = new Set();
  const trackTask = (task) => {
    inflightIntercepts.add(task);
    task.finally(() => inflightIntercepts.delete(task));
  };
  const recordBlockedRequest = (rawUrl) => {
    const entry = `blocked_cross_origin_request:${sanitizeViolationUrl(rawUrl)}`;
    if (!policyViolations.includes(entry)) {
      policyViolations.push(entry);
      if (args["violations-log"]) {
        try {
          // 同步即時追加至獨立違規日誌，確保頁面重導向逾時（page_load_timeout）、無窮迴圈逾時或分頁崩潰時仍不會遺失 policy_violations。
          fs.appendFileSync(args["violations-log"], `${entry}\n`, "utf-8");
        } catch {
          // 父行程另會合併最終 JSON 與即時日誌，寫檔異常不覆蓋原始攔截流程。
        }
      }
    }
  };
  const closeUnexpectedTarget = (cdpConn, info, sessionId = undefined, waitingForDebugger = false) => {
    const tid = info?.targetId;
    if (!tid) {
      return;
    }
    if (initialTargetIds.has(tid)) {
      // 初始主分頁若因瀏覽器層級 waitForDebuggerOnStart 暫停，立即放行避免卡住導覽。
      if (waitingForDebugger && sessionId) {
        trackTask(cdpConn.sendSession(sessionId, "Runtime.runIfWaitingForDebugger").catch(() => {}));
      }
      return;
    }
    if (info?.type !== "page" && !sessionId) {
      return;
    }
    unexpectedTargetIds.add(tid);
    if (sessionId) {
      unexpectedSessionIds.add(sessionId);
    }
    recordBlockedRequest(info?.url || "popup_target");
    // 不對非預期彈出分頁呼叫 runIfWaitingForDebugger，讓其在啟動暫停狀態下直接被關閉，阻斷任何對其他本機 port 的首發封包。
    trackTask(cdpConn.send("Target.closeTarget", { targetId: tid }).catch(() => {}));
  };
  const makeFetchPausedHandler = (cdpConn) => (params, sessionId) => {
    const requestId = params?.requestId;
    if (!requestId) return;
    const reqUrl = String(params?.request?.url ?? "");
    const fromUnexpectedTarget =
      (sessionId && unexpectedSessionIds.has(sessionId)) ||
      (params?.frameId && unexpectedTargetIds.has(params.frameId));
    if (!fromUnexpectedTarget && isAllowedBrowserRequestUrl(reqUrl, allowedOrigin)) {
      trackTask(cdpConn.sendSession(sessionId, "Fetch.continueRequest", { requestId }).catch(() => {}));
    } else {
      recordBlockedRequest(reqUrl || "popup_request");
      trackTask(
        cdpConn
          .sendSession(sessionId, "Fetch.failRequest", { requestId, errorReason: "BlockedByClient" })
          .catch(() => {}),
      );
    }
  };

  // 在導覽前攔截所有瀏覽器請求：封鎖任何非本機專屬 port（含 127.0.0.1 其他 port、localhost、file://、外部網域及彈出分頁）的連線並寫入違規紀錄。
  client.on("Fetch.requestPaused", makeFetchPausedHandler(client));
  if (browserClient) {
    browserClient.on("Fetch.requestPaused", makeFetchPausedHandler(browserClient));
    browserClient.on("Target.targetCreated", (params) => {
      closeUnexpectedTarget(browserClient, params?.targetInfo);
    });
    browserClient.on("Target.targetInfoChanged", (params) => {
      closeUnexpectedTarget(browserClient, params?.targetInfo);
    });
    browserClient.on("Target.attachedToTarget", (params) => {
      closeUnexpectedTarget(
        browserClient,
        params?.targetInfo,
        params?.sessionId,
        Boolean(params?.waitingForDebugger),
      );
    });
  }

  // Fetch.requestPaused 無法涵蓋 WebSocket 握手，且嚴格 CSP 會在發送前就攔截違規連線而略過 Fetch/Network 事件，
  // 故同步啟用 Network 與 Audits.issueAdded（ContentSecurityPolicyIssue），確保阻斷與 policy_violations 皆 fail-closed 記錄。
  client.on("Network.webSocketCreated", (params) => {
    recordBlockedRequest(params?.url ?? "");
  });
  client.on("Network.webSocketWillSendHandshakeRequest", (params) => {
    recordBlockedRequest(params?.request?.url ?? params?.url ?? "");
  });
  client.on("Audits.issueAdded", (params) => {
    const issue = params?.issue;
    if (issue?.code !== "ContentSecurityPolicyIssue") return;
    const details = issue?.details?.contentSecurityPolicyIssueDetails;
    if (!details || details.isReportOnly) return;
    const blockedUrl = String(details.blockedURL ?? "").trim();
    const directive = String(details.violatedDirective ?? "").trim();
    recordBlockedRequest(blockedUrl || directive || "csp_violation");
  });
  // 偵測並關閉任何新開彈出分頁（window.open / target=_blank / rel=noopener），避免繞過當前分頁之網路攔截與違規記錄。
  client.on("Page.windowOpen", (params) => {
    recordBlockedRequest(params?.url || "popup_window");
  });
  client.on("Target.targetCreated", (params) => {
    closeUnexpectedTarget(client, params?.targetInfo);
  });
  client.on("Target.targetInfoChanged", (params) => {
    closeUnexpectedTarget(client, params?.targetInfo);
  });
  client.on("Target.attachedToTarget", (params) => {
    closeUnexpectedTarget(
      client,
      params?.targetInfo,
      params?.sessionId,
      Boolean(params?.waitingForDebugger),
    );
  });

  try {
    await client.connect();
    const targetInfoRes = await client.send("Target.getTargetInfo").catch(() => ({}));
    if (targetInfoRes?.targetInfo?.targetId) {
      initialTargetIds.add(targetInfoRes.targetInfo.targetId);
    }
    const existingTargets = await client.send("Target.getTargets").catch(() => ({}));
    for (const info of existingTargets?.targetInfos || []) {
      if (info?.targetId) {
        initialTargetIds.add(info.targetId);
      }
    }
    if (browserClient) {
      try {
        await browserClient.connect();
        // 在瀏覽器根層級啟用全域 Fetch 攔截與 waitForDebuggerOnStart: true 自動掛載，確保 rel="noopener" 彈出分頁在送出任何 TCP 請求前就被暫停並攔截關閉。
        await browserClient.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
        await browserClient.send("Target.setDiscoverTargets", { discover: true });
        await browserClient.send("Target.setAutoAttach", {
          autoAttach: true,
          waitForDebuggerOnStart: true,
          flatten: true,
        });
      } catch (err) {
        if (browserWsSpec.required) {
          throw err;
        }
      }
    }
    await client.send("Target.setDiscoverTargets", { discover: true });
    // 分頁層級同步啟用 waitForDebuggerOnStart: true，與瀏覽器根層級形成雙重防線。
    await client.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });
    await client.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
    await client.send("Network.enable");
    // 不靜默吞掉 Audits.enable 錯誤，確保嚴格 CSP 違規稽核通道失效時立即 fail-closed。
    await client.send("Audits.enable");
    await waitForPageLoad(client, safeTargetUrl);
    const result = await runSteps(client, plan.steps || []);
    // 預留短暫排空視窗，確保頁面腳本非同步發出的 no-cors fetch / beacon 均被 Fetch.requestPaused 攔截紀錄。
    await new Promise((r) => setTimeout(r, 60));
    if (inflightIntercepts.size > 0) {
      await Promise.allSettled([...inflightIntercepts]);
    }
    const finalPassed = Boolean(result.passed) && policyViolations.length === 0;
    const finalFailureReason =
      result.failureReason ||
      (policyViolations.length > 0 ? `policy_violation:${policyViolations[0]}` : null);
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
          passed: finalPassed,
          failure_reason: finalFailureReason,
          checkpoints: result.checkpoints,
          dom_assertions: result.domAssertions,
          steps: result.stepLog,
          policy_violations: policyViolations,
          screenshot_bytes: screenshotB64 ? Buffer.from(screenshotB64, "base64").length : 0,
        },
        null,
        2,
      ),
    );
  } finally {
    if (inflightIntercepts.size > 0) {
      await Promise.allSettled([...inflightIntercepts]);
    }
    client.close();
    if (browserClient) {
      browserClient.close();
    }
  }
}

main().catch((err) => {
  process.stderr.write(String(err?.stack || err) + "\n");
  process.exit(1);
});
