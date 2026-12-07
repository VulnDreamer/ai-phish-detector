/*
 * ai-phish-detector extension — background service worker.
 *
 * Right-click a link (or selected text) -> local rule check ->
 * result card injected into the page. Everything runs locally:
 * no network calls, nothing stored, the link is never fetched.
 */
importScripts("detector.js");

const VERDICT_ZH = {
  "Safe": "未发现已知风险信号",
  "Suspicious": "可疑",
  "Likely Phishing": "很可能钓鱼",
};

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "check-link",
    title: "用 ai-phish-detector 检查此链接",
    contexts: ["link"],
  });
  chrome.contextMenus.create({
    id: "check-selection",
    title: "用 ai-phish-detector 检查选中文本",
    contexts: ["selection"],
  });
  chrome.contextMenus.create({
    id: "check-page",
    title: "用 ai-phish-detector 检查当前页面链接",
    contexts: ["page"],
  });
});

// Runs inside the page. Self-contained: no closure over worker state.
function showResultOverlay(result, checkedText, verdictZh) {
  const old = document.getElementById("ai-phish-detector-overlay");
  if (old) old.remove();

  const colors = {
    "Safe": "#1a7f37",
    "Suspicious": "#b25e09",
    "Likely Phishing": "#c0392b",
  };
  const color = colors[result.verdict] || "#002FA7";

  const box = document.createElement("div");
  box.id = "ai-phish-detector-overlay";
  box.style.cssText = [
    "position:fixed", "top:16px", "right:16px", "z-index:2147483647",
    "width:360px", "max-width:calc(100vw - 32px)",
    "max-height:calc(100vh - 32px)", "overflow:auto",
    "background:#ffffff", "color:#000000",
    "border:3px solid #002FA7", "border-radius:12px",
    "box-shadow:0 12px 40px rgba(0,0,0,.35)",
    "font:14px/1.55 -apple-system,'Segoe UI','Microsoft YaHei',sans-serif",
    "padding:14px 16px",
  ].join(";");

  const head = document.createElement("div");
  head.style.cssText = "display:flex;justify-content:space-between;align-items:flex-start;gap:8px";
  const title = document.createElement("div");
  title.innerHTML =
    '<div style="font-weight:700;color:#002FA7">ai-phish-detector</div>' +
    '<div style="font-size:20px;font-weight:800;color:' + color + '">' +
    verdictZh + " · " + result.score + " 分</div>" +
    '<div style="font-size:12px;color:#444">' + result.verdict +
    "（0–19 未发现已知风险信号 / 20–49 可疑 / 50+ 很可能钓鱼）</div>";
  const close = document.createElement("button");
  close.textContent = "✕";
  close.title = "关闭";
  close.style.cssText =
    "border:0;background:#002FA7;color:#fff;border-radius:6px;" +
    "width:26px;height:26px;cursor:pointer;font-size:14px;flex:none";
  close.addEventListener("click", () => box.remove());
  head.append(title, close);
  box.appendChild(head);

  const target = document.createElement("div");
  target.textContent = checkedText;
  target.style.cssText =
    "word-break:break-all;background:#eef2ff;border:1px solid #002FA7;" +
    "border-radius:8px;padding:8px 10px;margin:10px 0;font-size:12.5px";
  box.appendChild(target);

  if (!result.signals.length) {
    const p = document.createElement("p");
    p.textContent = "这些检查没有发现可疑信号。但这不等于保证安全：" +
      "如果这条消息不是你预期的，还是通过官方 App / 官网核实。";
    box.appendChild(p);
  }
  result.signals.forEach((s, i) => {
    const item = document.createElement("div");
    item.style.cssText = "border-top:1px solid #ddd;padding:9px 0";
    const h = document.createElement("div");
    h.style.fontWeight = "700";
    h.textContent = `[${i + 1}] ${s.severity} (+${s.score}) ${s.title}`;
    const why = document.createElement("div");
    why.textContent = s.explanation;
    const todo = document.createElement("div");
    todo.style.cssText = "color:#002FA7;margin-top:3px";
    todo.textContent = "建议：" + s.advice;
    item.append(h, why, todo);
    box.appendChild(item);
  });

  const foot = document.createElement("div");
  foot.style.cssText = "font-size:12px;color:#555;border-top:1px solid #ddd;padding-top:8px";
  foot.textContent = result.advice +
    "（本地规则检查，未联网、未访问该链接；未发现已知风险信号不等于保证安全。）";
  box.appendChild(foot);

  document.documentElement.appendChild(box);
  setTimeout(() => { if (box.isConnected) box.remove(); }, 60000);
}

async function presentResult(tab, text) {
  const result = self.PhishDetector.check(text);
  const verdictZh = VERDICT_ZH[result.verdict] || result.verdict;

  if (tab && tab.id != null) {
    try {
      await chrome.action.setBadgeText({ tabId: tab.id, text: String(result.score) });
      await chrome.action.setBadgeBackgroundColor({
        tabId: tab.id,
        color: result.verdict === "Safe" ? "#1a7f37"
          : result.verdict === "Suspicious" ? "#b25e09" : "#c0392b",
      });
    } catch (e) { /* badge is decoration only */ }
    try {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: showResultOverlay,
        args: [result, text, verdictZh],
      });
      return;
    } catch (e) {
      // Restricted page (chrome://, extension store, ...): fall
      // through to a notification so the user still gets the verdict.
    }
  }
  const reasons = result.signals.length
    ? result.signals.map((s) => `+${s.score} ${s.title}`).join("\n")
    : "这些检查未发现已知风险信号（不等于保证安全）。";
  chrome.notifications.create({
    type: "basic",
    iconUrl: "icons/icon128.png",
    title: `ai-phish-detector：${verdictZh} · ${result.score} 分`,
    message: reasons.slice(0, 400),
  });
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  let text = "";
  if (info.menuItemId === "check-link") text = info.linkUrl || "";
  else if (info.menuItemId === "check-selection") text = info.selectionText || "";
  else if (info.menuItemId === "check-page") text = info.pageUrl || (tab && tab.url) || "";
  if (text) presentResult(tab, text);
});

/*
 * Hover warnings are OFF by default and need all-sites access, so
 * they are opt-in: the popup asks for the optional host permission
 * (chrome.permissions.request) only when the user turns the toggle
 * on, and this worker then registers the content script dynamically.
 * With the toggle off there is no host permission and nothing is
 * injected into pages; right-click / popup checks rely on activeTab.
 */
const HOVER_SCRIPT_ID = "hover-warnings";
const HOVER_ORIGINS = ["http://*/*", "https://*/*"];

async function hoverPermissionGranted() {
  try {
    return await chrome.permissions.contains({ origins: HOVER_ORIGINS });
  } catch (e) {
    return false;
  }
}

async function registerHoverScript() {
  const existing = await chrome.scripting.getRegisteredContentScripts({
    ids: [HOVER_SCRIPT_ID],
  });
  if (existing.length) return;
  await chrome.scripting.registerContentScripts([{
    id: HOVER_SCRIPT_ID,
    js: ["detector.js", "content.js"],
    matches: HOVER_ORIGINS,
    runAt: "document_idle",
    persistAcrossSessions: true,
  }]);
  // Pages already open do not get newly registered scripts; inject
  // into them once so enabling takes effect without a reload.
  const tabs = await chrome.tabs.query({ url: HOVER_ORIGINS });
  await Promise.all(tabs.map((tab) => chrome.scripting.executeScript({
    target: { tabId: tab.id },
    files: ["detector.js", "content.js"],
  }).catch(() => { /* restricted page: skip */ })));
}

async function unregisterHoverScript() {
  try {
    await chrome.scripting.unregisterContentScripts({
      ids: [HOVER_SCRIPT_ID],
    });
  } catch (e) { /* not registered */ }
}

async function syncHoverWarnings() {
  const { hoverWarnings } = await chrome.storage.local.get({
    hoverWarnings: false,
  });
  if (hoverWarnings && await hoverPermissionGranted()) {
    await registerHoverScript();
  } else {
    await unregisterHoverScript();
  }
}

chrome.runtime.onInstalled.addListener(syncHoverWarnings);
chrome.runtime.onStartup.addListener(syncHoverWarnings);
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && message.type === "hover-warnings-changed") {
    syncHoverWarnings()
      .then(() => sendResponse({ ok: true }))
      .catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true; // async response
  }
});
