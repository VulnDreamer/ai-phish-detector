/* ai-phish-detector popup: paste a link/message and check it locally. */
"use strict";

const VERDICT_ZH = {
  "Safe": "未发现已知风险信号",
  "Suspicious": "可疑",
  "Likely Phishing": "很可能钓鱼",
};
const VERDICT_COLOR = {
  "Safe": "#1a7f37",
  "Suspicious": "#b25e09",
  "Likely Phishing": "#c0392b",
};

const input = document.getElementById("input");
const resultBox = document.getElementById("result");

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function render(result) {
  resultBox.replaceChildren();
  const verdict = el(
    "div",
    `${VERDICT_ZH[result.verdict] || result.verdict} · ${result.score} 分`,
    "verdict"
  );
  verdict.style.color = VERDICT_COLOR[result.verdict] || "#002FA7";
  resultBox.appendChild(verdict);
  resultBox.appendChild(el(
    "div",
    `${result.verdict}（0–19 未发现已知风险信号 / 20–49 可疑 / 50+ 很可能钓鱼）`,
    "scale"
  ));

  if (!result.signals.length) {
    resultBox.appendChild(el(
      "p",
      "这些检查没有发现可疑信号。但这不等于保证安全：如果这条消息" +
      "不是你预期的，还是通过官方 App / 官网核实。"
    ));
  }
  result.signals.forEach((s, i) => {
    const item = el("div", null, "signal");
    item.appendChild(el("div", `[${i + 1}] ${s.severity} (+${s.score}) ${s.title}`, "head"));
    item.appendChild(el("div", s.explanation));
    item.appendChild(el("div", "建议：" + s.advice, "todo"));
    resultBox.appendChild(item);
  });
  resultBox.appendChild(el("div", result.advice, "advice"));
}

function runCheck() {
  const text = input.value.trim();
  if (!text) {
    resultBox.replaceChildren(el("p", "先粘贴一个链接或一条消息。"));
    return;
  }
  render(self.PhishDetector.check(text));
}

document.getElementById("check").addEventListener("click", runCheck);
input.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) runCheck();
});

document.getElementById("check-tab").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.url) {
    input.value = tab.url;
    runCheck();
  }
});

document.querySelectorAll("[data-example]").forEach((button) => {
  button.addEventListener("click", () => {
    input.value = button.dataset.example;
    runCheck();
  });
});

// Hover warnings are OFF by default: they need all-sites access, so
// turning the toggle on asks for the optional host permission first
// (chrome.permissions.request, inside the click gesture) and only
// then enables the dynamically registered content script. Turning
// it off unregisters the script and hands the permission back.
// Right-click / popup checks never need it (activeTab is enough).
const HOVER_ORIGINS = ["http://*/*", "https://*/*"];
const hoverToggle = document.getElementById("hover-toggle");

async function refreshHoverToggle() {
  const { hoverWarnings } = await chrome.storage.local.get({
    hoverWarnings: false,
  });
  const granted = await chrome.permissions.contains({
    origins: HOVER_ORIGINS,
  }).catch(() => false);
  hoverToggle.checked = Boolean(hoverWarnings) && granted;
}
refreshHoverToggle();

hoverToggle.addEventListener("change", async () => {
  if (hoverToggle.checked) {
    const granted = await chrome.permissions.request({
      origins: HOVER_ORIGINS,
    }).catch(() => false);
    if (!granted) {
      hoverToggle.checked = false;
      return;
    }
    await chrome.storage.local.set({ hoverWarnings: true });
  } else {
    await chrome.storage.local.set({ hoverWarnings: false });
  }
  await chrome.runtime.sendMessage({ type: "hover-warnings-changed" })
    .catch(() => { /* worker will sync on next startup */ });
  if (!hoverToggle.checked) {
    await chrome.permissions.remove({ origins: HOVER_ORIGINS })
      .catch(() => { /* already removed */ });
  }
});

input.focus();
