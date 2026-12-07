/*
 * ai-phish-detector content script: hover warning for risky links.
 *
 * When the mouse rests on a link, the URL is checked locally
 * (detector.js). A small tooltip appears ONLY when the score is
 * Suspicious or worse (>= 20), so ordinary browsing stays quiet.
 * Nothing is fetched, sent, or stored. Off by default: this script
 * is only registered/injected after the user enables hover warnings
 * in the popup and grants the optional host permission.
 */
(function () {
  "use strict";
  if (!self.PhishDetector || self.__aiPhishDetectorHover) return;
  self.__aiPhishDetectorHover = true;

  const VERDICT_ZH = {
    "Suspicious": "可疑",
    "Likely Phishing": "很可能钓鱼",
  };
  const cache = new Map();
  let enabled = false;
  let timer = null;
  let tooltip = null;
  let currentLink = null;

  chrome.storage.local.get({ hoverWarnings: false }, (items) => {
    enabled = Boolean(items.hoverWarnings);
  });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.hoverWarnings) {
      enabled = Boolean(changes.hoverWarnings.newValue);
      if (!enabled) hide();
    }
  });

  function hide() {
    if (timer) { clearTimeout(timer); timer = null; }
    if (tooltip) { tooltip.remove(); tooltip = null; }
    currentLink = null;
  }

  function show(link, result) {
    hide();
    currentLink = link;
    const color = result.verdict === "Likely Phishing" ? "#c0392b" : "#b25e09";
    tooltip = document.createElement("div");
    tooltip.style.cssText = [
      "position:fixed", "z-index:2147483647", "max-width:340px",
      "background:#ffffff", "color:#000000",
      "border:3px solid #002FA7", "border-radius:10px",
      "box-shadow:0 10px 32px rgba(0,0,0,.35)",
      "font:13px/1.5 -apple-system,'Segoe UI','Microsoft YaHei',sans-serif",
      "padding:10px 12px", "pointer-events:none",
    ].join(";");

    const head = document.createElement("div");
    head.style.cssText = `font-weight:800;color:${color}`;
    head.textContent =
      `⚠ ai-phish-detector：${VERDICT_ZH[result.verdict] || result.verdict}` +
      ` · ${result.score} 分`;
    tooltip.appendChild(head);

    const urlLine = document.createElement("div");
    urlLine.style.cssText = "word-break:break-all;font-size:12px;color:#333;margin:4px 0";
    urlLine.textContent = link.href;
    tooltip.appendChild(urlLine);

    for (const s of result.signals.slice(0, 3)) {
      const line = document.createElement("div");
      line.textContent = `+${s.score} ${s.title}`;
      tooltip.appendChild(line);
    }
    const foot = document.createElement("div");
    foot.style.cssText = "font-size:12px;color:#002FA7;margin-top:5px";
    foot.textContent = "先别点。右键链接可看完整理由；本地检查，未联网。";
    tooltip.appendChild(foot);

    document.documentElement.appendChild(tooltip);
    const rect = link.getBoundingClientRect();
    const tipRect = tooltip.getBoundingClientRect();
    let top = rect.bottom + 8;
    if (top + tipRect.height > window.innerHeight) {
      top = Math.max(8, rect.top - tipRect.height - 8);
    }
    const left = Math.min(
      Math.max(8, rect.left),
      Math.max(8, window.innerWidth - tipRect.width - 8)
    );
    tooltip.style.top = top + "px";
    tooltip.style.left = left + "px";
  }

  document.addEventListener("mouseover", (event) => {
    if (!enabled) return;
    const link = event.target.closest && event.target.closest("a[href]");
    if (!link || !/^https?:\/\//i.test(link.href)) return;
    if (link === currentLink) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      let result = cache.get(link.href);
      if (!result) {
        result = self.PhishDetector.check(link.href);
        if (cache.size > 500) cache.clear();
        cache.set(link.href, result);
      }
      if (result.score >= 20) show(link, result);
      else hide();
    }, 350);
  }, true);

  document.addEventListener("mouseout", (event) => {
    const link = event.target.closest && event.target.closest("a[href]");
    if (link && link === currentLink) hide();
    else if (timer) { clearTimeout(timer); timer = null; }
  }, true);

  document.addEventListener("scroll", hide, true);
  document.addEventListener("click", hide, true);
})();
