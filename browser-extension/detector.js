/*
 * ai-phish-detector — browser extension rule engine.
 *
 * A faithful JavaScript port of the Python rules in
 * src/ai_phish_detector/rules.py plus the LocalTriage step from
 * llm.py, so the extension scores the same as the CLI:
 *
 *   https://paypal.com@evil.com/login  -> Suspicious, 40
 *   https://paypa1.com/login           -> Suspicious, 25
 *   https://www.paypal.com/login       -> Safe, 0
 *
 * Pure local computation: no network calls, no storage of what you
 * check, no analytics. The URL is analysed as text and is never
 * fetched.
 *
 * Works in three places: the extension service worker / popup /
 * content script (global `PhishDetector`), and Node for tests
 * (`module.exports`).
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.PhishDetector = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // ---------------------------------------------------------------- data
  // Keep these tables in sync with src/ai_phish_detector/rules.py.

  const SHORTENERS = new Set([
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shrtco.de", "rebrand.ly",
    "shorturl.at", "s.id", "tiny.cc", "bitly.is", "v.gd", "qr.ae",
  ]);

  const BRANDS = {
    paypal: "paypal.com",
    google: "google.com",
    apple: "apple.com",
    amazon: "amazon.com",
    microsoft: "microsoft.com",
    facebook: "facebook.com",
    instagram: "instagram.com",
    netflix: "netflix.com",
    chase: "chase.com",
    bankofamerica: "bankofamerica.com",
    wellsfargo: "wellsfargo.com",
    hsbc: "hsbc.com",
    dhl: "dhl.com",
    fedex: "fedex.com",
    ups: "ups.com",
    usps: "usps.com",
    visa: "visa.com",
    mastercard: "mastercard.com",
    binance: "binance.com",
    coinbase: "coinbase.com",
  };

  const IMPERSONATION_TERMS = [
    "paypal", "google", "apple", "amazon", "microsoft", "netflix",
    "chase", "bank", "delivery", "dhl", "fedex", "ups", "usps",
    "customs", "irs", "tax office", "tax authority", "post office",
    "support team", "security team", "fraud department",
  ];

  const ACTION_WORDS = [
    "click", "log in", "login", "sign in", "verify", "confirm",
    "update your", "pay", "payment", "download",
  ];

  const URGENCY_PHRASES = [
    "account will be closed",
    "account will be suspended",
    "will be suspended",
    "will be closed",
    "within 24 hours",
    "verify immediately",
    "act now",
    "urgent",
    "last warning",
    "final notice",
    "expires today",
    "expires in 24 hours",
    "immediately",
    "suspended",
  ];

  const CREDENTIAL_PHRASES = [
    "password",
    "verification code",
    "one-time code",
    "one time code",
    "otp",
    "card number",
    "cvv",
    "bank card",
    "credit card",
    "enter your code",
    "confirm your payment",
    "pay now",
    "update your payment",
  ];

  const ATTACHMENT_QR_PHRASES = [
    "download the attachment",
    "open the attachment",
    "see the attachment",
    "scan the qr code",
    "scan this qr code",
    "qr code to verify",
    "scan qr",
  ];

  const FAKE_PAGE_WORDS = [
    "secure", "login", "verify", "support", "account", "update",
    "signin", "sign-in",
  ];

  const URL_RE = /https?:\/\/[^\s<>"'\)\]]+/gi;
  const MARKDOWN_LINK_RE = /\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/gi;
  const HTML_LINK_RE = /<a\s[^>]*href=["'](https?:\/\/[^"']+)["'][^>]*>(.*?)<\/a>/gis;
  const IP_URL_RE = /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/|$)/i;

  const VERDICT_ADVICE = {
    "Safe":
      "Nothing in this message tripped the checks. It looks safe " +
      "based on these checks — but these checks cannot prove a " +
      "message is safe, so stay cautious: if you were not expecting " +
      "it, verify through the organisation's official site or app.",
    "Suspicious":
      "Something here looks off. Do not click any link or enter " +
      "details yet. Check the sender and the link through the " +
      "organisation's official site or app first.",
    "Likely Phishing":
      "Several phishing signals are present together. Do not click " +
      "any link, do not log in, and do not send a password, code, " +
      "or payment details. If it claims to be your bank or a " +
      "delivery company, contact them through their official app " +
      "or site.",
  };

  // ------------------------------------------------------------- helpers

  function signal(type, severity, score, title, explanation, advice, evidence) {
    const s = { type, severity, score, title, explanation, advice };
    if (evidence) s.evidence = evidence;
    return s;
  }

  function extractUrls(text) {
    const seen = new Set();
    const urls = [];
    for (const m of String(text || "").matchAll(URL_RE)) {
      const url = m[0].replace(/[.,;!]+$/, "");
      if (!seen.has(url)) {
        seen.add(url);
        urls.push(url);
      }
    }
    return urls;
  }

  function parseUrl(url) {
    try {
      return new URL(url);
    } catch (e) {
      return null;
    }
  }

  function hostname(url) {
    const parsed = parseUrl(url);
    if (!parsed) return "";
    return parsed.hostname.toLowerCase().replace(/^\.+|\.+$/g, "");
  }

  // Rough registrable domain: last two labels (same documented
  // approximation as the Python version; no public suffix list).
  function registrableDomain(host) {
    const parts = host.split(".");
    return parts.length >= 2 ? parts.slice(-2).join(".") : host;
  }

  function normaliseDigits(host) {
    return host
      .replace(/0/g, "o").replace(/1/g, "l").replace(/5/g, "s")
      .replace(/3/g, "e").replace(/7/g, "t");
  }

  function editDistanceOne(a, b) {
    if (a === b) return false;
    if (Math.abs(a.length - b.length) > 1) return false;
    if (a.length === b.length) {
      let diffs = 0;
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) diffs++;
      return diffs === 1;
    }
    const [short, long] = a.length < b.length ? [a, b] : [b, a];
    let i = 0, j = 0, edits = 0;
    while (i < short.length && j < long.length) {
      if (short[i] === long[j]) {
        i++; j++;
      } else {
        edits++; j++;
        if (edits > 1) return false;
      }
    }
    return true;
  }

  function isOfficialDomain(host, brand) {
    const official = BRANDS[brand];
    return host === official || host.endsWith("." + official);
  }

  function safeDecode(s) {
    try {
      return decodeURIComponent(s);
    } catch (e) {
      return s;
    }
  }

  // ---------------------------------------------------------------- rules

  function ruleShortener(text, urls) {
    for (const url of urls) {
      const host = hostname(url);
      if (SHORTENERS.has(host) || SHORTENERS.has(registrableDomain(host))) {
        return [signal(
          "URL Shortener", "Medium", 15,
          "Link hides its destination behind a URL shortener",
          `The link ${url} uses a URL shortener, so you cannot ` +
          "tell where it really goes before clicking it. Phishing " +
          "messages use shorteners to hide a fake login page.",
          "Do not click it. Type the organisation's real address " +
          "into your browser yourself instead.",
          url
        )];
      }
    }
    return [];
  }

  function lookalikeScore(host) {
    if (!host) return [0, ""];
    if (host.includes("xn--") || /[^\x00-\x7F]/.test(host)) {
      return [25,
        `The domain ${host} uses punycode / non-ASCII characters, ` +
        "a classic way to make a fake domain look like a real one."];
    }
    const labels = host.split(".");
    const registrable = registrableDomain(host);
    const regLabel = registrable.split(".")[0];

    for (const [brand, official] of Object.entries(BRANDS)) {
      if (isOfficialDomain(host, brand)) return [0, ""];
      if (labels.slice(0, -2).includes(brand)) {
        return [20,
          `The domain ${host} mentions ${brand} in a subdomain, ` +
          `but the site itself is ${registrable}, not ` +
          `${official}. The brand name is borrowed to look trusted.`];
      }
      const normalised = normaliseDigits(regLabel);
      if (normalised.includes(brand) && !regLabel.includes(brand)) {
        return [25,
          `The domain ${host} looks like ${official} with letters ` +
          "swapped for digits (e.g. 1 for l, 0 for o). That is a " +
          "typosquat domain."];
      }
      if (regLabel.startsWith(brand) && regLabel.length > brand.length) {
        return [20,
          `The domain ${host} is ${official} with extra words ` +
          "added. The real site would use exactly " +
          `${official}.`];
      }
      if (regLabel.length >= 5 && editDistanceOne(regLabel, brand)) {
        return [25,
          `The domain ${host} is one letter different from ` +
          `${official}. That is a typosquat domain.`];
      }
      if (regLabel.includes("-") && regLabel.split("-").includes(brand)) {
        return [20,
          `The domain ${host} is ${official} with extra words ` +
          "joined by hyphens. The real site would use exactly " +
          `${official}.`];
      }
    }

    if (regLabel.includes("-")) {
      const parts = regLabel.split("-");
      if (parts.some((p) => ["bank", "pay", "wallet", "account"].includes(p)) &&
          parts.some((p) => FAKE_PAGE_WORDS.includes(p))) {
        return [15,
          `The domain ${host} is a hyphenated combination of ` +
          "bank / payment words and login / security words. " +
          "Real banks do not send login links from domains " +
          "like this."];
      }
    }
    return [0, ""];
  }

  function ruleLookalike(text, urls) {
    let best = [0, "", ""];
    for (const url of urls) {
      const [score, reason] = lookalikeScore(hostname(url));
      if (score > best[0]) best = [score, reason, url];
    }
    if (!best[0]) return [];
    const [score, reason, url] = best;
    return [signal(
      "Lookalike Domain", score >= 20 ? "High" : "Medium", score,
      "Link points to a lookalike / typosquat domain",
      reason,
      "Do not log in on that page. Go to the organisation's " +
      "real site by typing its address yourself, or use its " +
      "official app.",
      url
    )];
  }

  // The '@' trick: https://paypal.com@evil.example/login — everything
  // before the '@' is userinfo (a username), not the site.
  function ruleDeceptiveUrl(text, urls) {
    let best = [0, "", ""];
    for (const url of urls) {
      const parsed = parseUrl(url);
      if (!parsed) continue;
      if (!parsed.username && !parsed.password) continue;
      const host = hostname(url);
      let userinfo = safeDecode(parsed.username || "").toLowerCase();
      if (parsed.password) {
        userinfo += ":" + safeDecode(parsed.password).toLowerCase();
      }
      let score = 15;
      let reason =
        `The link ${url} embeds credentials before an '@' sign. ` +
        "Everything before the '@' is ignored as a username — " +
        `the site you would really visit is ${host}. Genuine ` +
        "login links in messages do not carry embedded " +
        "credentials like this.";
      for (const [brand, official] of Object.entries(BRANDS)) {
        if ((userinfo.includes(brand) || userinfo.includes(official)) &&
            !isOfficialDomain(host, brand)) {
          score = 25;
          reason =
            `The link ${url} puts '${brand}' before an '@' ` +
            "sign, but everything before the '@' is just a " +
            `username — the site you would really visit is ` +
            `${host}, not ${official}. The brand name is a ` +
            "decoy to make the link read as genuine.";
          break;
        }
      }
      if (score > best[0]) best = [score, reason, url];
    }
    if (!best[0]) return [];
    const [score, reason, url] = best;
    return [signal(
      "Deceptive URL", score >= 20 ? "High" : "Medium", score,
      "Link hides its real destination behind an '@' sign",
      reason,
      "Do not click it. The part of the link you recognise is " +
      "not where it goes. Type the organisation's real address " +
      "yourself, or use its official app.",
      url
    )];
  }

  function ruleIpAndHttp(text, urls) {
    for (const url of urls) {
      if (IP_URL_RE.test(url)) {
        return [signal(
          "IP Address URL", "High", 20,
          "Link points directly to an IP address, not a domain name",
          `The link ${url} uses a bare IP address instead of a ` +
          "domain name. Legitimate login and payment pages use a " +
          "named domain; phishing pages often use a bare IP.",
          "Do not open it. If you need the service, find its " +
          "real address yourself.",
          url
        )];
      }
    }
    const lowered = String(text || "").toLowerCase();
    for (const url of urls) {
      if (url.toLowerCase().startsWith("http://")) {
        const parsed = parseUrl(url);
        const path = parsed ? parsed.pathname.toLowerCase() : "";
        if (["/login", "/signin", "/sign-in", "/verify", "/pay", "/account"]
              .some((w) => path.includes(w)) ||
            lowered.includes("log in") || lowered.includes("password")) {
          return [signal(
            "Insecure HTTP Login Link", "Medium", 15,
            "Login / payment link uses http, not https",
            `The link ${url} is a login or payment page ` +
            "served over plain http, so anything you type " +
            "could be read on the network.",
            "Do not enter a password or payment details on " +
            "an http page. Use the https site or official app.",
            url
          )];
        }
      }
    }
    return [];
  }

  function ruleUrgency(text) {
    const lowered = String(text || "").toLowerCase();
    const found = [];
    const phrases = [...URGENCY_PHRASES].sort((a, b) => b.length - a.length);
    for (const p of phrases) {
      if (lowered.includes(p) && !found.some((kept) => kept.includes(p))) {
        found.push(p);
      }
    }
    if (!found.length) return [];
    const score = Math.min(16, 8 * found.length);
    return [signal(
      "Urgency / Threat Language", "Medium", score,
      "Message pressures you to act immediately",
      "It uses pressure language (" +
        found.map((p) => `"${p}"`).join(", ") +
        "). Real banks and delivery companies rarely threaten to " +
        "close your account within hours by text or email.",
      "Slow down. Do not click the link; check your account " +
      "through the official app or site instead."
    )];
  }

  function ruleImpersonation(text) {
    const lowered = String(text || "").toLowerCase();
    const orgs = IMPERSONATION_TERMS.filter((t) => lowered.includes(t));
    if (!orgs.length) return [];
    if (!ACTION_WORDS.some((w) => lowered.includes(w))) return [];
    return [signal(
      "Impersonation", "Medium", 15,
      "Message claims to be a trusted organisation and asks you to act",
      "It mentions " + orgs.join(", ") + " and asks you to " +
      "click, log in, pay, or verify something. That is the usual " +
      "shape of a phishing message.",
      "Do not use the link in the message. Contact the " +
      "organisation through its official site or app."
    )];
  }

  function ruleCredentialRequest(text) {
    const lowered = String(text || "").toLowerCase();
    const found = CREDENTIAL_PHRASES.filter((p) => lowered.includes(p));
    if (!found.length) return [];
    const score = Math.min(20, 10 * found.length);
    return [signal(
      "Credential / Payment Request", score >= 20 ? "High" : "Medium", score,
      "Message asks for a password, code, or payment details",
      "It asks for " + found.map((p) => `"${p}"`).join(", ") + ". " +
      "A real organisation will not ask for your password or a " +
      "verification code by text or email.",
      "Never send a password, verification code, or card details " +
      "in reply to a message like this."
    )];
  }

  function ruleMismatchedLink(text) {
    const pairs = [];
    for (const m of String(text || "").matchAll(MARKDOWN_LINK_RE)) {
      pairs.push([m[1], m[2]]);
    }
    for (const m of String(text || "").matchAll(HTML_LINK_RE)) {
      pairs.push([m[2], m[1]]);
    }
    for (const [display, href] of pairs) {
      const shown = display.match(/[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g);
      if (!shown) continue;
      const shownHost = shown[0].toLowerCase().replace(/^\.+|\.+$/g, "");
      const hrefHost = hostname(href);
      if (shownHost !== hrefHost && !hrefHost.endsWith("." + shownHost)) {
        return [signal(
          "Mismatched Link Text", "High", 25,
          "The link text shows one site but goes to another",
          `The text shows ${shownHost} but the link really ` +
          `goes to ${hrefHost}. The visible address is a decoy.`,
          "Do not click it. Type the real address yourself.",
          href
        )];
      }
    }
    return [];
  }

  function ruleAttachmentQr(text) {
    const lowered = String(text || "").toLowerCase();
    const found = ATTACHMENT_QR_PHRASES.filter((p) => lowered.includes(p));
    if (!found.length) return [];
    return [signal(
      "Suspicious Attachment / QR Bait", "Medium", 10,
      "Message pushes an attachment or a QR code to scan",
      "It mentions " + found.map((p) => `"${p}"`).join(", ") + ". " +
      "Attachments and QR codes are used to hide a malicious link " +
      "or file behind one extra step.",
      "Do not open the attachment or scan the code from this " +
      "message. Check with the sender through another channel."
    )];
  }

  // ------------------------------------------------- local triage (llm.py)
  // Drop a signal only when the message itself proves it wrong.
  function localTriage(signals, text) {
    const urls = extractUrls(text);
    const hosts = urls.map(hostname);
    const lowered = String(text || "").toLowerCase();
    const kept = [];
    const dropped = [];
    for (const s of signals) {
      if (s.type === "Impersonation") {
        const genuine = Object.keys(BRANDS).some(
          (brand) => lowered.includes(brand) &&
            hosts.some((h) => isOfficialDomain(h, brand))
        );
        if (genuine) {
          dropped.push("Impersonation");
          continue;
        }
      }
      if (s.type === "Urgency / Threat Language") {
        if (lowered.includes("no action is required") ||
            lowered.includes("no action needed")) {
          dropped.push("Urgency / Threat Language");
          continue;
        }
      }
      kept.push(s);
    }
    const note = dropped.length
      ? "Local triage: dropped " + dropped.join(", ") +
        " — the message itself shows the signal does not apply."
      : "";
    return [kept, note];
  }

  // ------------------------------------------------------------ public API

  function checkText(text) {
    const urls = extractUrls(text);
    return [
      ...ruleShortener(text, urls),
      ...ruleLookalike(text, urls),
      ...ruleDeceptiveUrl(text, urls),
      ...ruleIpAndHttp(text, urls),
      ...ruleUrgency(text),
      ...ruleImpersonation(text),
      ...ruleCredentialRequest(text),
      ...ruleMismatchedLink(text),
      ...ruleAttachmentQr(text),
    ];
  }

  function verdictForScore(score) {
    if (score <= 19) return "Safe";
    if (score <= 49) return "Suspicious";
    return "Likely Phishing";
  }

  // Same shape as the Python CLI --json report (minus tool/version).
  function check(text) {
    const [signals, triageNote] = localTriage(checkText(text), text);
    const score = signals.reduce((sum, s) => sum + s.score, 0);
    const verdict = verdictForScore(score);
    const result = {
      verdict,
      score,
      advice: VERDICT_ADVICE[verdict],
      signals,
    };
    if (triageNote) result.triage_note = triageNote;
    return result;
  }

  return { check, checkText, extractUrls, verdictForScore, BRANDS };
});
