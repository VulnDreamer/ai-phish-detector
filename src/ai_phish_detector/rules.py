"""Heuristic text/URL detectors for ai-phish-detector.

Fast, explainable, score-based rules. No network, no API key, no
model is required by default.

Each rule returns ``Signal`` objects. A signal carries a score;
``detector.py`` adds the scores up and maps the total to a verdict
(0-19 Safe, 20-49 Suspicious, 50+ Likely Phishing — see README).

Design notes:

* A signal is evidence, not proof. The report always says a message
  "looks safe based on these checks" rather than "is definitely
  safe", and a high score means "likely phishing", not a certainty.
* Rules are deliberately conservative about ordinary messages:
  a plain order confirmation, a tracking link to the shop's own
  domain, or the words "customer service" on their own score
  nothing. A signal needs a suspicious combination — e.g. a brand
  name *plus* a request to log in, or urgency *plus* a login link.
* The lookalike rule only ever emits one signal per URL (the
  strongest match), so one bad link cannot inflate the score by
  itself.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, urlparse

# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

# Short URL services: the real destination is hidden behind the link.
SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shrtco.de", "rebrand.ly",
    "shorturl.at", "s.id", "tiny.cc", "bitly.is", "v.gd", "qr.ae",
}

# Well-known brands attackers imitate. The official domain for each
# brand is the exact domain a genuine message would link to.
BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "microsoft": "microsoft.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "netflix": "netflix.com",
    "chase": "chase.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "hsbc": "hsbc.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
    "usps": "usps.com",
    "visa": "visa.com",
    "mastercard": "mastercard.com",
    "binance": "binance.com",
    "coinbase": "coinbase.com",
}

# Organisations / roles whose name is commonly borrowed in phishing.
# (Impersonation only scores when one of these is combined with a
# request to click, log in, pay, or verify — see _rule_impersonation.)
IMPERSONATION_TERMS = (
    "paypal", "google", "apple", "amazon", "microsoft", "netflix",
    "chase", "bank", "delivery", "dhl", "fedex", "ups", "usps",
    "customs", "irs", "tax office", "tax authority", "post office",
    "support team", "security team", "fraud department",
)

ACTION_WORDS = (
    "click", "log in", "login", "sign in", "verify", "confirm",
    "update your", "pay", "payment", "download",
)

URGENCY_PHRASES = (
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
)

CREDENTIAL_PHRASES = (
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
)

ATTACHMENT_QR_PHRASES = (
    "download the attachment",
    "open the attachment",
    "see the attachment",
    "scan the qr code",
    "scan this qr code",
    "qr code to verify",
    "scan qr",
)

# Words that, inside a hyphenated domain, mark it as a fake
# login / security page (e.g. meridian-bank-secure-login.com).
_FAKE_PAGE_WORDS = ("secure", "login", "verify", "support", "account", "update", "signin", "sign-in")

_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
_MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_HTML_LINK_RE = re.compile(
    r"<a\s[^>]*href=[\"'](https?://[^\"']+)[\"'][^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
_IP_URL_RE = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$)", re.IGNORECASE)


class Signal:
    """One piece of phishing evidence."""

    def __init__(self, signal_type, severity, score, title, explanation, advice, evidence=""):
        self.signal_type = signal_type
        self.severity = severity
        self.score = score
        self.title = title
        self.explanation = explanation
        self.advice = advice
        self.evidence = evidence

    def to_dict(self):
        d = {
            "type": self.signal_type,
            "severity": self.severity,
            "score": self.score,
            "title": self.title,
            "explanation": self.explanation,
            "advice": self.advice,
        }
        if self.evidence:
            d["evidence"] = self.evidence
        return d


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def extract_urls(text):
    """All URLs mentioned in ``text`` (deduped, in order)."""
    seen = set()
    urls = []
    for m in _URL_RE.finditer(text or ""):
        url = m.group(0).rstrip(".,;!")
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def _hostname(url):
    try:
        host = urlparse(url).hostname or ""
    except Exception:
        return ""
    return host.lower().strip(".")


def _registrable_domain(host):
    """Rough registrable domain: last two labels (the documented approximation).

    the detector does not fetch the public suffix list (that would need a
    network call or a bundled list); two labels is the documented
    approximation in the README.
    """
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _normalise_digits(host):
    """Undo common digit-for-letter substitutions: paypa1 -> paypal."""
    return (
        host.replace("0", "o").replace("1", "l").replace("5", "s")
        .replace("3", "e").replace("7", "t")
    )


def _edit_distance_one(a, b):
    """True if ``a`` and ``b`` differ by exactly one edit."""
    if a == b:
        return False
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    # One insertion / deletion.
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = j = edits = 0
    while i < len(short) and j < len(long_):
        if short[i] == long_[j]:
            i += 1
            j += 1
        else:
            edits += 1
            j += 1
            if edits > 1:
                return False
    return True


def _is_official_domain(host, brand):
    official = BRANDS[brand]
    return host == official or host.endswith("." + official)


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def _rule_shortener(text, urls):
    signals = []
    for url in urls:
        host = _hostname(url)
        if host in SHORTENERS or _registrable_domain(host) in SHORTENERS:
            signals.append(Signal(
                "URL Shortener",
                "Medium", 15,
                "Link hides its destination behind a URL shortener",
                f"The link {url} uses a URL shortener, so you cannot "
                "tell where it really goes before clicking it. Phishing "
                "messages use shorteners to hide a fake login page.",
                "Do not click it. Type the organisation's real address "
                "into your browser yourself instead.",
                evidence=url,
            ))
            break  # one signal per message for this rule
    return signals


def _lookalike_score(host):
    """Best (score, reason) for ``host``, or (0, '')."""
    if not host:
        return 0, ""
    # Punycode / non-ASCII homoglyphs: xn--, or any non-ASCII char.
    if "xn--" in host or any(ord(c) > 127 for c in host):
        return 25, (
            f"The domain {host} uses punycode / non-ASCII characters, "
            "a classic way to make a fake domain look like a real one."
        )
    labels = host.split(".")
    registrable = _registrable_domain(host)
    reg_label = registrable.split(".")[0]

    for brand, official in BRANDS.items():
        if _is_official_domain(host, brand):
            return 0, ""
        # Brand hidden in a subdomain of an unrelated domain:
        # paypal.secure-login.example.net
        if brand in labels[:-2]:
            return 20, (
                f"The domain {host} mentions {brand} in a subdomain, "
                f"but the site itself is {registrable}, not "
                f"{official}. The brand name is borrowed to look trusted."
            )
        # Digit substitution: paypa1, g00gle, amaz0n.
        normalised = _normalise_digits(reg_label)
        if brand in normalised and brand not in reg_label:
            return 25, (
                f"The domain {host} looks like {official} with letters "
                "swapped for digits (e.g. 1 for l, 0 for o). That is a "
                "typosquat domain."
            )
        # Brand + extra word in one label: paypalsecure, googleverify.
        if reg_label.startswith(brand) and len(reg_label) > len(brand):
            return 20, (
                f"The domain {host} is {official} with extra words "
                "added. The real site would use exactly "
                f"{official}."
            )
        # One-letter difference: paypaI, amazom, faceb00k (after
        # digit normalisation the last one is caught above).
        if len(reg_label) >= 5 and _edit_distance_one(reg_label, brand):
            return 25, (
                f"The domain {host} is one letter different from "
                f"{official}. That is a typosquat domain."
            )
        # Hyphenated fake: apple-support, paypal-security.
        if "-" in reg_label and brand in reg_label.split("-"):
            return 20, (
                f"The domain {host} is {official} with extra words "
                "joined by hyphens. The real site would use exactly "
                f"{official}."
            )

    # Hyphenated fake page for a generic institution, e.g.
    # meridian-bank-secure-login.com: hyphenated, mentions a bank /
    # payment word, and a fake-page word (secure / login / verify).
    if "-" in reg_label:
        parts = reg_label.split("-")
        if any(p in ("bank", "pay", "wallet", "account") for p in parts) \
                and any(p in _FAKE_PAGE_WORDS for p in parts):
            return 15, (
                f"The domain {host} is a hyphenated combination of "
                "bank / payment words and login / security words. "
                "Real banks do not send login links from domains "
                "like this."
            )
    return 0, ""


def _rule_lookalike(text, urls):
    signals = []
    best = (0, "", "")
    for url in urls:
        host = _hostname(url)
        score, reason = _lookalike_score(host)
        if score > best[0]:
            best = (score, reason, url)
    if best[0]:
        score, reason, url = best
        signals.append(Signal(
            "Lookalike Domain",
            "High" if score >= 20 else "Medium", score,
            "Link points to a lookalike / typosquat domain",
            reason,
            "Do not log in on that page. Go to the organisation's "
            "real site by typing its address yourself, or use its "
            "official app.",
            evidence=url,
        ))
    return signals


def _rule_deceptive_url(text, urls):
    """The ``@`` trick: https://paypal.com@evil.example/login.

    Everything before the ``@`` in a URL is userinfo (a username),
    not the site. The browser goes to the host *after* the ``@``,
    so attackers put a trusted brand or domain in front of it to
    make the link read as genuine at a glance. Percent-encoding
    (``paypal%2ecom@...``) is decoded before checking, since the
    browser decodes it too. Any embedded credentials in a message
    link are unusual enough to flag on their own; a borrowed brand
    name in the userinfo is the strong form.
    """
    best = (0, "", "")
    for url in urls:
        try:
            parsed = urlparse(url)
        except Exception:
            continue
        if not parsed.username and not parsed.password:
            continue
        host = _hostname(url)
        userinfo = unquote(parsed.username or "").lower()
        if parsed.password:
            userinfo += ":" + unquote(parsed.password).lower()
        score, reason = 15, (
            f"The link {url} embeds credentials before an '@' sign. "
            f"Everything before the '@' is ignored as a username — "
            f"the site you would really visit is {host}. Genuine "
            "login links in messages do not carry embedded "
            "credentials like this."
        )
        for brand, official in BRANDS.items():
            if (brand in userinfo or official in userinfo) \
                    and not _is_official_domain(host, brand):
                score, reason = 25, (
                    f"The link {url} puts '{brand}' before an '@' "
                    f"sign, but everything before the '@' is just a "
                    f"username — the site you would really visit is "
                    f"{host}, not {official}. The brand name is a "
                    "decoy to make the link read as genuine."
                )
                break
        if score > best[0]:
            best = (score, reason, url)
    if not best[0]:
        return []
    score, reason, url = best
    return [Signal(
        "Deceptive URL",
        "High" if score >= 20 else "Medium", score,
        "Link hides its real destination behind an '@' sign",
        reason,
        "Do not click it. The part of the link you recognise is "
        "not where it goes. Type the organisation's real address "
        "yourself, or use its official app.",
        evidence=url,
    )]


def _rule_ip_and_http(text, urls):
    signals = []
    for url in urls:
        if _IP_URL_RE.search(url):
            signals.append(Signal(
                "IP Address URL",
                "High", 20,
                "Link points directly to an IP address, not a domain name",
                f"The link {url} uses a bare IP address instead of a "
                "domain name. Legitimate login and payment pages use a "
                "named domain; phishing pages often use a bare IP.",
                "Do not open it. If you need the service, find its "
                "real address yourself.",
                evidence=url,
            ))
            break
    if not signals:
        lowered = (text or "").lower()
        for url in urls:
            if url.lower().startswith("http://"):
                path = urlparse(url).path.lower()
                if any(w in path for w in ("/login", "/signin", "/sign-in", "/verify", "/pay", "/account")) \
                        or ("log in" in lowered or "password" in lowered):
                    signals.append(Signal(
                        "Insecure HTTP Login Link",
                        "Medium", 15,
                        "Login / payment link uses http, not https",
                        f"The link {url} is a login or payment page "
                        "served over plain http, so anything you type "
                        "could be read on the network.",
                        "Do not enter a password or payment details on "
                        "an http page. Use the https site or official app.",
                        evidence=url,
                    ))
                    break
    return signals


def _rule_urgency(text):
    lowered = (text or "").lower()
    # Longest first, and skip a phrase already covered by a longer
    # one ("suspended" inside "account will be suspended"), so the
    # report lists each pressure idea once.
    found = []
    for p in sorted(URGENCY_PHRASES, key=len, reverse=True):
        if p in lowered and not any(p in kept for kept in found):
            found.append(p)
    if not found:
        return []
    # Several urgency phrases together are the pattern; cap the score
    # so urgency alone can never reach "Likely Phishing".
    score = min(16, 8 * len(found))
    return [Signal(
        "Urgency / Threat Language",
        "Medium", score,
        "Message pressures you to act immediately",
        "It uses pressure language (" + ", ".join(f'"{p}"' for p in found) +
        "). Real banks and delivery companies rarely threaten to "
        "close your account within hours by text or email.",
        "Slow down. Do not click the link; check your account "
        "through the official app or site instead.",
    )]


def _rule_impersonation(text):
    lowered = (text or "").lower()
    orgs = [t for t in IMPERSONATION_TERMS if t in lowered]
    if not orgs:
        return []
    if not any(w in lowered for w in ACTION_WORDS):
        return []
    return [Signal(
        "Impersonation",
        "Medium", 15,
        "Message claims to be a trusted organisation and asks you to act",
        "It mentions " + ", ".join(orgs) + " and asks you to "
        "click, log in, pay, or verify something. That is the usual "
        "shape of a phishing message.",
        "Do not use the link in the message. Contact the "
        "organisation through its official site or app.",
    )]


def _rule_credential_request(text):
    lowered = (text or "").lower()
    found = [p for p in CREDENTIAL_PHRASES if p in lowered]
    if not found:
        return []
    score = min(20, 10 * len(found))
    return [Signal(
        "Credential / Payment Request",
        "High" if score >= 20 else "Medium", score,
        "Message asks for a password, code, or payment details",
        "It asks for " + ", ".join(f'"{p}"' for p in found) + ". "
        "A real organisation will not ask for your password or a "
        "verification code by text or email.",
        "Never send a password, verification code, or card details "
        "in reply to a message like this.",
    )]


def _rule_mismatched_link(text):
    signals = []
    pairs = []
    for m in _MARKDOWN_LINK_RE.finditer(text or ""):
        pairs.append((m.group(1), m.group(2)))
    for m in _HTML_LINK_RE.finditer(text or ""):
        pairs.append((m.group(2), m.group(1)))
    for display, href in pairs:
        shown = re.findall(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", display)
        if not shown:
            continue
        shown_host = shown[0].lower().strip(".")
        href_host = _hostname(href)
        if shown_host != href_host and not href_host.endswith("." + shown_host):
            signals.append(Signal(
                "Mismatched Link Text",
                "High", 25,
                "The link text shows one site but goes to another",
                f"The text shows {shown_host} but the link really "
                f"goes to {href_host}. The visible address is a decoy.",
                "Do not click it. Type the real address yourself.",
                evidence=href,
            ))
            break
    return signals


def _rule_attachment_qr(text):
    lowered = (text or "").lower()
    found = [p for p in ATTACHMENT_QR_PHRASES if p in lowered]
    if not found:
        return []
    return [Signal(
        "Suspicious Attachment / QR Bait",
        "Medium", 10,
        "Message pushes an attachment or a QR code to scan",
        "It mentions " + ", ".join(f'"{p}"' for p in found) + ". "
        "Attachments and QR codes are used to hide a malicious link "
        "or file behind one extra step.",
        "Do not open the attachment or scan the code from this "
        "message. Check with the sender through another channel.",
    )]


# The order here is the order signals appear in the report.
RULES = (
    _rule_shortener,
    _rule_lookalike,
    _rule_deceptive_url,
    _rule_ip_and_http,
    _rule_urgency,
    _rule_impersonation,
    _rule_credential_request,
    _rule_mismatched_link,
    _rule_attachment_qr,
)


def check_text(text):
    """Run every rule on ``text``; return a list of Signals."""
    urls = extract_urls(text)
    signals = []
    for rule in RULES:
        if rule in (_rule_shortener, _rule_lookalike, _rule_deceptive_url, _rule_ip_and_http):
            signals.extend(rule(text, urls))
        else:
            signals.extend(rule(text))
    return signals
