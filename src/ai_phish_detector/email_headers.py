"""Email header analysis for ``.eml`` files (v0.2.0).

Parses a raw email with the stdlib ``email`` package
(``email.parser`` + ``policy.default``) and turns the headers into
the same kind of scored :class:`~.rules.Signal` objects the text
rules produce, so header evidence and body evidence add up in one
verdict.

What is extracted:

* ``From`` display name + address, ``Reply-To``, ``Return-Path``
* ``Message-ID`` domain
* ``Authentication-Results``: SPF / DKIM / DMARC results
  (pass / fail / softfail / neutral / none), with a
  ``Received-SPF`` fallback for SPF
* ``Received`` chain: hop count and the ``from`` domains
* subject, text body, HTML body (tags stripped, links kept),
  links, and attachment filenames

Design notes, same philosophy as ``rules.py``:

* No network, no API key. Authentication results are read from
  the headers your mail provider already recorded; nothing is
  looked up live. That also means the results are only as
  trustworthy as the file: an ``Authentication-Results`` header
  in a file someone handed you could be forged, while one added
  by your own mailbox provider when the mail arrived is real
  evidence. The report says this plainly.
* ``pass`` and ``none`` score nothing. Plenty of genuine mail has
  no DKIM or DMARC result, and a pass is the absence of a
  problem, not proof of safety, so there are no negative scores.
* Domain comparisons use the registrable domain (last two
  labels, the documented approximation from v1), so
  ``noreply@mail.paypal.com`` and ``support@paypal.com`` match,
  while ``support@paypa1.com`` does not match ``paypal.com``.
* Reply-To / Return-Path / Message-ID mismatches are Medium, not
  High: mailing lists, helpdesks, and email service providers
  legitimately send with differing domains. They matter when
  they stack with auth failures and a credential request.
* Malformed input never raises: unparseable mail degrades to
  "no headers found, check the body as text".
"""

from __future__ import annotations

import re
from email import policy
from email.parser import BytesParser, Parser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from .rules import (
    BRANDS,
    Signal,
    _hostname,
    _is_official_domain,
    _lookalike_score,
    _registrable_domain,
    check_text,
    extract_urls,
)

# Attachment extensions that are programs, not documents. A genuine
# bank / delivery email does not attach one of these.
EXECUTABLE_EXTENSIONS = (
    ".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jse", ".wsf", ".hta", ".jar", ".msi", ".lnk", ".reg", ".cpl",
)

_AUTH_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*"
    r"(pass|fail|softfail|neutral|none|temperror|permerror|policy)\b",
    re.IGNORECASE,
)
# Worst result wins when several Authentication-Results headers
# disagree (e.g. one per receiving hop).
_AUTH_RANK = {
    "fail": 5, "softfail": 4, "permerror": 3, "temperror": 3,
    "neutral": 2, "policy": 2, "none": 1, "pass": 0,
}
_RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.IGNORECASE)
_HEADER_LINE_RE = re.compile(
    r"^(From|To|Cc|Subject|Date|Reply-To|Return-Path|Message-ID|"
    r"Authentication-Results|Received|Received-SPF|MIME-Version|"
    r"Content-Type|DKIM-Signature)\s*:",
    re.IGNORECASE,
)
_STRONG_HEADERS = {
    "from", "subject", "message-id", "authentication-results",
    "received", "dkim-signature", "return-path",
}


class EmailInfo:
    """Parsed email: headers, body, links, attachments."""

    def __init__(self):
        self.from_display = ""
        self.from_addr = ""
        self.from_domain = ""
        self.reply_to_addr = ""
        self.reply_to_domain = ""
        self.return_path_addr = ""
        self.return_path_domain = ""
        self.message_id = ""
        self.message_id_domain = ""
        self.subject = ""
        self.auth = {"spf": None, "dkim": None, "dmarc": None}
        self.received_count = 0
        self.received_domains = []
        self.body_text = ""
        self.html_text = ""      # HTML body with tags stripped
        self.html_raw = ""       # HTML body as-is (for link-text rules)
        self.links = []
        self.attachments = []
        self.has_headers = False

    def rules_text(self):
        """Text the v1 body rules run on: subject + body + links.

        The raw HTML is included so the mismatched-link-text rule
        can compare anchor text with hrefs; the stripped text is
        included so wording split by tags still matches. Rules are
        capped / single-signal, so seeing the wording twice does
        not inflate the score.
        """
        parts = [self.subject, self.body_text, self.html_text, self.html_raw]
        return "\n".join(p for p in parts if p)

    def to_dict(self):
        return {
            "from": self.from_addr or None,
            "from_display": self.from_display or None,
            "from_domain": self.from_domain or None,
            "reply_to": self.reply_to_addr or None,
            "return_path": self.return_path_addr or None,
            "message_id_domain": self.message_id_domain or None,
            "subject": self.subject or None,
            "authentication": dict(self.auth),
            "received_hops": self.received_count,
            "received_domains": list(self.received_domains),
            "links": list(self.links),
            "attachments": list(self.attachments),
        }


def looks_like_email(text):
    """True if ``text`` starts with a block of email headers.

    Requires at least three distinct known headers in the first
    block (before the first blank line) and at least one strong
    header (From / Subject / Message-ID / Authentication-Results /
    Received / DKIM-Signature / Return-Path), so an ordinary
    pasted message that happens to contain "From:" once is still
    checked as plain text.
    """
    if not text or not isinstance(text, str):
        return False
    found = set()
    for line in text.splitlines()[:60]:
        if not line.strip():
            break  # end of the header block
        if line[:1] in (" ", "\t"):
            continue  # folded header continuation
        m = _HEADER_LINE_RE.match(line)
        if m:
            found.add(m.group(1).lower())
        elif found:
            # A non-header line after headers started: still a
            # header block, just stop collecting.
            break
        else:
            return False  # first line is not a header
    return len(found) >= 3 and bool(found & _STRONG_HEADERS)


def _domain_of(addr):
    addr = (addr or "").strip().strip("<>").lower()
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().strip(".>")


def _header(msg, name):
    try:
        value = msg.get(name)
    except Exception:
        return ""
    return str(value).strip() if value is not None else ""


def _all_headers(msg, name):
    try:
        values = msg.get_all(name) or []
    except Exception:
        return []
    return [str(v) for v in values]


class _HTMLTextExtractor(HTMLParser):
    """Strip tags, keep visible text and href targets."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hrefs = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a":
            for key, value in attrs:
                if key == "href" and value:
                    self.hrefs.append(value)
        if tag in ("p", "br", "div", "tr", "li"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip and data.strip():
            self.parts.append(data.strip())


def _strip_html(html):
    parser = _HTMLTextExtractor()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        return "", []
    return "\n".join(parser.parts), parser.hrefs


def _part_text(part):
    """Decoded text of one MIME part; '' on any failure."""
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            return content.decode("utf-8", "replace")
    except Exception:
        pass
    try:
        payload = part.get_payload(decode=True)
        if payload:
            charset = part.get_content_charset() or "utf-8"
            return payload.decode(charset, "replace")
    except Exception:
        pass
    return ""


def parse_email(raw):
    """Parse raw email (``str`` or ``bytes``) into an EmailInfo.

    Never raises: malformed input yields whatever could be
    recovered, with the raw text as the body.
    """
    info = EmailInfo()
    if raw is None:
        return info
    try:
        if isinstance(raw, bytes):
            msg = BytesParser(policy=policy.default).parsebytes(raw)
        else:
            msg = Parser(policy=policy.default).parsestr(str(raw))
    except Exception:
        info.body_text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        info.links = extract_urls(info.body_text)
        return info

    info.has_headers = any(_header(msg, name) for name in (
        "From", "Subject", "Message-ID", "Authentication-Results",
        "Received", "Return-Path", "Reply-To",
    ))

    display, addr = parseaddr(_header(msg, "From"))
    info.from_display = display.strip()
    info.from_addr = addr.strip().lower()
    info.from_domain = _domain_of(info.from_addr)

    reply_tos = getaddresses(_all_headers(msg, "Reply-To"))
    if reply_tos:
        info.reply_to_addr = reply_tos[0][1].strip().lower()
        info.reply_to_domain = _domain_of(info.reply_to_addr)

    _, return_path = parseaddr(_header(msg, "Return-Path"))
    info.return_path_addr = return_path.strip().lower()
    info.return_path_domain = _domain_of(info.return_path_addr)

    info.message_id = _header(msg, "Message-ID").strip("<> ")
    info.message_id_domain = _domain_of(info.message_id)

    info.subject = _header(msg, "Subject")

    # Authentication-Results (possibly several headers): worst wins.
    for header in _all_headers(msg, "Authentication-Results"):
        for method, result in _AUTH_RE.findall(header):
            method, result = method.lower(), result.lower()
            current = info.auth[method]
            if current is None or _AUTH_RANK[result] > _AUTH_RANK[current]:
                info.auth[method] = result
    if info.auth["spf"] is None:
        received_spf = _header(msg, "Received-SPF").lower()
        m = re.match(r"(pass|fail|softfail|neutral|none|temperror|permerror)\b", received_spf)
        if m:
            info.auth["spf"] = m.group(1)

    received = _all_headers(msg, "Received")
    info.received_count = len(received)
    for header in received:
        m = _RECEIVED_FROM_RE.search(header)
        if m:
            domain = m.group(1).lower().strip(".")
            if domain not in info.received_domains:
                info.received_domains.append(domain)

    plain_parts, html_parts = [], []
    try:
        parts = list(msg.walk()) if msg.is_multipart() else [msg]
    except Exception:
        parts = [msg]
    for part in parts:
        try:
            disposition = str(part.get("Content-Disposition") or "").lower()
            filename = part.get_filename()
            content_type = part.get_content_type()
        except Exception:
            continue
        if filename or "attachment" in disposition:
            if filename:
                info.attachments.append(str(filename))
            continue
        if content_type == "text/plain":
            plain_parts.append(_part_text(part))
        elif content_type == "text/html":
            html_parts.append(_part_text(part))

    info.body_text = "\n".join(p for p in plain_parts if p).strip()
    info.html_raw = "\n".join(p for p in html_parts if p).strip()
    if info.html_raw:
        info.html_text, hrefs = _strip_html(info.html_raw)
    else:
        hrefs = []
    if not info.body_text and not info.html_raw and not info.has_headers:
        # Not really an email: treat the whole input as the body so
        # the text rules still run on it.
        info.body_text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)

    links = extract_urls(info.rules_text())
    for href in hrefs:
        if href.startswith(("http://", "https://")) and href not in links:
            links.append(href)
    info.links = links
    return info


def _same_domain(a, b):
    return bool(a) and bool(b) and _registrable_domain(a) == _registrable_domain(b)


def header_signals(info):
    """Scored signals from the headers alone (not the body)."""
    signals = []
    from_domain = info.from_domain

    if not info.from_addr:
        signals.append(Signal(
            "Missing Sender", "Medium", 10,
            "Email has no usable From address",
            "The headers contain no From address that could be "
            "parsed, so the sender cannot be checked at all. "
            "Genuine mail always carries one.",
            "Treat the sender as unverified. Do not click links or "
            "send details based on this message.",
        ))
        # Without a sender domain the mismatch checks below have
        # nothing to compare against; auth signals still apply.
    else:
        # Display-name brand impersonation: "PayPal Support"
        # <anything@not-paypal.example>.
        display = info.from_display.lower()
        for brand, official in BRANDS.items():
            if brand in display and not _is_official_domain(from_domain, brand):
                signals.append(Signal(
                    "Sender Impersonation", "High", 20,
                    "Sender name claims a brand the address does not belong to",
                    f"The sender calls itself \"{info.from_display}\" "
                    f"but the address is {info.from_addr}, which is "
                    f"not {official}. The display name is free text "
                    "anyone can set; the domain is the part that "
                    "identifies the sender.",
                    "Do not trust the name. Contact the organisation "
                    "through its official site or app instead.",
                    evidence=info.from_addr,
                ))
                break

        # Lookalike sender domain, reusing the URL lookalike logic.
        score, reason = _lookalike_score(from_domain)
        if score:
            signals.append(Signal(
                "Lookalike Sender Domain",
                "High" if score >= 20 else "Medium", score,
                "Sender domain is a lookalike / typosquat domain",
                reason.replace("The domain", "The sender domain", 1),
                "Do not reply, click, or log in based on this "
                "message. Go to the organisation's real site by "
                "typing its address yourself.",
                evidence=info.from_addr,
            ))

        if info.reply_to_domain and not _same_domain(info.reply_to_domain, from_domain):
            signals.append(Signal(
                "Reply-To Mismatch", "Medium", 15,
                "Replies would go to a different domain than the sender",
                f"The mail is from {info.from_addr} but Reply-To "
                f"points to {info.reply_to_addr}. If you reply, "
                "your answer goes to a different organisation than "
                "the one the message claims to be from. (Some "
                "helpdesks do this legitimately, so this counts "
                "most when it stacks with other signals.)",
                "Do not reply with passwords, codes, or payment "
                "details. Contact the organisation through its "
                "official site or app.",
                evidence=info.reply_to_addr,
            ))

        if info.return_path_domain and not _same_domain(info.return_path_domain, from_domain):
            signals.append(Signal(
                "Return-Path Mismatch", "Medium", 10,
                "Bounce address (Return-Path) is a different domain",
                f"The mail is from {info.from_addr} but the "
                f"Return-Path is {info.return_path_addr}. Email "
                "service providers sometimes send this way "
                "legitimately, but it is also how spoofed mail "
                "often looks.",
                "Check the other signals before acting; verify "
                "through the organisation's official site or app.",
                evidence=info.return_path_addr,
            ))

        if info.message_id_domain and not _same_domain(info.message_id_domain, from_domain):
            signals.append(Signal(
                "Message-ID Mismatch", "Medium", 10,
                "Message-ID domain does not match the sender domain",
                f"The Message-ID was minted under "
                f"{info.message_id_domain}, but the sender domain "
                f"is {from_domain}. Genuine mail usually mints "
                "its Message-ID under its own domain.",
                "Check the other signals before acting; verify "
                "through the organisation's official site or app.",
                evidence=info.message_id,
            ))

    # Authentication results recorded by the receiving server.
    auth_advice = (
        "Authentication failure means the receiving server could "
        "not verify this mail really came from the claimed domain. "
        "Do not click, log in, or send details; verify through the "
        "organisation's official site or app."
    )
    spf = info.auth.get("spf")
    if spf == "fail":
        signals.append(Signal(
            "SPF Fail", "Medium", 10,
            "SPF authentication failed",
            "The receiving server recorded spf=fail: the sending "
            "server is not authorised to send mail for the "
            "envelope domain. (Forwarding can break SPF on genuine "
            "mail, so this counts most with other signals.)",
            auth_advice, evidence="spf=fail",
        ))
    elif spf == "softfail":
        signals.append(Signal(
            "SPF Softfail", "Low", 5,
            "SPF authentication soft-failed",
            "The receiving server recorded spf=softfail: the "
            "sending server is probably not authorised for the "
            "envelope domain, but the domain's policy is not "
            "strict about it.",
            auth_advice, evidence="spf=softfail",
        ))
    if info.auth.get("dkim") == "fail":
        signals.append(Signal(
            "DKIM Fail", "Medium", 10,
            "DKIM signature verification failed",
            "The receiving server recorded dkim=fail: the mail's "
            "cryptographic signature does not verify, so it was "
            "not signed by the claimed domain or was altered in "
            "transit.",
            auth_advice, evidence="dkim=fail",
        ))
    if info.auth.get("dmarc") == "fail":
        signals.append(Signal(
            "DMARC Fail", "Medium", 15,
            "DMARC authentication failed",
            "The receiving server recorded dmarc=fail: neither "
            "SPF nor DKIM aligned with the From domain, so the "
            "mail fails the From domain owner's own anti-spoofing "
            "policy.",
            auth_advice, evidence="dmarc=fail",
        ))

    for filename in info.attachments:
        if filename.lower().endswith(EXECUTABLE_EXTENSIONS):
            signals.append(Signal(
                "Executable Attachment", "High", 20,
                "Email carries a program as an attachment",
                f"The attachment {filename} is an executable "
                "program, not a document. Banks, delivery "
                "companies, and support teams do not send programs "
                "by email; this is how malware is delivered.",
                "Do not open the attachment. Delete the message "
                "or report it as phishing in your mail app.",
                evidence=filename,
            ))
            break

    return signals


def analyze_email(raw):
    """Return ``(EmailInfo, signals)`` for raw email ``raw``.

    Signals are the header signals followed by the v1 body rules
    run on subject + body. One anti-double-count: if the sender
    domain is already flagged as lookalike and a body link points
    to that same domain, the link's Lookalike Domain signal is
    dropped — it is the same piece of evidence.
    """
    info = parse_email(raw)
    signals = header_signals(info)
    body_signals = check_text(info.rules_text())

    sender_lookalike = any(
        s.signal_type == "Lookalike Sender Domain" for s in signals
    )
    if sender_lookalike and info.from_domain:
        body_signals = [
            s for s in body_signals
            if not (
                s.signal_type == "Lookalike Domain"
                and _same_domain(_hostname(s.evidence), info.from_domain)
            )
        ]
    return info, signals + body_signals
