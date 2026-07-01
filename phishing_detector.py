"""
phishing_detector.py — An explainable, rule-based phishing detector.

Built for a cybersecurity course. It inspects URLs and emails for the structural
and social-engineering tricks that phishing relies on, and — crucially — reports
*why* it flagged each thing. Transparency is the point: a detector you can explain
is one you can defend in a report or viva.

Design choice: heuristics, not machine learning. A rule engine needs no dataset,
is fully explainable, and each rule maps to a real, teachable attacker technique.
The honest trade-off (false positives, and how ML would help) is in the README.

Pure standard library — no installs, just `python3 cli.py`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse, unquote


# --------------------------------------------------------------------------- #
# Knowledge base (in a production tool these would be maintained feeds/lists)
# --------------------------------------------------------------------------- #

# TLDs that are free or cheap to register and are disproportionately abused.
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
    "zip", "mov", "country", "kim", "gdn", "loan", "rest", "fit",
}

# URL shorteners hide the true destination — a classic evasion technique.
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}

# Words phishers put in URLs to look trustworthy / to bait credential entry.
SENSITIVE_KEYWORDS = {
    "login", "signin", "verify", "verification", "secure", "account",
    "update", "confirm", "password", "banking", "webscr", "wallet",
    "unlock", "suspended", "recover",
}

# Brand name -> the domains that legitimately belong to it. Used to catch
# impersonation ("paypal" appears, but the real domain isn't PayPal's).
KNOWN_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "gmail.com", "youtube.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.co.za"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com"},
    "dhl": {"dhl.com"},
    "fnb": {"fnb.co.za"},
    "absa": {"absa.co.za"},
    "standardbank": {"standardbank.co.za"},
}
TRUSTED_DOMAINS = {d for domains in KNOWN_BRANDS.values() for d in domains}

# Second-level public suffixes so "amazon.co.uk" resolves to that, not "co.uk".
# (A production tool would use the full Public Suffix List via `tldextract`.)
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "co.za", "org.za", "gov.za",
    "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "co.in",
    "com.mx", "co.kr",
}

FREE_MAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "protonmail.com", "mail.com", "gmx.com", "yandex.com", "icloud.com",
}

RISKY_ATTACHMENT_EXT = {
    "exe", "scr", "js", "vbs", "jar", "bat", "cmd", "com", "pif",
    "html", "htm", "iso", "img", "lnk", "hta",
}

# Social-engineering language patterns.
URGENCY_PATTERNS = [
    r"\bimmediat(e|ely)\b", r"\bwithin \d+ ?(hours?|hrs?|days?)\b",
    r"\bsuspend(ed|ing)?\b", r"\burgent\b", r"\bact now\b",
    r"\bverify (your )?(account|identity)\b", r"\blimited\b.*\baccess\b",
    r"\bunusual (activity|login|sign-?in)\b", r"\byour account will be\b",
    r"\bfailure to\b", r"\bavoid (suspension|deactivation|closure)\b",
]
GENERIC_GREETINGS = [
    r"\bdear (customer|user|client|account holder|member|sir/madam)\b",
    r"\bvalued customer\b",
]
CRED_REQUEST_PATTERNS = [
    r"\b(password|passcode|pin)\b", r"\b(card|cvv|cvc|account) number\b",
    r"\bsocial security\b", r"\bone[- ]?time (code|pin|password)\b|\botp\b",
    r"\bconfirm your (details|credentials|identity|password)\b",
    r"\bre[- ]?enter your\b", r"\bupdate your (payment|billing)\b",
]

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Small text/domain utilities
# --------------------------------------------------------------------------- #

def _edit_distance(a: str, b: str) -> int:
    """Levenshtein distance — used to catch typosquatting (paypa1 vs paypal)."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _script_of(ch: str) -> str | None:
    o = ord(ch)
    if 0x41 <= o <= 0x5A or 0x61 <= o <= 0x7A:
        return "latin"
    if 0x0400 <= o <= 0x04FF:
        return "cyrillic"
    if 0x0370 <= o <= 0x03FF:
        return "greek"
    return "other" if ch.isalpha() else None


def _has_mixed_script(label: str) -> bool:
    """A single label mixing e.g. Latin + Cyrillic is a homograph attack signature."""
    scripts = {s for s in (_script_of(c) for c in label) if s}
    return "latin" in scripts and ({"cyrillic", "greek"} & scripts != set())


def registrable_domain(host: str) -> str:
    """Reduce a host to its registrable domain (SLD + public suffix)."""
    host = host.lower().strip(".")
    if _is_ip(host):
        return host
    labels = host.split(".")
    for suffix in MULTI_LABEL_SUFFIXES:
        parts = suffix.split(".")
        if labels[-len(parts):] == parts and len(labels) > len(parts):
            return ".".join(labels[-(len(parts) + 1):])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _brands_in(text: str) -> set[str]:
    text = text.lower()
    return {b for b in KNOWN_BRANDS if re.search(rf"\b{re.escape(b)}\b", text)}


# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #

@dataclass
class Signal:
    name: str
    weight: int
    detail: str
    critical: bool = False   # structural red flags that override an allowlist


@dataclass
class Report:
    target: str
    signals: list[Signal] = field(default_factory=list)
    capped_note: str | None = None

    @property
    def score(self) -> int:
        return min(100, sum(s.weight for s in self.signals))

    @property
    def verdict(self) -> str:
        s = self.score
        if s >= 50:
            return "LIKELY PHISHING"
        if s >= 20:
            return "SUSPICIOUS"
        return "LIKELY LEGITIMATE"

    def render(self) -> str:
        bar = {"LIKELY PHISHING": "🔴", "SUSPICIOUS": "🟡", "LIKELY LEGITIMATE": "🟢"}
        lines = [
            f"Target : {self.target}",
            f"Verdict: {bar[self.verdict]} {self.verdict}  (risk score {self.score}/100)",
        ]
        if self.capped_note:
            lines.append(f"Note   : {self.capped_note}")
        if self.signals:
            lines.append("Signals:")
            for s in sorted(self.signals, key=lambda x: -x.weight):
                mark = "!!" if s.critical else "  "
                lines.append(f"  [{s.weight:>3}]{mark} {s.name}: {s.detail}")
        else:
            lines.append("Signals: none detected")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# URL analysis
# --------------------------------------------------------------------------- #

def analyze_url(url: str) -> Report:
    report = Report(target=url)
    add = report.signals.append

    if "://" not in url:
        url = "http://" + url  # tolerate bare inputs like "paypal.com/login"
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path_q = unquote((parsed.path or "") + ("?" + parsed.query if parsed.query else ""))
    full = host + path_q
    reg = registrable_domain(host)

    # --- Structural red flags (critical) ---------------------------------- #
    if _is_ip(host):
        add(Signal("Raw IP address", 45,
                   f"Uses a bare IP ({host}) instead of a domain name — legitimate "
                   "brands almost never do this.", critical=True))

    if "@" in parsed.netloc:
        add(Signal("'@' in URL", 45,
                   "Browsers ignore everything before '@', so the real host is hidden "
                   "after it — a classic disguise.", critical=True))

    for label in host.split("."):
        if label.startswith("xn--"):
            add(Signal("Punycode host", 35,
                       f"Label '{label}' is Punycode, which can render as look-alike "
                       "characters (homograph attack).", critical=True))
            break
    if _has_mixed_script(host.replace(".", "")):
        add(Signal("Mixed-script host", 40,
                   "Host mixes Latin with Cyrillic/Greek look-alike letters — a "
                   "homograph attack (e.g. 'аpple' with a Cyrillic 'а').", critical=True))

    # --- Brand impersonation & typosquatting ------------------------------ #
    for brand in _brands_in(full):
        if reg not in KNOWN_BRANDS[brand]:
            add(Signal("Brand impersonation", 50,
                       f"Mentions '{brand}' but the real domain is '{reg}', not an "
                       f"official {brand} domain.", critical=True))
    sld = reg.split(".")[0]
    for brand in KNOWN_BRANDS:
        d = _edit_distance(sld, brand)
        if 0 < d <= (2 if len(brand) >= 6 else 1) and reg not in KNOWN_BRANDS[brand]:
            add(Signal("Possible typosquatting", 45,
                       f"Domain '{sld}' is one or two edits from '{brand}' — a look-alike "
                       "domain.", critical=True))
            break

    trusted = reg in TRUSTED_DOMAINS

    # --- Softer signals --------------------------------------------------- #
    tld = reg.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        add(Signal("Suspicious TLD", 25, f"'.{tld}' is a free/cheap TLD favoured by attackers."))

    if reg in URL_SHORTENERS:
        add(Signal("URL shortener", 20,
                   f"'{reg}' hides the true destination; expand it before trusting."))

    dots = host.count(".")
    if dots >= 5:
        add(Signal("Excessive subdomains", 30, f"{dots} dots in host — deep subdomain nesting is used to bury the real domain."))
    elif dots >= 3:
        add(Signal("Many subdomains", 20, f"{dots} dots in host — more subdomains than a typical site."))

    if parsed.scheme != "https":
        add(Signal("No HTTPS", 15, "Connection is not encrypted; login pages should always use HTTPS."))

    if parsed.port and parsed.port not in (80, 443):
        add(Signal("Non-standard port", 15, f"Explicit port :{parsed.port} is unusual for a public site."))

    kw = {k for k in SENSITIVE_KEYWORDS if k in full}
    if kw:
        add(Signal("Credential keywords", min(20, 8 * len(kw)),
                   f"Contains bait words: {', '.join(sorted(kw))}."))

    if len(url) > 120:
        add(Signal("Very long URL", 15, f"{len(url)} characters — long URLs help hide the real target."))
    elif len(url) > 75:
        add(Signal("Long URL", 10, f"{len(url)} characters."))

    if "%" in host:
        add(Signal("Encoded host", 25, "Percent-encoding inside the host is used to obscure the real address."))

    if sld.count("-") >= 2:
        add(Signal("Hyphen-heavy domain", 10, "Multiple hyphens are common in fake look-alike domains."))

    # --- Allowlist reconciliation ----------------------------------------- #
    # If this is a known-good domain AND nothing structurally critical fired,
    # the soft signals are just noise (e.g. Google's login page contains "signin").
    # We keep them visible for transparency but neutralise their weight so a
    # legitimate site isn't wrongly flagged.
    if trusted and not any(s.critical for s in report.signals):
        report.signals = [Signal(s.name, 0, s.detail, s.critical) for s in report.signals]
        report.capped_note = (f"'{reg}' is a known legitimate domain with no structural "
                              "red flags; soft signals shown for information only.")

    return report


# --------------------------------------------------------------------------- #
# Email analysis
# --------------------------------------------------------------------------- #

def _addr_domain(addr: str) -> str:
    m = re.search(r"[\w.+-]+@([\w.-]+)", addr or "")
    return m.group(1).lower() if m else ""


def analyze_email(sender: str, subject: str = "", body: str = "",
                  reply_to: str = "", attachments: list[str] | None = None) -> Report:
    attachments = attachments or []
    report = Report(target=f"email from {sender!r}")
    add = report.signals.append
    text = f"{subject}\n{body}"
    from_domain = _addr_domain(sender)
    from_reg = registrable_domain(from_domain) if from_domain else ""

    # Display-name brand spoofing: name claims a brand, address doesn't match it.
    display = re.sub(r"<[^>]*>", "", sender)
    for brand in _brands_in(display + " " + subject):
        if from_reg and from_reg not in KNOWN_BRANDS[brand]:
            add(Signal("Sender name spoofs brand", 50,
                       f"Claims to be '{brand}' but sends from '{from_domain}', not an "
                       f"official {brand} domain.", critical=True))

    # Reply-To pointing elsewhere than From — replies get redirected to the attacker.
    if reply_to:
        rt = registrable_domain(_addr_domain(reply_to))
        if rt and from_reg and rt != from_reg:
            add(Signal("Reply-To mismatch", 20,
                       f"From is '{from_reg}' but replies go to '{rt}'."))

    # A free mailbox impersonating an official brand.
    if from_domain in FREE_MAIL_PROVIDERS and _brands_in(display + " " + subject):
        add(Signal("Free mailbox posing as brand", 25,
                   f"A '{from_domain}' address is claiming to be an official organisation."))

    if any(re.search(p, text, re.IGNORECASE) for p in URGENCY_PATTERNS):
        add(Signal("Urgency / threat language", 20,
                   "Pressures you to act fast ('suspended', 'verify now', 'within N hours')."))

    if any(re.search(p, text, re.IGNORECASE) for p in GENERIC_GREETINGS):
        add(Signal("Generic greeting", 10,
                   "Impersonal greeting ('Dear Customer') — real providers usually use your name."))

    if any(re.search(p, text, re.IGNORECASE) for p in CRED_REQUEST_PATTERNS):
        add(Signal("Requests sensitive data", 25,
                   "Asks for a password, PIN, OTP or card details — legitimate firms don't email for these."))

    for att in attachments:
        ext = att.rsplit(".", 1)[-1].lower() if "." in att else ""
        if ext in RISKY_ATTACHMENT_EXT:
            add(Signal("Dangerous attachment", 40,
                       f"'{att}' is an executable/script/HTML type used to deliver malware.",
                       critical=True))

    # Fold in analysis of every link in the body.
    for link in URL_REGEX.findall(body):
        sub = analyze_url(link)
        if sub.score >= 50:
            add(Signal("High-risk link", 35, f"Body link looks like phishing: {link}", critical=True))
        elif sub.score >= 20:
            add(Signal("Suspicious link", 20, f"Body link is questionable: {link}"))

    return report


# --------------------------------------------------------------------------- #
# Demo
# --------------------------------------------------------------------------- #

def demo() -> None:
    print("=" * 70, "\nURL EXAMPLES\n" + "=" * 70)
    for u in [
        "http://192.168.10.5/login.php",
        "http://paypal.com.secure-login.tk/verify?account=1",
        "https://www.paypa1.com/signin",
        "https://bit.ly/3xR9zK",
        "https://accounts.google.com/signin",         # legitimate
        "https://www.amazon.co.uk/gp/css/homepage",   # legitimate
    ]:
        print("\n" + analyze_url(u).render())

    print("\n" + "=" * 70, "\nEMAIL EXAMPLE\n" + "=" * 70)
    r = analyze_email(
        sender="PayPal Service <security@paypal-alerts.tk>",
        subject="Your account has been suspended - verify within 24 hours",
        body="Dear Customer, we noticed unusual activity. Confirm your password "
             "here: http://paypal.com.verify-now.tk/login to avoid suspension.",
        reply_to="collect@mailbox.ru",
        attachments=["invoice.html"],
    )
    print("\n" + r.render())


if __name__ == "__main__":
    demo()
