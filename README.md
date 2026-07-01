# Phishing Detector

An explainable, rule-based phishing detector for a cybersecurity course. It
inspects **URLs** and **emails** for the techniques phishing relies on and reports
*why* it flagged each one, with a 0–100 risk score and a verdict.

## Run it

```bash
python3 cli.py          # interactive menu
python3 phishing_detector.py   # runs the built-in examples
```

No dependencies — pure Python standard library.

## Files

- `phishing_detector.py` — the detection engine (all heuristics live here)
- `cli.py` — interactive terminal front-end
- `README.md` — this file

## How it decides

The engine assigns a weighted **signal** to each suspicious feature it finds, sums
them (capped at 100), and maps the total to a verdict:

| Score | Verdict |
|---|---|
| 0–19 | 🟢 Likely legitimate |
| 20–49 | 🟡 Suspicious |
| 50–100 | 🔴 Likely phishing |

### URL heuristics (and the attacker technique each catches)

| Signal | Why it matters |
|---|---|
| Raw IP host | Real brands use domain names; a bare IP hides ownership. |
| `@` in the URL | Browsers ignore everything before `@`, so the true host is disguised. |
| Punycode (`xn--`) / mixed script | Homograph attacks — `аpple.com` with a Cyrillic `а` looks identical to `apple.com`. |
| Brand impersonation | Brand name appears but the registrable domain isn't the brand's (`paypal.com.secure-login.tk`). |
| Typosquatting | Domain is 1–2 edits from a real brand (`paypa1.com`), caught with edit distance. |
| Suspicious TLD | Free/cheap TLDs (`.tk`, `.ml`, `.zip`) are disproportionately abused. |
| URL shortener | Hides the real destination. |
| Excessive subdomains | Used to bury the real domain deep in the host. |
| No HTTPS / odd port | Login pages should be encrypted on standard ports. |
| Credential keywords | `login`, `verify`, `secure`, `account` bait users. |
| Long / encoded URL | Length and percent-encoding obscure the true target. |

### Email heuristics

| Signal | Why it matters |
|---|---|
| Sender name spoofs a brand | Display name says "PayPal" but the domain isn't PayPal's. |
| Reply-To mismatch | Replies quietly redirect to the attacker's mailbox. |
| Free mailbox posing as a brand | An official notice from a `gmail.com` address is a red flag. |
| Urgency / threat language | "Account suspended", "verify within 24 hours" pressures fast, careless action. |
| Generic greeting | "Dear Customer" — real providers usually know your name. |
| Requests sensitive data | Legitimate firms don't email asking for passwords, PINs, or OTPs. |
| Dangerous attachment | `.exe`, `.html`, `.scr` etc. deliver malware. |
| High-risk links in the body | Every link is run through the URL analyzer. |

## Design choice: rules, not machine learning

A rule engine needs no training data, is fully **explainable** (every score has a
reason), and each rule maps to a documented attacker technique — ideal for a course
where you must justify decisions. The trade-off is below.

## Honest limitations (good discussion points)

- **False positives happen.** Legitimate login pages contain words like "signin".
  The engine mitigates this with an allowlist of known-good domains and by only
  ever escalating to high risk on *structural* red flags (IP host, impersonation,
  homograph, typosquatting). This false-positive/false-negative trade-off is the
  central tension in all detection systems.
- **Static analysis only.** It doesn't expand shortened URLs, resolve DNS, fetch
  the page, or check live threat-intelligence feeds. Attackers evade static rules,
  which is exactly why real systems add these.
- **Small, hard-coded knowledge base.** Brand and TLD lists are illustrative.
  Production tools use the full Public Suffix List and live blocklists.

## Extension ideas (if you want to go further)

- Expand shortened URLs and re-score the destination (needs network access).
- Query a live feed like Google Safe Browsing or a URL-reputation API.
- Add a machine-learning classifier trained on a labelled phishing corpus and
  compare its precision/recall against these rules.
- Verify SPF / DKIM / DMARC email-authentication headers.
