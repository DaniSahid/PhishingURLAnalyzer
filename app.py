import streamlit as st
import re
import socket
import ssl
import urllib.parse
from datetime import datetime

st.set_page_config(
    page_title="Phishing URL Analyser",
    page_icon="shield",
    layout="centered"
)

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=Inter:wght@300;400;500;600&display=swap');

html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
h1, h2, h3 { font-family: 'Syne', sans-serif; }

.url-display {
    background: #1a1a1a;
    color: #f0f0f0;
    font-family: 'Courier New', monospace;
    font-size: 14px;
    padding: 14px 18px;
    border-radius: 8px;
    word-break: break-all;
    margin-bottom: 20px;
    line-height: 1.8;
}
.url-display .highlight-red   { color: #ff4444; font-weight: 700; }
.url-display .highlight-green { color: #44ff88; font-weight: 700; }
.url-display .highlight-yellow{ color: #ffcc00; font-weight: 700; }
.url-display .highlight-grey  { color: #aaaaaa; }

.check-row {
    display: flex;
    align-items: flex-start;
    gap: 14px;
    padding: 12px 16px;
    border-radius: 8px;
    margin-bottom: 8px;
    font-size: 14px;
    line-height: 1.6;
}
.check-pass    { background: #f0fff4; border-left: 4px solid #38a169; }
.check-fail    { background: #fff5f5; border-left: 4px solid #e53e3e; }
.check-warning { background: #fffbea; border-left: 4px solid #d69e2e; }
.check-info    { background: #ebf8ff; border-left: 4px solid #3182ce; }

.check-icon  { font-size: 18px; min-width: 24px; }
.check-title { font-weight: 600; margin-bottom: 2px; }
.check-desc  { color: #555; font-size: 13px; }

.verdict-box {
    border-radius: 12px;
    padding: 24px 28px;
    text-align: center;
    margin: 20px 0;
}
.verdict-safe       { background: #f0fff4; border: 2px solid #38a169; }
.verdict-suspicious { background: #fffbea; border: 2px solid #d69e2e; }
.verdict-dangerous  { background: #fff5f5; border: 2px solid #e53e3e; }

.verdict-score {
    font-family: 'Syne', sans-serif;
    font-size: 64px;
    font-weight: 800;
    line-height: 1;
}
.verdict-label {
    font-size: 13px;
    letter-spacing: 2px;
    text-transform: uppercase;
    margin-top: 4px;
    font-weight: 600;
}
.url-part-label {
    font-size: 11px;
    letter-spacing: 1px;
    text-transform: uppercase;
    color: #888;
    margin-bottom: 2px;
}
.anatomy-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 12px;
}
.anatomy-part {
    padding: 6px 14px;
    border-radius: 6px;
    font-family: 'Courier New', monospace;
    font-size: 13px;
    font-weight: 600;
}
.part-scheme   { background: #ebf8ff; color: #2b6cb0; }
.part-domain   { background: #f0fff4; color: #276749; }
.part-path     { background: #faf5ff; color: #553c9a; }
.part-query    { background: #fffbea; color: #744210; }
.part-fragment { background: #fff5f5; color: #9b2c2c; }
.part-bad      { background: #fff5f5; color: #e53e3e; border: 1px solid #e53e3e; }
</style>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# Analysis logic — fully local, zero API calls
# ══════════════════════════════════════════════════════════════════════════════

SUSPICIOUS_TLDS = {
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".top", ".club",
    ".online", ".site", ".info", ".biz", ".ru", ".cn", ".su", ".ws",
    ".cc", ".to", ".link", ".click", ".download", ".zip", ".mov"
}

TRUSTED_TLDS = {".com", ".org", ".edu", ".gov", ".net", ".my", ".uk", ".au", ".jp", ".de"}

KNOWN_BRANDS = [
    "paypal", "google", "facebook", "microsoft", "apple", "amazon",
    "netflix", "instagram", "whatsapp", "maybank", "cimb", "rhb",
    "bankislam", "uitm", "gmail", "outlook", "dropbox", "linkedin",
    "twitter", "tiktok", "shopee", "lazada", "grab", "touch"
]

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "banking", "password", "suspend", "alert", "urgent",
    "winner", "prize", "free", "click", "verify", "validate",
    "authenticate", "recover", "unlock", "limited"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "short.link", "rebrand.ly", "cutt.ly", "is.gd", "v.gd"
]


def normalise_url(url: str) -> str:
    url = url.strip()
    if not re.match(r'^https?://', url, re.IGNORECASE):
        url = "http://" + url
    return url


def parse_url(url: str) -> dict:
    try:
        parsed = urllib.parse.urlparse(url)
        return {
            "scheme":   parsed.scheme,
            "netloc":   parsed.netloc,
            "hostname": parsed.hostname or "",
            "path":     parsed.path,
            "query":    parsed.query,
            "fragment": parsed.fragment,
            "port":     parsed.port,
        }
    except Exception:
        return {}


def get_tld(hostname: str) -> str:
    parts = hostname.split(".")
    if len(parts) >= 2:
        return "." + parts[-1]
    return ""


def check_ssl(hostname: str) -> tuple:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(4)
            s.connect((hostname, 443))
            cert = s.getpeercert()
            expiry_str = cert.get("notAfter", "")
            if expiry_str:
                expiry = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry - datetime.utcnow()).days
                return True, days_left
        return True, None
    except ssl.SSLError:
        return False, None
    except Exception:
        return None, None  # Could not connect — inconclusive


def resolve_domain(hostname: str) -> tuple:
    try:
        ip = socket.gethostbyname(hostname)
        return True, ip
    except Exception:
        return False, None


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def find_brand_impersonation(hostname: str):
    clean = hostname.lower().replace("www.", "")
    domain_name = clean.split(".")[0] if "." in clean else clean
    full_no_tld = ".".join(clean.split(".")[:-1])

    for brand in KNOWN_BRANDS:
        # Exact match in domain but not the actual brand domain
        if brand in full_no_tld:
            # Check if this is NOT the real brand (e.g. paypal.com is fine, paypal-secure.com is not)
            real_domains = {f"{brand}.com", f"{brand}.my", f"{brand}.org", f"{brand}.net"}
            if clean not in real_domains:
                return brand

        # Typosquatting — close edit distance
        dist = levenshtein(domain_name, brand)
        if 0 < dist <= 2 and len(brand) > 4:
            return brand

    return None


def count_subdomains(hostname: str) -> int:
    clean = hostname.replace("www.", "")
    parts = clean.split(".")
    return max(0, len(parts) - 2)


def analyse_url(raw_url: str) -> dict:
    url    = normalise_url(raw_url)
    parsed = parse_url(url)

    if not parsed or not parsed.get("hostname"):
        return {"error": "Could not parse this URL. Please check the format."}

    hostname = parsed["hostname"].lower()
    tld      = get_tld(hostname)
    checks   = []
    score    = 0  # deduction-based from 100

    # ── 1. HTTPS check ────────────────────────────────────────────────────────
    if parsed["scheme"] == "https":
        checks.append(("pass", "Uses HTTPS",
                        "Connection is encrypted. Data between you and the server is protected.",
                        "scheme"))
    else:
        checks.append(("fail", "No HTTPS — Plain HTTP",
                        "This URL transmits data in plain text. Any attacker on the same network can read everything you submit.",
                        "scheme"))
        score += 25

    # ── 2. SSL certificate ─────────────────────────────────────────────────────
    ssl_valid, days_left = check_ssl(hostname)
    if ssl_valid is True:
        if days_left is not None and days_left < 14:
            checks.append(("warning", f"SSL Certificate Expiring Soon ({days_left} days left)",
                            "The SSL certificate is about to expire. Legitimate sites renew these promptly.",
                            "ssl"))
            score += 10
        else:
            expiry_note = f"{days_left} days remaining" if days_left else "valid"
            checks.append(("pass", f"SSL Certificate Valid ({expiry_note})",
                            "The site has a valid SSL certificate issued by a trusted authority.",
                            "ssl"))
    elif ssl_valid is False:
        checks.append(("fail", "SSL Certificate Invalid or Missing",
                        "The site has no valid SSL certificate. Your browser would normally warn you about this.",
                        "ssl"))
        score += 20
    else:
        checks.append(("info", "SSL Certificate — Could Not Verify",
                        "Unable to connect to check SSL. The site may be offline or blocking connections.",
                        "ssl"))

    # ── 3. TLD suspiciousness ──────────────────────────────────────────────────
    if tld in SUSPICIOUS_TLDS:
        checks.append(("fail", f"Suspicious Top-Level Domain ({tld})",
                        f"The TLD '{tld}' is commonly abused by phishing sites due to low cost or free registration. "
                        f"Legitimate banks, government sites, and major services rarely use this.",
                        "tld"))
        score += 20
    elif tld in TRUSTED_TLDS:
        checks.append(("pass", f"Common TLD ({tld})",
                        f"'{tld}' is a widely used, generally trusted domain extension.",
                        "tld"))
    else:
        checks.append(("warning", f"Uncommon TLD ({tld})",
                        f"'{tld}' is not commonly associated with major organisations. Not necessarily malicious, but worth verifying.",
                        "tld"))
        score += 5

    # ── 4. IP address as domain ────────────────────────────────────────────────
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', hostname):
        checks.append(("fail", "IP Address Used Instead of Domain Name",
                        "Phishing sites often use raw IP addresses to avoid domain registration checks. "
                        "Legitimate services always use domain names.",
                        "ip"))
        score += 30

    # ── 5. Domain length ───────────────────────────────────────────────────────
    domain_length = len(hostname)
    if domain_length > 50:
        checks.append(("fail", f"Unusually Long Domain ({domain_length} characters)",
                        "Very long domain names are a common phishing tactic to bury the real domain or confuse users.",
                        "length"))
        score += 15
    elif domain_length > 30:
        checks.append(("warning", f"Long Domain Name ({domain_length} characters)",
                        "Moderately long domain — verify carefully that it belongs to who you expect.",
                        "length"))
        score += 5
    else:
        checks.append(("pass", f"Normal Domain Length ({domain_length} characters)",
                        "Domain length is within a normal range.",
                        "length"))

    # ── 6. Subdomain count ─────────────────────────────────────────────────────
    sub_count = count_subdomains(hostname)
    if sub_count >= 3:
        checks.append(("fail", f"Excessive Subdomains ({sub_count} levels)",
                        "Multiple subdomains are used to make the URL look legitimate. "
                        "Example: 'paypal.com.login.verify.attacker.com' — the real domain is 'attacker.com'.",
                        "subdomains"))
        score += 20
    elif sub_count == 2:
        checks.append(("warning", f"Multiple Subdomains ({sub_count} levels)",
                        "Check carefully — the actual domain is the last two parts of the hostname.",
                        "subdomains"))
        score += 8
    else:
        checks.append(("pass", "Normal Subdomain Structure",
                        "No suspicious subdomain stacking detected.",
                        "subdomains"))

    # ── 7. Brand impersonation ─────────────────────────────────────────────────
    brand = find_brand_impersonation(hostname)
    if brand:
        checks.append(("fail", f"Possible Brand Impersonation — '{brand}'",
                        f"This domain contains or closely resembles '{brand}' but is not the official domain. "
                        f"This is a classic typosquatting or impersonation technique.",
                        "brand"))
        score += 30

    # ── 8. Suspicious keywords in URL ─────────────────────────────────────────
    full_url_lower = url.lower()
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_url_lower]
    if len(found_keywords) >= 3:
        checks.append(("fail", f"Multiple Suspicious Keywords ({len(found_keywords)} found)",
                        f"Keywords detected: {', '.join(found_keywords[:6])}. "
                        f"Phishing URLs often pack these words to appear legitimate or create urgency.",
                        "keywords"))
        score += 15
    elif found_keywords:
        checks.append(("warning", f"Suspicious Keywords Detected",
                        f"Keywords found: {', '.join(found_keywords)}. "
                        f"Common in phishing URLs — not conclusive alone but raises risk.",
                        "keywords"))
        score += 8
    else:
        checks.append(("pass", "No Suspicious Keywords",
                        "No common phishing keywords detected in the URL.",
                        "keywords"))

    # ── 9. URL shortener ───────────────────────────────────────────────────────
    if any(s in hostname for s in SHORTENERS):
        checks.append(("warning", "URL Shortener Detected",
                        "Shortened URLs hide the real destination. Attackers use them to disguise phishing links. "
                        "Always expand shortened URLs before clicking.",
                        "shortener"))
        score += 15

    # ── 10. Special characters / encoding ──────────────────────────────────────
    if "%" in url or "@" in parsed.get("netloc", ""):
        checks.append(("fail", "URL Encoding or @ Symbol Detected",
                        "Encoded characters or @ symbols in URLs are used to confuse users about the real destination. "
                        "Example: 'https://google.com@attacker.com' — the real domain is 'attacker.com'.",
                        "encoding"))
        score += 20

    # ── 11. Domain resolvability ───────────────────────────────────────────────
    resolves, ip_addr = resolve_domain(hostname)
    if resolves:
        checks.append(("pass", f"Domain Resolves to {ip_addr}",
                        "The domain has a valid DNS record and resolves to an IP address.",
                        "dns"))
    else:
        checks.append(("fail", "Domain Does Not Resolve",
                        "This domain cannot be found in DNS. It may be newly created, already taken down, or misspelled.",
                        "dns"))
        score += 10

    # ── 12. Port check ─────────────────────────────────────────────────────────
    port = parsed.get("port")
    if port and port not in (80, 443):
        checks.append(("warning", f"Non-Standard Port ({port})",
                        f"Legitimate websites use port 80 (HTTP) or 443 (HTTPS). "
                        f"Port {port} is unusual and may indicate a phishing or malware server.",
                        "port"))
        score += 10

    # ── Final score ────────────────────────────────────────────────────────────
    score = min(100, score)
    if score >= 60:
        verdict, verdict_class = "Likely Phishing", "dangerous"
    elif score >= 30:
        verdict, verdict_class = "Suspicious", "suspicious"
    else:
        verdict, verdict_class = "Appears Safe", "safe"

    return {
        "url":          url,
        "parsed":       parsed,
        "hostname":     hostname,
        "tld":          tld,
        "checks":       checks,
        "score":        score,
        "verdict":      verdict,
        "verdict_class": verdict_class,
        "brand":        brand,
        "sub_count":    sub_count,
    }


# ══════════════════════════════════════════════════════════════════════════════
# UI
# ══════════════════════════════════════════════════════════════════════════════

st.title("Phishing URL Analyser")
st.markdown(
    "Paste any URL and see exactly why it may or may not be trustworthy — "
    "broken down check by check. No API keys. No external services. Runs entirely locally."
)
st.divider()

SAMPLES = {
    "Safe — UiTM":          "https://www.uitm.edu.my/index.php/en/",
    "Safe — Google":        "https://www.google.com/search?q=cybersecurity",
    "Suspicious — Typo":    "http://paypa1-secure-login.verify-account.xyz/signin",
    "Phishing — Bank fake": "http://maybank2u-alert.com.login.secure-verify.tk/account/update?user=ali&action=confirm",
}

st.markdown("**Try a sample:**")
cols = st.columns(len(SAMPLES))
for i, (label, url) in enumerate(SAMPLES.items()):
    with cols[i]:
        if st.button(label, use_container_width=True):
            st.session_state["url_input"] = url

url_input = st.text_input(
    "Enter a URL to analyse",
    value=st.session_state.get("url_input", ""),
    placeholder="https://example.com or paste any suspicious link...",
    key="url_input"
)

analyse_btn = st.button("Analyse URL", type="primary", use_container_width=True)

if analyse_btn:
    if not url_input.strip():
        st.warning("Please enter a URL.")
    else:
        with st.spinner("Analysing..."):
            result = analyse_url(url_input.strip())

        if "error" in result:
            st.error(result["error"])
        else:
            st.divider()

            # ── Verdict ───────────────────────────────────────────────────────
            score        = result["score"]
            verdict      = result["verdict"]
            vc           = result["verdict_class"]
            score_colors = {"safe": "#38a169", "suspicious": "#d69e2e", "dangerous": "#e53e3e"}
            color        = score_colors[vc]

            st.markdown(
                f'<div class="verdict-box verdict-{vc}">'
                f'<div class="verdict-score" style="color:{color};">{score}</div>'
                f'<div class="verdict-label" style="color:{color};">Risk Score — {verdict}</div>'
                f'</div>',
                unsafe_allow_html=True
            )

            # ── URL Anatomy ───────────────────────────────────────────────────
            st.subheader("URL Anatomy")
            st.caption("Understanding each part of this URL.")

            parsed   = result["parsed"]
            hostname = result["hostname"]
            parts_html = ""

            scheme = parsed.get("scheme", "")
            scheme_cls = "part-scheme" if scheme == "https" else "part-bad"
            parts_html += f'<div><div class="url-part-label">Scheme</div><span class="anatomy-part {scheme_cls}">{scheme}://</span></div>'

            netloc = parsed.get("netloc", "")
            sub_count = result["sub_count"]
            netloc_cls = "part-bad" if (sub_count >= 2 or result["brand"]) else "part-domain"
            parts_html += f'<div><div class="url-part-label">Domain {"⚠" if netloc_cls == "part-bad" else ""}</div><span class="anatomy-part {netloc_cls}">{netloc}</span></div>'

            path = parsed.get("path", "")
            if path and path != "/":
                parts_html += f'<div><div class="url-part-label">Path</div><span class="anatomy-part part-path">{path}</span></div>'

            query = parsed.get("query", "")
            if query:
                parts_html += f'<div><div class="url-part-label">Parameters</div><span class="anatomy-part part-query">?{query}</span></div>'

            st.markdown(f'<div class="anatomy-row">{parts_html}</div>', unsafe_allow_html=True)

            # Subdomain breakdown
            if sub_count >= 2:
                parts = hostname.split(".")
                real_domain = ".".join(parts[-2:])
                subdomains  = ".".join(parts[:-2])
                st.warning(
                    f"**Real domain is:** `{real_domain}`  \n"
                    f"The `{subdomains}` part before it are subdomains — they do not change who owns this URL."
                )

            st.divider()

            # ── Checks ────────────────────────────────────────────────────────
            st.subheader(f"Security Checks ({len(result['checks'])} performed)")

            icons = {"pass": "✓", "fail": "✗", "warning": "!", "info": "i"}

            for status, title, desc, _ in result["checks"]:
                icon = icons.get(status, "?")
                st.markdown(
                    f'<div class="check-row check-{status}">'
                    f'<div class="check-icon">{icon}</div>'
                    f'<div><div class="check-title">{title}</div>'
                    f'<div class="check-desc">{desc}</div></div>'
                    f'</div>',
                    unsafe_allow_html=True
                )

            st.divider()

            # ── What to do ────────────────────────────────────────────────────
            st.subheader("What should you do?")
            if vc == "dangerous":
                st.error(
                    "**Do not visit this URL.**\n\n"
                    "This URL shows multiple signs of phishing. Do not enter any personal information, "
                    "credentials, or payment details. If you received this link via email or WhatsApp, "
                    "report it and block the sender."
                )
            elif vc == "suspicious":
                st.warning(
                    "**Proceed with caution.**\n\n"
                    "This URL has suspicious characteristics. Before visiting, verify the sender, "
                    "go directly to the official website by typing it yourself, and never enter "
                    "passwords or payment info unless you are certain of the site's identity."
                )
            else:
                st.success(
                    "**This URL appears safe based on our checks.**\n\n"
                    "No major red flags were detected. However, no automated tool is 100% accurate — "
                    "always stay alert, especially when entering sensitive information."
                )

            st.caption(
                "This tool performs local analysis only. It does not guarantee a URL is safe or malicious. "
                "Always use your judgement and verify through official channels."
            )


# ── Sidebar ────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.header("What we check")
    st.markdown("""
- HTTPS vs HTTP
- SSL certificate validity and expiry
- Top-level domain reputation
- IP address used as domain
- Domain length
- Subdomain stacking
- Brand impersonation and typosquatting
- Suspicious keywords in URL
- URL shortener detection
- URL encoding and @ symbol tricks
- DNS resolvability
- Non-standard ports
    """)
    st.divider()
    st.markdown("**How to read the score:**")
    st.markdown(
        "- **0–29** — Appears safe\n"
        "- **30–59** — Suspicious, verify carefully\n"
        "- **60–100** — Likely phishing, do not visit"
    )
    st.divider()
    st.markdown("**No API keys required.** All checks run locally using Python standard libraries.")
    st.divider()
    st.caption("CSC662 — Computer Security | UiTM | 2026")
