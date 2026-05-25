# Phishing URL Analyser
### CSC662 — Computer Security Awareness Project | UiTM 2026

A Streamlit tool that analyses any URL for phishing indicators — entirely local,
no API keys, no external paid services. Uses only Python standard libraries.

---

## How to Run

```bash
pip install -r requirements.txt
streamlit run app.py
```

Open: **http://localhost:8501**

---

## What It Checks (12 checks)

| Check | Method |
|---|---|
| HTTPS vs HTTP | URL scheme parsing |
| SSL certificate validity & expiry | Live socket + ssl handshake |
| Suspicious TLD (.xyz, .tk, .ru etc) | Local blocklist |
| IP address used as domain | Regex |
| Domain length | String length |
| Subdomain stacking | Hostname part count |
| Brand impersonation / typosquatting | Levenshtein distance against known brands |
| Suspicious keywords in URL | Keyword matching |
| URL shortener detection | Known shortener domain list |
| URL encoding / @ symbol tricks | Character detection |
| DNS resolvability | socket.gethostbyname |
| Non-standard ports | Port parsing |

---

## Why Fully Free

- No API calls to any paid service
- Only uses Python built-in libraries (ssl, socket, urllib, re)
- Streamlit itself is free and open source
- Can be deployed free on Streamlit Community Cloud

---

## Deploy Free

1. Push to GitHub
2. Go to [share.streamlit.io](https://share.streamlit.io)
3. Connect repo → set app.py → Deploy

---

## Project Structure

```
phishing_url_analyser/
├── app.py            — Main Streamlit app
├── requirements.txt  — Only streamlit needed
└── README.md         — This file
```
