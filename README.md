# Phishing Website Detector

A CLI tool that fetches a webpage and scans both its content and structure
for common phishing indicators: brand-name impersonation, password forms
that submit to a different domain than the one shown in the browser, hidden
iframes, obfuscated JavaScript, and IP-hosted sites.

> Only scan pages you have permission to access. This is a heuristic
> educational tool, not a substitute for a real threat-intel feed.

## Features
- Detects brand keywords (PayPal, Apple, Microsoft, banks, etc.) in page
  content/title that don't match the actual domain
- Flags password `<form>` elements whose `action` points to a different domain
  than the page itself — the core "credential harvesting" pattern
- Flags hidden `<iframe>` elements (`display:none` / `visibility:hidden`)
- Flags obfuscated JavaScript (`eval(atob(...))`, `unescape(...)`)
- Flags sites hosted directly on a raw IP address
- 4-tier rating: No Indicators Found / Low Risk / Likely Phishing / High Confidence Phishing

## Usage
```bash
python phishing_detector.py https://example.com
python phishing_detector.py suspicious-site.example
```

## Example
```
$ python phishing_detector.py http://fake-paypal-login.example
URL: http://fake-paypal-login.example/
Rating: High Confidence Phishing  (risk score: 12)

Indicators found:
  - Page content mentions brand 'paypal' but domain doesn't match it.
  - Password form submits to a DIFFERENT domain: attacker-collect.evil.com
  - Hidden iframe found (src=http://evil.com/track) — often used to load malicious content invisibly.
  - Site is hosted directly on an IP address rather than a domain name.
```

## Requirements
Python 3.10+, standard library only.
