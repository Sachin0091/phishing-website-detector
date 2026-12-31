"""Phishing Website Detector

Fetches a webpage and analyzes both its URL and page content for common
phishing indicators: brand-name impersonation, password forms submitting to
a different domain, hidden iframes, and suspicious obfuscated scripts.

Only checks pages you have permission to access. This is a heuristic
educational tool, not a substitute for a real threat-intel feed.
"""
import argparse
import http.client
import re
import sys
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

BRAND_KEYWORDS = [
    "paypal", "apple", "microsoft", "amazon", "google", "facebook",
    "netflix", "bankofamerica", "wellsfargo", "chase", "instagram",
    "outlook", "office365", "icloud",
]

# Real sites whose domain does not contain the brand name.
BRAND_DOMAINS = {
    "outlook": {"live.com", "microsoft.com"},
    "office365": {"office.com", "microsoft.com", "microsoftonline.com"},
    "microsoft": {"live.com", "office.com", "microsoftonline.com"},
}

IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def is_brand_host(host: str, brand: str) -> bool:
    """True only if the brand owns the domain, so paypal.evil.com does not count."""
    labels = host.rstrip(".").split(".")
    # Treat co.uk, com.au and similar as one suffix.
    suffix = 2 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "org", "net", "ac", "gov"} else 1
    owner = labels[-suffix - 1] if len(labels) > suffix else ""
    return owner == brand or ".".join(labels[-suffix - 1:]) in BRAND_DOMAINS.get(brand, ())


def printable(text: str) -> str:
    """Drop control characters, so a scanned page cannot send escape codes to the terminal."""
    return "".join(c if c.isprintable() else " " for c in text)


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []  # list of (action, has_password_input)
        self.iframes = []  # list of (src, style)
        self.scripts = []
        self._current_form_action = None
        self._current_form_has_password = False
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        attrs = {name: value or "" for name, value in attrs}  # <input type> gives None
        if tag == "form":
            self.end_form()
            self._current_form_action = attrs.get("action", "")
            self._current_form_has_password = False
        elif tag == "input" and self._current_form_action is not None:
            if attrs.get("type", "").lower() == "password":
                self._current_form_has_password = True
        elif tag == "iframe":
            self.iframes.append((attrs.get("src", ""), attrs.get("style", "")))
        elif tag == "title":
            self._in_title = True

    def end_form(self):
        if self._current_form_action is not None:
            self.forms.append((self._current_form_action, self._current_form_has_password))
            self._current_form_action = None

    def handle_endtag(self, tag):
        if tag == "form":
            self.end_form()
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def fetch(url: str, timeout: float = 6.0) -> tuple[str, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (phishing-detector)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        body = resp.read(500_000).decode(errors="ignore")
        return final_url, body


def password_form_hosts(url: str, forms: list[tuple[str, bool]]) -> list[str]:
    """Hosts that receive a password from this page."""
    hosts = []
    for action, has_password in forms:
        if not has_password or not action:
            continue
        try:
            host = urlparse(urljoin(url, action)).hostname
        except ValueError:  # malformed address, which a browser would not submit to
            continue
        if host:
            hosts.append(host)
    return hosts


def is_hidden(style: str) -> bool:
    style = style.replace(" ", "").lower()
    return "display:none" in style or "visibility:hidden" in style


def find_other_brand(host: str, html: str) -> str | None:
    """The first brand the page mentions that does not own the domain."""
    text = html.lower()
    for brand in BRAND_KEYWORDS:
        if brand in text and not is_brand_host(host, brand):
            return brand
    return None


def title_names_other_brand(host: str, title: str) -> bool:
    brands = [brand for brand in BRAND_KEYWORDS if brand in title.lower()]
    return bool(brands) and not any(is_brand_host(host, brand) for brand in brands)


def analyze(url: str, html: str) -> tuple[int, list[str]]:
    score = 0
    issues = []
    host = (urlparse(url).hostname or "").lower()

    parser = PageParser()
    parser.feed(html)
    parser.end_form()  # browsers submit a form even if </form> is missing

    brand = find_other_brand(host, html)
    if brand:
        score += 2
        issues.append(f"Page content mentions brand '{brand}' but domain ({host}) doesn't match it.")

    for form_host in password_form_hosts(url, parser.forms):
        if form_host != host:
            score += 4
            issues.append(f"Password form submits to a DIFFERENT domain: {form_host}")

    for src, style in parser.iframes:
        if is_hidden(style):
            score += 3
            issues.append(f"Hidden iframe found (src={src or 'inline'}) — often used to load malicious content invisibly.")

    if re.search(r"unescape\s*\(|eval\s*\(atob", html):
        score += 2
        issues.append("Obfuscated JavaScript pattern detected (eval/unescape).")

    if IPV4_RE.match(host):
        score += 2
        issues.append("Site is hosted directly on an IP address rather than a domain name.")

    if title_names_other_brand(host, parser.title):
        score += 1
        issues.append(f"Page title ('{parser.title.strip()}') references a brand not present in the domain.")

    return score, issues


def rating(score: int) -> str:
    if score == 0:
        return "No Indicators Found"
    if score <= 2:
        return "Low Risk"
    if score <= 5:
        return "Likely Phishing"
    return "High Confidence Phishing"


def main():
    parser = argparse.ArgumentParser(description="Fetch a URL and scan its content for phishing indicators.")
    parser.add_argument("url", help="URL to fetch and analyze")
    args = parser.parse_args()

    url = args.url if re.match(r"^https?://", args.url, re.IGNORECASE) else "http://" + args.url

    try:
        final_url, html = fetch(url)
    except (OSError, ValueError, http.client.HTTPException) as e:
        print(f"Error: could not fetch page ({e})", file=sys.stderr)
        sys.exit(1)

    score, issues = analyze(final_url, html)
    print(f"URL: {printable(final_url)}")
    print(f"Rating: {rating(score)}  (risk score: {score})\n")

    if issues:
        print("Indicators found:")
        for issue in issues:
            print(f"  - {printable(issue)}")
    else:
        print("No phishing indicators detected in page content.")


if __name__ == "__main__":
    main()
