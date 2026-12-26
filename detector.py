"""Local, rule-based checks for potentially suspicious URLs."""

import ipaddress
import re
from urllib.parse import urlsplit


MAX_URL_LENGTH = 2048
SUSPICIOUS_WORDS = ("login", "verify", "update", "password", "account", "secure")


def _normalize_and_parse(raw_url):
    """Validate an input URL and return its normalized form and parsed parts."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("Please enter a URL.")

    url = raw_url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise ValueError("The URL is too long to analyze (maximum 2048 characters).")
    if any(character.isspace() or ord(character) < 32 for character in url):
        raise ValueError("The URL must not contain spaces or control characters.")

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        parsed.port  # Accessing port validates malformed port numbers.
    except ValueError as error:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from error

    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not hostname:
        raise ValueError("Enter a valid URL that starts with http:// or https://.")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        try:
            ascii_hostname = hostname.rstrip(".").encode("idna").decode("ascii")
        except UnicodeError as error:
            raise ValueError("The URL contains an invalid domain name.") from error

        labels = ascii_hostname.split(".")
        if (
            not ascii_hostname
            or len(ascii_hostname) > 253
            or any(
                not label
                or len(label) > 63
                or not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?", label)
                for label in labels
            )
        ):
            raise ValueError("The URL contains an invalid domain name.")

    return url, parsed, hostname.lower().rstrip(".")


def analyze_url(raw_url):
    """Analyze URL text without making a network request.

    Returns a dictionary containing the normalized URL, a 0-100 risk score,
    a cautious classification, and human-readable reasons.
    """
    url, parsed, hostname = _normalize_and_parse(raw_url)
    reasons = []
    score = 0

    if parsed.scheme.lower() != "https":
        score += 20
        reasons.append("HTTPS is not used; the connection may not be encrypted.")

    found_words = [word for word in SUSPICIOUS_WORDS if word in url.lower()]
    if found_words:
        score += min(20, 10 * len(found_words))
        reasons.append(
            "URL contains suspicious keyword(s): " + ", ".join(found_words) + "."
        )

    if len(url) > 100:
        score += 15
        reasons.append("The URL is unusually long (over 100 characters).")

    if "@" in url:
        score += 50
        reasons.append("The @ symbol can obscure which host the URL points to.")

    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
    except ValueError:
        is_ip_address = False

    if is_ip_address:
        score += 25
        reasons.append("The host is an IP address rather than a typical domain name.")
    else:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
        if any(label.startswith("xn--") for label in ascii_hostname.split(".")):
            score += 20
            reasons.append(
                "The domain contains a punycode label that can represent look-alike characters."
            )

    if not is_ip_address and hostname.count("-") >= 2:
        score += 10
        reasons.append("The domain name contains multiple hyphens.")

    if not is_ip_address and len(hostname.split(".")) >= 5:
        score += 15
        reasons.append("The hostname has several nested subdomain levels.")

    score = min(score, 100)
    if score >= 50:
        status = "High Risk"
    elif score >= 20:
        status = "Suspicious"
    else:
        status = "Safe-looking"

    if not reasons:
        reasons.append("No obvious warning signs were detected by these basic checks.")

    return {
        "url": url,
        "score": score,
        "status": status,
        "reasons": reasons,
    }
