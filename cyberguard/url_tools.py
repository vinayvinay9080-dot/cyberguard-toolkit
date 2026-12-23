"""Heuristic phishing-URL risk checker.

This is an educational warning tool. It checks the *shape* of a URL for
common phishing signs; it does not visit the website and cannot guarantee
that a link is safe.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = {
    "login", "verify", "verification", "secure", "account", "update",
    "confirm", "password", "banking", "wallet", "free", "bonus",
    "winner", "prize", "otp", "kyc", "refund", "urgent", "suspended",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at",
}

SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf"}

POPULAR_BRANDS = {
    "google", "gmail", "youtube", "instagram", "facebook", "whatsapp",
    "amazon", "flipkart", "paypal", "netflix", "microsoft", "apple",
    "sbi", "hdfc", "icici", "paytm", "phonepe",
}


@dataclass
class UrlReport:
    url: str
    risk_score: int
    verdict: str
    warnings: list[str]


def check_url(url: str) -> UrlReport:
    """Score a URL from 0 (looks normal) to 100 (very suspicious)."""
    original = url.strip()
    candidate = original if "://" in original else f"https://{original}"
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    warnings: list[str] = []
    score = 0

    if not host:
        return UrlReport(original, 100, "Invalid URL",
                         ["This does not look like a valid web address."])

    if parsed.scheme != "https":
        score += 20
        warnings.append("The link does not use HTTPS.")

    try:
        ipaddress.ip_address(host)
        score += 30
        warnings.append("The link uses an IP address instead of a domain name.")
    except ValueError:
        pass

    if "@" in candidate.split("://", 1)[-1].split("/", 1)[0]:
        score += 30
        warnings.append("The link contains '@', which can hide the real website.")

    if host.startswith("xn--") or ".xn--" in host:
        score += 25
        warnings.append("The domain uses punycode, which can imitate real brand names.")

    labels = host.split(".")
    if len(labels) >= 5:
        score += 15
        warnings.append("The domain has many subdomains, a common phishing trick.")

    if host.count("-") >= 3:
        score += 10
        warnings.append("The domain contains many hyphens.")

    if len(original) > 90:
        score += 10
        warnings.append("The URL is unusually long.")

    if host in URL_SHORTENERS:
        score += 20
        warnings.append("This is a shortened link, so the final website is hidden.")

    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        score += 15
        warnings.append(f"The '.{tld}' domain ending is often abused for scams.")

    searchable = f"{host}{parsed.path}".lower()
    found_keywords = sorted(word for word in SUSPICIOUS_KEYWORDS
                            if word in searchable)
    if found_keywords:
        score += min(25, 8 * len(found_keywords))
        warnings.append(
            "Suspicious words found: " + ", ".join(found_keywords) + ".")

    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
    for brand in POPULAR_BRANDS:
        if brand in searchable and not registrable.startswith(brand + "."):
            score += 30
            warnings.append(
                f"It mentions '{brand}' but the real domain is '{registrable}'.")
            break

    if re.search(r"\d{4,}", host):
        score += 10
        warnings.append("The domain contains a long number sequence.")

    score = max(0, min(100, score))
    if score >= 60:
        verdict = "High Risk - Do Not Open"
    elif score >= 35:
        verdict = "Suspicious - Be Careful"
    elif score >= 15:
        verdict = "Low Risk - Stay Alert"
    else:
        verdict = "Looks Normal"

    if not warnings:
        warnings.append("No common phishing signs found. Still check the sender.")

    return UrlReport(original, score, verdict, warnings)
