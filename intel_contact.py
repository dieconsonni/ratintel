from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import urlparse

from core import Engine

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<![\w/])(?:\+|00)?\d[\d\s().-]{6,17}\d(?![\w/])")
DATE_RE = re.compile(r"^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$")
MAILTO_RE = re.compile(r"mailto:([^\"'?>\s]+)", re.I)
TEL_RE = re.compile(r"tel:([^\"'?>\s]+)", re.I)

DENY_DOMAINS = {
    "example.com",
    "domain.com",
    "email.com",
    "sentry.io",
    "wixpress.com",
    "sentry-next.wixpress.com",
    "yourdomain.com",
}

SKIP_HOSTS = {
    "instagram.com",
    "tiktok.com",
    "facebook.com",
    "x.com",
    "twitter.com",
    "youtube.com",
    "youtu.be",
    "threads.net",
    "snapchat.com",
    "pinterest.com",
    "linkedin.com",
    "t.me",
}


def _digits(raw: str) -> str:
    return re.sub(r"\D", "", raw)


def _phone_key(raw: str) -> str:
    digits = _digits(raw)
    if raw.strip().startswith("+"):
        return "+" + digits
    if digits.startswith("00"):
        return "+" + digits[2:]
    return digits


def _valid_phone(raw: str) -> bool:
    cleaned = raw.strip()
    if DATE_RE.match(cleaned):
        return False
    if re.fullmatch(r"\d{1,3}(?:[.,]\d{3})+", cleaned):
        return False
    digits = _digits(cleaned)
    if not 7 <= len(digits) <= 15:
        return False
    international = cleaned.startswith("+") or digits.startswith("00")
    formatted = bool(re.search(r"[\s().-]", cleaned))
    if not (international or formatted):
        return False
    if len(digits) >= 12 and not international:
        return False
    return True


def _clean_email(raw: str) -> str | None:
    email = raw.strip().strip(".,;:()[]<>\"'").lower()
    if "@" not in email:
        return None
    domain = email.rsplit("@", 1)[1]
    if domain in DENY_DOMAINS:
        return None
    if email.startswith("u@") or email.startswith("you@"):
        return None
    return email


def _merge(into: list[str], values: Iterable[str]) -> None:
    for value in values:
        if value not in into:
            into.append(value)


def extract_contacts(text: str, source: str, *, strict_phones: bool = False) -> dict[str, Any]:
    emails: list[str] = []
    phones: list[str] = []
    for match in EMAIL_RE.finditer(text):
        email = _clean_email(match.group(0))
        if email and email not in emails:
            emails.append(email)
    for match in PHONE_RE.finditer(text):
        raw = match.group(0).strip()
        if not _valid_phone(raw):
            continue
        if strict_phones and not (raw.startswith("+") or _digits(raw).startswith("00")):
            continue
        phone = _phone_key(raw)
        if phone not in phones:
            phones.append(phone)
    return {"emails": emails, "phones": phones, "source": source}


def bio_text(profile: dict[str, Any]) -> str:
    parts: list[str] = []
    for field in ("biography", "bio_link", "external_url"):
        value = profile.get(field)
        if isinstance(value, str) and value:
            parts.append(value)
    links = profile.get("links")
    if isinstance(links, (list, tuple)):
        parts.extend(str(link) for link in links if link)
    return "\n".join(parts)


def profile_links(profile: dict[str, Any]) -> list[str]:
    links: list[str] = []
    value = profile.get("bio_link")
    if isinstance(value, str) and value.startswith("http"):
        links.append(value)
    value = profile.get("links")
    if isinstance(value, (list, tuple)):
        links.extend(str(link) for link in value if str(link).startswith("http"))
    return links


def bio_contacts(profile: dict[str, Any]) -> dict[str, Any]:
    data = extract_contacts(bio_text(profile), "bio")
    data["links_checked"] = []
    return data


async def gather_contacts(
    engine: Engine,
    profiles: Iterable[dict[str, Any] | None],
    *,
    follow_links: bool = True,
    max_links: int = 3,
) -> dict[str, Any]:
    emails: list[str] = []
    phones: list[str] = []
    seen_links: list[str] = []
    checked: list[str] = []

    for profile in profiles:
        if not profile:
            continue
        found = extract_contacts(bio_text(profile), "bio")
        _merge(emails, found["emails"])
        _merge(phones, found["phones"])
        for link in profile_links(profile):
            if link not in seen_links:
                seen_links.append(link)

    if follow_links:
        for link in seen_links:
            if len(checked) >= max_links:
                break
            host = urlparse(link).netloc.lower().removeprefix("www.")
            if not host or host in SKIP_HOSTS:
                continue
            resp = await engine.get(link)
            if resp is None or resp.status != 200:
                continue
            checked.append(link)
            found = extract_contacts(resp.text, link, strict_phones=True)
            _merge(emails, found["emails"])
            _merge(phones, found["phones"])
            for match in MAILTO_RE.finditer(resp.text):
                email = _clean_email(match.group(1))
                if email:
                    _merge(emails, [email])
            for match in TEL_RE.finditer(resp.text):
                raw = match.group(1).strip()
                if _valid_phone(raw):
                    _merge(phones, [_phone_key(raw)])

    return {
        "emails": emails,
        "phones": phones,
        "links_seen": seen_links,
        "links_checked": checked,
    }
