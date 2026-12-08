from __future__ import annotations

import html
import json
import re
from typing import Any
from urllib.parse import quote

from core import Engine

APP_ID = "936619743392459"

_API_HEADERS = {
    "X-IG-App-ID": APP_ID,
    "X-Requested-With": "XMLHttpRequest",
    "Accept": "*/*",
    "Origin": "https://www.instagram.com",
}


def _count(token: str) -> int | None:
    raw = token.replace(",", "").replace(".", "").strip().upper()
    scale = 1
    if raw.endswith("K"):
        scale, raw = 1_000, raw[:-1]
    elif raw.endswith("M"):
        scale, raw = 1_000_000, raw[:-1]
    elif raw.endswith("B"):
        scale, raw = 1_000_000_000, raw[:-1]
    try:
        return int(float(raw) * scale)
    except ValueError:
        return None


def _normalize_api(user: dict[str, Any]) -> dict[str, Any]:
    links = []
    for link in user.get("bio_links") or []:
        if isinstance(link, dict) and link.get("url"):
            links.append(link["url"])
    external = user.get("external_url")
    if external and external not in links:
        links.append(external)
    return {
        "platform": "instagram",
        "username": user.get("username"),
        "user_id": user.get("id"),
        "full_name": user.get("full_name") or None,
        "biography": user.get("biography") or None,
        "followers": (user.get("edge_followed_by") or {}).get("count"),
        "following": (user.get("edge_follow") or {}).get("count"),
        "posts": (user.get("edge_owner_to_timeline_media") or {}).get("count"),
        "verified": user.get("is_verified"),
        "private": user.get("is_private"),
        "business": user.get("is_business_account"),
        "category": user.get("category_name") or user.get("business_category_name") or None,
        "profile_pic": user.get("profile_pic_url_hd") or user.get("profile_pic_url"),
        "links": links,
        "source": "api",
    }


def _from_html(body: str, username: str) -> dict[str, Any] | None:
    if "page not found" in body.lower() or '"http_status_code":404' in body:
        return None
    data: dict[str, Any] = {"platform": "instagram", "username": username, "source": "html"}

    desc = re.search(r'<meta property="og:description" content="([^"]*)"', body)
    if desc:
        text = html.unescape(desc.group(1))
        if m := re.search(r"([\d.,]+[KMB]?)\s+Followers?", text, re.I):
            data["followers"] = _count(m.group(1))
        if m := re.search(r"([\d.,]+[KMB]?)\s+Following", text, re.I):
            data["following"] = _count(m.group(1))
        if m := re.search(r"([\d.,]+[KMB]?)\s+Posts?", text, re.I):
            data["posts"] = _count(m.group(1))

    title = re.search(r'<meta property="og:title" content="([^"]*)"', body)
    if title:
        raw = html.unescape(title.group(1))
        if m := re.match(r"(.+?)\s*\(@[^)]+\)", raw):
            data["full_name"] = m.group(1).strip()

    if img := re.search(r'<meta property="og:image" content="([^"]*)"', body):
        data["profile_pic"] = html.unescape(img.group(1))

    if bio := re.search(r'"biography":"((?:[^"\\]|\\.)*)"', body):
        try:
            data["biography"] = json.loads(f'"{bio.group(1)}"') or None
        except json.JSONDecodeError:
            pass

    if uid := re.search(r'"user_id":"(\d+)"', body) or re.search(r'"id":"(\d+)"', body):
        data["user_id"] = uid.group(1)

    if not any(k in data for k in ("followers", "full_name", "user_id", "biography")):
        return None
    return data


async def fetch_instagram(engine: Engine, username: str) -> dict[str, Any] | None:
    target = quote(username, safe="")
    headers = dict(_API_HEADERS)
    headers["Referer"] = f"https://www.instagram.com/{target}/"
    api_url = f"https://i.instagram.com/api/v1/users/web_profile_info/?username={target}"
    resp = await engine.get(api_url, headers=headers)
    if resp is not None and resp.status == 200:
        try:
            user = resp.json().get("data", {}).get("user")
            if user:
                return _normalize_api(user)
        except (json.JSONDecodeError, AttributeError, TypeError):
            pass

    page = await engine.get(f"https://www.instagram.com/{target}/")
    if page is not None and page.status == 200:
        return _from_html(page.text, username)
    return None
