from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

from core import Engine

_REHYDRATION = re.compile(
    r'<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">(.*?)</script>',
    re.S,
)
_FRONTITY = re.compile(
    r'<script id="__FRONTITY_CONNECT_STATE__" type="application/json">(.*?)</script>',
    re.S,
)


def _normalize(user: dict[str, Any], stats: dict[str, Any], source: str) -> dict[str, Any]:
    link = user.get("bioLink")
    return {
        "platform": "tiktok",
        "username": user.get("uniqueId"),
        "user_id": user.get("id"),
        "nickname": user.get("nickname") or None,
        "biography": user.get("signature") or None,
        "verified": user.get("verified"),
        "private": user.get("privateAccount"),
        "region": user.get("region") or None,
        "followers": stats.get("followerCount", stats.get("follower")),
        "following": stats.get("followingCount", stats.get("following")),
        "likes": stats.get("heartCount", stats.get("heart")),
        "videos": stats.get("videoCount"),
        "profile_pic": user.get("avatarLarger") or user.get("avatarMedium") or user.get("avatarThumb"),
        "bio_link": link.get("link") if isinstance(link, dict) else None,
        "source": source,
    }


def _from_rehydration(body: str) -> dict[str, Any] | None:
    match = _REHYDRATION.search(body)
    if not match:
        return None
    try:
        payload = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None
    detail = payload.get("__DEFAULT_SCOPE__", {}).get("webapp.user-detail", {})
    info = detail.get("userInfo") or {}
    user = info.get("user")
    if not user:
        return None
    return _normalize(user, info.get("stats") or {}, "web")


def _from_frontity(body: str, username: str) -> dict[str, Any] | None:
    match = _FRONTITY.search(body)
    if not match:
        return None
    try:
        payload = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None
    routes = payload.get("source", {}).get("data", {})
    info = routes.get(f"/embed/@{username}") or {}
    user = info.get("userInfo")
    if not user or user.get("code") not in (0, 200):
        return None
    return _normalize(user, user, "embed")


def _from_api(payload: dict[str, Any]) -> dict[str, Any] | None:
    info = payload.get("userInfo") or {}
    user = info.get("user")
    if not user:
        return None
    return _normalize(user, info.get("stats") or {}, "api")


async def fetch_tiktok(engine: Engine, username: str) -> dict[str, Any] | None:
    target = quote(username, safe="")
    page = await engine.get(
        f"https://www.tiktok.com/@{target}",
        headers={"Referer": "https://www.tiktok.com/", "Accept-Language": "en-US,en;q=0.9"},
    )
    if page is not None and page.status == 200:
        data = _from_rehydration(page.text)
        if data:
            return data

    embed = await engine.get(
        f"https://www.tiktok.com/embed/@{target}",
        headers={"Referer": "https://www.tiktok.com/", "Accept-Language": "en-US,en;q=0.9"},
    )
    if embed is not None and embed.status == 200:
        data = _from_frontity(embed.text, username)
        if data:
            return data

    api = await engine.get(
        f"https://www.tiktok.com/api/user/detail/?uniqueId={target}&aid=1988",
        headers={
            "Referer": f"https://www.tiktok.com/@{target}",
            "Accept": "application/json, text/plain, */*",
        },
    )
    if api is not None and api.status == 200 and api.text.strip():
        try:
            data = _from_api(api.json())
            if data:
                return data
        except (json.JSONDecodeError, AttributeError, TypeError):
            pass
    return None
