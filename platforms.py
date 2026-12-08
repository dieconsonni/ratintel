from __future__ import annotations

import asyncio
from dataclasses import dataclass
from urllib.parse import quote

from core import Engine


@dataclass(frozen=True, slots=True)
class Platform:
    key: str
    name: str
    url: str
    absent_status: tuple[int, ...] = (404,)
    absent_markers: tuple[str, ...] = ()
    present_markers: tuple[str, ...] = ()
    headers: tuple[tuple[str, str], ...] = ()


PLATFORMS: tuple[Platform, ...] = (
    Platform(
        "instagram",
        "Instagram",
        "https://www.instagram.com/{u}/",
        absent_markers=(
            '"http_status_code":404',
            "page not found",
            "this page isn't available",
            "this page isn\u2019t available",
        ),
        present_markers=('"username":"',),
    ),
    Platform(
        "tiktok",
        "TikTok",
        "https://www.tiktok.com/embed/@{u}",
        absent_status=(400, 404),
        present_markers=('"code":200',),
    ),
    Platform("github", "GitHub", "https://github.com/{u}"),
    Platform("gitlab", "GitLab", "https://gitlab.com/{u}"),
    Platform("bitbucket", "Bitbucket", "https://bitbucket.org/{u}/"),
    Platform(
        "x",
        "X / Twitter",
        "https://x.com/{u}",
        absent_markers=("this account doesn't exist", "this account doesn\u2019t exist"),
        present_markers=("og:title",),
    ),
    Platform("reddit", "Reddit", "https://www.reddit.com/user/{u}/about.json"),
    Platform(
        "youtube",
        "YouTube",
        "https://www.youtube.com/@{u}",
        absent_markers=("this page isn't available", "this page isn\u2019t available"),
    ),
    Platform("pinterest", "Pinterest", "https://www.pinterest.com/{u}/", present_markers=('"username":"',)),
    Platform("snapchat", "Snapchat", "https://www.snapchat.com/add/{u}"),
    Platform(
        "telegram",
        "Telegram",
        "https://t.me/{u}",
        absent_markers=("telegram: contact @",),
    ),
    Platform("twitch", "Twitch", "https://www.twitch.tv/{u}"),
    Platform(
        "steam",
        "Steam",
        "https://steamcommunity.com/id/{u}",
        absent_markers=("the specified profile could not be found",),
    ),
    Platform("soundcloud", "SoundCloud", "https://soundcloud.com/{u}"),
    Platform("medium", "Medium", "https://medium.com/@{u}", present_markers=('"username":"',)),
    Platform("tumblr", "Tumblr", "https://{u}.tumblr.com/"),
    Platform("threads", "Threads", "https://www.threads.net/@{u}", present_markers=('"username":"',)),
    Platform(
        "bluesky",
        "Bluesky",
        "https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle={u}.bsky.social",
        absent_status=(400, 404),
        present_markers=('"did":"did:',),
    ),
    Platform("mastodon", "Mastodon", "https://mastodon.social/@{u}"),
    Platform(
        "hackernews",
        "Hacker News",
        "https://news.ycombinator.com/user?id={u}",
        absent_markers=("no such user.",),
    ),
    Platform("keybase", "Keybase", "https://keybase.io/{u}"),
    Platform("linktree", "Linktree", "https://linktr.ee/{u}"),
    Platform("patreon", "Patreon", "https://www.patreon.com/{u}"),
    Platform("flickr", "Flickr", "https://www.flickr.com/people/{u}/"),
    Platform("vimeo", "Vimeo", "https://vimeo.com/{u}"),
    Platform("deviantart", "DeviantArt", "https://www.deviantart.com/{u}"),
    Platform("behance", "Behance", "https://www.behance.net/{u}"),
    Platform("dribbble", "Dribbble", "https://dribbble.com/{u}"),
    Platform("kaggle", "Kaggle", "https://www.kaggle.com/{u}"),
    Platform("dockerhub", "Docker Hub", "https://hub.docker.com/v2/users/{u}/"),
    Platform("npm", "npm", "https://registry.npmjs.org/-/user/org.couchdb.user:{u}"),
    Platform("pypi", "PyPI", "https://pypi.org/user/{u}/"),
    Platform("chess", "Chess.com", "https://api.chess.com/pub/player/{u}"),
    Platform("lastfm", "Last.fm", "https://www.last.fm/user/{u}"),
)

BY_KEY: dict[str, Platform] = {p.key: p for p in PLATFORMS}


BLOCK_MARKERS = (
    "zyxel security cloud",
    "client challenge",
    "just a moment...",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "access denied",
)


@dataclass(slots=True)
class CheckResult:
    key: str
    name: str
    username: str
    found: bool | None
    url: str
    http: int | None = None
    note: str = ""


async def check_one(engine: Engine, platform: Platform, username: str) -> CheckResult:
    target = quote(username, safe="")
    url = platform.url.format(u=target)
    resp = await engine.get(url, headers=dict(platform.headers))
    if resp is None:
        return CheckResult(platform.key, platform.name, username, None, url, note="network error")
    body = resp.text.lower()
    for marker in BLOCK_MARKERS:
        if marker in body:
            return CheckResult(
                platform.key, platform.name, username, None, url, resp.status, "blocked / challenge page"
            )
    if resp.status in platform.absent_status:
        return CheckResult(platform.key, platform.name, username, False, url, resp.status)
    if resp.status != 200:
        return CheckResult(
            platform.key, platform.name, username, None, url, resp.status, f"http {resp.status}"
        )
    for marker in platform.absent_markers:
        if marker.lower() in body:
            return CheckResult(platform.key, platform.name, username, False, url, resp.status)
    if platform.present_markers:
        for marker in platform.present_markers:
            if marker.lower() in body:
                return CheckResult(platform.key, platform.name, username, True, url, resp.status)
        return CheckResult(
            platform.key, platform.name, username, None, url, resp.status, "unverifiable response"
        )
    return CheckResult(platform.key, platform.name, username, True, url, resp.status)


async def check_all(
    engine: Engine, platforms: tuple[Platform, ...], username: str
) -> list[CheckResult]:
    results = await asyncio.gather(*(check_one(engine, p, username) for p in platforms))
    return sorted(results, key=lambda r: (r.found is not True, r.key))
