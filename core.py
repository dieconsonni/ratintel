from __future__ import annotations

import asyncio
import json
import random
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import aiohttp

USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
)

BASE_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})


@dataclass(slots=True)
class Response:
    url: str
    status: int
    text: str
    headers: dict[str, str]
    elapsed: float

    def json(self) -> Any:
        return json.loads(self.text)


class Engine:
    def __init__(
        self,
        *,
        concurrency: int = 8,
        timeout: float = 15.0,
        proxy: str | None = None,
        retries: int = 2,
        jitter: tuple[float, float] = (0.15, 0.45),
    ) -> None:
        self._concurrency = max(1, concurrency)
        self._timeout = timeout
        self._proxy = proxy
        self._retries = max(0, retries)
        self._jitter = jitter
        self._sem: asyncio.Semaphore | None = None
        self._host_lock: asyncio.Lock | None = None
        self._host_next: dict[str, float] = {}
        self._session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> "Engine":
        self._sem = asyncio.Semaphore(self._concurrency)
        self._host_lock = asyncio.Lock()
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self._timeout),
            cookie_jar=aiohttp.CookieJar(unsafe=True),
            connector=aiohttp.TCPConnector(limit=self._concurrency * 2, ssl=False),
        )
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._session is not None:
            await self._session.close()

    async def _throttle(self, host: str) -> None:
        if self._host_lock is None:
            return
        while True:
            async with self._host_lock:
                now = time.monotonic()
                next_at = self._host_next.get(host, 0.0)
                if now >= next_at:
                    self._host_next[host] = now + random.uniform(*self._jitter)
                    return
                delay = next_at - now
            await asyncio.sleep(delay)

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = True,
    ) -> Response | None:
        if self._session is None or self._sem is None:
            raise RuntimeError("engine not started")
        host = urlparse(url).netloc
        delay = 0.0
        result: Response | None = None
        for attempt in range(self._retries + 1):
            if delay:
                await asyncio.sleep(delay)
            async with self._sem:
                await self._throttle(host)
                merged = dict(BASE_HEADERS)
                merged["User-Agent"] = random.choice(USER_AGENTS)
                if headers:
                    merged.update(headers)
                started = time.monotonic()
                try:
                    async with self._session.get(
                        url,
                        headers=merged,
                        allow_redirects=allow_redirects,
                        proxy=self._proxy,
                    ) as resp:
                        body = await resp.text(errors="replace")
                        result = Response(
                            url=str(resp.url),
                            status=resp.status,
                            text=body,
                            headers={k.lower(): v for k, v in resp.headers.items()},
                            elapsed=time.monotonic() - started,
                        )
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
                    result = None
            if result is not None and result.status not in RETRY_STATUSES:
                return result
            if attempt < self._retries:
                delay = 0.8 * (2**attempt) + random.random() * 0.5
                if result is not None and result.status == 429:
                    delay += 2.0
        return result
