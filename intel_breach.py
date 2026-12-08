from __future__ import annotations

from typing import Any
from urllib.parse import quote

from core import Engine

XPOSED_EMAIL = "https://api.xposedornot.com/v1/check-email/{email}"
XPOSED_BREACHES = "https://api.xposedornot.com/v1/breaches"
HUDSON_EMAIL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={email}"
HIBP_BREACHES = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_ACCOUNT = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"


def _unique(values: list[str]) -> list[str]:
    seen: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.append(value)
    return seen


def _xposed_names(payload: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for group in payload.get("breaches") or []:
        if isinstance(group, list):
            names.extend(str(item) for item in group)
        elif isinstance(group, str):
            names.append(group)
        elif isinstance(group, dict):
            names.append(str(group.get("breach") or group.get("name") or ""))
    return _unique([n for n in names if n])


def _hudson_summary(payload: dict[str, Any]) -> dict[str, Any]:
    stealers = payload.get("stealers") or []
    machines = []
    for entry in stealers[:10]:
        if not isinstance(entry, dict):
            continue
        machines.append(
            {
                "date": entry.get("date_compromised"),
                "computer": entry.get("computer_name"),
                "os": entry.get("operating_system"),
                "malware": entry.get("malware_path"),
                "ip": entry.get("ip"),
                "user_services": entry.get("total_user_services"),
                "corporate_services": entry.get("total_corporate_services"),
            }
        )
    return {
        "machines": machines,
        "machine_count": len(stealers),
        "user_services": payload.get("total_user_services"),
        "corporate_services": payload.get("total_corporate_services"),
        "message": payload.get("message"),
    }


def _hibp_summary(payload: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for entry in payload:
        rows.append(
            {
                "name": entry.get("Name"),
                "title": entry.get("Title"),
                "date": entry.get("BreachDate"),
                "accounts": entry.get("PwnCount"),
                "data_classes": entry.get("DataClasses"),
                "verified": entry.get("IsVerified"),
                "sensitive": entry.get("IsSensitive"),
                "domain": entry.get("Domain"),
            }
        )
    return rows


async def check_email(
    engine: Engine, email: str, *, hibp_key: str | None = None
) -> dict[str, Any]:
    target = quote(email, safe="")
    report: dict[str, Any] = {"email": email, "sources": {}}

    xposed = await engine.get(
        XPOSED_EMAIL.format(email=target), headers={"Accept": "application/json"}
    )
    if xposed is not None and xposed.status == 200:
        try:
            names = _xposed_names(xposed.json())
            if names:
                report["sources"]["xposedornot"] = {"count": len(names), "breaches": names}
        except (ValueError, AttributeError, TypeError):
            pass

    hudson = await engine.get(
        HUDSON_EMAIL.format(email=target), headers={"Accept": "application/json"}
    )
    if hudson is not None and hudson.status == 200:
        try:
            summary = _hudson_summary(hudson.json())
            if summary["machine_count"]:
                report["sources"]["hudsonrock"] = summary
        except (ValueError, AttributeError, TypeError):
            pass

    if hibp_key:
        headers = {"hibp-api-key": hibp_key, "Accept": "application/json", "User-Agent": "ratintel"}
        hibp = await engine.get(HIBP_ACCOUNT.format(email=target), headers=headers)
        if hibp is not None and hibp.status == 200:
            try:
                rows = _hibp_summary(hibp.json())
                report["sources"]["hibp"] = {"count": len(rows), "breaches": rows}
            except (ValueError, AttributeError, TypeError):
                pass
        elif hibp is not None and hibp.status == 404:
            report["sources"]["hibp"] = {"count": 0, "breaches": []}
        elif hibp is not None and hibp.status == 401:
            report["sources"]["hibp"] = {"error": "invalid API key"}

    return report


async def fetch_catalog(engine: Engine, hibp_key: str | None = None) -> list[dict[str, Any]]:
    headers = {"Accept": "application/json", "User-Agent": "ratintel"}
    if hibp_key:
        headers["hibp-api-key"] = hibp_key
    resp = await engine.get(HIBP_BREACHES, headers=headers)
    if resp is None or resp.status != 200:
        return []
    try:
        return _hibp_summary(resp.json())
    except (ValueError, AttributeError, TypeError):
        return []


async def fetch_xposed_catalog(engine: Engine) -> list[dict[str, Any]]:
    resp = await engine.get(XPOSED_BREACHES, headers={"Accept": "application/json"})
    if resp is None or resp.status != 200:
        return []
    try:
        payload = resp.json()
    except (ValueError, AttributeError):
        return []
    rows = []
    for entry in payload.get("exposedBreaches") or []:
        if not isinstance(entry, dict):
            continue
        rows.append(
            {
                "name": entry.get("breachID"),
                "date": (entry.get("breachedDate") or "")[:10] or None,
                "domain": entry.get("domain"),
                "industry": entry.get("industry"),
                "password_risk": entry.get("passwordRisk"),
                "records": entry.get("xposedRecords"),
                "verified": entry.get("verified"),
            }
        )
    return rows
