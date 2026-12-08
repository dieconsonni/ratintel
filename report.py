from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from typing import Any, Iterable

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"


class Palette:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def paint(self, text: str, *codes: str) -> str:
        if not self.enabled or not codes:
            return text
        return "".join(codes) + text + RESET


def _fmt_value(value: Any) -> str:
    if value is None or value == "" or value == []:
        return "\u2014"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) or "\u2014"
    return str(value)


def print_scan(results: Iterable[Any], palette: Palette) -> None:
    rows = []
    for r in results:
        if r.found is True:
            mark = palette.paint("\u2713", GREEN, BOLD)
        elif r.found is False:
            mark = palette.paint("\u2717", RED)
        else:
            mark = palette.paint("?", YELLOW)
        rows.append((mark, r.name, r.url, r.note))
    if not rows:
        print("no platforms selected")
        return
    name_w = max(len(r[1]) for r in rows)
    url_w = max(len(r[2]) for r in rows)
    header = f"  {'PLATFORM'.ljust(name_w)}  {'URL'.ljust(url_w)}  NOTE"
    print(palette.paint(header, DIM))
    for mark, name, url, note in rows:
        print(f"  {mark}  {name.ljust(name_w)}  {url.ljust(url_w)}  {note}")


def print_profile(data: dict[str, Any], palette: Palette) -> None:
    platform = data.get("platform", "profile")
    username = data.get("username") or "?"
    title = f"{platform} \u2014 @{username}"
    print(palette.paint(title, BOLD, CYAN))
    keys = [k for k in data if k not in ("platform", "username")]
    width = max((len(k) for k in keys), default=0)
    for key in keys:
        label = key.replace("_", " ")
        print(f"  {palette.paint(label.ljust(width), DIM)}  {_fmt_value(data[key])}")
    print()


def print_summary(results: Iterable[Any], palette: Palette) -> None:
    results = list(results)
    found = sum(1 for r in results if r.found is True)
    missing = sum(1 for r in results if r.found is False)
    unknown = len(results) - found - missing
    line = (
        f"{palette.paint(str(found), GREEN, BOLD)} found  "
        f"{palette.paint(str(missing), RED)} not found  "
        f"{palette.paint(str(unknown), YELLOW)} unknown  "
        f"{palette.paint(str(len(results)), DIM)} checked"
    )
    print()
    print(line)


def print_contacts(data: dict[str, Any], palette: Palette, title: str = "contacts") -> None:
    emails = data.get("emails") or []
    phones = data.get("phones") or []
    checked = data.get("links_checked") or []
    print(palette.paint(title, BOLD, CYAN))
    print(f"  {palette.paint('emails', DIM)}  {', '.join(emails) if emails else '\u2014'}")
    print(f"  {palette.paint('phones', DIM)}  {', '.join(phones) if phones else '\u2014'}")
    if checked:
        print(f"  {palette.paint('links', DIM)}   {', '.join(checked)}")
    print()


def print_breach(data: dict[str, Any], palette: Palette) -> None:
    print(palette.paint(f"breach check \u2014 {data.get('email')}", BOLD, CYAN))
    sources = data.get("sources") or {}
    if not sources:
        print(f"  {palette.paint('no public breach records found', DIM)}")
        print()
        return
    if "xposedornot" in sources:
        block = sources["xposedornot"]
        names = block.get("breaches") or []
        print(f"  {palette.paint('XposedOrNot', DIM)}  {block.get('count', len(names))} breaches")
        if names:
            print(f"    {', '.join(names[:25])}")
            if len(names) > 25:
                print(f"    {palette.paint(f'+{len(names) - 25} more', DIM)}")
    if "hudsonrock" in sources:
        block = sources["hudsonrock"]
        print(
            f"  {palette.paint('Hudson Rock', DIM)}  {block.get('machine_count', 0)} infected machines"
            f"  user services {block.get('user_services')}  corporate {block.get('corporate_services')}"
        )
        for machine in block.get("machines") or []:
            print(
                f"    {machine.get('date')}  {machine.get('os')}  "
                f"{palette.paint(str(machine.get('computer')), DIM)}  malware {machine.get('malware')}"
            )
    if "hibp" in sources:
        block = sources["hibp"]
        if block.get("error"):
            print(f"  {palette.paint('HIBP', DIM)}  {block['error']}")
        else:
            rows = block.get("breaches") or []
            print(f"  {palette.paint('HIBP', DIM)}  {block.get('count', len(rows))} breaches")
            for row in rows:
                print(
                    f"    {row.get('date')}  {row.get('title')}  "
                    f"{row.get('accounts'):,} accounts" if isinstance(row.get("accounts"), int)
                    else f"    {row.get('date')}  {row.get('title')}"
                )
    print()


def print_catalog(rows: list[dict[str, Any]], palette: Palette, limit: int = 25) -> None:
    if not rows:
        print("no catalog data")
        return
    print(palette.paint(f"breach catalog \u2014 {len(rows)} entries", BOLD, CYAN))
    for row in rows[:limit]:
        accounts = row.get("accounts")
        count = f"{accounts:,}" if isinstance(accounts, int) else "?"
        classes = row.get("data_classes") or []
        print(
            f"  {str(row.get('date')):10}  {str(row.get('name')):30}  {count:>12}  "
            f"{row.get('domain') or row.get('industry') or ''}"
        )
        if classes:
            print(f"              {palette.paint(', '.join(classes), DIM)}")
    if len(rows) > limit:
        print(palette.paint(f"  +{len(rows) - limit} more (use --limit)", DIM))
    print()


def _human_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


def print_local_records(rows: list[dict[str, Any]], palette: Palette, title: str) -> None:
    print(palette.paint(title, BOLD, CYAN))
    if not rows:
        print(f"  {palette.paint('no local records', DIM)}")
        print()
        return
    for row in rows:
        name = row.get("name") or ""
        email = row.get("email") or ""
        username = row.get("username") or ""
        secret = row.get("password") or row.get("pwhash") or ""
        phone = row.get("phone") or ""
        source = row.get("source") or ""
        primary = name or email or username or phone or "\u2014"
        line = f"  {palette.paint(str(primary), BOLD)}"
        if email and email != primary:
            line += f"  {email}"
        if username and username not in (primary, email):
            line += f"  {palette.paint(username, CYAN)}"
        if secret:
            line += f"  {palette.paint(':', DIM)}  {secret}"
        if phone and phone != primary:
            line += f"  {palette.paint('tel ' + phone, DIM)}"
        line += f"  {palette.paint('[' + source + ']', DIM)}"
        print(line)
        ctx = row.get("context")
        if ctx:
            print(f"      {palette.paint(str(ctx)[:160], DIM)}")
    print(palette.paint(f"  {len(rows)} record(s)", DIM))
    print()


def print_local_stats(stats: dict[str, Any], palette: Palette) -> None:
    print(palette.paint("local breach index", BOLD, CYAN))
    print(f"  {palette.paint('db', DIM)}         {stats.get('db')}  ({_human_bytes(int(stats.get('db_bytes') or 0))})")
    print(f"  {palette.paint('records', DIM)}    {stats.get('records', 0):,}")
    print(f"  {palette.paint('identities', DIM)} {stats.get('identities', 0):,}")
    print(f"  {palette.paint('emails', DIM)}     {stats.get('emails', 0):,}")
    print(f"  {palette.paint('credentials', DIM)} {stats.get('credentials', 0):,}")
    print(f"  {palette.paint('phones', DIM)}     {stats.get('phones', 0):,}")
    print(f"  {palette.paint('domains', DIM)}    {stats.get('domains', 0):,}")
    print(f"  {palette.paint('files', DIM)}      {stats.get('files', 0):,}")
    sources = stats.get("sources") or []
    if sources:
        print()
        print(palette.paint("  sources", DIM))
        for row in sources:
            print(
                f"    {str(row.get('source'))[:38]:38s} "
                f"{row.get('records', 0):>11,} creds "
                f"{row.get('identities', 0):>11,} identities"
            )
    top = stats.get("top_passwords") or []
    if top:
        print()
        print(palette.paint("  top passwords", DIM))
        for row in top[:10]:
            print(f"    {str(row.get('password'))[:40]:40s} {row.get('count', 0):>12,}")
    print()


def _plain(obj: Any) -> Any:
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    if isinstance(obj, dict):
        return {k: _plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_plain(v) for v in obj]
    return obj


def dump_json(obj: Any, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(_plain(obj), fh, indent=2, ensure_ascii=False)
        fh.write("\n")
