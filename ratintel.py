#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import csv
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from breach_store import DEFAULT_DB, BreachStore
from core import Engine
from intel_breach import check_email, fetch_catalog, fetch_xposed_catalog
from intel_contact import bio_contacts, gather_contacts
from intel_instagram import fetch_instagram
from intel_tiktok import fetch_tiktok
from platforms import BY_KEY, PLATFORMS, check_all
from report import (
    BOLD,
    CYAN,
    DIM,
    Palette,
    dump_json,
    print_breach,
    print_catalog,
    print_contacts,
    print_local_records,
    print_local_stats,
    print_profile,
    print_scan,
    print_summary,
)


def _select(only: str | None, exclude: str) -> tuple:
    if only:
        keys = [k.strip().lower() for k in only.split(",") if k.strip()]
        unknown = [k for k in keys if k not in BY_KEY]
        if unknown:
            raise SystemExit(f"unknown platform(s): {', '.join(unknown)}")
        chosen = [BY_KEY[k] for k in keys]
    else:
        chosen = list(PLATFORMS)
    blocked = {k.strip().lower() for k in exclude.split(",") if k.strip()}
    return tuple(p for p in chosen if p.key not in blocked)


def _local_lookup(emails: list[str], db: str | None = None) -> dict[str, list[dict]]:
    if not emails:
        return {}
    try:
        with BreachStore(db or None, create=False) as store:
            found = {}
            for email in dict.fromkeys(emails):
                rows = store.search(email=email, limit=50)
                if rows:
                    found[email] = rows
            return found
    except FileNotFoundError:
        return {}


def _common(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--json", metavar="PATH", help="write the report to a JSON file")
    sp.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    sp.add_argument("--timeout", type=float, default=15.0, metavar="SEC")
    sp.add_argument("--proxy", metavar="URL", help="http(s) proxy, e.g. http://127.0.0.1:8080")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ratintel",
        description="OSINT recon: username footprint, Instagram and TikTok public intel.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("username", help="check a username across 30+ platforms")
    scan.add_argument("username")
    scan.add_argument("--only", metavar="KEYS", help="comma separated platform keys")
    scan.add_argument("--exclude", default="", metavar="KEYS")
    scan.add_argument("--concurrency", type=int, default=8)
    _common(scan)

    ig = sub.add_parser("ig", help="Instagram public profile intel")
    ig.add_argument("username")
    _common(ig)

    tt = sub.add_parser("tiktok", help="TikTok public profile intel")
    tt.add_argument("username")
    _common(tt)

    ct = sub.add_parser("contacts", help="public emails and phones from bio and linked pages")
    ct.add_argument("username")
    ct.add_argument("--no-follow", action="store_true", help="do not fetch linked pages")
    ct.add_argument("--max-links", type=int, default=3, metavar="N")
    _common(ct)

    br = sub.add_parser("breach", help="check an email against the local index and public breach APIs")
    br.add_argument("email")
    br.add_argument("--hibp-key", metavar="KEY", help="HIBP API key (or env HIBP_API_KEY)")
    br.add_argument("--db", metavar="PATH", help=f"local breach index (default {DEFAULT_DB})")
    br.add_argument("--no-local", action="store_true", help="skip the local index")
    _common(br)

    local = sub.add_parser("local", help="offline breach index: ingest dumps, search emails and credentials")
    lsub = local.add_subparsers(dest="local_command", required=True)

    ing = lsub.add_parser("ingest", help="index a file or directory of dumps")
    ing.add_argument("path")
    ing.add_argument("--source", metavar="NAME", help="label for the dataset (defaults to the top folder)")
    ing.add_argument("--db", metavar="PATH")
    ing.add_argument("--max-gb", type=float, default=18.0, help="stop if the index grows past this size")
    ing.add_argument("--reset", action="store_true", help="wipe the index before ingesting")
    _common(ing)

    find = lsub.add_parser("search", help="search emails, passwords, phones and hashes")
    find.add_argument("query", nargs="?", help="email, @domain, username, password or phone")
    find.add_argument("--email", metavar="ADDR")
    find.add_argument("--domain", metavar="DOMAIN")
    find.add_argument("--password", metavar="PASS")
    find.add_argument("--username", metavar="USER")
    find.add_argument("--name", metavar="NAME", help="person name from identity dumps")
    find.add_argument("--phone", metavar="NUMBER")
    find.add_argument("--hash", metavar="HEX", help="md5/sha1/sha256 hash or sha1 of a password")
    find.add_argument("--source", metavar="NAME")
    find.add_argument("--partial", action="store_true", help="substring match instead of exact")
    find.add_argument("--limit", type=int, default=100, help="max rows returned (0 = no limit, capped at 100000)")
    find.add_argument("--csv", metavar="PATH", help="write matching records to a CSV file")
    find.add_argument("--db", metavar="PATH")
    _common(find)

    piv = lsub.add_parser("pivot", help="every account sharing one password")
    piv.add_argument("password")
    piv.add_argument("--limit", type=int, default=200)
    piv.add_argument("--db", metavar="PATH")
    _common(piv)

    chk = lsub.add_parser("check", help="check a file of emails or phones against the index")
    chk.add_argument("path")
    chk.add_argument("--limit", type=int, default=10)
    chk.add_argument("--db", metavar="PATH")
    _common(chk)

    stt = lsub.add_parser("stats", help="index size, sources, top passwords and domains")
    stt.add_argument("--db", metavar="PATH")
    _common(stt)

    src = lsub.add_parser("sources", help="datasets already indexed")
    src.add_argument("--db", metavar="PATH")
    _common(src)

    opt = lsub.add_parser("optimize", help="analyze and vacuum the index")
    opt.add_argument("--db", metavar="PATH")
    _common(opt)

    cat = sub.add_parser("breaches", help="list the public breach catalogs")
    cat.add_argument("--grep", metavar="TERM", help="filter by name/domain")
    cat.add_argument("--limit", type=int, default=25)
    cat.add_argument("--source", choices=("hibp", "xposed"), default="hibp")
    cat.add_argument("--hibp-key", metavar="KEY")
    _common(cat)

    full = sub.add_parser("scan", help="username footprint + Instagram + TikTok intel")
    full.add_argument("username")
    full.add_argument("--only", metavar="KEYS")
    full.add_argument("--exclude", default="", metavar="KEYS")
    full.add_argument("--concurrency", type=int, default=8)
    _common(full)

    return parser


async def _run(args: argparse.Namespace) -> int:
    palette = Palette(enabled=not args.no_color)
    engine_kwargs = {"timeout": args.timeout, "proxy": args.proxy}
    report: dict = {
        "target": getattr(args, "username", None) or getattr(args, "email", None),
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "command": args.command,
    }
    async with Engine(**engine_kwargs) as engine:
        if args.command == "username":
            platforms = _select(args.only, args.exclude)
            results = await check_all(engine, platforms, args.username)
            print_scan(results, palette)
            print_summary(results, palette)
            report["username_scan"] = results

        elif args.command == "ig":
            data = await fetch_instagram(engine, args.username)
            if data:
                print_profile(data, palette)
                contacts = bio_contacts(data)
                print_contacts(contacts, palette)
                report["instagram"] = data
                if contacts["emails"] or contacts["phones"]:
                    report["instagram_contacts"] = contacts
            else:
                print(f"no public Instagram data for @{args.username}")

        elif args.command == "tiktok":
            data = await fetch_tiktok(engine, args.username)
            if data:
                print_profile(data, palette)
                contacts = bio_contacts(data)
                print_contacts(contacts, palette)
                report["tiktok"] = data
                if contacts["emails"] or contacts["phones"]:
                    report["tiktok_contacts"] = contacts
            else:
                print(f"no public TikTok data for @{args.username}")

        elif args.command == "contacts":
            profiles = []
            ig_data = await fetch_instagram(engine, args.username)
            if ig_data:
                profiles.append(ig_data)
                report["instagram"] = ig_data
            tt_data = await fetch_tiktok(engine, args.username)
            if tt_data:
                profiles.append(tt_data)
                report["tiktok"] = tt_data
            if not profiles:
                print(f"no public profile for @{args.username}")
            else:
                contacts = await gather_contacts(
                    engine,
                    profiles,
                    follow_links=not args.no_follow,
                    max_links=args.max_links,
                )
                print_contacts(contacts, palette)
                report["contacts"] = contacts
                local = _local_lookup(contacts.get("emails") or [])
                if local:
                    for email, rows in local.items():
                        print_local_records(rows, palette, f"local index \u2014 {email}")
                    report["contacts_local"] = local

        elif args.command == "local":
            db_path = args.db or str(DEFAULT_DB)
            if args.local_command == "ingest":
                if not Path(args.path).expanduser().exists():
                    print(f"path not found: {args.path}", file=sys.stderr)
                    return 2
                if args.reset:
                    for suffix in ("", "-wal", "-shm"):
                        candidate = Path(str(db_path) + suffix)
                        if candidate.exists():
                            candidate.unlink()
                store = BreachStore(db_path)
                last = [0, time.monotonic()]

                def progress(stats, message: str) -> None:
                    now = time.monotonic()
                    if stats.inserted - last[0] >= 20000 or now - last[1] > 10 or message.startswith("error"):
                        last[0], last[1] = stats.inserted, now
                        print(
                            f"  {stats.inserted:>10,} new  {stats.parsed:>10,} parsed  {message[:70]}",
                            flush=True,
                        )

                try:
                    stats = store.ingest(
                        args.path,
                        source=args.source,
                        max_db_bytes=int(args.max_gb * 1024**3),
                        progress=progress,
                    )
                except RuntimeError as exc:
                    print(f"ingest stopped: {exc}", file=sys.stderr)
                    return 1
                finally:
                    store.close()
                print(
                    f"indexed {stats.files} file(s)  {stats.parsed:,} records  "
                    f"{stats.inserted:,} new ({stats.identities:,} identities)  "
                    f"{stats.errors} error(s)  {stats.elapsed():.1f}s"
                )
                if stats.identities:
                    print("run `local optimize` once the load is done to build the identity indexes")
                report["local_ingest"] = {
                    "path": args.path,
                    "files": stats.files,
                    "parsed": stats.parsed,
                    "inserted": stats.inserted,
                    "identities": stats.identities,
                    "errors": stats.errors,
                    "seconds": round(stats.elapsed(), 1),
                    "sources": stats.sources,
                }

            elif args.local_command == "search":
                with BreachStore(db_path, create=False) as store:
                    rows = store.search(
                        args.query,
                        email=args.email,
                        domain=args.domain,
                        password=args.password,
                        username=args.username,
                        name=args.name,
                        phone=args.phone,
                        pwhash=args.hash,
                        source=args.source,
                        partial=args.partial,
                        limit=args.limit,
                    )
                label = (
                    args.query or args.email or args.domain or args.username
                    or args.name or args.password or args.phone or args.hash or "all"
                )
                print_local_records(rows, palette, f"local records \u2014 {label}")
                if len(rows) >= args.limit > 0:
                    print(
                        f"  {palette.paint(f'limited to {args.limit} rows', DIM)}"
                        f" {palette.paint('\u2014 raise with --limit N or --limit 0 for all', DIM)}"
                    )
                    print()
                if args.csv:
                    fields = [
                        "email", "username", "name", "password", "pw_sha1", "pwhash",
                        "hash_type", "phone", "source", "context",
                    ]
                    with open(args.csv, "w", newline="", encoding="utf-8") as handle:
                        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
                        writer.writeheader()
                        writer.writerows(rows)
                    print(f"csv written to {args.csv}")
                report["local_search"] = rows

            elif args.local_command == "pivot":
                with BreachStore(db_path, create=False) as store:
                    rows = store.pivot(args.password, limit=args.limit)
                print_local_records(rows, palette, f"password pivot \u2014 {args.password}")
                report["local_pivot"] = {"password": args.password, "accounts": rows}

            elif args.local_command == "check":
                source_file = Path(args.path).expanduser()
                if not source_file.exists():
                    print(f"file not found: {args.path}", file=sys.stderr)
                    return 2
                targets = [
                    line.strip()
                    for line in source_file.read_text("utf-8", "replace").splitlines()
                    if line.strip() and not line.lstrip().startswith("#")
                ]
                hits: dict[str, list[dict]] = {}
                with BreachStore(db_path, create=False) as store:
                    for target in targets:
                        if "@" in target:
                            rows = store.search(email=target, limit=args.limit)
                        else:
                            rows = store.search(phone=target, limit=args.limit)
                        if rows:
                            hits[target] = rows
                for target, rows in hits.items():
                    print_local_records(rows, palette, f"hit \u2014 {target}")
                print(
                    f"{palette.paint(str(len(hits)), BOLD)} of {len(targets)} target(s) "
                    f"found in the local index"
                )
                print()
                report["local_check"] = {
                    "targets": len(targets),
                    "hits": hits,
                    "misses": [t for t in targets if t not in hits],
                }

            elif args.local_command == "stats":
                with BreachStore(db_path, create=False) as store:
                    stats = store.stats()
                print_local_stats(stats, palette)
                report["local_stats"] = stats

            elif args.local_command == "sources":
                with BreachStore(db_path, create=False) as store:
                    rows = store.sources()
                print(palette.paint("indexed sources", BOLD, CYAN))
                for row in rows:
                    print(
                        f"  {str(row.get('source'))[:38]:38s} "
                        f"{row.get('records', 0):>11,} creds  "
                        f"{row.get('identities', 0):>11,} identities  "
                        f"{row.get('emails', 0):>10,} emails  {row.get('ingested') or ''}"
                    )
                print()
                report["local_sources"] = rows

            elif args.local_command == "optimize":
                def _fts_progress(done: int, total: int, added: int) -> None:
                    print(
                        f"  fts {done:>12,} / {total:,}  ({added:,} names indexed)",
                        flush=True,
                    )

                with BreachStore(db_path, create=False) as store:
                    added = store.optimize(_fts_progress)
                if added:
                    print(f"fts indexed {added:,} names")
                print(f"optimized {db_path}")
                report["local_optimize"] = {"db": db_path, "fts_rows": added}

        elif args.command == "breach":
            key = args.hibp_key or os.environ.get("HIBP_API_KEY")
            local_rows: list[dict] = []
            if not args.no_local:
                try:
                    with BreachStore(args.db or None, create=False) as store:
                        local_rows = store.search(email=args.email, limit=100)
                except FileNotFoundError:
                    pass
            if local_rows:
                print_local_records(local_rows, palette, f"local index \u2014 {args.email}")
                report["local_breach"] = local_rows
            data = await check_email(engine, args.email, hibp_key=key)
            print_breach(data, palette)
            report["breach"] = data

        elif args.command == "breaches":
            key = args.hibp_key or os.environ.get("HIBP_API_KEY")
            if args.source == "hibp":
                rows = await fetch_catalog(engine, key)
                rows.sort(key=lambda r: str(r.get("date") or ""), reverse=True)
            else:
                rows = await fetch_xposed_catalog(engine)
                rows.sort(key=lambda r: str(r.get("date") or ""), reverse=True)
            if args.grep:
                needle = args.grep.lower()
                rows = [
                    row
                    for row in rows
                    if needle in str(row.get("name", "")).lower()
                    or needle in str(row.get("domain", "")).lower()
                    or needle in str(row.get("title", "")).lower()
                ]
            print_catalog(rows, palette, limit=args.limit)
            report["breaches"] = rows

        elif args.command == "scan":
            platforms = _select(args.only, args.exclude)
            print(f"target @{args.username}")
            results = await check_all(engine, platforms, args.username)
            print_scan(results, palette)
            print_summary(results, palette)
            report["username_scan"] = results
            print()
            profiles = []
            ig_data = await fetch_instagram(engine, args.username)
            if ig_data:
                profiles.append(ig_data)
                print_profile(ig_data, palette)
                report["instagram"] = ig_data
            else:
                print("no public Instagram data")
            tt_data = await fetch_tiktok(engine, args.username)
            if tt_data:
                profiles.append(tt_data)
                print_profile(tt_data, palette)
                report["tiktok"] = tt_data
            else:
                print("no public TikTok data")
            if profiles:
                contacts = await gather_contacts(engine, profiles, follow_links=True, max_links=3)
                print_contacts(contacts, palette)
                report["contacts"] = contacts
                local = _local_lookup(contacts.get("emails") or [])
                if local:
                    for email, rows in local.items():
                        print_local_records(rows, palette, f"local index \u2014 {email}")
                    report["contacts_local"] = local

    if args.json:
        dump_json(report, args.json)
        print(f"report written to {args.json}")
    return 0


def main() -> int:
    args = build_parser().parse_args()
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
