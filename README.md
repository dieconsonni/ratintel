# ratintel

OSINT recon from the terminal: username footprint across 34 platforms, public
Instagram/TikTok profile intel, and an offline SQLite index for breach dumps and
phone/name dumps. Linux/macOS, Python 3.10+, one runtime dependency.

No data is bundled. The repository ships code only; the index is built locally from
dumps you already have.

## Requirements

- Python 3.10+
- `pip` and a virtualenv
- Linux or macOS (tested on Kali)

## Install

```bash
git clone https://github.com/YOUR_USER/ratintel.git
cd ratintel
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
chmod +x ratintel.py ingest.sh
```

## Quick start

```bash
# username across every platform (34 checks)
./ratintel.py username nasa

# only the platforms you care about
./ratintel.py username nasa --only instagram,tiktok,github,x

# public profile intel
./ratintel.py ig nasa
./ratintel.py tiktok nasa
./ratintel.py contacts nasa          # public emails/phones from bio + linked pages

# email against the local index + public breach APIs
./ratintel.py breach user@example.com

# browse public breach catalogs
./ratintel.py breaches --grep linkedin

# full pass, JSON report
./ratintel.py scan nasa --json report.json
```

Global options: `--json PATH`, `--no-color`, `--timeout SEC`, `--proxy URL`.
`--only KEYS`, `--exclude KEYS` and `--concurrency N` apply to `username` and
`scan`.

## Local breach index

Everything stays on disk. The index is one SQLite file at
`~/.local/share/ratintel/breach.db`; override with `--db PATH` on any local
command or with `RATINTEL_DB`.

```bash
# index a folder or a single file (zip, 7z, rar, tar, gz, bz2, xz, sql, csv,
# tsv, json, jsonl, txt, mbox). The label is what `local sources` shows.
./ratintel.py local ingest ~/dumps/mydump.txt --source "My dataset"
./ingest.sh "My dataset" ~/dumps/mydump.txt ~/dumps/folder

# default cap: stop before the index passes 18 GiB
./ratintel.py local ingest ~/dumps --source "Big dump" --max-gb 40
```

Ingestion is append-only and never executes payloads: archives are streamed,
binaries are skipped by content sniff, partial downloads (`.part`, `.!qB`) are
ignored, files already indexed are skipped by size+mtime. `--reset` wipes the
index first.

Formats parsed: `email:password`, `user:pass`, `url:user:pass`, CSV/TSV with
English or Spanish headers (`correo`, `clave`, `contrasena`, `telefono`),
pretty-printed and JSONL JSON, `INSERT INTO` SQL dumps with column maps, mailbox
headers, and bare `"key":"value"` fragment lines. Plaintext passwords get a SHA-1
column for offline HIBP-style lookups; hashes are tagged (`md5`, `sha1`, `sha256`,
`bcrypt`, `phpass`, `argon2`) and searchable with or without a `{SHA}` prefix.
Drupal `users` tables (`name`, `pass`, `mail`) become username + phpass hash +
email.

Facebook phone exports are parsed natively:
`phone:fbid:first:last:gender:city:hometown:status:employer:...:email:birth`.
A synthetic sample lives in `samples/demo.txt`; try it with
`./ratintel.py local ingest samples/demo.txt --source Demo --db /tmp/demo.db`.
Identity rows go to an append-only `identities` table with no per-row index during
load, so multi-GB dumps land at disk speed.

### Build the indexes

```bash
./ratintel.py local optimize
```

The first run builds phone/name/email indexes plus an FTS5 token index over names.
Later runs are incremental: only rows with a higher id are indexed. On tens of
millions of identities expect minutes and a few GB of disk; run it when the load
is finished, not between files.

### Search

```bash
# exact email, phone, hash or password
./ratintel.py local search user@example.com
./ratintel.py local search --phone 76971734
./ratintel.py local search --phone +393286747263
./ratintel.py local search --hash 345980e35c8041162e6c8c2e6acb69feca42ec03
./ratintel.py local search --password "Lavidaloca18"

# name: exact, then token-prefix partial via FTS
./ratintel.py local search --name "Giuseppe Bosco"
./ratintel.py local search --name "Bosco" --partial
./ratintel.py local search --name "Forestiero" --partial --limit 0

# domain and substring
./ratintel.py local search @gmail.com
./ratintel.py local search --email example.com --partial

# every account reusing one password
./ratintel.py local pivot "Lavidaloca18"

# check a file of emails/phones against the index
./ratintel.py local check targets.txt

# export
./ratintel.py local search --domain example.com --csv hits.csv
```

`local search` returns 100 rows by default. `--limit N` raises it (capped at
100,000), `--limit 0` means all; truncation is reported under the list.

Phone lookups try the number as given, without `+`, the last 10 digits, and the
Italian `39` prefix when a bare 10-digit number is supplied. Identity rows without
email simply have no email to match.

`--name X --partial` uses the FTS token index (`forest` matches `Forestiero`,
`forestiero` matches `Dia Forestiero`). If the token index finds nothing it falls
back to a full substring scan, so mid-word fragments still work at the cost of a
slower query.

### Index health

```bash
./ratintel.py local stats       # rows, identities, emails, phones, sources
./ratintel.py local sources     # per-dataset counts and last ingest time
./ratintel.py local optimize    # indexes + FTS + ANALYZE
```

`local search`, `breach`, `contacts` and `scan` query credentials and identities
together. `breach EMAIL` checks the local index first unless `--no-local` is set.

## What it pulls

- **Username** — 34 platforms: Instagram, TikTok, GitHub, GitLab, Bitbucket, X,
  Reddit, YouTube, Pinterest, Snapchat, Telegram, Twitch, Steam, SoundCloud,
  Medium, Tumblr, Threads, Bluesky, Mastodon, Hacker News, Keybase, Linktree,
  Patreon, Flickr, Vimeo, DeviantArt, Behance, Dribbble, Kaggle, Docker Hub, npm,
  PyPI, Chess.com, Last.fm. Three states: found, not found, unknown (HTTP error,
  bot wall or challenge — never guessed).
- **Instagram** — API first (`web_profile_info`), HTML fallback: user id, full
  name, bio, followers, following, posts, verified, private, business, category,
  profile pic, links.
- **TikTok** — page JSON first, embed JSON fallback, API last: user id, nickname,
  bio, verified, private, region, followers, following, likes, videos, avatar,
  bio link.
- **Contacts** — emails and phones the target publishes: bio, bio links and up to
  N linked pages. `mailto:`/`tel:` hrefs plus plain-text patterns; the matcher
  rejects dates, prices and raw id/timestamp runs.
- **Breach** — local index first, then XposedOrNot and Hudson Rock free APIs, plus
  HIBP when a key is supplied (`--hibp-key` or `HIBP_API_KEY`). `breaches` lists
  public catalog metadata only.
- **Local index** — offline credentials and identity rows from dumps you already
  have. The tool never downloads dumps itself.

## Data handling

- The repository contains no data and no database.
- The index never leaves the machine: no uploads, no telemetry.
- Network commands hit public endpoints only: no login, no cookies, no private
  APIs. Per-host pacing plus jitter keeps requests polite.
- You are responsible for the dumps you index and how you use the results; respect
  applicable law and consent.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Layout

```text
ratintel.py        CLI
breach_store.py    parsers, SQLite index, search
report.py          terminal and JSON output
core.py            HTTP engine
platforms.py       username platform table
intel_*.py         Instagram/TikTok/contacts/breach collectors
docs/              workflows
samples/           synthetic identity rows
tests/             parser and store tests
ingest.sh          labeled dump ingester
```

## License

MIT. See `LICENSE`.
