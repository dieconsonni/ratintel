# Breach workflow

End-to-end: pick a dataset, download it, index it, query it.

## 1. Pick a dataset under the disk budget

DDoSecrets publishes a torrent index at `https://torrents.ddosecrets.org/magnets.csv`
and a browsable file mirror at `https://data.ddosecrets.org/`.

Rule of thumb used here: one dataset at a time, 5 GB ceiling, index on the same disk.

Small sets that carry credentials or identities:

| Dataset | Size | Content |
|---|---|---|
| LockBit panel database | 7.5 MB | panel users, plaintext passwords |
| Conti ransomware chats | 7 MB | internal chat logs, actor emails |
| El Salvador PNC | 4.6 MB | police accounts: email + phone |
| Project 2025 applicant database | 28 MB | applicant rows, contact fields redacted |
| ICE / DHS contracts | 18 MB | contractor emails |
| CitizenGo `donate` + `leads_drupal` | 98 MB + 528 MB | donor emails, 7.7M leads |
| CitizenGo `hazteoir_org.sql.gz` | 1.4 GB | site database |

## 2. Download

Torrent, when a `.torrent` exists:

```bash
transmission-remote 9091 -n transmission:transmission -a /path/file.torrent
transmission-remote 9091 -n transmission:transmission -l
```

The daemon here runs on 9091 with `transmission:transmission`; a second user daemon
on 9092 has no auth and writes to `~/ddos`.

When the sandbox DNS blocks tracker hostnames, resolve them over DoH and add the IP
form to the torrent:

```bash
transmission-remote 9092 -t ID -td 'udp://93.158.213.92:1337/announce'
```

Direct HTTP from the mirror is the fallback and is faster for single files:

```bash
curl -sL -C - -o leads_drupal.sql.gz \
  'https://data.ddosecrets.org/CitizenGo%20%26%20HatzeOir%20databases/ACABGang%20-%20acab.cwm.su%20-%20Bases%20de%20Datos/leads_drupal.sql.gz'
```

## 3. Index

```bash
./ratintel.py local ingest ~/ddos --max-gb 18
```

Ingest streams archives, skips binaries and partial downloads, and commits once per
file. Re-running skips files already indexed by size+mtime.

## 4. Query

```bash
./ratintel.py local search target@example.com
./ratintel.py local search @example.com
./ratintel.py local search --phone 76971734
./ratintel.py local search --hash <sha1-of-password>
./ratintel.py local pivot 'shared-password'
./ratintel.py local check emails.txt
./ratintel.py breach target@example.com      # local + online in one pass
```

## 5. Housekeeping

```bash
./ratintel.py local stats
./ratintel.py local sources
./ratintel.py local optimize      # builds the identity indexes the first time
```

The index lives at `~/.local/share/ratintel/breach.db`. Move it, delete it, or point
`--db` somewhere else. Nothing is uploaded anywhere.

## 6. Identity dumps (phone directories)

Facebook phone exports are handled separately from credential dumps:
`phone:fbid:first:last:gender:city:hometown:status:employer:...:email:birth`.

Identity rows land in the append-only `identities` table. That keeps the insert path
sequential: no per-row uniqueness index while a multi-GB dump is loading. Per-file
dedupe removes repeated contacts inside a file; completed files are remembered in
the `files` table by size+mtime, so re-running the ingest is a no-op.

```bash
./ratintel.py local ingest ~/Desktop/0.txt --source "Facebook Italy"
```

When the load is done, build the lookup indexes once:

```bash
./ratintel.py local optimize
```

The first run builds the phone/name/email indexes and the FTS5 token index over
names; on tens of millions of identities expect it to take a while and to write a
few GB. Later runs are incremental: only names with a higher row id are added. After that, phone,
name, email and source lookups across tens of millions of identities are index
hits. `--name X --partial` searches token prefixes (`forest` → `Forestiero`) and
falls back to a full substring scan only when the FTS index finds nothing.

`local search` returns 100 rows by default. `--limit N` raises it (capped at
100,000) and `--limit 0` means all.

`breach EMAIL` automatically checks both tables, so an email found in a Facebook
row shows up next to the credential hits.
