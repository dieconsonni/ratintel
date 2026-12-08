"""Local breach index: ingest dumps into SQLite, search emails and credentials offline.

Layout is deliberately boring: one table of credential records, one table of files
already ingested, one set of covering indexes. Everything streams from disk, so a
5 GB dump never lands in RAM whole.
"""

from __future__ import annotations

import bz2
import csv
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

SCHEMA_VERSION = 2

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}")
HEX32 = re.compile(r"\b[0-9a-fA-F]{32}\b")
HEX40 = re.compile(r"\b[0-9a-fA-F]{40}\b")
HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
BCRYPT = re.compile(r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}")
PHONE_RE = re.compile(r"(?<![\w.])\+?\d[\d\s().\-]{6,18}\d(?![\w.])")
CACHE = re.compile(r'(?:^|[ ?&])(?:x|cache|module|text|body|magnet|url)=\d+|https?://')


def _norm_key(key: str) -> str:
    key = unicodedata.normalize("NFKD", key)
    key = "".join(c for c in key if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]", "", key.lower())


EMAIL_KEYS = {
    "email", "emailaddress", "emailaddr", "mail", "mailaddress", "correo",
    "correoelectronico", "useremail", "accountemail", "contactemail", "address",
    "from", "to", "sender", "recipient", "deliveredto", "replyto", "cc",
}
USER_KEYS = {
    "username", "user", "login", "usuario", "nick", "nickname", "account",
    "handle", "screenname", "userid", "loginname", "member", "displayname",
    "loginemail", "userlogin", "name",
}
PASS_KEYS = {
    "password", "pass", "passwd", "pwd", "clave", "contrasena", "passwort",
    "motdepasse", "secret", "passcode", "userpass", "userpassword", "pass1",
    "pass2", "password1", "password2", "plaintext", "plain", "passplain",
}
HASH_KEYS = {
    "hash", "passwordhash", "passhash", "hashpassword", "pwhash", "pwhashvalue",
    "md5", "sha1", "sha256", "sha512", "bcrypt", "phash", "encryptedpassword",
    "passwordencrypted", "saltyhash",
}
PHONE_KEYS = {
    "phone", "telefono", "mobile", "cell", "cellphone", "phonenumber", "tel",
    "movil", "whatsapp", "telephone", "msisdn", "numero",
}
URL_KEYS = {"url", "uri", "link", "site", "website", "domain", "host", "service"}

PARTIAL_SUFFIXES = (".part", ".tmp", ".!qb", ".crdownload", ".partial")

SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg", ".mp4",
    ".mkv", ".mp3", ".wav", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
    ".pptx", ".exe", ".dll", ".so", ".dylib", ".bin", ".db", ".sqlite", ".iso",
    ".torrent", ".asc", ".pem", ".crt", ".key", ".woff", ".woff2", ".ttf",
    ".php", ".phtml", ".js", ".mjs", ".css", ".scss", ".html", ".htm", ".xml",
    ".twig", ".tpl", ".inc", ".module", ".theme", ".yml", ".yaml", ".ini",
    ".conf", ".map", ".po", ".mo", ".lock", ".md", ".rst", ".py", ".pyc",
}
ARCHIVE_SUFFIXES = (".zip", ".7z", ".rar", ".tar", ".tar.gz", ".tgz", ".gz", ".bz2", ".xz", ".tar.bz2", ".tar.xz")


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def is_email(value: str) -> bool:
    return bool(EMAIL_RE.fullmatch(value.strip()))


def email_parts(value: str) -> tuple[str, str]:
    local, _, domain = value.strip().lower().partition("@")
    return local, domain


def clean(value: str, limit: int) -> str:
    value = value.strip().strip("\x00").replace("\r", "").replace("\n", " ")
    return value[:limit]


PHPASS = re.compile(r"^\$[PHQS]\$[./0-9A-Za-z]{30,60}$")
ARGON = re.compile(r"^\$argon2(id|i|d)\$")
SALTED = re.compile(r"^(?:\{SHA\}|[0-9a-f]{16}:[0-9a-f]{32}$)")


def hash_kind(value: str) -> str | None:
    value = value.strip()
    if BCRYPT.fullmatch(value):
        return "bcrypt"
    if PHPASS.fullmatch(value):
        return "phpass"
    if ARGON.match(value):
        return "argon2"
    # Dumps sometimes prefix a hash with a status char or column artefact ("U$S$...").
    cut = value.find("$")
    if 0 < cut < 4:
        inner = value[cut:]
        if PHPASS.fullmatch(inner):
            return "phpass"
        if BCRYPT.fullmatch(inner):
            return "bcrypt"
        if ARGON.match(inner):
            return "argon2"
    if value.upper().startswith("{SHA}"):
        return "sha1"
    if HEX32.fullmatch(value):
        return "md5"
    if HEX40.fullmatch(value):
        return "sha1"
    if HEX64.fullmatch(value):
        return "sha256"
    return None


def normalize_hash(value: str) -> str:
    value = value.strip()
    cut = value.find("$")
    if 0 < cut < 4 and hash_kind(value) in {"phpass", "bcrypt", "argon2"}:
        return value[cut:]
    return value


HEX_KINDS = {"md5", "sha1", "sha256"}


def store_hash(rec: Record, value: str, kind: str) -> None:
    cleaned = normalize_hash(value)
    rec.pwhash = cleaned.lower() if kind in HEX_KINDS else cleaned
    rec.hash_type = kind


def plausibly_secret(value: str) -> bool:
    value = value.strip()
    if not (4 <= len(value) <= 256):
        return False
    if " " in value:
        return False
    if value.lower() in {"null", "none", "nil", "undefined", "false", "true", "n/a", "unknown"}:
        return False
    if value.startswith(("http://", "https://", "www.", "/", "$", "<", "{")) or "@" in value:
        return False
    if re.fullmatch(r"\d{1,7}", value):
        return False
    if re.fullmatch(r"\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}(?:[ T].*)?", value):
        return False
    if re.fullmatch(r"[\d.,]+", value):
        return False
    return True


def password_shaped(value: str) -> bool:
    """Stricter test for wide rows where a column may be a city, amount or date."""
    if len(value) >= 8:
        return True
    if any(ch.isdigit() for ch in value) and any(ch.isalpha() for ch in value):
        return True
    return any(not ch.isalnum() for ch in value)


def sha1_text(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8", "ignore")).hexdigest()


@dataclass(slots=True)
class Record:
    email: str = ""
    username: str = ""
    name: str = ""
    password: str = ""
    pwhash: str = ""
    hash_type: str = ""
    phone: str = ""
    context: str = ""
    kind: str = ""

    def filled(self) -> bool:
        if self.email:
            return True
        if self.username and (self.password or self.pwhash):
            return True
        return bool(self.phone and (self.name or self.username or self.email))


@dataclass
class IngestStats:
    files: int = 0
    skipped: int = 0
    parsed: int = 0
    inserted: int = 0
    identities: int = 0
    duplicates: int = 0
    errors: int = 0
    bytes: int = 0
    started: float = field(default_factory=time.time)
    sources: dict[str, int] = field(default_factory=dict)

    def elapsed(self) -> float:
        return time.time() - self.started


# --------------------------------------------------------------------------- #
# archive / stream walking
# --------------------------------------------------------------------------- #

def _open_maybe_compressed(path: Path) -> BinaryIO:
    name = path.name.lower()
    if name.endswith(".gz"):
        return gzip.open(path, "rb")
    if name.endswith(".bz2"):
        return bz2.open(path, "rb")
    if name.endswith(".xz") or name.endswith(".lzma"):
        return lzma.open(path, "rb")
    return open(path, "rb")


def _seven_listing(archive: Path) -> tuple[list[str], bool]:
    exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not exe:
        return [], False
    try:
        out = subprocess.run(
            [exe, "l", "-slt", str(archive)],
            capture_output=True, text=True, timeout=180, errors="replace",
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return [], False
    solid = "Solid = +" in out
    entries = []
    for block in out.split("\n\n"):
        lines = block.splitlines()
        path_line = next((ln for ln in lines if ln.startswith("Path = ")), "")
        attr_line = next((ln for ln in lines if ln.startswith("Attributes = ")), "")
        if not path_line:
            continue
        name = path_line[7:].strip()
        if name == str(archive) or name == archive.name:
            continue
        if attr_line.strip().endswith("D") or name.endswith("/"):
            continue
        entries.append(name)
    return entries, solid


def _seven_extract(archive: Path) -> Iterator[tuple[str, BinaryIO]]:
    exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not exe:
        return
    cache = Path.home() / ".cache/ratintel-tmp"
    cache.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="7z-", dir=cache))
    try:
        subprocess.run(
            [exe, "x", "-y", "-bso0", "-bsp0", f"-o{work}", str(archive)],
            capture_output=True, timeout=1800,
        )
        for path in sorted(work.rglob("*")):
            if not path.is_file():
                continue
            rel = str(path.relative_to(work))
            with open(path, "rb") as fh:
                yield rel, fh
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _iter_7z(archive: Path) -> Iterator[tuple[str, BinaryIO]]:
    exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not exe:
        return
    entries, solid = _seven_listing(archive)
    if solid or len(entries) > 32:
        yield from _seven_extract(archive)
        return
    for entry in entries:
        try:
            proc = subprocess.Popen(
                [exe, "e", "-so", str(archive), entry],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
        except OSError:
            continue
        assert proc.stdout is not None
        yield entry, proc.stdout
        proc.stdout.close()
        proc.wait()


def _iter_rar(archive: Path) -> Iterator[tuple[str, BinaryIO]]:
    exe = shutil.which("unrar") or shutil.which("bsdtar")
    if not exe:
        return
    if exe.endswith("unrar"):
        listing = subprocess.run([exe, "lb", str(archive)], capture_output=True, text=True, errors="replace")
        for entry in listing.stdout.splitlines():
            entry = entry.strip()
            if not entry:
                continue
            proc = subprocess.Popen([exe, "p", "-inul", str(archive), entry],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if proc.stdout is None:
                continue
            yield entry, proc.stdout
            proc.stdout.close()
            proc.wait()
    else:
        proc = subprocess.Popen([exe, "-x", "-f", str(archive), "-O"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if proc.stdout is not None:
            yield archive.name, proc.stdout
            proc.stdout.close()
            proc.wait()


def _iter_zip(archive: Path) -> Iterator[tuple[str, BinaryIO]]:
    try:
        zf = zipfile.ZipFile(archive)
    except (zipfile.BadZipFile, OSError):
        return
    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.flag_bits & 0x1:
                continue
            try:
                fh = zf.open(info)
            except (RuntimeError, zipfile.BadZipFile, OSError):
                continue
            yield info.filename, fh
            fh.close()


def _iter_tar(archive: Path) -> Iterator[tuple[str, BinaryIO]]:
    try:
        with tarfile.open(archive, "r:*") as tf:
            for member in tf:
                if not member.isfile():
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                yield member.name, fh
                fh.close()
    except (tarfile.TarError, OSError, EOFError):
        return


def iter_members(path: Path, depth: int = 0) -> Iterator[tuple[str, BinaryIO]]:
    """Yield (virtual_name, stream) for files, transparently opening archives."""
    name = path.name.lower()
    if path.is_dir():
        return
    if name.endswith(".zip"):
        yield from _iter_zip(path)
        return
    if name.endswith(".7z"):
        yield from _iter_7z(path)
        return
    if name.endswith(".rar"):
        yield from _iter_rar(path)
        return
    if name.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
        yield from _iter_tar(path)
        return
    if name.endswith((".gz", ".bz2", ".xz")):
        inner = path.name.rsplit(".", 1)[0]
        if inner.lower().endswith((".tar",)):
            yield from _iter_tar(path)
            return
        if inner.lower().endswith(ARCHIVE_SUFFIXES):
            if depth >= 2:
                return
            with tempfile.NamedTemporaryFile(delete=False, dir="/tmp/opencode", suffix=Path(inner).suffix) as tmp:
                try:
                    with _open_maybe_compressed(path) as src:
                        shutil.copyfileobj(src, tmp, 1 << 20)
                finally:
                    tmp.close()
            try:
                yield from iter_members(Path(tmp.name), depth + 1)
            finally:
                os.unlink(tmp.name)
            return
        yield inner, _open_maybe_compressed(path)
        return
    yield path.name, open(path, "rb")


def walk_inputs(root: Path) -> Iterator[tuple[Path, str]]:
    if root.is_file():
        yield root, root.parent.name or root.stem
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            try:
                rel = path.relative_to(root)
            except ValueError:
                rel = Path(filename)
            if len(rel.parts) > 1:
                source = rel.parts[0]
            else:
                source = path.stem or root.name
            yield path, source


# --------------------------------------------------------------------------- #
# text line iteration
# --------------------------------------------------------------------------- #

def iter_lines(stream: BinaryIO) -> Iterator[str]:
    for raw in io.TextIOWrapper(stream, encoding="utf-8", errors="replace", newline=""):
        yield raw.rstrip("\r\n")


def iter_text_chunks(stream: BinaryIO, size: int = 1 << 20) -> Iterator[str]:
    decoder = io.TextIOWrapper(stream, encoding="utf-8", errors="replace")
    while True:
        chunk = decoder.read(size)
        if not chunk:
            return
        yield chunk


# --------------------------------------------------------------------------- #
# parsers -> Record
# --------------------------------------------------------------------------- #

def records_from_pairs(pairs: list[tuple[str, str]], context: str = "") -> Record:
    rec = Record(context=context[:512])
    for key, value in pairs:
        value = clean(str(value), 512)
        if not value:
            continue
        nk = _norm_key(key)
        if is_email(value) and not rec.email:
            rec.email = value.lower()
            continue
        if nk in PASS_KEYS and not rec.password and not rec.pwhash:
            kind = hash_kind(value)
            if kind:
                store_hash(rec, value, kind)
            elif plausibly_secret(value):
                rec.password = value
            continue
        if nk in HASH_KEYS and not rec.pwhash:
            kind = hash_kind(value) or ""
            if kind or len(value) >= 20:
                store_hash(rec, value, kind)
            continue
        if nk in USER_KEYS and not rec.username:
            if not is_email(value):
                rec.username = value[:256]
            continue
        if nk in PHONE_KEYS and not rec.phone:
            digits = re.sub(r"[^\d+]", "", value)
            if 6 <= len(digits) <= 20:
                rec.phone = digits
            continue
        if nk in EMAIL_KEYS and not rec.email and is_email(value):
            rec.email = value.lower()
    return rec


def parse_combo_line(line: str) -> Record | None:
    line = line.strip().strip("\x00")
    if not line or len(line) > 4096:
        return None
    if line.startswith(("#", "--", "//", "/*", "*")):
        return None
    fields = re.split(r"[:\t|;,]", line)
    if len(fields) < 2:
        m = EMAIL_RE.search(line)
        if m:
            return Record(email=m.group(0).lower())
        return None
    fields = [f.strip().strip('"').strip("'") for f in fields]
    rec = Record()
    email_idx = -1
    for idx, value in enumerate(fields):
        if is_email(value):
            rec.email = value.lower()
            email_idx = idx
            break
    if email_idx >= 0:
        if email_idx > 2 or len(fields) > 8:
            return Record(email=rec.email) if rec.email else None
        for value in fields[email_idx + 1:]:
            if not value or value.lower() == rec.email:
                continue
            kind = hash_kind(value)
            if kind:
                store_hash(rec, value, kind)
                break
            if plausibly_secret(value) and (len(fields) <= 3 or password_shaped(value)):
                rec.password = value
                break
        if not rec.password and not rec.pwhash:
            for value in fields[:email_idx]:
                if value and not is_email(value) and plausibly_secret(value):
                    rec.username = value[:256]
                    break
        return rec if rec.filled() else None
    if len(fields) >= 2:
        user, secret = fields[0], fields[1]
        label_user = _norm_key(user) in {"username", "user", "login", "email", "mail", "usuario", "correo"}
        label_secret = _norm_key(secret) in {"password", "pass", "passwd", "pwd", "hash", "clave", "contrasena"}
        if label_user and label_secret:
            return None
        if user and plausibly_secret(secret) and not CACHE.search(line):
            rec.username = user[:256]
            kind = hash_kind(secret)
            if kind:
                store_hash(rec, secret, kind)
            else:
                rec.password = secret
            if len(fields) > 2 and "http" in fields[2].lower():
                rec.context = fields[2][:512]
            return rec if rec.filled() else None
    return None


def parse_delimited(stream: BinaryIO, delimiter: str) -> Iterator[Record]:
    text = io.TextIOWrapper(stream, encoding="utf-8", errors="replace", newline="")
    reader = csv.reader(text, delimiter=delimiter)
    header: list[str] | None = None
    for row in reader:
        if not row or all(not c.strip() for c in row):
            continue
        if header is None:
            keys = {_norm_key(cell) for cell in row}
            known = EMAIL_KEYS | PASS_KEYS | HASH_KEYS | USER_KEYS | PHONE_KEYS
            if keys & known:
                header = [cell.strip() for cell in row]
                continue
            header = []
        if header:
            rec = records_from_pairs(list(zip(header, row)))
            if rec.filled():
                yield rec
            continue
        rec = parse_combo_line(delimiter.join(row))
        if rec:
            yield rec


def _iter_json_values(text: str) -> Iterator[Any]:
    """Decode a JSON array, JSONL, or concatenated pretty-printed objects."""
    decoder = json.JSONDecoder()
    idx = 0
    size = len(text)
    while idx < size:
        while idx < size and text[idx] in " \t\r\n,":
            idx += 1
        if idx >= size:
            return
        try:
            obj, end = decoder.raw_decode(text, idx)
        except ValueError:
            newline = text.find("\n", idx)
            idx = size if newline < 0 else newline + 1
            continue
        idx = end
        yield obj


def parse_json_stream(stream: BinaryIO, max_blob: int = 256 << 20) -> Iterator[Record]:
    data = stream.read(max_blob)
    text = data.decode("utf-8", "replace")
    if not text.strip():
        return
    for value in _iter_json_values(text):
        yield from walk_json(value)


def walk_json(obj: Any) -> Iterator[Record]:
    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            pairs = [(k, v) for k, v in node.items() if isinstance(v, (str, int, float))]
            rec = records_from_pairs(pairs)
            if rec.filled():
                yield rec
            for value in node.values():
                if isinstance(value, (dict, list)):
                    stack.append(value)
                elif isinstance(value, str) and 2 < len(value) < (2 << 20):
                    head = value.lstrip()[:1]
                    if head in ("{", "["):
                        try:
                            stack.append(json.loads(value))
                        except (ValueError, RecursionError):
                            pass
        elif isinstance(node, list):
            for value in node:
                if isinstance(value, (dict, list)):
                    stack.append(value)
                elif isinstance(value, str) and is_email(value):
                    yield Record(email=value.lower())


def parse_jsonl(stream: BinaryIO, max_line: int = 8 << 20) -> Iterator[Record]:
    """Elasticsearch bulk dumps and NDJSON: one document per line, nested JSON in strings."""
    for line in iter_lines(stream):
        text = line.strip()
        if not text or text[0] not in "{[":
            continue
        if len(text) > max_line:
            for match in EMAIL_RE.finditer(text):
                yield Record(email=match.group(0).lower())
            continue
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            for match in EMAIL_RE.finditer(text):
                yield Record(email=match.group(0).lower())
            continue
        yield from walk_json(value)


_TNAME = r"(?:`([^`]+)`|\"([^\"]+)\"|(\w+))"
CREATE_STMT = re.compile(
    r"CREATE TABLE(?: IF NOT EXISTS)?\s*" + _TNAME + r"\s*\((.*?)\)\s*(?:ENGINE|;|$)",
    re.S | re.I,
)
INSERT_STMT = re.compile(
    r"INSERT INTO\s*" + _TNAME + r"\s*(?:\((.*?)\))?\s*VALUES\s*(.*)", re.S | re.I
)


def _sql_table_name(match: re.Match[str]) -> str:
    return match.group(1) or match.group(2) or match.group(3)


def _sql_statement(statement: str, tables: dict[str, list[str]]) -> Iterator[Record]:
    for match in CREATE_STMT.finditer(statement):
        table = _sql_table_name(match)
        body = match.group(4)
        cols = re.findall(r"`([^`]+)`", body)
        if not cols:
            cols = re.findall(r"^\s*([A-Za-z_]\w*)\s+[A-Za-z]", body, re.M)
        if cols:
            tables[table] = [c.strip() for c in cols]
    for match in INSERT_STMT.finditer(statement):
        table = _sql_table_name(match)
        raw_cols = match.group(4)
        if raw_cols:
            cols = [c.strip().strip("`\"'") for c in raw_cols.split(",")]
        else:
            cols = tables.get(table, [])
        if not cols:
            for hit in EMAIL_RE.finditer(statement):
                yield Record(email=hit.group(0).lower(), context=f"sql {table}")
            continue
        for values in split_sql_values(match.group(5)):
            rec = records_from_pairs(list(zip(cols, values)))
            if rec.filled():
                rec.context = rec.context or f"sql {table}"
                yield rec


def parse_sql(stream: BinaryIO) -> Iterator[Record]:
    """Stream a dump by statements; dumps often keep 100 MB of rows on one line."""
    tables: dict[str, list[str]] = {}
    buffer = ""
    for chunk in iter_text_chunks(stream, 1 << 20):
        buffer += chunk
        start = 0
        while True:
            cut = buffer.find(";\n", start)
            if cut < 0:
                break
            yield from _sql_statement(buffer[start:cut + 1], tables)
            start = cut + 2
        buffer = buffer[start:]
        if len(buffer) > (64 << 20):
            cut = buffer.rfind(";")
            if cut > 0:
                yield from _sql_statement(buffer[:cut + 1], tables)
                buffer = buffer[cut + 1:]
            else:
                buffer = ""
    if buffer.strip():
        yield from _sql_statement(buffer, tables)


def split_sql_values(blob: str) -> Iterator[list[str]]:
    """Scan a VALUES body, honouring quotes and nested parens inside strings."""
    depth = 0
    quote: str | None = None
    escape = False
    current: list[str] = []
    values: list[str] = []
    started = False
    for ch in blob:
        if quote:
            if escape:
                current.append(ch)
                escape = False
            elif ch == "\\":
                current.append(ch)
                escape = True
            elif ch == quote:
                quote = None
            else:
                current.append(ch)
            continue
        if ch in ("'", '"'):
            quote = ch
            started = True
            continue
        if ch == "(":
            depth += 1
            if depth == 1:
                current, values, started = [], [], True
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                values.append("".join(current).strip())
                if values:
                    yield values
                current, values, started = [], [], False
                continue
        if depth >= 1:
            if ch == ",":
                values.append("".join(current).strip())
                current = []
                continue
            current.append(ch)
    if started and (values or current):
        values.append("".join(current).strip())
        yield values


KV_PAIR = re.compile(r'"([^"]{1,64})"\s*:\s*"([^"]{0,512})"')


def parse_kv_lines(stream: BinaryIO) -> Iterator[Record]:
    """Bare `"key":"value","key":"value"` fragments, common in scraped databases."""
    for line in iter_lines(stream):
        if line.count('":"') < 2:
            continue
        pairs = KV_PAIR.findall(line)
        if not pairs:
            continue
        rec = records_from_pairs(pairs)
        if rec.filled():
            yield rec


def parse_mbox(stream: BinaryIO) -> Iterator[Record]:
    for line in iter_lines(stream):
        if line.startswith(("From:", "To:", "Delivered-To:", "Cc:", "Reply-To:", "Return-Path:")):
            for match in EMAIL_RE.finditer(line):
                yield Record(email=match.group(0).lower(), context="mbox header")


def parse_generic_text(stream: BinaryIO) -> Iterator[Record]:
    for chunk in iter_text_chunks(stream):
        for line in chunk.splitlines():
            if "@" in line and (":" in line or "\t" in line):
                if line.count('":"') < 2 and not line.lstrip().startswith(("{", "[", "<")):
                    rec = parse_combo_line(line)
                    if rec is not None:
                        yield rec
                        continue
            for match in EMAIL_RE.finditer(line):
                yield Record(email=match.group(0).lower())


class ReplayStream(io.RawIOBase):
    """Forward-only stream that replays an already-read head before the rest."""

    def __init__(self, head: bytes, raw: BinaryIO) -> None:
        super().__init__()
        self._head = head
        self._raw = raw
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def readinto(self, buffer: Any) -> int:
        data = self.read(len(buffer))
        count = len(data)
        buffer[:count] = data
        return count

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            data = self._head[self._pos:] + self._raw.read()
            self._pos = len(self._head)
            return data
        out = b""
        if self._pos < len(self._head):
            take = self._head[self._pos:self._pos + size]
            out = take
            self._pos += len(take)
            size -= len(take)
        if size > 0:
            out += self._raw.read(size)
        return out

    def close(self) -> None:
        if not self.closed:
            try:
                self._raw.close()
            finally:
                super().close()


def _looks_binary(head: bytes) -> bool:
    if not head:
        return False
    sample = head[:8192]
    if b"\x00" in sample:
        return True
    control = sum(1 for byte in sample if byte < 9 or 13 < byte < 32)
    return control / len(sample) > 0.05


def parse_facebook(stream: BinaryIO) -> Iterator[Record]:
    """Facebook phone scrape rows: phone:fbid:first:last:gender:city:city2:status:employer:...:email:birth."""
    for line in iter_lines(stream):
        if line.count(":") < 8:
            continue
        fields = line.rstrip().split(":")
        if len(fields) < 9:
            continue
        phone, fbid = fields[0].strip(), fields[1].strip()
        if not phone.isdigit() or not fbid.isdigit():
            continue
        gender = fields[4].strip().lower()
        if gender not in ("male", "female", ""):
            continue
        first, last = fields[2].strip(), fields[3].strip()
        if first.upper() in {"NA", "N/A", "NONE"}:
            first = ""
        name = " ".join(part for part in (first, last) if part)
        email = ""
        for value in fields:
            if "@" in value:
                match = EMAIL_RE.search(value)
                if match:
                    email = match.group(0).lower()
                    break
        if not name and not email:
            continue
        bits = [f"fbid {fbid}"]
        for label, idx in (("city", 5), ("from", 6), ("status", 7), ("work", 8)):
            value = fields[idx].strip() if idx < len(fields) else ""
            if value:
                bits.append(f"{label} {value[:80]}")
        yield Record(
            email=email,
            name=name[:256],
            phone=re.sub(r"\D", "", phone)[:32],
            context="; ".join(bits)[:512],
            kind="identity",
        )


def sniff_parser(name: str, stream: BinaryIO) -> Iterator[Record]:
    lowered = name.lower()
    suffix = Path(lowered).suffix
    head = stream.read(65536)
    if _looks_binary(head):
        return
    stream = io.BufferedReader(ReplayStream(head, stream), buffer_size=1 << 20)
    sample = head.decode("utf-8", "replace")
    stripped = sample.lstrip()
    lines = [line for line in sample.splitlines() if line.strip()]
    json_lines = sum(1 for line in lines[:200] if line.lstrip()[:1] in ("{", "["))
    fb_lines = 0
    for line in lines[:200]:
        fields = line.split(":")
        if (
            len(fields) >= 10
            and fields[0].strip().isdigit()
            and fields[1].strip().isdigit()
            and fields[4].strip().lower() in ("male", "female", "")
        ):
            fb_lines += 1
    if suffix in (".csv",):
        yield from parse_delimited(stream, ",")
    elif suffix in (".tsv",):
        yield from parse_delimited(stream, "\t")
    elif suffix in (".json", ".jsonl", ".ndjson"):
        if json_lines >= 3 or b"\n" in head:
            yield from parse_jsonl(stream)
        else:
            yield from parse_json_stream(stream)
    elif suffix in (".sql", ".dump"):
        yield from parse_sql(stream)
    elif suffix in (".mbox", ".eml"):
        yield from parse_mbox(stream)
    elif stripped.startswith(("[", "{")):
        if json_lines >= 2 or stripped.startswith('{"index"') or '"message":"{\\"' in sample:
            yield from parse_jsonl(stream)
        else:
            yield from parse_json_stream(stream)
    elif '{"index"' in sample or '"message":"{\\"' in sample:
        yield from parse_jsonl(stream)
    elif fb_lines >= 1:
        yield from parse_facebook(stream)
    elif stripped.startswith('"') and stripped.count('":"') >= 4:
        yield from parse_kv_lines(stream)
    elif "CREATE TABLE" in sample.upper() or "INSERT INTO" in sample.upper():
        yield from parse_sql(stream)
    elif suffix in (".txt", ".log", ".lst", ".list", ".dat", ".combo", ""):
        yield from parse_generic_text(stream)
    else:
        yield from parse_generic_text(stream)


# --------------------------------------------------------------------------- #
# store
# --------------------------------------------------------------------------- #

DEFAULT_DB = Path(os.environ.get("RATINTEL_DB", Path.home() / ".local/share/ratintel/breach.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY,
    dedupe BLOB NOT NULL UNIQUE,
    email TEXT,
    local TEXT,
    domain TEXT,
    username TEXT,
    name TEXT,
    password TEXT,
    pw_sha1 TEXT,
    pwhash TEXT,
    hash_type TEXT,
    phone TEXT,
    source TEXT NOT NULL,
    context TEXT
);
CREATE INDEX IF NOT EXISTS idx_email ON records(email);
CREATE INDEX IF NOT EXISTS idx_local ON records(local);
CREATE INDEX IF NOT EXISTS idx_domain ON records(domain);
CREATE INDEX IF NOT EXISTS idx_username ON records(username);
CREATE INDEX IF NOT EXISTS idx_password ON records(password);
CREATE INDEX IF NOT EXISTS idx_pwsha1 ON records(pw_sha1);
CREATE INDEX IF NOT EXISTS idx_pwhash ON records(pwhash);
CREATE INDEX IF NOT EXISTS idx_phone ON records(phone);
CREATE INDEX IF NOT EXISTS idx_source ON records(source);
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY,
    phone TEXT,
    name TEXT,
    username TEXT,
    email TEXT,
    source TEXT NOT NULL,
    context TEXT
);
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    mtime REAL NOT NULL,
    source TEXT,
    records INTEGER,
    ingested_at TEXT
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE VIRTUAL TABLE IF NOT EXISTS identities_fts USING fts5(
    name,
    content='identities',
    content_rowid='id',
    tokenize='unicode61 remove_diacritics 2'
);
"""


class BreachStore:
    def __init__(self, path: str | Path | None = None, *, create: bool = True) -> None:
        self.path = Path(path) if path else DEFAULT_DB
        if not create and not self.path.exists():
            raise FileNotFoundError(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30)
        self.conn.row_factory = sqlite3.Row
        self._tune()
        if create:
            self.conn.executescript(SCHEMA)
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(records)")}
        if columns and "name" not in columns:
            self.conn.execute("ALTER TABLE records ADD COLUMN name TEXT")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_name ON records(name)")
        if create:
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_name ON records(name)")
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema', ?)",
                (str(SCHEMA_VERSION),),
            )
            self.conn.commit()
        self.has_identities = (
            self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='identities'"
            ).fetchone()
            is not None
        )
        self.has_fts = (
            self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='identities_fts'"
            ).fetchone()
            is not None
        )

    def _tune(self) -> None:
        for pragma in (
            "journal_mode=WAL",
            "synchronous=NORMAL",
            "temp_store=MEMORY",
            "cache_size=-65536",
            "mmap_size=536870912",
            "foreign_keys=OFF",
        ):
            try:
                self.conn.execute(f"PRAGMA {pragma}")
            except sqlite3.DatabaseError:
                pass

    def close(self) -> None:
        try:
            self.conn.commit()
        finally:
            self.conn.close()

    def __enter__(self) -> "BreachStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ ingest

    def _already(self, path: Path, stat: os.stat_result) -> bool:
        row = self.conn.execute(
            "SELECT size, mtime FROM files WHERE path = ?", (str(path),)
        ).fetchone()
        if row is None:
            return False
        return int(row["size"]) == stat.st_size and abs(float(row["mtime"]) - stat.st_mtime) < 1.0

    def _insert_batch(self, rows: list[tuple[Any, ...]]) -> int:
        before = self.conn.total_changes
        self.conn.executemany(
            """INSERT OR IGNORE INTO records
               (dedupe, email, local, domain, username, name, password, pw_sha1,
                pwhash, hash_type, phone, source, context)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            rows,
        )
        return self.conn.total_changes - before

    def _insert_identities(self, rows: list[tuple[Any, ...]]) -> int:
        before = self.conn.total_changes
        self.conn.executemany(
            """INSERT INTO identities (phone, name, username, email, source, context)
               VALUES (?,?,?,?,?,?)""",
            rows,
        )
        return self.conn.total_changes - before

    def ingest(
        self,
        root: str | Path,
        *,
        source: str | None = None,
        max_db_bytes: int | None = None,
        progress: Callable[[IngestStats, str], None] | None = None,
    ) -> IngestStats:
        root = Path(root).expanduser()
        stats = IngestStats()
        batch: list[tuple[Any, ...]] = []
        identity_batch: list[tuple[Any, ...]] = []
        pending = 0

        for path, derived in walk_inputs(root):
            if not path.is_file():
                continue
            suffix = path.suffix.lower()
            if suffix in SKIP_SUFFIXES or path.name.lower().endswith(PARTIAL_SUFFIXES):
                stats.skipped += 1
                continue
            try:
                stat = path.stat()
            except OSError:
                stats.errors += 1
                continue
            if self._already(path, stat):
                stats.skipped += 1
                continue

            label = source or derived or path.parent.name
            file_records = 0
            try:
                for member_name, stream in iter_members(path):
                    if Path(member_name).suffix.lower() in SKIP_SUFFIXES:
                        continue
                    seen: set[bytes] = set()
                    try:
                        parsed_here = 0
                        for rec in sniff_parser(member_name, stream):
                            if rec.kind == "identity":
                                if len(seen) < 1_500_000:
                                    key = self._identity_key(rec)
                                    if key in seen:
                                        continue
                                    seen.add(key)
                                identity_batch.append(self._identity_row(rec, label))
                                parsed_here += 1
                                stats.parsed += 1
                                if len(identity_batch) >= 5000:
                                    stats.inserted += self._insert_identities(identity_batch)
                                    stats.identities += len(identity_batch)
                                    pending += len(identity_batch)
                                    identity_batch.clear()
                                    if pending >= 200000:
                                        self.conn.commit()
                                        pending = 0
                            else:
                                key = self._dedupe(rec, label)
                                if key is None:
                                    continue
                                batch.append(self._row(rec, label, key))
                                parsed_here += 1
                                stats.parsed += 1
                                if len(batch) >= 5000:
                                    stats.inserted += self._insert_batch(batch)
                                    pending += len(batch)
                                    batch.clear()
                                    if pending >= 200000:
                                        self.conn.commit()
                                        pending = 0
                            if parsed_here % 20000 == 0:
                                if progress:
                                    progress(stats, member_name)
                                if max_db_bytes and self._db_size() > max_db_bytes:
                                    raise RuntimeError("db size cap reached")
                        file_records += parsed_here
                    finally:
                        try:
                            stream.close()
                        except Exception:
                            pass
                    if stats.inserted % 50000 < 5000 and progress:
                        progress(stats, member_name)
            except RuntimeError:
                raise
            except (OSError, EOFError, zipfile.BadZipFile, tarfile.TarError) as exc:
                stats.errors += 1
                if progress:
                    progress(stats, f"error {path.name}: {exc}")
                continue

            if batch:
                stats.inserted += self._insert_batch(batch)
                batch.clear()
            if identity_batch:
                stats.inserted += self._insert_identities(identity_batch)
                stats.identities += len(identity_batch)
                identity_batch.clear()
            stats.files += 1
            stats.sources[label] = stats.sources.get(label, 0) + file_records
            self.conn.execute(
                """INSERT OR REPLACE INTO files(path, size, mtime, source, records, ingested_at)
                   VALUES (?,?,?,?,?,datetime('now'))""",
                (str(path), stat.st_size, stat.st_mtime, label, file_records),
            )
            self.conn.commit()
            pending = 0
            if progress:
                progress(stats, f"{path.name} ({file_records:,})")

        if batch:
            stats.inserted += self._insert_batch(batch)
        if identity_batch:
            stats.inserted += self._insert_identities(identity_batch)
            stats.identities += len(identity_batch)
        self.conn.commit()
        stats.duplicates = max(0, stats.parsed - stats.inserted)
        return stats

    def _identity_key(self, rec: Record) -> bytes:
        material = "\x00".join(
            (
                rec.phone.strip(),
                rec.name.lower().strip(),
                rec.username.lower().strip(),
                rec.email.lower().strip(),
            )
        )
        return hashlib.sha1(material.encode("utf-8", "ignore")).digest()

    def _identity_row(self, rec: Record, source: str) -> tuple[Any, ...]:
        return (
            rec.phone[:32] or None,
            rec.name[:256] or None,
            rec.username[:256] or None,
            rec.email.lower()[:256] or None,
            source[:128],
            rec.context[:512] or None,
        )

    def _dedupe(self, rec: Record, source: str) -> bytes | None:
        email = rec.email.lower().strip()
        if email and not is_email(email):
            email = ""
        phone = re.sub(r"\D", "", rec.phone)
        username = rec.username.lower().strip()
        name = rec.name.lower().strip()
        secret = rec.password or rec.pwhash
        identity = bool(phone and (name or username))
        if not email and not (username and secret) and not identity:
            return None
        material = "\x00".join((email, username, name, phone, secret, source))
        return hashlib.sha1(material.encode("utf-8", "ignore")).digest()

    def _row(self, rec: Record, source: str, key: bytes) -> tuple[Any, ...]:
        email = rec.email.lower().strip()
        local, domain = email_parts(email) if email else ("", "")
        pwhash = rec.pwhash
        hash_type = rec.hash_type
        pw_sha1 = ""
        if not pwhash and rec.password:
            pw_sha1 = sha1_text(rec.password)
        return (
            key, email or None, local or None, domain or None,
            rec.username[:256] or None, rec.name[:256] or None,
            rec.password[:256] or None,
            pw_sha1 or None, pwhash[:256] or None, hash_type or None,
            rec.phone[:32] or None, source[:128], rec.context[:512] or None,
        )

    def _db_size(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.path) + suffix)
            if candidate.exists():
                total += candidate.stat().st_size
        return total

    # ------------------------------------------------------------------ search

    def search(
        self,
        query: str | None = None,
        *,
        email: str | None = None,
        domain: str | None = None,
        password: str | None = None,
        phone: str | None = None,
        pwhash: str | None = None,
        username: str | None = None,
        name: str | None = None,
        source: str | None = None,
        partial: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if limit <= 0:
            limit = 100000
        limit = min(limit, 100000)
        filters = {
            "query": query, "email": email, "domain": domain, "password": password,
            "phone": phone, "pwhash": pwhash, "username": username, "name": name,
            "source": source, "partial": partial,
        }
        rows = self._search_records(limit=limit, **filters)
        if self.has_identities:
            rows += self._search_identities(limit=limit, **filters)
        rows.sort(
            key=lambda r: (
                1 if (r.get("password") or r.get("pwhash")) else 0,
                1 if r.get("email") else 0,
                r.get("id") or 0,
            ),
            reverse=True,
        )
        return rows[:limit]

    def _search_records(self, *, limit: int, **f: Any) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if f["email"]:
            value = f["email"].lower()
            if f["partial"]:
                clauses.append("email LIKE ? ESCAPE '\\'")
                params.append(f"%{_like(value)}%")
            else:
                clauses.append("email = ?")
                params.append(value)
        if f["domain"]:
            value = f["domain"].lower().lstrip("@")
            clauses.append("domain = ?" if not f["partial"] else "domain LIKE ? ESCAPE '\\'")
            params.append(value if not f["partial"] else f"%{_like(value)}%")
        if f["password"]:
            clauses.append("password = ?" if not f["partial"] else "password LIKE ? ESCAPE '\\'")
            params.append(f["password"] if not f["partial"] else f"%{_like(f['password'])}%")
        if f["pwhash"]:
            value = f["pwhash"].strip()
            if value.upper().startswith("{SHA}"):
                value = value[5:]
            kind = hash_kind(value)
            candidates = {value, value.lower()}
            if kind in HEX_KINDS:
                candidates = {value.lower()}
            placeholders = " OR ".join("pwhash = ?" for _ in candidates)
            clauses.append(f"({placeholders} OR pw_sha1 = ?)")
            params.extend(sorted(candidates) + [value.lower()])
        if f["phone"]:
            candidates = _phone_candidates(f["phone"])
            placeholders = " OR ".join("phone = ?" for _ in candidates)
            clauses.append(f"({placeholders})")
            params.extend(sorted(candidates))
        if f["username"]:
            value = f["username"].lower()
            if f["partial"]:
                clauses.append("(username LIKE ? ESCAPE '\\' OR local LIKE ? ESCAPE '\\')")
                params.extend([f"%{_like(value)}%", f"%{_like(value)}%"])
            else:
                clauses.append("(username = ? OR local = ?)")
                params.extend([value, value])
        if f["name"]:
            if f["partial"]:
                clauses.append("name LIKE ? ESCAPE '\\'")
                params.append(f"%{_like(f['name'].strip())}%")
            else:
                clauses.append("name = ?")
                params.append(f["name"].strip())
        if f["source"]:
            clauses.append("source = ?")
            params.append(f["source"])
        if f["query"]:
            q = f["query"].strip()
            if q.startswith("@"):
                clauses.append("domain = ?")
                params.append(q[1:].lower())
            elif is_email(q):
                clauses.append("email = ?")
                params.append(q.lower())
            else:
                if f["partial"]:
                    like = f"%{_like(q.lower())}%"
                    clauses.append("(email LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR local LIKE ? ESCAPE '\\' OR password = ?)")
                    params.extend([like, like, like, like, q])
                else:
                    candidates = _phone_candidates(q) if re.fullmatch(r"[+\d][\d\s().-]{5,20}", q) else set()
                    parts = ["email = ?", "username = ?", "name = ?", "local = ?", "password = ?"]
                    qparams: list[Any] = [q.lower(), q, q, q.lower(), q]
                    if candidates:
                        parts.extend("phone = ?" for _ in candidates)
                        qparams.extend(sorted(candidates))
                    clauses.append("(" + " OR ".join(parts) + ")")
                    params.extend(qparams)
        sql = "SELECT * FROM records"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY (password IS NOT NULL) DESC, email IS NOT NULL DESC, id DESC LIMIT ?"
        params.append(limit)
        return [dict(row) for row in self.conn.execute(sql, params)]

    def _search_identities(self, *, limit: int, **f: Any) -> list[dict[str, Any]]:
        if f["password"] or f["pwhash"]:
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if f["email"]:
            value = f["email"].lower()
            clauses.append("email LIKE ? ESCAPE '\\'" if f["partial"] else "email = ?")
            params.append(f"%{_like(value)}%" if f["partial"] else value)
        if f["domain"]:
            value = f["domain"].lower().lstrip("@")
            clauses.append("email LIKE ? ESCAPE '\\'")
            params.append(f"%@{_like(value)}" if not f["partial"] else f"%{_like(value)}%")
        if f["phone"]:
            candidates = _phone_candidates(f["phone"])
            placeholders = " OR ".join("phone = ?" for _ in candidates)
            clauses.append(f"({placeholders})")
            params.extend(sorted(candidates))
        if f["username"]:
            value = f["username"].lower()
            clauses.append("username LIKE ? ESCAPE '\\'" if f["partial"] else "username = ?")
            params.append(f"%{_like(value)}%" if f["partial"] else value)
        if f["name"]:
            if f["partial"]:
                value = f["name"].strip()
                ids = self._fts_ids(value, max(limit, 100) * 2)
                if ids:
                    clauses.append("id IN (" + ",".join("?" for _ in ids) + ")")
                    params.extend(ids)
                else:
                    # Token prefix found nothing: fall back to a real substring scan.
                    clauses.append("name LIKE ? ESCAPE '\\'")
                    params.append(f"%{_like(value)}%")
            else:
                clauses.append("name = ?")
                params.append(f["name"].strip())
        if f["source"]:
            clauses.append("source = ?")
            params.append(f["source"])
        if f["query"]:
            q = f["query"].strip()
            if q.startswith("@"):
                clauses.append("email LIKE ? ESCAPE '\\'")
                params.append(f"%@{_like(q[1:].lower())}")
            elif is_email(q):
                clauses.append("email = ?")
                params.append(q.lower())
            elif f["partial"]:
                ids = self._fts_ids(q, max(limit, 100) * 2)
                if ids:
                    clauses.append(
                        "(id IN (" + ",".join("?" for _ in ids) + ")"
                        " OR email LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\')"
                    )
                    params.extend(ids)
                    like = f"%{_like(q.lower())}%"
                    params.extend([like, like])
                else:
                    like = f"%{_like(q.lower())}%"
                    clauses.append("(email LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\')")
                    params.extend([like, like, like])
            else:
                candidates = _phone_candidates(q) if re.fullmatch(r"[+\d][\d\s().-]{5,20}", q) else set()
                parts = ["email = ?", "username = ?", "name = ?"]
                qparams: list[Any] = [q.lower(), q, q]
                if candidates:
                    parts.extend("phone = ?" for _ in candidates)
                    qparams.extend(sorted(candidates))
                clauses.append("(" + " OR ".join(parts) + ")")
                params.extend(qparams)
        sql = """SELECT id, email, username, name, NULL AS password, NULL AS pw_sha1,
                        NULL AS pwhash, NULL AS hash_type, phone, source, context
                 FROM identities"""
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY (name IS NOT NULL) DESC, id DESC LIMIT ?"
        params.append(limit)
        return [dict(row) for row in self.conn.execute(sql, params)]

    def pivot(self, password: str, limit: int = 200) -> list[dict[str, Any]]:
        return self.search(password=password, limit=limit)

    def stats(self) -> dict[str, Any]:
        total = self.conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        identity_total = (
            self.conn.execute("SELECT COUNT(*) FROM identities").fetchone()[0]
            if self.has_identities
            else 0
        )
        emails = self.conn.execute("SELECT COUNT(DISTINCT email) FROM records WHERE email IS NOT NULL").fetchone()[0]
        if self.has_identities:
            emails = self.conn.execute(
                """SELECT COUNT(*) FROM (
                       SELECT email FROM records WHERE email IS NOT NULL
                       UNION SELECT email FROM identities WHERE email IS NOT NULL)"""
            ).fetchone()[0]
        creds = self.conn.execute(
            "SELECT COUNT(*) FROM records WHERE password IS NOT NULL OR pwhash IS NOT NULL"
        ).fetchone()[0]
        phones = self.conn.execute(
            "SELECT COUNT(DISTINCT phone) FROM records WHERE phone IS NOT NULL"
        ).fetchone()[0]
        if self.has_identities:
            phones = self.conn.execute(
                """SELECT COUNT(*) FROM (
                       SELECT phone FROM records WHERE phone IS NOT NULL
                       UNION SELECT phone FROM identities WHERE phone IS NOT NULL)"""
            ).fetchone()[0]
        domains = self.conn.execute("SELECT COUNT(DISTINCT domain) FROM records WHERE domain IS NOT NULL").fetchone()[0]
        files = self.conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        by_source: dict[str, dict[str, Any]] = {}
        for row in self.conn.execute(
            "SELECT source, COUNT(*) c, COUNT(DISTINCT email) e FROM records GROUP BY source"
        ):
            by_source[row[0]] = {"source": row[0], "records": row[1], "emails": row[2], "identities": 0}
        if self.has_identities:
            for row in self.conn.execute(
                "SELECT source, COUNT(*) c FROM identities GROUP BY source"
            ):
                entry = by_source.setdefault(
                    row[0], {"source": row[0], "records": 0, "emails": 0, "identities": 0}
                )
                entry["identities"] = row[1]
        per_source = sorted(
            by_source.values(),
            key=lambda row: row["records"] + row["identities"],
            reverse=True,
        )[:50]
        top_passwords = [
            {"password": row[0], "count": row[1]}
            for row in self.conn.execute(
                "SELECT password, COUNT(*) c FROM records WHERE password IS NOT NULL GROUP BY password ORDER BY c DESC LIMIT 20"
            )
        ]
        top_domains = [
            {"domain": row[0], "count": row[1]}
            for row in self.conn.execute(
                "SELECT domain, COUNT(*) c FROM records WHERE domain IS NOT NULL GROUP BY domain ORDER BY c DESC LIMIT 20"
            )
        ]
        return {
            "db": str(self.path),
            "db_bytes": self._db_size(),
            "records": total,
            "identities": identity_total,
            "emails": emails,
            "credentials": creds,
            "phones": phones,
            "domains": domains,
            "files": files,
            "sources": per_source,
            "top_passwords": top_passwords,
            "top_domains": top_domains,
        }

    def sources(self) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        for row in self.conn.execute(
            """SELECT r.source,
                      COUNT(*) records,
                      COUNT(DISTINCT r.email) emails,
                      (SELECT MAX(f.ingested_at) FROM files f WHERE f.source = r.source) ingested
               FROM records r GROUP BY r.source"""
        ):
            merged[row[0]] = dict(row) | {"identities": 0}
        if self.has_identities:
            for row in self.conn.execute(
                """SELECT i.source,
                          COUNT(*) identities,
                          (SELECT MAX(f.ingested_at) FROM files f WHERE f.source = i.source) ingested
                   FROM identities i GROUP BY i.source"""
            ):
                entry = merged.setdefault(
                    row[0], {"source": row[0], "records": 0, "emails": 0, "ingested": row[2], "identities": 0}
                )
                entry["identities"] = row[1]
                if row[2]:
                    entry["ingested"] = row[2]
        rows = list(merged.values())
        rows.sort(key=lambda r: (r.get("records") or 0) + (r.get("identities") or 0), reverse=True)
        return rows

    def ensure_identity_indexes(self) -> None:
        if not self.has_identities:
            return
        # Building indexes over tens of millions of rows: keep the page cache
        # modest and let SQLite spill sorted runs to disk instead of swapping.
        self.conn.execute("PRAGMA temp_store=FILE")
        self.conn.execute("PRAGMA cache_size=-131072")
        for statement in (
            "CREATE INDEX IF NOT EXISTS idx_identities_phone ON identities(phone)",
            "CREATE INDEX IF NOT EXISTS idx_identities_name ON identities(name)",
            "CREATE INDEX IF NOT EXISTS idx_identities_email ON identities(email)",
            "CREATE INDEX IF NOT EXISTS idx_identities_source ON identities(source)",
        ):
            self.conn.execute(statement)
        self.conn.commit()

    def ensure_identity_fts(
        self,
        progress: Callable[[int, int, int], None] | None = None,
        chunk_size: int = 200_000,
    ) -> int:
        if not self.has_identities:
            return 0
        if not self.has_fts:
            self.conn.execute(
                """CREATE VIRTUAL TABLE IF NOT EXISTS identities_fts USING fts5(
                       name,
                       content='identities',
                       content_rowid='id',
                       tokenize='unicode61 remove_diacritics 2'
                   )"""
            )
            self.has_fts = True
        last = self.conn.execute("SELECT COALESCE(MAX(id), 0) FROM identities").fetchone()[0]
        start = self._fts_max_id()
        if start >= last:
            return 0
        # Building over tens of millions of names: spill to disk, not swap.
        self.conn.execute("PRAGMA temp_store=FILE")
        added = 0
        cursor = start
        while cursor < last:
            upper = min(cursor + chunk_size, last)
            rows = self.conn.execute(
                "SELECT id, name FROM identities WHERE id > ? AND id <= ? AND name IS NOT NULL",
                (cursor, upper),
            ).fetchall()
            if rows:
                self.conn.executemany(
                    "INSERT INTO identities_fts(rowid, name) VALUES (?, ?)",
                    ((row[0], row[1]) for row in rows),
                )
                added += len(rows)
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('fts_max_id', ?)",
                (str(upper),),
            )
            self.conn.commit()
            cursor = upper
            if progress:
                progress(cursor, last, added)
        return added

    def _fts_max_id(self) -> int:
        row = self.conn.execute("SELECT value FROM meta WHERE key = 'fts_max_id'").fetchone()
        try:
            return int(row[0]) if row else 0
        except (TypeError, ValueError):
            return 0

    def _fts_ids(self, value: str, limit: int) -> list[int]:
        if not self.has_fts:
            return []
        terms = re.findall(r"[^\W_]+", value, re.UNICODE)[:8]
        if not terms:
            return []
        match = " AND ".join(f'"{term}"*' for term in terms)
        try:
            rows = self.conn.execute(
                "SELECT rowid FROM identities_fts WHERE identities_fts MATCH ? LIMIT ?",
                (match, max(1, min(limit, 5000))),
            ).fetchall()
        except sqlite3.OperationalError:
            return []
        return [row[0] for row in rows]

    def optimize(self, progress: Callable[[int, int, int], None] | None = None) -> int:
        self.ensure_identity_indexes()
        added = self.ensure_identity_fts(progress)
        self.conn.execute("PRAGMA optimize")
        self.conn.execute("ANALYZE")
        self.conn.commit()
        return added


def _like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _phone_candidates(value: str) -> set[str]:
    digits = re.sub(r"[^\d+]", "", value)
    candidates = {digits, digits.lstrip("+")}
    bare = digits.lstrip("+")
    if len(bare) > 10:
        candidates.add(bare[-10:])
    if len(bare) == 10:
        candidates.add("39" + bare)
        candidates.add("+39" + bare)
    return candidates
