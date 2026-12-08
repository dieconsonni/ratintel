from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from breach_store import BreachStore, parse_combo_line, parse_facebook, split_sql_values  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_facebook_identity_row(self) -> None:
        line = (
            "39330128920:100000653224758:Giuseppe:Bosco:male:::Married:"
            "IMCO Free Net S.p.A.::giuseppeboscoimco@virgilio.it:09/18/1962\r\n"
        )
        records = list(parse_facebook(io.BytesIO(line.encode())))
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec.phone, "39330128920")
        self.assertEqual(rec.name, "Giuseppe Bosco")
        self.assertEqual(rec.email, "giuseppeboscoimco@virgilio.it")
        self.assertIn("fbid 100000653224758", rec.context)

    def test_combo_email_password(self) -> None:
        rec = parse_combo_line("user@example.com:hunter2")
        assert rec is not None
        self.assertEqual(rec.email, "user@example.com")
        self.assertEqual(rec.password, "hunter2")

    def test_combo_url_user_pass(self) -> None:
        rec = parse_combo_line("https://site.tld/login:user@example.com:s3cret!")
        assert rec is not None
        self.assertEqual(rec.email, "user@example.com")
        self.assertEqual(rec.password, "s3cret!")

    def test_combo_hash_detected(self) -> None:
        digest = "5f4dcc3b5aa765d61d8327deb882cf99"
        rec = parse_combo_line(f"user@example.com:{digest}")
        assert rec is not None
        self.assertEqual(rec.pwhash, digest)
        self.assertEqual(rec.hash_type, "md5")

    def test_combo_skips_header_noise(self) -> None:
        self.assertIsNone(parse_combo_line("Username:Password"))
        self.assertIsNone(parse_combo_line("# comment: nothing"))

    def test_drupal_phpass_with_prefix(self) -> None:
        rec = parse_combo_line("a@b.example:U$S$DlsbrPtqvBG8EA.QqQ0KNGbxyz0123456789ABCDEFGHIJ")
        assert rec is not None
        self.assertEqual(rec.hash_type, "phpass")
        self.assertTrue(rec.pwhash.startswith("$S$"))

    def test_sql_values_with_parens_in_string(self) -> None:
        rows = list(split_sql_values("(1,'a(b)c','x'),(2,'d','y')"))
        self.assertEqual(rows, [["1", "a(b)c", "x"], ["2", "d", "y"]])


class StoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "test.db"
        self.store = BreachStore(self.db)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_ingest_combo_and_dedupe(self) -> None:
        path = self._write("combo.txt", "a@example.com:one\nb@example.com:two\na@example.com:one\n")
        stats = self.store.ingest(path, source="combo")
        self.assertEqual(stats.inserted, 2)
        self.assertEqual(stats.parsed, 3)
        again = self.store.ingest(path, source="combo")
        self.assertEqual(again.inserted, 0)
        self.assertEqual(again.skipped, 1)

    def test_ingest_csv_spanish_headers(self) -> None:
        path = self._write(
            "users.csv",
            "correo,clave,telefono\nana@example.com,secreta,5491155550000\n",
        )
        self.store.ingest(path, source="csv")
        rows = self.store.search(email="ana@example.com")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["password"], "secreta")
        self.assertEqual(rows[0]["phone"], "5491155550000")

    def test_ingest_json_and_kv(self) -> None:
        self._write(
            "dump.json",
            '[{"email": "j@example.com", "password": "pw1"},\n'
            ' {"email": "k@example.com", "hash": "5f4dcc3b5aa765d61d8327deb882cf99"}]\n',
        )
        self._write(
            "fragment.txt",
            '"id":"1","numero":"76971734","Correo":"l@example.com","imei":"352431100725226"\n',
        )
        self.store.ingest(self.root, source="mixed")
        self.assertEqual(len(self.store.search(email="j@example.com")), 1)
        self.assertEqual(len(self.store.search(email="k@example.com")), 1)
        phone = self.store.search(phone="76971734")
        self.assertEqual(phone[0]["email"], "l@example.com")

    def test_ingest_sql_dump(self) -> None:
        sql = (
            "CREATE TABLE `users` (\n"
            "  `id` int(11) NOT NULL,\n"
            "  `email` varchar(100) DEFAULT NULL,\n"
            "  `password` varchar(100) DEFAULT NULL\n"
            ") ENGINE=InnoDB;\n"
            "INSERT INTO `users` VALUES (1,'m@example.com','plainpw'),(2,'n@example.com','other');\n"
        )
        path = self._write("dump.sql", sql)
        self.store.ingest(path, source="sql")
        rows = self.store.search(email="m@example.com")
        self.assertEqual(rows[0]["password"], "plainpw")

    def test_search_modes(self) -> None:
        path = self._write("c.txt", "one@corp.example:pw12\nsecond@corp.example:pw12\nthird@other.example:zzz9\n")
        self.store.ingest(path, source="s")
        self.assertEqual(len(self.store.search(domain="corp.example")), 2)
        self.assertEqual(len(self.store.search(password="pw12")), 2)
        self.assertEqual(len(self.store.search("second@corp.example")), 1)
        self.assertEqual(len(self.store.search("corp.example", partial=True)), 2)
        digest = "5f4dcc3b5aa765d61d8327deb882cf99"
        self.assertEqual(self.store.search(pwhash=digest), [])

    def test_pivot(self) -> None:
        path = self._write("c.txt", "a@x.example:shared\nb@x.example:shared\nc@x.example:unique\n")
        self.store.ingest(path, source="s")
        rows = self.store.pivot("shared")
        self.assertEqual({r["email"] for r in rows}, {"a@x.example", "b@x.example"})

    def test_skips_binary_and_partial(self) -> None:
        (self.root / "blob.bin").write_bytes(b"\x00\x01\x02" * 1000)
        (self.root / "file.txt.part").write_text("a@b.example:c\n", encoding="utf-8")
        stats = self.store.ingest(self.root, source="s")
        self.assertEqual(stats.inserted, 0)

    def test_stats_and_sources(self) -> None:
        path = self._write("c.txt", "a@x.example:pw12\n")
        self.store.ingest(path, source="alpha")
        stats = self.store.stats()
        self.assertEqual(stats["records"], 1)
        self.assertEqual(stats["emails"], 1)
        self.assertEqual(self.store.sources()[0]["source"], "alpha")

    def test_hash_column_written(self) -> None:
        path = self._write("c.txt", "a@x.example:pw12\n")
        self.store.ingest(path, source="s")
        row = self.store.conn.execute("SELECT pw_sha1 FROM records").fetchone()
        self.assertEqual(row[0], hashlib.sha1(b"pw12").hexdigest())
        self.assertEqual(self.store.search(pwhash=row[0])[0]["email"], "a@x.example")

    def test_ingest_identity_rows_and_phone_lookup(self) -> None:
        path = self._write(
            "people.txt",
            "39330128920:100000653224758:Giuseppe:Bosco:male:Milan, Italy:::"
            "IMCO::giuseppeboscoimco@virgilio.it:09/18/1962\n",
        )
        stats = self.store.ingest(path, source="fb")
        self.assertEqual(stats.inserted, 1)
        self.assertEqual(self.store.search(phone="39330128920")[0]["name"], "Giuseppe Bosco")
        self.assertEqual(len(self.store.search(phone="+39330128920")), 1)
        self.assertEqual(self.store.search(name="Giuseppe Bosco", partial=False)[0]["phone"], "39330128920")
        self.assertEqual(len(self.store.search(name="Bosco", partial=True)), 1)
        self.assertEqual(self.store.search(email="giuseppeboscoimco@virgilio.it")[0]["name"], "Giuseppe Bosco")
        self.assertEqual(stats.duplicates, 0)


if __name__ == "__main__":
    unittest.main()
