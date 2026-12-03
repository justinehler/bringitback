#!/usr/bin/env python3
"""Regenerates the SQLite deleted-record fixtures used by tests/pro_pack.rs.

Run from anywhere: python3 -I make_sqlite_fixtures.py
Writes deleted_rows.db, and wal_deleted.db + wal_deleted.db-wal, next to
this script. The data is deterministic; only SQLite's own layout decisions
(which are stable for a given SQLite version) affect the bytes.
"""
import os
import shutil
import sqlite3
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def fill(conn):
    conn.execute(
        "CREATE TABLE contacts (id INTEGER PRIMARY KEY, name TEXT NOT NULL, "
        "email TEXT, age INTEGER, balance REAL, avatar BLOB)"
    )
    conn.execute(
        'CREATE TABLE "messages" (id INTEGER PRIMARY KEY AUTOINCREMENT, '
        "sender TEXT, body TEXT, sent_at INTEGER, CHECK (length(body) > 0))"
    )
    for i in range(1, 21):
        conn.execute(
            "INSERT INTO contacts VALUES (?,?,?,?,?,?)",
            (
                i,
                f"Contact {i:02d}",
                f"person{i:02d}@example.com",
                20 + i,
                i * 10.25,
                bytes([i] * 4),
            ),
        )
    for i in range(1, 401):
        conn.execute(
            "INSERT INTO messages (sender, body, sent_at) VALUES (?,?,?)",
            (
                f"sender{i % 7}",
                f"Message number {i:03d}: the quick brown fox jumps over the lazy dog",
                1_700_000_000 + i * 60,
            ),
        )
    conn.commit()


def delete(conn):
    # Scattered rows inside a live leaf page (freeblocks / unallocated).
    conn.execute("DELETE FROM contacts WHERE id IN (3, 4, 9, 15)")
    # A long range spanning several whole pages (freelist pages).
    conn.execute("DELETE FROM messages WHERE id BETWEEN 120 AND 260")
    conn.commit()


def main():
    db = os.path.join(HERE, "deleted_rows.db")
    if os.path.exists(db):
        os.remove(db)
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA page_size = 4096")
    conn.execute("PRAGMA secure_delete = OFF")
    conn.execute("PRAGMA auto_vacuum = NONE")
    conn.execute("PRAGMA journal_mode = DELETE")
    fill(conn)
    delete(conn)
    conn.close()

    # WAL variant: copy the database and its -wal while the connection is
    # still open, so the deletion lives only in WAL frames.
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "w.db")
        conn = sqlite3.connect(src)
        conn.execute("PRAGMA page_size = 4096")
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA wal_autocheckpoint = 0")
        fill(conn)
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        # Rows 21-23 only ever exist in WAL frames; 22 is then deleted.
        for i in (21, 22, 23):
            conn.execute(
                "INSERT INTO contacts VALUES (?,?,?,?,?,?)",
                (i, f"Wal Contact {i}", f"wal{i}@example.org", 40 + i, -1.5 * i, None),
            )
        conn.commit()
        conn.execute("DELETE FROM contacts WHERE id IN (5, 6, 7, 22)")
        conn.commit()
        shutil.copyfile(src, os.path.join(HERE, "wal_deleted.db"))
        shutil.copyfile(src + "-wal", os.path.join(HERE, "wal_deleted.db-wal"))
        conn.close()


if __name__ == "__main__":
    main()
