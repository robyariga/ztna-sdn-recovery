"""Create a local lab identity using the controller's PBKDF2 format."""

import argparse
import base64
import getpass
import hashlib
import secrets
import sqlite3
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("username")
    parser.add_argument("--role", required=True)
    parser.add_argument("--department", required=True)
    args = parser.parse_args()
    password = getpass.getpass("New lab password: ")
    if len(password) < 12:
        parser.error("use at least 12 characters for the lab password")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120_000, 32)
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    with sqlite3.connect(args.database) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='users'").fetchone():
            db.executescript(schema)
        db.execute(
            "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
            (args.username, base64.b64encode(digest).decode(),
             base64.b64encode(salt).decode(), args.role, args.department),
        )
        db.execute("INSERT INTO devices VALUES (?, ?, ?)", ("h1", "byod", args.username))


if __name__ == "__main__":
    main()
