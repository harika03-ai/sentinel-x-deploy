import sqlite3
import secrets
from datetime import datetime
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

DATABASE_NAME = "sentinel.db"
password_hasher = PasswordHasher()


def get_connection():
    connection = sqlite3.connect(DATABASE_NAME, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


def initialize_device_table():
    connection = get_connection()

    try:
        connection.execute("PRAGMA journal_mode = WAL")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS trusted_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                device_name TEXT NOT NULL,
                device_token_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                revoked INTEGER DEFAULT 0
            )
        """)

        connection.commit()
    finally:
        connection.close()


def register_trusted_device(username, device_name):
    token = secrets.token_urlsafe(32)
    token_hash = password_hasher.hash(token)

    connection = get_connection()

    try:
        connection.execute("""
            INSERT INTO trusted_devices
            (username, device_name, device_token_hash, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            device_name,
            token_hash,
            datetime.now().isoformat()
        ))

        connection.commit()
    finally:
        connection.close()

    return token


def is_trusted_device(username, device_name, token):
    if not token:
        return False

    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT device_token_hash
            FROM trusted_devices
            WHERE username = ?
            AND device_name = ?
            AND revoked = 0
        """, (username, device_name)).fetchall()
    finally:
        connection.close()

    for row in rows:
        try:
            if password_hasher.verify(row["device_token_hash"], token):
                return True
        except (VerifyMismatchError, VerificationError):
            continue

    return False