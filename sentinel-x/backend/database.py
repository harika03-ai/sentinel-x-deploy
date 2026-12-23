
import sqlite3

DATABASE_NAME = "sentinel.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            device TEXT NOT NULL,
            os TEXT,
            time TEXT,
            risk_score INTEGER,
            action TEXT,
            reasons TEXT,
            access TEXT,
            verification_required INTEGER DEFAULT 0,
            access_reason TEXT
        )
    """)

    existing_columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(security_events)"
        ).fetchall()
    }

    if "access" not in existing_columns:
        connection.execute(
            "ALTER TABLE security_events ADD COLUMN access TEXT"
        )

    if "verification_required" not in existing_columns:
        connection.execute(
            "ALTER TABLE security_events ADD COLUMN verification_required INTEGER DEFAULT 0"
        )

    if "access_reason" not in existing_columns:
        connection.execute(
            "ALTER TABLE security_events ADD COLUMN access_reason TEXT"
        )

    connection.commit()
    connection.close()


def save_event(event):
    connection = get_connection()

    connection.execute("""
        INSERT INTO security_events
        (
            username, device, os, time,
            risk_score, action, reasons,
            access, verification_required, access_reason
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event["username"],
        event["device"],
        event["os"],
        event["time"],
        event["risk_score"],
        event["action"],
        ", ".join(event["reasons"]),
        event.get("access", event["action"]),
        int(event.get("verification_required", False)),
        event.get("reason", "Legacy risk-engine decision")
    ))

    connection.commit()
    connection.close()


def get_all_events():
    connection = get_connection()

    rows = connection.execute("""
        SELECT * FROM security_events
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    events = []

    for row in rows:
        event = dict(row)

        if not event.get("access"):
            event["access"] = event.get("action", "UNKNOWN")

        event["verification_required"] = bool(
            event.get("verification_required", 0)
        )

        events.append(event)

    return events
