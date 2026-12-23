
import sqlite3
from datetime import datetime

DATABASE = "sentinel.db"


def initialize_threat_memory():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_memory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            device TEXT,
            risk_score INTEGER,
            action TEXT,
            reasons TEXT,
            event_time TEXT
        )
    """)

    conn.commit()
    conn.close()


def remember_threat(username, device, risk_score, action, reasons):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO threat_memory
        (username, device, risk_score, action, reasons, event_time)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        username,
        device,
        risk_score,
        action,
        reasons,
        datetime.now().isoformat()
    ))

    conn.commit()
    conn.close()


def get_threat_history(username):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT device, risk_score, action, reasons, event_time
        FROM threat_memory
        WHERE username = ?
        ORDER BY id DESC
    """, (username,))

    rows = cursor.fetchall()
    conn.close()

    return [
        {
            "device": row[0],
            "risk_score": row[1],
            "action": row[2],
            "reasons": row[3],
            "event_time": row[4]
        }
        for row in rows
    ]


def get_threat_insights(username):
    history = get_threat_history(username)

    if not history:
        return {
            "username": username,
            "total_events": 0,
            "suspicious_events": 0,
            "repeated_threat": False,
            "risk_trend": "NO_DATA",
            "message": "No previous security events found"
        }

    suspicious = [
        event for event in history
        if event["risk_score"] >= 25
    ]

    device_counts = {}

    for event in suspicious:
        device = event["device"]
        device_counts[device] = device_counts.get(device, 0) + 1

    repeated_devices = [
        device for device, count in device_counts.items()
        if count >= 2
    ]

    repeated_threat = (
        len(suspicious) >= 2 or len(repeated_devices) > 0
    )

    if len(history) >= 2:
        latest_risk = history[0]["risk_score"]
        previous_risk = history[1]["risk_score"]

        if latest_risk > previous_risk:
            risk_trend = "INCREASING"
        elif latest_risk < previous_risk:
            risk_trend = "DECREASING"
        else:
            risk_trend = "STABLE"
    else:
        risk_trend = "INSUFFICIENT_DATA"

    return {
        "username": username,
        "total_events": len(history),
        "suspicious_events": len(suspicious),
        "repeated_threat": repeated_threat,
        "repeated_devices": repeated_devices,
        "risk_trend": risk_trend,
        "latest_risk_score": history[0]["risk_score"],
        "message": (
            "Repeated suspicious activity detected"
            if repeated_threat
            else "No repeated suspicious activity detected"
        )
    }
