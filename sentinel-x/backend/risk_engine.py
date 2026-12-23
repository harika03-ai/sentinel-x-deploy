
def calculate_risk(event):
    risk = 0
    reasons = []

    if not event.get("trusted_device", False):
        risk += 25
        reasons.append("New device detected")

    if event.get("unusual_location", False):
        risk += 15
        reasons.append("Unusual location")

    if event.get("failed_logins", 0) >= 5:
        risk += 25
        reasons.append("Multiple failed logins")

    if event.get("suricata_alert", False):
        risk += 40
        reasons.append("Suricata threat alert")

    if event.get("suspicious_traffic", False):
        risk += 20
        reasons.append("Suspicious network traffic")

    risk = min(risk, 100)

    if risk < 25:
        action = "ALLOW"
    elif risk < 50:
        action = "MONITOR"
    elif risk < 75:
        action = "RESTRICT_AND_REAUTHENTICATE"
    else:
        action = "BLOCK"

    return {
        "risk_score": risk,
        "action": action,
        "reasons": reasons
    }
