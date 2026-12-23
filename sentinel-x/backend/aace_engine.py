 
def evaluate_access(risk_score, verified=False):

    if risk_score >= 75:
        return {
            "access": "BLOCK",
            "verification_required": True,
            "reason": "Critical security risk"
        }

    elif risk_score >= 50:
        return {
            "access": "RESTRICT",
            "verification_required": True,
            "reason": "High security risk"
        }

    elif risk_score >= 25 and not verified:
        return {
            "access": "REAUTHENTICATE",
            "verification_required": True,
            "reason": "Additional verification required"
        }

    return {
        "access": "ALLOW",
        "verification_required": False,
        "reason": "Trust conditions satisfied"
    }
