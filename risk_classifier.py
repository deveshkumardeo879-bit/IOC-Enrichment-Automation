def calculate_risk(vt, abuse):

    vt_stats = vt.get("analysis_stats") or {}

    malicious = vt_stats.get("malicious", 0)
    suspicious = vt_stats.get("suspicious", 0)

    abuse_score = abuse.get("abuse_score")

    # High risk
    if malicious > 0:
        return "HIGH"

    if abuse_score is not None and abuse_score >= 75:
        return "HIGH"

    # Medium risk
    if suspicious > 0:
        return "MEDIUM"

    if abuse_score is not None and abuse_score >= 25:
        return "MEDIUM"

    # Low risk only when usable results exist
    if vt.get("status") == "success" or abuse_score is not None:
        return "LOW"

    return "UNKNOWN"