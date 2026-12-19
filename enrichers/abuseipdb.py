import requests
from config import ABUSEIPDB_API_KEY


def check_abuseipdb(ip):

    if not ABUSEIPDB_API_KEY:
        return {"status": "API key missing"}

    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=20
        )

        if response.status_code == 200:
            data = response.json()["data"]

            return {
                "status": "success",
                "abuse_score": data.get("abuseConfidenceScore"),
                "total_reports": data.get("totalReports"),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "last_reported": data.get("lastReportedAt")
            }

        return {
            "status": "error",
            "http_code": response.status_code
        }

    except requests.RequestException:
        return {"status": "connection error"}

    except (ValueError, KeyError):
        return {"status": "invalid API response"}