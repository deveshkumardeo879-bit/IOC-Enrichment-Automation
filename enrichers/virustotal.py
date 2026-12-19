import requests
import base64
from config import VT_API_KEY


def check_virustotal(ioc, ioc_type):

    if not VT_API_KEY:
        return {"status": "API key missing"}

    endpoints = {
        "IP": f"ip_addresses/{ioc}",
        "DOMAIN": f"domains/{ioc}",
        "MD5": f"files/{ioc}",
        "SHA1": f"files/{ioc}",
        "SHA256": f"files/{ioc}"
    }

    if ioc_type == "URL":
        encoded_url = base64.urlsafe_b64encode(
            ioc.encode()
        ).decode().rstrip("=")

        endpoint = f"urls/{encoded_url}"

    else:
        endpoint = endpoints.get(ioc_type)

    if not endpoint:
        return {"status": "unsupported IOC type"}

    api_url = f"https://www.virustotal.com/api/v3/{endpoint}"

    headers = {
        "x-apikey": VT_API_KEY
    }

    try:
        response = requests.get(
            api_url,
            headers=headers,
            timeout=20
        )

        if response.status_code == 200:

            data = response.json()["data"]["attributes"]

            return {
                "status": "success",
                "reputation": data.get("reputation"),
                "analysis_stats": data.get(
                    "last_analysis_stats", {}
                )
            }

        return {
            "status": "error",
            "http_code": response.status_code
        }

    except requests.RequestException:
        return {"status": "connection error"}

    except (ValueError, KeyError):
        return {"status": "invalid API response"}