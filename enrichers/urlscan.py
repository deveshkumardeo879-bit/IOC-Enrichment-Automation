import requests
from config import URLSCAN_API_KEY


def check_urlscan(url):

    if not URLSCAN_API_KEY:
        return {"status": "API key unavailable"}

    api_url = "https://urlscan.io/api/v1/search/"

    headers = {
        "API-Key": URLSCAN_API_KEY
    }

    params = {
        "q": f"page.url:{url}"
    }

    try:
        response = requests.get(
            api_url,
            headers=headers,
            params=params,
            timeout=20
        )

        if response.status_code == 200:

            results = response.json().get("results", [])

            if results:
                result = results[0]

                return {
                    "status": "success",
                    "result_url": result.get("result"),
                    "scan_date": result.get("task", {}).get("time"),
                    "verdict": result.get("verdicts", {})
                }

            return {"status": "no results"}

        return {
            "status": "error",
            "http_code": response.status_code
        }

    except requests.RequestException:
        return {"status": "connection error"}