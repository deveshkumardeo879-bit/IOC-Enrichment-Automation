import csv
from datetime import datetime, timezone
from pathlib import Path

from ioc_parser import detect_ioc_type
from risk_classifier import calculate_risk

from enrichers.virustotal import check_virustotal
from enrichers.abuseipdb import check_abuseipdb
from enrichers.urlscan import check_urlscan


BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "input" / "iocs.txt"
REPORT_DIR = BASE_DIR / "reports"


def enrich_ioc(ioc):

    print(f"\nChecking IOC: {ioc}")

    ioc_type = detect_ioc_type(ioc)

    if ioc_type == "INVALID":
        print("Invalid IOC. Skipping.")
        return None

    # VirusTotal lookup
    try:
        vt = check_virustotal(ioc, ioc_type)
    except Exception as error:
        vt = {
            "status": "error",
            "message": str(error)
        }

    # AbuseIPDB lookup
    if ioc_type == "IP":
        try:
            abuse = check_abuseipdb(ioc)
        except Exception as error:
            abuse = {
                "status": "error",
                "message": str(error)
            }
    else:
        abuse = {
            "status": "not applicable"
        }

    # URLscan lookup
    if ioc_type == "URL":
        try:
            urlscan = check_urlscan(ioc)
        except Exception as error:
            urlscan = {
                "status": "error",
                "message": str(error)
            }
    else:
        urlscan = {
            "status": "not applicable"
        }

    # Calculate risk
    risk = calculate_risk(vt, abuse)

    vt_stats = vt.get("analysis_stats") or {}

    # Prepare report
    result = {
        "IOC": ioc,
        "Type": ioc_type,

        "VT_Status": vt.get("status"),
        "VT_Reputation": vt.get("reputation"),
        "VT_Malicious": vt_stats.get("malicious"),
        "VT_Suspicious": vt_stats.get("suspicious"),
        "VT_Harmless": vt_stats.get("harmless"),
        "VT_Undetected": vt_stats.get("undetected"),

        "AbuseIPDB_Status": abuse.get("status"),
        "Abuse_Score": abuse.get("abuse_score"),
        "Abuse_Reports": abuse.get("total_reports"),
        "Country": abuse.get("country"),
        "ISP": abuse.get("isp"),

        "URLscan_Status": urlscan.get("status"),

        "Risk": risk,

        "Checked_At": datetime.now(
            timezone.utc
        ).isoformat()
    }

    print(f"Type: {ioc_type}")
    print(f"Risk: {risk}")

    return result


def generate_csv_report(results):

    REPORT_DIR.mkdir(exist_ok=True)

    filename = (
        "ioc_report_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".csv"
    )

    report_path = REPORT_DIR / filename

    if not results:
        print("No results available for CSV export.")
        return

    with open(
        report_path,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=results[0].keys()
        )

        writer.writeheader()
        writer.writerows(results)

    print("\n================================")
    print("IOC ENRICHMENT COMPLETED")
    print("Total IOCs:", len(results))
    print("Report:", report_path)
    print("================================")


def main():

    print("\n================================")
    print(" IOC ENRICHMENT AUTOMATION")
    print(" Threat Intelligence Scanner")
    print("================================")

    if not INPUT_FILE.exists():
        print("Error: input/iocs.txt not found.")
        return

    with open(
        INPUT_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        iocs = [
            line.strip()
            for line in file
            if line.strip()
        ]

    if not iocs:
        print("No IOCs found in input file.")
        return

    results = []

    for ioc in iocs:

        result = enrich_ioc(ioc)

        if result:
            results.append(result)

    generate_csv_report(results)


if __name__ == "__main__":
    main()