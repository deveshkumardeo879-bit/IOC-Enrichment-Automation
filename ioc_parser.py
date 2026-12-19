import re
import ipaddress
from urllib.parse import urlparse


def detect_ioc_type(ioc):
    ioc = ioc.strip()

    if not ioc:
        return "INVALID"

    # IP address
    try:
        ipaddress.ip_address(ioc)
        return "IP"
    except ValueError:
        pass

    # File hashes
    if re.fullmatch(r"[a-fA-F0-9]{32}", ioc):
        return "MD5"

    if re.fullmatch(r"[a-fA-F0-9]{40}", ioc):
        return "SHA1"

    if re.fullmatch(r"[a-fA-F0-9]{64}", ioc):
        return "SHA256"

    # URL
    parsed = urlparse(ioc)

    if parsed.scheme in ("http", "https") and parsed.hostname:
        return "URL"

    # Domain
    domain_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    if re.fullmatch(domain_pattern, ioc):
        return "DOMAIN"

    return "INVALID"