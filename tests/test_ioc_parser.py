import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ioc_parser import detect_ioc_type


def test_ipv4():
    assert detect_ioc_type("8.8.8.8") == "IP"


def test_ipv6():
    assert detect_ioc_type("2001:4860:4860::8888") == "IP"


def test_domain():
    assert detect_ioc_type("google.com") == "DOMAIN"


def test_url():
    assert detect_ioc_type("https://example.com") == "URL"


def test_md5():
    assert detect_ioc_type(
        "d41d8cd98f00b204e9800998ecf8427e"
    ) == "MD5"


def test_sha1():
    assert detect_ioc_type("a" * 40) == "SHA1"


def test_sha256():
    assert detect_ioc_type("a" * 64) == "SHA256"


def test_invalid():
    assert detect_ioc_type("invalid_indicator") == "INVALID"


def test_empty():
    assert detect_ioc_type("") == "INVALID"