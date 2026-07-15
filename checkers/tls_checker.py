# checkers/tls_checker.py
# Checks HTTPS availability and TLS version.
# Returns a list of finding dicts — same structure as headers_checker.py

import ssl
import socket
from urllib.parse import urlparse


def get_tls_info(url):
    """
    Connects to the server and retrieves TLS version and certificate info.
    Returns a dict with tls_version and cert, or None if it fails.
    """
    try:
        # Extract just the hostname from the URL
        # e.g. "https://example.com/page" → "example.com"
        hostname = urlparse(url).hostname

        # Create a default SSL context (uses system trusted certificates)
        context = ssl.create_default_context()

        # Connect to the server on port 443 (standard HTTPS port)
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                tls_version = ssock.version()   # e.g. "TLSv1.2" or "TLSv1.3"
                cert = ssock.getpeercert()       # Certificate details
                return {
                    "tls_version": tls_version,
                    "cert": cert
                }

    except Exception as e:
        print(f"TLS check error: {e}")
        return None


def check_tls(url):
    """
    Main function called by main.py
    Returns a list of finding dicts.
    """
    findings = []

    # Check 1: Does the site use HTTPS at all?
    if not url.startswith("https://"):
        findings.append({
            "check_name": "HTTPS Not Used",
            "status": "missing",
            "raw_value": None,
            "severity": "High"
        })
        return findings  # No point checking TLS if not even on HTTPS

    # Get TLS information
    tls_info = get_tls_info(url)

    if tls_info is None:
        findings.append({
            "check_name": "TLS Connection Failed",
            "status": "missing",
            "raw_value": None,
            "severity": "High"
        })
        return findings

    # Check 2: Is the TLS version modern?
    tls_version = tls_info["tls_version"]
    weak_versions = ["TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"]

    if tls_version in weak_versions:
        findings.append({
            "check_name": "Weak TLS Version",
            "status": "weak",
            "raw_value": tls_version,
            "severity": "High"
        })
    # If TLSv1.2 or TLSv1.3 — no finding, it's fine

    return findings

