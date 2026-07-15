# checkers/headers_checker.py
# Responsible for fetching HTTP headers and checking security headers.
# Returns a list of findings (dicts). Nothing else.

import requests

SECURITY_HEADERS = {
    "Content-Security-Policy":   "High",
    "Strict-Transport-Security": "High",
    "X-Frame-Options":           "Medium",
    "X-Content-Type-Options":    "Low",
    "Referrer-Policy":           "Low",
    "Permissions-Policy":        "Low",
}


def fetch_headers(url):
    """
    Sends a GET request to the URL and returns the response headers.
    Returns None if the request fails.
    """
    try:
        response = requests.get(url, timeout=10, allow_redirects=True)
        return response.headers
    except requests.exceptions.RequestException as e:
        print(f"Error fetching URL: {e}")
        return None
        # The 6 headers we check and their severity if missing


def check_headers(url):
    """
    Main function called by main.py
    Fetches headers and checks each security header.
    Returns a list of finding dicts.
    """
    findings = []

    headers = fetch_headers(url)

    if headers is None:
        return findings  # Return empty list if fetch failed

    for header_name, severity in SECURITY_HEADERS.items():

        if header_name not in headers:
            # Header is completely missing
            finding = {
                "check_name": header_name,
                "status": "missing",
                "raw_value": None,
                "severity": severity
            }
            findings.append(finding)

        else:
            # Header is present - record it as a pass (we don't add passes to findings)
            pass

    return findings

