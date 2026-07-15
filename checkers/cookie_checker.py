# checkers/cookie_checker.py
# Checks cookies returned by the server for missing security flags.
# Returns a list of finding dicts — same structure as other checkers.

import requests


def check_cookies(url):
    """
    Main function called by main.py.
    Fetches the URL and inspects cookies in the response.
    Returns a list of finding dicts.
    """
    findings = []

    try:
        response = requests.get(url, timeout=10, allow_redirects=True)
        cookies = response.cookies  # All cookies returned by the server
    except requests.exceptions.RequestException as e:
        print(f"Cookie check error: {e}")
        return findings

    # If no cookies were returned, nothing to check
    if not cookies:
        return findings

    for cookie in cookies:

        # Check 1: Secure flag
        if not cookie.secure:
            findings.append({
                "check_name": f"Cookie '{cookie.name}' missing Secure flag",
                "status": "missing",
                "raw_value": None,
                "severity": "High"
            })

        # Check 2: HttpOnly flag
        # requests library stores this in cookie._rest
        has_httponly = "HttpOnly" in cookie._rest
        if not has_httponly:
            findings.append({
                "check_name": f"Cookie '{cookie.name}' missing HttpOnly flag",
                "status": "missing",
                "raw_value": None,
                "severity": "Medium"
            })

        # Check 3: SameSite attribute
        has_samesite = "SameSite" in cookie._rest
        if not has_samesite:
            findings.append({
                "check_name": f"Cookie '{cookie.name}' missing SameSite attribute",
                "status": "missing",
                "raw_value": None,
                "severity": "Medium"
            })

    return findings


