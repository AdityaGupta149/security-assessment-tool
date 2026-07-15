# engine/risk_engine.py
# Takes all findings from all checkers.
# Adds OWASP mapping, description, and recommendation to each finding.
# Returns the final Risk Register as a list of enriched finding dicts.


# This is the knowledge base — maps each check name to its
# OWASP category, description, and fix recommendation.
FINDING_DETAILS = {
    "Content-Security-Policy": {
        "owasp": "A05 - Security Misconfiguration",
        "description": "Content-Security-Policy header is missing. This allows attackers to inject malicious scripts (XSS) into the page.",
        "recommendation": "Add a Content-Security-Policy header. Start with: default-src 'self'"
    },
    "Strict-Transport-Security": {
        "owasp": "A02 - Cryptographic Failures",
        "description": "HSTS header is missing. Browsers may connect over plain HTTP, exposing users to downgrade attacks.",
        "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "X-Frame-Options": {
        "owasp": "A05 - Security Misconfiguration",
        "description": "X-Frame-Options is missing. The site can be embedded in iframes, enabling clickjacking attacks.",
        "recommendation": "Add: X-Frame-Options: DENY or SAMEORIGIN"
    },
    "X-Content-Type-Options": {
        "owasp": "A05 - Security Misconfiguration",
        "description": "X-Content-Type-Options is missing. Browsers may misinterpret file types, enabling MIME sniffing attacks.",
        "recommendation": "Add: X-Content-Type-Options: nosniff"
    },
    "Referrer-Policy": {
        "owasp": "A05 - Security Misconfiguration",
        "description": "Referrer-Policy is missing. Sensitive URL information may leak to third-party sites.",
        "recommendation": "Add: Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
        "owasp": "A05 - Security Misconfiguration",
        "description": "Permissions-Policy is missing. Browser features like camera and microphone are not explicitly restricted.",
        "recommendation": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()"
    },
    "HTTPS Not Used": {
        "owasp": "A02 - Cryptographic Failures",
        "description": "The site does not use HTTPS. All data is transmitted in plain text and can be intercepted.",
        "recommendation": "Enable HTTPS and obtain a valid TLS certificate."
    },
    "Weak TLS Version": {
        "owasp": "A02 - Cryptographic Failures",
        "description": "The server supports a weak TLS version (1.0 or 1.1) which has known vulnerabilities.",
        "recommendation": "Disable TLS 1.0 and 1.1. Support only TLS 1.2 and TLS 1.3."
    },
    "TLS Connection Failed": {
        "owasp": "A02 - Cryptographic Failures",
        "description": "Could not establish a TLS connection. The certificate may be invalid or expired.",
        "recommendation": "Check your SSL certificate validity and server TLS configuration."
    },
}


def get_owasp_for_cookie(check_name):
    """
    Cookie findings have dynamic names (they include the cookie name).
    This function detects what type of cookie finding it is and
    returns the right OWASP details.
    """
    if "Secure flag" in check_name:
        return {
            "owasp": "A02 - Cryptographic Failures",
            "description": "A cookie is missing the Secure flag. It may be transmitted over plain HTTP.",
            "recommendation": "Add the Secure flag to all cookies that store sensitive data."
        }
    elif "HttpOnly" in check_name:
        return {
            "owasp": "A07 - Identification and Authentication Failures",
            "description": "A cookie is missing the HttpOnly flag. JavaScript can read this cookie, enabling XSS-based session theft.",
            "recommendation": "Add the HttpOnly flag to all session and authentication cookies."
        }
    elif "SameSite" in check_name:
        return {
            "owasp": "A07 - Identification and Authentication Failures",
            "description": "A cookie is missing the SameSite attribute. It may be sent with cross-site requests, enabling CSRF attacks.",
            "recommendation": "Add SameSite=Strict or SameSite=Lax to all cookies."
        }
    return None


def analyze_findings(all_findings):
    """
    Main function called by main.py.
    Takes the combined findings list from all checkers.
    Enriches each finding with OWASP mapping, description, recommendation.
    Returns the final Risk Register.
    """
    risk_register = []

    for finding in all_findings:
        check_name = finding["check_name"]

        # Look up details from our knowledge base
        details = FINDING_DETAILS.get(check_name)

        # If not found directly, check if it's a cookie finding
        if details is None:
            details = get_owasp_for_cookie(check_name)

        # If still not found, use a generic fallback
        if details is None:
            details = {
                "owasp": "A05 - Security Misconfiguration",
                "description": "A security misconfiguration was detected.",
                "recommendation": "Review and fix this configuration."
            }

        # Build the enriched finding — combine original + details
        enriched = {
            "check_name": finding["check_name"],
            "status": finding["status"],
            "severity": finding["severity"],
            "owasp": details["owasp"],
            "description": details["description"],
            "recommendation": details["recommendation"]
        }

        risk_register.append(enriched)

    return risk_register


