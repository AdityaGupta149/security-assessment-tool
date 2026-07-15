from checkers.headers_checker import check_headers
from checkers.tls_checker import check_tls
from checkers.cookie_checker import check_cookies
from engine.risk_engine import analyze_findings
from engine.ai_advisor import get_ai_summary
from report.report_generator import generate_report
import json


def get_url_from_user():
    url = input("\nEnter the website URL to scan (e.g. https://example.com): ").strip()
    if not url.startswith("http://") and not url.startswith("https://"):
        print("Invalid URL. Please include http:// or https://")
        return None
    return url


def calculate_score(risk_register):
    score = 100
    for finding in risk_register:
        severity = finding.get("severity", "Low")
        if severity == "High":
            score -= 15
        elif severity == "Medium":
            score -= 10
        elif severity == "Low":
            score -= 5
    return max(0, score)


def get_score_label(score):
    if score >= 80:
        return "Good"
    elif score >= 60:
        return "Moderate"
    elif score >= 40:
        return "Poor"
    else:
        return "Critical"


def save_json(url, risk_register, score, filename="security_report.json"):
    output = {
        "url": url,
        "security_score": score,
        "score_label": get_score_label(score),
        "total_findings": len(risk_register),
        "findings": risk_register
    }
    with open(filename, "w") as f:
        json.dump(output, f, indent=2)
    print(f"JSON report saved: {filename}")


def main():
    print("=" * 60)
    print("  Automated Website Security Assessment Tool")
    print("=" * 60)

    url = get_url_from_user()
    if not url:
        return

    print(f"\nStarting scan for: {url}\n")

    print("[1/3] Checking security headers...")
    header_findings = check_headers(url)

    print("[2/3] Checking TLS configuration...")
    tls_findings = check_tls(url)

    print("[3/3] Checking cookie security...")
    cookie_findings = check_cookies(url)

    all_findings = header_findings + tls_findings + cookie_findings
    print(f"\nTotal findings: {len(all_findings)}")

    print("Analyzing risks...")
    risk_register = analyze_findings(all_findings)

    score = calculate_score(risk_register)
    label = get_score_label(score)
    print(f"Security Score: {score}/100 — {label}")

    print("Generating AI executive summary...")
    ai_summary = get_ai_summary(url, risk_register)

    print("Saving JSON report...")
    save_json(url, risk_register, score)

    print("Generating PDF report...")
    generate_report(url, risk_register, score, label, ai_summary)

    print("\nScan complete.")
    print(f"Security Score : {score}/100 — {label}")
    print(f"PDF Report     : security_report.pdf")
    print(f"JSON Report    : security_report.json")
    print("=" * 60)


if __name__ == "__main__":
    main()