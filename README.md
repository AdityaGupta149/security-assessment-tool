# Automated Website Security Assessment Tool

A Python-based security assessment tool that performs passive security checks on websites, maps findings to OWASP Top 10, generates a structured Risk Register, and produces a professional PDF report with AI-powered executive summaries.

Built as a practical GRC (Governance, Risk, and Compliance) project to demonstrate real-world security assessment workflows.

---

## What It Does

Given any website URL, the tool automatically:

1. Checks for missing or weak **HTTP security headers**
2. Validates **HTTPS/TLS configuration**
3. Inspects **cookie security flags**
4. Assigns **severity levels** (High / Medium / Low) to each finding
5. Maps every finding to the relevant **OWASP Top 10 category**
6. Generates a structured **Risk Register**
7. Produces a professional **PDF security report**
8. Uses a **local LLM (Qwen3 via Ollama)** to generate an AI-written executive summary for non-technical stakeholders

---

## Security Checks Performed

### HTTP Security Headers
| Header | Severity if Missing |
|---|---|
| Content-Security-Policy (CSP) | High |
| Strict-Transport-Security (HSTS) | High |
| X-Frame-Options | Medium |
| X-Content-Type-Options | Low |
| Referrer-Policy | Low |
| Permissions-Policy | Low |

### TLS/HTTPS
- HTTPS availability check
- TLS version validation (flags TLS 1.0 and 1.1 as weak)
- Certificate connectivity check

### Cookie Security
- Secure flag
- HttpOnly flag
- SameSite attribute

---

## OWASP Top 10 Mapping

Every finding is mapped to the relevant OWASP Top 10 (2021) category:

- **A02 - Cryptographic Failures** — Missing HSTS, weak TLS, insecure cookies
- **A05 - Security Misconfiguration** — Missing security headers
- **A07 - Identification and Authentication Failures** — Cookie flag issues

---

## Project Architecture

```
security_tool/
│
├── main.py                    # Orchestrator — runs all modules in sequence
│
├── checkers/
│   ├── headers_checker.py     # Checks HTTP security headers
│   ├── tls_checker.py         # Checks HTTPS and TLS version
│   └── cookie_checker.py      # Checks cookie security flags
│
├── engine/
│   ├── risk_engine.py         # Assigns severity + OWASP mapping
│   └── ai_advisor.py          # LLM-powered executive summary (Ollama)
│
└── report/
    └── report_generator.py    # Generates professional PDF report
```

Each checker module returns findings in a consistent dictionary structure. The risk engine processes all findings uniformly. This separation of concerns ensures each module has one responsibility and can be extended independently.

---

## Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.x |
| HTTP Requests | `requests` |
| TLS Inspection | `ssl`, `socket` |
| PDF Generation | `fpdf2` |
| AI Summary | Qwen3:4b via Ollama (local LLM) |
| Version Control | Git / GitHub |

---

## Sample Output

### Terminal
```
============================================================
  Automated Website Security Assessment Tool
============================================================

Enter the website URL to scan: https://example.com

Starting scan for: https://example.com

[1/3] Checking security headers...
[2/3] Checking TLS configuration...
[3/3] Checking cookie security...

Total findings: 6
Analyzing risks...
Generating AI summary...
Generating PDF report...

Scan complete. Report saved as 'security_report.pdf'
============================================================
```

### Risk Register (Sample)
| Finding | Severity | OWASP Category | Recommendation |
|---|---|---|---|
| Missing Content-Security-Policy | High | A05 - Security Misconfiguration | Add CSP header: default-src 'self' |
| Missing HSTS | High | A02 - Cryptographic Failures | Add HSTS with max-age=31536000 |
| Missing X-Frame-Options | Medium | A05 - Security Misconfiguration | Add X-Frame-Options: DENY |
| Cookie missing HttpOnly | Medium | A07 - Auth Failures | Add HttpOnly flag to session cookies |

---

## How to Run

### Prerequisites
- Python 3.8+
- Ollama installed and running with Qwen3:4b model

### Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/security-assessment-tool.git
cd security-assessment-tool

# Install dependencies
pip install requests fpdf2

# Install and start Ollama (for AI summary)
ollama pull qwen3:4b
ollama serve
```

### Run the Tool

```bash
python main.py
```

Enter any URL when prompted:
```
Enter the website URL to scan: https://example.com
```

The tool will generate `security_report.pdf` in the same directory.

---

## Key Concepts Demonstrated

- **GRC (Governance, Risk, and Compliance)** — Automated compliance checking against web security best practices
- **OWASP Top 10** — Real-world vulnerability classification framework
- **Risk Register** — Structured finding documentation used in professional security assessments
- **Passive Security Assessment** — Non-destructive, read-only checks with no impact on the target
- **Separation of Concerns** — Modular architecture where each module has a single responsibility
- **AI-Assisted Reporting** — LLM integration for automated executive summary generation
- **Local LLM Deployment** — Privacy-preserving AI using Ollama instead of cloud APIs

---

## Tested On

- https://example.com — Baseline test (all headers missing)
- https://hackazon.trackflaw.com — Vulnerable test site; 
  9 findings detected (3 High, 3 Medium, 3 Low), Score: 10/100
- https://google.com — Real-world cookie security findings

---

## Future Enhancements

- Security score (0–100) based on findings
- REST API layer using FastAPI
- Multi-URL batch scanning from a file
- JSON export alongside PDF
- Scan history and comparison between runs
- React frontend dashboard

---

## Relevance to Security Roles

This project directly demonstrates skills relevant to:
- **GRC Analyst** — Risk register generation, compliance mapping, remediation guidance
- **Security Engineer** — Automated scanning, structured output, modular tool design
- **Security Analyst** — OWASP mapping, vulnerability triage, professional reporting

---

*Built by Aditya — B.Tech Computer Science (Cyber Security), 4th Year*