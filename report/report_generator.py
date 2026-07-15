from fpdf import FPDF
from datetime import datetime
import unicodedata

SEVERITY_COLORS = {
    "High":   (220, 53, 69),
    "Medium": (255, 165, 0),
    "Low":    (40, 167, 69),
}

SCORE_COLORS = {
    "Good":     (40, 167, 69),
    "Moderate": (255, 165, 0),
    "Poor":     (220, 53, 69),
    "Critical": (150, 0, 0),
}

def clean_text(text):
    if text is None:
        return ""

    text = str(text)

    replacements = {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
        "\u2022": "*",
        "\u2026": "...",
        "\u2713": "[OK]",
        "\u2714": "[OK]",
        "\u2717": "[X]",
        "\u274c": "[X]"
    }

    for old, new in replacements.items():
        text = text.replace(old, new)

    text = unicodedata.normalize("NFKD", text)
    text = text.encode("latin-1", "ignore").decode("latin-1")

    return text


class SecurityReport(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.set_fill_color(30, 30, 30)
        self.set_text_color(255, 255, 255)
        self.set_x(0)
        self.cell(210, 10, "Automated Website Security Assessment Tool", fill=True, align="C")
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(128, 128, 128)
        self.set_x(0)
        self.cell(210, 10, f"Page {self.page_no()} | Confidential Security Report", align="C")


def write_line(pdf, text, font="Helvetica", style="", size=10,
               color=(60,60,60), indent=15):

    text = clean_text(text)

    pdf.set_x(indent)
    pdf.set_font(font, style, size)
    pdf.set_text_color(*color)
    pdf.multi_cell(180, 6, text)

def add_title_section(pdf, url, scan_date):
    pdf.ln(4)
    write_line(pdf, "Security Assessment Report", style="B", size=18, color=(30,30,30))
    pdf.ln(2)
    write_line(pdf, f"Target URL: {url}", size=10, color=(80,80,80))
    write_line(pdf, f"Scan Date:  {scan_date}", size=10, color=(80,80,80))
    pdf.ln(8)


def add_score_section(pdf, score, label):
    write_line(pdf, "Security Score", style="B", size=13, color=(30,30,30))
    pdf.set_draw_color(180, 180, 180)
    pdf.line(15, pdf.get_y(), 195, pdf.get_y())
    pdf.ln(6)

    r, g, b = SCORE_COLORS.get(label, (100, 100, 100))
    write_line(pdf, f"{score} / 100 - {label}", style="B", size=22, color=(r, g, b))
    pdf.ln(2)

    # Score explanation
    if label == "Good":
        note = "This website follows most security best practices."
    elif label == "Moderate":
        note = "This website has some security gaps that should be addressed."
    elif label == "Poor":
        note = "This website has significant security issues requiring prompt attention."
    else:
        note = "This website has critical security vulnerabilities. Immediate action required."

    write_line(pdf, note, size=10, color=(80,80,80))
    pdf.ln(8)


def add_ai_summary_section(pdf, ai_summary):
    write_line(pdf, "AI Executive Summary", style="B", size=13, color=(30,30,30))
    pdf.set_draw_color(180, 180, 180)
    pdf.line(15, pdf.get_y(), 195, pdf.get_y())
    pdf.ln(4)
    write_line(pdf, ai_summary, size=10, color=(60,60,60))
    pdf.ln(8)


def add_summary_section(pdf, risk_register):
    write_line(pdf, "Findings Overview", style="B", size=13, color=(30,30,30))
    pdf.set_draw_color(180, 180, 180)
    pdf.line(15, pdf.get_y(), 195, pdf.get_y())
    pdf.ln(4)

    counts = {"High": 0, "Medium": 0, "Low": 0}
    for f in risk_register:
        s = f.get("severity", "Low")
        if s in counts:
            counts[s] += 1

    write_line(pdf, f"Total Findings: {len(risk_register)}", size=10, color=(60,60,60))
    pdf.ln(2)

    for severity, count in counts.items():
        r, g, b = SEVERITY_COLORS[severity]
        write_line(pdf, f"{severity}: {count}", style="B", size=10, color=(r,g,b))

    pdf.ln(6)


def add_findings_section(pdf, risk_register):
    write_line(pdf, "Detailed Findings", style="B", size=13, color=(30,30,30))
    pdf.set_draw_color(180, 180, 180)
    pdf.line(15, pdf.get_y(), 195, pdf.get_y())
    pdf.ln(4)

    for i, finding in enumerate(risk_register, start=1):
        severity = finding.get("severity", "Low")
        r, g, b = SEVERITY_COLORS.get(severity, (100, 100, 100))

        write_line(pdf, f"{i}. {finding['check_name']}", style="B", size=11, color=(30,30,30))
        pdf.ln(1)
        write_line(pdf, f"Severity: {severity}", style="B", size=10, color=(r,g,b))
        pdf.ln(1)
        write_line(pdf, "OWASP Category:", style="B", size=10, color=(50,50,50))
        write_line(pdf, finding.get("owasp", "N/A"), size=10, color=(70,70,70), indent=20)
        pdf.ln(1)
        write_line(pdf, "Description:", style="B", size=10, color=(50,50,50))
        write_line(pdf, finding.get("description", "N/A"), size=10, color=(70,70,70), indent=20)
        pdf.ln(1)
        write_line(pdf, "Recommendation:", style="B", size=10, color=(50,50,50))
        write_line(pdf, finding.get("recommendation", "N/A"), size=10, color=(70,70,70), indent=20)

        pdf.ln(4)
        pdf.set_draw_color(220, 220, 220)
        pdf.line(15, pdf.get_y(), 195, pdf.get_y())
        pdf.ln(4)


def generate_report(url, risk_register, score, label, ai_summary, filename="security_report.pdf"):
    scan_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    pdf = SecurityReport(orientation="P", unit="mm", format="A4")
    pdf.set_margins(15, 15, 15)
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    add_title_section(pdf, url, scan_date)
    add_score_section(pdf, score, label)
    add_ai_summary_section(pdf, ai_summary)
    add_summary_section(pdf, risk_register)
    add_findings_section(pdf, risk_register)

    pdf.output(filename)
    print(f"PDF report saved: {filename}")