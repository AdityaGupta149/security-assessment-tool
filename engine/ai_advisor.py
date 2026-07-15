# engine/ai_advisor.py
# Sends scan findings to a local Ollama LLM and gets back
# an AI-generated executive summary of the security assessment.

import requests
import json

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "qwen3:4b"


def build_prompt(url, risk_register):
    """
    Builds a clear, structured prompt from the risk register.
    The better the prompt, the better the AI output.
    """
    findings_text = ""
    for i, f in enumerate(risk_register, start=1):
        findings_text += (
            f"{i}. {f['check_name']}\n"
            f"   Severity: {f['severity']}\n"
            f"   OWASP: {f['owasp']}\n"
            f"   Description: {f['description']}\n\n"
        )

    prompt = f"""You are a professional cybersecurity analyst writing a report for a non-technical manager.

A security scan was performed on: {url}

The following security issues were found:

{findings_text}

Write a concise executive summary with exactly three paragraphs:
1. Overall security posture of the website based on these findings.
2. The top 3 most critical issues and why they must be fixed first.
3. The potential business impact if these issues are left unresolved.

Use simple, clear language. Do not use bullet points. Do not repeat the findings verbatim.
Keep the entire summary under 200 words.
/no_think"""

    return prompt


def get_ai_summary(url, risk_register):
    """
    Main function called by main.py
    Sends findings to Ollama and returns the AI summary as a string.
    Returns a fallback message if Ollama is unavailable.
    """
    prompt = build_prompt(url, risk_register)

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False
    }

    try:
        print("Generating AI summary (this may take 20-30 seconds)...")
        response = requests.post(OLLAMA_URL, json=payload, timeout=120)
        response.raise_for_status()

        data = response.json()
        summary = data.get("response", "").strip()

        if not summary:
            return "AI summary could not be generated."

        return summary

    except requests.exceptions.ConnectionError:
        return "AI summary unavailable: Ollama is not running."
    except requests.exceptions.Timeout:
        return "AI summary unavailable: Request timed out."
    except Exception as e:
        return f"AI summary unavailable: {str(e)}"

