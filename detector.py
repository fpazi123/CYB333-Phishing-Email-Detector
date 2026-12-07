import re
import csv
from pathlib import Path
from urllib.parse import urlparse
from email.utils import parseaddr

# Words commonly found in phishing emails
URGENT_WORDS = [
    "urgent", "immediately", "act now",
    "account suspended", "final warning",
    "within 24 hours"
]

SENSITIVE_WORDS = [
    "verify your password", "enter your password",
    "credit card", "social security number",
    "payment information", "bank account details"
]

# Analyze an email and calculate its risk score
def analyze_email(content):
    score = 0
    reasons = []
    text = content.lower()

    if any(word in text for word in URGENT_WORDS):
        score += 2
        reasons.append("Urgent or threatening language")

    if any(word in text for word in SENSITIVE_WORDS):
        score += 3
        reasons.append("Request for sensitive information")

    # Check URLs for suspicious patterns
    urls = re.findall(r'https?://[^\s<>"]+', content)

    for url in urls:
        parsed = urlparse(url)
        host = parsed.hostname or ""

        if parsed.scheme == "http":
            score += 1
            reasons.append("Unencrypted HTTP link")

        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            score += 2
            reasons.append("URL uses an IP address")

        if host.count("-") >= 2 or "@" in parsed.netloc:
            score += 2
            reasons.append("Unusual URL pattern")

    # Check for sender name and domain mismatch
    sender = re.search(r"^From:\s*(.+)$", content, re.MULTILINE)

    if sender:
        name, address = parseaddr(sender.group(1))
        domain = address.split("@")[-1].lower()

        trusted_brands = {
            "paypal": "paypal.com",
            "amazon": "amazon.com",
            "microsoft": "microsoft.com",
            "apple": "apple.com"
        }

        for brand, expected in trusted_brands.items():
            if brand in name.lower():
                if domain != expected and not domain.endswith("." + expected):
                    score += 3
                    reasons.append("Sender name and domain mismatch")

    # Classify the email based on its score
    if score >= 5:
        risk = "HIGH"
    elif score >= 2:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return score, risk, reasons


# Analyze all sample emails and generate a CSV report
def main():
    folder = Path(__file__).resolve().parent / "sample_emails"
    report = folder.parent / "report.csv"

    print("PHISHING EMAIL DETECTOR")
    print("=" * 40)

    with report.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["Email", "Score", "Risk", "Reasons"])

        for email in sorted(folder.glob("*.txt")):
            content = email.read_text(encoding="utf-8")
            score, risk, reasons = analyze_email(content)

            explanation = "; ".join(reasons) or "No indicators detected"

            print(f"\nEmail: {email.name}")
            print(f"Score: {score}")
            print(f"Risk: {risk}")
            print(f"Reasons: {explanation}")

            writer.writerow([email.name, score, risk, explanation])

    print("\nReport saved to report.csv")


if __name__ == "__main__":
    main()
