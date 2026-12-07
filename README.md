# Phishing Email Detector

CYB333 Security Automation
Student: Filipe Pazi

## Project Overview

This project is a Python-based phishing email detector
that analyzes sample email files for common phishing
indicators and assigns a risk score to each message.

## Features

- Detects urgent or threatening language
- Identifies requests for sensitive information
- Checks URLs for suspicious patterns
- Detects selected sender name and domain mismatches
- Classifies emails as low, medium, or high risk
- Automatically generates a CSV report

## Requirements

Python 3.9 or newer.
No external Python libraries are required.

## How to Run

Run the following command from the project folder:

    python3 detector.py

The program analyzes all text files in the
sample_emails folder and generates report.csv.

## Risk Classification

- LOW: 0-1 points
- MEDIUM: 2-4 points
- HIGH: 5 or more points

## Testing

The project includes five fictional sample emails
covering legitimate, phishing, suspicious,
false positive, and false negative scenarios.

## Limitations

The detector uses predefined rules and keywords.
Legitimate emails may be flagged because of urgent
language, while some phishing emails may go undetected.

The program does not verify domain reputation,
authenticate senders, or inspect linked websites.

## AI Assistance

ChatGPT assisted with project planning, Python code
generation, test case development, and documentation.

## Ethical Considerations

All testing uses fictional sample emails.
The program does not access live email accounts,
collect credentials, or visit suspicious websites.

This project is intended for educational purposes.
