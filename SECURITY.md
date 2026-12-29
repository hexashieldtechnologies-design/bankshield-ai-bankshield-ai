# Security Policy

bankshield-ai is a **defensive prototype** that runs on synthetic data only.

## Defensive use only
- Do not use this project to attack, scan, probe, or test any real bank,
  payment system, or third-party service.
- No real customer data, account numbers, PAN/Aadhaar, or credentials should
  ever be entered into this prototype.
- Any real-world pilot must happen only through a bank's own authorised
  channels.

## Reporting a vulnerability in this prototype
Open a private security advisory on the GitHub repository, or contact the
maintainer through the profile. Please do not include real banking data,
live scam links, or personal information in reports — synthetic examples only.

## Secrets
Secrets belong in a local `.env` file (see `.env.example`), never in code,
commits, issues, or screenshots.
