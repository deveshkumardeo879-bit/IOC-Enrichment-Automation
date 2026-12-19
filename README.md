# IOC Enrichment Automation

### Automated Threat Intelligence & IOC Analysis using Python

A Python-based cybersecurity automation tool that enriches Indicators of Compromise (IOCs) using multiple threat intelligence platforms and generates structured CSV security reports.

## Project Overview

Security analysts often need to investigate suspicious indicators across multiple threat intelligence platforms.

This project automates that process by collecting intelligence, identifying IOC types, calculating risk levels and generating consolidated reports.

## Features

- Automatic IOC type detection.
- IPv4 and IPv6 identification.
- Domain and URL identification.
- MD5, SHA1 and SHA256 hash detection.
- VirusTotal API integration.
- AbuseIPDB API integration.
- URLscan.io search integration (API access pending).
- Automated risk classification.
- CSV report generation.
- Secure API key configuration.
- Automated testing using Pytest.
- Error handling for API requests.

## Technologies Used

- Python
- REST APIs
- Requests
- Python-dotenv
- CSV
- Pytest
- Git and GitHub

## Architecture

IOC Input → IOC Validation → IOC Type Detection → Threat Intelligence Enrichment → Risk Classification → CSV Report

## Project Structure

```text
IOC-Enrichment-Automation/
│
├── enrichers/
│   ├── virustotal.py
│   ├── abuseipdb.py
│   └── urlscan.py
│
├── input/
│   └── iocs.txt
│
├── reports/
│
├── tests/
│   └── test_ioc_parser.py
│
├── main.py
├── config.py
├── ioc_parser.py
├── risk_classifier.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

## Installation

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd IOC-Enrichment-Automation
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Configure API keys in a local `.env` file.

## Usage

Add indicators to:

```text
input/iocs.txt
```

Run:

```bash
python main.py
```

The application generates a timestamped CSV report inside the reports directory.

## Testing

Run:

```bash
python -m pytest -v
```

Current test result: 9 passed.

## Security

- API keys are stored in environment variables.
- API credentials must never be committed to GitHub.
- The application performs threat intelligence lookups.
- Suspicious files are not executed.
- Suspicious URLs are not automatically visited.

## Limitations

- URLscan API key access is currently pending.
- Threat intelligence results depend on provider availability and API limits.
- Risk classification is an initial heuristic and should not replace analyst investigation.

## Future Improvements

- Concurrent IOC enrichment.
- JSON report generation.
- Advanced threat scoring.
- Interactive dashboard.
- Additional threat intelligence providers.
- Expanded API integration tests.

## Author

Developed as a cybersecurity automation and threat intelligence portfolio project.