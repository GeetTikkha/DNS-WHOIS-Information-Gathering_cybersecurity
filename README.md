# DNS and WHOIS Information Gathering

A beginner-friendly Python mini project that collects publicly available DNS records and WHOIS registration details for a domain you own or are authorized to investigate.

## Features

- DNS lookup: A, AAAA, MX, NS, TXT, CNAME and SOA records
- WHOIS lookup: registrar, registration/expiry/update dates, nameservers, status and other available fields
- Analysis of unavailable records and comparison of DNS and WHOIS nameservers
- Automatic TXT and JSON report generation
- Handles missing records, timeouts and lookup errors

## Requirements

- Python 3.9 or newer
- Internet connection
- A domain you own or are authorized to investigate

## Installation

Open a terminal in this project folder and run:

```bash
python -m pip install -r requirements.txt
```

## Run

```bash
python main.py example.com
```

Replace `example.com` with your own authorized domain.

To choose a different report folder:

```bash
python main.py example.com --output my_reports
```

Reports are saved in the `reports/` folder by default.

## Project structure

```text
DNS_WHOIS_Information_Gathering/
├── main.py
├── requirements.txt
├── README.md
└── reports/
    └── .gitkeep
```

## How it works

1. The user enters a domain name.
2. The program queries a DNS resolver for selected record types.
3. The program requests publicly available WHOIS registration information.
4. It checks which records or WHOIS fields could not be retrieved.
5. It compares DNS NS records with WHOIS nameservers when both are available.
6. It saves the collected results and observations in TXT and JSON reports.

## Important notes

- Some record types may legitimately be absent. An unavailable record is not automatically a security problem.
- WHOIS services may redact information, rate-limit requests, or return incomplete results.
- DNS and WHOIS nameserver values can differ temporarily because of propagation, formatting, or registry data updates.
- This is a passive information-gathering project. It does not scan ports, exploit systems, or attempt unauthorized access.
- Use it only for domains you own or have explicit permission to investigate.

## Learning outcomes

- Understand common DNS record types
- Learn how domain registration information is retrieved
- Use Python libraries and exception handling
- Convert lookup results into structured JSON and readable TXT reports
- Perform basic consistency checks on public domain information
