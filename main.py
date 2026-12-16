#!/usr/bin/env python3
"""
DNS and WHOIS Information Gathering
For authorized domains and passive, publicly available information only.
"""

import argparse
import json
import re
from datetime import date, datetime
from pathlib import Path

import dns.resolver
import dns.exception
import whois


DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def normalize_domain(value: str) -> str:
    domain = value.strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0].split(":")[0].rstrip(".")
    if not domain or "." not in domain or " " in domain:
        raise ValueError("Please enter a valid domain, e.g. example.com")
    return domain


def json_safe(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def lookup_dns(domain: str):
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    results = {}
    for record_type in DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, record_type, raise_on_no_answer=False)
            if answers.rrset is None:
                results[record_type] = {
                    "status": "Unavailable",
                    "records": [],
                    "note": "No answer returned for this record type."
                }
            else:
                records = [answer.to_text() for answer in answers]
                results[record_type] = {
                    "status": "Available",
                    "records": records,
                    "note": ""
                }
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            results[record_type] = {
                "status": "Unavailable", "records": [],
                "note": "The domain or requested record was not found."
            }
        except dns.resolver.NoNameservers:
            results[record_type] = {
                "status": "Unavailable", "records": [],
                "note": "No responding DNS nameserver was available."
            }
        except (dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            results[record_type] = {
                "status": "Unavailable", "records": [],
                "note": "DNS query timed out."
            }
        except Exception as exc:
            results[record_type] = {
                "status": "Error", "records": [],
                "note": f"{type(exc).__name__}: {exc}"
            }
    return results


def lookup_whois(domain: str):
    try:
        data = whois.whois(domain)
        if not data:
            return {"status": "Unavailable", "note": "No WHOIS data returned.", "fields": {}}

        fields = {}
        for key in [
            "domain_name", "registrar", "creation_date", "expiration_date",
            "updated_date", "name_servers", "status", "emails", "org", "country"
        ]:
            value = getattr(data, key, None)
            if value not in (None, "", []):
                fields[key] = json_safe(value)

        return {
            "status": "Available" if fields else "Unavailable",
            "note": "" if fields else "WHOIS response contained no usable fields.",
            "fields": fields
        }
    except Exception as exc:
        return {
            "status": "Unavailable",
            "note": f"WHOIS lookup could not be completed: {type(exc).__name__}: {exc}",
            "fields": {}
        }


def analyze_results(dns_data, whois_data):
    observations = []

    for record_type, result in dns_data.items():
        if result["status"] != "Available":
            observations.append(
                f"{record_type} record: {result['status']} - {result['note']}"
            )

    dns_ns = {
        item.rstrip(".").lower()
        for item in dns_data.get("NS", {}).get("records", [])
    }
    whois_ns_raw = whois_data.get("fields", {}).get("name_servers", [])
    if isinstance(whois_ns_raw, str):
        whois_ns_raw = [whois_ns_raw]
    whois_ns = {
        str(item).rstrip(".").lower()
        for item in whois_ns_raw
        if item
    }

    if dns_ns and whois_ns and dns_ns != whois_ns:
        observations.append(
            "Nameserver inconsistency: DNS NS records and WHOIS nameservers do not match exactly."
        )
    elif not dns_ns:
        observations.append("Nameserver comparison skipped: DNS NS records are unavailable.")
    elif not whois_ns:
        observations.append("Nameserver comparison skipped: WHOIS nameserver data is unavailable.")
    else:
        observations.append("Nameserver comparison: DNS and WHOIS nameservers match.")

    if not whois_data.get("fields"):
        observations.append("WHOIS information is missing or could not be retrieved.")

    if not observations:
        observations.append("No missing or inconsistent information was detected.")

    return observations


def write_reports(domain, dns_data, whois_data, observations, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_domain = domain.replace(".", "_")
    json_path = output_dir / f"{safe_domain}_report_{timestamp}.json"
    txt_path = output_dir / f"{safe_domain}_report_{timestamp}.txt"

    report = {
        "domain": domain,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "dns_records": dns_data,
        "whois": whois_data,
        "analysis": observations
    }
    json_path.write_text(json.dumps(report, indent=4, ensure_ascii=False), encoding="utf-8")

    lines = [
        "=" * 64,
        "DNS AND WHOIS INFORMATION GATHERING REPORT",
        "=" * 64,
        f"Domain: {domain}",
        f"Generated: {report['generated_at']}",
        "",
        "DNS RECORDS",
        "-" * 64
    ]
    for record_type, result in dns_data.items():
        lines.append(f"\n{record_type} - {result['status']}")
        if result["records"]:
            lines.extend(f"  • {record}" for record in result["records"])
        if result["note"]:
            lines.append(f"  Note: {result['note']}")

    lines.extend(["", "WHOIS INFORMATION", "-" * 64])
    if whois_data["fields"]:
        for key, value in whois_data["fields"].items():
            lines.append(f"{key}: {value}")
    else:
        lines.append(f"Unavailable: {whois_data['note']}")

    lines.extend(["", "ANALYSIS / OBSERVATIONS", "-" * 64])
    lines.extend(f"{index}. {item}" for index, item in enumerate(observations, 1))
    lines.extend(["", "Note: Missing records are not necessarily errors; some domains do not use every record type.", ""])
    txt_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, txt_path


def print_results(domain, dns_data, whois_data, observations):
    print("\n" + "=" * 64)
    print("       DNS AND WHOIS INFORMATION GATHERING")
    print("=" * 64)
    print(f"Domain: {domain}")

    print("\n[1] DNS LOOKUP")
    for record_type, result in dns_data.items():
        print(f"\n{record_type} - {result['status']}")
        for record in result["records"]:
            print(f"  {record}")
        if result["note"]:
            print(f"  Note: {result['note']}")

    print("\n[2] WHOIS LOOKUP")
    if whois_data["fields"]:
        for key, value in whois_data["fields"].items():
            print(f"{key}: {value}")
    else:
        print(whois_data["note"])

    print("\n[3] ANALYSIS")
    for index, item in enumerate(observations, 1):
        print(f"{index}. {item}")


def main():
    parser = argparse.ArgumentParser(
        description="Collect public DNS and WHOIS information for an authorized domain."
    )
    parser.add_argument("domain", help="Domain to look up, e.g. example.com")
    parser.add_argument("--output", default="reports", help="Folder for generated reports")
    args = parser.parse_args()

    try:
        domain = normalize_domain(args.domain)
    except ValueError as exc:
        parser.error(str(exc))

    print(f"\nCollecting publicly available information for: {domain}")
    dns_data = lookup_dns(domain)
    whois_data = lookup_whois(domain)
    observations = analyze_results(dns_data, whois_data)
    print_results(domain, dns_data, whois_data, observations)

    json_path, txt_path = write_reports(
        domain, dns_data, whois_data, observations, args.output
    )
    print("\n[4] REPORTS SAVED")
    print(f"JSON: {json_path}")
    print(f"TXT : {txt_path}")
    print("\nDone. Use this tool only for domains you own or are authorized to investigate.")


if __name__ == "__main__":
    main()
