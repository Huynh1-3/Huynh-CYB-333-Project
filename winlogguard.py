"""
winlogguard.py

WinLogGuard reads a CSV export of Windows security event log entries and
flags activity that may point to an attack. It checks for three things:

  1. Repeated failed logons (Event ID 4625) followed by a successful logon
     (Event ID 4624) for the same account, within a short time window.
  2. A cleared security log (Event ID 1102), which attackers use to hide
     their tracks.
  3. A PowerShell script block (Event ID 4104) that contains a keyword
     commonly seen in malicious scripts, such as IEX or DownloadString.

Each finding is written to a CSV file and a simple HTML report, sorted
by severity so the most serious findings are easy to find first.

Usage:
    python winlogguard.py --input sample_logs/sample_events.csv

See README.md for how to export a real CSV from Windows Event Viewer.
"""

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta

# How many failed logons in a row, for the same account, count as
# "repeated" before a following success is treated as suspicious.
FAILED_LOGON_THRESHOLD = 3

# How close together the failed logons and the following success have
# to be (in minutes) to be considered part of the same event.
TIME_WINDOW_MINUTES = 10

# Keywords that commonly show up in malicious PowerShell one-liners.
# This is not a complete list, just enough to demonstrate the rule.
SUSPICIOUS_POWERSHELL_KEYWORDS = [
    "downloadstring",
    "invoke-expression",
    "iex",
    "-enc",
    "frombase64string",
    "bypass",
]

DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


def load_events(csv_path):
    """
    Read the exported event log CSV and return a list of event dictionaries.

    The CSV is expected to have these columns (see export_logs.ps1):
        TimeCreated, EventID, Account, SourceIP, LogName, Message

    Any blank SourceIP or Message is fine; not every event type has them.
    """
    events = []

    with open(csv_path, newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)

        for row in reader:
            try:
                row["TimeCreated"] = datetime.strptime(row["TimeCreated"], DATE_FORMAT)
            except ValueError:
                # Skip rows where the timestamp doesn't parse. This keeps
                # one bad row from crashing the whole run.
                print(f"[WARNING] Could not read timestamp on row: {row}")
                continue

            row["EventID"] = int(row["EventID"])
            events.append(row)

    # Sort by time so the later rules can assume events are in order.
    events.sort(key=lambda e: e["TimeCreated"])
    return events


def check_failed_then_successful_logons(events):
    """
    Rule 1: for each account, look for FAILED_LOGON_THRESHOLD or more
    failed logons (4625) followed by a successful logon (4624) for the
    same account, all within TIME_WINDOW_MINUTES of each other.
    """
    findings = []
    failed_logons_by_account = defaultdict(list)

    for event in events:
        account = event.get("Account", "").strip()
        if not account:
            continue

        if event["EventID"] == 4625:
            failed_logons_by_account[account].append(event)

        elif event["EventID"] == 4624:
            recent_failures = [
                failure
                for failure in failed_logons_by_account[account]
                if event["TimeCreated"] - failure["TimeCreated"]
                <= timedelta(minutes=TIME_WINDOW_MINUTES)
            ]

            if len(recent_failures) >= FAILED_LOGON_THRESHOLD:
                findings.append({
                    "time": event["TimeCreated"],
                    "account": account,
                    "source_ip": event.get("SourceIP", ""),
                    "rule": "Repeated failed logons followed by success",
                    "severity": "High",
                    "detail": (
                        f"{len(recent_failures)} failed logon(s) for "
                        f"'{account}' within {TIME_WINDOW_MINUTES} minutes, "
                        f"then a successful logon."
                    ),
                })

            # Whether or not this triggered a finding, a success resets
            # the count for that account.
            failed_logons_by_account[account] = []

    return findings


def check_cleared_logs(events):
    """
    Rule 2: flag every occurrence of Event ID 1102, which Windows logs
    when the security audit log is cleared.
    """
    findings = []

    for event in events:
        if event["EventID"] == 1102:
            findings.append({
                "time": event["TimeCreated"],
                "account": event.get("Account", ""),
                "source_ip": event.get("SourceIP", ""),
                "rule": "Security log cleared",
                "severity": "High",
                "detail": "Event ID 1102: the security audit log was cleared.",
            })

    return findings


def check_suspicious_powershell(events):
    """
    Rule 3: flag Event ID 4104 (PowerShell script block logging) entries
    whose message contains one of the SUSPICIOUS_POWERSHELL_KEYWORDS.
    """
    findings = []

    for event in events:
        if event["EventID"] != 4104:
            continue

        message = event.get("Message", "").lower()
        matched_keywords = [
            keyword for keyword in SUSPICIOUS_POWERSHELL_KEYWORDS
            if keyword in message
        ]

        if matched_keywords:
            findings.append({
                "time": event["TimeCreated"],
                "account": event.get("Account", ""),
                "source_ip": event.get("SourceIP", ""),
                "rule": "Suspicious PowerShell script block",
                "severity": "Medium",
                "detail": (
                    f"Event ID 4104 script block contained: "
                    f"{', '.join(matched_keywords)}"
                ),
            })

    return findings


# Used to sort findings so the most serious ones appear first in the report.
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def run_all_rules(events):
    """Run every detection rule and return one combined, sorted list."""
    findings = []
    findings += check_failed_then_successful_logons(events)
    findings += check_cleared_logs(events)
    findings += check_suspicious_powershell(events)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["time"]))
    return findings


def write_csv_report(findings, output_path):
    """Write the findings to a CSV file."""
    with open(output_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["Time", "Account", "Source IP", "Rule", "Severity", "Detail"])

        for finding in findings:
            writer.writerow([
                finding["time"].strftime(DATE_FORMAT),
                finding["account"],
                finding["source_ip"],
                finding["rule"],
                finding["severity"],
                finding["detail"],
            ])

    print(f"[INFO] CSV report written to {output_path}")


def write_html_report(findings, output_path):
    """Write the findings to a simple, readable HTML file."""
    severity_colors = {"High": "#d9534f", "Medium": "#f0ad4e", "Low": "#5bc0de"}

    rows_html = ""
    for finding in findings:
        color = severity_colors.get(finding["severity"], "#777777")
        rows_html += f"""
        <tr>
            <td>{finding['time'].strftime(DATE_FORMAT)}</td>
            <td>{finding['account']}</td>
            <td>{finding['source_ip']}</td>
            <td>{finding['rule']}</td>
            <td style="color: {color}; font-weight: bold;">{finding['severity']}</td>
            <td>{finding['detail']}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>WinLogGuard Findings Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 2em; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #cccccc; padding: 8px; text-align: left; }}
        th {{ background-color: #333333; color: white; }}
    </style>
</head>
<body>
    <h1>WinLogGuard Findings Report</h1>
    <p>Total findings: {len(findings)}</p>
    <table>
        <tr>
            <th>Time</th>
            <th>Account</th>
            <th>Source IP</th>
            <th>Rule</th>
            <th>Severity</th>
            <th>Detail</th>
        </tr>
        {rows_html}
    </table>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as html_file:
        html_file.write(html)

    print(f"[INFO] HTML report written to {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="WinLogGuard: flag suspicious activity in a Windows event log export."
    )
    parser.add_argument(
        "--input", required=True,
        help="Path to the exported event log CSV file."
    )
    parser.add_argument(
        "--output-dir", default=".",
        help="Directory to write the CSV and HTML reports to (default: current directory)."
    )
    args = parser.parse_args()

    print(f"[INFO] Loading events from {args.input} ...")
    events = load_events(args.input)
    print(f"[INFO] Loaded {len(events)} events.")

    findings = run_all_rules(events)
    print(f"[INFO] {len(findings)} finding(s) detected.")

    write_csv_report(findings, f"{args.output_dir}/findings_report.csv")
    write_html_report(findings, f"{args.output_dir}/findings_report.html")


if __name__ == "__main__":
    main()
