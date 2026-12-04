# WinLogGuard

WinLogGuard is a small Python tool that reads an exported Windows security
event log and automatically flags activity that may point to an attack. It
was built for CYB333: Security Automation as an example of turning a slow,
manual log review into something repeatable and automated.

## Repository

```
git clone https://github.com/Huynh1-3/Huynh-CYB-333-Project.git
cd Huynh-CYB-333-Project
```

## Features

- Flags repeated failed logons (Event ID 4625) followed by a successful
  logon (Event ID 4624) for the same account within a 10 minute window.
- Flags a cleared security log (Event ID 1102), a common way attackers
  cover their tracks.
- Flags suspicious PowerShell script blocks (Event ID 4104) containing a
  keyword commonly seen in malicious one-liners, such as `IEX` or
  `DownloadString`.
- Tracks each account's events separately, so activity from one account
  is never mixed into another account's detection.
- Exports every finding to both a CSV file and a styled HTML report,
  sorted with the most severe findings first.
- Includes a PowerShell export script so the whole pipeline, from a real
  Windows event log to a finished report, works end to end.

## Requirements

- Python 3.8 or later
- No third party Python libraries are required; the script only uses the
  standard library (`csv`, `argparse`, `datetime`, `collections`).
- To export real logs: PowerShell with `Get-WinEvent` available (built
  into Windows), and PowerShell script block logging enabled if you want
  Event ID 4104 to appear.

## Project files

| File | Purpose |
|---|---|
| `winlogguard.py` | Main script: loads events, runs the detection rules, writes the reports. |
| `export_logs.ps1` | PowerShell script that pulls the relevant events from a real Windows machine into the CSV format WinLogGuard expects. |
| `sample_logs/sample_events.csv` | A sample log for testing without a real Windows machine, including edge cases such as mixed accounts and failures outside the time window. |

## How to run it

### Option 1: Test it against the sample data (no Windows machine needed)

```
python winlogguard.py --input sample_logs/sample_events.csv
```

This creates `findings_report.csv` and `findings_report.html` in the
current directory. Open the HTML file in a browser to see the sample
findings.

### Option 2: Run it against a real Windows machine

1. On the Windows machine, open PowerShell as Administrator.
2. Run the export script:

   ```
   .\export_logs.ps1 -OutputPath events.csv
   ```

3. Copy `events.csv` to wherever Python is installed and run:

   ```
   python winlogguard.py --input events.csv
   ```

### Command line options

| Option | Description | Default |
|---|---|---|
| `--input` | Path to the event log CSV to analyze (required) | — |
| `--output-dir` | Directory to write the two reports to | current directory |

## CSV format WinLogGuard expects

`TimeCreated,EventID,Account,SourceIP,LogName,Message`

`SourceIP` and `Message` can be blank for event types that do not have
them (a 4104 PowerShell event, for example, has no source IP).

## Known limitations

- Reads a CSV export rather than parsing raw `.evtx` files directly.
- The PowerShell keyword list is a small example, not a complete list of
  malicious indicators, and keywords such as `invoke-expression` also
  appear in legitimate administrative scripts, so every PowerShell
  finding still needs a human to check the actual script content.
- Findings should be reviewed against the original event details rather
  than acted on automatically, since no automated rule set is a full
  replacement for analyst judgment.

## Author

Tan Huynh — CYB333: Security Automation
