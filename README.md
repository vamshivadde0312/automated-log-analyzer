# Automated Server Log Analyzer

**Author:** Vamshi Vadde  
**Tech Stack:** Python 3 · Linux · Bash  
**Purpose:** L1/L2 IT Support — Production Log Triage Tool

---

## What This Project Does

This tool parses large Linux server log files, detects critical incident keywords, and generates a structured triage summary report — simulating real-world L1/L2 production support workflows.

### Keywords Detected
| Keyword | Severity |
|---|---|
| CRITICAL, ERROR, DOWN | 🔴 P1 — Immediate Action |
| FAIL, TIMEOUT, EXCEPTION | 🟠 P2 — High Priority |
| REFUSED, WARNING | 🟡 P3 — Medium Priority |

---

## How to Run

```bash
# Clone the repo
git clone https://github.com/vamshi031299/automated-log-analyzer
cd automated-log-analyzer

# Run the analyzer (Python 3 required)
python3 log_analyzer.py
```

This will:
1. Generate a sample `server.log` file (demo data)
2. Parse and scan the log for incident keywords
3. Print + save an `incident_report.txt` with full triage summary

---

## Sample Output

```
=================================================================
         AUTOMATED SERVER LOG ANALYZER — INCIDENT REPORT
=================================================================
  Report Generated : 2026-03-05 10:22:11
  Log File         : server.log
  Total Log Lines  : 24
  Total Incidents  : 31
  Critical/Errors  : 14

[ KEYWORD OCCURRENCE SUMMARY ]

  Keyword          Count   Severity
  --------------- ------   ---------------
  CRITICAL             4   🔴 P1 — Immediate Action
  ERROR               10   🔴 P1 — Immediate Action
  FAIL                 5   🟠 P2 — High Priority
  TIMEOUT              4   🟠 P2 — High Priority
  ...
```

---

## Skills Demonstrated
- Python file I/O and regex parsing
- Log analysis and incident triage (L1/L2 support)
- Root cause analysis support via keyword detection
- Structured reporting for escalation workflows
- SLA-aware prioritisation (P1/P2/P3)

---

## Use Your Own Log File

```bash
# Replace server.log with your own log file path in log_analyzer.py
log_file = "your_log_file.log"
```

---

*Built as a hands-on technical project to demonstrate L1/L2 application support competencies.*
