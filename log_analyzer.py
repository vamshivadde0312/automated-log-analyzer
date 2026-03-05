"""
Automated Server Log Analyzer
==============================
Author  : Vamshi Vadde
GitHub  : https://github.com/vamshi031299/automated-log-analyzer
Purpose : Parse Linux server log files, detect critical incident keywords,
          count occurrences, and generate a triage summary report.
"""

import re
import os
from datetime import datetime
from collections import defaultdict


# ── Configuration ─────────────────────────────────────────────────────────────
KEYWORDS = ["ERROR", "TIMEOUT", "FAIL", "CRITICAL", "WARNING", "EXCEPTION", "REFUSED", "DOWN"]

LOG_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})"
    r"\s+(?P<level>\w+)"
    r"\s+(?P<service>\S+)"
    r"\s+(?P<message>.+)"
)


# ── Sample log generator (for demo purposes) ──────────────────────────────────
SAMPLE_LOG = """2024-03-01 08:01:12 INFO  auth-service User login successful for user_id=1042
2024-03-01 08:03:45 ERROR db-service Connection TIMEOUT after 30s — retrying (attempt 1/3)
2024-03-01 08:03:46 ERROR db-service Connection TIMEOUT after 30s — retrying (attempt 2/3)
2024-03-01 08:03:47 CRITICAL db-service All retries FAILED — database DOWN
2024-03-01 08:04:10 WARNING api-gateway Response time >2000ms for /api/orders
2024-03-01 08:05:22 ERROR payment-service Payment gateway REFUSED transaction id=TXN9921
2024-03-01 08:06:01 INFO  auth-service User logout for user_id=1042
2024-03-01 08:07:33 ERROR db-service EXCEPTION: NullPointerException at line 342
2024-03-01 08:08:11 WARNING api-gateway Rate limit reached for IP 192.168.1.55
2024-03-01 08:09:05 ERROR auth-service Token validation FAILED for user_id=2031
2024-03-01 08:10:17 CRITICAL payment-service Service DOWN — health check FAILED
2024-03-01 08:11:00 INFO  scheduler Scheduled job started: db-backup
2024-03-01 08:12:44 ERROR scheduler Backup job TIMEOUT — disk write ERROR
2024-03-01 08:13:02 WARNING db-service Slow query detected (4200ms): SELECT * FROM orders
2024-03-01 08:14:19 ERROR api-gateway Upstream TIMEOUT on /api/products — returning 504
2024-03-01 08:15:55 INFO  auth-service Password reset email sent to user_id=3041
2024-03-01 08:16:30 ERROR db-service Deadlock EXCEPTION detected on table: transactions
2024-03-01 08:17:45 CRITICAL api-gateway Circuit breaker OPEN — downstream service DOWN
2024-03-01 08:18:10 WARNING payment-service Retry attempt 3 — gateway still REFUSED
2024-03-01 08:19:22 INFO  scheduler Scheduled job completed: cache-cleanup
2024-03-01 08:20:01 ERROR auth-service Session store TIMEOUT — FAIL to persist session
2024-03-01 08:21:15 WARNING db-service Connection pool running low (2/20 available)
2024-03-01 08:22:40 ERROR api-gateway SSL certificate EXCEPTION — handshake FAILED
2024-03-01 08:23:55 CRITICAL db-service Replication lag CRITICAL — 8500ms behind primary
2024-03-01 08:25:10 INFO  payment-service Transaction processed successfully id=TXN9930
"""


def create_sample_log(filepath="server.log"):
    """Write sample log data to a file for demonstration."""
    with open(filepath, "w") as f:
        f.write(SAMPLE_LOG.strip())
    print(f"[+] Sample log file created: {filepath} ({len(SAMPLE_LOG.splitlines())} lines)")


def parse_log(filepath):
    """
    Parse a log file and extract structured entries.
    Returns list of dicts with keys: timestamp, level, service, message, line_num
    """
    entries = []
    errors = 0

    with open(filepath, "r") as f:
        for line_num, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue

            match = LOG_PATTERN.match(line)
            if match:
                entries.append({
                    "line_num":  line_num,
                    "timestamp": match.group("timestamp"),
                    "level":     match.group("level"),
                    "service":   match.group("service"),
                    "message":   match.group("message"),
                    "raw":       line
                })
            else:
                errors += 1

    print(f"[+] Parsed {len(entries)} valid log entries ({errors} unmatched lines)")
    return entries


def detect_incidents(entries):
    """
    Scan log entries for critical keywords.
    Returns dict: { keyword -> list of matching entries }
    """
    hits = defaultdict(list)

    for entry in entries:
        line_upper = entry["raw"].upper()
        for keyword in KEYWORDS:
            if keyword in line_upper:
                hits[keyword].append(entry)

    return hits


def count_by_service(entries):
    """Count incidents grouped by service name."""
    counts = defaultdict(int)
    for entry in entries:
        counts[entry["service"]] += 1
    return dict(sorted(counts.items(), key=lambda x: x[1], reverse=True))


def generate_report(filepath, entries, hits, output_file="incident_report.txt"):
    """Generate a structured triage summary report."""

    total_lines   = len(entries)
    total_hits    = sum(len(v) for v in hits.values())
    critical_hits = len(hits.get("CRITICAL", [])) + len(hits.get("ERROR", []))
    services_hit  = count_by_service(
        [e for keyword_hits in hits.values() for e in keyword_hits]
    )

    report_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = []
    lines.append("=" * 65)
    lines.append("         AUTOMATED SERVER LOG ANALYZER — INCIDENT REPORT")
    lines.append("=" * 65)
    lines.append(f"  Report Generated : {report_time}")
    lines.append(f"  Log File         : {os.path.basename(filepath)}")
    lines.append(f"  Total Log Lines  : {total_lines}")
    lines.append(f"  Total Incidents  : {total_hits}")
    lines.append(f"  Critical/Errors  : {critical_hits}")
    lines.append("=" * 65)

    lines.append("\n[ KEYWORD OCCURRENCE SUMMARY ]\n")
    lines.append(f"  {'Keyword':<15} {'Count':>6}   {'Severity'}")
    lines.append(f"  {'-'*15} {'-'*6}   {'-'*15}")

    severity_map = {
        "CRITICAL":  "🔴 P1 — Immediate Action",
        "ERROR":     "🔴 P1 — Immediate Action",
        "FAIL":      "🟠 P2 — High Priority",
        "TIMEOUT":   "🟠 P2 — High Priority",
        "EXCEPTION": "🟠 P2 — High Priority",
        "DOWN":      "🔴 P1 — Immediate Action",
        "REFUSED":   "🟡 P3 — Medium Priority",
        "WARNING":   "🟡 P3 — Medium Priority",
    }

    for keyword in KEYWORDS:
        count = len(hits.get(keyword, []))
        if count > 0:
            severity = severity_map.get(keyword, "Unknown")
            lines.append(f"  {keyword:<15} {count:>6}   {severity}")

    lines.append("\n[ TOP AFFECTED SERVICES ]\n")
    for svc, count in list(services_hit.items())[:5]:
        bar = "█" * min(count * 2, 30)
        lines.append(f"  {svc:<22} {count:>3}  {bar}")

    lines.append("\n[ CRITICAL & ERROR LOG ENTRIES ]\n")
    critical_entries = hits.get("CRITICAL", []) + hits.get("ERROR", [])
    critical_entries = sorted(critical_entries, key=lambda x: x["line_num"])

    for entry in critical_entries:
        lines.append(f"  Line {entry['line_num']:>4} | {entry['timestamp']} | {entry['level']:<8} | {entry['service']}")
        lines.append(f"         >>> {entry['message']}")
        lines.append("")

    lines.append("[ RECOMMENDED ACTIONS ]\n")
    if hits.get("DOWN") or hits.get("CRITICAL"):
        lines.append("  1. ESCALATE immediately — service outage or critical failure detected.")
    if hits.get("TIMEOUT"):
        lines.append("  2. Check database/network connectivity and connection pool settings.")
    if hits.get("EXCEPTION"):
        lines.append("  3. Review application code — NullPointerException or deadlock found.")
    if hits.get("REFUSED"):
        lines.append("  4. Verify payment gateway credentials and firewall rules.")
    if hits.get("WARNING"):
        lines.append("  5. Monitor warning trends — may escalate to critical without action.")

    lines.append("\n" + "=" * 65)
    lines.append("  END OF REPORT — Generated by Automated Log Analyzer")
    lines.append("=" * 65)

    report_text = "\n".join(lines)

    with open(output_file, "w") as f:
        f.write(report_text)

    return report_text


def main():
    print("\n" + "=" * 65)
    print("   AUTOMATED SERVER LOG ANALYZER — by Vamshi Vadde")
    print("=" * 65 + "\n")

    log_file    = "server.log"
    report_file = "incident_report.txt"

    # Step 1: Create sample log
    create_sample_log(log_file)

    # Step 2: Parse
    print("\n[*] Parsing log file...")
    entries = parse_log(log_file)

    # Step 3: Detect incidents
    print("[*] Scanning for incident keywords...")
    hits = detect_incidents(entries)

    # Step 4: Generate report
    print("[*] Generating triage report...")
    report = generate_report(log_file, entries, hits, report_file)

    # Step 5: Print report
    print("\n" + report)
    print(f"\n[✓] Report saved to: {report_file}\n")


if __name__ == "__main__":
    main()
