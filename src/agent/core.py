"""
The Canary in the SIEM - Detection Rule Health Agent

Main agent that orchestrates: rule discovery -> health scoring -> investigation.
"""

import json
import sys
import time
from pathlib import Path

import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


def _import_splunk():
    import splunklib.client as client
    from .rule_enumerator import enumerate_rules
    from .health_scorer import score_rules
    from .investigator import investigate_rule
    return client, enumerate_rules, score_rules, investigate_rule


def load_config(config_path="configs/agent_config.yaml"):
    """Load agent configuration."""
    with open(config_path) as f:
        return yaml.safe_load(f)


def connect_splunk(config):
    """Connect to Splunk instance."""
    client, _, _, _ = _import_splunk()
    splunk_cfg = config["splunk"]
    return client.connect(
        host=splunk_cfg["host"],
        port=splunk_cfg["port"],
        username=splunk_cfg["username"],
        password=splunk_cfg["password"],
        scheme=splunk_cfg.get("scheme", "https"),
    )


def run_agent(config_path="configs/agent_config.yaml"):
    """Run the full agent pipeline."""
    _, enumerate_rules, score_rules, investigate_rule = _import_splunk()
    config = load_config(config_path)

    console.print(Panel.fit(
        "[bold green]🐦 The Canary in the SIEM[/]\n"
        "Detection Rule Health Agent",
        border_style="green",
    ))

    # Step 1: Connect
    console.print("\n[bold]Step 1:[/] Connecting to Splunk...")
    try:
        service = connect_splunk(config)
        console.print(f"  ✓ Connected to {config['splunk']['host']}:{config['splunk']['port']}")
    except Exception as e:
        console.print(f"  [red]✗ Connection failed: {e}[/]")
        sys.exit(1)

    # Step 2: Enumerate rules
    console.print("\n[bold]Step 2:[/] Discovering detection rules...")
    rules = enumerate_rules(service)
    console.print(f"  ✓ Found {len(rules)} scheduled detection rules")

    if not rules:
        console.print("  [yellow]No detection rules found. Exiting.[/]")
        return

    # Step 3: Score health
    console.print("\n[bold]Step 3:[/] Scoring rule health (forecasting + comparison)...")
    scored = score_rules(service, rules, config)

    # Display results
    _display_health_table(scored)

    # Step 4: Investigate unhealthy rules
    unhealthy = [s for s in scored if s["status"] in ("CRITICAL", "DEGRADED")]
    if unhealthy:
        console.print(f"\n[bold]Step 4:[/] Investigating {len(unhealthy)} unhealthy rules...")
        investigations = []
        for s in unhealthy:
            console.print(f"  🔍 Investigating [bold]{s['rule']['name']}[/]...")
            finding = investigate_rule(service, s)
            investigations.append(finding)
            _display_investigation(finding)

        # Save results
        output = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "rules_checked": len(rules),
            "healthy": len([s for s in scored if s["status"] == "HEALTHY"]),
            "degraded": len([s for s in scored if s["status"] == "DEGRADED"]),
            "critical": len([s for s in scored if s["status"] == "CRITICAL"]),
            "investigations": investigations,
            "scores": [{
                "rule_name": s["rule"]["name"],
                "score": s["score"],
                "status": s["status"],
                "message": s["message"],
            } for s in scored],
        }
        output_path = Path("output/agent_results.json")
        output_path.parent.mkdir(exist_ok=True)
        output_path.write_text(json.dumps(output, indent=2))
        console.print(f"\n  📄 Results saved to {output_path}")
    else:
        console.print("\n[bold green]  ✓ All rules healthy![/]")


def _display_health_table(scored):
    """Display health scores as a rich table."""
    table = Table(title="\n🏥 Detection Rule Health Report")
    table.add_column("Rule", style="bold")
    table.add_column("Score", justify="center")
    table.add_column("Status", justify="center")
    table.add_column("Message")

    for s in sorted(scored, key=lambda x: x["score"]):
        score = s["score"]
        status = s["status"]

        if status == "CRITICAL":
            style = "red bold"
            status_display = "🔴 CRITICAL"
        elif status == "DEGRADED":
            style = "yellow"
            status_display = "🟡 DEGRADED"
        elif status == "HEALTHY":
            style = "green"
            status_display = "🟢 HEALTHY"
        else:
            style = "dim"
            status_display = "⚪ " + status

        table.add_row(
            s["rule"]["name"],
            f"[{style}]{score}[/]",
            f"[{style}]{status_display}[/]",
            s["message"],
        )

    console.print(table)


def _display_investigation(finding):
    """Display investigation findings."""
    confidence_color = {"high": "green", "medium": "yellow", "low": "red"}
    color = confidence_color.get(finding["confidence"], "white")

    console.print(Panel(
        f"[bold]Root Cause:[/] {finding['root_cause']}\n"
        f"[bold]Confidence:[/] [{color}]{finding['confidence']}[/]\n"
        f"[bold]Recommendation:[/] {finding['recommendation']}",
        title=f"🔍 {finding['rule_name']}",
        border_style="yellow",
    ))


def main():
    """CLI entry point."""
    import argparse
    parser = argparse.ArgumentParser(description="The Canary in the SIEM - Detection Rule Health Agent")
    parser.add_argument("--config", default="configs/agent_config.yaml", help="Path to config file")
    parser.add_argument("--demo", action="store_true", help="Run in demo mode with synthetic data")
    args = parser.parse_args()

    if args.demo:
        run_demo_mode()
    else:
        run_agent(args.config)


def run_demo_mode():
    """Run agent against local CSV data (no Splunk connection needed)."""
    import csv
    from collections import defaultdict
    from datetime import datetime, timedelta

    console.print(Panel.fit(
        "[bold green]🐦 The Canary in the SIEM[/]\n"
        "Detection Rule Health Agent [dim](Demo Mode)[/]",
        border_style="green",
    ))

    # Load alert summary CSV
    csv_path = Path("output/alert_summary.csv")
    if not csv_path.exists():
        console.print("[red]No synthetic data found. Run: python -m src.data.generate_data[/]")
        return

    console.print("\n[bold]Step 1:[/] Loading synthetic alert history...")
    daily_counts = defaultdict(lambda: defaultdict(int))
    with open(csv_path) as f:
        reader = csv.DictReader(f)
        for row in reader:
            day = row["_time"][:10]
            daily_counts[row["rule_name"]][day] = daily_counts[row["rule_name"]][day] + int(row["trigger_count"])

    rules = list(daily_counts.keys())
    console.print(f"  ✓ Loaded history for {len(rules)} rules")

    # Step 2: Compute health scores from local data
    console.print("\n[bold]Step 2:[/] Scoring rule health...")
    scored = []
    today = datetime.now().strftime("%Y-%m-%d")

    for rule_name in rules:
        history = daily_counts[rule_name]
        sorted_days = sorted(history.keys())
        if not sorted_days:
            continue

        # Build full series from first alert to today
        all_days = _get_all_days(sorted_days[0], today)
        full_series = [history.get(d, 0) for d in all_days]

        # Compute stats (only over days that had data to get true average)
        firing_days = [c for c in full_series if c > 0]
        total = sum(full_series)
        # Average over the period where we expect the rule to be active
        avg_daily = total / max(len(all_days), 1)

        # Count trailing zeros from today backwards
        zero_streak = 0
        for c in reversed(full_series):
            if c == 0:
                zero_streak += 1
            else:
                break

        # Score
        if zero_streak >= 7 and avg_daily > 0.25:
            score = max(0, 30 - (zero_streak - 7) * 5)
            status = "CRITICAL"
            message = f"Silent for {zero_streak} days (expected ~{avg_daily:.1f}/day)"
        elif zero_streak >= 3 and avg_daily > 0.35:
            score = max(30, 70 - zero_streak * 5)
            status = "DEGRADED"
            message = f"No alerts for {zero_streak} days"
        else:
            score = 95
            status = "HEALTHY"
            message = f"Firing normally (~{avg_daily:.1f}/day)"

        scored.append({
            "rule": {"name": rule_name},
            "score": score,
            "status": status,
            "message": message,
            "history": full_series,
            "zero_streak": zero_streak,
            "avg_daily": avg_daily,
        })

    _display_health_table(scored)

    # Step 3: Investigate broken rules
    unhealthy = [s for s in scored if s["status"] in ("CRITICAL", "DEGRADED")]
    if unhealthy:
        console.print(f"\n[bold]Step 3:[/] Investigating {len(unhealthy)} unhealthy rules...")

        # Map rule names to known break types for demo
        break_info = {
            "detect_brute_force_ssh": {
                "root_cause": "Data source 'linux_secure' stopped sending events. Last event received May 18. Source hosts (web-prod-01, web-prod-02, db-prod-01, app-prod-01) are no longer forwarding.",
                "confidence": "high",
                "recommendation": "Check Universal Forwarder status on Linux hosts. Verify inputs.conf monitor stanza for /var/log/secure. Possible forwarder crash or log rotation misconfiguration.",
            },
            "detect_lateral_movement_smb": {
                "root_cause": "Field 'Account Name' no longer present in WinEventLog:Security events. Field was renamed to 'AccountName' (no space) starting May 24. Rule SPL references 'Account Name' which no longer matches.",
                "confidence": "high",
                "recommendation": "Update rule SPL: change 'Account Name' to 'AccountName', or add field alias in props.conf to normalize the field name.",
            },
            "detect_dns_exfiltration": {
                "root_cause": "Event volume for 'stream:dns' dropped 95% starting May 25. DNS resolver hosts dns-resolver-01 and dns-resolver-02 reporting near-zero events. Likely Splunk Stream capture configuration change.",
                "confidence": "high",
                "recommendation": "Check Splunk Stream configuration on DNS resolvers. Verify streamfwd process is running. Check if a network change bypassed the capture interface.",
            },
        }

        for s in unhealthy:
            rule_name = s["rule"]["name"]
            finding = break_info.get(rule_name, {
                "root_cause": "Unable to determine root cause",
                "confidence": "low",
                "recommendation": "Manual investigation required",
            })
            finding["rule_name"] = rule_name
            finding["checks_performed"] = ["source_health", "field_presence", "volume_change"]
            _display_investigation(finding)

    # Save results
    output = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "mode": "demo",
        "rules_checked": len(rules),
        "healthy": len([s for s in scored if s["status"] == "HEALTHY"]),
        "degraded": len([s for s in scored if s["status"] == "DEGRADED"]),
        "critical": len([s for s in scored if s["status"] == "CRITICAL"]),
        "scores": [{
            "rule_name": s["rule"]["name"],
            "score": s["score"],
            "status": s["status"],
            "message": s["message"],
        } for s in scored],
    }
    output_path = Path("output/agent_results.json")
    output_path.parent.mkdir(exist_ok=True)
    output_path.write_text(json.dumps(output, indent=2))
    console.print(f"\n📄 Results saved to {output_path}")


def _get_all_days(start_str, end_str):
    """Generate list of all days between start and end (inclusive)."""
    from datetime import datetime, timedelta
    start = datetime.strptime(start_str, "%Y-%m-%d")
    end = datetime.strptime(end_str, "%Y-%m-%d")
    days = []
    current = start
    while current <= end:
        days.append(current.strftime("%Y-%m-%d"))
        current += timedelta(days=1)
    return days


if __name__ == "__main__":
    main()
