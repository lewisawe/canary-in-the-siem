"""Investigation engine: diagnoses why a detection rule went silent."""

import json
import time


def investigate_rule(service, scored_rule):
    """Investigate why a rule is unhealthy.
    
    Args:
        service: splunklib.client.Service instance
        scored_rule: dict from health_scorer with rule metadata and status
    
    Returns:
        dict with investigation findings
    """
    rule = scored_rule["rule"]
    findings = {
        "rule_name": rule["name"],
        "checks_performed": [],
        "root_cause": None,
        "confidence": "low",
        "recommendation": None,
    }

    # Check 1: Is the data source still flowing?
    source_check = _check_source_health(service, rule)
    findings["checks_performed"].append(source_check)

    if source_check["status"] == "dead":
        findings["root_cause"] = f"Data source '{rule['sourcetype']}' stopped sending events on {source_check['last_event_time']}"
        findings["confidence"] = "high"
        findings["recommendation"] = f"Check forwarder health for sourcetype '{rule['sourcetype']}'. Verify inputs.conf on sending hosts."
        return findings

    # Check 2: Did field names change?
    if rule.get("fields"):
        field_check = _check_field_presence(service, rule)
        findings["checks_performed"].append(field_check)

        if field_check["missing_fields"]:
            findings["root_cause"] = f"Fields {field_check['missing_fields']} no longer present in '{rule['sourcetype']}' events. Possible schema change."
            findings["confidence"] = "high"
            findings["recommendation"] = f"Compare current event schema with rule SPL. Fields may have been renamed: {field_check.get('similar_fields', [])}"
            return findings

    # Check 3: Did event volume drop significantly?
    volume_check = _check_volume_change(service, rule)
    findings["checks_performed"].append(volume_check)

    if volume_check["status"] == "significant_drop":
        findings["root_cause"] = f"Event volume for '{rule['sourcetype']}' dropped {volume_check['drop_percent']:.0f}% (from ~{volume_check['baseline_daily']:.0f} to ~{volume_check['current_daily']:.0f} events/day)"
        findings["confidence"] = "medium"
        findings["recommendation"] = f"Investigate data collection. Check if hosts are still reporting: {volume_check.get('missing_hosts', [])}"
        return findings

    # Check 4: Did the rule's search pattern stop matching?
    pattern_check = _check_pattern_match(service, rule)
    findings["checks_performed"].append(pattern_check)

    if pattern_check["status"] == "no_matches":
        findings["root_cause"] = f"Rule SPL no longer matches any events. The pattern or thresholds may need updating."
        findings["confidence"] = "medium"
        findings["recommendation"] = "Review the rule's search logic against current event format. Log format may have changed."
        return findings

    # Unknown cause
    findings["root_cause"] = "Unable to determine root cause. Manual investigation recommended."
    findings["confidence"] = "low"
    findings["recommendation"] = "Manually review the rule's SPL and verify end-to-end data flow."
    return findings


def _check_source_health(service, rule):
    """Check if the sourcetype is still receiving events."""
    query = f"""| metadata type=sourcetypes index={rule['index']}
| search sourcetype="{rule['sourcetype']}"
| eval last_event=strftime(recentTime, "%Y-%m-%d %H:%M:%S")
| eval age_hours=round((now()-recentTime)/3600, 1)"""

    results = _run_search(service, query)
    if not results:
        return {
            "check": "source_health",
            "status": "dead",
            "last_event_time": "unknown (sourcetype not found in metadata)",
        }

    r = results[0]
    age_hours = float(r.get("age_hours", 999))
    if age_hours > 48:
        return {
            "check": "source_health",
            "status": "dead",
            "last_event_time": r.get("last_event", "unknown"),
            "hours_since_last": age_hours,
        }
    return {
        "check": "source_health",
        "status": "alive",
        "last_event_time": r.get("last_event", "unknown"),
        "hours_since_last": age_hours,
    }


def _check_field_presence(service, rule):
    """Check if expected fields are present in recent events."""
    fields_to_check = rule.get("fields", [])
    if not fields_to_check:
        return {"check": "field_presence", "status": "skipped"}

    query = f"""search index={rule['index']} sourcetype="{rule['sourcetype']}" earliest=-1d
| fieldsummary
| where count > 0
| fields field, count"""

    results = _run_search(service, query)
    present_fields = {r["field"] for r in results}
    missing = [f for f in fields_to_check if f not in present_fields]

    # Look for similar field names (possible renames)
    similar = []
    for m in missing:
        for p in present_fields:
            if m.lower() in p.lower() or p.lower() in m.lower():
                similar.append(f"{m} -> {p}?")

    return {
        "check": "field_presence",
        "status": "fields_missing" if missing else "all_present",
        "missing_fields": missing,
        "similar_fields": similar,
        "present_fields": list(present_fields)[:20],
    }


def _check_volume_change(service, rule):
    """Check if event volume dropped significantly."""
    query = f"""search index={rule['index']} sourcetype="{rule['sourcetype']}" earliest=-30d
| timechart span=1d count
| eval period=if(_time > relative_time(now(), "-7d"), "recent", "baseline")
| stats avg(count) as avg_count by period"""

    results = _run_search(service, query)
    baseline = 0
    recent = 0
    for r in results:
        if r.get("period") == "baseline":
            baseline = float(r.get("avg_count", 0))
        elif r.get("period") == "recent":
            recent = float(r.get("avg_count", 0))

    if baseline == 0:
        return {"check": "volume_change", "status": "no_baseline"}

    drop_pct = ((baseline - recent) / baseline) * 100
    status = "significant_drop" if drop_pct > 70 else "normal"

    result = {
        "check": "volume_change",
        "status": status,
        "baseline_daily": baseline,
        "current_daily": recent,
        "drop_percent": drop_pct,
    }

    # If there's a drop, find which hosts stopped reporting
    if status == "significant_drop":
        host_query = f"""search index={rule['index']} sourcetype="{rule['sourcetype']}" earliest=-30d
| eval period=if(_time > relative_time(now(), "-7d"), "recent", "baseline")
| stats count by host, period
| chart values(count) as count by host period"""
        host_results = _run_search(service, host_query)
        result["missing_hosts"] = [r.get("host", "") for r in host_results if r.get("recent", "0") == "0"]

    return result


def _check_pattern_match(service, rule):
    """Run the rule's search against recent data to see if it still matches."""
    # Run the rule's SPL against last 24 hours
    spl = rule["search"]
    query = f"""{spl} earliest=-24h | stats count as match_count"""

    results = _run_search(service, query)
    matches = int(results[0].get("match_count", 0)) if results else 0

    return {
        "check": "pattern_match",
        "status": "matches" if matches > 0 else "no_matches",
        "match_count": matches,
    }


def _run_search(service, query, timeout=60):
    """Execute a Splunk search and return results."""
    import splunklib.results as results_module
    kwargs = {"exec_mode": "normal"}
    job = service.jobs.create(query, **kwargs)

    while not job.is_done():
        time.sleep(0.5)
        job.refresh()

    reader = results_module.JSONResultsReader(job.results(output_mode="json", count=0))
    results = []
    for item in reader:
        if isinstance(item, dict):
            results.append(item)
    return results
