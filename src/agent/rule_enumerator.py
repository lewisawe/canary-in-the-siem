"""Rule enumerator: discovers all detection rules via Splunk SDK or MCP."""

import re


def enumerate_rules(service):
    """Get all saved searches that are scheduled detection rules.
    
    Args:
        service: splunklib.client.Service instance
    
    Returns:
        List of dicts with rule metadata
    """
    rules = []
    for search in service.saved_searches:
        content = search.content
        # Only include scheduled searches (detection rules)
        if content.get("is_scheduled") != "1":
            continue
        spl = content.get("search", "")
        rules.append({
            "name": search.name,
            "search": spl,
            "description": content.get("description", ""),
            "cron": content.get("cron_schedule", ""),
            "severity": content.get("alert.severity", "3"),
            "index": _extract_index(spl),
            "sourcetype": _extract_sourcetype(spl),
            "fields": _extract_fields(spl),
        })
    return rules


def _extract_index(spl):
    """Extract index name from SPL search string."""
    match = re.search(r'index=(\S+)', spl)
    return match.group(1) if match else "main"


def _extract_sourcetype(spl):
    """Extract sourcetype from SPL search string."""
    match = re.search(r'sourcetype="?([^"\s]+)"?', spl)
    return match.group(1) if match else None


def _extract_fields(spl):
    """Extract field names referenced in the SPL."""
    fields = set()
    # Fields in stats/eval/where
    for match in re.finditer(r'(?:by|as|where)\s+(\w+)', spl):
        fields.add(match.group(1))
    # Fields in comparisons
    for match in re.finditer(r'(\w+)\s*[><=!]+', spl):
        field = match.group(1)
        if field not in ("count", "dc", "sum", "avg", "index", "sourcetype"):
            fields.add(field)
    return list(fields)
