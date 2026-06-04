"""Health scorer: forecasts expected alert volumes and scores rule health."""

import json
import time


def score_rules(service, rules, config):
    """Score health of all detection rules.
    
    Args:
        service: splunklib.client.Service instance
        rules: list of rule dicts from enumerator
        config: agent config dict
    
    Returns:
        List of dicts with rule name, score, status, forecast data
    """
    lookback = config["agent"]["lookback_days"]
    forecast_days = config["agent"]["forecast_days"]
    use_cdtsm = config["agent"].get("use_cdtsm", True)
    results = []

    for rule in rules:
        # Get historical alert counts
        history = _get_alert_history(service, rule["name"], lookback)
        if not history:
            results.append({
                "rule": rule,
                "score": 50,
                "status": "NO_DATA",
                "history": [],
                "forecast": None,
                "message": "No alert history found",
            })
            continue

        # Run forecast
        forecast = _run_forecast(service, rule["name"], lookback, forecast_days, use_cdtsm)

        # Compute health score
        score, status, message = _compute_score(history, forecast, config)

        results.append({
            "rule": rule,
            "score": score,
            "status": status,
            "history": history,
            "forecast": forecast,
            "message": message,
        })

    return results


def _get_alert_history(service, rule_name, lookback_days):
    """Query summary index for daily alert counts for a rule."""
    query = f"""search index=canary_summary sourcetype="canary:alert_tracker" earliest=-{lookback_days}d
| spath
| search rule_name="{rule_name}"
| eval day=strftime(_time, "%Y-%m-%d")
| stats sum(trigger_count) as daily_count by day
| sort day"""

    results = _run_search(service, query)
    return [{"day": r["day"], "count": int(float(r["daily_count"]))} for r in results]


def _run_forecast(service, rule_name, lookback_days, forecast_days, use_cdtsm):
    """Run time series forecasting on alert history."""
    if use_cdtsm:
        return _run_cdtsm_forecast(service, rule_name, lookback_days, forecast_days)
    return _run_predict_forecast(service, rule_name, lookback_days, forecast_days)


def _run_cdtsm_forecast(service, rule_name, lookback_days, forecast_days):
    """Use Cisco Deep Time Series Model for forecasting."""
    query = f"""search index=canary_summary sourcetype="canary:alert_tracker" rule_name="{rule_name}" earliest=-{lookback_days}d
| eval day=strftime(_time, "%Y-%m-%d")
| stats sum(trigger_count) as alert_count by day
| sort day
| timechart span=1d sum(alert_count) as alert_count
| apply CDTSM alert_count forecast_k={forecast_days} conf_interval=90 show_input=true"""

    results = _run_search(service, query)
    if not results:
        return _run_predict_forecast(service, rule_name, lookback_days, forecast_days)

    forecast_data = []
    for r in results:
        entry = {"time": r.get("_time", "")}
        if "predicted(alert_count)" in r:
            entry["predicted"] = float(r["predicted(alert_count)"])
            entry["lower90"] = float(r.get("lower90(alert_count)", 0))
            entry["upper90"] = float(r.get("upper90(alert_count)", 0))
        if "alert_count" in r:
            entry["actual"] = float(r["alert_count"])
        forecast_data.append(entry)
    return forecast_data


def _run_predict_forecast(service, rule_name, lookback_days, forecast_days):
    """Fallback: use Splunk's built-in | predict command."""
    query = f"""search index=canary_summary sourcetype="canary:alert_tracker" rule_name="{rule_name}" earliest=-{lookback_days}d
| eval day=strftime(_time, "%Y-%m-%d")
| stats sum(trigger_count) as alert_count by day
| sort day
| timechart span=1d sum(alert_count) as alert_count
| predict alert_count as predicted_count future_timespan={forecast_days} algorithm=LLP5 upper{forecast_days}=upper lower{forecast_days}=lower"""

    results = _run_search(service, query)
    forecast_data = []
    for r in results:
        entry = {"time": r.get("_time", "")}
        if "predicted_count" in r:
            entry["predicted"] = float(r["predicted_count"])
        if "upper" in r:
            entry["upper90"] = float(r["upper"])
        if "lower" in r:
            entry["lower90"] = float(r["lower"])
        if "alert_count" in r:
            entry["actual"] = float(r["alert_count"])
        forecast_data.append(entry)
    return forecast_data


def _compute_score(history, forecast, config):
    """Compute health score based on actual vs expected alert patterns."""
    from datetime import datetime, timedelta
    thresholds = config["agent"]["health_thresholds"]
    critical_zero_days = thresholds["critical_zero_days"]
    degraded_days = thresholds["degraded_below_lower_days"]

    if not history:
        return 50, "NO_BASELINE", "Rule has never fired"

    # Calculate days since last alert
    last_day_str = history[-1]["day"]
    last_day = datetime.strptime(last_day_str, "%Y-%m-%d")
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    zero_streak = (today - last_day).days

    # Average daily rate over the period with data
    total_historical = sum(d["count"] for d in history)
    first_day = datetime.strptime(history[0]["day"], "%Y-%m-%d")
    span_days = max((last_day - first_day).days + 1, 1)
    avg_daily = total_historical / span_days

    if avg_daily == 0:
        return 50, "NO_BASELINE", "Rule has never fired"

    # Critical: extended silence when alerts expected
    if zero_streak >= critical_zero_days and avg_daily > 0.1:
        score = max(0, 30 - (zero_streak - critical_zero_days) * 5)
        return score, "CRITICAL", f"Silent for {zero_streak} days (expected ~{avg_daily:.1f}/day)"

    # Degraded: significant drop
    if zero_streak >= degraded_days and avg_daily > 0.2:
        score = max(30, 70 - zero_streak * 5)
        return score, "DEGRADED", f"No alerts for {zero_streak} days (expected ~{avg_daily:.1f}/day)"

    # Healthy
    score = min(100, 85 + int((1 - zero_streak / max(critical_zero_days, 1)) * 15))
    return score, "HEALTHY", f"Firing normally (~{avg_daily:.1f}/day)"


def _run_search(service, query, timeout=60):
    """Execute a Splunk search and return results as list of dicts."""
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
