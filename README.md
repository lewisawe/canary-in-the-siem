# 🐦 The Canary in the SIEM

**Detection Rule Health Agent for Splunk**

Your detection rules are lying to you. A vendor updates their log format, a forwarder dies, an admin tunes a rule too aggressively. The rule still "runs" but never fires again. You find out 6 months later during a breach investigation.

The Canary monitors every detection rule's expected firing pattern using the Cisco Deep Time Series Model, flags rules that have gone silent, and investigates why.

## What It Does

1. **Enumerates** all active detection rules via Splunk MCP Server
2. **Forecasts** expected alert frequency using CDTSM (zero-shot, no training needed)
3. **Detects** rules whose output diverges from forecast (silence when alerts expected)
4. **Investigates** the root cause: data source death, field schema changes, volume drops
5. **Reports** findings with confidence scores and actionable fix recommendations

## Quick Start (Demo Mode)

No Splunk installation required. Runs against pre-generated synthetic data.

```bash
# Clone and setup
git clone https://github.com/YOUR_USER/canary-in-the-siem.git
cd canary-in-the-siem
pip install -r requirements.txt

# Generate synthetic data (90 days, 8 rules, 3 break mid-way)
python -m src.data.generate_data --output-dir ./output

# Run the agent in demo mode
python -m src.agent.core --demo

# Open the dashboard
open dashboard.html
```

## Full Mode (with Splunk)

Requires Splunk Enterprise with Developer License + AI Toolkit + MCP Server.

### Prerequisites

- Splunk Enterprise 9.x with [Developer License](https://dev.splunk.com/)
- [AI Toolkit 5.7+](https://splunkbase.splunk.com/app/2890) (for CDTSM)
- [MCP Server App](https://splunkbase.splunk.com/app/7931)
- Python 3.11+

### Setup

```bash
# 1. Install the Canary Splunk app
cp -r src/splunk_app $SPLUNK_HOME/etc/apps/canary_siem
$SPLUNK_HOME/bin/splunk restart

# 2. Create the summary index
$SPLUNK_HOME/bin/splunk add index canary_summary

# 3. Ingest synthetic data (or use your own)
python -m src.data.generate_data --output-dir ./output
# Upload output/raw_events.json via HEC or oneshot:
$SPLUNK_HOME/bin/splunk add oneshot ./output/raw_events.json -sourcetype _json
$SPLUNK_HOME/bin/splunk add oneshot ./output/alert_events.json -sourcetype _json

# 4. Configure the agent
cp configs/agent_config.yaml configs/local_config.yaml
# Edit local_config.yaml with your Splunk credentials

# 5. Run
python -m src.agent.core --config configs/local_config.yaml
```

## Project Structure

```
canary-in-the-siem/
├── ARCHITECTURE.md          # System architecture diagram
├── BUILD_PLAN.md            # Development plan
├── LICENSE                  # MIT
├── README.md                # This file
├── dashboard.html           # Health dashboard (standalone HTML)
├── requirements.txt         # Python dependencies
├── configs/
│   └── agent_config.yaml    # Agent configuration
├── output/                  # Generated data (git-ignored)
├── src/
│   ├── agent/
│   │   ├── core.py          # Main agent orchestration
│   │   ├── rule_enumerator.py  # Rule discovery via MCP
│   │   ├── health_scorer.py    # CDTSM forecasting + scoring
│   │   └── investigator.py     # Root cause analysis
│   ├── data/
│   │   └── generate_data.py    # Synthetic data generator
│   └── splunk_app/
│       ├── default/
│       │   ├── app.conf
│       │   └── savedsearches.conf  # 8 detection rules
│       └── metadata/
│           └── default.meta
└── demo/
    └── demo_script.md       # 3-minute demo walkthrough
```

## How It Works

### Health Scoring

For each detection rule, the agent:
1. Queries the summary index for daily alert trigger counts (90-day lookback)
2. Feeds the time series into CDTSM: `| apply CDTSM alert_count forecast_k=14 conf_interval=90`
3. Compares the last 14 days of actual firing vs the predicted confidence band
4. Assigns a health score:
   - **90-100 (HEALTHY)**: Firing within expected range
   - **40-70 (DEGRADED)**: Below lower confidence bound for 3+ days
   - **0-30 (CRITICAL)**: Silent for 7+ days when alerts expected

### Investigation Engine

When a rule is flagged unhealthy:
1. **Source health check**: `| metadata type=sourcetypes` — is data still flowing?
2. **Field presence check**: `| fieldsummary` — did field names change?
3. **Volume analysis**: Compare recent 7-day avg vs 30-day baseline
4. **Pattern match test**: Run the rule's SPL against recent data

### Root Cause Categories

| Category | Example | Detection Method |
|----------|---------|-----------------|
| Source death | Forwarder crashed | Metadata shows no recent events |
| Schema change | Field renamed by vendor update | fieldsummary missing expected fields |
| Volume drop | Network tap disconnected | 70%+ volume decrease |
| Threshold drift | Events below rule threshold | Rule SPL returns 0 matches |

## Splunk Tools Used

| Tool | Purpose |
|------|---------|
| **Splunk MCP Server** | Rule enumeration, SPL execution, metadata queries |
| **Cisco Deep Time Series Model** | Forecast expected alert volume (zero-shot) |
| **AI for Splunk Apps Python SDK** | Agent orchestration |
| **Splunk AI Assistant** | Natural language SPL generation |

## Why This Matters

- 50% of SIEM detection rule failures stem from log collection issues (SANS)
- 82% of enterprises say their SIEM fails to meet expectations (Panaseer)
- Existing solutions (Scythe, Atomic Red Team) require red team infrastructure
- The Canary detects rule rot with zero-shot statistical forecasting — no simulation needed

## License

MIT
