# Architecture

## System Diagram

```
┌──────────────────────────────────────────────────────────────────────┐
│                         CANARY AGENT (Python)                        │
│                                                                      │
│  ┌────────────────┐   ┌─────────────────┐   ┌────────────────────┐  │
│  │ Rule           │   │ Health          │   │ Investigation      │  │
│  │ Enumerator     │──▶│ Scorer          │──▶│ Engine             │  │
│  │                │   │                 │   │                    │  │
│  │ • List rules   │   │ • Get history   │   │ • Source health    │  │
│  │ • Parse SPL    │   │ • Forecast      │   │ • Field presence   │  │
│  │ • Extract meta │   │ • Compare       │   │ • Volume changes   │  │
│  └────────────────┘   └─────────────────┘   └────────────────────┘  │
│           │                    │                       │             │
└───────────┼────────────────────┼───────────────────────┼─────────────┘
            │                    │                       │
            ▼                    ▼                       ▼
┌──────────────────────────────────────────────────────────────────────┐
│                    SPLUNK MCP SERVER (v1.1)                           │
│                                                                      │
│  splunk_get_knowledge_objects  │  splunk_run_query  │  splunk_get_   │
│  (type=saved_searches)         │  (SPL execution)   │  metadata      │
└──────────────────────────────────────────────────────────────────────┘
            │                    │                       │
            ▼                    ▼                       ▼
┌──────────────────────────────────────────────────────────────────────┐
│                       SPLUNK ENTERPRISE                               │
│                                                                      │
│  ┌─────────────┐  ┌──────────────────┐  ┌─────────────────────────┐ │
│  │ Saved       │  │ Summary Index    │  │ AI Toolkit              │ │
│  │ Searches    │  │ (alert history)  │  │                         │ │
│  │             │  │                  │  │ ┌─────────────────────┐ │ │
│  │ 8 detection │  │ Daily trigger    │  │ │ Cisco Deep Time     │ │ │
│  │ rules       │  │ counts per rule  │  │ │ Series Model        │ │ │
│  └─────────────┘  └──────────────────┘  │ │ (CDTSM)            │ │ │
│                                          │ │                     │ │ │
│  ┌─────────────┐  ┌──────────────────┐  │ │ • Zero-shot forecast│ │ │
│  │ Security    │  │ Network          │  │ │ • 90-day lookback   │ │ │
│  │ Index       │  │ Index            │  │ │ • Confidence bands  │ │ │
│  │             │  │                  │  │ └─────────────────────┘ │ │
│  │ linux_secure│  │ stream:dns       │  │                         │ │
│  │ WinEventLog │  │ proxy_logs       │  │ Fallback: | predict     │ │
│  └─────────────┘  └──────────────────┘  └─────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────┘
            │
            ▼
┌──────────────────────────────────────────────────────────────────────┐
│                       HEALTH DASHBOARD                                │
│                                                                      │
│  ┌──────────────────────────────────────────────────────────────┐    │
│  │  8 Rules Monitored │ 3 Critical │ 0 Degraded │ 5 Healthy    │    │
│  └──────────────────────────────────────────────────────────────┘    │
│                                                                      │
│  🔴 detect_brute_force_ssh      Score: 0   │ Source died (day 76)    │
│  🔴 detect_lateral_movement_smb Score: 10  │ Field renamed (day 80)  │
│  🔴 detect_dns_exfiltration     Score: 15  │ Volume dropped (day 82) │
│  🟢 detect_privilege_escalation Score: 95  │ Healthy                 │
│  🟢 detect_malware_callback     Score: 95  │ Healthy                 │
│  🟢 ...                                                              │
└──────────────────────────────────────────────────────────────────────┘
```

## Data Flow

```
1. GENERATE    Synthetic data script → 90 days of security events + alert records
      │
      ▼
2. INGEST      Events → Splunk indexes (security, network)
               Alert records → canary_summary index
      │
      ▼
3. ENUMERATE   Agent → MCP → splunk_get_knowledge_objects → list of saved searches
      │
      ▼
4. SCORE       For each rule:
               Agent → MCP → splunk_run_query →
               "index=canary_summary rule_name=X | timechart span=1d | apply CDTSM"
               Compare actual vs predicted → health score
      │
      ▼
5. INVESTIGATE For CRITICAL/DEGRADED rules:
               Agent → MCP → splunk_run_query →
               Check: metadata, fieldsummary, volume timechart
               Determine: source_dead | field_renamed | volume_dropped
      │
      ▼
6. REPORT      Dashboard displays scores + root causes + recommendations
```

## Technology Mapping to Hackathon Requirements

| Requirement | Implementation |
|-------------|---------------|
| Splunk MCP Server | Rule enumeration, SPL execution, metadata queries |
| Splunk Hosted Models (CDTSM) | Forecast expected alert frequency per rule |
| AI for Splunk Apps Python SDK | Agent orchestration and agentic workflow |
| Splunk AI Assistant | SPL generation for investigation queries |
| Architecture diagram | This document |
| Demo video | CLI demo + dashboard walkthrough |
