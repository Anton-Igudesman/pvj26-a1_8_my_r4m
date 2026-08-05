# Cloudflare Blue-Team Toolkit

For a file-by-file explanation, current-state warnings, complete command
examples, safety behavior, recovery steps, and troubleshooting, see
[`OPERATOR_GUIDE.md`](OPERATOR_GUIDE.md).

This toolkit provides a unified Cloudflare controller with two functions:

- Read-only Cloudflare traffic and security analytics through GraphQL.
- Controlled Cloudflare DNS management through the REST API.

## Files

```text
cloudflare_controller.py
cloudflare_traffic_analytics.py
cloudflare_dns_manager.py
cloudflare_dns_policy.json
README.md
```

- `cloudflare_controller.py` is the main operator entry point.
- `cloudflare_traffic_analytics.py` collects read-only analytics.
- `cloudflare_dns_manager.py` previews and performs controlled DNS operations.
- `cloudflare_dns_policy.json` defines the zone, record allowlists, and permitted DNS actions.

## Requirements

- Python 3.10 or newer
- `requests`

## Install

Keep all four toolkit files in the same directory.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install requests

chmod 700 cloudflare_controller.py
chmod 700 cloudflare_traffic_analytics.py
chmod 700 cloudflare_dns_manager.py
chmod 600 cloudflare_dns_policy.json
```

The controller must reference the renamed child scripts:

```python
ANALYTICS_SCRIPT = HERE / "cloudflare_traffic_analytics.py"
DNS_SCRIPT = HERE / "cloudflare_dns_manager.py"
```

The DNS manager must use the renamed policy file:

```python
DEFAULT_CONFIG = "cloudflare_dns_policy.json"
```

## Environment variables

Use separate tokens for analytics and DNS management:

```bash
export CLOUDFLARE_ANALYTICS_TOKEN="read-only-analytics-token"
export CLOUDFLARE_DNS_TOKEN="dns-write-token"
export CLOUDFLARE_ZONE_ID="your-32-character-zone-id"
```

The controller temporarily maps the appropriate token to
`CLOUDFLARE_API_TOKEN` only for the child process it launches.

## Controller usage

Display the controller help:

```bash
python3 cloudflare_controller.py --help
```

Analytics commands use:

```bash
python3 cloudflare_controller.py analytics [analytics options]
```

DNS commands use:

```bash
python3 cloudflare_controller.py dns [DNS command and options]
```

## Traffic analytics

The analytics collector retrieves three time windows in one run:

- Last 5 minutes
- Last 10 minutes
- Last 24 hours

For each window, it pulls:

1. `firewallEventsAdaptive` for individual security and firewall events.
2. `httpRequestsAdaptiveGroups` for aggregated HTTP request analytics.

Cloudflare GraphQL Analytics is not a universal raw HTTP-log export.
Firewall events are returned individually, while HTTP analytics are grouped.
Cloudflare may also sample data, and available fields, page sizes, retention,
and query durations depend on the zone and plan.

Run analytics through the controller:

```bash
python3 cloudflare_controller.py analytics
```

Pass analytics options through the controller:

```bash
python3 cloudflare_controller.py analytics   --zone-id "$CLOUDFLARE_ZONE_ID"   --output ./output   --firewall-limit 10000   --http-limit 10000
```

The analytics script can also be run directly when
`CLOUDFLARE_API_TOKEN` is set:

```bash
export CLOUDFLARE_API_TOKEN="$CLOUDFLARE_ANALYTICS_TOKEN"

python3 cloudflare_traffic_analytics.py   --zone-id "$CLOUDFLARE_ZONE_ID"   --output ./output
```

The collector uses one UTC end timestamp so the 5-minute, 10-minute, and
24-hour windows line up exactly.

### Analytics output

```text
output/
└── 20260802T025800Z/
    ├── manifest.json
    ├── settings.json
    ├── 5m/
    │   ├── firewall_events.json
    │   ├── firewall_events.csv
    │   ├── http_analytics.json
    │   ├── http_analytics.csv
    │   └── summary.json
    ├── 10m/
    └── 24h/
```

Each `summary.json` can include:

- Firewall actions and sources
- Top client IP addresses
- Top firewall paths and countries
- Estimated HTTP request totals
- Top HTTP hosts, paths, and countries
- Status-code distribution
- HTTP methods
- Response-byte and visit totals

## DNS management

The DNS manager can:

- Verify token and zone access
- List DNS records
- Back up all zone records
- Create or update an allowlisted record
- Apply a JSON DNS plan
- Delete an exact allowlisted record
- Enable or disable Cloudflare proxying
- Restore allowlisted records from a tool-generated backup

DNS write commands are dry-run by default. Cloudflare records are changed only
when `--execute` is supplied and the operation passes the restrictions in
`cloudflare_dns_policy.json`.

Verify access:

```bash
python3 cloudflare_controller.py dns verify
```

List allowlisted records:

```bash
python3 cloudflare_controller.py dns list
```

Create a backup:

```bash
python3 cloudflare_controller.py dns backup   --reason "Pre-CTF DNS backup"
```

Preview an A-record create or update:

```bash
python3 cloudflare_controller.py dns upsert   --type A   --name app.example.com   --content 192.0.2.10   --ttl 300   --reason "Restore approved service address"
```

Execute the approved change:

```bash
python3 cloudflare_controller.py dns upsert   --type A   --name app.example.com   --content 192.0.2.10   --ttl 300   --reason "Restore approved service address"   --execute
```

Before every executing change set, the DNS manager creates a pre-change backup
and writes activity to a local JSONL audit log.

## DNS policy

Edit `cloudflare_dns_policy.json` before using DNS write commands. It controls:

- Cloudflare zone name and optional zone ID
- Allowed exact record names
- Allowed record-name suffixes
- Allowed DNS record types
- Apex and wildcard changes
- Deletion
- Sensitive record types
- Proxy-state changes
- Maximum changes per run
- Default TTL
- Backup and audit-log paths

Example:

```json
{
  "zone_name": "example.com",
  "zone_id": null,
  "token_env": "CLOUDFLARE_API_TOKEN",
  "allowed_names": [
    "app.example.com"
  ],
  "allowed_name_suffixes": [
    "ctf.example.com"
  ],
  "allowed_types": [
    "A",
    "AAAA",
    "CNAME",
    "TXT"
  ],
  "allow_apex_changes": false,
  "allow_wildcards": false,
  "allow_delete": false,
  "allow_sensitive_types": false,
  "allow_proxy_changes": true,
  "max_changes_per_run": 20,
  "default_ttl": 300,
  "backup_dir": "backups",
  "audit_log": "cloudflare_dns_manager.audit.jsonl",
  "request_timeout_seconds": 20,
  "retries": 3
}
```

## Repeated analytics collection

To collect analytics every five minutes:

```cron
*/5 * * * * cd /opt/cloudflare-toolkit && ./.venv/bin/python cloudflare_controller.py analytics >> collector.log 2>&1
```

Because every run also retrieves the preceding 24 hours, storage can grow
quickly. Apply a retention policy only to the dedicated analytics output
directory.

Example:

```cron
15 * * * * find /opt/cloudflare-toolkit/output -mindepth 1 -maxdepth 1 -type d -mtime +2 -exec rm -rf -- {} +
```
