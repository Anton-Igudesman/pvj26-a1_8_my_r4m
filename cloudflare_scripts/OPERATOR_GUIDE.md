# Cloudflare Blue-Team Toolkit: Deep-Dive Operator Guide

This guide explains what the toolkit actually does in its current repository
state, how data and credentials move through it, what every file controls, and
how to operate it safely. It complements `README.md`; it is deliberately more
explicit about failure modes and current limitations.

## Read this first: current repository state

The toolkit's intended architecture is sound, but the unified controller is not
ready to use without correcting three stale filenames:

| Location | Current value | File that actually exists |
| --- | --- | --- |
| `cloudflare_controller.py` | `cf_graphql_defense.py` | `cloudflare_traffic_analytics.py` |
| `cloudflare_controller.py` | `cf_dns_defense.py` | `cloudflare_dns_manager.py` |
| `cloudflare_dns_manager.py` | `cf_dns_defense.json` | `cloudflare_dns_policy.json` |

The existing README mentions these required edits, but the source files have
not been updated. Also, `cloudflare_controller.py analytics --help` and
`cloudflare_controller.py dns --help` currently fail in the wrapper instead of
being forwarded to the child command.

Until those issues are fixed, use the two child scripts directly and always
name the DNS configuration file explicitly:

```bash
cd cloudflare_scripts

python3 cloudflare_traffic_analytics.py --help
python3 cloudflare_dns_manager.py --config cloudflare_dns_policy.json --help
```

Do not treat a successful Python syntax check as proof that the controller is
wired correctly. All three Python files compile, but the controller's target
filenames are runtime paths.

## What the toolkit can and cannot do

The toolkit has two independent capabilities:

1. **Analytics collection:** read Cloudflare firewall/security events and
   grouped HTTP analytics for fixed 5-minute, 10-minute, and 24-hour windows.
2. **DNS control:** inspect, back up, preview, create, update, delete, proxy, or
   policy-scoped restore DNS records in one zone.

It does not configure WAF rules, rate-limiting rules, cache rules, tunnels,
Workers, load balancers, SSL settings, or Cloudflare user accounts. It is not a
continuous daemon, alert engine, or full raw-log exporter. Scheduling repeated
analytics runs is left to cron, systemd, or another operator-controlled system.

## Architecture and credential flow

The intended controller flow is:

```text
CLOUDFLARE_ANALYTICS_TOKEN -> controller -> CLOUDFLARE_API_TOKEN
                                           -> analytics child -> GraphQL API

CLOUDFLARE_DNS_TOKEN       -> controller -> CLOUDFLARE_API_TOKEN
                                           -> DNS child -> REST API
```

The controller copies the current environment, inserts the selected token as
`CLOUDFLARE_API_TOKEN` only in the child process, and waits for that child's
exit code. It does not write tokens to disk.

When running child scripts directly, you perform that mapping yourself:

```bash
export CLOUDFLARE_API_TOKEN="$CLOUDFLARE_ANALYTICS_TOKEN"
python3 cloudflare_traffic_analytics.py --zone-id "$CLOUDFLARE_ZONE_ID"
```

Use a fresh shell or reassign `CLOUDFLARE_API_TOKEN` before switching from
analytics to DNS. Accidentally leaving the DNS-write token in that generic
variable defeats the benefit of separate credentials.

## Installation and first-time setup

### 1. Create an isolated Python environment

From the toolkit directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install requests
```

The scripts require Python 3.10 or newer and the `requests` package. There is no
`pyproject.toml`, lock file, or pinned dependency version in this directory, so
dependency installation is not reproducible by the repository alone.

### 2. Create two Cloudflare API tokens

Use API tokens, not the Global API Key. Restrict each token to the one account
and one zone this toolkit will operate.

- **Analytics token:** use read-only analytics access. Cloudflare's current
  GraphQL setup documentation describes `Account Analytics: Read`, with the
  relevant zone resources selected. Depending on the account and datasets,
  `Zone Analytics Read` may also be relevant; verify the token against the
  actual GraphQL queries before competition day.
- **DNS token:** use `Zone / DNS / Write` for only the intended zone. The tool
  must list records before every write and `DNS Write` includes that access. If
  `zone_id` is omitted from policy, zone lookup may additionally require
  `Zone Read`; supplying and validating an explicit zone ID avoids relying on a
  name search.

Useful official references:

- <https://developers.cloudflare.com/analytics/graphql-api/getting-started/authentication/api-token-auth/>
- <https://developers.cloudflare.com/fundamentals/api/get-started/create-token/>
- <https://developers.cloudflare.com/fundamentals/api/reference/permissions/>

Apply Cloudflare token TTL and client-IP restrictions where operationally
possible. Store tokens in a secret manager or protected runtime environment,
not in this repository, shell history, plan files, or cron command lines.

### 3. Obtain the zone ID

In the Cloudflare dashboard, open the zone and copy its 32-character zone ID.
Set it for analytics:

```bash
export CLOUDFLARE_ZONE_ID="replace-with-zone-id"
```

Put the same ID in a private copy of the DNS policy. Keeping `zone_name` and
`zone_id` together causes the DNS manager to fetch that zone by ID and reject it
if Cloudflare reports a different name.

### 4. Make a private policy copy

The committed `cloudflare_dns_policy.json` is an example. Do not use its
`ctf.example.com` values for a real zone.

```bash
cp cloudflare_dns_policy.json cloudflare_dns_policy.local.json
chmod 600 cloudflare_dns_policy.local.json
```

The repository's `.gitignore` does not currently ignore `*.local.json`. Take
care not to commit environment-specific names or operational details.

### 5. Export tokens without echoing them

For an interactive shell, one option is:

```bash
read -rsp "Analytics token: " CLOUDFLARE_ANALYTICS_TOKEN; echo
export CLOUDFLARE_ANALYTICS_TOKEN

read -rsp "DNS token: " CLOUDFLARE_DNS_TOKEN; echo
export CLOUDFLARE_DNS_TOKEN
```

Environment variables are safer than command-line arguments but are not a
complete secret store; same-user or privileged processes may be able to inspect
the process environment.

## Recommended pre-event checkout

Run these steps while change pressure is low:

1. Review the private DNS policy line by line.
2. Confirm that exact names and suffixes cover only records the tool may change.
3. Set `allow_delete` and `allow_sensitive_types` to `false` initially.
4. Verify the DNS token and zone.
5. List all records and capture an explicit full-zone backup.
6. Run analytics once and inspect `settings.json` for dataset availability and
   plan-specific limits.
7. Exercise a dry-run upsert against an allowlisted test record.
8. Verify filesystem permissions on backups, logs, and analytics output.

Direct DNS verification in the current checkout:

```bash
export CLOUDFLARE_API_TOKEN="$CLOUDFLARE_DNS_TOKEN"

python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  verify
```

Then make a full-zone backup:

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  backup \
  --output backups/pre-event.json \
  --reason "Approved pre-event full-zone backup"
```

`backup` is read-only with respect to Cloudflare, but it writes the complete
zone contents locally.

## Safe test lab you can run now

You can test most of the toolkit without allowing it to change DNS. Use a
Cloudflare zone you own; a free-plan test zone is sufficient for DNS exercises,
although GraphQL dataset availability and retention depend on the zone's plan
and traffic.

### If the CTF has not assigned your DNS zone yet

Do not invent or infer a competition zone and do not point the tools at an
unrelated domain. Until the organizers provide an authorized Cloudflare
account, zone, and credentials, limit testing to the offline checks below. The
committed `ctf.example.com` policy is illustrative and cannot be used as a real
target.

Prepare these items without real values:

- a private policy template with placeholders for `zone_name` and `zone_id`;
- protected `test-artifacts/backups` and analytics-output directories;
- the Python virtual environment and `requests` dependency;
- an operator checklist naming who may hold the DNS-write token and who reviews
  `--execute` commands;
- a test plan that leaves apex, wildcard, sensitive-type, and delete operations
  disabled.

When access is issued, establish scope from the organizers' standing
information first. Record the account name/ID, exact zone name, zone ID, token
owner, permitted actions, and competition start/end time. Then confirm the zone
in the Cloudflare dashboard before placing it in policy.

If the team receives an API token with `Zone Read`, the following is a read-only
discovery fallback:

```bash
read -rsp "Cloudflare read token: " CLOUDFLARE_DISCOVERY_TOKEN; echo
export CLOUDFLARE_DISCOVERY_TOKEN

curl --silent --show-error --fail-with-body \
  --header "Authorization: Bearer $CLOUDFLARE_DISCOVERY_TOKEN" \
  "https://api.cloudflare.com/client/v4/zones?status=active&per_page=50"
```

Review the returned `result[].name`, `result[].id`, and account metadata against
the organizer-provided scope. Do not select a zone merely because the token can
see it. If `jq` is available, a compact view is:

```bash
curl --silent --show-error --fail-with-body \
  --header "Authorization: Bearer $CLOUDFLARE_DISCOVERY_TOKEN" \
  "https://api.cloudflare.com/client/v4/zones?status=active&per_page=50" \
  | jq -r '.result[] | [.account.name, .account.id, .name, .id, .status] | @tsv'
```

Unset the temporary token afterward:

```bash
unset CLOUDFLARE_DISCOVERY_TOKEN
```

The current toolkit cannot perform this discovery itself. The DNS manager needs
at least `zone_name`, and the analytics collector requires `zone_id`. If the
token has DNS permissions but no `Zone Read`, ask for the organizer-provided
zone ID rather than broadening token scope casually.

### Level 1: completely offline smoke test

From the repository root:

```bash
python3 -m py_compile cloudflare_scripts/*.py
python3 cloudflare_scripts/cloudflare_dns_manager.py --help
python3 cloudflare_scripts/cloudflare_traffic_analytics.py --help
```

This checks imports, syntax, and CLI construction. It does not validate API
queries, credentials, policy behavior against live records, or the broken
controller-to-child paths.

### Level 2: live but read-only Cloudflare test

Create a private policy with your real `zone_name` and `zone_id`. For the first
test, keep all destructive gates false and allow only a test hostname:

```json
{
  "zone_name": "example.com",
  "zone_id": "replace-with-your-zone-id",
  "token_env": "CLOUDFLARE_API_TOKEN",
  "allowed_names": ["toolkit-test.example.com"],
  "allowed_name_suffixes": [],
  "allowed_types": ["A", "AAAA", "CNAME", "TXT"],
  "allow_apex_changes": false,
  "allow_wildcards": false,
  "allow_delete": false,
  "allow_sensitive_types": false,
  "allow_proxy_changes": false,
  "max_changes_per_run": 2,
  "default_ttl": 300,
  "backup_dir": "test-artifacts/backups",
  "audit_log": "test-artifacts/dns.audit.jsonl",
  "request_timeout_seconds": 20,
  "retries": 3,
  "user_agent": "cloudflare-toolkit-test/1.0",
  "require_comment_prefix": "TEST:"
}
```

Use a zone-scoped `DNS Read` token for a test that is incapable of writing at
Cloudflare's permission layer:

```bash
cd cloudflare_scripts
umask 077
export CLOUDFLARE_API_TOKEN="replace-with-dns-read-token"

python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json verify

python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json list --all

python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  backup --output test-artifacts/backups/first-test.json \
  --reason "Read-only toolkit test"
```

If a token has only `DNS Read`, the explicit `zone_id` path is preferable. The
tool validates that ID with `GET /zones/{zone_id}`, an endpoint that accepts DNS
read/write authorization. Leaving `zone_id` empty makes the tool call
`GET /zones`, whose documented permission is `Zone Read`.

For analytics, use a different analytics-read token:

```bash
export CLOUDFLARE_API_TOKEN="replace-with-analytics-read-token"
export CLOUDFLARE_ZONE_ID="replace-with-your-zone-id"

python3 cloudflare_traffic_analytics.py \
  --zone-id "$CLOUDFLARE_ZONE_ID" \
  --output ./test-artifacts/analytics
```

Expected result: the script prints one summary line for 5m, 10m, and 24h and
then the saved directory. A quiet test zone may legitimately contain zero
events. If a dataset is unavailable or has less than 24 hours of retention, the
script will fail with a dataset-specific error; that is still useful capability
information.

### Level 3: prove dry-run protections against live state

Switch to a zone-scoped DNS-write token, but do **not** supply `--execute`:

```bash
export CLOUDFLARE_API_TOKEN="replace-with-zone-scoped-dns-write-token"

python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  upsert \
  --type A \
  --name toolkit-test.example.com \
  --content 192.0.2.10 \
  --ttl 300 \
  --comment "TEST: dry-run only" \
  --reason "Validate dry-run planning"
```

Replace `example.com` with your zone in both policy and command. `192.0.2.10`
is documentation-only address space, which makes it suitable for a plan that
must never be executed. The expected final line is:

```text
DRY RUN: no Cloudflare changes were made. Add --execute to apply.
```

Then verify that the record was not created:

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json list --all
```

Inspect `test-artifacts/dns.audit.jsonl`; it should contain a `dry_run` event
with the proposed operation. This validates live planning, policy checks, and
audit output without authorizing a DNS mutation.

### Level 4: optional disposable-record execution

Only do this in a zone you own and only after Levels 1–3 succeed. Replace the
documentation IP with an origin/test address you intentionally want published,
review the dry-run, and repeat the identical command with `--execute`. Confirm
the new record through `list` and independent DNS resolution. Cleanup requires
temporarily enabling `allow_delete`, an exact delete confirmation, another
dry-run, and then `--execute`; do not broaden the suffix allowlist just to make
cleanup easier.

## File-by-file deep dive

### `cloudflare_controller.py`

**Purpose:** intended unified dispatcher and credential separator.

It exposes two top-level areas:

```text
cloudflare_controller.py analytics [child arguments]
cloudflare_controller.py dns [child arguments]
```

For analytics it reads `CLOUDFLARE_ANALYTICS_TOKEN`; for DNS it reads
`CLOUDFLARE_DNS_TOKEN`. Missing tokens return exit code 2. It starts the selected
child using the same Python interpreter as the controller and returns the
child's exit code.

**What it does not do:** it does not interpret child flags, validate zone IDs,
load the DNS policy, create output directories, or add `--execute`. The safety
logic lives in the children.

**Current limitations:** both child paths are stale and child `--help` is not
forwarded correctly. It also preserves the caller's working directory. Even
after fixing the filenames, relative config, output, backup, and audit paths are
resolved against where the operator launched the controller—not necessarily
the directory containing the scripts.

### `cloudflare_traffic_analytics.py`

**Purpose:** read-only snapshot collector using Cloudflare's GraphQL Analytics
API at `https://api.cloudflare.com/client/v4/graphql`.

One run uses a single UTC end time and creates three overlapping windows:

```text
5m  = end minus 5 minutes  -> end
10m = end minus 10 minutes -> end
24h = end minus 24 hours   -> end
```

The script first queries dataset settings for:

- whether each dataset is enabled;
- maximum query duration;
- maximum page size;
- retention (`notOlderThan`);
- available fields.

It then queries two datasets for every window:

- `firewallEventsAdaptive`: individual firewall/security rows including action,
  source, client IP, country, host, path, query string, user agent, Ray ID, and
  timestamp;
- `httpRequestsAdaptiveGroups`: grouped HTTP rows with dimensions for country,
  host, path, method, and edge response status, plus request count, response
  bytes, and visits.

If Cloudflare limits maximum query duration, the script divides a window into
adjacent chunks. Requested row limits are reduced to the dataset's advertised
maximum page size.

#### Analytics command

```bash
export CLOUDFLARE_API_TOKEN="$CLOUDFLARE_ANALYTICS_TOKEN"

python3 cloudflare_traffic_analytics.py \
  --zone-id "$CLOUDFLARE_ZONE_ID" \
  --output ./output \
  --firewall-limit 10000 \
  --http-limit 10000 \
  --timeout 30 \
  --retries 3
```

Arguments:

| Argument | Default | Meaning |
| --- | ---: | --- |
| `--zone-id` | `$CLOUDFLARE_ZONE_ID` | Zone tag used in all GraphQL filters |
| `--token-env` | `CLOUDFLARE_API_TOKEN` | Name of the environment variable holding the token |
| `--output` | `output` | Parent directory for timestamped runs |
| `--firewall-limit` | `10000` | Maximum rows requested per firewall chunk |
| `--http-limit` | `10000` | Maximum grouped rows requested per HTTP chunk |
| `--timeout` | `30` | Per-request timeout in seconds |
| `--retries` | `3` | Retries after the first attempt |

HTTP 429 responses, HTTP 5xx responses, connection errors, and timeouts are
retried with exponential delays of up to eight seconds. GraphQL errors and most
HTTP 4xx responses fail immediately.

#### Analytics output

Each run creates:

```text
output/YYYYMMDDTHHMMSSZ/
├── settings.json
├── manifest.json
├── 5m/
│   ├── firewall_events.json
│   ├── firewall_events.csv
│   ├── http_analytics.json
│   ├── http_analytics.csv
│   └── summary.json
├── 10m/
└── 24h/
```

`settings.json` records Cloudflare's declared dataset limits. `manifest.json`
records the shared collection time and row totals per window. The JSON files
preserve API structure; CSV files flatten nested keys with dotted names.

`summary.json` ranks the top 20 values in each category and calculates:

- returned firewall-event count;
- firewall actions, sources, IPs, paths, and countries;
- estimated HTTP request total from grouped row counts;
- response bytes and visits;
- HTTP hosts, paths, countries, statuses, and methods.

#### How to interpret analytics safely

- HTTP rows are aggregates, not raw request logs.
- A row limit is not pagination. This script requests one page per time chunk.
  If a busy window exceeds that page, results may be incomplete.
- Cloudflare may sample adaptive datasets. `estimated_requests` should not be
  treated as an exact billing or forensic count.
- The three windows overlap by design. Do not add their totals together.
- Firewall deduplication uses timestamp, Ray ID, client IP, action, and path.
- HTTP rows from separate duration chunks are appended, not re-aggregated into
  a single row per dimension. The summary still sums their counts correctly.
- A retention failure in the 24-hour query aborts the run. Smaller-window files
  may already exist, while `manifest.json` may not yet have been written.
- Output contains client IPs, URLs/query strings, and user agents. Protect it as
  security telemetry, not as harmless reporting data.

The script exits 0 on success, 1 on a collection/API failure, and 2 for missing
credentials, a missing zone ID, or invalid non-positive row limits.

### `cloudflare_dns_policy.json`

**Purpose:** local authorization boundary for the DNS manager. Cloudflare token
permissions are the external boundary; this file is the tool's narrower
boundary. Both must permit an action.

| Field | Meaning and operational consequence |
| --- | --- |
| `zone_name` | Required canonical zone. All configured and requested names must be inside it. |
| `zone_id` | Optional ID. When supplied, it is fetched and checked against `zone_name`. When omitted, the tool searches for one active exact-name zone. |
| `token_env` | Environment variable the DNS manager reads. Direct use defaults to `CLOUDFLARE_API_TOKEN`. |
| `allowed_names` | Exact record names that may be changed. Safest scope. |
| `allowed_name_suffixes` | Allows the suffix itself and every descendant. For example, `apps.example.com` also permits `anything.apps.example.com`. Use sparingly. |
| `allowed_types` | Record types the manager may change or include in scoped reconciliation. Must not be empty. |
| `allow_apex_changes` | Allows changes where the record name equals the zone name. |
| `allow_wildcards` | Intended wildcard gate. Currently ineffective because the DNS-name regex rejects `*` before this setting can allow it. |
| `allow_delete` | Required for explicit delete, delete-missing plans, and restore. |
| `allow_sensitive_types` | Required for `MX`, `NS`, `DNSKEY`, and `DS`, in addition to listing the type in `allowed_types`. |
| `allow_proxy_changes` | Controls changes to `proxied` state, including changes introduced through upsert/apply. |
| `max_changes_per_run` | Hard cap on create/update/delete operations in one invocation. Minimum is 1. |
| `default_ttl` | Used when a desired record omits TTL. Valid values are 1 (automatic) or 60–86400 seconds. |
| `backup_dir` | Default automatic/manual backup directory, relative to the current working directory. |
| `audit_log` | Append-only-by-convention JSONL path, relative to the current working directory. |
| `request_timeout_seconds` | REST request timeout. |
| `retries` | Retry count after the first REST attempt. |
| `user_agent` | HTTP User-Agent sent to Cloudflare. |
| `require_comment_prefix` | If a record has a comment, the comment must start with this prefix. Despite the name, it does not require every record to have a comment. |

The committed example permits only exact `web.ctf.example.com` and
`api.ctf.example.com` records of type A, AAAA, CNAME, or TXT. It denies apex,
wildcard, delete, and sensitive-record operations, but permits proxy changes.

### `cloudflare_dns_manager.py`

**Purpose:** policy-checked DNS inspection and mutation using Cloudflare REST
API v4.

The client uses bearer-token authentication and calls these endpoints:

| Operation | REST request |
| --- | --- |
| Token verification | `GET /user/tokens/verify` |
| Validate configured ID | `GET /zones/{zone_id}` |
| Resolve ID by name | `GET /zones?name=...&status=active` |
| List records | `GET /zones/{zone_id}/dns_records` with pagination |
| Create | `POST /zones/{zone_id}/dns_records` |
| Update | `PATCH /zones/{zone_id}/dns_records/{record_id}` |
| Delete | `DELETE /zones/{zone_id}/dns_records/{record_id}` |

The manager retries REST 429 and 5xx responses plus connection/timeouts. It
expects Cloudflare's normal JSON envelope with `success: true`.

#### Common command form

The top-level `--config` option must come before the subcommand:

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  COMMAND [COMMAND OPTIONS]
```

All mutating commands require `--reason`. They are dry-run unless `--execute`
is also supplied.

#### `verify`: check token, zone, and DNS reads

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  verify
```

This verifies token status, resolves and validates the zone, and lists its DNS
records. It is a real network/API test but makes no Cloudflare changes. Success
is appended to the audit log.

#### `list`: show current DNS state

```bash
# Only records inside the current policy scope
python3 cloudflare_dns_manager.py --config cloudflare_dns_policy.local.json list

# Complete zone, machine-readable
python3 cloudflare_dns_manager.py --config cloudflare_dns_policy.local.json \
  list --all --json > current-zone.json
```

Without `--all`, records are filtered by allowed name, type, sensitive-type,
apex, and wildcard policy. `--all` bypasses local display filtering, not
Cloudflare token scope. Shell redirection creates files according to the
caller's umask; protect exported zone data manually.

#### `backup`: make a sealed full-zone backup

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  backup \
  --output backups/before-change.json \
  --reason "Before approved DNS maintenance"
```

Backups include every DNS record returned by Cloudflare—not only allowlisted
records—plus zone name, zone ID, hostname, timestamp, reason, tool version, and
a SHA-256 digest of the records array. They are written atomically with mode
0600. The digest detects accidental/tampered record-array changes; it is not a
signature and provides no authenticity against an attacker who can rewrite both
the records and digest.

#### `upsert`: create or update one record

Preview first:

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  upsert \
  --type A \
  --name web.ctf.example.com \
  --content 192.0.2.10 \
  --ttl 300 \
  --proxied true \
  --comment "ProsVsJoes: approved web origin" \
  --reason "Restore approved web origin"
```

After reviewing the exact printed operation, execute the same command with
`--execute` appended.

Matching behavior matters:

- exact name/type/content match: update differing fields or do nothing;
- one existing record with the same name/type: update it, including content;
- multiple existing values with that name/type and no exact-content match:
  refuse and require an explicit apply plan;
- no name/type match: create.

Record validation is strongest for A and AAAA addresses and DNS-name targets
used by CNAME/NS/PTR. Other supported types receive only general non-empty
content validation; Cloudflare performs the final type-specific validation.

#### `apply`: reconcile a policy-scoped desired set

A safe additive plan:

```json
{
  "format": "cf-dns-defense-plan-v1",
  "delete_missing": false,
  "records": [
    {
      "type": "A",
      "name": "web.ctf.example.com",
      "content": "192.0.2.10",
      "ttl": 300,
      "proxied": true,
      "comment": "ProsVsJoes: approved web origin"
    },
    {
      "type": "TXT",
      "name": "api.ctf.example.com",
      "content": "owner=blue-team",
      "ttl": 300,
      "comment": "ProsVsJoes: ownership marker"
    }
  ]
}
```

Preview it:

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  apply desired-records.json \
  --reason "Reconcile approved service records"
```

Execute only after review:

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  apply desired-records.json \
  --reason "Reconcile approved service records" \
  --execute
```

By default, current allowlisted records omitted from the plan remain untouched.
Deletion occurs only when either the file says `"delete_missing": true` or the
command includes `--delete-missing`, and policy also sets `allow_delete: true`.

An unwrapped JSON array is accepted as an additive record list. The object form
with an explicit format and deletion flag is easier to review and audit.

#### `delete`: delete one exact record

Three gates apply: `allow_delete: true`, an exact name/type/content match, and an
exact confirmation phrase using the canonical lowercase name and uppercase
type.

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  delete \
  --type A \
  --name web.ctf.example.com \
  --content 192.0.2.10 \
  --confirm-delete "DELETE web.ctf.example.com A" \
  --reason "Remove retired approved endpoint"
```

The command above is still a dry-run. Append `--execute` only after checking the
preview.

#### `proxy`: enable or disable Cloudflare proxying

This works only for A, AAAA, and CNAME records, requires
`allow_proxy_changes: true`, and requires one exact matching record:

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  proxy \
  --type A \
  --name web.ctf.example.com \
  --content 192.0.2.10 \
  --enabled true \
  --reason "Place public web endpoint behind Cloudflare"
```

Again, append `--execute` only after preview. Proxying changes the publicly
returned address and request path through Cloudflare; confirm the origin and
application are prepared for that behavior.

#### `restore`: reconcile current allowed scope to a backup

Restore is intentionally not an unrestricted full-zone rollback. It:

1. checks backup format, zone name, zone ID, and records SHA-256;
2. discards backup records outside the policy as it exists now;
3. compares current allowlisted records with allowed backup records;
4. creates, updates, and deletes within that scope.

It requires `allow_delete: true` because reconciliation can remove current
records that were absent from the backup. It also requires an exact phrase:

```bash
python3 cloudflare_dns_manager.py \
  --config cloudflare_dns_policy.local.json \
  restore backups/pre-event.json \
  --confirm-restore "RESTORE ctf.example.com" \
  --reason "Recover approved DNS scope from pre-event state"
```

Preview and inspect every operation, then repeat with `--execute`. If the policy
changed after backup creation, records no longer allowed will not be restored.
This is a deliberate safety boundary, but it can surprise an operator expecting
a complete zone rollback.

## DNS write safety model

Every non-empty executing change set follows this order:

1. Fetch live records and construct operations.
2. Enforce name, type, sensitive-type, apex, delete, and proxy policy.
3. Enforce `max_changes_per_run`.
4. Print the plan.
5. Require `--execute`.
6. Fetch all records again and write an automatic pre-change backup.
7. Append a `change_set_started` audit event containing the operations.
8. Apply operations sequentially.
9. Audit each applied operation and final completion/failure.

Important consequences:

- There is no transaction and no automatic rollback. If operation 4 of 8
  fails, the first three remain applied. The error points to the recovery
  backup, and an operator must assess and restore.
- Operations are planned before the pre-change backup fetch and are not
  recomputed afterward. A concurrent DNS edit can make record IDs or assumptions
  stale. Use one DNS operator/process at a time.
- The automatic backup covers the full zone, but restore remains policy-scoped.
- Dry-runs still contact Cloudflare and require a working token because the tool
  plans against live state.
- Dry-runs append full planned operations to the audit log. Record content and
  operational reasons are therefore sensitive.

## Audit log and backup handling

The JSONL audit log may contain:

- operator-provided reasons;
- full before/after record details;
- backup paths and integrity hashes;
- API errors;
- host and zone metadata.

It does not intentionally contain API tokens. Unlike backup creation, audit-log
creation does not explicitly force mode 0600; its permissions depend on the
process umask and existing file permissions. Before use:

```bash
umask 077
mkdir -p backups output
chmod 700 backups output
touch cf_dns_defense.audit.jsonl
chmod 600 cf_dns_defense.audit.jsonl
```

If the policy uses other paths, apply permissions there instead. Note that the
example audit filename in policy is still the old internal name.

## Suggested competition workflow

### Before contact

```text
verify token/zone -> list all -> full backup -> analytics test -> dry-run test
```

Keep deletion disabled. Save the backup to separate protected storage. Record
the backup SHA-256 externally if you need stronger tamper evidence than the
self-contained records digest.

### During monitoring

Run analytics at a cadence appropriate to storage and API limits. Review:

- sudden rises in firewall events;
- unexpected allowed/challenge/block action changes;
- unfamiliar client IPs, countries, hosts, and paths;
- spikes in 4xx/5xx status groups;
- unexpected methods;
- mismatch between 5m, 10m, and normal 24h patterns.

Do not sum overlapping windows or infer that missing rows prove no traffic.

### During an approved DNS response

```text
list current -> manual backup -> dry-run -> peer/read-back review -> execute
-> list again -> independently resolve DNS -> inspect audit
```

Use DNS Guardian or `dig` through multiple resolvers for independent post-change
verification. Cloudflare API success proves control-plane acceptance, not that
every resolver immediately returns the intended answer.

### After a failed multi-operation change

1. Stop other writers.
2. Read the `change_set_failed` audit entry and note `completed` count.
3. List the live zone; do not assume which operations landed based only on the
   local preview.
4. Inspect the automatic recovery backup.
5. Preview a policy-scoped restore or create a smaller corrective apply plan.
6. Execute only the reviewed recovery.
7. Verify from the API and external DNS resolvers.

## Scheduling analytics

Because the current controller is broken, schedule the analytics child directly
until it is repaired. Prefer a protected environment file over embedding a
token in the crontab. A conceptual cron entry is:

```cron
*/5 * * * * cd /opt/cloudflare-toolkit && . ./.analytics-env && ./.venv/bin/python cloudflare_traffic_analytics.py --output ./output >> ./collector.log 2>&1
```

Protect `.analytics-env` with mode 0600 and `collector.log` with a restrictive
umask. Every five-minute run repeats the last 24 hours, so raw storage grows
quickly and contains substantial duplication. Apply retention only to the
dedicated output directory and preserve runs needed for incident evidence.

## Troubleshooting

### Controller says the child file does not exist

Cause: stale child filenames in `cloudflare_controller.py`. Use the child scripts
directly or update the constants to the actual filenames.

### DNS manager says `cf_dns_defense.json` is missing

Cause: stale default configuration filename. Pass:

```bash
--config cloudflare_dns_policy.json
```

or use your private policy path.

### Controller child `--help` is rejected

Cause: the wrapper's current `argparse` arrangement does not forward that flag.
Run the child script's `--help` directly.

### Zone lookup returns zero zones

Check zone name, token resource scope, zone status, and whether the token can
read zone metadata. Prefer setting the known zone ID in policy.

### DNS dry-run fails before showing a plan

Dry-run is not offline. It must authenticate, resolve the zone, and read current
records. Check token environment, permissions, network access, policy path, and
zone identifiers.

### Comment-prefix policy appears not to require a comment

That is current behavior. It validates the prefix only when `comment` is
present. Treat the setting as “required prefix for provided comments.”

### Wildcard changes fail even when enabled

The current DNS-name regular expression excludes `*`; therefore the wildcard
gate cannot make a wildcard name valid. This requires a code fix before wildcard
records can be managed.

### Analytics reports retention failure for 24h

The zone/plan may expose less than 24 hours for a queried dataset. Inspect
`settings.json`. The program has fixed windows and no command-line option to
disable or shorten only the 24-hour window, so adapting this requires code
change. A partial timestamped output directory may remain.

### Analytics totals seem low

Check `maxPageSize`, requested limits, sampling, dataset availability, and
whether one query chunk can return more rows than its single-page limit. This
collector does not paginate beyond one page per chunk.

## Known gaps to resolve before relying on the toolkit

Priority order:

1. Fix controller child filenames and the DNS default policy filename.
2. Add automated tests for policy validation, reconciliation, dry-run behavior,
   backup integrity, controller dispatch, and mocked API failures.
3. Make child help forwarding work.
4. Resolve all relative paths from a deliberate base (script directory, config
   directory, or explicit working directory) and document that choice.
5. Correct wildcard validation or remove the misleading setting.
6. Move config/client initialization inside DNS error handling so missing config
   and token errors are clean rather than tracebacks.
7. Explicitly protect audit-log permissions.
8. Add analytics pagination/truncation detection and allow configurable windows.
9. Add concurrency protection or re-plan immediately before mutation.
10. Add a dependency manifest and pinned/verified deployment process.

Until those gaps are addressed, the direct-script workflow in this guide is the
most predictable way to operate the toolkit.
