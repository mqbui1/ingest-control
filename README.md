# Ingest Control for Splunk Observability Cloud

Emergency stop / throttle for metric and trace ingest by service. When a cardinality explosion or runaway instrumentation is detected, this tool lets you immediately stop data flowing in from a specific service while the fix is applied — then restore to the original state with a single command.

## How it works

Splunk Observability Cloud does not have a per-service server-side filter API. Ingest control works at the **token level**:

1. The tool finds which ingest token(s) a service is using by sampling `tokenId` from the service's MTS dimensions
2. Applies a limit to that token based on the selected scope
3. Stores the original values in SQLite for exact restoration
4. Auto-restores after the TTL expires (default 30 minutes)

### Scopes

| Scope | Mechanism | What it stops |
|-------|-----------|---------------|
| `metrics` (default) | Sets `dpmQuota=1` on the token | Metric datapoint ingest |
| `traces` | Sets `apmSpmLimit=0` + `apmBpmLimit=0` | APM span/trace ingest |
| `all` | Sets `disabled=true` on the token | All ingest on that token |

> **Important:** Token-level limits affect **all services** sharing that token. The tool shows which token will be affected and warns you before making any changes.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export SPLUNK_ACCESS_TOKEN=<your-api-token>   # must have token write permissions
export SPLUNK_REALM=us1                        # us0, us1, us2, eu0, ap0, etc.
```

## Usage

```bash
# Dry run — shows what would be blocked, no changes made (always start here)
python3 ingest_control.py block --service api-gateway --dry-run

# Stop metric ingest for 30 minutes (default TTL), with confirmation prompt
python3 ingest_control.py block --service api-gateway --scope metrics

# Stop trace ingest for 10 minutes, skip confirmation
python3 ingest_control.py block --service api-gateway --scope traces --ttl 10 --yes

# Stop all ingest (metrics + traces) for 5 minutes with an audit note
python3 ingest_control.py block --service api-gateway --scope all --ttl 5 \
  --note "cardinality explosion detected — deploying fix"

# Check active blocks with TTL countdown
python3 ingest_control.py blocks

# Restore early by service name
python3 ingest_control.py unblock --service api-gateway

# Restore early by block ID
python3 ingest_control.py unblock --id 3

# List all org tokens and their current limits
python3 ingest_control.py tokens

# View full block/unblock audit log
python3 ingest_control.py audit
```

## Safety features

| Feature | Detail |
|---------|--------|
| `--dry-run` | Shows exactly what would be blocked and what the original values are — no API calls made |
| Confirmation prompt | Required before any destructive action unless `--yes` is passed |
| TTL auto-restore | Every block has a TTL (default 30m); expired blocks are auto-restored at the start of every command |
| Exact restoration | Original token values (`dpmQuota`, `apmSpmLimit`, `disabled`) stored in SQLite and restored precisely |
| Audit log | Every block and unblock is recorded with timestamp, token name, scope, and optional note |
| Token warning | Shows which token will be affected and all its current limits before proceeding |

## Block / unblock flow

```
Cardinality explosion detected
          |
          v
python3 ingest_control.py block --service api-gateway --dry-run
          |  (review what would be blocked)
          v
python3 ingest_control.py block --service api-gateway --scope metrics --ttl 30
          |  (block confirmed, TTL starts)
          v
Apply fix (deploy OTel Collector config, redeploy service, etc.)
          |
          v
python3 ingest_control.py unblock --service api-gateway
          |  (or wait for TTL to auto-restore)
          v
python3 ingest_control.py tokens   (verify limits restored)
```

## State file

All state is stored in `ingest_control.db` (SQLite) in the working directory. The `ingest_blocks` table contains a full audit trail of every block and restore operation.

## Limitations

- **Token-level granularity**: There is no Splunk Observability Cloud API for per-service server-side metric filtering. Blocking affects all services sharing the same ingest token.
- **Trace filtering**: For per-service trace filtering without affecting other services, apply an OTel Collector `filter` processor at the collector level and redeploy.
- **Data loss**: Data dropped during the block window is permanently lost — no backfill possible.
- **Token permissions**: The API token must have token write permissions (`UPDATE_TOKEN`) to modify other tokens.
