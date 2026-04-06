#!/usr/bin/env python3
"""
Ingest Control for Splunk Observability Cloud

Emergency stop / throttle for metric and trace ingest by service.
Works by locating the ingest token(s) a service uses and applying
token-level limits. All changes are stored in SQLite for exact restoration.

Usage:
  python3 ingest_control.py block   --service api-gateway [--scope metrics|traces|all] [--ttl 30] [--dry-run]
  python3 ingest_control.py unblock --service api-gateway
  python3 ingest_control.py unblock --id 3
  python3 ingest_control.py blocks
  python3 ingest_control.py tokens
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

import requests

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

REALM = os.environ.get("SPLUNK_REALM", "us1")
TOKEN = os.environ.get("SPLUNK_ACCESS_TOKEN", "")

API_BASE = f"https://api.{REALM}.signalfx.com"
STATE_DB = Path("ingest_control.db")

# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------

def api_get(path, params=None):
    headers = {"X-SF-TOKEN": TOKEN, "Content-Type": "application/json"}
    resp = requests.get(f"{API_BASE}{path}", headers=headers, params=params, timeout=30)
    resp.raise_for_status()
    return resp.json()


def api_put(path, body):
    headers = {"X-SF-TOKEN": TOKEN, "Content-Type": "application/json"}
    resp = requests.put(f"{API_BASE}{path}", headers=headers, json=body, timeout=30)
    resp.raise_for_status()
    return resp.json()


# ---------------------------------------------------------------------------
# SQLite — state tracking and audit log
# ---------------------------------------------------------------------------

def db_connect():
    conn = sqlite3.connect(STATE_DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ingest_blocks (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            realm         TEXT NOT NULL,
            service       TEXT NOT NULL,
            token_id      TEXT NOT NULL,
            token_name    TEXT NOT NULL,
            scope         TEXT NOT NULL,
            orig_disabled INTEGER NOT NULL DEFAULT 0,
            orig_dpm      INTEGER,
            orig_apm_spm  INTEGER,
            orig_apm_bpm  INTEGER,
            blocked_at    TEXT NOT NULL,
            ttl_minutes   INTEGER NOT NULL DEFAULT 30,
            unblocked_at  TEXT,
            note          TEXT NOT NULL DEFAULT ''
        )
    """)
    conn.commit()
    return conn


def db_save_block(service, token_id, token_name, scope,
                  orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm,
                  ttl_minutes, note):
    conn = db_connect()
    ts = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        """INSERT INTO ingest_blocks
               (realm, service, token_id, token_name, scope,
                orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm,
                blocked_at, ttl_minutes, note)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (REALM, service, token_id, token_name, scope,
         int(orig_disabled), orig_dpm, orig_apm_spm, orig_apm_bpm,
         ts, ttl_minutes, note)
    )
    conn.commit()
    block_id = cur.lastrowid
    conn.close()
    return block_id


def db_get_active_blocks():
    if not STATE_DB.exists():
        return []
    conn = db_connect()
    rows = conn.execute(
        """SELECT id, realm, service, token_id, token_name, scope,
                  orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm,
                  blocked_at, ttl_minutes, note
           FROM ingest_blocks
           WHERE realm=? AND unblocked_at IS NULL
           ORDER BY blocked_at DESC""",
        (REALM,)
    ).fetchall()
    conn.close()
    return rows


def db_mark_unblocked(block_id):
    conn = db_connect()
    ts = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "UPDATE ingest_blocks SET unblocked_at=? WHERE id=?",
        (ts, block_id)
    )
    conn.commit()
    conn.close()


def db_get_block_by_service(service):
    if not STATE_DB.exists():
        return []
    conn = db_connect()
    rows = conn.execute(
        """SELECT id, token_id, token_name, scope,
                  orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm,
                  blocked_at, ttl_minutes, note
           FROM ingest_blocks
           WHERE realm=? AND service=? AND unblocked_at IS NULL
           ORDER BY blocked_at DESC""",
        (REALM, service)
    ).fetchall()
    conn.close()
    return rows


def db_get_block_by_id(block_id):
    if not STATE_DB.exists():
        return None
    conn = db_connect()
    row = conn.execute(
        """SELECT id, token_id, token_name, scope,
                  orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm,
                  blocked_at, ttl_minutes, service
           FROM ingest_blocks
           WHERE realm=? AND id=? AND unblocked_at IS NULL""",
        (REALM, block_id)
    ).fetchone()
    conn.close()
    return row


def db_get_audit_log(limit=50):
    if not STATE_DB.exists():
        return []
    conn = db_connect()
    rows = conn.execute(
        """SELECT id, service, token_name, scope, blocked_at, ttl_minutes,
                  unblocked_at, note
           FROM ingest_blocks
           WHERE realm=?
           ORDER BY blocked_at DESC LIMIT ?""",
        (REALM, limit)
    ).fetchall()
    conn.close()
    return rows


# ---------------------------------------------------------------------------
# Token helpers
# ---------------------------------------------------------------------------

def fetch_all_tokens():
    try:
        result = api_get("/v2/token", params={"limit": 100})
        return result.get("results", [])
    except Exception as e:
        print(f"  Error fetching tokens: {e}")
        return []


def fetch_token_by_name(name):
    try:
        result = api_get("/v2/token", params={"limit": 100})
        for t in result.get("results", []):
            if t["name"] == name:
                return t
    except Exception:
        pass
    return None


def find_tokens_for_service(service_name):
    """
    Find ingest tokens used by a service by sampling its MTS dimensions.
    Falls back to listing all INGEST tokens if tokenId dimension not found.
    """
    print(f"  Searching for ingest tokens used by service '{service_name}'...")

    mts_list = []
    for query in [f"sf_service:{service_name}", f"service.name:{service_name}"]:
        try:
            result = api_get("/v2/metrictimeseries", params={"query": query, "limit": 200})
            mts_list = result.get("results", [])
            if mts_list:
                break
        except Exception:
            pass

    token_ids = set()
    for mts in mts_list:
        dims = mts.get("dimensions", {})
        tid  = dims.get("tokenId") or dims.get("sf_tokenId")
        if tid:
            token_ids.add(str(tid))

    all_tokens = fetch_all_tokens()
    token_map  = {t["id"]: t for t in all_tokens}

    if token_ids:
        matched = [token_map[tid] for tid in token_ids if tid in token_map]
        ingest  = [t for t in matched if "INGEST" in t.get("authScopes", [])]
        if ingest:
            return ingest
        if matched:
            return matched

    # Fallback: return all INGEST tokens with a warning
    print(f"  Could not find tokenId in MTS for '{service_name}' — showing all INGEST tokens.")
    print(f"  You may need to select manually. All INGEST tokens will be shown.")
    return [t for t in all_tokens if "INGEST" in t.get("authScopes", [])]


def apply_token_block(token, scope, dry_run=False):
    """Apply block limits to a token. Returns original values tuple."""
    limits        = token.get("limits", {}) or {}
    orig_disabled = token.get("disabled", False)
    orig_dpm      = limits.get("dpmQuota")
    orig_apm_spm  = limits.get("apmSpmLimit")
    orig_apm_bpm  = limits.get("apmBpmLimit")

    if dry_run:
        return orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm

    new_token  = dict(token)
    new_limits = dict(limits)

    if scope == "metrics":
        new_limits["dpmQuota"] = 1        # 1 dpm = effectively stopped
    elif scope == "traces":
        new_limits["apmSpmLimit"] = 0
        new_limits["apmBpmLimit"] = 0
    elif scope == "all":
        new_token["disabled"] = True

    new_token["limits"] = new_limits
    api_put(f"/v2/token/{token['name']}", new_token)
    return orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm


def apply_token_restore(token_name, scope, orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm):
    """Restore a token to its original limit values."""
    token = fetch_token_by_name(token_name)
    if not token:
        print(f"  Warning: token '{token_name}' not found — may have been deleted or renamed")
        return

    new_token  = dict(token)
    new_limits = dict(token.get("limits", {}) or {})

    if scope == "metrics":
        new_limits["dpmQuota"] = orig_dpm
    elif scope == "traces":
        new_limits["apmSpmLimit"] = orig_apm_spm
        new_limits["apmBpmLimit"] = orig_apm_bpm
    elif scope == "all":
        new_token["disabled"] = bool(orig_disabled)

    new_token["limits"] = new_limits
    api_put(f"/v2/token/{token_name}", new_token)


# ---------------------------------------------------------------------------
# TTL auto-expiry
# ---------------------------------------------------------------------------

def check_expired_blocks(silent=False):
    """Auto-unblock any blocks that have passed their TTL."""
    blocks = db_get_active_blocks()
    now    = datetime.now(timezone.utc)
    for row in blocks:
        block_id, realm, service, token_id, token_name, scope, \
            orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm, \
            blocked_at, ttl_minutes, note = row
        blocked_dt = datetime.fromisoformat(blocked_at)
        expires_at = blocked_dt + timedelta(minutes=ttl_minutes)
        if now >= expires_at:
            if not silent:
                print(f"  [AUTO-UNBLOCK] Block #{block_id} for '{service}' expired (TTL {ttl_minutes}m). Restoring...")
            try:
                apply_token_restore(token_name, scope, orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm)
                db_mark_unblocked(block_id)
                if not silent:
                    print(f"  [AUTO-UNBLOCK] Token '{token_name}' restored.")
            except Exception as e:
                if not silent:
                    print(f"  [AUTO-UNBLOCK] Failed to restore token '{token_name}': {e}")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_block(service, scope, ttl_minutes, dry_run, yes, note):
    print(f"\n{'[DRY RUN] ' if dry_run else ''}Blocking ingest for service: '{service}'")
    print(f"  Scope: {scope}  |  TTL: {ttl_minutes}m\n")

    tokens = find_tokens_for_service(service)
    if not tokens:
        print("  No tokens found. Cannot block.")
        return

    # Deduplicate by token id
    seen   = set()
    tokens = [t for t in tokens if not (t["id"] in seen or seen.add(t["id"]))]

    print(f"\n  Found {len(tokens)} token(s) associated with '{service}':")
    for t in tokens:
        scopes_str = ", ".join(t.get("authScopes", []))
        limits     = t.get("limits", {}) or {}
        print(f"    • {t['name']}  (id: {t['id']})  scopes: {scopes_str}")
        print(f"      disabled={t.get('disabled')}  dpmQuota={limits.get('dpmQuota')}  "
              f"apmSpmLimit={limits.get('apmSpmLimit')}  apmBpmLimit={limits.get('apmBpmLimit')}")

    if scope == "all":
        action = "DISABLE token(s) entirely — ALL services on these tokens stop sending data"
    elif scope == "metrics":
        action = "Set dpmQuota=1 — metric datapoint ingest effectively stopped"
    elif scope == "traces":
        action = "Set apmSpmLimit=0 + apmBpmLimit=0 — trace/span ingest stopped"

    print(f"\n  Action: {action}")
    print(f"  Auto-restore in: {ttl_minutes} minutes")
    print(f"\n  WARNING: Data dropped during the block window is permanently lost.")
    print(f"  NOTE: This affects the token, not just '{service}'. All services on")
    print(f"        the same token will be affected.")

    if not dry_run and not yes:
        confirm = input(f"\n  Type 'yes' to proceed: ").strip().lower()
        if confirm != "yes":
            print("  Aborted.")
            return

    for token in tokens:
        label = f"[DRY RUN] " if dry_run else ""
        print(f"\n  {label}Applying block to token '{token['name']}'...")
        try:
            orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm = apply_token_block(
                token, scope, dry_run=dry_run
            )
            if not dry_run:
                block_id = db_save_block(
                    service, token["id"], token["name"], scope,
                    orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm,
                    ttl_minutes, note
                )
                expires = (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).strftime("%Y-%m-%d %H:%M UTC")
                print(f"  Block #{block_id} active — token '{token['name']}' ({scope} blocked)")
                print(f"  Auto-restore at: {expires}")
            else:
                print(f"  Would block token '{token['name']}'")
                print(f"    Original values: disabled={orig_disabled}, dpmQuota={orig_dpm}, "
                      f"apmSpmLimit={orig_apm_spm}, apmBpmLimit={orig_apm_bpm}")
        except Exception as e:
            print(f"  Failed to block token '{token['name']}': {e}")

    if not dry_run:
        print(f"\n  To restore early: python3 ingest_control.py unblock --service {service}")


def cmd_unblock(service=None, block_id=None):
    rows = []

    if block_id is not None:
        row = db_get_block_by_id(block_id)
        if not row:
            print(f"No active block found with id={block_id}")
            return
        bid, token_id, token_name, scope, orig_disabled, orig_dpm, \
            orig_apm_spm, orig_apm_bpm, blocked_at, ttl, svc = row
        rows = [(bid, token_id, token_name, scope, orig_disabled,
                 orig_dpm, orig_apm_spm, orig_apm_bpm, blocked_at, ttl, svc)]
    elif service:
        raw = db_get_block_by_service(service)
        if not raw:
            print(f"No active blocks found for service '{service}'")
            return
        rows = [(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], service)
                for r in raw]
    else:
        print("Specify --service or --id")
        return

    for bid, token_id, token_name, scope, orig_disabled, orig_dpm, \
            orig_apm_spm, orig_apm_bpm, blocked_at, ttl, svc in rows:
        print(f"\nRestoring block #{bid} — service '{svc}', token '{token_name}' ({scope})...")
        try:
            apply_token_restore(token_name, scope, orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm)
            db_mark_unblocked(bid)
            print(f"  Token '{token_name}' restored.")
            print(f"  Original values: disabled={bool(orig_disabled)}, dpmQuota={orig_dpm}, "
                  f"apmSpmLimit={orig_apm_spm}, apmBpmLimit={orig_apm_bpm}")
        except Exception as e:
            print(f"  Failed to restore token '{token_name}': {e}")


def cmd_blocks():
    check_expired_blocks()
    blocks = db_get_active_blocks()

    if not blocks:
        print(f"\nNo active ingest blocks (realm={REALM})")
        return

    now = datetime.now(timezone.utc)
    print(f"\nActive ingest blocks (realm={REALM})\n")
    print(f"{'ID':<5} {'Service':<22} {'Token':<28} {'Scope':<10} {'Blocked At':<18} {'TTL Left':<12} Note")
    print("-" * 105)

    for row in blocks:
        block_id, realm, service, token_id, token_name, scope, \
            orig_disabled, orig_dpm, orig_apm_spm, orig_apm_bpm, \
            blocked_at, ttl_minutes, note = row
        blocked_dt = datetime.fromisoformat(blocked_at)
        expires_at = blocked_dt + timedelta(minutes=ttl_minutes)
        remaining  = expires_at - now
        if remaining.total_seconds() > 0:
            mins    = int(remaining.total_seconds() // 60)
            secs    = int(remaining.total_seconds() % 60)
            ttl_str = f"{mins}m {secs}s"
        else:
            ttl_str = "EXPIRED"
        blocked_str = blocked_at[:16].replace("T", " ")
        print(f"{block_id:<5} {service:<22} {token_name:<28} {scope:<10} "
              f"{blocked_str:<18} {ttl_str:<12} {note or '—'}")

    print(f"\nUnblock: python3 ingest_control.py unblock --service <name>  |  --id <id>")


def cmd_tokens():
    tokens = fetch_all_tokens()
    if not tokens:
        print("No tokens found.")
        return

    print(f"\nOrg tokens (realm={REALM})\n")
    print(f"{'Name':<32} {'Scopes':<20} {'Disabled':<10} {'dpmQuota':<12} {'apmSpmLimit':<13} apmBpmLimit")
    print("-" * 100)
    for t in sorted(tokens, key=lambda x: x["name"]):
        scopes  = ", ".join(t.get("authScopes", []))
        limits  = t.get("limits", {}) or {}
        disabled = t.get("disabled", False)
        print(f"{t['name']:<32} {scopes:<20} {str(disabled):<10} "
              f"{str(limits.get('dpmQuota') or 'null'):<12} "
              f"{str(limits.get('apmSpmLimit') or 'null'):<13} "
              f"{str(limits.get('apmBpmLimit') or 'null')}")


def cmd_audit(limit=50):
    rows = db_get_audit_log(limit)
    if not rows:
        print("No audit log entries.")
        return

    print(f"\nAudit log (realm={REALM}, last {limit})\n")
    print(f"{'ID':<5} {'Service':<22} {'Token':<28} {'Scope':<10} {'Blocked At':<20} {'Unblocked At':<20} Note")
    print("-" * 115)
    for block_id, service, token_name, scope, blocked_at, ttl, unblocked_at, note in rows:
        status = unblocked_at[:16].replace("T", " ") if unblocked_at else "ACTIVE"
        print(f"{block_id:<5} {service:<22} {token_name:<28} {scope:<10} "
              f"{blocked_at[:16].replace('T',' '):<20} {status:<20} {note or '—'}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Ingest Control for Splunk Observability Cloud — emergency stop metric/trace ingest by service",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # Dry run — safe, no changes made
  python3 ingest_control.py block --service api-gateway --dry-run

  # Stop metric ingest for 30 minutes (default TTL)
  python3 ingest_control.py block --service api-gateway --scope metrics

  # Stop trace ingest for 10 minutes, no confirmation prompt
  python3 ingest_control.py block --service api-gateway --scope traces --ttl 10 --yes

  # Stop all ingest (metrics + traces) for 5 minutes
  python3 ingest_control.py block --service api-gateway --scope all --ttl 5

  # Check active blocks
  python3 ingest_control.py blocks

  # Restore early
  python3 ingest_control.py unblock --service api-gateway
  python3 ingest_control.py unblock --id 3

  # List all tokens and their current limits
  python3 ingest_control.py tokens

  # View full audit log
  python3 ingest_control.py audit
        """
    )
    sub = parser.add_subparsers(dest="command")

    p_block = sub.add_parser("block", help="Block ingest for a service")
    p_block.add_argument("--service",   required=True, help="Service name (e.g. api-gateway)")
    p_block.add_argument("--scope",     choices=["metrics", "traces", "all"], default="metrics",
                         help="metrics (default) — stop datapoints; traces — stop spans; all — disable token")
    p_block.add_argument("--ttl",       type=int, default=30,
                         help="Auto-restore after N minutes (default: 30)")
    p_block.add_argument("--dry-run",   action="store_true",
                         help="Show what would happen without making any changes")
    p_block.add_argument("--yes",       action="store_true",
                         help="Skip confirmation prompt")
    p_block.add_argument("--note",      default="", help="Optional note for the audit log")

    p_unblock = sub.add_parser("unblock", help="Restore a blocked service to original state")
    grp = p_unblock.add_mutually_exclusive_group(required=True)
    grp.add_argument("--service", help="Service name to unblock")
    grp.add_argument("--id",      type=int, dest="block_id", help="Specific block ID to restore")

    sub.add_parser("blocks", help="List all active blocks with TTL countdown")
    sub.add_parser("tokens", help="List all org tokens and their current limits")

    p_audit = sub.add_parser("audit", help="View full block/unblock audit log")
    p_audit.add_argument("--limit", type=int, default=50, help="Number of entries (default: 50)")

    args = parser.parse_args()

    if not TOKEN:
        print("Error: SPLUNK_ACCESS_TOKEN not set")
        sys.exit(1)

    if STATE_DB.exists():
        check_expired_blocks(silent=True)

    if args.command == "block":
        cmd_block(args.service, args.scope, args.ttl, args.dry_run, args.yes, args.note)
    elif args.command == "unblock":
        cmd_unblock(service=args.service, block_id=args.block_id)
    elif args.command == "blocks":
        cmd_blocks()
    elif args.command == "tokens":
        cmd_tokens()
    elif args.command == "audit":
        cmd_audit(limit=args.limit)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
