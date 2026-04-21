from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import asdict, is_dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from sitewatch.auth_profiles import (
    auth_profile_public_view,
    auth_profile_storage_view,
    auth_profile_summary,
    auth_profile_requires_secret_storage,
    protect_auth_profile_settings,
    reveal_auth_profile_settings,
)
from sitewatch.scanners.models import (
    CONTRACT_VERSION,
    LEGACY_SCAN_CONTRACT_VERSION,
    is_current_scan_contract_version,
    normalize_confidence,
    normalize_finding,
    normalize_scan_contract_version,
)


SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL UNIQUE,
    host TEXT NOT NULL,
    root_hostname TEXT NOT NULL DEFAULT '',
    allow_subdomains INTEGER NOT NULL DEFAULT 0,
    asset_type TEXT NOT NULL DEFAULT 'website',
    environment TEXT NOT NULL DEFAULT 'production',
    authorization_note TEXT NOT NULL,
    verification_token TEXT NOT NULL DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'unverified',
    verification_method TEXT NOT NULL DEFAULT '',
    verification_checked_at TEXT,
    verification_error TEXT NOT NULL DEFAULT '',
    verified_at TEXT,
    auth_profile_id INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    profile_type TEXT NOT NULL,
    settings_json TEXT NOT NULL DEFAULT '{}',
    summary_json TEXT NOT NULL DEFAULT '{}',
    settings_encrypted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL,
    scanner TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'quick',
    user_id TEXT NOT NULL DEFAULT 'local-operator',
    requester_ip TEXT NOT NULL DEFAULT '',
    requester_user_agent TEXT NOT NULL DEFAULT '',
    scan_reason TEXT NOT NULL DEFAULT '',
    auth_profile_id INTEGER,
    status TEXT NOT NULL,
    contract_version TEXT NOT NULL DEFAULT '',
    requested_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    max_runtime_seconds INTEGER NOT NULL DEFAULT 300,
    error TEXT,
    FOREIGN KEY (asset_id) REFERENCES assets(id)
);

CREATE TABLE IF NOT EXISTS pages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    url TEXT NOT NULL,
    status_code INTEGER,
    content_type TEXT,
    title TEXT,
    headers_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    asset_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    url TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    source TEXT NOT NULL,
    scanner TEXT NOT NULL DEFAULT 'builtin-passive',
    category TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT 'medium',
    fingerprint TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (asset_id) REFERENCES assets(id)
);

CREATE TABLE IF NOT EXISTS assessment_access_tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL,
    status TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    provider_hint TEXT NOT NULL DEFAULT '',
    http_status INTEGER,
    requested_by INTEGER,
    checked_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(id)
);

CREATE TABLE IF NOT EXISTS scan_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    scanner TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    label TEXT NOT NULL,
    content_type TEXT NOT NULL,
    body TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS scan_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    message TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS report_branding (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE,
    company_name TEXT NOT NULL DEFAULT '',
    report_title TEXT NOT NULL DEFAULT '',
    client_name TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS scan_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL,
    scanner TEXT NOT NULL DEFAULT 'builtin-passive',
    mode TEXT NOT NULL DEFAULT 'quick',
    frequency TEXT NOT NULL DEFAULT 'weekly',
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at TEXT,
    last_run_at TEXT,
    last_scan_id INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets(id)
);

CREATE TABLE IF NOT EXISTS finding_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL,
    author TEXT NOT NULL DEFAULT 'local-operator',
    text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id)
);

CREATE TABLE IF NOT EXISTS finding_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL,
    old_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    changed_by TEXT NOT NULL DEFAULT 'local-operator',
    note TEXT NOT NULL DEFAULT '',
    changed_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id)
);

CREATE TABLE IF NOT EXISTS integration_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL UNIQUE,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    asset_id INTEGER NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    read INTEGER NOT NULL DEFAULT 0,
    dismissed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (asset_id) REFERENCES assets(id)
);

-- Step 9 — Active Defense Layer.
-- `ip_blocks` is the authoritative list of currently-blocking decisions.
-- One row per IP+source; updated in place when a block extends. The engine
-- keeps an in-memory cache for the hot lookup path and reads from this
-- table on startup so blocks survive restarts.
CREATE TABLE IF NOT EXISTS ip_blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'auto',
    decision TEXT NOT NULL DEFAULT 'block',
    hits INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT,
    UNIQUE (ip, source)
);
CREATE INDEX IF NOT EXISTS idx_ip_blocks_ip ON ip_blocks(ip);
CREATE INDEX IF NOT EXISTS idx_ip_blocks_expires ON ip_blocks(expires_at);

-- `block_events` is an append-only log of every detect/block decision.
-- Powers the "recent activity" view, top-IPs, and top-reasons stats.
-- We always log the decision even when not blocking (for visibility).
CREATE TABLE IF NOT EXISTS block_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    asset_id INTEGER,
    severity TEXT NOT NULL DEFAULT 'info',
    blocked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_block_events_created ON block_events(created_at);
CREATE INDEX IF NOT EXISTS idx_block_events_ip ON block_events(ip);

-- Trust scorecard snapshots: one row per asset per capture (asset_id NULL = workspace).
-- Used to compute trends ("improving / stable / worsening") and weekly summaries.
CREATE TABLE IF NOT EXISTS trust_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER,
    captured_at TEXT NOT NULL,
    overall_score INTEGER NOT NULL DEFAULT 0,
    overall_grade TEXT NOT NULL DEFAULT 'F',
    vuln_score INTEGER NOT NULL DEFAULT 0,
    identity_score INTEGER NOT NULL DEFAULT 0,
    protection_score INTEGER NOT NULL DEFAULT 0,
    blocked_threats_24h INTEGER NOT NULL DEFAULT 0,
    critical_open INTEGER NOT NULL DEFAULT 0,
    high_open INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL DEFAULT 'limited',
    payload_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_trust_snapshots_asset ON trust_snapshots(asset_id);
CREATE INDEX IF NOT EXISTS idx_trust_snapshots_captured ON trust_snapshots(captured_at);

CREATE TABLE IF NOT EXISTS notification_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_type TEXT NOT NULL,
    name TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    alert_rules_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS delivery_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    channel_id INTEGER NOT NULL,
    channel_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    response_code INTEGER,
    response_body TEXT,
    attempt_number INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    next_retry_at TEXT,
    FOREIGN KEY (alert_id) REFERENCES alerts(id),
    FOREIGN KEY (channel_id) REFERENCES notification_channels(id)
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    scan_bypass_secret TEXT,
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    request_ip TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_pwreset_user ON password_reset_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_pwreset_exp ON password_reset_tokens(expires_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id INTEGER,
    actor_name TEXT NOT NULL DEFAULT '',
    action_type TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    owner_user_id INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS client_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL,
    email TEXT NOT NULL COLLATE NOCASE,
    role TEXT NOT NULL DEFAULT 'client_viewer',
    invited_at TEXT NOT NULL,
    accepted_at TEXT,
    last_login_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (client_id) REFERENCES clients(id),
    UNIQUE (client_id, email)
);
CREATE INDEX IF NOT EXISTS idx_client_members_email ON client_members(email);

CREATE TABLE IF NOT EXISTS client_branding (
    client_id INTEGER PRIMARY KEY,
    company_name TEXT NOT NULL DEFAULT '',
    logo_data_url TEXT NOT NULL DEFAULT '',
    primary_color TEXT NOT NULL DEFAULT '',
    accent_color TEXT NOT NULL DEFAULT '',
    footer_text TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_branding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    company_name TEXT NOT NULL DEFAULT '',
    logo_data_url TEXT NOT NULL DEFAULT '',
    primary_color TEXT NOT NULL DEFAULT '',
    accent_color TEXT NOT NULL DEFAULT '',
    footer_text TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS client_invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    member_id INTEGER NOT NULL,
    token TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL,
    purpose TEXT NOT NULL DEFAULT 'invite',
    FOREIGN KEY (member_id) REFERENCES client_members(id)
);
CREATE INDEX IF NOT EXISTS idx_client_invites_token ON client_invites(token);

CREATE TABLE IF NOT EXISTS client_sessions (
    id TEXT PRIMARY KEY,
    member_id INTEGER NOT NULL,
    client_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (member_id) REFERENCES client_members(id),
    FOREIGN KEY (client_id) REFERENCES clients(id)
);

CREATE TABLE IF NOT EXISTS report_shares (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL DEFAULT 0,
    scope_type TEXT NOT NULL DEFAULT 'scan',
    scope_id INTEGER NOT NULL DEFAULT 0,
    label TEXT NOT NULL DEFAULT '',
    token TEXT NOT NULL UNIQUE,
    expires_at TEXT,
    password_hash TEXT NOT NULL DEFAULT '',
    created_by_user_id INTEGER,
    created_by_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    access_count INTEGER NOT NULL DEFAULT 0,
    last_accessed_at TEXT,
    last_accessed_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_report_shares_token ON report_shares(token);
CREATE INDEX IF NOT EXISTS idx_report_shares_scan ON report_shares(scan_id);
-- idx_report_shares_scope is created post-migration (see _migrate)

CREATE TABLE IF NOT EXISTS share_access_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    share_id INTEGER NOT NULL,
    accessed_at TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT 'view',
    FOREIGN KEY (share_id) REFERENCES report_shares(id)
);
CREATE INDEX IF NOT EXISTS idx_share_access_share ON share_access_log(share_id);

-- Generic background job queue (SQLite-backed)
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    payload_json TEXT NOT NULL DEFAULT '{}',
    priority INTEGER NOT NULL DEFAULT 0,
    dedupe_key TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    run_after TEXT NOT NULL,
    locked_at TEXT,
    locked_by TEXT,
    last_error TEXT,
    related_entity_type TEXT,
    related_entity_id TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_status_run ON jobs(status, run_after, priority);
CREATE INDEX IF NOT EXISTS idx_jobs_type_status ON jobs(type, status);
CREATE INDEX IF NOT EXISTS idx_jobs_dedupe ON jobs(dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_jobs_completed ON jobs(completed_at) WHERE completed_at IS NOT NULL;
"""

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value)


class Database:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterable[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as connection:
            connection.executescript(SCHEMA)
            self._ensure_column(connection, "assets", "root_hostname", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "assets", "allow_subdomains", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "assets", "asset_type", "TEXT NOT NULL DEFAULT 'website'")
            self._ensure_column(connection, "assets", "environment", "TEXT NOT NULL DEFAULT 'production'")
            self._ensure_column(connection, "assets", "verification_token", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "assets", "verification_status", "TEXT NOT NULL DEFAULT 'unverified'")
            self._ensure_column(connection, "assets", "verification_method", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "assets", "verification_checked_at", "TEXT")
            self._ensure_column(connection, "assets", "verification_error", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "assets", "verified_at", "TEXT")
            self._ensure_column(connection, "assets", "auth_profile_id", "INTEGER")
            self._ensure_column(connection, "auth_profiles", "summary_json", "TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(connection, "auth_profiles", "settings_encrypted", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "scans", "target", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "scans", "mode", "TEXT NOT NULL DEFAULT 'quick'")
            self._ensure_column(connection, "scans", "user_id", "TEXT NOT NULL DEFAULT 'local-operator'")
            self._ensure_column(connection, "scans", "requester_ip", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "scans", "requester_user_agent", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "scans", "scan_reason", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "scans", "auth_profile_id", "INTEGER")
            self._ensure_column(connection, "scans", "contract_version", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "scans", "max_runtime_seconds", "INTEGER NOT NULL DEFAULT 300")
            self._ensure_column(connection, "scans", "scan_group_id", "TEXT")
            self._ensure_column(connection, "scans", "partial_error_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "scans", "error_summary", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "scans", "cancellation_requested", "INTEGER NOT NULL DEFAULT 0")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_scans_group ON scans(scan_group_id)")
            self._ensure_column(connection, "findings", "scanner", "TEXT NOT NULL DEFAULT 'builtin-passive'")
            self._ensure_column(connection, "findings", "category", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "confidence", "TEXT NOT NULL DEFAULT 'medium'")
            self._ensure_column(connection, "findings", "fingerprint", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "metadata_json", "TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(connection, "findings", "remediation_status", "TEXT NOT NULL DEFAULT 'open'")
            self._ensure_column(connection, "findings", "assignee", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "assignee_name", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "assignee_email", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "owner_source", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ticket_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ticket_provider", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ticket_url", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ticket_key", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ticket_status_cached", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ticket_last_synced_at", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "assignee_user_id", "INTEGER")
            self._ensure_column(connection, "findings", "ai_suggestion", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ai_generated_at", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ai_edited", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "findings", "ai_model", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "findings", "ai_updated_by", "TEXT NOT NULL DEFAULT ''")
            # Step 8 — indexes for the global Tasks query and the verification
            # loop. The Tasks endpoint filters on remediation_status (always),
            # asset_id (often), severity (often), and orders by created_at;
            # the verification loop scans by (asset_id, remediation_status,
            # scanner). These predicates would full-scan `findings` once the
            # table grows, so cover them explicitly.
            connection.execute("CREATE INDEX IF NOT EXISTS idx_findings_remstatus ON findings(remediation_status)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_findings_asset_remstatus ON findings(asset_id, remediation_status)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint) WHERE fingerprint != ''")
            # Phase 8 — launch readiness perf indexes. The findings list is
            # almost always loaded by scan, scan history pages page through
            # scans by asset ordered by requested_at, and the platform
            # monitoring view joins assessment_access_tests by asset. These
            # three indexes were the remaining hot paths without coverage.
            connection.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_scans_asset_requested ON scans(asset_id, requested_at DESC)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_aat_asset_checked ON assessment_access_tests(asset_id, checked_at DESC)")
            self._ensure_column(connection, "assets", "client_id", "INTEGER")
            # Step 9 — Active Defense per-asset metadata. These flags are
            # advisory: SiteWatch does not sit in front of the asset's
            # traffic, so the user toggles them when they have installed
            # protection (CrowdSec, Cloudflare, WAF, etc.) on the asset.
            # Surfaces in the dashboard and powers the recommendation tie-in.
            self._ensure_column(connection, "assets", "protection_enabled", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "assets", "threat_blocking_active", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "assets", "protection_provider", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "scans", "client_id", "INTEGER")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_assets_client ON assets(client_id)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_scans_client ON scans(client_id)")
            # Buyer-trial F-01/F-02 fix: per-tenant ownership column on assets.
            # Existing rows backfill to NULL = "legacy / pre-tenant"; non-admin
            # callers see only their own owned assets, admins see everything,
            # so legacy rows stay visible to operators while new rows enforce
            # tenant isolation across list/detail/scan/finding routes.
            self._ensure_column(connection, "assets", "owner_user_id", "INTEGER")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_assets_owner ON assets(owner_user_id)")
            # Auto-populate scans.client_id from the parent asset on insert/update so
            # tenant filtering on scans is always consistent without changing every
            # callsite of create_scan.
            connection.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_scans_client_id_insert
                AFTER INSERT ON scans
                FOR EACH ROW
                WHEN NEW.client_id IS NULL
                BEGIN
                    UPDATE scans
                    SET client_id = (SELECT client_id FROM assets WHERE id = NEW.asset_id)
                    WHERE id = NEW.id;
                END;
                """
            )
            connection.execute(
                """
                CREATE TRIGGER IF NOT EXISTS trg_assets_client_id_update
                AFTER UPDATE OF client_id ON assets
                FOR EACH ROW
                BEGIN
                    UPDATE scans SET client_id = NEW.client_id WHERE asset_id = NEW.id;
                END;
                """
            )
            # Backfill any historical scans that pre-existed the column.
            connection.execute(
                """
                UPDATE scans
                SET client_id = (SELECT client_id FROM assets WHERE assets.id = scans.asset_id)
                WHERE client_id IS NULL
                """
            )
            connection.execute("UPDATE assets SET root_hostname = host WHERE root_hostname = ''")
            connection.execute("UPDATE assets SET allow_subdomains = 0 WHERE allow_subdomains IS NULL")
            connection.execute("UPDATE assets SET asset_type = 'website' WHERE asset_type = ''")
            connection.execute("UPDATE assets SET environment = 'production' WHERE environment = ''")
            connection.execute("UPDATE assets SET verification_status = 'unverified' WHERE verification_status = ''")
            connection.execute("UPDATE assets SET verification_token = lower(hex(randomblob(16))) WHERE verification_token = ''")
            connection.execute(
                """
                UPDATE scans
                SET contract_version = ?
                WHERE contract_version = ''
                  AND status IN ('queued', 'running')
                """,
                (CONTRACT_VERSION,),
            )
            connection.execute("UPDATE findings SET confidence = 'medium' WHERE confidence = ''")
            connection.execute(
                """
                UPDATE findings
                SET fingerprint = lower(hex(randomblob(12)))
                WHERE fingerprint = ''
                """
            )
            connection.execute(
                """
                UPDATE scans
                SET target = (
                    SELECT a.base_url
                    FROM assets AS a
                    WHERE a.id = scans.asset_id
                )
                WHERE target = ''
                """
            )
            connection.execute("UPDATE scans SET user_id = 'local-operator' WHERE user_id = ''")
            connection.execute(
                "UPDATE scans SET scan_reason = 'Requested from the SiteWatch interface.' WHERE scan_reason = ''"
            )
            self._migrate_auth_profiles(connection)
            # Onboarding state — legacy users are auto-marked complete so
            # they don't get punted into the wizard on next login.
            users_pre_existed = bool(
                connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
                ).fetchone()
            )
            had_users_before = users_pre_existed and bool(
                connection.execute("SELECT 1 FROM users LIMIT 1").fetchone()
            )
            self._ensure_column(connection, "users", "onboarding_step", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "users", "onboarding_complete", "INTEGER NOT NULL DEFAULT 0")
            if had_users_before:
                # All rows that existed before this migration ran get marked
                # complete (they're either admins or pre-onboarding accounts).
                connection.execute(
                    "UPDATE users SET onboarding_complete = 1 "
                    "WHERE onboarding_complete = 0 AND onboarding_step = 0"
                )
            # Share-link scope expansion: legacy rows are scan-scoped.
            self._ensure_column(connection, "report_shares", "scope_type", "TEXT NOT NULL DEFAULT 'scan'")
            self._ensure_column(connection, "report_shares", "scope_id", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "report_shares", "label", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "report_shares", "last_accessed_ip", "TEXT NOT NULL DEFAULT ''")
            connection.execute(
                "UPDATE report_shares SET scope_type='scan', scope_id=scan_id "
                "WHERE scope_id = 0 AND scan_id > 0"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_report_shares_scope "
                "ON report_shares(scope_type, scope_id)"
            )
            self._migrate_super_admin_and_owner_backfill(connection)
            self._migrate_scan_bypass_column(connection)
            self._migrate_user_is_active_column(connection)
            connection.commit()

    def _migrate_scan_bypass_column(self, connection: sqlite3.Connection) -> None:
        """Add the per-tenant scan_bypass_secret column if missing.

        Stored on the users table because the secret is owned by the
        SiteWatch tenant (the customer's own account), not by an
        individual asset — one secret per tenant is what they paste into
        their CDN/WAF rule, regardless of how many sites they monitor.
        """
        cols = {row["name"] for row in connection.execute("PRAGMA table_info(users)")}
        if "scan_bypass_secret" not in cols:
            connection.execute("ALTER TABLE users ADD COLUMN scan_bypass_secret TEXT")

    def _migrate_user_is_active_column(self, connection: sqlite3.Connection) -> None:
        """Add the is_active flag to users for super_admin suspend/reactivate.

        Stored on users (rather than a separate suspensions table) because the
        platform model treats one user row = one tenant: when the platform
        operator suspends a tenant, every login by that user must immediately
        fail. Defaults to 1 so existing accounts stay enabled across upgrades.
        """
        cols = {row["name"] for row in connection.execute("PRAGMA table_info(users)")}
        if "is_active" not in cols:
            connection.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")

    def _migrate_super_admin_and_owner_backfill(self, connection: sqlite3.Connection) -> None:
        """Tenant-isolation migration.

        1. Promote the platform bootstrap account ``admin@sitewatch.local``
           (or, if missing, the lowest-id existing admin) to ``super_admin``
           so cross-tenant visibility remains available to the operator.
        2. For every NULL-owner asset, attempt to assign ownership to a
           user whose email domain matches the asset's host root domain
           (e.g. ``peptivafit.com`` → ``rob@peptivafit.com``). Assets that
           don't match any user stay NULL-owner — only super_admin will
           see them, which is the safe default for legacy/seed data.
        """
        # 1) Bootstrap super_admin.
        sa = connection.execute(
            "SELECT id FROM users WHERE role='super_admin' LIMIT 1"
        ).fetchone()
        if not sa:
            promote = connection.execute(
                "SELECT id FROM users WHERE lower(email)='admin@sitewatch.local' LIMIT 1"
            ).fetchone()
            if not promote:
                promote = connection.execute(
                    "SELECT id FROM users WHERE role='admin' ORDER BY id ASC LIMIT 1"
                ).fetchone()
            if promote:
                connection.execute(
                    "UPDATE users SET role='super_admin', updated_at=? WHERE id=?",
                    (utc_now(), int(promote["id"])),
                )

        # 1b) Designated platform-operator accounts. These emails always
        # carry the super_admin role on every boot — idempotent (skipped
        # if the account is already super_admin or doesn't exist yet).
        # This is the supported way to mint additional operators because
        # the production SQLite file isn't reachable from outside the
        # container, so we promote at startup instead.
        operator_emails = ("rob@scanforgex.com",)
        for op_email in operator_emails:
            connection.execute(
                "UPDATE users SET role='super_admin', updated_at=? "
                "WHERE lower(email)=? AND role != 'super_admin'",
                (utc_now(), op_email.lower()),
            )

        # 2) Backfill NULL-owner assets via host-domain → email-domain match.
        null_assets = connection.execute(
            "SELECT id, host, root_hostname FROM assets WHERE owner_user_id IS NULL"
        ).fetchall()
        if not null_assets:
            return
        # Build a {domain: user_id} map. Prefer the lowest-id match per
        # domain so behavior is deterministic when several accounts share
        # the same email domain.
        users = connection.execute(
            "SELECT id, lower(email) AS email FROM users ORDER BY id ASC"
        ).fetchall()
        domain_to_user: dict[str, int] = {}
        for u in users:
            email = u["email"] or ""
            if "@" not in email:
                continue
            dom = email.split("@", 1)[1].strip().lower()
            if dom and dom not in domain_to_user:
                domain_to_user[dom] = int(u["id"])
        for a in null_assets:
            for candidate in (a["root_hostname"] or "", a["host"] or ""):
                cand = (candidate or "").strip().lower().lstrip(".")
                # Walk parent domains so api.acme.com still maps to acme.com.
                while cand and "." in cand:
                    if cand in domain_to_user:
                        connection.execute(
                            "UPDATE assets SET owner_user_id=? "
                            "WHERE id=? AND owner_user_id IS NULL",
                            (domain_to_user[cand], int(a["id"])),
                        )
                        break
                    cand = cand.split(".", 1)[1]
                if connection.execute(
                    "SELECT owner_user_id FROM assets WHERE id=?", (int(a["id"]),)
                ).fetchone()["owner_user_id"] is not None:
                    break

    def create_asset(
        self,
        name: str,
        base_url: str,
        host: str,
        authorization_note: str,
        *,
        root_hostname: str | None = None,
        allow_subdomains: bool = False,
        asset_type: str = "website",
        environment: str = "production",
        verification_token: str = "",
        verification_status: str = "unverified",
        verification_method: str = "",
        verification_checked_at: str | None = None,
        verification_error: str = "",
        verified_at: str | None = None,
        auth_profile_id: int | None = None,
        owner_user_id: int | None = None,
    ) -> dict[str, Any]:
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO assets (
                    name,
                    base_url,
                    host,
                    root_hostname,
                    allow_subdomains,
                    asset_type,
                    environment,
                    authorization_note,
                    verification_token,
                    verification_status,
                    verification_method,
                    verification_checked_at,
                    verification_error,
                    verified_at,
                    auth_profile_id,
                    owner_user_id,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    base_url,
                    host,
                    root_hostname or host,
                    1 if allow_subdomains else 0,
                    asset_type or "website",
                    environment or "production",
                    authorization_note,
                    verification_token,
                    verification_status or "unverified",
                    verification_method,
                    verification_checked_at,
                    verification_error,
                    verified_at,
                    auth_profile_id,
                    owner_user_id,
                    utc_now(),
                ),
            )
            connection.commit()
            return self.get_asset(cursor.lastrowid)

    def get_asset(self, asset_id: int) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
            return dict(row) if row else None

    def get_asset_by_base_url(self, base_url: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM assets WHERE base_url = ?",
                (base_url,),
            ).fetchone()
            return self._normalize_scan_row(dict(row)) if row else None

    def create_auth_profile(
        self,
        name: str,
        profile_type: str,
        settings: dict[str, Any],
    ) -> dict[str, Any]:
        now = utc_now()
        stored_settings, settings_encrypted, summary = protect_auth_profile_settings(profile_type, settings)
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO auth_profiles (
                    name,
                    profile_type,
                    settings_json,
                    summary_json,
                    settings_encrypted,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    profile_type,
                    json.dumps(stored_settings, sort_keys=True),
                    json.dumps(summary, sort_keys=True),
                    1 if settings_encrypted else 0,
                    now,
                    now,
                ),
            )
            connection.commit()
        return self.get_auth_profile(int(cursor.lastrowid), include_secrets=True) or {}

    def get_auth_profile(self, profile_id: int, *, include_secrets: bool = False) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM auth_profiles WHERE id = ?",
                (profile_id,),
            ).fetchone()
            if not row:
                return None
        profile = self._auth_profile_row(row, include_secrets=include_secrets)
        if include_secrets:
            return profile
        return auth_profile_public_view(profile)

    def list_auth_profiles(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM auth_profiles
                ORDER BY id DESC
                """
            ).fetchall()
        return [auth_profile_public_view(self._auth_profile_row(row, include_secrets=False)) for row in rows]

    def assign_auth_profile_to_asset(self, asset_id: int, auth_profile_id: int | None) -> dict[str, Any] | None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                UPDATE assets
                SET auth_profile_id = ?
                WHERE id = ?
                """,
                (auth_profile_id, asset_id),
            )
            connection.commit()
        return self.get_asset(asset_id)

    @staticmethod
    def _tenant_clause(viewer_user_id: int | None, viewer_role: str | None,
                       alias: str = "a") -> tuple[str, list[Any]]:
        """Tenant-isolation helper.

        Cross-customer visibility is reserved for the platform operator
        role ``super_admin``. Every other role — including per-tenant
        ``admin`` — is scoped to assets they own. ``("", [])`` is also
        returned when no viewer is supplied (back-compat with internal
        helpers that pre-date tenant scoping); HTTP routes always pass a
        viewer so the bypass is unreachable from the public surface.
        """
        if not viewer_user_id or (viewer_role or "") == "super_admin":
            return "", []
        return f" AND {alias}.owner_user_id = ? ", [int(viewer_user_id)]

    def get_asset_owner(self, asset_id: int) -> int | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT owner_user_id FROM assets WHERE id = ?",
                (asset_id,),
            ).fetchone()
            if not row:
                return None
            value = row["owner_user_id"]
            return int(value) if value is not None else None

    def user_can_access_asset(self, asset_id: int, viewer_user_id: int | None,
                              viewer_role: str | None) -> bool:
        """Buyer-trial F-02 ownership probe.

        Admins always pass; every other caller must own the asset.
        Round-3 hardening: NULL-owner rows are admin-only — the previous
        "visible to any authenticated caller" branch was a cross-tenant
        bypass for system-seeded / legacy assets, so it has been removed.
        Returns False when the asset id does not resolve so callers can
        emit a uniform 404.
        """
        if self.get_asset(asset_id) is None:
            return False
        # Cross-customer visibility is reserved for the platform operator
        # role ``super_admin``. Per-tenant ``admin`` is owner-scoped just
        # like analyst/viewer.
        if (viewer_role or "") == "super_admin":
            return True
        owner = self.get_asset_owner(asset_id)
        if owner is None:
            return False
        return owner == int(viewer_user_id or 0)

    def list_assets(self, viewer_user_id: int | None = None,
                    viewer_role: str | None = None) -> list[dict[str, Any]]:
        clause, params = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        with self._connect() as connection:
            rows = connection.execute(
                f"""
                SELECT
                    a.*,
                    (
                        SELECT s.status
                        FROM scans AS s
                        WHERE s.asset_id = a.id
                        ORDER BY s.id DESC
                        LIMIT 1
                    ) AS latest_scan_status,
                    (
                        SELECT s.requested_at
                        FROM scans AS s
                        WHERE s.asset_id = a.id
                        ORDER BY s.id DESC
                        LIMIT 1
                    ) AS latest_scan_requested_at,
                    (
                        SELECT s.scanner
                        FROM scans AS s
                        WHERE s.asset_id = a.id
                        ORDER BY s.id DESC
                        LIMIT 1
                    ) AS latest_scan_scanner,
                    (
                        SELECT s.mode
                        FROM scans AS s
                        WHERE s.asset_id = a.id
                        ORDER BY s.id DESC
                        LIMIT 1
                    ) AS latest_scan_mode,
                    (
                        SELECT COUNT(*)
                        FROM findings AS f
                        WHERE f.asset_id = a.id
                    ) AS finding_count
                FROM assets AS a
                WHERE 1 = 1 {clause}
                ORDER BY a.created_at DESC
                """,
                params,
            ).fetchall()
            return [dict(row) for row in rows]

    def get_asset_detail(self, asset_id: int) -> dict[str, Any] | None:
        asset = self.get_asset(asset_id)
        if not asset:
            return None
        if asset.get("auth_profile_id"):
            asset["auth_profile"] = self.get_auth_profile(int(asset["auth_profile_id"]))
        with self._connect() as connection:
            asset["finding_count"] = int(
                connection.execute(
                    "SELECT COUNT(*) FROM findings WHERE asset_id = ?",
                    (asset_id,),
                ).fetchone()[0]
            )
        asset["recent_scans"] = self.list_asset_scan_history(asset_id)
        asset["scan_count"] = len(asset["recent_scans"])
        latest_scan = asset["recent_scans"][0] if asset["recent_scans"] else None
        asset["latest_scan_status"] = latest_scan.get("status") if latest_scan else None
        asset["latest_scan_requested_at"] = latest_scan.get("requested_at") if latest_scan else None
        asset["latest_scan_scanner"] = latest_scan.get("scanner") if latest_scan else None
        asset["latest_scan_mode"] = latest_scan.get("mode") if latest_scan else None
        asset["comparison"] = self._build_asset_comparison_summary(asset)
        return asset

    def update_asset_verification(
        self,
        asset_id: int,
        *,
        status: str,
        method: str,
        checked_at: str,
        error: str = "",
        verified_at: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                UPDATE assets
                SET verification_status = ?,
                    verification_method = ?,
                    verification_checked_at = ?,
                    verification_error = ?,
                    verified_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    method,
                    checked_at,
                    error,
                    (verified_at or checked_at) if status == "verified" else None,
                    asset_id,
                ),
            )
            connection.commit()
        return self.get_asset(asset_id)

    def create_scan(
        self,
        asset_id: int,
        scanner: str,
        *,
        target: str = "",
        mode: str = "quick",
        user_id: str = "local-operator",
        requester_ip: str = "",
        requester_user_agent: str = "",
        scan_reason: str = "",
        auth_profile_id: int | None = None,
        max_runtime_seconds: int = 300,
        scan_group_id: str | None = None,
    ) -> dict[str, Any]:
        scan: dict[str, Any] | None = None
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO scans (
                    asset_id,
                    scanner,
                    target,
                    mode,
                    user_id,
                    requester_ip,
                    requester_user_agent,
                    scan_reason,
                    auth_profile_id,
                    status,
                    contract_version,
                    requested_at,
                    max_runtime_seconds,
                    scan_group_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                """,
                (
                    asset_id,
                    scanner,
                    target,
                    mode,
                    user_id,
                    requester_ip,
                    requester_user_agent,
                    scan_reason,
                    auth_profile_id,
                    CONTRACT_VERSION,
                    utc_now(),
                    max_runtime_seconds,
                    scan_group_id,
                ),
            )
            connection.commit()
            scan = self.get_scan(cursor.lastrowid)
        if scan:
            self.add_scan_event(
                int(scan["id"]),
                "queued",
                "Authorized scan queued.",
                metadata={
                    "target": target,
                    "user_id": user_id,
                    "requester_ip": requester_ip,
                    "requester_user_agent": requester_user_agent,
                    "scan_reason": scan_reason,
                    "auth_profile_id": auth_profile_id,
                },
                created_at=scan.get("requested_at"),
            )
        return scan

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT
                    s.*,
                    a.name AS asset_name,
                    a.base_url AS asset_base_url,
                    a.host AS asset_host,
                    a.root_hostname AS asset_root_hostname,
                    a.allow_subdomains AS asset_allow_subdomains,
                    a.asset_type AS asset_type,
                    a.environment AS asset_environment,
                    a.auth_profile_id AS asset_auth_profile_id,
                    a.verification_status AS asset_verification_status,
                    a.verification_method AS asset_verification_method,
                    a.verification_checked_at AS asset_verification_checked_at,
                    ap.name AS auth_profile_name,
                    ap.profile_type AS auth_profile_type,
                    (
                        SELECT COUNT(*)
                        FROM findings AS f
                        WHERE f.scan_id = s.id
                    ) AS finding_count,
                    (
                        SELECT COUNT(*)
                        FROM scan_artifacts AS sa
                        WHERE sa.scan_id = s.id
                    ) AS artifact_count
                FROM scans AS s
                JOIN assets AS a ON a.id = s.asset_id
                LEFT JOIN auth_profiles AS ap ON ap.id = s.auth_profile_id
                WHERE s.id = ?
                """,
                (scan_id,),
            ).fetchone()
            return self._normalize_scan_row(dict(row)) if row else None

    def list_scans_by_group(self, group_id: str) -> list[dict[str, Any]]:
        if not group_id:
            return []
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT s.*, a.name AS asset_name, a.base_url AS asset_base_url
                FROM scans AS s
                JOIN assets AS a ON a.id = s.asset_id
                WHERE s.scan_group_id = ?
                ORDER BY s.id ASC
                """,
                (group_id,),
            ).fetchall()
            return [self._normalize_scan_row(dict(row)) for row in rows]

    def get_scanner_runtime_stats(self, sample_size: int = 50) -> dict[str, dict[str, Any]]:
        """Per-scanner aggregates from the most recent runs.

        Returns a dict keyed by scanner id with totals, status counts, an
        average duration over the sample window, and last failure / partial
        / run timestamps.
        """
        with self._connect() as connection:
            scanners = [
                str(row["scanner"])
                for row in connection.execute(
                    "SELECT DISTINCT scanner FROM scans"
                ).fetchall()
            ]
            stats: dict[str, dict[str, Any]] = {}
            for scanner_id in scanners:
                rows = connection.execute(
                    """
                    SELECT id, status, started_at, completed_at, error, error_summary, requested_at
                    FROM scans
                    WHERE scanner = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (scanner_id, int(sample_size)),
                ).fetchall()
                durations: list[int] = []
                counts = {"completed": 0, "partial": 0, "skipped": 0, "failed": 0, "queued": 0, "running": 0}
                last_failure = None
                last_partial = None
                last_run_at = None
                for r in rows:
                    status = str(r["status"] or "")
                    if status == "partial_complete":
                        counts["partial"] += 1
                        if last_partial is None:
                            last_partial = {
                                "scan_id": int(r["id"]),
                                "at": r["completed_at"],
                                "summary": r["error_summary"] or "",
                            }
                    elif status in counts:
                        counts[status] += 1
                    if status == "failed" and last_failure is None:
                        last_failure = {
                            "scan_id": int(r["id"]),
                            "at": r["completed_at"],
                            "message": r["error"] or "",
                        }
                    if last_run_at is None and (r["completed_at"] or r["started_at"] or r["requested_at"]):
                        last_run_at = r["completed_at"] or r["started_at"] or r["requested_at"]
                    if r["started_at"] and r["completed_at"]:
                        try:
                            start = datetime.fromisoformat(r["started_at"].replace("Z", "+00:00"))
                            end = datetime.fromisoformat(r["completed_at"].replace("Z", "+00:00"))
                            ms = int((end - start).total_seconds() * 1000)
                            if ms >= 0:
                                durations.append(ms)
                        except Exception:
                            pass
                avg_duration_ms = int(sum(durations) / len(durations)) if durations else None
                last_success_row = connection.execute(
                    """
                    SELECT id, completed_at FROM scans
                    WHERE scanner = ? AND status IN ('completed', 'partial_complete')
                          AND completed_at IS NOT NULL
                    ORDER BY id DESC LIMIT 1
                    """,
                    (scanner_id,),
                ).fetchone()
                last_success = None
                if last_success_row:
                    last_success = {
                        "scan_id": int(last_success_row["id"]),
                        "at": last_success_row["completed_at"],
                    }
                stats[scanner_id] = {
                    "total_runs": len(rows),
                    "completed": counts["completed"],
                    "partial": counts["partial"],
                    "skipped": counts["skipped"],
                    "failed": counts["failed"],
                    "avg_duration_ms": avg_duration_ms,
                    "last_failure": last_failure,
                    "last_partial": last_partial,
                    "last_run_at": last_run_at,
                    "last_success": last_success,
                }
            return stats

    def get_job_queue_health(self, recent_failure_limit: int = 5) -> dict[str, Any]:
        """Aggregate job-queue counts and most recent failures for the system-health panel."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT status, COUNT(*) AS n FROM jobs GROUP BY status"
            ).fetchall()
            counts: dict[str, int] = {}
            for r in rows:
                counts[str(r["status"] or "unknown")] = int(r["n"] or 0)
            recent = connection.execute(
                """
                SELECT id, type, last_error, completed_at, attempt_count
                FROM jobs
                WHERE status = 'failed'
                ORDER BY id DESC LIMIT ?
                """,
                (int(recent_failure_limit),),
            ).fetchall()
            recent_failures = [
                {
                    "job_id": int(r["id"]),
                    "type": r["type"],
                    "error": r["last_error"] or "",
                    "at": r["completed_at"],
                    "attempts": int(r["attempt_count"] or 0),
                }
                for r in recent
            ]
            oldest_queued_row = connection.execute(
                """
                SELECT MIN(run_after) AS oldest FROM jobs WHERE status = 'queued'
                """
            ).fetchone()
            return {
                "queued": counts.get("queued", 0),
                "running": counts.get("running", 0),
                "failed": counts.get("failed", 0),
                "completed": counts.get("completed", 0),
                "cancelled": counts.get("cancelled", 0),
                "by_status": counts,
                "recent_failures": recent_failures,
                "oldest_queued_at": (oldest_queued_row["oldest"] if oldest_queued_row else None),
            }

    def list_scans(self, asset_id: int | None = None,
                    viewer_user_id: int | None = None,
                    viewer_role: str | None = None) -> list[dict[str, Any]]:
        query = """
            SELECT
                s.*,
                a.name AS asset_name,
                a.base_url AS asset_base_url,
                a.root_hostname AS asset_root_hostname,
                a.allow_subdomains AS asset_allow_subdomains,
                a.environment AS asset_environment,
                a.auth_profile_id AS asset_auth_profile_id,
                a.verification_status AS asset_verification_status,
                ap.name AS auth_profile_name,
                ap.profile_type AS auth_profile_type,
                (
                    SELECT COUNT(*)
                    FROM findings AS f
                    WHERE f.scan_id = s.id
                ) AS finding_count,
                (
                    SELECT COUNT(*)
                    FROM scan_artifacts AS sa
                    WHERE sa.scan_id = s.id
                ) AS artifact_count
            FROM scans AS s
            JOIN assets AS a ON a.id = s.asset_id
            LEFT JOIN auth_profiles AS ap ON ap.id = s.auth_profile_id
            WHERE 1 = 1
        """
        params: list[Any] = []
        if asset_id is not None:
            query += " AND s.asset_id = ?"
            params.append(asset_id)
        # Buyer-trial F-01 fix: scope to assets owned by the caller
        # (admins bypass; legacy NULL-owner rows are excluded for non-admins
        # to prevent cross-tenant scan leakage).
        clause, sp = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        query += clause
        params.extend(sp)
        query += " ORDER BY s.id DESC LIMIT 50"

        with self._connect() as connection:
            rows = connection.execute(query, params).fetchall()
            return [self._normalize_scan_row(dict(row)) for row in rows]

    def list_scans_paginated(
        self,
        *,
        viewer_user_id: int | None = None,
        viewer_role: str | None = None,
        asset_id: int | None = None,
        owner_user_id: int | None = None,
        client_id: int | None = None,
        status: str | None = None,
        scanner: str | None = None,
        mode: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        q: str | None = None,
        sort: str = "newest",
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Paginated, filterable scan list for the admin Scans page.
        Returns {scans, total, page, page_size, has_more}.

        Why a new method instead of extending list_scans():
        - list_scans() is used by the per-asset detail loader and returns
          a hardcoded LIMIT 50; changing its signature risks rippling
          breakage across the existing scan-detail / asset-history flows.
        - This variant is purpose-built for the admin Scans table that
          must scale to hundreds of thousands of rows. It computes the
          total count via a separate COUNT(*) so the table can render
          true pagination controls."""
        page = max(1, int(page or 1))
        page_size = min(500, max(1, int(page_size or 50)))
        offset = (page - 1) * page_size

        where = ["1 = 1"]
        params: list[Any] = []
        if asset_id is not None:
            where.append("s.asset_id = ?")
            params.append(int(asset_id))
        if owner_user_id is not None:
            where.append("a.owner_user_id = ?")
            params.append(int(owner_user_id))
        if client_id is not None:
            where.append("s.client_id = ?")
            params.append(int(client_id))
        if status:
            where.append("s.status = ?")
            params.append(str(status))
        if scanner:
            where.append("s.scanner = ?")
            params.append(str(scanner))
        if mode:
            where.append("s.mode = ?")
            params.append(str(mode))
        # requested_at/completed_at are stored as ISO 8601 TEXT, which sorts
        # lexicographically. Compare as strings to keep the index/range valid.
        if date_from:
            where.append("COALESCE(s.completed_at, s.requested_at) >= ?")
            params.append(str(date_from))
        if date_to:
            where.append("COALESCE(s.completed_at, s.requested_at) <= ?")
            params.append(str(date_to))
        if q:
            term = f"%{q}%"
            where.append("(a.name LIKE ? OR s.target LIKE ? OR s.scanner LIKE ?)")
            params.extend([term, term, term])
        # Tenant isolation — admins/super_admin see everything; everyone
        # else only sees scans for assets they own (mirrors list_scans).
        clause, sp = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        if clause.strip():
            # _tenant_clause returns "" for admins or " AND ..." otherwise.
            where.append(clause.lstrip(" AND ").strip() or "1=1")
            params.extend(sp)

        order = "s.id DESC" if sort != "oldest" else "s.id ASC"
        where_sql = " AND ".join(where)
        base_from = (
            "FROM scans AS s "
            "JOIN assets AS a ON a.id = s.asset_id "
            "LEFT JOIN auth_profiles AS ap ON ap.id = s.auth_profile_id "
            f"WHERE {where_sql}"
        )

        with self._connect() as conn:
            total_row = conn.execute(f"SELECT COUNT(*) AS n {base_from}", params).fetchone()
            total = int(total_row["n"]) if total_row else 0
            rows = conn.execute(
                f"""SELECT s.*,
                    a.name AS asset_name,
                    a.base_url AS asset_base_url,
                    a.root_hostname AS asset_root_hostname,
                    a.owner_user_id AS asset_owner_user_id,
                    ap.name AS auth_profile_name,
                    (SELECT COUNT(*) FROM findings AS f WHERE f.scan_id = s.id) AS finding_count
                {base_from}
                ORDER BY {order}
                LIMIT ? OFFSET ?""",
                [*params, page_size, offset],
            ).fetchall()
            scans = [self._normalize_scan_row(dict(r)) for r in rows]

        # Owner-email enrichment in one extra query (avoids N+1).
        owner_ids = {int(s["asset_owner_user_id"]) for s in scans if s.get("asset_owner_user_id")}
        if owner_ids:
            with self._connect() as conn:
                placeholders = ",".join(["?"] * len(owner_ids))
                rows = conn.execute(
                    f"SELECT id, email FROM users WHERE id IN ({placeholders})",
                    list(owner_ids),
                ).fetchall()
                emails = {int(r["id"]): r["email"] or "" for r in rows}
            for s in scans:
                s["owner_email"] = emails.get(int(s.get("asset_owner_user_id") or 0), "")
        else:
            for s in scans:
                s["owner_email"] = ""

        return {
            "scans": scans,
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": (offset + len(scans)) < total,
        }

    def list_assets_paginated(
        self,
        *,
        viewer_user_id: int | None = None,
        viewer_role: str | None = None,
        q: str | None = None,
        verification_status: str | None = None,
        client_id: int | None = None,
        environment: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Paginated, filterable asset list for the admin Assets view.

        Returns lightweight rows (no detail / no findings list) plus the
        latest scan summary, finding count, and joined client name.
        Tenant isolation mirrors list_assets()."""
        page = max(1, int(page or 1))
        page_size = min(500, max(1, int(page_size or 50)))
        offset = (page - 1) * page_size

        where = ["1 = 1"]
        params: list[Any] = []
        if verification_status:
            where.append("a.verification_status = ?")
            params.append(str(verification_status))
        if client_id is not None:
            where.append("a.client_id = ?")
            params.append(int(client_id))
        if environment:
            where.append("a.environment = ?")
            params.append(str(environment))
        if q:
            term = f"%{q}%"
            where.append("(a.name LIKE ? OR a.base_url LIKE ? OR a.host LIKE ?)")
            params.extend([term, term, term])
        clause, sp = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        if clause.strip():
            where.append(clause.lstrip(" AND ").strip() or "1=1")
            params.extend(sp)

        where_sql = " AND ".join(where)
        base_from = f"FROM assets AS a WHERE {where_sql}"
        with self._connect() as conn:
            total = int(conn.execute(
                f"SELECT COUNT(*) AS n {base_from}", params,
            ).fetchone()["n"])
            rows = conn.execute(
                f"""SELECT a.id, a.name, a.base_url, a.host, a.root_hostname,
                       a.environment, a.asset_type, a.verification_status,
                       a.client_id, a.owner_user_id, a.created_at,
                       (SELECT c.name FROM clients AS c WHERE c.id = a.client_id) AS client_name,
                       (SELECT s.status FROM scans AS s WHERE s.asset_id = a.id
                        ORDER BY s.id DESC LIMIT 1) AS latest_scan_status,
                       (SELECT s.requested_at FROM scans AS s WHERE s.asset_id = a.id
                        ORDER BY s.id DESC LIMIT 1) AS latest_scan_requested_at,
                       (SELECT s.scanner FROM scans AS s WHERE s.asset_id = a.id
                        ORDER BY s.id DESC LIMIT 1) AS latest_scan_scanner,
                       (SELECT s.mode FROM scans AS s WHERE s.asset_id = a.id
                        ORDER BY s.id DESC LIMIT 1) AS latest_scan_mode,
                       (SELECT COUNT(*) FROM findings AS f WHERE f.asset_id = a.id) AS finding_count,
                       (SELECT COUNT(*) FROM findings AS f WHERE f.asset_id = a.id
                        AND f.severity IN ('critical','high')
                        AND COALESCE(f.remediation_status,'open') NOT IN
                            ('fixed','verified','false_positive','accepted_risk'))
                        AS open_high_count
                {base_from}
                ORDER BY a.created_at DESC
                LIMIT ? OFFSET ?""",
                [*params, page_size, offset],
            ).fetchall()
            assets = [dict(r) for r in rows]

        return {
            "assets": assets,
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": (offset + len(assets)) < total,
        }

    def list_findings_paginated(
        self,
        *,
        viewer_user_id: int | None = None,
        viewer_role: str | None = None,
        severity: str | None = None,
        remediation_status: str | None = None,
        client_id: int | None = None,
        asset_id: int | None = None,
        assignee_user_id: int | None = None,
        scanner: str | None = None,
        q: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Paginated, filterable findings list for the admin Findings view.

        Returns lightweight triage rows (no full description / evidence)
        joined with asset name + base URL + client name + assignee email.
        Tenant isolation via the owning asset (matches list_findings)."""
        page = max(1, int(page or 1))
        page_size = min(500, max(1, int(page_size or 50)))
        offset = (page - 1) * page_size

        where = ["1 = 1"]
        params: list[Any] = []
        if severity:
            where.append("f.severity = ?")
            params.append(str(severity))
        if remediation_status:
            where.append("COALESCE(f.remediation_status,'open') = ?")
            params.append(str(remediation_status))
        if client_id is not None:
            where.append("a.client_id = ?")
            params.append(int(client_id))
        if asset_id is not None:
            where.append("f.asset_id = ?")
            params.append(int(asset_id))
        if assignee_user_id is not None:
            where.append("f.assignee_user_id = ?")
            params.append(int(assignee_user_id))
        if scanner:
            where.append("f.scanner = ?")
            params.append(str(scanner))
        if q:
            term = f"%{q}%"
            where.append("(f.title LIKE ? OR f.url LIKE ? OR a.name LIKE ?)")
            params.extend([term, term, term])
        clause, sp = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        if clause.strip():
            where.append(clause.lstrip(" AND ").strip() or "1=1")
            params.extend(sp)

        where_sql = " AND ".join(where)
        base_from = (
            "FROM findings AS f "
            "JOIN assets AS a ON a.id = f.asset_id "
            f"WHERE {where_sql}"
        )
        # Severity-first triage order, newest within each band.
        order = (
            "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id DESC"
        )
        with self._connect() as conn:
            total = int(conn.execute(
                f"SELECT COUNT(*) AS n {base_from}", params,
            ).fetchone()["n"])
            rows = conn.execute(
                f"""SELECT f.id, f.scan_id, f.asset_id, f.title, f.severity,
                       f.url, f.scanner, f.created_at,
                       COALESCE(f.remediation_status,'open') AS remediation_status,
                       f.assignee_user_id,
                       (SELECT u.email FROM users AS u WHERE u.id = f.assignee_user_id) AS assignee_email,
                       f.ticket_status_cached AS ticket_state,
                       f.ticket_provider, f.ticket_url,
                       a.name AS asset_name, a.base_url AS asset_base_url,
                       a.client_id AS client_id,
                       (SELECT c.name FROM clients AS c WHERE c.id = a.client_id) AS client_name,
                       (SELECT MIN(s2.requested_at) FROM scans AS s2
                        JOIN findings AS f2 ON f2.scan_id = s2.id
                        WHERE f2.fingerprint = f.fingerprint AND s2.asset_id = a.id) AS first_seen,
                       (SELECT MAX(s2.requested_at) FROM scans AS s2
                        JOIN findings AS f2 ON f2.scan_id = s2.id
                        WHERE f2.fingerprint = f.fingerprint AND s2.asset_id = a.id) AS last_seen
                {base_from}
                ORDER BY {order}
                LIMIT ? OFFSET ?""",
                [*params, page_size, offset],
            ).fetchall()
            findings = [dict(r) for r in rows]

        return {
            "findings": findings,
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": (offset + len(findings)) < total,
        }

    def list_reports_paginated(
        self,
        *,
        viewer_user_id: int | None = None,
        viewer_role: str | None = None,
        client_id: int | None = None,
        asset_id: int | None = None,
        share_state: str | None = None,
        q: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Paginated reports list (completed scans) for the admin Reports view.

        Client-delivery mental model: returns each completed scan as a
        report with asset/client info, share state, and branding state.
        Tenant isolation via the owning asset.

        share_state values: 'shared' (any active share), 'unshared'."""
        page = max(1, int(page or 1))
        page_size = min(500, max(1, int(page_size or 50)))
        offset = (page - 1) * page_size

        where = ["s.status = 'completed'"]
        params: list[Any] = []
        if client_id is not None:
            where.append("a.client_id = ?")
            params.append(int(client_id))
        if asset_id is not None:
            where.append("s.asset_id = ?")
            params.append(int(asset_id))
        if q:
            term = f"%{q}%"
            where.append("(a.name LIKE ? OR a.base_url LIKE ?)")
            params.extend([term, term])
        clause, sp = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        if clause.strip():
            where.append(clause.lstrip(" AND ").strip() or "1=1")
            params.extend(sp)

        # Share-state filter applied via EXISTS subquery on report_shares.
        if share_state == "shared":
            where.append(
                "EXISTS (SELECT 1 FROM report_shares AS rs "
                "WHERE rs.scope_type = 'scan' AND rs.scope_id = s.id "
                "AND rs.revoked = 0)"
            )
        elif share_state == "unshared":
            where.append(
                "NOT EXISTS (SELECT 1 FROM report_shares AS rs "
                "WHERE rs.scope_type = 'scan' AND rs.scope_id = s.id "
                "AND rs.revoked = 0)"
            )

        where_sql = " AND ".join(where)
        base_from = (
            "FROM scans AS s "
            "JOIN assets AS a ON a.id = s.asset_id "
            f"WHERE {where_sql}"
        )
        with self._connect() as conn:
            total = int(conn.execute(
                f"SELECT COUNT(*) AS n {base_from}", params,
            ).fetchone()["n"])
            rows = conn.execute(
                f"""SELECT s.id AS scan_id, s.asset_id, s.scanner, s.mode,
                       s.requested_at, s.completed_at, s.status,
                       a.name AS asset_name, a.base_url AS asset_base_url,
                       a.client_id AS client_id,
                       (SELECT c.name FROM clients AS c WHERE c.id = a.client_id) AS client_name,
                       (SELECT COUNT(*) FROM findings AS f WHERE f.scan_id = s.id) AS finding_count,
                       (SELECT COUNT(*) FROM report_shares AS rs
                        WHERE rs.scope_type = 'scan' AND rs.scope_id = s.id
                        AND rs.revoked = 0) AS active_share_count,
                       (SELECT COUNT(*) FROM report_branding AS rb WHERE rb.scan_id = s.id) AS has_custom_branding,
                       (SELECT COUNT(*) FROM client_branding AS cb WHERE cb.client_id = a.client_id) AS has_client_branding
                {base_from}
                ORDER BY COALESCE(s.completed_at, s.requested_at) DESC, s.id DESC
                LIMIT ? OFFSET ?""",
                [*params, page_size, offset],
            ).fetchall()
            reports = []
            for r in rows:
                row = dict(r)
                row["share_state"] = "shared" if int(row.get("active_share_count") or 0) > 0 else "unshared"
                row["branding_state"] = (
                    "custom" if int(row.get("has_custom_branding") or 0) > 0
                    else ("client" if int(row.get("has_client_branding") or 0) > 0 else "default")
                )
                # PDF availability: any completed scan can render a PDF.
                row["pdf_available"] = (row.get("status") == "completed")
                reports.append(row)

        return {
            "reports": reports,
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": (offset + len(reports)) < total,
        }

    def list_clients_paginated(
        self,
        *,
        q: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Paginated client list for the admin Clients view.

        Returns lightweight rows: client metadata + member/asset/scan
        counts (already cheap subqueries) + a 'has_branding' flag and
        the most-recent scan timestamp so the operator sees activity
        without a second round-trip per row.

        No tenant clause: super_admin-only page (UI gates this), and
        clients are not owned by tenant users in the same shape as
        assets — they're cross-cutting customer records."""
        page = max(1, int(page or 1))
        page_size = min(500, max(1, int(page_size or 50)))
        offset = (page - 1) * page_size

        where = ["1 = 1"]
        params: list[Any] = []
        if q:
            term = f"%{q}%"
            where.append("c.name LIKE ?")
            params.append(term)
        where_sql = " AND ".join(where)
        base_from = f"FROM clients AS c WHERE {where_sql}"
        with self._lock, self._connect() as conn:
            total = int(conn.execute(
                f"SELECT COUNT(*) AS n {base_from}", params,
            ).fetchone()["n"])
            rows = conn.execute(
                f"""SELECT c.id, c.name, c.owner_user_id, c.created_at,
                       (SELECT COUNT(*) FROM assets a WHERE a.client_id = c.id) AS asset_count,
                       (SELECT COUNT(*) FROM client_members m WHERE m.client_id = c.id AND m.revoked = 0) AS member_count,
                       (SELECT COUNT(*) FROM scans s WHERE s.client_id = c.id) AS scan_count,
                       (SELECT MAX(s.requested_at) FROM scans s WHERE s.client_id = c.id) AS last_scan_at,
                       (SELECT COUNT(*) FROM client_branding cb WHERE cb.client_id = c.id) AS has_branding
                {base_from}
                ORDER BY c.created_at DESC
                LIMIT ? OFFSET ?""",
                [*params, page_size, offset],
            ).fetchall()
            clients = []
            for r in rows:
                d = dict(r)
                d["has_branding"] = bool(int(d.get("has_branding") or 0))
                clients.append(d)
        return {
            "clients": clients,
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": (offset + len(clients)) < total,
        }

    def list_users_paginated(
        self,
        *,
        q: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Paginated user list for the admin Team view.

        Returns lightweight rows + 'last_session_at' (most recent
        sessions.created_at) so the operator can see who's been
        active without per-row queries.

        super_admin-only page (UI gates this); no tenant clause."""
        page = max(1, int(page or 1))
        page_size = min(500, max(1, int(page_size or 50)))
        offset = (page - 1) * page_size

        where = ["1 = 1"]
        params: list[Any] = []
        if q:
            term = f"%{q}%"
            where.append("(u.name LIKE ? OR u.email LIKE ?)")
            params.extend([term, term])
        if role:
            where.append("u.role = ?")
            params.append(str(role))
        if is_active is not None:
            where.append("COALESCE(u.is_active, 1) = ?")
            params.append(1 if is_active else 0)
        where_sql = " AND ".join(where)
        base_from = f"FROM users AS u WHERE {where_sql}"
        with self._lock, self._connect() as conn:
            total = int(conn.execute(
                f"SELECT COUNT(*) AS n {base_from}", params,
            ).fetchone()["n"])
            rows = conn.execute(
                f"""SELECT u.id, u.name, u.email, u.role,
                       COALESCE(u.is_active, 1) AS is_active,
                       u.created_at, u.updated_at,
                       (SELECT MAX(s.created_at) FROM sessions s WHERE s.user_id = u.id) AS last_session_at,
                       (SELECT COUNT(*) FROM assets a WHERE a.owner_user_id = u.id) AS asset_count
                {base_from}
                ORDER BY u.created_at DESC
                LIMIT ? OFFSET ?""",
                [*params, page_size, offset],
            ).fetchall()
            users = []
            for r in rows:
                d = dict(r)
                d["is_active"] = bool(int(d.get("is_active") or 0))
                users.append(d)
        return {
            "users": users,
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": (offset + len(users)) < total,
        }

    def list_alerts_paginated(
        self,
        *,
        viewer_user_id: int | None = None,
        viewer_role: str | None = None,
        severity: str | None = None,
        alert_type: str | None = None,
        include_dismissed: bool = False,
        q: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Paginated cross-asset alerts for the admin Alerts view.

        Joins asset name + owning client; tenant-isolated via the
        owning asset (so a tenant admin only sees their own alerts).

        Distinct from list_alerts() which is per-asset and capped at
        a hard LIMIT with no pagination math."""
        page = max(1, int(page or 1))
        page_size = min(500, max(1, int(page_size or 50)))
        offset = (page - 1) * page_size

        where = ["1 = 1"]
        params: list[Any] = []
        if not include_dismissed:
            where.append("al.dismissed = 0")
        if severity:
            where.append("al.severity = ?")
            params.append(str(severity))
        if alert_type:
            where.append("al.alert_type = ?")
            params.append(str(alert_type))
        if q:
            term = f"%{q}%"
            where.append("(al.title LIKE ? OR al.message LIKE ? OR a.name LIKE ?)")
            params.extend([term, term, term])
        clause, sp = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        if clause.strip():
            where.append(clause.lstrip(" AND ").strip() or "1=1")
            params.extend(sp)

        where_sql = " AND ".join(where)
        base_from = (
            "FROM alerts AS al "
            "JOIN assets AS a ON a.id = al.asset_id "
            f"WHERE {where_sql}"
        )
        with self._connect() as conn:
            total = int(conn.execute(
                f"SELECT COUNT(*) AS n {base_from}", params,
            ).fetchone()["n"])
            rows = conn.execute(
                f"""SELECT al.id, al.scan_id, al.asset_id, al.alert_type,
                       al.severity, al.title, al.message, al.read,
                       al.dismissed, al.created_at,
                       a.name AS asset_name,
                       (SELECT c.name FROM clients c WHERE c.id = a.client_id) AS client_name
                {base_from}
                ORDER BY al.created_at DESC, al.id DESC
                LIMIT ? OFFSET ?""",
                [*params, page_size, offset],
            ).fetchall()
            alerts = []
            for r in rows:
                d = dict(r)
                d["read"] = bool(int(d.get("read") or 0))
                d["dismissed"] = bool(int(d.get("dismissed") or 0))
                alerts.append(d)
        return {
            "alerts": alerts,
            "total": total,
            "page": page,
            "page_size": page_size,
            "has_more": (offset + len(alerts)) < total,
        }

    def platform_totals(self) -> dict[str, Any]:
        """Cross-tenant counts for the admin Platform page header."""
        with self._connect() as conn:
            def _n(sql: str) -> int:
                return int(conn.execute(sql).fetchone()["n"])
            return {
                "users_total": _n("SELECT COUNT(*) AS n FROM users WHERE role != 'super_admin'"),
                "users_active": _n(
                    "SELECT COUNT(*) AS n FROM users "
                    "WHERE role != 'super_admin' AND COALESCE(is_active, 1) = 1"
                ),
                "assets_total": _n("SELECT COUNT(*) AS n FROM assets"),
                "scans_total": _n("SELECT COUNT(*) AS n FROM scans"),
                "scans_running": _n("SELECT COUNT(*) AS n FROM scans WHERE status = 'running'"),
                "clients_total": _n("SELECT COUNT(*) AS n FROM clients"),
                "alerts_unread": _n(
                    "SELECT COUNT(*) AS n FROM alerts WHERE read = 0 AND dismissed = 0"
                ),
            }

    def list_asset_scan_history(self, asset_id: int, limit: int = 12) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT
                    s.*,
                    a.name AS asset_name,
                    a.base_url AS asset_base_url,
                    a.root_hostname AS asset_root_hostname,
                    a.allow_subdomains AS asset_allow_subdomains,
                    a.auth_profile_id AS asset_auth_profile_id,
                    a.verification_status AS asset_verification_status,
                    ap.name AS auth_profile_name,
                    ap.profile_type AS auth_profile_type,
                    (
                        SELECT COUNT(*)
                        FROM findings AS f
                        WHERE f.scan_id = s.id
                    ) AS finding_count,
                    (
                        SELECT COUNT(*)
                        FROM scan_artifacts AS sa
                        WHERE sa.scan_id = s.id
                    ) AS artifact_count
                FROM scans AS s
                JOIN assets AS a ON a.id = s.asset_id
                LEFT JOIN auth_profiles AS ap ON ap.id = s.auth_profile_id
                WHERE s.asset_id = ?
                ORDER BY s.id DESC
                LIMIT ?
                """,
                (asset_id, limit),
            ).fetchall()
            normalised = [self._normalize_scan_row(dict(row)) for row in rows]
            # Step 7: attach a per-scan security score so the timeline can
            # render a risk trend without an extra round-trip per scan.
            # Only completed scans get a score; others stay at None to avoid
            # implying a meaningful baseline from an aborted run.
            with self._connect() as score_conn:
                for item in normalised:
                    if item.get("status") != "completed":
                        item["score"] = None
                        continue
                    finding_rows = score_conn.execute(
                        "SELECT rule_id, severity FROM findings WHERE scan_id = ?",
                        (item["id"],),
                    ).fetchall()
                    item["score"] = self._quick_score(
                        [{"rule_id": r["rule_id"], "severity": r["severity"]} for r in finding_rows]
                    )
            return normalised

    def count_active_scans(self) -> int:
        with self._connect() as connection:
            return int(
                connection.execute(
                    "SELECT COUNT(*) FROM scans WHERE status IN ('queued', 'running')"
                ).fetchone()[0]
            )

    def has_active_scan(self, asset_id: int, scanner: str, mode: str | None = None) -> bool:
        with self._connect() as connection:
            if mode is not None:
                row = connection.execute(
                    """
                    SELECT 1
                    FROM scans
                    WHERE asset_id = ?
                      AND scanner = ?
                      AND mode = ?
                      AND status IN ('queued', 'running')
                    LIMIT 1
                    """,
                    (asset_id, scanner, mode),
                ).fetchone()
            else:
                row = connection.execute(
                    """
                    SELECT 1
                    FROM scans
                    WHERE asset_id = ?
                      AND scanner = ?
                      AND status IN ('queued', 'running')
                    LIMIT 1
                    """,
                    (asset_id, scanner),
                ).fetchone()
            return row is not None

    def list_recent_scan_requests(self, asset_id: int, since: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM scans
                WHERE asset_id = ?
                  AND requested_at >= ?
                ORDER BY requested_at DESC
                """,
                (asset_id, since),
            ).fetchall()
            return [dict(row) for row in rows]

    def list_recent_user_scan_requests(self, user_id: str, since: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM scans
                WHERE user_id = ?
                  AND requested_at >= ?
                ORDER BY requested_at DESC
                """,
                (user_id, since),
            ).fetchall()
            return [dict(row) for row in rows]

    def add_scan_event(
        self,
        scan_id: int,
        event_type: str,
        message: str,
        *,
        metadata: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO scan_events (scan_id, event_type, message, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    event_type,
                    message,
                    json.dumps(metadata or {}, sort_keys=True),
                    created_at or utc_now(),
                ),
            )
            connection.commit()

    def get_scan_events(self, scan_id: int) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT *
                FROM scan_events
                WHERE scan_id = ?
                ORDER BY id ASC
                """,
                (scan_id,),
            ).fetchall()
            return [self._row_with_json(row, "metadata_json", output_field="metadata") for row in rows]

    def mark_scan_started(self, scan_id: int) -> None:
        with self._lock, self._connect() as connection:
            started_at = utc_now()
            connection.execute(
                """
                UPDATE scans
                SET status = 'running', started_at = ?, error = NULL
                WHERE id = ?
                """,
                (started_at, scan_id),
            )
            connection.commit()
        self.add_scan_event(scan_id, "started", "Security assessment started.", created_at=started_at)

    def mark_scan_completed(self, scan_id: int) -> None:
        with self._lock, self._connect() as connection:
            completed_at = utc_now()
            connection.execute(
                """
                UPDATE scans
                SET status = 'completed', completed_at = ?
                WHERE id = ?
                """,
                (completed_at, scan_id),
            )
            connection.commit()
        self.add_scan_event(scan_id, "completed", "Security assessment completed.", created_at=completed_at)

    def mark_scan_partial_complete(
        self,
        scan_id: int,
        *,
        error_count: int,
        error_summary: str,
    ) -> None:
        """Scan produced findings/artifacts but at least one batch or sub-step
        failed or was skipped. Distinct from `completed` so the UI and reports
        can be honest about coverage."""
        with self._lock, self._connect() as connection:
            completed_at = utc_now()
            connection.execute(
                """
                UPDATE scans
                SET status = 'partial_complete',
                    completed_at = ?,
                    partial_error_count = ?,
                    error_summary = ?
                WHERE id = ?
                """,
                (completed_at, int(error_count), error_summary[:500], scan_id),
            )
            connection.commit()
        self.add_scan_event(
            scan_id,
            "partial_complete",
            "Security assessment completed with partial coverage.",
            metadata={"error_count": int(error_count), "error_summary": error_summary[:500]},
            created_at=completed_at,
        )

    def mark_scan_skipped(self, scan_id: int, reason: str) -> None:
        with self._lock, self._connect() as connection:
            completed_at = utc_now()
            connection.execute(
                """
                UPDATE scans
                SET status = 'skipped', completed_at = ?, error = ?
                WHERE id = ?
                """,
                (completed_at, reason, scan_id),
            )
            connection.commit()
        self.add_scan_event(
            scan_id,
            "skipped",
            "Security assessment skipped.",
            metadata={"reason": reason},
            created_at=completed_at,
        )

    def mark_scan_failed(self, scan_id: int, error: str) -> None:
        with self._lock, self._connect() as connection:
            completed_at = utc_now()
            connection.execute(
                """
                UPDATE scans
                SET status = 'failed', completed_at = ?, error = ?
                WHERE id = ?
                """,
                (completed_at, error, scan_id),
            )
            connection.commit()
        self.add_scan_event(
            scan_id,
            "failed",
            "Security assessment failed.",
            metadata={"error": error},
            created_at=completed_at,
        )

    # --- Lifecycle: cancellation -----------------------------------------

    # Statuses that mean "scan is in flight" and may still transition.
    # `queued` is the initial status set by `create_scan`; `requested` is what
    # `requeue_orphaned_running_scans` flips a previously-running scan to at
    # restart so the UI shows "waiting to resume". Both must be cancellable.
    NON_TERMINAL_SCAN_STATUSES = ("queued", "requested", "running")
    TERMINAL_SCAN_STATUSES = ("completed", "partial_complete", "skipped", "failed", "cancelled")

    def mark_scan_cancelled(self, scan_id: int, reason: str = "Cancelled by operator") -> None:
        """Mark a scan as terminally cancelled. Idempotent — only writes if
        the scan is still in a non-terminal state."""
        with self._lock, self._connect() as connection:
            completed_at = utc_now()
            cur = connection.execute(
                """
                UPDATE scans
                SET status = 'cancelled', completed_at = ?, error = ?
                WHERE id = ? AND status IN ('queued', 'requested', 'running')
                """,
                (completed_at, reason, int(scan_id)),
            )
            connection.commit()
            wrote = cur.rowcount > 0
        if wrote:
            self.add_scan_event(
                scan_id,
                "cancelled",
                "Security assessment cancelled.",
                metadata={"reason": reason},
                created_at=completed_at,
            )

    def request_scan_cancellation(self, scan_id: int) -> bool:
        """Set the cancellation_requested flag on a non-terminal scan.
        Returns True if the flag was set (i.e. the scan was eligible)."""
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                """
                UPDATE scans SET cancellation_requested = 1
                WHERE id = ? AND status IN ('queued', 'requested', 'running')
                """,
                (int(scan_id),),
            )
            connection.commit()
            return cur.rowcount > 0

    def is_scan_cancellation_requested(self, scan_id: int) -> bool:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT cancellation_requested FROM scans WHERE id = ?",
                (int(scan_id),),
            ).fetchone()
            return bool(row and int(row["cancellation_requested"] or 0))

    def get_scan_status(self, scan_id: int) -> str | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT status FROM scans WHERE id = ?", (int(scan_id),)
            ).fetchone()
            return row["status"] if row else None

    def requeue_orphaned_running_scans(self) -> int:
        """Reset scans left in 'running' from a dead process back to
        'requested'. The persistent JobQueue requeues their jobs separately;
        when a worker re-claims the job it will call mark_scan_started which
        flips the status back to 'running'. This keeps the UI honest in the
        gap between restart and pickup. Idempotent — safe to call at startup."""
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                """
                UPDATE scans
                SET status = 'requested', started_at = NULL
                WHERE status = 'running'
                """
            )
            connection.commit()
            return cur.rowcount

    def fail_incomplete_scans(self, reason: str) -> int:
        failed_ids: list[int] = []
        failed_at = utc_now()
        rowcount = 0
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT id FROM scans WHERE status IN ('queued', 'running')"
            ).fetchall()
            failed_ids = [int(row["id"]) for row in rows]
            cursor = connection.execute(
                """
                UPDATE scans
                SET status = 'failed',
                    completed_at = ?,
                    error = ?
                WHERE status IN ('queued', 'running')
                """,
                (failed_at, reason),
            )
            connection.commit()
            rowcount = cursor.rowcount
        for scan_id in failed_ids:
            self.add_scan_event(
                scan_id,
                "failed",
                "Security assessment failed.",
                metadata={"error": reason},
                created_at=failed_at,
            )
        return rowcount

    def expire_stale_scans(
        self,
        *,
        queued_ttl_seconds: int,
        running_grace_seconds: int,
        now: datetime | None = None,
    ) -> int:
        current_time = now or datetime.now(timezone.utc)
        expired_scan_ids: list[int] = []
        failed_message = "Scan exceeded its queue/runtime limit and was failed by the watchdog."
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, status, requested_at, started_at, max_runtime_seconds
                FROM scans
                WHERE status IN ('queued', 'running')
                """
            ).fetchall()
            for row in rows:
                requested_at = parse_utc(row["requested_at"])
                started_at = parse_utc(row["started_at"])
                if row["status"] == "queued" and requested_at is not None:
                    if (current_time - requested_at).total_seconds() > queued_ttl_seconds:
                        expired_scan_ids.append(int(row["id"]))
                        continue
                if row["status"] == "running" and started_at is not None:
                    runtime_limit = int(row["max_runtime_seconds"] or 0)
                    if (current_time - started_at).total_seconds() > runtime_limit + running_grace_seconds:
                        expired_scan_ids.append(int(row["id"]))

            if not expired_scan_ids:
                return 0

            connection.executemany(
                """
                UPDATE scans
                SET status = 'failed',
                    completed_at = ?,
                    error = ?
                WHERE id = ?
                  AND status IN ('queued', 'running')
                """,
                [
                    (
                        current_time.isoformat(),
                        failed_message,
                        scan_id,
                    )
                    for scan_id in expired_scan_ids
                ],
            )
            connection.commit()
        for scan_id in expired_scan_ids:
            self.add_scan_event(
                scan_id,
                "failed",
                "Security assessment failed.",
                metadata={"error": failed_message},
                created_at=current_time.isoformat(),
            )
        return len(expired_scan_ids)

    def add_pages(self, scan_id: int, pages: list[Any]) -> None:
        rows = []
        for page in pages:
            page_data = asdict(page) if is_dataclass(page) else dict(page)
            rows.append(
                (
                    scan_id,
                    page_data["url"],
                    page_data.get("status_code"),
                    page_data.get("content_type", ""),
                    page_data.get("title", ""),
                    json.dumps(page_data.get("headers", {}), sort_keys=True),
                    utc_now(),
                )
            )

        if not rows:
            return

        with self._lock, self._connect() as connection:
            connection.executemany(
                """
                INSERT INTO pages (
                    scan_id,
                    url,
                    status_code,
                    content_type,
                    title,
                    headers_json,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            connection.commit()

    def add_findings(self, scan_id: int, asset_id: int, findings: list[Any]) -> None:
        rows = []
        for finding in findings:
            normalized = normalize_finding(asdict(finding) if is_dataclass(finding) else dict(finding), scanner="")
            rows.append(
                (
                    scan_id,
                    asset_id,
                    normalized.rule_id,
                    normalized.title,
                    normalized.severity,
                    normalized.status,
                    normalized.url,
                    normalized.description,
                    normalized.evidence,
                    normalized.recommendation,
                    normalized.source,
                    normalized.scanner,
                    normalized.category,
                    normalized.confidence,
                    normalized.fingerprint,
                    json.dumps(normalized.metadata, sort_keys=True),
                    utc_now(),
                )
            )

        if not rows:
            return

        with self._lock, self._connect() as connection:
            connection.executemany(
                """
                INSERT INTO findings (
                    scan_id,
                    asset_id,
                    rule_id,
                    title,
                    severity,
                    status,
                    url,
                    description,
                    evidence,
                    recommendation,
                    source,
                    scanner,
                    category,
                    confidence,
                    fingerprint,
                    metadata_json,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            connection.commit()

    def add_scan_artifacts(self, scan_id: int, artifacts: list[Any]) -> None:
        rows = []
        for artifact in artifacts:
            item = asdict(artifact) if is_dataclass(artifact) else dict(artifact)
            rows.append(
                (
                    scan_id,
                    item.get("scanner", ""),
                    item["artifact_type"],
                    item["label"],
                    item["content_type"],
                    item.get("body", ""),
                    json.dumps(item.get("metadata", {}), sort_keys=True),
                    utc_now(),
                )
            )

        if not rows:
            return

        with self._lock, self._connect() as connection:
            connection.executemany(
                """
                INSERT INTO scan_artifacts (
                    scan_id,
                    scanner,
                    artifact_type,
                    label,
                    content_type,
                    body,
                    metadata_json,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            connection.commit()

    def get_scan_detail(self, scan_id: int) -> dict[str, Any] | None:
        scan = self.get_scan(scan_id)
        if not scan:
            return None

        asset = self.get_asset(int(scan["asset_id"]))
        if asset:
            scan["asset"] = asset
            if asset.get("auth_profile_id"):
                scan["asset"]["auth_profile"] = self.get_auth_profile(int(asset["auth_profile_id"]))
        if scan.get("auth_profile_id"):
            scan["auth_profile"] = self.get_auth_profile(int(scan["auth_profile_id"]))

        with self._connect() as connection:
            pages = connection.execute(
                "SELECT * FROM pages WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
            ).fetchall()
            findings = connection.execute(
                """
                SELECT *
                FROM findings
                WHERE scan_id = ?
                ORDER BY
                    CASE severity
                        WHEN 'critical' THEN 0
                        WHEN 'high' THEN 1
                        WHEN 'medium' THEN 2
                        WHEN 'low' THEN 3
                        ELSE 4
                    END,
                    id DESC
                """,
                (scan_id,),
            ).fetchall()
            artifacts = connection.execute(
                """
                SELECT *
                FROM scan_artifacts
                WHERE scan_id = ?
                ORDER BY id ASC
                """,
                (scan_id,),
            ).fetchall()

        scan["pages"] = [self._row_with_json(page, "headers_json") for page in pages]
        scan["findings"] = [self._normalize_finding_row(item) for item in findings]
        scan["artifacts"] = [
            self._row_with_json(item, "metadata_json", output_field="metadata") for item in artifacts
        ]
        scan["events"] = self.get_scan_events(scan_id)
        scan["findings"] = self._annotate_current_findings(scan)
        scan["comparison"] = self._build_scan_comparison(scan)
        scan["timeline"] = self.list_asset_scan_history(int(scan["asset_id"]))
        scan["summary"] = self._build_scan_summary(scan)
        scan["display_groups"] = self._build_display_groups(scan)
        scan["report"] = self._build_report(scan)
        return scan

    def list_findings(
        self,
        severity: str | None = None,
        asset_id: int | None = None,
        query: str | None = None,
        remediation_status: str | None = None,
        assignee_user_id: int | None = None,
        viewer_user_id: int | None = None,
        viewer_role: str | None = None,
    ) -> list[dict[str, Any]]:
        sql = """
            SELECT
                f.*,
                a.name AS asset_name,
                a.base_url AS asset_base_url
            FROM findings AS f
            JOIN assets AS a ON a.id = f.asset_id
            WHERE 1 = 1
        """
        params: list[Any] = []
        if severity:
            sql += " AND f.severity = ?"
            params.append(severity)
        if asset_id is not None:
            sql += " AND f.asset_id = ?"
            params.append(asset_id)
        if remediation_status:
            sql += " AND f.remediation_status = ?"
            params.append(remediation_status)
        if assignee_user_id is not None:
            sql += " AND f.assignee_user_id = ?"
            params.append(assignee_user_id)
        # Buyer-trial F-01 fix: tenant-scope findings via owning asset.
        clause, sp = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        sql += clause
        params.extend(sp)
        if query:
            term = f"%{query}%"
            sql += """
                AND (
                    f.title LIKE ?
                    OR f.description LIKE ?
                    OR f.url LIKE ?
                    OR a.name LIKE ?
                    OR f.scanner LIKE ?
                )
            """
            params.extend([term, term, term, term, term])
        sql += """
            ORDER BY
                CASE f.severity
                    WHEN 'critical' THEN 0
                    WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3
                    ELSE 4
                END,
                f.id DESC
            LIMIT 250
        """

        with self._connect() as connection:
            rows = connection.execute(sql, params).fetchall()
            return [self._normalize_finding_row(row) for row in rows]

    # Step 8: extended remediation enum.
    # - `accepted_risk` is a manual terminal state — operator decided not to fix.
    # - `regressed` is automatic only — set by `run_fix_verification` when a
    #   previously-fixed finding (matched by fingerprint) reappears in a new
    #   scan. Manual callers cannot set it.
    VALID_REMEDIATION_STATUSES = {
        "open", "in_progress", "fixed", "verified",
        "false_positive", "accepted_risk", "regressed",
    }
    # Statuses an end-user can set via the UI dropdown / API.
    USER_SETTABLE_REMEDIATION_STATUSES = {
        "open", "in_progress", "fixed", "false_positive", "accepted_risk",
    }

    def get_finding_by_id(self, finding_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return dict(row) if row else None

    def update_finding_status(
        self,
        finding_id: int,
        new_status: str,
        changed_by: str = "local-operator",
        note: str = "",
    ) -> dict[str, Any] | str | None:
        # `verified` and `regressed` are automation-only outcomes set by the
        # fix-verification loop after a subsequent scan. Reject manual writes
        # so operators don't accidentally bypass the verification signal.
        if new_status not in self.USER_SETTABLE_REMEDIATION_STATUSES:
            return None
        if new_status in ("fixed", "false_positive", "accepted_risk") and not note.strip():
            return "note_required"
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            old_status = row["remediation_status"] or "open"
            now = utc_now()
            update_fields = "UPDATE findings SET remediation_status = ?"
            params: list[Any] = [new_status]
            if new_status == "verified":
                note_parts = [note] if note else []
                note_parts.append(f"Verified by {changed_by} at {now}")
                note = "; ".join(note_parts)
            update_fields += " WHERE id = ?"
            params.append(finding_id)
            conn.execute(update_fields, params)
            conn.execute(
                """
                INSERT INTO finding_status_history
                    (finding_id, old_status, new_status, changed_by, note, changed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (finding_id, old_status, new_status, changed_by, note, now),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return self._normalize_finding_row(updated)

    def update_finding_assignee(
        self,
        finding_id: int,
        assignee: str = "",
        assignee_name: str = "",
        assignee_email: str = "",
        owner_source: str = "manual",
        assignee_user_id: int | None = None,
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            if assignee_user_id is not None:
                user_row = conn.execute("SELECT name, email FROM users WHERE id = ?", (assignee_user_id,)).fetchone()
                if user_row:
                    assignee_name = assignee_name or user_row["name"]
                    assignee_email = assignee_email or user_row["email"]
            display = assignee.strip() or assignee_name.strip()
            conn.execute(
                """
                UPDATE findings
                SET assignee = ?, assignee_name = ?, assignee_email = ?, owner_source = ?, assignee_user_id = ?
                WHERE id = ?
                """,
                (display, assignee_name.strip(), assignee_email.strip(), owner_source.strip(), assignee_user_id, finding_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return self._normalize_finding_row(updated)

    def add_finding_comment(
        self, finding_id: int, author: str = "local-operator", text: str = ""
    ) -> dict[str, Any] | None:
        if not text.strip():
            return None
        with self._lock, self._connect() as conn:
            exists = conn.execute("SELECT id FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not exists:
                return None
            now = utc_now()
            cur = conn.execute(
                """
                INSERT INTO finding_comments (finding_id, author, text, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (finding_id, author, text.strip(), now),
            )
            conn.commit()
            return {
                "id": cur.lastrowid,
                "finding_id": finding_id,
                "author": author,
                "text": text.strip(),
                "created_at": now,
            }

    def set_finding_ai_suggestion(
        self,
        finding_id: int,
        suggestion_json: str,
        model: str,
        actor: str,
        edited: bool,
        force: bool = False,
    ) -> dict[str, Any] | str | None:
        """Persist an AI suggestion. Returns the updated finding or:
            - None if the finding does not exist,
            - "manual_lock" if ai_edited=True and force=False (refuse to overwrite).
        """
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            current_edited = bool(row["ai_edited"]) if "ai_edited" in row.keys() else False
            if current_edited and not edited and not force:
                return "manual_lock"
            now = utc_now()
            conn.execute(
                """
                UPDATE findings
                SET ai_suggestion = ?,
                    ai_generated_at = ?,
                    ai_edited = ?,
                    ai_model = ?,
                    ai_updated_by = ?
                WHERE id = ?
                """,
                (suggestion_json, now, 1 if edited else 0, model, actor, finding_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return self._normalize_finding_row(updated)

    def get_finding_history(self, finding_id: int) -> dict[str, Any]:
        with self._connect() as conn:
            status_rows = conn.execute(
                """
                SELECT id, finding_id, old_status, new_status, changed_by, note, changed_at
                FROM finding_status_history
                WHERE finding_id = ?
                ORDER BY changed_at DESC
                """,
                (finding_id,),
            ).fetchall()
            comment_rows = conn.execute(
                """
                SELECT id, finding_id, author, text, created_at
                FROM finding_comments
                WHERE finding_id = ?
                ORDER BY created_at DESC
                """,
                (finding_id,),
            ).fetchall()
            timeline: list[dict[str, Any]] = []
            for r in status_rows:
                timeline.append({
                    "type": "status_change",
                    "id": r["id"],
                    "old_status": r["old_status"],
                    "new_status": r["new_status"],
                    "changed_by": r["changed_by"],
                    "note": r["note"],
                    "timestamp": r["changed_at"],
                })
            for r in comment_rows:
                timeline.append({
                    "type": "comment",
                    "id": r["id"],
                    "author": r["author"],
                    "text": r["text"],
                    "timestamp": r["created_at"],
                })
            timeline.sort(key=lambda x: x["timestamp"], reverse=True)
            return {
                "finding_id": finding_id,
                "status_changes": [dict(r) for r in status_rows],
                "comments": [dict(r) for r in comment_rows],
                "timeline": timeline,
            }

    def run_fix_verification(self, scan_id: int) -> dict[str, Any]:
        """Step 8 — verification loop.

        Walk findings on this scan's asset that are currently `fixed`. For each:
          - If its fingerprint does NOT appear in the just-completed scan's
            findings, promote `fixed` -> `verified`.
          - If it DOES reappear (with a non-empty fingerprint match), demote
            `fixed` -> `regressed` and emit a single deduped `fix_regression`
            alert.

        Skips silently for non-completed scans, scans without findings written
        yet, or findings without a fingerprint (legacy rows).
        """
        result = {"verified": [], "regressed": [], "alert_ids": [], "skipped_reason": ""}
        with self._lock, self._connect() as conn:
            scan_row = conn.execute(
                "SELECT id, asset_id, status, scanner FROM scans WHERE id = ?", (scan_id,),
            ).fetchone()
            if not scan_row:
                result["skipped_reason"] = "scan_not_found"
                return result
            if scan_row["status"] not in ("completed", "partial_complete"):
                result["skipped_reason"] = f"non_terminal_status:{scan_row['status']}"
                return result
            asset_id = int(scan_row["asset_id"])
            scan_scanner = scan_row["scanner"] or ""

            # Build the set of fingerprints observed in this scan (skip empty
            # ones — they cannot be matched and would generate false positives).
            new_fps_rows = conn.execute(
                "SELECT DISTINCT fingerprint FROM findings WHERE scan_id = ? AND fingerprint != ''",
                (scan_id,),
            ).fetchall()
            new_fps = {r["fingerprint"] for r in new_fps_rows}

            # Candidates: findings on this asset currently marked `fixed` with
            # a fingerprint we can actually match. Exclude this scan's own rows
            # since they were just written and shouldn't reverify themselves.
            #
            # Scope by `scanner`: a builtin-passive run cannot prove a nuclei
            # finding is gone (and vice-versa), so only findings produced by
            # the same scanner are in scope of this verification pass. This
            # prevents a narrow/quick re-scan from spuriously promoting fixed
            # findings the just-run scan could never have observed.
            candidates = conn.execute(
                """
                SELECT id, fingerprint, severity, title, scan_id
                FROM findings
                WHERE asset_id = ?
                  AND remediation_status = 'fixed'
                  AND fingerprint != ''
                  AND scan_id != ?
                  AND scanner = ?
                """,
                (asset_id, scan_id, scan_scanner),
            ).fetchall()
            if not candidates:
                result["skipped_reason"] = "no_fixed_candidates"
                return result

            now = utc_now()
            for cand in candidates:
                fid = int(cand["id"])
                fp = cand["fingerprint"]
                old_status = "fixed"
                if fp in new_fps:
                    new_status = "regressed"
                    note = f"Reappeared in scan #{scan_id} at {now}; auto-demoted from fixed."
                    result["regressed"].append(fid)
                else:
                    new_status = "verified"
                    note = f"Confirmed absent in scan #{scan_id} at {now}; auto-promoted from fixed."
                    result["verified"].append(fid)
                conn.execute(
                    "UPDATE findings SET remediation_status = ? WHERE id = ?",
                    (new_status, fid),
                )
                conn.execute(
                    """
                    INSERT INTO finding_status_history
                        (finding_id, old_status, new_status, changed_by, note, changed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (fid, old_status, new_status, "fix-verification", note, now),
                )
            conn.commit()

        # Regressions warrant an explicit alert — a previously-confirmed fix
        # has come back, which is a higher-signal event than a brand-new
        # finding. One alert per scan covers all regressions to keep noise low.
        if result["regressed"]:
            asset = self.get_asset(asset_id)
            asset_name = (asset or {}).get("name") or f"asset #{asset_id}"
            if not self._alert_exists(scan_id, "fix_regression"):
                aid = self.create_alert(
                    scan_id=scan_id,
                    asset_id=asset_id,
                    alert_type="fix_regression",
                    severity="high",
                    title=f"Previously-fixed finding{'s' if len(result['regressed']) != 1 else ''} reappeared on {asset_name}",
                    message=(
                        f"Scan #{scan_id} re-detected {len(result['regressed'])} "
                        f"finding{'s' if len(result['regressed']) != 1 else ''} that "
                        f"had been marked fixed. Review and reopen as needed."
                    ),
                    metadata={
                        "regressed_finding_ids": result["regressed"],
                        "verified_count": len(result["verified"]),
                    },
                )
                result["alert_ids"].append(aid)
        return result

    # ------------------------------------------------------------------
    # Step 9 — Active Defense Layer persistence helpers.
    # The ActiveDefense engine is in-memory for the hot path but persists
    # all decisions/events here so blocks survive a restart and the
    # dashboard has something to render without keeping a long event tail
    # in process memory.
    # ------------------------------------------------------------------
    def upsert_ip_block(
        self,
        *,
        ip: str,
        reason: str,
        source: str,
        decision: str,
        created_at: str,
        last_seen_at: str,
        expires_at: str | None,
    ) -> dict[str, Any] | None:
        """Insert a block, or extend the existing one for the same (ip, source).
        Increments hits and refreshes last_seen_at + expires_at on conflict."""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ip_blocks
                    (ip, reason, source, decision, hits, created_at, last_seen_at, expires_at)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(ip, source) DO UPDATE SET
                    reason = excluded.reason,
                    decision = excluded.decision,
                    hits = ip_blocks.hits + 1,
                    last_seen_at = excluded.last_seen_at,
                    expires_at = excluded.expires_at
                """,
                (ip, reason, source, decision, created_at, last_seen_at, expires_at),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM ip_blocks WHERE ip = ? AND source = ?",
                (ip, source),
            ).fetchone()
            return dict(row) if row else None

    def list_active_ip_blocks(self) -> list[dict[str, Any]]:
        """Active blocks = no expiry, or expiry in the future."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM ip_blocks
                WHERE expires_at IS NULL OR expires_at > ?
                ORDER BY last_seen_at DESC
                """,
                (utc_now(),),
            ).fetchall()
            return [dict(r) for r in rows]

    def remove_ip_block(self, ip: str, *, source: str | None = None) -> int:
        """Remove all blocks for an IP, optionally constrained by source."""
        with self._lock, self._connect() as conn:
            if source is None:
                cur = conn.execute("DELETE FROM ip_blocks WHERE ip = ?", (ip,))
            else:
                cur = conn.execute(
                    "DELETE FROM ip_blocks WHERE ip = ? AND source = ?",
                    (ip, source),
                )
            conn.commit()
            return cur.rowcount or 0

    def remove_ip_block_by_id(self, block_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM ip_blocks WHERE id = ?", (block_id,))
            conn.commit()
            return (cur.rowcount or 0) > 0

    def insert_block_event(
        self,
        *,
        ip: str,
        path: str,
        method: str,
        user_agent: str,
        reason: str,
        severity: str,
        blocked: int,
        asset_id: int | None,
        created_at: str,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO block_events
                    (ip, path, method, user_agent, reason, severity, blocked, asset_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ip, path, method, user_agent, reason, severity, blocked, asset_id, created_at),
            )
            conn.commit()

    def list_block_events(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM block_events ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_protection_stats(self, *, window_hours: int = 24) -> dict[str, Any]:
        """Aggregate counts powering the Protection dashboard tile + page."""
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
        with self._connect() as conn:
            active = conn.execute(
                "SELECT COUNT(*) FROM ip_blocks WHERE expires_at IS NULL OR expires_at > ?",
                (utc_now(),),
            ).fetchone()[0]
            events_window = conn.execute(
                "SELECT COUNT(*), SUM(blocked) FROM block_events WHERE created_at >= ?",
                (cutoff,),
            ).fetchone()
            events_total = events_window[0] or 0
            blocked_total = events_window[1] or 0
            top_ips = conn.execute(
                """
                SELECT ip, COUNT(*) AS cnt FROM block_events
                WHERE created_at >= ?
                GROUP BY ip ORDER BY cnt DESC LIMIT 5
                """,
                (cutoff,),
            ).fetchall()
            top_reasons = conn.execute(
                """
                SELECT reason, COUNT(*) AS cnt FROM block_events
                WHERE created_at >= ? AND reason != ''
                GROUP BY reason ORDER BY cnt DESC LIMIT 5
                """,
                (cutoff,),
            ).fetchall()
            protected_assets = conn.execute(
                "SELECT COUNT(*) FROM assets WHERE protection_enabled = 1"
            ).fetchone()[0]
            asset_total = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        return {
            "engine_enabled": True,
            "active_blocks": active,
            "events_window": events_total,
            "blocked_window": int(blocked_total),
            "window_hours": window_hours,
            "top_ips": [{"ip": r["ip"], "count": r["cnt"]} for r in top_ips],
            "top_reasons": [{"reason": r["reason"], "count": r["cnt"]} for r in top_reasons],
            "asset_total": asset_total,
            "protected_assets": protected_assets,
        }

    def update_asset_protection(
        self,
        asset_id: int,
        *,
        protection_enabled: bool | None = None,
        threat_blocking_active: bool | None = None,
        protection_provider: str | None = None,
    ) -> dict[str, Any] | None:
        """Patch one or more protection flags on an asset."""
        sets: list[str] = []
        params: list[Any] = []
        if protection_enabled is not None:
            sets.append("protection_enabled = ?")
            params.append(1 if protection_enabled else 0)
        if threat_blocking_active is not None:
            sets.append("threat_blocking_active = ?")
            params.append(1 if threat_blocking_active else 0)
        if protection_provider is not None:
            sets.append("protection_provider = ?")
            params.append(protection_provider.strip()[:120])
        if not sets:
            return self.get_asset(asset_id)
        params.append(asset_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE assets SET {', '.join(sets)} WHERE id = ?", params)
            conn.commit()
        return self.get_asset(asset_id)

    def list_open_findings_for_asset(self, asset_id: int) -> list[dict[str, Any]]:
        """Used by the recommendation engine."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, rule_id, title, severity, category
                FROM findings
                WHERE asset_id = ? AND remediation_status IN ('open', 'in_progress', 'regressed')
                """,
                (asset_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_open_findings_all(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, asset_id, rule_id, title, severity, category
                FROM findings
                WHERE remediation_status IN ('open', 'in_progress', 'regressed')
                """
            ).fetchall()
            return [dict(r) for r in rows]

    # ---- Trust scorecard snapshot helpers (Step 10) ---------------------

    def insert_trust_snapshot(
        self,
        *,
        asset_id: int | None,
        overall_score: int,
        overall_grade: str,
        vuln_score: int,
        identity_score: int,
        protection_score: int,
        blocked_threats_24h: int,
        critical_open: int,
        high_open: int,
        confidence: str,
        payload_json: str,
    ) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO trust_snapshots ("
                "asset_id, captured_at, overall_score, overall_grade, "
                "vuln_score, identity_score, protection_score, "
                "blocked_threats_24h, critical_open, high_open, "
                "confidence, payload_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    asset_id, utc_now(), int(overall_score), str(overall_grade)[:2],
                    int(vuln_score), int(identity_score), int(protection_score),
                    int(blocked_threats_24h), int(critical_open), int(high_open),
                    str(confidence)[:16], payload_json or "{}",
                ),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def get_latest_trust_snapshot(self, asset_id: int | None) -> dict[str, Any] | None:
        with self._connect() as conn:
            if asset_id is None:
                row = conn.execute(
                    "SELECT * FROM trust_snapshots WHERE asset_id IS NULL "
                    "ORDER BY captured_at DESC LIMIT 1"
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM trust_snapshots WHERE asset_id = ? "
                    "ORDER BY captured_at DESC LIMIT 1",
                    (int(asset_id),),
                ).fetchone()
            return dict(row) if row else None

    def get_trust_snapshot_before(
        self, asset_id: int | None, before_iso: str,
    ) -> dict[str, Any] | None:
        """Most recent snapshot strictly before `before_iso` — used for trend lines."""
        with self._connect() as conn:
            if asset_id is None:
                row = conn.execute(
                    "SELECT * FROM trust_snapshots "
                    "WHERE asset_id IS NULL AND captured_at < ? "
                    "ORDER BY captured_at DESC LIMIT 1",
                    (before_iso,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM trust_snapshots "
                    "WHERE asset_id = ? AND captured_at < ? "
                    "ORDER BY captured_at DESC LIMIT 1",
                    (int(asset_id), before_iso),
                ).fetchone()
            return dict(row) if row else None

    def list_trust_snapshots_since(
        self, asset_id: int | None, since_iso: str,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if asset_id is None:
                rows = conn.execute(
                    "SELECT * FROM trust_snapshots "
                    "WHERE asset_id IS NULL AND captured_at >= ? "
                    "ORDER BY captured_at ASC",
                    (since_iso,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM trust_snapshots "
                    "WHERE asset_id = ? AND captured_at >= ? "
                    "ORDER BY captured_at ASC",
                    (int(asset_id), since_iso),
                ).fetchall()
            return [dict(r) for r in rows]

    def count_findings_by_status_change_since(
        self, asset_id: int | None, since_iso: str,
    ) -> dict[str, int]:
        """Counts of finding status transitions in the given window — drives the
        weekly summary (fixes / regressions / new). Reads finding_status_history."""
        out = {"fixed": 0, "regressed": 0, "new": 0, "in_progress": 0}
        with self._connect() as conn:
            sql = (
                "SELECT h.new_status, h.changed_at, f.asset_id "
                "FROM finding_status_history h "
                "JOIN findings f ON f.id = h.finding_id "
                "WHERE h.changed_at >= ?"
            )
            params: list[Any] = [since_iso]
            if asset_id is not None:
                sql += " AND f.asset_id = ?"
                params.append(int(asset_id))
            for row in conn.execute(sql, params).fetchall():
                status = (row["new_status"] or "").lower()
                if status in ("fixed", "verified"):
                    out["fixed"] += 1
                elif status == "regressed":
                    out["regressed"] += 1
                elif status == "in_progress":
                    out["in_progress"] += 1
            # Newly-discovered findings = findings whose created_at is in the window.
            sql2 = "SELECT COUNT(*) AS cnt FROM findings WHERE created_at >= ?"
            params2: list[Any] = [since_iso]
            if asset_id is not None:
                sql2 += " AND asset_id = ?"
                params2.append(int(asset_id))
            row = conn.execute(sql2, params2).fetchone()
            out["new"] = int(row["cnt"]) if row else 0
        return out

    def count_blocked_events_since(
        self, asset_id: int | None, since_iso: str,
    ) -> int:
        with self._connect() as conn:
            sql = (
                "SELECT COUNT(*) AS cnt FROM block_events "
                "WHERE blocked = 1 AND created_at >= ?"
            )
            params: list[Any] = [since_iso]
            if asset_id is not None:
                sql += " AND asset_id = ?"
                params.append(int(asset_id))
            row = conn.execute(sql, params).fetchone()
            return int(row["cnt"]) if row else 0

    def get_remediation_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT remediation_status, COUNT(*) AS cnt
                FROM findings
                GROUP BY remediation_status
                """
            ).fetchall()
            counts: dict[str, int] = {}
            total = 0
            for r in rows:
                status = r["remediation_status"] or "open"
                counts[status] = r["cnt"]
                total += r["cnt"]

            stale_rows = conn.execute(
                """
                SELECT severity, COUNT(*) AS cnt
                FROM findings
                WHERE remediation_status IN ('open', 'in_progress')
                  AND created_at != ''
                GROUP BY severity
                """
            ).fetchall()
            stale_critical = 0
            stale_high = 0
            stale_total = 0
            for r in stale_rows:
                sev = (r[0] or "info").lower()
                threshold = self.STALE_THRESHOLDS_DAYS.get(sev, 30)
                stale_in_sev = conn.execute(
                    """
                    SELECT COUNT(*) FROM findings
                    WHERE remediation_status IN ('open', 'in_progress')
                      AND severity = ?
                      AND created_at != ''
                      AND julianday('now') - julianday(REPLACE(created_at, 'Z', '')) >= ?
                    """,
                    (r[0], threshold),
                ).fetchone()[0]
                stale_total += stale_in_sev
                if sev == "critical":
                    stale_critical = stale_in_sev
                elif sev == "high":
                    stale_high = stale_in_sev

            unassigned = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE (assignee = '' OR assignee IS NULL) AND remediation_status IN ('open', 'in_progress')"
            ).fetchone()[0]

            needs_verification = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE remediation_status = 'fixed'"
            ).fetchone()[0]

            return {
                "total": total,
                "open": counts.get("open", 0),
                "in_progress": counts.get("in_progress", 0),
                "fixed": counts.get("fixed", 0),
                "verified": counts.get("verified", 0),
                "false_positive": counts.get("false_positive", 0),
                "accepted_risk": counts.get("accepted_risk", 0),
                "regressed": counts.get("regressed", 0),
                "stale_total": stale_total,
                "stale_critical": stale_critical,
                "stale_high": stale_high,
                "unassigned": unassigned,
                "needs_verification": needs_verification,
            }

    def create_ticket_record(
        self,
        finding_id: int,
        provider: str,
        ticket_id: str,
        ticket_url: str,
        ticket_key: str = "",
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            conn.execute(
                """
                UPDATE findings
                SET ticket_id = ?, ticket_provider = ?, ticket_url = ?, ticket_key = ?
                WHERE id = ?
                """,
                (ticket_id, provider, ticket_url, ticket_key or ticket_id, finding_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return self._normalize_finding_row(updated)

    def update_ticket_status(
        self, finding_id: int, ticket_status: str
    ) -> dict[str, Any] | None:
        now = utc_now()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE findings SET ticket_status_cached = ?, ticket_last_synced_at = ? WHERE id = ?",
                (ticket_status, now, finding_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return self._normalize_finding_row(updated)

    def save_integration_config(
        self, provider: str, config: dict[str, Any], enabled: bool = True
    ) -> dict[str, Any]:
        now = utc_now()
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT id FROM integration_configs WHERE provider = ?", (provider,)
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE integration_configs
                    SET config_json = ?, enabled = ?, updated_at = ?
                    WHERE provider = ?
                    """,
                    (json.dumps(config), 1 if enabled else 0, now, provider),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO integration_configs (provider, config_json, enabled, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (provider, json.dumps(config), 1 if enabled else 0, now, now),
                )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM integration_configs WHERE provider = ?", (provider,)
            ).fetchone()
            return self._normalize_integration_config(row)

    def get_integration_configs(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM integration_configs ORDER BY provider"
            ).fetchall()
            return [self._normalize_integration_config(r) for r in rows]

    def get_integration_config(self, provider: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM integration_configs WHERE provider = ?", (provider,)
            ).fetchone()
            return self._normalize_integration_config(row) if row else None

    @staticmethod
    def _normalize_integration_config(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["enabled"] = bool(d.get("enabled", 1))
        try:
            cfg = json.loads(d.get("config_json") or "{}")
        except Exception:
            cfg = {}
        has_token = bool(cfg.get("api_token") or cfg.get("api_key") or cfg.get("token"))
        d["config_json"] = None
        d["configured"] = has_token
        d["base_url"] = cfg.get("base_url", "")
        d["project_key"] = cfg.get("project_key", "")
        d["repo"] = cfg.get("repo", "")
        return d

    def _get_integration_config_raw(self, provider: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM integration_configs WHERE provider = ?", (provider,)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            try:
                d["config"] = json.loads(d.get("config_json") or "{}")
            except Exception:
                d["config"] = {}
            return d

    VALID_CHANNEL_TYPES = ("slack", "teams", "webhook")

    def save_notification_channel(
        self, channel_type: str, name: str, config: dict[str, Any],
        alert_rules: dict[str, Any] | None = None, enabled: bool = True,
        channel_id: int | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        config_json = json.dumps(config)
        rules_json = json.dumps(alert_rules or {})
        with self._connect() as conn:
            if channel_id:
                conn.execute(
                    "UPDATE notification_channels SET channel_type=?, name=?, config_json=?, "
                    "enabled=?, alert_rules_json=?, updated_at=? WHERE id=?",
                    (channel_type, name, config_json, int(enabled), rules_json, now, channel_id),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM notification_channels WHERE id=?", (channel_id,)).fetchone()
            else:
                cursor = conn.execute(
                    "INSERT INTO notification_channels (channel_type, name, config_json, enabled, alert_rules_json, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (channel_type, name, config_json, int(enabled), rules_json, now, now),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM notification_channels WHERE id=?", (cursor.lastrowid,)).fetchone()
            return self._normalize_channel(row) if row else {}

    def get_notification_channels(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM notification_channels ORDER BY created_at DESC").fetchall()
            return [self._normalize_channel(r) for r in rows]

    def get_notification_channel_raw(self, channel_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM notification_channels WHERE id=?", (channel_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            try:
                d["config"] = json.loads(d.get("config_json") or "{}")
            except Exception:
                d["config"] = {}
            try:
                d["alert_rules"] = json.loads(d.get("alert_rules_json") or "{}")
            except Exception:
                d["alert_rules"] = {}
            return d

    def delete_notification_channel(self, channel_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM notification_channels WHERE id=?", (channel_id,))
            conn.commit()
            return cursor.rowcount > 0

    @staticmethod
    def _normalize_channel(row) -> dict[str, Any]:
        d = dict(row)
        try:
            config = json.loads(d.get("config_json") or "{}")
        except Exception:
            config = {}
        try:
            rules = json.loads(d.get("alert_rules_json") or "{}")
        except Exception:
            rules = {}
        ch_type = d.get("channel_type", "")
        configured = False
        if ch_type == "slack":
            configured = bool(config.get("webhook_url"))
            d["webhook_url_preview"] = (config.get("webhook_url") or "")[:30] + "..." if config.get("webhook_url") else ""
        elif ch_type == "teams":
            configured = bool(config.get("webhook_url"))
            d["webhook_url_preview"] = (config.get("webhook_url") or "")[:30] + "..." if config.get("webhook_url") else ""
        elif ch_type == "webhook":
            configured = bool(config.get("url"))
            d["url_preview"] = (config.get("url") or "")[:30] + "..." if config.get("url") else ""
        d["configured"] = configured
        d["enabled"] = bool(d.get("enabled"))
        d["alert_rules"] = rules
        d.pop("config_json", None)
        d.pop("alert_rules_json", None)
        return d

    def match_channels_for_alert(self, alert_type: str, severity: str) -> list[dict[str, Any]]:
        channels = []
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM notification_channels WHERE enabled = 1"
            ).fetchall()
        sev_rank = SEVERITY_ORDER.get(severity, 99)
        for row in rows:
            raw = dict(row)
            try:
                rules = json.loads(raw.get("alert_rules_json") or "{}")
            except Exception:
                rules = {}
            allowed_types = rules.get("alert_types")
            if allowed_types and alert_type not in allowed_types:
                continue
            min_severity = rules.get("min_severity", "info")
            min_rank = SEVERITY_ORDER.get(min_severity, 4)
            if sev_rank > min_rank:
                continue
            try:
                raw["config"] = json.loads(raw.get("config_json") or "{}")
            except Exception:
                raw["config"] = {}
            try:
                raw["alert_rules"] = json.loads(raw.get("alert_rules_json") or "{}")
            except Exception:
                raw["alert_rules"] = {}
            channels.append(raw)
        return channels

    def log_delivery(
        self, alert_id: int, channel_id: int, channel_type: str,
        status: str, response_code: int | None = None,
        response_body: str | None = None, attempt_number: int = 1,
        next_retry_at: str | None = None,
    ) -> int:
        now = utc_now()
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO delivery_logs (alert_id, channel_id, channel_type, status, "
                "response_code, response_body, attempt_number, created_at, next_retry_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (alert_id, channel_id, channel_type, status, response_code,
                 (response_body or "")[:2000], attempt_number, now, next_retry_at),
            )
            conn.commit()
            return cursor.lastrowid  # type: ignore

    def get_delivery_logs_for_alert(self, alert_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM delivery_logs WHERE alert_id = ? ORDER BY created_at DESC", (alert_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_delivery_logs_for_channel(self, channel_id: int, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT dl.*, a.title as alert_title, a.alert_type "
                "FROM delivery_logs dl LEFT JOIN alerts a ON dl.alert_id = a.id "
                "WHERE dl.channel_id = ? ORDER BY dl.created_at DESC LIMIT ?",
                (channel_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_pending_retries(self) -> list[dict[str, Any]]:
        now = utc_now()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT dl.*, nc.config_json as nc_config_json, nc.channel_type as ch_type, nc.name as channel_name "
                "FROM delivery_logs dl "
                "JOIN notification_channels nc ON dl.channel_id = nc.id "
                "WHERE dl.status = 'retrying' AND dl.next_retry_at <= ? AND nc.enabled = 1 "
                "ORDER BY dl.next_retry_at",
                (now,),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_delivery_log(
        self, log_id: int, status: str, response_code: int | None = None,
        response_body: str | None = None, attempt_number: int | None = None,
        next_retry_at: str | None = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE delivery_logs SET status=?, response_code=?, response_body=?, "
                "attempt_number=COALESCE(?, attempt_number), next_retry_at=? WHERE id=?",
                (status, response_code, (response_body or "")[:2000], attempt_number, next_retry_at, log_id),
            )
            conn.commit()

    def dashboard_summary(self, viewer_user_id: int | None = None,
                           viewer_role: str | None = None) -> dict[str, Any]:
        # Buyer-trial F-01 fix: scope every aggregate to the caller's
        # tenant. Admins still see workspace-wide totals.
        clause, params = self._tenant_clause(viewer_user_id, viewer_role, alias="a")
        with self._connect() as connection:
            asset_count = connection.execute(
                f"SELECT COUNT(*) FROM assets AS a WHERE 1 = 1 {clause}", params
            ).fetchone()[0]
            scan_count = connection.execute(
                f"SELECT COUNT(*) FROM scans AS s JOIN assets AS a ON a.id = s.asset_id "
                f"WHERE 1 = 1 {clause}", params
            ).fetchone()[0]
            # Buyer-trial F-07 dedup: top-line finding total is now distinct
            # (rule_id, asset_id) so the dashboard reflects unique signal
            # rather than per-page repetition. Raw rows remain in the
            # database; the technical view already groups by rule.
            finding_count = connection.execute(
                f"SELECT COUNT(*) FROM (SELECT DISTINCT f.rule_id, f.asset_id "
                f"FROM findings AS f JOIN assets AS a ON a.id = f.asset_id "
                f"WHERE 1 = 1 {clause})", params
            ).fetchone()[0]
            severity_rows = connection.execute(
                f"SELECT f.severity, COUNT(*) AS total FROM ("
                f"  SELECT DISTINCT f2.rule_id, f2.asset_id, f2.severity "
                f"  FROM findings AS f2 JOIN assets AS a ON a.id = f2.asset_id "
                f"  WHERE 1 = 1 {clause}"
                f") AS f GROUP BY f.severity",
                params,
            ).fetchall()
            latest_scans = connection.execute(
                f"""
                SELECT
                    s.*,
                    a.name AS asset_name,
                    a.base_url AS asset_base_url,
                    (
                        SELECT COUNT(DISTINCT f.rule_id)
                        FROM findings AS f
                        WHERE f.scan_id = s.id
                    ) AS finding_count
                FROM scans AS s
                JOIN assets AS a ON a.id = s.asset_id
                WHERE 1 = 1 {clause}
                ORDER BY s.id DESC
                LIMIT 10
                """,
                params,
            ).fetchall()

        severity_counts = {key: 0 for key in SEVERITY_ORDER}
        for row in severity_rows:
            severity_counts[row["severity"]] = row["total"]

        # Step 8 — executive remediation tile inputs.
        # Buyer-trial F-01 fix: scope these counts by asset ownership so a
        # non-admin viewer cannot infer another tenant's open / critical /
        # regressed remediation volume from the dashboard tile.
        rem_clause, rem_params = self._tenant_clause(viewer_user_id, viewer_role, "a")
        rem_join = " JOIN assets a ON a.id = f.asset_id " if rem_clause else ""
        with self._connect() as conn:
            open_count = conn.execute(
                f"SELECT COUNT(*) FROM findings f{rem_join} "
                f"WHERE f.remediation_status IN ('open','in_progress','regressed') {rem_clause}",
                rem_params,
            ).fetchone()[0]
            critical_open = conn.execute(
                f"SELECT COUNT(*) FROM findings f{rem_join} "
                f"WHERE f.severity IN ('critical','high') "
                f"AND f.remediation_status IN ('open','in_progress','regressed') {rem_clause}",
                rem_params,
            ).fetchone()[0]
            regressed_count = conn.execute(
                f"SELECT COUNT(*) FROM findings f{rem_join} "
                f"WHERE f.remediation_status = 'regressed' {rem_clause}",
                rem_params,
            ).fetchone()[0]
        remediation_widget = {
            "open_count": open_count,
            "critical_count": critical_open,
            "regressed_count": regressed_count,
            "identity_exposure_level": self.compute_identity_exposure_level(
                viewer_user_id=viewer_user_id, viewer_role=viewer_role),
            "trend": self.compute_remediation_trend(
                viewer_user_id=viewer_user_id, viewer_role=viewer_role),
        }

        return {
            "asset_count": asset_count,
            "scan_count": scan_count,
            "finding_count": finding_count,
            "severity_counts": severity_counts,
            "latest_scans": [self._normalize_scan_row(dict(row)) for row in latest_scans],
            "security_summary_statement": self._generate_security_summary_statement(severity_counts, finding_count),
            "remediation_widget": remediation_widget,
        }

    @staticmethod
    def _generate_security_summary_statement(
        severity_counts: dict[str, int],
        total_findings: int,
    ) -> str:
        crit = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        medium = severity_counts.get("medium", 0)
        low = severity_counts.get("low", 0)
        info = severity_counts.get("info", 0)

        if total_findings == 0:
            return "No security findings have been identified across assessed targets."

        if crit > 0 and high > 0:
            parts = []
            if crit == 1:
                parts.append("1 critical vulnerability")
            else:
                parts.append(f"{crit} critical vulnerabilities")
            if high == 1:
                parts.append("1 high-risk issue")
            else:
                parts.append(f"{high} high-risk issues")
            return (
                f"Your environment has {' and '.join(parts)} "
                f"that could expose sensitive data or allow unauthorized access."
            )

        if crit > 0:
            return (
                f"Your environment has {crit} critical "
                f"vulnerabilit{'y' if crit == 1 else 'ies'} "
                f"requiring immediate remediation to prevent potential data exposure."
            )

        if high > 0:
            impact = (
                "that may weaken access controls or expose internal services"
                if high <= 3
                else "that increase the risk of unauthorized access or data exposure"
            )
            return (
                f"No critical risks detected, but {high} high-severity "
                f"issue{'s' if high != 1 else ''} found {impact}."
            )

        if medium > 0:
            return (
                f"No critical or high-severity risks detected. "
                f"{medium} moderate issue{'s' if medium != 1 else ''} identified "
                f"that {'reduce' if medium > 1 else 'reduces'} overall security posture."
            )

        if low > 0:
            return (
                f"No significant risks detected. {low} low-severity "
                f"observation{'s' if low != 1 else ''} noted that represent minor hardening opportunities."
            )

        return (
            f"{info} informational observation{'s' if info != 1 else ''} "
            f"recorded. No actionable security risks identified at this time."
        )

    @staticmethod
    def generate_scan_security_statement(
        severity_counts: dict[str, int],
        total_findings: int,
        comparison: dict[str, Any] | None = None,
    ) -> str:
        crit = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        medium = severity_counts.get("medium", 0)
        low = severity_counts.get("low", 0)
        info = severity_counts.get("info", 0)

        if total_findings == 0:
            statement = "This scan completed with no security findings."
            # Step 7: even on a clean scan, surface drift since the last
            # scan when present (e.g. a new admin surface appeared but no
            # finding fired yet). Without this, a clean baseline could
            # mask a material expansion event.
            return Database._append_drift_clauses(statement, comparison)

        if crit > 0 and high > 0:
            parts = []
            if crit == 1:
                parts.append("1 critical vulnerability")
            else:
                parts.append(f"{crit} critical vulnerabilities")
            if high == 1:
                parts.append("1 high-risk issue")
            else:
                parts.append(f"{high} high-risk issues")
            statement = (
                f"This scan identified {' and '.join(parts)} "
                f"that could expose sensitive data or allow unauthorized access."
            )
        elif crit > 0:
            statement = (
                f"This scan identified {crit} critical "
                f"vulnerabilit{'y' if crit == 1 else 'ies'} "
                f"requiring immediate remediation to prevent potential data exposure."
            )
        elif high > 0:
            statement = (
                f"No critical risks detected, but {high} high-severity "
                f"issue{'s' if high != 1 else ''} found that could weaken "
                f"access controls or expose internal services."
            )
        elif medium > 0:
            statement = (
                f"No critical or high-severity risks detected. "
                f"{medium} moderate issue{'s' if medium != 1 else ''} identified "
                f"that {'reduce' if medium > 1 else 'reduces'} overall security posture."
            )
        elif low > 0:
            statement = (
                f"No significant risks detected. {low} low-severity "
                f"observation{'s' if low != 1 else ''} noted."
            )
        else:
            statement = (
                f"{info} informational observation{'s' if info != 1 else ''} "
                f"recorded. No actionable security risks identified."
            )

        return Database._append_drift_clauses(statement, comparison)

    @staticmethod
    def _append_drift_clauses(
        statement: str, comparison: dict[str, Any] | None,
    ) -> str:
        """Append risk-trend, score-delta, and identity-drift clauses to a
        security statement. Safe no-op if comparison is missing/baseline."""
        if not (comparison and comparison.get("status") == "comparable"):
            return statement

        insights = comparison.get("change_insights", {}) or {}
        trend = insights.get("risk_trend")
        if trend == "increased":
            if statement.endswith("."):
                statement = statement[:-1] + ", and overall risk has increased since the previous scan."
            else:
                statement += " — overall risk has increased since the previous scan."
        elif trend == "decreased":
            if statement.endswith("."):
                statement = statement[:-1] + ", though overall risk has decreased since the previous scan."
            else:
                statement += " — overall risk has decreased since the previous scan."

        # Step 7: explicit "since last scan" enrichments.
        score_delta = comparison.get("score_delta")
        cur_score = comparison.get("current_score")
        prev_score = comparison.get("previous_score")
        if (
            isinstance(score_delta, int)
            and score_delta != 0
            and isinstance(cur_score, int)
            and isinstance(prev_score, int)
        ):
            statement += f" Security score: {prev_score} → {cur_score} ({score_delta:+d})."

        identity_drift = comparison.get("identity_drift") or {}
        added = identity_drift.get("added_surfaces") or []
        elevated = [s for s in added if s.get("bucket") in ("admin", "control", "dashboard")]
        if elevated:
            first = elevated[0].get("bucket", "admin").replace("_", " ")
            if len(elevated) == 1:
                statement += f" A new {first} surface was discovered since the previous scan."
            else:
                statement += (
                    f" {len(elevated)} new admin/control surfaces were discovered "
                    f"since the previous scan."
                )
        elif added:
            cur_login = (identity_drift.get("current_counts") or {}).get("login", 0)
            prev_login = (identity_drift.get("previous_counts") or {}).get("login", 0)
            if (cur_login - prev_login) >= 2:
                statement += (
                    f" Externally reachable login surfaces grew from {prev_login} "
                    f"to {cur_login} since the previous scan."
                )
        return statement

    def _build_asset_comparison_summary(self, asset: dict[str, Any]) -> dict[str, Any]:
        recent_scans = [self._normalize_scan_row(dict(item)) for item in asset.get("recent_scans", [])]
        if not recent_scans:
            return {
                "status": "baseline_required",
                "message": "A baseline security assessment is required before differences can be calculated.",
                "latest_scan": None,
            }
        latest_scan = recent_scans[0]
        latest_scan_view = self._comparison_scan_view(latest_scan)
        latest_version = latest_scan.get("recorded_contract_version", LEGACY_SCAN_CONTRACT_VERSION)
        if not is_current_scan_contract_version(latest_version):
            if latest_scan_view:
                latest_scan_view["comparison_status"] = "legacy_scan"
            return {
                "status": "legacy_scan",
                "message": (
                    "The latest stored security assessment predates the current normalized comparison contract."
                ),
                "latest_scan": latest_scan_view,
            }
        comparable_prior = next(
            (
                item
                for item in recent_scans[1:]
                if item.get("scanner") == latest_scan.get("scanner")
                and item.get("mode") == latest_scan.get("mode")
                and item.get("status") == "completed"
                and is_current_scan_contract_version(item.get("recorded_contract_version"))
            ),
            None,
        )
        if comparable_prior:
            if latest_scan_view:
                latest_scan_view["comparison_status"] = "comparable"
            return {
                "status": "comparable",
                "message": "The latest security assessment can be compared against a current baseline.",
                "latest_scan": latest_scan_view,
            }
        if latest_scan_view:
            latest_scan_view["comparison_status"] = "baseline_required"
        return {
            "status": "baseline_required",
            "message": "Run one more post-migration security assessment to establish a safe comparison baseline.",
            "latest_scan": latest_scan_view,
        }

    def _build_scan_comparison(self, scan: dict[str, Any]) -> dict[str, Any]:
        comparison_scope = {
            "asset_id": scan.get("asset_id"),
            "scanner": scan.get("scanner"),
            "mode": scan.get("mode", "quick"),
        }
        current_scan_version = scan.get("recorded_contract_version", LEGACY_SCAN_CONTRACT_VERSION)
        with self._connect() as connection:
            previous_scan_rows = connection.execute(
                """
                SELECT *
                FROM scans
                WHERE asset_id = ?
                  AND scanner = ?
                  AND mode = ?
                  AND status = 'completed'
                  AND id < ?
                ORDER BY id DESC
                LIMIT 12
                """,
                (scan["asset_id"], scan["scanner"], scan.get("mode", "quick"), scan["id"]),
            ).fetchall()
            previous_scans = [self._normalize_scan_row(dict(row)) for row in previous_scan_rows]
            previous_scan = previous_scans[0] if previous_scans else None
            previous_comparable_scan = next(
                (item for item in previous_scans if is_current_scan_contract_version(item.get("recorded_contract_version"))),
                None,
            )
            if not is_current_scan_contract_version(current_scan_version):
                return {
                    "status": "legacy_scan",
                    "reason": (
                        "This security assessment was recorded before the current normalized fingerprint contract "
                        "and cannot be compared safely."
                    ),
                    "current_recorded_contract_version": current_scan_version,
                    "comparison_scope": comparison_scope,
                    "previous_scan": self._comparison_scan_view(previous_scan),
                    "new_findings": [],
                    "recurring_findings": [],
                    "resolved_findings": [],
                    "not_rechecked_findings": [],
                    "new_count": 0,
                    "recurring_count": 0,
                    "resolved_count": 0,
                    "not_rechecked_count": 0,
                }
            if not previous_comparable_scan:
                reason = (
                    "A comparable post-migration baseline is required before differences can be calculated."
                    if previous_scan
                    else "A baseline security assessment is required before differences can be calculated."
                )
                return {
                    "status": "baseline_required",
                    "reason": reason,
                    "current_recorded_contract_version": current_scan_version,
                    "comparison_scope": comparison_scope,
                    "previous_scan": self._comparison_scan_view(previous_scan),
                    "new_findings": [],
                    "recurring_findings": [],
                    "resolved_findings": [],
                    "not_rechecked_findings": [],
                    "new_count": 0,
                    "recurring_count": 0,
                    "resolved_count": 0,
                    "not_rechecked_count": 0,
                }
            previous_scan_row = previous_comparable_scan
            previous_findings_rows = connection.execute(
                """
                SELECT *
                FROM findings
                WHERE scan_id = ?
                """,
                (previous_scan_row["id"],),
            ).fetchall()

            previous_findings = [self._normalize_finding_row(item) for item in previous_findings_rows]

            if scan.get("status") != "completed":
                not_rechecked = self._annotate_historical_findings(
                    connection,
                    scan,
                    previous_findings,
                    state="not_rechecked",
                    up_to_scan_id=int(previous_scan_row["id"]),
                )
                return {
                    "status": "comparable",
                    "reason": "",
                    "current_recorded_contract_version": current_scan_version,
                    "comparison_scope": comparison_scope,
                    "previous_scan": self._comparison_scan_view(previous_scan_row),
                    "new_findings": [],
                    "recurring_findings": [],
                    "resolved_findings": [],
                    "not_rechecked_findings": not_rechecked,
                    "new_count": 0,
                    "recurring_count": 0,
                    "resolved_count": 0,
                    "not_rechecked_count": len(not_rechecked),
                }

            current_findings = list(scan.get("findings", []))
            previous_by_key = {self._finding_fingerprint(item): item for item in previous_findings}
            current_by_key = {self._finding_fingerprint(item): item for item in current_findings}

            new_findings = [current_by_key[key] for key in current_by_key.keys() - previous_by_key.keys()]
            recurring_keys = current_by_key.keys() & previous_by_key.keys()
            recurring_findings = [current_by_key[key] for key in recurring_keys]
            resolved_findings = self._annotate_historical_findings(
                connection,
                scan,
                [previous_by_key[key] for key in previous_by_key.keys() - current_by_key.keys()],
                state="resolved",
                up_to_scan_id=int(previous_scan_row["id"]),
            )

            severity_changes: list[dict[str, Any]] = []
            for key in recurring_keys:
                cur = current_by_key[key]
                prev = previous_by_key[key]
                cur_sev = cur.get("severity", "info")
                prev_sev = prev.get("severity", "info")
                if cur_sev != prev_sev:
                    cur_rank = SEVERITY_ORDER.get(cur_sev, 99)
                    prev_rank = SEVERITY_ORDER.get(prev_sev, 99)
                    severity_changes.append({
                        "title": cur.get("title", ""),
                        "rule_id": cur.get("rule_id", ""),
                        "previous_severity": prev_sev,
                        "current_severity": cur_sev,
                        "direction": "escalated" if cur_rank < prev_rank else "downgraded",
                        "url": cur.get("url", ""),
                    })
            severity_changes.sort(key=lambda x: (0 if x["direction"] == "escalated" else 1, SEVERITY_ORDER.get(x["current_severity"], 99)))

        new_findings.sort(key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["title"]))
        recurring_findings.sort(key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["title"]))
        resolved_findings.sort(key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["title"]))

        change_insights = self._build_change_insights(
            new_findings, recurring_findings, resolved_findings, severity_changes,
        )

        # Score delta — uses the same _quick_score the alerts/timeline use.
        current_score = self._quick_score(current_findings)
        previous_score = self._quick_score(previous_findings)
        score_delta = current_score - previous_score

        # Identity-surface drift. Compares the identity-summary artifact
        # (canonical-keyed surfaces) between current and previous comparable
        # scan. Silently degrades to empty drift if either side lacks the
        # artifact (e.g. older scans run before Step 6 shipped).
        identity_drift = self._compute_identity_drift(scan, int(previous_scan_row["id"]))

        return {
            "status": "comparable",
            "reason": "",
            "current_recorded_contract_version": current_scan_version,
            "comparison_scope": comparison_scope,
            "previous_scan": self._comparison_scan_view(previous_scan_row),
            "new_findings": new_findings,
            "recurring_findings": recurring_findings,
            "resolved_findings": resolved_findings,
            "not_rechecked_findings": [],
            "severity_changes": severity_changes,
            "new_count": len(new_findings),
            "recurring_count": len(recurring_findings),
            "resolved_count": len(resolved_findings),
            "not_rechecked_count": 0,
            "severity_change_count": len(severity_changes),
            "change_insights": change_insights,
            "current_score": current_score,
            "previous_score": previous_score,
            "score_delta": score_delta,
            "identity_drift": identity_drift,
        }

    # ------------------------------------------------------------------
    # Identity drift helpers (Step 7)
    # ------------------------------------------------------------------
    @staticmethod
    def _identity_surfaces_from_metadata(metadata: dict[str, Any] | None) -> list[dict[str, Any]]:
        """Return the surface list from an identity-summary artifact metadata,
        normalising fields and skipping malformed rows. Empty list if absent."""
        if not isinstance(metadata, dict):
            return []
        raw = metadata.get("surfaces")
        if not isinstance(raw, list):
            return []
        out: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            url = item.get("url")
            bucket = item.get("bucket")
            if not url or not bucket:
                continue
            out.append({
                "url": str(url),
                "bucket": str(bucket),
                "discovery_source": str(item.get("discovery_source") or "static_html"),
            })
        return out

    def _identity_surfaces_for_scan(self, scan_id: int) -> list[dict[str, Any]]:
        """Read the identity-summary artifact for a scan and return its
        normalised surface list. Empty list if the artifact does not exist."""
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT metadata_json
                FROM scan_artifacts
                WHERE scan_id = ? AND artifact_type = 'identity-summary'
                ORDER BY id DESC LIMIT 1
                """,
                (scan_id,),
            ).fetchone()
        if not row:
            return []
        try:
            metadata = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
        except (TypeError, ValueError):
            return []
        return self._identity_surfaces_from_metadata(metadata)

    def _compute_identity_drift(
        self, current_scan: dict[str, Any], previous_scan_id: int,
    ) -> dict[str, Any]:
        """Diff identity surfaces between current and previous scan.

        Surfaces are matched by canonical URL (already canonicalised by
        sitewatch.scanners.identity._canonical_surface_key). Returns a stable
        structure even if one or both sides lack the identity-summary artifact.
        """
        # Determine artifact presence on each side. We must distinguish
        # "scan ran identity scanner and found 0 surfaces" from "scan never
        # produced an identity-summary artifact at all" — the latter cannot
        # be diffed safely (would generate spurious added/removed signals
        # and feed false alerts). We probe the row separately so an empty
        # surface list still counts as a present, comparable side.
        def _has_identity_artifact(scan_id: int) -> bool:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT 1 FROM scan_artifacts WHERE scan_id = ? AND artifact_type = 'identity-summary' LIMIT 1",
                    (scan_id,),
                ).fetchone()
            return row is not None

        current_id = int(current_scan["id"]) if current_scan.get("id") is not None else None

        current_has = False
        current_surfaces: list[dict[str, Any]] = []
        for art in current_scan.get("artifacts", []) or []:
            if (art or {}).get("artifact_type") == "identity-summary":
                current_has = True
                current_surfaces = self._identity_surfaces_from_metadata(art.get("metadata"))
                break
        if not current_has and current_id is not None:
            current_has = _has_identity_artifact(current_id)
            if current_has:
                current_surfaces = self._identity_surfaces_for_scan(current_id)

        previous_has = _has_identity_artifact(previous_scan_id)
        previous_surfaces = self._identity_surfaces_for_scan(previous_scan_id) if previous_has else []

        # Silently degrade if either side lacks the artifact entirely — no
        # diff, no false alerts on first-rollout / partial-scan boundaries.
        if not current_has or not previous_has:
            return {
                "added_surfaces": [],
                "removed_surfaces": [],
                "added_count": 0,
                "removed_count": 0,
                "current_counts": {},
                "previous_counts": {},
                "comparable": False,
            }

        cur_by_url = {s["url"]: s for s in current_surfaces}
        prev_by_url = {s["url"]: s for s in previous_surfaces}

        added = [cur_by_url[u] for u in cur_by_url.keys() - prev_by_url.keys()]
        removed = [prev_by_url[u] for u in prev_by_url.keys() - cur_by_url.keys()]

        def _bucket_counts(surfaces: list[dict[str, Any]]) -> dict[str, int]:
            counts: dict[str, int] = {}
            for s in surfaces:
                b = s.get("bucket", "other")
                counts[b] = counts.get(b, 0) + 1
            return counts

        # Stable ordering: high-impact buckets first, then alphabetical.
        bucket_priority = {"admin": 0, "control": 1, "dashboard": 2, "login": 3,
                           "password_reset": 4, "sso_callback": 5}
        sort_key = lambda s: (bucket_priority.get(s.get("bucket"), 99), s.get("url", ""))
        added.sort(key=sort_key)
        removed.sort(key=sort_key)

        return {
            "added_surfaces": added,
            "removed_surfaces": removed,
            "added_count": len(added),
            "removed_count": len(removed),
            "current_counts": _bucket_counts(current_surfaces),
            "previous_counts": _bucket_counts(previous_surfaces),
            "comparable": True,
        }

    @staticmethod
    def _build_change_insights(
        new_findings: list[dict[str, Any]],
        recurring_findings: list[dict[str, Any]],
        resolved_findings: list[dict[str, Any]],
        severity_changes: list[dict[str, Any]],
    ) -> dict[str, Any]:
        new_count = len(new_findings)
        resolved_count = len(resolved_findings)
        recurring_count = len(recurring_findings)
        sev_change_count = len(severity_changes)
        escalated = [s for s in severity_changes if s["direction"] == "escalated"]
        downgraded = [s for s in severity_changes if s["direction"] == "downgraded"]

        new_crit_high = sum(1 for f in new_findings if f.get("severity") in ("critical", "high"))
        resolved_crit_high = sum(1 for f in resolved_findings if f.get("severity") in ("critical", "high"))

        has_worsening = new_count > resolved_count or new_crit_high > resolved_crit_high or len(escalated) > len(downgraded)
        has_improving = resolved_count > new_count or len(downgraded) > len(escalated)
        only_downgrades = len(downgraded) > 0 and len(escalated) == 0 and new_crit_high == 0

        if new_count == 0 and resolved_count == 0 and sev_change_count == 0:
            if recurring_count == 0:
                risk_trend = "stable"
                risk_trend_label = "No findings detected — stable"
            else:
                risk_trend = "stable"
                risk_trend_label = "No changes — risk unchanged"
        elif has_worsening and not has_improving:
            risk_trend = "increased"
            risk_trend_label = "Overall risk increased"
        elif (has_improving and not has_worsening) or only_downgrades:
            risk_trend = "decreased"
            risk_trend_label = "Overall risk decreased"
        elif has_worsening and has_improving:
            risk_trend = "mixed"
            risk_trend_label = "Risk posture shifted — mixed changes"
        elif sev_change_count > 0 and len(escalated) > len(downgraded):
            risk_trend = "increased"
            risk_trend_label = "Overall risk increased"
        elif sev_change_count > 0 and len(downgraded) >= len(escalated):
            risk_trend = "decreased"
            risk_trend_label = "Overall risk decreased"
        else:
            risk_trend = "stable"
            risk_trend_label = "No changes — risk unchanged"

        bullets: list[str] = []
        if new_count:
            bullets.append(f"+{new_count} new issue{'s' if new_count != 1 else ''} detected")
        if resolved_count:
            bullets.append(f"{resolved_count} issue{'s' if resolved_count != 1 else ''} resolved since last scan")
        if recurring_count and sev_change_count == 0 and new_count == 0 and resolved_count == 0:
            bullets.append(f"{recurring_count} persistent issue{'s' if recurring_count != 1 else ''} unchanged")
        elif recurring_count:
            bullets.append(f"{recurring_count} issue{'s' if recurring_count != 1 else ''} still present")
        if len(escalated):
            bullets.append(f"{len(escalated)} finding{'s' if len(escalated) != 1 else ''} escalated in severity")
        if len(downgraded):
            bullets.append(f"{len(downgraded)} finding{'s' if len(downgraded) != 1 else ''} downgraded in severity")

        return {
            "risk_trend": risk_trend,
            "risk_trend_label": risk_trend_label,
            "bullets": bullets,
            "new_critical_high": new_crit_high,
            "resolved_critical_high": resolved_crit_high,
            "escalated_count": len(escalated),
            "downgraded_count": len(downgraded),
        }

    def _build_scan_summary(self, scan: dict[str, Any]) -> dict[str, Any]:
        severity_counts = {key: 0 for key in SEVERITY_ORDER}
        for finding in scan.get("findings", []):
            severity = str(finding.get("severity", "info"))
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        confirmed_count = sum(
            1 for finding in scan.get("findings", []) if str(finding.get("severity")) != "info"
        )
        informational_count = sum(
            1 for finding in scan.get("findings", []) if str(finding.get("severity")) == "info"
        )
        error_artifacts = [
            artifact
            for artifact in scan.get("artifacts", [])
            if self._is_tool_error_artifact(artifact, str(scan.get("status", "")))
        ]
        raw_artifacts = [
            artifact
            for artifact in scan.get("artifacts", [])
            if self._is_raw_artifact(artifact)
        ]
        duration_ms = self._scan_duration_ms(scan)

        total = confirmed_count + informational_count
        return {
            "severity_counts": severity_counts,
            "confirmed_count": confirmed_count,
            "informational_count": informational_count,
            "artifact_count": len(scan.get("artifacts", [])),
            "tool_error_count": len(error_artifacts) or (1 if scan.get("error") else 0),
            "tool_output_count": max(0, len(scan.get("artifacts", [])) - len(error_artifacts) - len(raw_artifacts)),
            "raw_artifact_count": len(raw_artifacts),
            "duration_ms": duration_ms,
            "mode": scan.get("mode", "quick"),
            "max_runtime_seconds": scan.get("max_runtime_seconds", 0),
            "security_summary_statement": self.generate_scan_security_statement(
                severity_counts, total, scan.get("comparison"),
            ),
        }

    def _build_display_groups(self, scan: dict[str, Any]) -> dict[str, Any]:
        findings = list(scan.get("findings", []))
        artifacts = list(scan.get("artifacts", []))
        confirmed_findings = [
            finding for finding in findings if str(finding.get("severity", "info")) != "info"
        ]
        informational_findings = [
            finding for finding in findings if str(finding.get("severity", "info")) == "info"
        ]
        confirmed_findings.sort(
            key=lambda item: (SEVERITY_ORDER.get(str(item.get("severity", "info")), 99), item.get("title", ""))
        )
        informational_findings.sort(key=lambda item: item.get("title", ""))
        tool_outputs = [
            artifact
            for artifact in artifacts
            if not self._is_tool_error_artifact(artifact, str(scan.get("status", "")))
            and not self._is_raw_artifact(artifact)
        ]
        raw_artifacts = [
            artifact
            for artifact in artifacts
            if self._is_raw_artifact(artifact)
        ]
        tool_errors = []
        has_structured_error_artifact = any(
            artifact.get("artifact_type") == "error-details" for artifact in artifacts
        )
        if scan.get("error") and not has_structured_error_artifact:
            tool_errors.append(
                {
                    "code": "scan_failed",
                    "category": "scanner",
                    "phase": "execution",
                    "retryable": False,
                    "message": str(scan["error"]),
                    "label": "scan-error",
                    "artifact_type": "scan-error",
                    "content_type": "text/plain",
                    "body": str(scan["error"]),
                    "metadata": {},
                    "created_at": scan.get("completed_at") or scan.get("started_at") or scan.get("requested_at"),
                }
            )
        tool_errors.extend(
            self._tool_error_view(artifact)
            for artifact in artifacts
            if self._is_tool_error_artifact(artifact, str(scan.get("status", "")))
        )
        return {
            "confirmed_findings": confirmed_findings,
            "informational_findings": informational_findings,
            "tool_outputs": tool_outputs,
            "tool_errors": tool_errors,
            "raw_artifacts": raw_artifacts,
        }

    def _build_report(self, scan: dict[str, Any]) -> dict[str, Any]:
        groups = scan.get("display_groups") or self._build_display_groups(scan)
        summary = scan.get("summary") or self._build_scan_summary(scan)
        remediation = self._build_remediation(scan)
        asset = scan.get("asset") or {}
        scan_auth_profile = scan.get("auth_profile")
        if scan_auth_profile and "summary" not in scan_auth_profile:
            scan_auth_profile = auth_profile_public_view(scan_auth_profile)
        asset_auth_profile = asset.get("auth_profile") or scan_auth_profile
        if asset_auth_profile and "summary" not in asset_auth_profile:
            asset_auth_profile = auth_profile_public_view(asset_auth_profile)
        policy_name = self._policy_name_for_scan(
            str(scan.get("scanner") or ""),
            str(scan.get("mode") or "quick"),
        )
        metadata = {
            "contract_version": CONTRACT_VERSION,
            "recorded_contract_version": scan.get("recorded_contract_version", LEGACY_SCAN_CONTRACT_VERSION),
            "scan_id": scan.get("id"),
            "scanner": scan.get("scanner"),
            "mode": scan.get("mode", "quick"),
            "policy_name": policy_name,
            "status": scan.get("status"),
            "comparison_status": (scan.get("comparison") or {}).get("status", "baseline_required"),
            "target": scan.get("target") or scan.get("asset_base_url"),
            "requested_at": scan.get("requested_at"),
            "started_at": scan.get("started_at"),
            "completed_at": scan.get("completed_at"),
            "max_runtime_seconds": scan.get("max_runtime_seconds"),
            "scan_reason": scan.get("scan_reason", ""),
            "requester": {
                "user_id": scan.get("user_id", "local-operator"),
                "requester_ip": scan.get("requester_ip", ""),
                "user_agent": scan.get("requester_user_agent", ""),
            },
            "auth_profile": scan_auth_profile,
            "asset": {
                "id": asset.get("id", scan.get("asset_id")),
                "name": asset.get("name", scan.get("asset_name")),
                "base_url": asset.get("base_url", scan.get("asset_base_url")),
                "host": asset.get("host", scan.get("asset_host")),
                "scope_hostname": asset.get("root_hostname", scan.get("asset_root_hostname")),
                "allow_subdomains": bool(asset.get("allow_subdomains", 0)),
                "asset_type": asset.get("asset_type", scan.get("asset_type")),
                "environment": asset.get("environment", scan.get("asset_environment")),
                "verification_status": asset.get("verification_status", scan.get("asset_verification_status")),
                "verification_method": asset.get("verification_method", scan.get("asset_verification_method")),
                "verification_checked_at": asset.get(
                    "verification_checked_at",
                    scan.get("asset_verification_checked_at"),
                ),
                "verified_at": asset.get("verified_at"),
                "auth_profile": asset_auth_profile,
            },
        }
        # Step 8 — top recommended actions for this scan. Computed from the
        # scan's own finding rows (not the de-duped remediation items) so we
        # can surface real finding IDs the UI can deep-link to.
        top_actions = self._compute_top_actions_from_findings(
            scan.get("findings", []),
            asset_name=str(metadata["asset"].get("name") or ""),
            limit=5,
        )
        return {
            "contract_version": metadata["contract_version"],
            "metadata": metadata,
            "summary": summary,
            "findings": groups.get("confirmed_findings", []),
            "informational_results": groups.get("informational_findings", []),
            "tool_outputs": groups.get("tool_outputs", []),
            "tool_errors": groups.get("tool_errors", []),
            "raw_artifacts": groups.get("raw_artifacts", []),
            "remediation": remediation,
            "top_actions": top_actions,
            "comparison": scan.get("comparison", {}),
            "events": scan.get("events", []),
        }

    # Step 8 — generic, category-keyed fallback action text used when a finding
    # has no explicit `recommendation`/`remediation` field. Phrasing is
    # deliberately client-safe (no scanner/tool names).
    _CATEGORY_DEFAULT_ACTION = {
        "tls": "Renew or reconfigure the site's TLS certificate and ensure HTTPS is enforced everywhere.",
        "transport": "Force all traffic over HTTPS and remove any plain-HTTP entry points.",
        "headers": "Add the missing security response headers to harden the browser surface.",
        "header": "Add the missing security response headers to harden the browser surface.",
        "auth": "Tighten the affected authentication or session-handling control.",
        "authentication": "Tighten the affected authentication or session-handling control.",
        "identity": "Restrict the exposed sign-in or admin surface to trusted networks or identities.",
        "cookie": "Apply Secure, HttpOnly, and SameSite attributes to the affected cookies.",
        "content": "Remove the unsafe content reference or move it behind HTTPS.",
        "application": "Patch or reconfigure the affected application component.",
        "fingerprinting": "Suppress the version banner so attackers cannot trivially identify the stack.",
    }

    _SEVERITY_WEIGHT = {"critical": 100, "high": 60, "medium": 25, "low": 8, "info": 1}

    def _compute_top_actions_from_findings(
        self,
        findings: list[dict[str, Any]],
        *,
        asset_name: str = "",
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        ranked: list[tuple[float, dict[str, Any]]] = []
        now = utc_now()
        for f in findings or []:
            sev = str(f.get("severity") or "info").lower()
            if sev == "info":
                continue
            status = str(f.get("remediation_status") or "open").lower()
            # Only surface things the operator still needs to act on. `regressed`
            # qualifies because it requires fresh attention.
            if status in ("verified", "false_positive", "accepted_risk", "fixed"):
                continue
            severity_w = self._SEVERITY_WEIGHT.get(sev, 1)
            category = str(f.get("category") or "").lower()
            identity_boost = 1.6 if category in ("identity", "authentication", "auth") else 1.0
            # Age factor — nudges older items up a bit, capped to avoid drowning
            # critical-but-fresh findings.
            age_days = 0.0
            created = str(f.get("created_at") or "")
            if created:
                try:
                    created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    now_dt = datetime.fromisoformat(now.replace("Z", "+00:00"))
                    age_days = max(0.0, (now_dt - created_dt).total_seconds() / 86400.0)
                except (ValueError, TypeError):
                    age_days = 0.0
            age_factor = min(1.0 + age_days / 30.0, 2.0)
            score = severity_w * identity_boost * age_factor
            action = (
                str(f.get("recommendation") or f.get("remediation") or "").strip()
                or self._CATEGORY_DEFAULT_ACTION.get(category, "Review and remediate this finding.")
            )
            ranked.append((score, {
                "finding_id": f.get("id"),
                "title": str(f.get("title") or "Security finding"),
                "severity": sev,
                "category": category,
                "asset_name": asset_name or str(f.get("asset_name") or ""),
                "recommended_action": action,
                "business_impact": self._business_impact_for(sev, category),
            }))
        ranked.sort(key=lambda t: t[0], reverse=True)
        return [item for _, item in ranked[:limit]]

    @staticmethod
    def _business_impact_for(severity: str, category: str) -> str:
        if severity == "critical":
            return "Immediate risk of compromise or data exposure if exploited."
        if severity == "high":
            if category in ("identity", "authentication", "auth"):
                return "Attacker could brute-force or phish into account control."
            return "Likely exploitable; could lead to data exposure or service abuse."
        if severity == "medium":
            return "Notable hardening gap; raises overall attack feasibility."
        return "Minor hygiene gap; addressing it improves baseline posture."

    def compute_top_actions(self, scan_id: int, limit: int = 3) -> list[dict[str, Any]]:
        """Public helper: top remediation actions for a given scan."""
        scan = self.get_scan_detail(scan_id)
        if not scan:
            return []
        asset = scan.get("asset") or {}
        return self._compute_top_actions_from_findings(
            scan.get("findings", []),
            asset_name=str(asset.get("name") or ""),
            limit=limit,
        )

    def list_remediation_tasks(
        self,
        *,
        status: str | None = None,
        quick_filter: str | None = None,
        asset_id: int | None = None,
        limit: int = 500,
        viewer_user_id: int | None = None,
        viewer_role: str | None = None,
    ) -> list[dict[str, Any]]:
        """Step 8 — global Tasks view backing query.

        Returns findings that still require attention across all assets. By
        default this is everything not in a terminal state (open / in_progress
        / regressed). `status` overrides that. Quick filters narrow further:
          - critical: severity in (critical, high)
          - identity: category in (identity, authentication, auth)
          - new:      created in the last 7 days
          - regressed: only `regressed` rows
        """
        sql = [
            "SELECT f.*, a.name AS asset_name, a.base_url AS asset_base_url",
            "FROM findings AS f",
            "JOIN assets AS a ON a.id = f.asset_id",
            "WHERE 1 = 1",
        ]
        params: list[Any] = []
        # Buyer-trial F-01: tenant-scope the global Tasks list so a non-admin
        # cannot see remediation work belonging to another customer.
        tenant_clause, tenant_params = self._tenant_clause(viewer_user_id, viewer_role, "a")
        if tenant_clause:
            sql.append(tenant_clause)
            params.extend(tenant_params)
        if status:
            sql.append("AND f.remediation_status = ?")
            params.append(status)
        else:
            sql.append("AND f.remediation_status IN ('open', 'in_progress', 'regressed')")
        if asset_id is not None:
            sql.append("AND f.asset_id = ?")
            params.append(asset_id)
        qf = (quick_filter or "").lower().strip()
        if qf == "critical":
            sql.append("AND f.severity IN ('critical', 'high')")
        elif qf == "identity":
            sql.append("AND lower(f.category) IN ('identity', 'authentication', 'auth')")
        elif qf == "new":
            sql.append("AND f.created_at != '' AND julianday('now') - julianday(REPLACE(f.created_at, 'Z', '')) <= 7")
        elif qf == "regressed":
            sql.append("AND f.remediation_status = 'regressed'")
        sql.append(
            "ORDER BY CASE f.severity"
            " WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
            " WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,"
            " f.created_at DESC"
        )
        sql.append("LIMIT ?")
        params.append(int(limit))
        with self._connect() as conn:
            rows = conn.execute("\n".join(sql), params).fetchall()
            return [self._normalize_finding_row(r) for r in rows]

    def compute_identity_exposure_level(self, viewer_user_id: int | None = None,
                                        viewer_role: str | None = None) -> str:
        """Returns 'high' / 'medium' / 'low' based on currently-open identity
        surface findings. Buyer-trial F-01: scoped by viewer ownership so the
        dashboard tile cannot leak another tenant's identity posture.
        """
        clause, p = self._tenant_clause(viewer_user_id, viewer_role, "a")
        join = " JOIN assets a ON a.id = f.asset_id " if clause else ""
        with self._connect() as conn:
            row = conn.execute(
                f"""
                SELECT f.severity AS severity, COUNT(*) AS cnt FROM findings f{join}
                WHERE lower(f.category) IN ('identity', 'authentication', 'auth')
                  AND f.remediation_status IN ('open', 'in_progress', 'regressed')
                  {clause}
                GROUP BY f.severity
                """,
                p,
            ).fetchall()
            counts = {(r["severity"] or "info").lower(): r["cnt"] for r in row}
        if counts.get("critical", 0) > 0 or counts.get("high", 0) > 0:
            return "high"
        if counts.get("medium", 0) > 0 or counts.get("low", 0) > 0:
            return "medium"
        return "low"

    def compute_remediation_trend(self, viewer_user_id: int | None = None,
                                  viewer_role: str | None = None) -> str:
        """Returns 'improving' / 'worsening' / 'flat' from the last two
        completed scans visible to the viewer. Buyer-trial F-01: scope by
        ownership so the dashboard trend cannot infer another tenant's
        scan posture.
        """
        clause, p = self._tenant_clause(viewer_user_id, viewer_role, "a")
        join = " JOIN assets a ON a.id = s.asset_id " if clause else ""
        with self._connect() as conn:
            scan_rows = conn.execute(
                f"SELECT s.id AS id FROM scans s{join} "
                f"WHERE s.status IN ('completed','partial_complete') {clause} "
                f"ORDER BY s.id DESC LIMIT 2",
                p,
            ).fetchall()
            if len(scan_rows) < 2:
                return "flat"
            scores = []
            for r in scan_rows:
                f_rows = conn.execute(
                    "SELECT rule_id, severity FROM findings WHERE scan_id = ?", (r["id"],),
                ).fetchall()
                scores.append(self._quick_score([dict(fr) for fr in f_rows]))
        latest, previous = scores[0], scores[1]
        # Lower score = better posture in this scoring (it's a deduction).
        if latest < previous:
            return "improving"
        if latest > previous:
            return "worsening"
        return "flat"

    def _build_remediation(self, scan: dict[str, Any]) -> dict[str, Any]:
        items_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for finding in scan.get("findings", []):
            if str(finding.get("severity", "info")) == "info":
                continue
            key = (str(finding.get("rule_id", "")), str(finding.get("remediation") or finding.get("recommendation", "")))
            item = items_by_key.setdefault(
                key,
                {
                    "rule_id": finding.get("rule_id", ""),
                    "title": finding.get("title", ""),
                    "severity": finding.get("severity", "info"),
                    "recommendation": finding.get("remediation") or finding.get("recommendation", ""),
                    "affected_urls": [],
                    "count": 0,
                },
            )
            item["count"] += 1
            url = str(finding.get("url", ""))
            if url and url not in item["affected_urls"]:
                item["affected_urls"].append(url)
        items = list(items_by_key.values())
        items.sort(key=lambda item: (SEVERITY_ORDER.get(str(item.get("severity", "info")), 99), item.get("title", "")))
        lines = []
        for item in items:
            lines.append(
                f"[{item['severity']}] {item['title']}: {item['recommendation']}"
            )
        if not lines:
            lines.append("No confirmed remediation actions were generated for this security assessment.")
        return {
            "count": len(items),
            "items": items,
            "text": "\n".join(lines),
        }

    @staticmethod
    def _ensure_column(connection: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
        existing = {row["name"] for row in rows}
        if column not in existing:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    @staticmethod
    def _row_with_json(
        row: sqlite3.Row,
        json_field: str,
        *,
        output_field: str | None = None,
    ) -> dict[str, Any]:
        result = dict(row)
        if json_field in result:
            parsed = json.loads(result.pop(json_field))
            result[output_field or json_field.removesuffix("_json")] = parsed
        return result

    @staticmethod
    def _auth_profile_row(row: sqlite3.Row, *, include_secrets: bool) -> dict[str, Any]:
        result = dict(row)
        raw_settings = json.loads(result.pop("settings_json") or "{}")
        raw_summary = json.loads(result.pop("summary_json") or "{}")
        result["settings_encrypted"] = bool(result.get("settings_encrypted"))
        result["summary"] = raw_summary if isinstance(raw_summary, dict) else {}
        if include_secrets:
            try:
                result["settings"] = reveal_auth_profile_settings(
                    str(result.get("profile_type") or ""),
                    raw_settings if isinstance(raw_settings, dict) else {},
                    settings_encrypted=bool(result.get("settings_encrypted")),
                )
            except ValueError as exc:
                result["settings"] = {}
                result["settings_error"] = str(exc)
        else:
            result["settings"] = raw_settings if isinstance(raw_settings, dict) else {}
        result["storage"] = auth_profile_storage_view(
            str(result.get("profile_type") or ""),
            settings_encrypted=bool(result.get("settings_encrypted")),
            settings=result.get("settings"),
        )
        return result

    def _migrate_auth_profiles(self, connection: sqlite3.Connection) -> None:
        rows = connection.execute("SELECT * FROM auth_profiles").fetchall()
        for row in rows:
            profile = dict(row)
            profile_type = str(profile.get("profile_type") or "")
            settings_encrypted = bool(profile.get("settings_encrypted"))
            try:
                stored_settings = json.loads(profile.get("settings_json") or "{}")
            except json.JSONDecodeError:
                stored_settings = {}
            try:
                stored_summary = json.loads(profile.get("summary_json") or "{}")
            except json.JSONDecodeError:
                stored_summary = {}

            updated_settings = stored_settings if isinstance(stored_settings, dict) else {}
            updated_summary = stored_summary if isinstance(stored_summary, dict) else {}
            updated_encrypted = settings_encrypted

            if auth_profile_requires_secret_storage(profile_type) and not settings_encrypted:
                try:
                    updated_settings, updated_encrypted, updated_summary = protect_auth_profile_settings(
                        profile_type,
                        updated_settings,
                    )
                except ValueError:
                    updated_summary = auth_profile_summary(profile_type, updated_settings)
            elif not updated_summary:
                if settings_encrypted:
                    try:
                        decrypted = reveal_auth_profile_settings(
                            profile_type,
                            updated_settings,
                            settings_encrypted=True,
                        )
                    except ValueError:
                        decrypted = {}
                    updated_summary = auth_profile_summary(profile_type, decrypted)
                else:
                    updated_summary = auth_profile_summary(profile_type, updated_settings)

            if (
                updated_settings != stored_settings
                or updated_summary != stored_summary
                or updated_encrypted != settings_encrypted
            ):
                connection.execute(
                    """
                    UPDATE auth_profiles
                    SET settings_json = ?, summary_json = ?, settings_encrypted = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        json.dumps(updated_settings, sort_keys=True),
                        json.dumps(updated_summary, sort_keys=True),
                        1 if updated_encrypted else 0,
                        utc_now(),
                        profile["id"],
                    ),
                )

    STALE_THRESHOLDS_DAYS: dict[str, int] = {
        "critical": 3,
        "high": 7,
        "medium": 14,
        "low": 30,
        "info": 30,
    }

    @staticmethod
    def _compute_stale(finding: dict[str, Any]) -> dict[str, Any]:
        status = finding.get("remediation_status") or "open"
        if status not in ("open", "in_progress"):
            return {"is_stale": False, "stale_days": 0}
        severity = (finding.get("severity") or "info").lower()
        threshold = Database.STALE_THRESHOLDS_DAYS.get(severity, 30)
        updated_raw = finding.get("created_at") or ""
        if not updated_raw:
            return {"is_stale": False, "stale_days": 0}
        try:
            ts = updated_raw.replace("Z", "+00:00")
            if "+" not in ts and ts.count("T") == 1:
                ts += "+00:00"
            from datetime import datetime as _dt, timezone as _tz
            parsed = _dt.fromisoformat(ts)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=_tz.utc)
            age_days = (datetime.now(_tz.utc) - parsed).days
            return {"is_stale": age_days >= threshold, "stale_days": age_days}
        except Exception:
            return {"is_stale": False, "stale_days": 0}

    @staticmethod
    def _normalize_finding_row(row: sqlite3.Row) -> dict[str, Any]:
        result = Database._row_with_json(row, "metadata_json", output_field="metadata")
        remediation = str(result.get("recommendation") or "")
        result["confidence"] = normalize_confidence(result.get("confidence"))
        result["fingerprint"] = str(result.get("fingerprint") or "")
        result["remediation"] = remediation
        result["recommendation"] = remediation
        result["source_scanner"] = str(result.get("scanner") or result.get("source") or "")
        result.setdefault("first_seen", None)
        result.setdefault("last_seen", None)
        result.setdefault("observation_state", "")
        result["remediation_status"] = result.get("remediation_status") or "open"
        result["assignee"] = result.get("assignee") or ""
        result["assignee_name"] = result.get("assignee_name") or ""
        result["assignee_email"] = result.get("assignee_email") or ""
        result["owner_source"] = result.get("owner_source") or ""
        result["ticket_id"] = result.get("ticket_id") or ""
        result["ticket_provider"] = result.get("ticket_provider") or ""
        result["ticket_url"] = result.get("ticket_url") or ""
        result["ticket_key"] = result.get("ticket_key") or ""
        result["ticket_status_cached"] = result.get("ticket_status_cached") or ""
        result["ticket_last_synced_at"] = result.get("ticket_last_synced_at") or ""
        result["assignee_user_id"] = result.get("assignee_user_id") or None
        result["ai_suggestion"] = result.get("ai_suggestion") or ""
        result["ai_generated_at"] = result.get("ai_generated_at") or ""
        result["ai_edited"] = bool(result.get("ai_edited") or 0)
        result["ai_model"] = result.get("ai_model") or ""
        result["ai_updated_by"] = result.get("ai_updated_by") or ""
        stale_info = Database._compute_stale(result)
        result["is_stale"] = stale_info["is_stale"]
        result["stale_days"] = stale_info["stale_days"]
        return result

    @staticmethod
    def _normalize_scan_row(row: dict[str, Any]) -> dict[str, Any]:
        result = dict(row)
        if "recorded_contract_version" in result:
            result["recorded_contract_version"] = normalize_scan_contract_version(
                result.get("recorded_contract_version")
            )
            result.pop("contract_version", None)
            return result
        result["recorded_contract_version"] = normalize_scan_contract_version(result.pop("contract_version", ""))
        return result

    @staticmethod
    def _comparison_scan_view(scan: dict[str, Any] | None) -> dict[str, Any] | None:
        if not scan:
            return None
        item = dict(scan)
        return {
            "id": item.get("id"),
            "status": item.get("status"),
            "scanner": item.get("scanner"),
            "mode": item.get("mode"),
            "requested_at": item.get("requested_at"),
            "completed_at": item.get("completed_at"),
            "recorded_contract_version": item.get("recorded_contract_version", LEGACY_SCAN_CONTRACT_VERSION),
            "comparison_status": (
                "comparable"
                if is_current_scan_contract_version(item.get("recorded_contract_version"))
                else "legacy_scan"
            ),
        }

    @staticmethod
    def _finding_fingerprint(item: dict[str, Any]) -> str:
        return str(item.get("fingerprint") or "")

    def _annotate_current_findings(self, scan: dict[str, Any]) -> list[dict[str, Any]]:
        findings = [dict(item) for item in scan.get("findings", [])]
        if scan.get("status") != "completed":
            return findings
        if not is_current_scan_contract_version(scan.get("recorded_contract_version")):
            for finding in findings:
                finding["first_seen"] = scan.get("completed_at")
                finding["last_seen"] = scan.get("completed_at")
                finding["observation_state"] = "legacy_scan"
            return findings
        with self._connect() as connection:
            for finding in findings:
                history = self._finding_history(
                    connection,
                    scan,
                    str(finding.get("fingerprint") or ""),
                    up_to_scan_id=int(scan["id"]),
                )
                finding["first_seen"] = history["first_seen"]
                finding["last_seen"] = scan.get("completed_at")
                finding["observation_state"] = "recurring" if history["prior_count"] > 0 else "new"
        return findings

    def _annotate_historical_findings(
        self,
        connection: sqlite3.Connection,
        scan: dict[str, Any],
        findings: list[dict[str, Any]],
        *,
        state: str,
        up_to_scan_id: int | None,
    ) -> list[dict[str, Any]]:
        annotated: list[dict[str, Any]] = []
        for finding in findings:
            item = dict(finding)
            history = self._finding_history(
                connection,
                scan,
                str(item.get("fingerprint") or ""),
                up_to_scan_id=up_to_scan_id,
            )
            item["first_seen"] = history["first_seen"]
            item["last_seen"] = history["last_seen"]
            item["observation_state"] = state
            annotated.append(item)
        return annotated

    @staticmethod
    def _finding_history(
        connection: sqlite3.Connection,
        scan: dict[str, Any],
        fingerprint: str,
        *,
        up_to_scan_id: int | None,
    ) -> dict[str, Any]:
        if not fingerprint:
            return {"first_seen": None, "last_seen": None, "prior_count": 0}
        row = connection.execute(
            """
            SELECT
                MIN(s.completed_at) AS first_seen,
                MAX(s.completed_at) AS last_seen,
                COUNT(CASE WHEN s.id < ? THEN 1 END) AS prior_count
            FROM findings AS f
            JOIN scans AS s ON s.id = f.scan_id
            WHERE s.asset_id = ?
              AND s.scanner = ?
              AND s.mode = ?
              AND s.status = 'completed'
              AND s.contract_version = ?
              AND f.fingerprint = ?
              AND s.id <= ?
            """,
            (
                up_to_scan_id or int(scan["id"]),
                scan.get("asset_id"),
                scan.get("scanner"),
                scan.get("mode", "quick"),
                CONTRACT_VERSION,
                fingerprint,
                up_to_scan_id or int(scan["id"]),
            ),
        ).fetchone()
        if not row:
            return {"first_seen": None, "last_seen": None, "prior_count": 0}
        return {
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "prior_count": int(row["prior_count"] or 0),
        }

    @staticmethod
    def _scan_duration_ms(scan: dict[str, Any]) -> int | None:
        started_at = parse_utc(scan.get("started_at"))
        if started_at is None:
            return None
        completed_at = parse_utc(scan.get("completed_at")) or datetime.now(timezone.utc)
        return max(0, int((completed_at - started_at).total_seconds() * 1000))

    @staticmethod
    def _is_tool_error_artifact(artifact: dict[str, Any], scan_status: str) -> bool:
        if artifact.get("artifact_type") == "error-details":
            return True
        if artifact.get("artifact_type") != "stderr":
            return False
        metadata = artifact.get("metadata") or {}
        returncode = metadata.get("returncode")
        if isinstance(returncode, int):
            return returncode != 0
        return scan_status == "failed"

    @staticmethod
    def _is_raw_artifact(artifact: dict[str, Any]) -> bool:
        return str(artifact.get("artifact_type", "")) == "raw-results"

    @staticmethod
    def _tool_error_view(artifact: dict[str, Any]) -> dict[str, Any]:
        metadata = dict(artifact.get("metadata") or {})
        if artifact.get("artifact_type") == "error-details":
            return {
                "code": metadata.get("code", "scanner_execution_failed"),
                "category": metadata.get("category", "scanner"),
                "phase": metadata.get("phase", "execution"),
                "retryable": bool(metadata.get("retryable")),
                "message": metadata.get("message", ""),
                "label": artifact.get("label", "scanner-error"),
                "artifact_type": artifact.get("artifact_type", "error-details"),
                "content_type": artifact.get("content_type", "application/json"),
                "body": artifact.get("body", ""),
                "metadata": metadata,
                "created_at": artifact.get("created_at"),
            }
        return {
            "code": metadata.get("code", "tool_stderr"),
            "category": metadata.get("category", "scanner"),
            "phase": metadata.get("phase", "execution"),
            "retryable": bool(metadata.get("retryable")),
            "message": metadata.get("message", artifact.get("body", "")),
            "label": artifact.get("label", "stderr"),
            "artifact_type": artifact.get("artifact_type", "stderr"),
            "content_type": artifact.get("content_type", "text/plain"),
            "body": artifact.get("body", ""),
            "metadata": metadata,
            "created_at": artifact.get("created_at"),
        }

    # ── Attack surface aggregation ─────────────────────────────────────────

    def get_attack_surface(self, asset_id: int | None = None) -> dict[str, Any]:
        """
        Aggregate attack surface data from passive scan pages, coverage artifacts,
        and fingerprinting findings. Only uses already-collected passive scan data —
        no new network requests are made.
        """
        from urllib.parse import urlparse

        asset_clause = "AND s.asset_id = ?" if asset_id is not None else ""
        params: list[Any] = [asset_id] if asset_id is not None else []

        RISKY_PATHS = {
            "/admin", "/login", "/signin", "/api", "/backup", "/config",
            "/wp-admin", "/.env", "/debug", "/test", "/dev", "/staging",
            "/phpmyadmin", "/console", "/shell", "/db", "/manage",
            "/management", "/setup", "/install", "/upload", "/uploads",
        }

        with self._connect() as conn:
            pages = conn.execute(
                f"""
                SELECT p.url, p.status_code, p.content_type, p.title,
                       s.id AS scan_id, s.asset_id, s.completed_at
                FROM pages p
                JOIN scans s ON s.id = p.scan_id
                WHERE s.status = 'completed'
                AND s.scanner IN ('builtin-passive', 'passive')
                {asset_clause}
                ORDER BY s.completed_at DESC, p.id ASC
                """,
                params,
            ).fetchall()

            coverage_arts = conn.execute(
                f"""
                SELECT sa.metadata_json
                FROM scan_artifacts sa
                JOIN scans s ON s.id = sa.scan_id
                WHERE sa.artifact_type = 'coverage'
                AND s.scanner IN ('builtin-passive', 'passive')
                AND s.status = 'completed'
                {asset_clause}
                ORDER BY sa.id DESC
                """,
                params,
            ).fetchall()

            fp_findings = conn.execute(
                f"""
                SELECT DISTINCT f.rule_id, f.title, f.evidence, f.description
                FROM findings f
                JOIN scans s ON s.id = f.scan_id
                WHERE f.category = 'fingerprinting'
                AND s.status = 'completed'
                {asset_clause}
                ORDER BY f.id DESC
                """,
                params,
            ).fetchall()

        all_urls: dict[str, dict[str, Any]] = {}
        for page in pages:
            url = page["url"]
            if url and url not in all_urls:
                all_urls[url] = {
                    "status_code": page["status_code"],
                    "content_type": page["content_type"],
                    "title": page["title"],
                }

        for art in coverage_arts:
            try:
                meta = json.loads(art["metadata_json"] or "{}")
                for ep in meta.get("endpoints", []):
                    if ep and ep not in all_urls:
                        all_urls[ep] = {"status_code": None, "content_type": None, "title": None}
            except Exception:
                pass

        domains: set[str] = set()
        for url in all_urls:
            try:
                host = urlparse(url).netloc.split(":")[0]
                if host:
                    domains.add(host)
            except Exception:
                pass

        endpoints: list[dict[str, Any]] = []
        for url, meta in sorted(all_urls.items()):
            try:
                parsed = urlparse(url)
            except Exception:
                continue
            risk_flags: list[str] = []
            if parsed.scheme == "http":
                risk_flags.append("unencrypted")
            port = parsed.port
            if port and port not in (80, 443):
                risk_flags.append(f"non-standard port {port}")
            path_lower = (parsed.path or "/").rstrip("/").lower() or "/"
            for rp in RISKY_PATHS:
                if path_lower == rp or path_lower.startswith(rp + "/"):
                    risk_flags.append("sensitive path")
                    break
            if parsed.query:
                risk_flags.append("query params exposed")
            endpoints.append({
                "url": url,
                "status_code": meta["status_code"],
                "content_type": meta["content_type"],
                "title": meta["title"],
                "risk_flags": risk_flags,
                "is_risky": len(risk_flags) > 0,
            })

        open_ports: list[dict[str, Any]] = []
        seen_ports: set[int] = set()
        for ep in endpoints:
            try:
                parsed = urlparse(ep["url"])
                port = parsed.port
                if port and port not in (80, 443) and port not in seen_ports:
                    seen_ports.add(port)
                    open_ports.append({
                        "port": port,
                        "service": parsed.scheme.upper(),
                        "example_url": ep["url"],
                    })
            except Exception:
                pass

        services_seen: set[str] = set()
        external_services: list[dict[str, Any]] = []
        for f in fp_findings:
            rule_id = f["rule_id"] or ""
            evidence = (f["evidence"] or f["title"] or "").strip()
            key = f"{rule_id}:{evidence}"
            if key in services_seen or not evidence:
                continue
            services_seen.add(key)
            external_services.append({
                "rule_id": rule_id,
                "name": evidence,
                "title": f["title"] or "",
                "category": self._service_category(rule_id),
                "description": f["description"] or "",
            })

        risky_count = sum(1 for ep in endpoints if ep["is_risky"])

        return {
            "summary": {
                "total_endpoints": len(endpoints),
                "total_domains": len(domains),
                "external_services_count": len(external_services),
                "open_ports_count": len(open_ports),
                "risky_count": risky_count,
                "has_data": len(endpoints) > 0 or len(external_services) > 0,
            },
            "endpoints": endpoints[:200],
            "domains": sorted(domains),
            "external_services": external_services,
            "open_ports": open_ports,
        }

    def get_first_scan_discovery(self) -> dict[str, Any]:
        """
        Returns discovery data from the first completed scan for onboarding impact.
        Pulls real endpoint inventory, frameworks, and findings — no placeholders.
        """
        with self._connect() as conn:
            scan_row = conn.execute(
                """
                SELECT s.id, s.asset_id, s.scanner, s.mode, s.completed_at,
                       a.name AS asset_name, a.root_hostname AS asset_hostname
                FROM scans s
                JOIN assets a ON a.id = s.asset_id
                WHERE s.status = 'completed'
                ORDER BY s.completed_at ASC
                LIMIT 1
                """
            ).fetchone()

            if not scan_row:
                return {"has_first_scan": False}

            scan_id = scan_row["id"]
            asset_name = scan_row["asset_name"] or scan_row["asset_hostname"] or "Unknown"
            scanner = scan_row["scanner"] or ""
            completed_at = scan_row["completed_at"] or ""

            sev_rows = conn.execute(
                """
                SELECT severity, COUNT(*) AS cnt
                FROM findings
                WHERE scan_id = ? AND severity IN ('critical','high','medium','low','info')
                GROUP BY severity
                """,
                (scan_id,),
            ).fetchall()
            sev_counts: dict[str, int] = {r["severity"]: r["cnt"] for r in sev_rows}
            total_findings = sum(sev_counts.values())

            top_findings = conn.execute(
                """
                SELECT title, severity, rule_id, description
                FROM findings
                WHERE scan_id = ? AND severity IN ('critical','high')
                ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 END,
                         id ASC
                LIMIT 4
                """,
                (scan_id,),
            ).fetchall()

            inv_art = conn.execute(
                """
                SELECT metadata_json
                FROM scan_artifacts
                WHERE scan_id = ? AND artifact_type = 'endpoint-inventory'
                LIMIT 1
                """,
                (scan_id,),
            ).fetchone()

            cov_art = conn.execute(
                """
                SELECT metadata_json
                FROM scan_artifacts
                WHERE scan_id = ? AND artifact_type = 'coverage'
                LIMIT 1
                """,
                (scan_id,),
            ).fetchone()

            total_completed = conn.execute(
                "SELECT COUNT(*) AS n FROM scans WHERE status = 'completed'"
            ).fetchone()["n"]

        inv: dict[str, Any] = {}
        if inv_art:
            try:
                inv = json.loads(inv_art["metadata_json"] or "{}")
            except Exception:
                pass

        cov: dict[str, Any] = {}
        if cov_art:
            try:
                cov = json.loads(cov_art["metadata_json"] or "{}")
            except Exception:
                pass

        frameworks = inv.get("js_frameworks_detected") or []
        js_api_routes = inv.get("js_api_route_count") or 0
        js_forms = inv.get("js_form_count") or 0
        js_scripts = inv.get("js_script_count") or 0
        static_endpoints = inv.get("static_endpoint_count") or 0
        js_api_route_count = inv.get("js_api_route_count") or 0

        pages_visited = cov.get("pages_visited") or 0
        pages_discovered = cov.get("pages_discovered") or 0
        coverage_pct = cov.get("coverage_percent") or (100 if pages_visited > 0 else 0)
        cov_endpoints = cov.get("endpoints") or []
        total_endpoints = max(static_endpoints, len(cov_endpoints), pages_visited)

        return {
            "has_first_scan": True,
            "total_completed_scans": total_completed,
            "scan_id": scan_id,
            "asset_name": asset_name,
            "scanner": scanner,
            "completed_at": completed_at,
            "total_findings": total_findings,
            "severity_counts": {
                "critical": sev_counts.get("critical", 0),
                "high": sev_counts.get("high", 0),
                "medium": sev_counts.get("medium", 0),
                "low": sev_counts.get("low", 0),
                "info": sev_counts.get("info", 0),
            },
            "top_critical_high": [
                {
                    "title": r["title"],
                    "severity": r["severity"],
                    "rule_id": r["rule_id"] or "",
                }
                for r in top_findings
            ],
            "endpoints_discovered": total_endpoints,
            "pages_crawled": pages_visited,
            "pages_discovered": pages_discovered,
            "coverage_percent": coverage_pct,
            "frameworks": frameworks,
            "js_api_routes": js_api_route_count,
            "js_forms": js_forms,
            "external_scripts": js_scripts,
        }

    @staticmethod
    def _service_category(rule_id: str) -> str:
        rule = (rule_id or "").lower()
        if any(x in rule for x in ("cdn", "cloudflare", "cloudfront", "fastly", "akamai")):
            return "CDN / WAF"
        if any(x in rule for x in ("hosting", "vercel", "netlify", "fly", "heroku")):
            return "Hosting"
        if any(x in rule for x in ("server", "banner")):
            return "Web Server"
        if any(x in rule for x in ("powered_by", "framework", "php", "express", "next")):
            return "Framework"
        return "Technology"

    @staticmethod
    def _policy_name_for_scan(scanner_id: str, mode: str) -> str:
        if scanner_id == "builtin-passive":
            return "passive"
        if mode == "full":
            return "full"
        return "quick"

    # ── Report branding ────────────────────────────────────────────────

    def get_report_branding(self, scan_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT scan_id, company_name, report_title, client_name, updated_at "
                "FROM report_branding WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
            if not row:
                return None
            return dict(row)

    def save_report_branding(
        self,
        scan_id: int,
        company_name: str,
        report_title: str,
        client_name: str,
    ) -> dict[str, Any]:
        now = utc_now()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO report_branding (scan_id, company_name, report_title, client_name, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(scan_id) DO UPDATE SET "
                "company_name=excluded.company_name, report_title=excluded.report_title, "
                "client_name=excluded.client_name, updated_at=excluded.updated_at",
                (scan_id, company_name, report_title, client_name, now),
            )
            conn.commit()
        return {
            "scan_id": scan_id,
            "company_name": company_name,
            "report_title": report_title,
            "client_name": client_name,
            "updated_at": now,
        }

    # ── Scan schedules ─────────────────────────────────────────────────

    def list_schedules(self, asset_id: int | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if asset_id is not None:
                rows = conn.execute(
                    "SELECT s.*, a.name AS asset_name, a.base_url AS asset_base_url "
                    "FROM scan_schedules s JOIN assets a ON s.asset_id = a.id "
                    "WHERE s.asset_id = ? ORDER BY s.created_at DESC",
                    (asset_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT s.*, a.name AS asset_name, a.base_url AS asset_base_url "
                    "FROM scan_schedules s JOIN assets a ON s.asset_id = a.id "
                    "ORDER BY s.created_at DESC",
                ).fetchall()
            return [dict(r) for r in rows]

    def get_schedule(self, schedule_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT s.*, a.name AS asset_name, a.base_url AS asset_base_url "
                "FROM scan_schedules s JOIN assets a ON s.asset_id = a.id "
                "WHERE s.id = ?",
                (schedule_id,),
            ).fetchone()
            return dict(row) if row else None

    def create_schedule(
        self,
        asset_id: int,
        scanner: str = "builtin-passive",
        mode: str = "quick",
        frequency: str = "weekly",
    ) -> dict[str, Any]:
        now = utc_now()
        next_run = self._compute_next_run(frequency, now)
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id FROM scan_schedules WHERE asset_id = ? AND scanner = ? AND mode = ? AND enabled = 1",
                (asset_id, scanner, mode),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE scan_schedules SET frequency = ?, next_run_at = ?, updated_at = ? WHERE id = ?",
                    (frequency, next_run, now, existing["id"]),
                )
                conn.commit()
                return self.get_schedule(existing["id"])  # type: ignore
            cursor = conn.execute(
                "INSERT INTO scan_schedules (asset_id, scanner, mode, frequency, enabled, next_run_at, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
                (asset_id, scanner, mode, frequency, next_run, now, now),
            )
            conn.commit()
            return self.get_schedule(cursor.lastrowid)  # type: ignore

    def update_schedule(self, schedule_id: int, **kwargs: Any) -> dict[str, Any] | None:
        allowed = {"frequency", "enabled", "scanner", "mode"}
        updates = {k: v for k, v in kwargs.items() if k in allowed}
        if not updates:
            return self.get_schedule(schedule_id)
        now = utc_now()
        updates["updated_at"] = now
        if "frequency" in updates:
            updates["next_run_at"] = self._compute_next_run(updates["frequency"], now)
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        with self._connect() as conn:
            conn.execute(
                f"UPDATE scan_schedules SET {set_clause} WHERE id = ?",
                (*updates.values(), schedule_id),
            )
            conn.commit()
        return self.get_schedule(schedule_id)

    def delete_schedule(self, schedule_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM scan_schedules WHERE id = ?", (schedule_id,))
            conn.commit()
            return cursor.rowcount > 0

    @staticmethod
    def _compute_next_run(frequency: str, from_time: str) -> str:
        from datetime import timedelta
        base = datetime.fromisoformat(from_time)
        deltas = {
            "daily": timedelta(days=1),
            "weekly": timedelta(weeks=1),
            "biweekly": timedelta(weeks=2),
            "monthly": timedelta(days=30),
        }
        delta = deltas.get(frequency, timedelta(weeks=1))
        return (base + delta).isoformat()

    def due_schedules(self) -> list[dict[str, Any]]:
        now = utc_now()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT s.*, a.name AS asset_name, a.base_url AS asset_base_url, "
                "a.host AS asset_host, a.verification_status "
                "FROM scan_schedules s JOIN assets a ON s.asset_id = a.id "
                "WHERE s.enabled = 1 AND s.next_run_at <= ? "
                "ORDER BY s.next_run_at ASC",
                (now,),
            ).fetchall()
            claimed = [dict(r) for r in rows]
            for sched in claimed:
                next_run = self._compute_next_run(sched.get("frequency", "weekly"), now)
                conn.execute(
                    "UPDATE scan_schedules SET next_run_at = ?, updated_at = ? WHERE id = ?",
                    (next_run, now, sched["id"]),
                )
            if claimed:
                conn.commit()
            return claimed

    def mark_schedule_executed(self, schedule_id: int, scan_id: int) -> None:
        now = utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE scan_schedules SET last_run_at = ?, last_scan_id = ?, updated_at = ? WHERE id = ?",
                (now, scan_id, now, schedule_id),
            )
            conn.commit()

    # ── Alerts ─────────────────────────────────────────────────────────

    def list_alerts(
        self,
        asset_id: int | None = None,
        include_dismissed: bool = False,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            conditions = []
            params: list[Any] = []
            if asset_id is not None:
                conditions.append("al.asset_id = ?")
                params.append(asset_id)
            if not include_dismissed:
                conditions.append("al.dismissed = 0")
            where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
            rows = conn.execute(
                f"SELECT al.*, a.name AS asset_name "
                f"FROM alerts al JOIN assets a ON al.asset_id = a.id "
                f"{where} ORDER BY al.created_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
            result = []
            for row in rows:
                d = dict(row)
                d["metadata"] = json.loads(d.pop("metadata_json", "{}"))
                result.append(d)
            return result

    def create_alert(
        self,
        scan_id: int,
        asset_id: int,
        alert_type: str,
        severity: str,
        title: str,
        message: str,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        now = utc_now()
        enriched = dict(metadata or {})
        enriched.setdefault("delivery", {
            "channels": ["in_app"],
            "email_prepared": False,
            "webhook_prepared": False,
            "delivered_at": None,
            "delivery_attempts": 0,
        })
        enriched.setdefault("asset_id", asset_id)
        enriched.setdefault("scan_id", scan_id)
        enriched.setdefault("alert_type", alert_type)
        enriched.setdefault("severity", severity)
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO alerts (scan_id, asset_id, alert_type, severity, title, message, metadata_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, asset_id, alert_type, severity, title, message, json.dumps(enriched), now),
            )
            conn.commit()
            return cursor.lastrowid  # type: ignore

    def mark_alert_read(self, alert_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("UPDATE alerts SET read = 1 WHERE id = ?", (alert_id,))
            conn.commit()
            return cursor.rowcount > 0

    def dismiss_alert(self, alert_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("UPDATE alerts SET dismissed = 1 WHERE id = ?", (alert_id,))
            conn.commit()
            return cursor.rowcount > 0

    def _alert_exists(self, scan_id: int, alert_type: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) as cnt FROM alerts WHERE scan_id = ? AND alert_type = ?",
                (scan_id, alert_type),
            ).fetchone()
            return (row["cnt"] if row else 0) > 0

    @staticmethod
    def _quick_score(findings: list[dict]) -> int:
        _RULES: dict[str, dict] = {
            "transport.insecure_http": {"cat": "tls", "d": 40},
            "transport.no_https_redirect": {"cat": "tls", "d": 25},
            "tls.no_certificate": {"cat": "tls", "d": 50},
            "tls.certificate_expired": {"cat": "tls", "d": 45},
            "tls.certificate_invalid": {"cat": "tls", "d": 40},
            "tls.certificate_expiring_soon": {"cat": "tls", "d": 15},
            "header.missing_hsts": {"cat": "headers", "d": 20},
            "header.missing_csp": {"cat": "headers", "d": 20},
            "header.missing_xfo": {"cat": "headers", "d": 12},
            "header.missing_xcto": {"cat": "headers", "d": 10},
            "header.missing_referrer_policy": {"cat": "headers", "d": 5},
            "info.server_banner": {"cat": "headers", "d": 5},
            "info.powered_by_banner": {"cat": "headers", "d": 4},
            "form.password_over_http": {"cat": "auth", "d": 40},
            "form.password_get_method": {"cat": "auth", "d": 15},
            "cookie.missing_secure": {"cat": "auth", "d": 25},
            "cookie.missing_httponly": {"cat": "auth", "d": 15},
            "cookie.missing_samesite": {"cat": "auth", "d": 10},
            "content.directory_listing": {"cat": "application", "d": 25},
            "content.mixed_content_active": {"cat": "application", "d": 20},
            "content.mixed_content_passive": {"cat": "application", "d": 10},
            "content.http_reference": {"cat": "application", "d": 4},
            "metadata.missing_security_txt": {"cat": "application", "d": 3},
        }
        _FALLBACK = {"critical": 28, "high": 15, "medium": 8, "low": 3, "info": 2}
        _CAP = {"critical": 50, "high": 32, "medium": 20, "low": 8, "info": 6}
        _WEIGHTS = {"tls": 25, "headers": 20, "auth": 15, "application": 25, "scan_health": 15}
        cat_d: dict[str, int] = {"tls": 0, "headers": 0, "auth": 0, "application": 0}
        ext_used: dict[str, dict[str, int]] = {
            "tls": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "application": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        }
        for f in findings:
            rid = str(f.get("rule_id", ""))
            sev = str(f.get("severity", "info"))
            if rid in _RULES:
                r = _RULES[rid]
                cat_d[r["cat"]] = cat_d.get(r["cat"], 0) + r["d"]
            else:
                cat = "application"
                if rid.startswith("testssl."):
                    cat = "tls"
                fb = _FALLBACK.get(sev, 5)
                cap = _CAP.get(sev, 15)
                used = ext_used.get(cat, {}).get(sev, 0)
                if used < cap:
                    actual = min(fb, cap - used)
                    ext_used.setdefault(cat, {})[sev] = used + actual
                    cat_d[cat] = cat_d.get(cat, 0) + actual
        total = 0
        for cat, w in _WEIGHTS.items():
            if cat == "scan_health":
                total += w
                continue
            score = max(0, 100 - cat_d.get(cat, 0))
            total += round(score * w / 100)
        return total

    def generate_scan_alerts(self, scan_id: int) -> list[int]:
        scan = self.get_scan_detail(scan_id)
        if not scan or scan.get("status") != "completed":
            return []

        asset_id = scan["asset_id"]
        asset_name = scan.get("asset_name", "")
        findings = scan.get("findings", [])
        comparison = scan.get("comparison", {})
        alert_ids: list[int] = []

        new_findings = [f for f in findings if f.get("observation_state") == "new"]
        critical_high_new = [f for f in new_findings if f.get("severity") in ("critical", "high")]

        if critical_high_new and not self._alert_exists(scan_id, "critical_findings"):
            sev_counts: dict[str, int] = {}
            for f in critical_high_new:
                sev = f.get("severity", "info")
                sev_counts[sev] = sev_counts.get(sev, 0) + 1
            sev_text = ", ".join(f"{c} {s}" for s, c in sorted(sev_counts.items(), key=lambda x: SEVERITY_ORDER.get(x[0], 99)))
            highest_sev = min(critical_high_new, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "info"), 99))["severity"]
            aid = self.create_alert(
                scan_id=scan_id,
                asset_id=asset_id,
                alert_type="critical_findings",
                severity=highest_sev,
                title=f"{len(critical_high_new)} critical/high finding{'s' if len(critical_high_new) != 1 else ''} on {asset_name}",
                message=f"Scan #{scan_id} detected {len(critical_high_new)} new critical or high-severity finding{'s' if len(critical_high_new) != 1 else ''}: {sev_text}.",
                metadata={
                    "finding_count": len(critical_high_new),
                    "severity_counts": sev_counts,
                    "finding_titles": [f.get("title", "") for f in critical_high_new[:10]],
                },
            )
            alert_ids.append(aid)

        if new_findings and not self._alert_exists(scan_id, "new_findings"):
            sev_counts_all: dict[str, int] = {}
            for f in new_findings:
                sev = f.get("severity", "info")
                sev_counts_all[sev] = sev_counts_all.get(sev, 0) + 1
            sev_text_all = ", ".join(f"{c} {s}" for s, c in sorted(sev_counts_all.items(), key=lambda x: SEVERITY_ORDER.get(x[0], 99)))
            highest_sev_all = min(new_findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "info"), 99))["severity"]
            aid = self.create_alert(
                scan_id=scan_id,
                asset_id=asset_id,
                alert_type="new_findings",
                severity=highest_sev_all,
                title=f"{len(new_findings)} new finding{'s' if len(new_findings) != 1 else ''} on {asset_name}",
                message=f"Scan #{scan_id} detected {len(new_findings)} new finding{'s' if len(new_findings) != 1 else ''}: {sev_text_all}.",
                metadata={
                    "finding_count": len(new_findings),
                    "severity_counts": sev_counts_all,
                    "finding_titles": [f.get("title", "") for f in new_findings[:10]],
                },
            )
            alert_ids.append(aid)

        resolved_count = comparison.get("resolved_count", 0)
        if resolved_count and resolved_count > 0 and not self._alert_exists(scan_id, "resolved_findings"):
            aid = self.create_alert(
                scan_id=scan_id,
                asset_id=asset_id,
                alert_type="resolved_findings",
                severity="info",
                title=f"{resolved_count} finding{'s' if resolved_count != 1 else ''} resolved on {asset_name}",
                message=f"Scan #{scan_id} confirmed {resolved_count} previously detected finding{'s' if resolved_count != 1 else ''} are now resolved.",
                metadata={"resolved_count": resolved_count},
            )
            alert_ids.append(aid)

        # Step 7: identity-surface expansion alert. High-signal only — fires
        # when the identity drift introduces a new admin/control/dashboard
        # surface, OR when login surfaces grow by ≥ 2 (sudden multi-surface
        # appearance, suggestive of a new exposed app or staging deploy).
        identity_drift = comparison.get("identity_drift") or {}
        added_surfaces = identity_drift.get("added_surfaces") or []
        if added_surfaces and not self._alert_exists(scan_id, "identity_surface_expansion"):
            elevated_buckets = {"admin", "control", "dashboard"}
            elevated_added = [s for s in added_surfaces if s.get("bucket") in elevated_buckets]
            cur_login = (identity_drift.get("current_counts") or {}).get("login", 0)
            prev_login = (identity_drift.get("previous_counts") or {}).get("login", 0)
            login_jump = (cur_login - prev_login) >= 2
            should_alert = bool(elevated_added) or login_jump
            if should_alert:
                severity = "high" if elevated_added else "medium"
                bucket_summary: dict[str, int] = {}
                for s in added_surfaces:
                    b = s.get("bucket", "other")
                    bucket_summary[b] = bucket_summary.get(b, 0) + 1
                bucket_text = ", ".join(
                    f"{c} {b.replace('_', ' ')}" + ("s" if c != 1 else "")
                    for b, c in sorted(bucket_summary.items())
                )
                # Distinct wording per trigger so the operator can tell the
                # cases apart at a glance — avoids miscalling a login-only
                # expansion as a new admin surface.
                if elevated_added:
                    title = f"New admin/control surface discovered on {asset_name}"
                    message = (
                        f"Scan #{scan_id} discovered {len(added_surfaces)} new externally "
                        f"reachable identity surface{'s' if len(added_surfaces) != 1 else ''} "
                        f"({bucket_text})."
                    )
                else:
                    title = f"Externally reachable login surfaces expanded on {asset_name}"
                    message = (
                        f"Scan #{scan_id} found login surfaces grew from {prev_login} "
                        f"to {cur_login} ({bucket_text})."
                    )
                aid = self.create_alert(
                    scan_id=scan_id,
                    asset_id=asset_id,
                    alert_type="identity_surface_expansion",
                    severity=severity,
                    title=title,
                    message=message,
                    metadata={
                        "added_count": len(added_surfaces),
                        "bucket_counts": bucket_summary,
                        "added_urls": [s.get("url", "") for s in added_surfaces[:10]],
                        "login_count_change": {"previous": prev_login, "current": cur_login},
                        "trigger": "elevated_surface" if elevated_added else "login_expansion",
                    },
                )
                alert_ids.append(aid)

        if not self._alert_exists(scan_id, "score_drop"):
            current_score = self._quick_score(findings)
            prev_scans = self.list_scans(asset_id)
            completed_prev = [
                s for s in prev_scans
                if s.get("status") == "completed"
                and s.get("id") != scan_id
                and s.get("scanner") == scan.get("scanner")
            ]
            if completed_prev:
                prev_scan = self.get_scan_detail(int(completed_prev[0]["id"]))
                if prev_scan:
                    prev_findings = prev_scan.get("findings", [])
                    prev_score = self._quick_score(prev_findings)
                    drop = prev_score - current_score
                    if drop >= 10:
                        sev = "high" if drop >= 20 else "medium"
                        aid = self.create_alert(
                            scan_id=scan_id,
                            asset_id=asset_id,
                            alert_type="score_drop",
                            severity=sev,
                            title=f"Security score dropped {drop} points on {asset_name}",
                            message=f"Score went from {prev_score} to {current_score} (−{drop} points) between scan #{completed_prev[0]['id']} and #{scan_id}.",
                            metadata={
                                "previous_score": prev_score,
                                "current_score": current_score,
                                "drop": drop,
                                "previous_scan_id": completed_prev[0]["id"],
                            },
                        )
                        alert_ids.append(aid)

        if alert_ids:
            try:
                from sitewatch.notifier import dispatch_alert_async
                for aid in alert_ids:
                    dispatch_alert_async(self, aid)
            except Exception:
                import logging
                logging.getLogger("sitewatch.db").warning("notification dispatch failed", exc_info=True)

        return alert_ids

    def create_scan_failure_alert(self, scan_id: int, asset_id: int, asset_name: str, error_msg: str) -> int | None:
        if self._alert_exists(scan_id, "scan_failure"):
            return None
        aid = self.create_alert(
            scan_id=scan_id,
            asset_id=asset_id,
            alert_type="scan_failure",
            severity="high",
            title=f"Scan failed on {asset_name}",
            message=f"Scan #{scan_id} failed: {error_msg[:500]}",
            metadata={"error": error_msg[:1000]},
        )
        try:
            from sitewatch.notifier import dispatch_alert_async
            dispatch_alert_async(self, aid)
        except Exception:
            import logging
            logging.getLogger("sitewatch.db").warning("notification dispatch for scan failure failed", exc_info=True)
        return aid

    def alert_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) as total, "
                "SUM(CASE WHEN read = 0 THEN 1 ELSE 0 END) as unread, "
                "SUM(CASE WHEN alert_type = 'new_findings' AND dismissed = 0 THEN 1 ELSE 0 END) as new_findings, "
                "SUM(CASE WHEN alert_type = 'resolved_findings' AND dismissed = 0 THEN 1 ELSE 0 END) as resolved_findings "
                "FROM alerts WHERE dismissed = 0",
            ).fetchone()
            return dict(row) if row else {"total": 0, "unread": 0, "new_findings": 0, "resolved_findings": 0}

    # ``super_admin`` is the platform-operator role with cross-tenant
    # visibility (one or two internal accounts). Per-tenant ``admin`` can
    # manage *their own* workspace but never sees other customers' data.
    VALID_ROLES = ("super_admin", "admin", "analyst", "developer", "viewer")
    SESSION_DURATION_HOURS = 72

    @staticmethod
    def _hash_password(password: str) -> str:
        salt = secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000)
        return f"{salt}:{h.hex()}"

    @staticmethod
    def _verify_password(password: str, stored: str) -> bool:
        parts = stored.split(":", 1)
        if len(parts) != 2:
            return False
        salt, expected = parts
        h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000)
        return secrets.compare_digest(h.hex(), expected)

    # Hard-coded platform operator emails — these accounts are always
    # super_admin no matter how they signed up. Mirrors the boot-time
    # migration in _migrate_super_admin_and_owner_backfill so that
    # registering on the deployed app instantly grants the right role
    # (no server restart required).
    OPERATOR_EMAILS = ("rob@scanforgex.com",)

    def create_user(self, name: str, email: str, password: str, role: str = "viewer") -> dict[str, Any] | None:
        if role not in self.VALID_ROLES:
            role = "viewer"
        now = utc_now()
        pw_hash = self._hash_password(password)
        normalized_email = email.strip().lower()
        with self._lock, self._connect() as conn:
            try:
                # Hard-coded operator override — applied first so it wins
                # over the no-super-admin safety net below for clarity.
                if normalized_email in self.OPERATOR_EMAILS:
                    role = "super_admin"
                # Safety net: if there are no super-admins in the system,
                # the new user becomes super_admin regardless of the
                # requested role. Prevents the platform from getting stuck
                # with no operator able to manage it. NB: this is a
                # platform-operator bootstrap, not a per-tenant promotion.
                sa_row = conn.execute(
                    "SELECT COUNT(*) AS n FROM users WHERE role = 'super_admin'"
                ).fetchone()
                if sa_row and int(sa_row["n"] or 0) == 0:
                    role = "super_admin"
                conn.execute(
                    "INSERT INTO users (name, email, password_hash, role, created_at, updated_at) VALUES (?,?,?,?,?,?)",
                    (name.strip(), email.strip().lower(), pw_hash, role, now, now),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email.strip().lower(),)).fetchone()
                return self._safe_user(row) if row else None
            except sqlite3.IntegrityError:
                return None

    def authenticate_user(self, email: str, password: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email.strip().lower(),)).fetchone()
            if not row:
                return None
            if not self._verify_password(password, row["password_hash"]):
                return None
            # Suspended tenants cannot sign in; the password check above is
            # done first so the response time doesn't reveal account status.
            try:
                if int(row["is_active"] or 0) == 0:
                    return None
            except (KeyError, IndexError, TypeError):
                pass
            return self._safe_user(row)

    def create_session(self, user_id: int) -> str:
        token = secrets.token_urlsafe(48)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=self.SESSION_DURATION_HOURS)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (id, user_id, created_at, expires_at) VALUES (?,?,?,?)",
                (token, user_id, now.isoformat(), expires.isoformat()),
            )
            conn.execute(
                "DELETE FROM sessions WHERE expires_at < ?",
                (now.isoformat(),),
            )
            conn.commit()
        return token

    def validate_session(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT s.*, u.name, u.email, u.role FROM sessions s "
                "JOIN users u ON u.id = s.user_id WHERE s.id = ?",
                (token,),
            ).fetchone()
            if not row:
                return None
            expires = datetime.fromisoformat(row["expires_at"])
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires < datetime.now(timezone.utc):
                return None
            return {
                "user_id": row["user_id"],
                "name": row["name"],
                "email": row["email"],
                "role": row["role"],
            }

    def get_user_by_id(self, user_id: int | str | None) -> dict[str, Any] | None:
        if user_id in (None, ""):
            return None
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return self._safe_user(row) if row else None

    def delete_session(self, token: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE id = ?", (token,))
            conn.commit()

    def get_user(self, user_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._safe_user(row) if row else None

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email.strip().lower(),)).fetchone()
            return self._safe_user(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY name").fetchall()
            return [self._safe_user(r) for r in rows]

    def update_user(self, user_id: int, *, name: str | None = None, role: str | None = None, password: str | None = None) -> dict[str, Any] | None:
        sets: list[str] = []
        params: list[Any] = []
        if name is not None:
            sets.append("name = ?")
            params.append(name.strip())
        if role is not None and role in self.VALID_ROLES:
            sets.append("role = ?")
            params.append(role)
        if password is not None:
            sets.append("password_hash = ?")
            params.append(self._hash_password(password))
        if not sets:
            return self.get_user(user_id)
        sets.append("updated_at = ?")
        params.append(utc_now())
        params.append(user_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE id = ?", params)
            conn.commit()
            return self.get_user(user_id)

    def delete_sessions_for_user(self, user_id: int, except_token: str | None = None) -> int:
        """Invalidate all sessions for a user, optionally preserving one token.

        Used after a password change so other browsers/devices are signed
        out while the caller stays logged in.
        """
        with self._lock, self._connect() as conn:
            if except_token:
                cur = conn.execute(
                    "DELETE FROM sessions WHERE user_id = ? AND id != ?",
                    (user_id, except_token),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM sessions WHERE user_id = ?", (user_id,)
                )
            conn.commit()
            return int(cur.rowcount or 0)

    def delete_user(self, user_id: int) -> bool:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
            return cur.rowcount > 0

    # ── Password-reset tokens ────────────────────────────────────────
    # The plaintext token only ever lives in the email link. We store
    # SHA-256(token) so a leaked DB doesn't grant takeover. Tokens are
    # single-use (consumed_at) and short-lived (TTL ~30 min). On every
    # issue we also purge expired/used rows for the same user so a
    # spammed mailbox can't fill the table indefinitely.
    PASSWORD_RESET_TTL_SECONDS = 30 * 60

    @staticmethod
    def _hash_reset_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create_password_reset_token(
        self, user_id: int, *, request_ip: str = ""
    ) -> str:
        """Issue a fresh password-reset token for ``user_id``.

        Returns the plaintext token (caller emails it to the user);
        only the hash is persisted. Also invalidates any prior unused
        tokens for the same user so the most recent request always
        wins — clicking the old link returns ``token_invalid``.
        """
        token = secrets.token_urlsafe(32)
        token_hash = self._hash_reset_token(token)
        now = utc_now()
        expires_at = (
            datetime.fromisoformat(now)
            + timedelta(seconds=self.PASSWORD_RESET_TTL_SECONDS)
        ).isoformat()
        with self._lock, self._connect() as conn:
            # Invalidate prior unused tokens for this user.
            conn.execute(
                "UPDATE password_reset_tokens SET consumed_at = ? "
                "WHERE user_id = ? AND consumed_at IS NULL",
                (now, int(user_id)),
            )
            # Garbage-collect rows older than 7 days globally — keeps
            # the table bounded without needing a cron.
            cutoff = (
                datetime.fromisoformat(now) - timedelta(days=7)
            ).isoformat()
            conn.execute(
                "DELETE FROM password_reset_tokens WHERE created_at < ?",
                (cutoff,),
            )
            conn.execute(
                "INSERT INTO password_reset_tokens "
                "(user_id, token_hash, created_at, expires_at, request_ip) "
                "VALUES (?,?,?,?,?)",
                (int(user_id), token_hash, now, expires_at, request_ip or ""),
            )
            conn.commit()
        return token

    def consume_password_reset_token(self, token: str) -> dict[str, Any] | None:
        """Validate + burn a reset token in a single critical section.

        Returns the matching user dict (sans password_hash) on success,
        or ``None`` if the token is unknown, already consumed, or
        expired. The token is marked consumed atomically so two
        concurrent reset attempts can't both succeed.
        """
        if not token:
            return None
        token_hash = self._hash_reset_token(token)
        now = utc_now()
        with self._lock, self._connect() as conn:
            # Atomic burn: a single conditional UPDATE marks the token
            # consumed only if it's still valid (unused + unexpired).
            # rowcount == 1 means *this* call won the race; concurrent
            # consumers see rowcount == 0 and get None. This holds even
            # across processes because SQLite serializes writes.
            cur = conn.execute(
                "UPDATE password_reset_tokens SET consumed_at = ? "
                "WHERE token_hash = ? AND consumed_at IS NULL "
                "AND expires_at > ?",
                (now, token_hash, now),
            )
            if cur.rowcount != 1:
                conn.commit()
                return None
            row = conn.execute(
                "SELECT user_id FROM password_reset_tokens "
                "WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not row:
                conn.commit()
                return None
            user_row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (int(row["user_id"]),)
            ).fetchone()
            conn.commit()
            return self._safe_user(user_row) if user_row else None

    def set_user_password(self, user_id: int, new_password: str) -> bool:
        """Direct password set (used by the reset flow, no current-pw check).

        Distinct from ``update_user(password=...)`` so the reset path
        can't accidentally piggy-back on update_user's other side
        effects (role changes, etc). Returns True on success.
        """
        if not new_password:
            return False
        new_hash = self._hash_password(new_password)
        now = utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (new_hash, now, int(user_id)),
            )
            conn.commit()
            return cur.rowcount > 0

    # ── Platform-admin tenant operations ─────────────────────────────
    # super_admin uses these to onboard, suspend, reactivate and purge
    # whole tenants. Each tenant == one user row (with the assets they
    # own as their workspace). Suspend just flips is_active so login is
    # rejected; purge cascades through every table that anchors data on
    # the tenant's assets, then deletes the user.

    def set_user_active(self, user_id: int, active: bool) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?",
                (1 if active else 0, utc_now(), user_id),
            )
            if not active:
                # Force the suspended user out of any active session.
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            conn.commit()
            return cur.rowcount > 0

    def purge_tenant(self, user_id: int) -> dict[str, int]:
        """Cascade-delete every asset owned by the user plus the user.

        Mirrors delete_demo_workspace's cascade order so we don't leave
        orphaned scan/finding/event/share/schedule rows behind. Returns
        a count map for the audit log so the operator can see what was
        actually removed (assets/scans/findings/etc).
        """
        counts = {"assets": 0, "scans": 0, "findings": 0, "pages": 0,
                  "scan_artifacts": 0, "scan_events": 0,
                  "report_branding": 0, "alerts": 0, "report_shares": 0,
                  "scan_schedules": 0, "user": 0, "sessions": 0,
                  "audit_log": 0, "notification_channels": 0,
                  "client_members": 0, "clients": 0,
                  "finding_comments": 0, "finding_status_history": 0,
                  "trust_snapshots": 0, "client_invites": 0,
                  "client_sessions": 0}
        with self._lock, self._connect() as connection:
            asset_rows = connection.execute(
                "SELECT id FROM assets WHERE owner_user_id = ?", (user_id,),
            ).fetchall()
            asset_ids = [int(r["id"]) for r in asset_rows]
            if asset_ids:
                placeholders = ",".join("?" * len(asset_ids))
                scan_rows = connection.execute(
                    f"SELECT id FROM scans WHERE asset_id IN ({placeholders})",
                    asset_ids,
                ).fetchall()
                scan_ids = [int(r["id"]) for r in scan_rows]
                # Pull every finding tied to these assets/scans first so
                # we can clean dependent comment + status-history rows
                # before the parent findings disappear.
                finding_id_set: set[int] = set()
                if scan_ids:
                    sph = ",".join("?" * len(scan_ids))
                    for r in connection.execute(
                        f"SELECT id FROM findings WHERE scan_id IN ({sph})",
                        scan_ids,
                    ).fetchall():
                        finding_id_set.add(int(r["id"]))
                for r in connection.execute(
                    f"SELECT id FROM findings WHERE asset_id IN ({placeholders})",
                    asset_ids,
                ).fetchall():
                    finding_id_set.add(int(r["id"]))
                if finding_id_set:
                    fph = ",".join("?" * len(finding_id_set))
                    fids = list(finding_id_set)
                    for tbl in ("finding_comments", "finding_status_history"):
                        try:
                            cur = connection.execute(
                                f"DELETE FROM {tbl} WHERE finding_id IN ({fph})",
                                fids,
                            )
                            counts[tbl] = cur.rowcount or 0
                        except sqlite3.OperationalError:
                            pass
                if scan_ids:
                    sph = ",".join("?" * len(scan_ids))
                    for tbl in ("pages", "findings", "scan_artifacts",
                                "scan_events", "report_branding",
                                "alerts", "report_shares"):
                        try:
                            cur = connection.execute(
                                f"DELETE FROM {tbl} WHERE scan_id IN ({sph})",
                                scan_ids,
                            )
                            counts[tbl] = cur.rowcount or 0
                        except sqlite3.OperationalError:
                            pass
                    cur = connection.execute(
                        f"DELETE FROM scans WHERE id IN ({sph})", scan_ids,
                    )
                    counts["scans"] = cur.rowcount or 0
                for tbl, col in (("scan_schedules", "asset_id"),
                                 ("findings", "asset_id"),
                                 ("trust_snapshots", "asset_id")):
                    try:
                        cur = connection.execute(
                            f"DELETE FROM {tbl} WHERE {col} IN ({placeholders})",
                            asset_ids,
                        )
                        counts[tbl] = (counts.get(tbl) or 0) + (cur.rowcount or 0)
                    except sqlite3.OperationalError:
                        pass
                cur = connection.execute(
                    f"DELETE FROM assets WHERE id IN ({placeholders})", asset_ids,
                )
                counts["assets"] = cur.rowcount or 0
            # Tables anchored directly on the user. We collect client_member
            # ids before deleting the members so we can also wipe their
            # invites + portal sessions (otherwise client_invites and
            # client_sessions would point to dangling member ids).
            try:
                member_ids = [
                    int(r["id"]) for r in connection.execute(
                        "SELECT id FROM client_members WHERE user_id = ?",
                        (user_id,),
                    ).fetchall()
                ]
            except sqlite3.OperationalError:
                member_ids = []
            if member_ids:
                mph = ",".join("?" * len(member_ids))
                for tbl in ("client_invites", "client_sessions"):
                    try:
                        cur = connection.execute(
                            f"DELETE FROM {tbl} WHERE member_id IN ({mph})",
                            member_ids,
                        )
                        counts[tbl] = cur.rowcount or 0
                    except sqlite3.OperationalError:
                        pass
            for tbl in ("notification_channels", "client_members"):
                try:
                    cur = connection.execute(
                        f"DELETE FROM {tbl} WHERE user_id = ?", (user_id,),
                    )
                    counts[tbl] = cur.rowcount or 0
                except sqlite3.OperationalError:
                    pass
            # Owned client portals: also catch their sessions before we
            # drop the parent rows (client_sessions joins on client_id too).
            try:
                client_ids = [
                    int(r["id"]) for r in connection.execute(
                        "SELECT id FROM clients WHERE owner_user_id = ?",
                        (user_id,),
                    ).fetchall()
                ]
            except sqlite3.OperationalError:
                client_ids = []
            if client_ids:
                cph = ",".join("?" * len(client_ids))
                try:
                    cur = connection.execute(
                        f"DELETE FROM client_sessions WHERE client_id IN ({cph})",
                        client_ids,
                    )
                    counts["client_sessions"] = (counts.get("client_sessions") or 0) + (cur.rowcount or 0)
                except sqlite3.OperationalError:
                    pass
            try:
                cur = connection.execute(
                    "DELETE FROM clients WHERE owner_user_id = ?", (user_id,),
                )
                counts["clients"] = cur.rowcount or 0
            except sqlite3.OperationalError:
                pass
            cur = connection.execute(
                "DELETE FROM sessions WHERE user_id = ?", (user_id,),
            )
            counts["sessions"] = cur.rowcount or 0
            try:
                cur = connection.execute(
                    "UPDATE audit_log SET actor_user_id = NULL WHERE actor_user_id = ?",
                    (user_id,),
                )
                counts["audit_log"] = cur.rowcount or 0
            except sqlite3.OperationalError:
                pass
            cur = connection.execute(
                "DELETE FROM users WHERE id = ?", (user_id,),
            )
            counts["user"] = cur.rowcount or 0
            connection.commit()
        return counts

    def list_tenants_with_stats(self) -> list[dict[str, Any]]:
        """Return one row per non-super_admin user with usage counts.

        super_admin accounts are excluded because they're platform
        operators (us), not tenant customers.
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT u.id, u.name, u.email, u.role, "
                "COALESCE(u.is_active, 1) AS is_active, "
                "u.created_at, u.updated_at, "
                "(SELECT COUNT(*) FROM assets a WHERE a.owner_user_id = u.id) AS asset_count, "
                "(SELECT COUNT(*) FROM scans s JOIN assets a ON s.asset_id = a.id "
                "  WHERE a.owner_user_id = u.id) AS scan_count, "
                "(SELECT MAX(s.created_at) FROM sessions s WHERE s.user_id = u.id) AS last_session_at "
                "FROM users u WHERE u.role != 'super_admin' "
                "ORDER BY u.created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    # ---- Per-tenant scan-bypass secret -------------------------------
    # The secret is sent as the "X-SiteWatch-Auth" header on every
    # outbound scanner request initiated on behalf of this user. The
    # tenant pastes the same secret into a single Cloudflare / WAF
    # rule on their side that says "skip security checks for requests
    # carrying this header". Stored per-user (per-tenant) — one secret
    # covers every asset that user owns. Lazily generated on first
    # read so existing accounts get a value without a data backfill.

    @staticmethod
    def _new_bypass_secret() -> str:
        # 32 bytes ~= 43 url-safe chars: comfortably brute-force-resistant
        # while still short enough to paste into a CDN/WAF rule UI.
        return secrets.token_urlsafe(32)

    def get_or_create_scan_bypass_secret(self, user_id: int) -> str | None:
        """Return the user's secret, generating one if not yet set.

        Returns None if the user does not exist.
        """
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT scan_bypass_secret FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if not row:
                return None
            existing = row["scan_bypass_secret"]
            if existing:
                return str(existing)
            new_secret = self._new_bypass_secret()
            conn.execute(
                "UPDATE users SET scan_bypass_secret = ?, updated_at = ? WHERE id = ?",
                (new_secret, utc_now(), int(user_id)),
            )
            conn.commit()
            return new_secret

    def regenerate_scan_bypass_secret(self, user_id: int) -> str | None:
        """Rotate the user's secret. Returns the new value, or None if
        the user does not exist."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if not row:
                return None
            new_secret = self._new_bypass_secret()
            conn.execute(
                "UPDATE users SET scan_bypass_secret = ?, updated_at = ? WHERE id = ?",
                (new_secret, utc_now(), int(user_id)),
            )
            conn.commit()
            return new_secret

    # ── Assessment Access tests (Phase 5) ────────────────────────────
    # Records the result of a single safe probe ("Test Authorized
    # Access") issued against a verified asset with the operator's
    # X-SiteWatch-Auth header attached. Status values are deliberately
    # constrained to the structured set surfaced in the UI:
    #   passed / likely_blocked_by_waf / likely_rate_limited /
    #   challenge_detected / access_not_configured / timed_out /
    #   unknown_response.
    _ASSESSMENT_ACCESS_STATUSES = {
        "passed", "likely_blocked_by_waf", "likely_rate_limited",
        "challenge_detected", "access_not_configured",
        "timed_out", "unknown_response",
    }

    def record_assessment_access_test(
        self, *, asset_id: int, status: str, message: str = "",
        provider_hint: str = "", http_status: int | None = None,
        requested_by: int | None = None,
    ) -> dict[str, Any]:
        """Persist one probe outcome. Caller is expected to have already
        verified that the asset is owner-accessible to the requester."""
        if status not in self._ASSESSMENT_ACCESS_STATUSES:
            status = "unknown_response"
        now = utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """INSERT INTO assessment_access_tests
                       (asset_id, status, message, provider_hint,
                        http_status, requested_by, checked_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (int(asset_id), status, message[:500], provider_hint[:80],
                 (int(http_status) if http_status is not None else None),
                 (int(requested_by) if requested_by else None), now),
            )
            conn.commit()
            return {
                "id": int(cur.lastrowid), "asset_id": int(asset_id),
                "status": status, "message": message[:500],
                "provider_hint": provider_hint[:80],
                "http_status": http_status,
                "requested_by": requested_by, "checked_at": now,
            }

    def get_latest_assessment_access_test(self, asset_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """SELECT * FROM assessment_access_tests
                   WHERE asset_id = ?
                   ORDER BY checked_at DESC, id DESC LIMIT 1""",
                (int(asset_id),),
            ).fetchone()
            return dict(row) if row else None

    def severity_counts_for_scans(self, scan_ids: list[int]) -> dict[int, dict[str, int]]:
        """Phase 7 — batch helper for the Platform Monitoring page.
        Returns {scan_id: {critical, high, medium, low, info}} in one query.
        Severities not present default to 0 in the caller."""
        if not scan_ids:
            return {}
        try:
            ids = [int(s) for s in scan_ids if s is not None]
        except (TypeError, ValueError):
            return {}
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        with self._connect() as conn:
            rows = conn.execute(
                f"""SELECT scan_id, severity, COUNT(*) AS n
                    FROM findings
                    WHERE scan_id IN ({placeholders})
                    GROUP BY scan_id, severity""",
                ids,
            ).fetchall()
        out: dict[int, dict[str, int]] = {}
        for r in rows:
            sid = int(r["scan_id"])
            out.setdefault(sid, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
            sev = str(r["severity"] or "").lower()
            if sev in out[sid]:
                out[sid][sev] = int(r["n"])
        return out

    def latest_assessment_access_for_assets(self, asset_ids: list[int]) -> dict[int, dict[str, Any]]:
        """Phase 7 — batch variant of get_latest_assessment_access_test for the
        super_admin Platform Monitoring page. One query for N assets so we don't
        N+1 across the entire fleet. Returns {asset_id: latest_test_row}.
        Missing asset_ids simply absent from the dict."""
        if not asset_ids:
            return {}
        try:
            ids = [int(a) for a in asset_ids if a is not None]
        except (TypeError, ValueError):
            return {}
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        with self._connect() as conn:
            rows = conn.execute(
                f"""SELECT t.*
                    FROM assessment_access_tests t
                    JOIN (
                        SELECT asset_id, MAX(id) AS max_id
                        FROM assessment_access_tests
                        WHERE asset_id IN ({placeholders})
                        GROUP BY asset_id
                    ) latest ON latest.max_id = t.id""",
                ids,
            ).fetchall()
        return {int(r["asset_id"]): dict(r) for r in rows}

    def list_assessment_access_tests(self, asset_id: int, limit: int = 25) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 25), 100))
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT * FROM assessment_access_tests
                   WHERE asset_id = ?
                   ORDER BY checked_at DESC, id DESC LIMIT ?""",
                (int(asset_id), limit),
            ).fetchall()
            return [dict(r) for r in rows]

    # Provider hint detection: walk recent scan pages for this asset and
    # look for the same WAF/CDN signatures the scan-pre-flight uses.
    # Pure best-effort — labels are *likely_* not authoritative, and the
    # caller must surface them as such.
    _PROVIDER_HEADER_HINTS = (
        ("cloudflare", ("server:cloudflare", "cf-ray:")),
        ("cloudfront", ("server:cloudfront", "x-amz-cf-id:", "via:cloudfront")),
        ("akamai",     ("server:akamaighost", "akamai-", "x-akamai-")),
        ("fastly",     ("server:fastly", "x-served-by:cache-", "x-fastly-")),
        ("sucuri",     ("server:sucuri", "x-sucuri-")),
        ("imperva",    ("x-iinfo:", "x-cdn:incapsula", "incap_ses")),
        ("azure_fd",   ("x-azure-ref:", "server:microsoft-azure")),
        ("aws_waf",    ("x-amzn-requestid:",)),
    )

    def detect_protection_signals(self, asset_id: int) -> dict[str, Any]:
        """Heuristic — examine the most recent scan pages for this asset
        and surface a single best-guess provider plus whether the asset
        looks rate-limited / challenged. Returns a small dict the UI
        can render directly."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    """SELECT p.status_code, p.headers_json
                       FROM pages p
                       JOIN scans s ON s.id = p.scan_id
                       WHERE s.asset_id = ?
                       ORDER BY p.id DESC LIMIT 25""",
                    (int(asset_id),),
                ).fetchall()
        except Exception:
            return {"protected": False, "provider": "", "evidence": []}
        provider = ""
        evidence: list[str] = []
        rate_limited = False
        challenge = False
        for row in rows:
            status = int(row["status_code"] or 0)
            try:
                hdrs = json.loads(row["headers_json"] or "{}") or {}
            except Exception:
                hdrs = {}
            flat = " ".join(
                f"{str(k).lower()}:{str(v).lower()}" for k, v in hdrs.items()
            )
            for name, sigs in self._PROVIDER_HEADER_HINTS:
                if any(sig in flat for sig in sigs):
                    if not provider:
                        provider = name
                    if name not in evidence:
                        evidence.append(name)
            if status == 429:
                rate_limited = True
            if status in (401, 403, 503) and (
                "cf-mitigated" in flat or "cf-chl-" in flat
                or "challenge" in flat or "captcha" in flat
            ):
                challenge = True
        return {
            "protected": bool(provider or rate_limited or challenge),
            "provider": provider,
            "evidence": evidence,
            "rate_limited": rate_limited,
            "challenge": challenge,
        }

    def get_scan_bypass_secret(self, user_id: int | None) -> str | None:
        """Read-only accessor used by the scanner. Returns None if the
        user does not exist or has not yet generated a secret."""
        if not user_id:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT scan_bypass_secret FROM users WHERE id = ?",
                (int(user_id),),
            ).fetchone()
            if not row:
                return None
            value = row["scan_bypass_secret"]
            return str(value) if value else None

    def seed_admin_user(self) -> dict[str, Any] | None:
        existing = self.get_user_by_email("admin@sitewatch.local")
        if existing:
            return existing
        # Platform-operator bootstrap account: super_admin sees across
        # tenants; per-tenant admins are owner-scoped (see _tenant_clause).
        return self.create_user("Admin", "admin@sitewatch.local", "admin",
                                role="super_admin")

    def seed_workspace_user(
        self,
        name: str,
        email: str,
        password: str,
        *,
        role: str = "admin",
    ) -> dict[str, Any] | None:
        """Ensure a named user exists with at least the given role.

        - If the user doesn't exist yet → create them with the supplied password.
        - If the user already exists but has a lower-privilege role → promote them.
        - Never overwrites an existing password (so the user can change it later).
        Returns the user dict (password_hash stripped).
        """
        _ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}
        existing = self.get_user_by_email(email)
        if existing:
            # Promote role if too low.
            current_rank = _ROLE_RANK.get(existing.get("role", "viewer"), 0)
            desired_rank = _ROLE_RANK.get(role, 2)
            if current_rank < desired_rank:
                with self._lock, self._connect() as conn:
                    conn.execute(
                        "UPDATE users SET role = ?, updated_at = ? WHERE lower(email) = lower(?)",
                        (role, utc_now(), email),
                    )
                    conn.commit()
            # Self-heal: if the stored hash isn't in this DB's
            # `<salt_hex>:<hash_hex>` format, the verifier can never validate
            # it (e.g. it was written by an older incompatible scheme such as
            # werkzeug's `pbkdf2:sha256:...`). In that case, repair it by
            # writing a fresh hash from the supplied seed password so the
            # account becomes usable again. We never touch a hash that is
            # already in the correct format. Read+write are done under a
            # single lock for atomicity.
            new_hash = self._hash_password(password)
            with self._lock, self._connect() as conn:
                row = conn.execute(
                    "SELECT password_hash FROM users WHERE lower(email) = lower(?)",
                    (email,),
                ).fetchone()
                stored = (row["password_hash"] if row else "") or ""
                parts = stored.split(":")
                looks_valid = (
                    len(parts) == 2
                    and len(parts[0]) == 32
                    and all(c in "0123456789abcdef" for c in parts[0].lower())
                    and len(parts[1]) == 64
                    and all(c in "0123456789abcdef" for c in parts[1].lower())
                )
                if not looks_valid:
                    conn.execute(
                        "UPDATE users SET password_hash = ?, updated_at = ? WHERE lower(email) = lower(?)",
                        (new_hash, utc_now(), email),
                    )
                    conn.commit()
            return self.get_user_by_email(email)
        return self.create_user(name, email, password, role=role)

    @staticmethod
    def _safe_user(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d.pop("password_hash", None)
        # The scan-bypass secret is only returned via its dedicated
        # endpoint, never through generic user listings — it grants
        # WAF-skip privileges if leaked.
        d.pop("scan_bypass_secret", None)
        # Coerce onboarding flags to friendlier types for the API.
        if "onboarding_complete" in d:
            d["onboarding_complete"] = bool(d.get("onboarding_complete") or 0)
        if "onboarding_step" in d:
            try:
                d["onboarding_step"] = int(d.get("onboarding_step") or 0)
            except (TypeError, ValueError):
                d["onboarding_step"] = 0
        return d

    def set_user_onboarding_step(self, user_id: int, step: int) -> dict[str, Any] | None:
        """Set the user's onboarding step. Monotonically increasing only — a
        request to advance to a lower step is silently ignored."""
        try:
            step = max(0, min(6, int(step)))
        except (TypeError, ValueError):
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT onboarding_step, onboarding_complete FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if not row:
                return None
            current = int(row["onboarding_step"] or 0)
            if step > current:
                conn.execute(
                    "UPDATE users SET onboarding_step = ?, updated_at = ? WHERE id = ?",
                    (step, utc_now(), user_id),
                )
                conn.commit()
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._safe_user(updated) if updated else None

    def complete_user_onboarding(self, user_id: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE users SET onboarding_complete = 1, onboarding_step = 6, updated_at = ? WHERE id = ?",
                (utc_now(), user_id),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._safe_user(row) if row else None

    def log_audit(
        self,
        action_type: str,
        entity_type: str,
        entity_id: str = "",
        *,
        actor_user_id: int | None = None,
        actor_name: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> int:
        now = utc_now()
        meta = json.dumps(metadata or {})
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO audit_log (actor_user_id, actor_name, action_type, entity_type, entity_id, metadata_json, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (actor_user_id, actor_name, action_type, entity_type, str(entity_id), meta, now),
            )
            conn.commit()
            return cur.lastrowid  # type: ignore[return-value]

    def list_audit_log(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        action_type: str = "",
        entity_type: str = "",
        actor_user_id: int | None = None,
    ) -> dict[str, Any]:
        where: list[str] = []
        params: list[Any] = []
        if action_type:
            where.append("action_type = ?")
            params.append(action_type)
        if entity_type:
            where.append("entity_type = ?")
            params.append(entity_type)
        if actor_user_id is not None:
            where.append("actor_user_id = ?")
            params.append(actor_user_id)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        with self._connect() as conn:
            total_row = conn.execute(f"SELECT COUNT(*) as c FROM audit_log {clause}", params).fetchone()
            total = total_row["c"] if total_row else 0
            rows = conn.execute(
                f"SELECT * FROM audit_log {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            items = [self._row_with_json(r, "metadata_json", output_field="metadata") for r in rows]
            return {"total": total, "items": items}

    def team_dashboard(self, user_id: int | None = None) -> dict[str, Any]:
        with self._connect() as conn:
            my_count = 0
            if user_id:
                row = conn.execute(
                    "SELECT COUNT(*) as c FROM findings WHERE assignee_user_id = ? AND remediation_status IN ('open','in_progress')",
                    (user_id,),
                ).fetchone()
                my_count = row["c"] if row else 0

            unassigned_row = conn.execute(
                "SELECT COUNT(*) as c FROM findings WHERE (assignee_user_id IS NULL AND assignee = '') AND remediation_status IN ('open','in_progress')"
            ).fetchone()
            unassigned = unassigned_row["c"] if unassigned_row else 0

            backlog_row = conn.execute(
                "SELECT COUNT(*) as c FROM findings WHERE remediation_status IN ('open','in_progress')"
            ).fetchone()
            backlog = backlog_row["c"] if backlog_row else 0

            verify_row = conn.execute(
                "SELECT COUNT(*) as c FROM findings WHERE remediation_status = 'fixed'"
            ).fetchone()
            needs_verification = verify_row["c"] if verify_row else 0

            return {
                "my_findings": my_count,
                "unassigned": unassigned,
                "team_backlog": backlog,
                "needs_verification": needs_verification,
            }

    # -------------------- Report Shares --------------------

    @staticmethod
    def compute_risk_rating(severity_counts: dict[str, int]) -> str:
        sc = severity_counts or {}
        crit = int(sc.get("critical", 0) or 0)
        high = int(sc.get("high", 0) or 0)
        medium = int(sc.get("medium", 0) or 0)
        if crit > 0 or high >= 3:
            return "HIGH"
        if high > 0 or medium >= 3:
            return "MEDIUM"
        return "LOW"

    _VALID_SHARE_SCOPES = ("scan", "asset", "client", "trust_asset")

    def create_report_share(
        self,
        scan_id: int,
        *,
        expires_at: str | None = None,
        password: str = "",
        created_by_user_id: int | None = None,
        created_by_name: str = "",
    ) -> dict[str, Any] | None:
        """Backwards-compatible entrypoint — creates a scan-scoped share."""
        return self.create_share(
            scope_type="scan", scope_id=int(scan_id),
            expires_at=expires_at, password=password,
            created_by_user_id=created_by_user_id,
            created_by_name=created_by_name,
        )

    def create_share(
        self,
        *,
        scope_type: str,
        scope_id: int,
        expires_at: str | None = None,
        password: str = "",
        label: str = "",
        created_by_user_id: int | None = None,
        created_by_name: str = "",
    ) -> dict[str, Any] | None:
        """Create a share link for a scan, asset, or client.

        Returns None if the scope target does not exist. Tokens are generated
        with `secrets.token_urlsafe(32)` (~256 bits of entropy)."""
        if scope_type not in self._VALID_SHARE_SCOPES:
            return None
        scope_id = int(scope_id)
        with self._lock, self._connect() as conn:
            target_table = {
                "scan": "scans", "asset": "assets", "client": "clients",
                "trust_asset": "assets",
            }[scope_type]
            target = conn.execute(
                f"SELECT id FROM {target_table} WHERE id = ?", (scope_id,),
            ).fetchone()
            if not target:
                return None
            token = secrets.token_urlsafe(32)
            pw_hash = self._hash_password(password) if password else ""
            now = utc_now()
            # scan_id is preserved for legacy queries: only meaningful for scan-scoped rows.
            legacy_scan_id = scope_id if scope_type == "scan" else 0
            conn.execute(
                "INSERT INTO report_shares (scan_id, scope_type, scope_id, label, token, "
                "expires_at, password_hash, created_by_user_id, created_by_name, "
                "created_at, revoked, access_count) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,0,0)",
                (legacy_scan_id, scope_type, scope_id, str(label or "")[:200],
                 token, expires_at, pw_hash, created_by_user_id, created_by_name, now),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM report_shares WHERE token = ?", (token,)).fetchone()
            return self._safe_share(row) if row else None

    def list_report_shares(self, scan_id: int) -> list[dict[str, Any]]:
        return self.list_shares(scope_type="scan", scope_id=int(scan_id))

    def list_shares(
        self, *, scope_type: str | None = None, scope_id: int | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM report_shares"
        params: list[Any] = []
        clauses: list[str] = []
        if scope_type:
            clauses.append("scope_type = ?")
            params.append(scope_type)
        if scope_id is not None:
            clauses.append("scope_id = ?")
            params.append(int(scope_id))
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._safe_share(r) for r in rows]

    def list_share_access(self, share_id: int, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, accessed_at, ip, user_agent, outcome FROM share_access_log "
                "WHERE share_id = ? ORDER BY id DESC LIMIT ?",
                (int(share_id), int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def log_share_access(
        self, share_id: int, *, ip: str = "", user_agent: str = "", outcome: str = "view",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO share_access_log (share_id, accessed_at, ip, user_agent, outcome) "
                "VALUES (?,?,?,?,?)",
                (int(share_id), utc_now(), str(ip or "")[:64],
                 str(user_agent or "")[:256], str(outcome or "view")[:32]),
            )
            conn.commit()

    def get_report_share_by_token(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM report_shares WHERE token = ?", (token,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["password_required"] = bool(d.get("password_hash"))
            d["revoked"] = bool(d.get("revoked"))
            return d

    def revoke_report_share(self, share_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("UPDATE report_shares SET revoked = 1 WHERE id = ?", (share_id,))
            conn.commit()
            return cur.rowcount > 0

    def verify_share_password(self, token: str, password: str) -> bool:
        share = self.get_report_share_by_token(token)
        if not share or not share.get("password_hash"):
            return False
        return self._verify_password(password or "", share["password_hash"])

    def record_share_access(self, share_id: int, ip: str = "") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE report_shares SET access_count = access_count + 1, "
                "last_accessed_at = ?, last_accessed_ip = ? WHERE id = ?",
                (utc_now(), str(ip or "")[:64], share_id),
            )
            conn.commit()

    @staticmethod
    def _safe_share(row: Any) -> dict[str, Any]:
        d = dict(row)
        d.pop("password_hash", None)
        d["password_required"] = bool(row["password_hash"]) if "password_hash" in row.keys() else False
        d["revoked"] = bool(d.get("revoked"))
        return d

    def share_status(self, share: dict[str, Any]) -> str:
        if share.get("revoked"):
            return "revoked"
        exp = share.get("expires_at")
        if exp:
            try:
                dt = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
                if dt <= datetime.now(timezone.utc):
                    return "expired"
            except Exception:
                return "expired"
        return "active"

    # =====================================================================
    # Multi-tenant: clients & client_members & client_invites
    # =====================================================================

    def create_client(self, name: str, owner_user_id: int | None = None) -> dict[str, Any]:
        with self._lock, self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO clients (name, owner_user_id, created_at) VALUES (?, ?, ?)",
                (name.strip(), owner_user_id, utc_now()),
            )
            connection.commit()
            cid = int(cursor.lastrowid)
            row = connection.execute("SELECT * FROM clients WHERE id = ?", (cid,)).fetchone()
            return dict(row) if row else {}

    def list_clients(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT c.*,
                       (SELECT COUNT(*) FROM assets a WHERE a.client_id = c.id) AS asset_count,
                       (SELECT COUNT(*) FROM client_members m WHERE m.client_id = c.id AND m.revoked = 0) AS member_count,
                       (SELECT COUNT(*) FROM scans s WHERE s.client_id = c.id) AS scan_count
                FROM clients c
                ORDER BY c.created_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_client(self, client_id: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT * FROM clients WHERE id = ?", (int(client_id),)).fetchone()
            return dict(row) if row else None

    def delete_client(self, client_id: int) -> bool:
        with self._lock, self._connect() as connection:
            cur = connection.execute("DELETE FROM clients WHERE id = ?", (int(client_id),))
            connection.execute("UPDATE assets SET client_id = NULL WHERE client_id = ?", (int(client_id),))
            connection.execute("UPDATE scans SET client_id = NULL WHERE client_id = ?", (int(client_id),))
            connection.execute("UPDATE client_members SET revoked = 1 WHERE client_id = ?", (int(client_id),))
            connection.commit()
            return cur.rowcount > 0

    def assign_asset_to_client(self, asset_id: int, client_id: int | None) -> bool:
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                "UPDATE assets SET client_id = ? WHERE id = ?",
                (int(client_id) if client_id else None, int(asset_id)),
            )
            connection.commit()
            return cur.rowcount > 0

    def list_client_members(self, client_id: int) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM client_members WHERE client_id = ? ORDER BY invited_at DESC",
                (int(client_id),),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["revoked"] = bool(d.get("revoked"))
                out.append(d)
            return out

    def get_client_member(self, member_id: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM client_members WHERE id = ?", (int(member_id),),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["revoked"] = bool(d.get("revoked"))
            return d

    def get_client_member_by_email(self, email: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM client_members WHERE lower(email) = lower(?) AND revoked = 0 LIMIT 1",
                (email.strip(),),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["revoked"] = bool(d.get("revoked"))
            return d

    def invite_client_member(
        self, client_id: int, email: str, *, ttl_hours: int = 168, role: str = "client_viewer",
    ) -> tuple[dict[str, Any], str]:
        from datetime import timedelta as _td, timezone as _tz, datetime as _dt
        email_norm = email.strip().lower()
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM client_members WHERE client_id = ? AND lower(email) = ? LIMIT 1",
                (int(client_id), email_norm),
            ).fetchone()
            if row:
                member_id = int(row["id"])
                connection.execute(
                    "UPDATE client_members SET revoked = 0, role = ?, invited_at = COALESCE(invited_at, ?) WHERE id = ?",
                    (role, utc_now(), member_id),
                )
            else:
                cur = connection.execute(
                    "INSERT INTO client_members (client_id, email, role, invited_at) VALUES (?, ?, ?, ?)",
                    (int(client_id), email_norm, role, utc_now()),
                )
                member_id = int(cur.lastrowid)

            token = secrets.token_urlsafe(32)
            expires_at = (_dt.now(_tz.utc) + _td(hours=ttl_hours)).isoformat()
            connection.execute(
                "INSERT INTO client_invites (member_id, token, expires_at, created_at, purpose) VALUES (?, ?, ?, ?, ?)",
                (member_id, token, expires_at, utc_now(), "invite"),
            )
            connection.commit()
            member_row = connection.execute(
                "SELECT * FROM client_members WHERE id = ?", (member_id,),
            ).fetchone()
            member = dict(member_row) if member_row else {}
            member["revoked"] = bool(member.get("revoked"))
            return member, token

    def issue_client_login_token(self, member_id: int, ttl_minutes: int = 30) -> str:
        from datetime import timedelta as _td, timezone as _tz, datetime as _dt
        token = secrets.token_urlsafe(32)
        expires_at = (_dt.now(_tz.utc) + _td(minutes=ttl_minutes)).isoformat()
        with self._lock, self._connect() as connection:
            connection.execute(
                "INSERT INTO client_invites (member_id, token, expires_at, created_at, purpose) VALUES (?, ?, ?, ?, ?)",
                (int(member_id), token, expires_at, utc_now(), "login"),
            )
            connection.commit()
        return token

    def consume_client_invite_token(self, token: str) -> dict[str, Any] | None:
        from datetime import datetime as _dt, timezone as _tz
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM client_invites WHERE token = ? LIMIT 1", (token,),
            ).fetchone()
            if not row:
                return None
            inv = dict(row)
            if inv.get("consumed_at"):
                return None
            try:
                exp = _dt.fromisoformat(str(inv["expires_at"]).replace("Z", "+00:00"))
                if exp <= _dt.now(_tz.utc):
                    return None
            except Exception:
                return None
            mrow = connection.execute(
                "SELECT * FROM client_members WHERE id = ? AND revoked = 0",
                (int(inv["member_id"]),),
            ).fetchone()
            if not mrow:
                return None
            connection.execute(
                "UPDATE client_invites SET consumed_at = ? WHERE id = ?",
                (utc_now(), int(inv["id"])),
            )
            connection.execute(
                "UPDATE client_members SET accepted_at = COALESCE(accepted_at, ?), last_login_at = ? WHERE id = ?",
                (utc_now(), utc_now(), int(mrow["id"])),
            )
            connection.commit()
            member = dict(mrow)
            member["revoked"] = False
            return member

    def revoke_client_member(self, member_id: int) -> bool:
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                "UPDATE client_members SET revoked = 1 WHERE id = ?", (int(member_id),),
            )
            # also delete any active sessions for this member
            connection.execute(
                "DELETE FROM client_sessions WHERE member_id = ?", (int(member_id),),
            )
            connection.commit()
            return cur.rowcount > 0

    # ---- Client sessions ----

    def create_client_session(self, member_id: int, client_id: int, ttl_hours: int = 72) -> str:
        from datetime import timedelta as _td, timezone as _tz, datetime as _dt
        sid = secrets.token_urlsafe(32)
        expires_at = (_dt.now(_tz.utc) + _td(hours=ttl_hours)).isoformat()
        with self._lock, self._connect() as connection:
            connection.execute(
                "INSERT INTO client_sessions (id, member_id, client_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (sid, int(member_id), int(client_id), utc_now(), expires_at),
            )
            connection.commit()
        return sid

    def get_client_session(self, session_id: str) -> dict[str, Any] | None:
        from datetime import datetime as _dt, timezone as _tz
        with self._lock, self._connect() as connection:
            row = connection.execute(
                """
                SELECT s.id AS session_id, s.member_id, s.client_id, s.expires_at,
                       m.email, m.role, m.revoked AS member_revoked,
                       c.name AS client_name
                FROM client_sessions s
                JOIN client_members m ON m.id = s.member_id
                JOIN clients c ON c.id = s.client_id
                WHERE s.id = ?
                """,
                (session_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            if int(d.get("member_revoked") or 0):
                return None
            try:
                exp = _dt.fromisoformat(str(d["expires_at"]).replace("Z", "+00:00"))
                if exp <= _dt.now(_tz.utc):
                    return None
            except Exception:
                return None
            return d

    def delete_client_session(self, session_id: str) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("DELETE FROM client_sessions WHERE id = ?", (session_id,))
            connection.commit()

    # ---- Tenant-filtered reads ----

    def list_assets_for_client(self, client_id: int) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM assets WHERE client_id = ? ORDER BY created_at DESC",
                (int(client_id),),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_scans_for_client(self, client_id: int, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT s.* FROM scans s
                WHERE s.client_id = ? AND s.status = 'completed'
                ORDER BY COALESCE(s.completed_at, s.requested_at) DESC
                LIMIT ?
                """,
                (int(client_id), int(limit)),
            ).fetchall()
            return [self._normalize_scan_row(dict(r)) for r in rows]

    def scan_belongs_to_client(self, scan_id: int, client_id: int) -> bool:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT client_id FROM scans WHERE id = ?", (int(scan_id),),
            ).fetchone()
            if not row:
                return False
            cid = row["client_id"]
            return cid is not None and int(cid) == int(client_id)

    # ============================================================
    # Generic background job queue (SQLite-backed)
    # ============================================================
    # Statuses: queued | running | completed | failed | cancelled
    #
    # Claim semantics: workers BEGIN IMMEDIATE, SELECT one queued
    # row whose run_after <= now ordered by (priority DESC, created_at ASC),
    # UPDATE status='running', locked_by=worker_id, locked_at=now,
    # COMMIT. SQLite serializes writers so no two workers can claim the
    # same row.

    def enqueue_job(
        self,
        job_type: str,
        payload: dict[str, Any] | None = None,
        *,
        priority: int = 0,
        max_attempts: int = 3,
        dedupe_key: str | None = None,
        run_after: str | None = None,
        related_entity_type: str | None = None,
        related_entity_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Insert a new job. If dedupe_key matches an existing
        queued/running job, returns that job (no duplicate)."""
        now = utc_now()
        run_after_val = run_after or now
        with self._lock, self._connect() as connection:
            if dedupe_key:
                existing = connection.execute(
                    "SELECT * FROM jobs WHERE dedupe_key = ? AND status IN ('queued','running') LIMIT 1",
                    (dedupe_key,),
                ).fetchone()
                if existing:
                    return self._normalize_job_row(dict(existing))
            cur = connection.execute(
                """
                INSERT INTO jobs (
                    type, status, payload_json, priority, dedupe_key,
                    attempt_count, max_attempts, run_after,
                    related_entity_type, related_entity_id, created_at
                ) VALUES (?, 'queued', ?, ?, ?, 0, ?, ?, ?, ?, ?)
                """,
                (
                    str(job_type),
                    json.dumps(payload or {}),
                    int(priority),
                    dedupe_key,
                    int(max_attempts),
                    run_after_val,
                    related_entity_type,
                    related_entity_id,
                    now,
                ),
            )
            connection.commit()
            row = connection.execute(
                "SELECT * FROM jobs WHERE id = ?", (cur.lastrowid,),
            ).fetchone()
            return self._normalize_job_row(dict(row)) if row else None

    def claim_next_job(self, worker_id: str, job_types: list[str] | None = None) -> dict[str, Any] | None:
        """Atomically claim the next due job. Returns None if nothing to do."""
        now = utc_now()
        type_filter = ""
        params: list[Any] = [now]
        if job_types:
            placeholders = ",".join("?" for _ in job_types)
            type_filter = f" AND type IN ({placeholders})"
            params.extend(job_types)
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    f"""
                    SELECT * FROM jobs
                    WHERE status = 'queued' AND run_after <= ?{type_filter}
                    ORDER BY priority DESC, created_at ASC
                    LIMIT 1
                    """,
                    params,
                ).fetchone()
                if not row:
                    connection.execute("COMMIT")
                    return None
                job_id = int(row["id"])
                connection.execute(
                    """
                    UPDATE jobs SET status = 'running', locked_by = ?, locked_at = ?,
                                    started_at = COALESCE(started_at, ?),
                                    attempt_count = attempt_count + 1
                    WHERE id = ? AND status = 'queued'
                    """,
                    (worker_id, now, now, job_id),
                )
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise
            updated = connection.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            return self._normalize_job_row(dict(updated)) if updated else None

    def complete_job(self, job_id: int, *, worker_id: str | None = None) -> bool:
        """Mark job completed. If `worker_id` is provided, the update is
        guarded by `locked_by = worker_id AND status = 'running'` so a stale
        worker (whose lock was reaped) cannot overwrite a job that another
        worker has since claimed. Returns True on actual update."""
        with self._lock, self._connect() as connection:
            if worker_id is not None:
                cur = connection.execute(
                    """
                    UPDATE jobs SET status = 'completed', completed_at = ?,
                                    last_error = NULL, locked_by = NULL, locked_at = NULL
                    WHERE id = ? AND status = 'running' AND locked_by = ?
                    """,
                    (utc_now(), int(job_id), worker_id),
                )
            else:
                cur = connection.execute(
                    """
                    UPDATE jobs SET status = 'completed', completed_at = ?,
                                    last_error = NULL, locked_by = NULL, locked_at = NULL
                    WHERE id = ?
                    """,
                    (utc_now(), int(job_id)),
                )
            connection.commit()
            return cur.rowcount > 0

    def fail_job(
        self,
        job_id: int,
        error: str,
        *,
        retry_at: str | None = None,
        worker_id: str | None = None,
    ) -> dict[str, Any] | None:
        """If retry_at provided AND attempt_count < max_attempts, requeue with backoff.
        Otherwise mark failed permanently. When `worker_id` is provided the
        update is guarded by ownership so a stale worker cannot overwrite a
        re-claimed job. Returns the row only when this caller actually owned
        it; otherwise returns None."""
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT * FROM jobs WHERE id = ?", (int(job_id),)).fetchone()
            if not row:
                return None
            job = dict(row)
            if worker_id is not None and (job["status"] != "running" or job["locked_by"] != worker_id):
                # Lost ownership — silently abandon write.
                return None
            attempts = int(job["attempt_count"] or 0)
            max_a = int(job["max_attempts"] or 1)
            if retry_at and attempts < max_a:
                connection.execute(
                    """
                    UPDATE jobs SET status = 'queued', run_after = ?,
                                    last_error = ?, locked_by = NULL, locked_at = NULL
                    WHERE id = ?
                    """,
                    (retry_at, str(error)[:2000], int(job_id)),
                )
            else:
                connection.execute(
                    """
                    UPDATE jobs SET status = 'failed', completed_at = ?,
                                    last_error = ?, locked_by = NULL, locked_at = NULL
                    WHERE id = ?
                    """,
                    (utc_now(), str(error)[:2000], int(job_id)),
                )
            connection.commit()
            updated = connection.execute("SELECT * FROM jobs WHERE id = ?", (int(job_id),)).fetchone()
            return self._normalize_job_row(dict(updated)) if updated else None

    def cancel_job(self, job_id: int) -> bool:
        """Cancel a queued job. Running jobs are not interrupted (cooperative)."""
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                "UPDATE jobs SET status = 'cancelled', completed_at = ? WHERE id = ? AND status = 'queued'",
                (utc_now(), int(job_id)),
            )
            connection.commit()
            return cur.rowcount > 0

    def retry_job(self, job_id: int) -> bool:
        """Reset a failed/cancelled job back to queued for immediate retry."""
        now = utc_now()
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                """
                UPDATE jobs SET status = 'queued', run_after = ?, attempt_count = 0,
                                last_error = NULL, completed_at = NULL,
                                locked_by = NULL, locked_at = NULL
                WHERE id = ? AND status IN ('failed','cancelled')
                """,
                (now, int(job_id)),
            )
            connection.commit()
            return cur.rowcount > 0

    def get_job(self, job_id: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as connection:
            row = connection.execute("SELECT * FROM jobs WHERE id = ?", (int(job_id),)).fetchone()
            return self._normalize_job_row(dict(row)) if row else None

    def list_jobs(
        self,
        *,
        status: str | None = None,
        job_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if job_type:
            clauses.append("type = ?")
            params.append(job_type)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([int(limit), int(offset)])
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM jobs {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
            return [self._normalize_job_row(dict(r)) for r in rows]

    def count_jobs_by_status(self) -> dict[str, int]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT status, COUNT(*) AS n FROM jobs GROUP BY status"
            ).fetchall()
            out = {"queued": 0, "running": 0, "completed": 0, "failed": 0, "cancelled": 0}
            for r in rows:
                out[str(r["status"])] = int(r["n"])
            return out

    def heartbeat_job(self, job_id: int, worker_id: str) -> bool:
        """Refresh `locked_at` for a running job to prove the worker is alive.
        Returns False if the job is no longer claimed by this worker (e.g. it
        was reaped, cancelled, or marked terminal), so the worker can abort."""
        now = utc_now()
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                "UPDATE jobs SET locked_at = ? WHERE id = ? AND status = 'running' AND locked_by = ?",
                (now, int(job_id), worker_id),
            )
            connection.commit()
            return cur.rowcount > 0

    def requeue_running_jobs(self, *, note: str = "process restart") -> int:
        """Move any jobs left in 'running' state (from a previous process)
        back to 'queued' so workers in the new process can claim them.
        Idempotent — safe to call at startup."""
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                """
                UPDATE jobs SET status = 'queued', locked_by = NULL, locked_at = NULL,
                                last_error = COALESCE(last_error, '') || ? 
                WHERE status = 'running'
                """,
                (f" [requeued: {note}]",),
            )
            connection.commit()
            return cur.rowcount

    def reap_stuck_jobs(self, *, running_grace_seconds: int = 1800) -> int:
        """Return jobs in 'running' state whose worker has died (lock older
        than grace period) back to 'queued' so another worker can pick them up.
        Called by the queue's watchdog."""
        from datetime import datetime as _dt, timezone as _tz, timedelta as _td
        cutoff = (_dt.now(_tz.utc) - _td(seconds=running_grace_seconds)).isoformat()
        with self._lock, self._connect() as connection:
            cur = connection.execute(
                """
                UPDATE jobs SET status = 'queued', locked_by = NULL, locked_at = NULL,
                                last_error = COALESCE(last_error, '') || ' [reaped after stuck running]'
                WHERE status = 'running' AND locked_at IS NOT NULL AND locked_at < ?
                """,
                (cutoff,),
            )
            connection.commit()
            return cur.rowcount

    def cleanup_old_jobs(self, *, completed_retention_days: int = 7, failed_retention_days: int = 30) -> int:
        """Delete old terminal jobs to keep the table tidy."""
        from datetime import datetime as _dt, timezone as _tz, timedelta as _td
        completed_cutoff = (_dt.now(_tz.utc) - _td(days=completed_retention_days)).isoformat()
        failed_cutoff = (_dt.now(_tz.utc) - _td(days=failed_retention_days)).isoformat()
        with self._lock, self._connect() as connection:
            c1 = connection.execute(
                "DELETE FROM jobs WHERE status IN ('completed','cancelled') AND completed_at < ?",
                (completed_cutoff,),
            )
            c2 = connection.execute(
                "DELETE FROM jobs WHERE status = 'failed' AND completed_at < ?",
                (failed_cutoff,),
            )
            connection.commit()
            return int(c1.rowcount or 0) + int(c2.rowcount or 0)

    @staticmethod
    def _normalize_job_row(row: dict[str, Any]) -> dict[str, Any]:
        try:
            payload = json.loads(row.get("payload_json") or "{}")
        except Exception:
            payload = {}
        return {
            "id": int(row["id"]),
            "type": row["type"],
            "status": row["status"],
            "payload": payload,
            "priority": int(row.get("priority") or 0),
            "dedupe_key": row.get("dedupe_key"),
            "attempt_count": int(row.get("attempt_count") or 0),
            "max_attempts": int(row.get("max_attempts") or 0),
            "run_after": row.get("run_after"),
            "locked_by": row.get("locked_by"),
            "locked_at": row.get("locked_at"),
            "last_error": row.get("last_error"),
            "related_entity_type": row.get("related_entity_type"),
            "related_entity_id": row.get("related_entity_id"),
            "created_at": row.get("created_at"),
            "started_at": row.get("started_at"),
            "completed_at": row.get("completed_at"),
        }

    # ============================================================
    # Branding (per-client + workspace default) for white-label portal
    # ============================================================
    _BRANDING_COLUMNS = ("company_name", "logo_data_url", "primary_color", "accent_color", "footer_text")

    def get_workspace_branding(self) -> dict[str, Any]:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT company_name, logo_data_url, primary_color, accent_color, footer_text, updated_at "
                "FROM workspace_branding WHERE id = 1"
            ).fetchone()
            if not row:
                return {k: "" for k in self._BRANDING_COLUMNS} | {"updated_at": ""}
            return dict(row)

    def save_workspace_branding(self, **fields: Any) -> dict[str, Any]:
        now = utc_now()
        values = {k: str(fields.get(k) or "") for k in self._BRANDING_COLUMNS}
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO workspace_branding (id, company_name, logo_data_url, primary_color,
                                                accent_color, footer_text, updated_at)
                VALUES (1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    company_name=excluded.company_name,
                    logo_data_url=excluded.logo_data_url,
                    primary_color=excluded.primary_color,
                    accent_color=excluded.accent_color,
                    footer_text=excluded.footer_text,
                    updated_at=excluded.updated_at
                """,
                (
                    values["company_name"], values["logo_data_url"], values["primary_color"],
                    values["accent_color"], values["footer_text"], now,
                ),
            )
            connection.commit()
        return self.get_workspace_branding()

    def get_client_branding(self, client_id: int) -> dict[str, Any]:
        """Return raw per-client branding row (empty defaults if none)."""
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT company_name, logo_data_url, primary_color, accent_color, footer_text, updated_at "
                "FROM client_branding WHERE client_id = ?",
                (int(client_id),),
            ).fetchone()
            if not row:
                return {k: "" for k in self._BRANDING_COLUMNS} | {"updated_at": ""}
            return dict(row)

    def save_client_branding(self, client_id: int, **fields: Any) -> dict[str, Any]:
        now = utc_now()
        values = {k: str(fields.get(k) or "") for k in self._BRANDING_COLUMNS}
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO client_branding (client_id, company_name, logo_data_url, primary_color,
                                              accent_color, footer_text, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(client_id) DO UPDATE SET
                    company_name=excluded.company_name,
                    logo_data_url=excluded.logo_data_url,
                    primary_color=excluded.primary_color,
                    accent_color=excluded.accent_color,
                    footer_text=excluded.footer_text,
                    updated_at=excluded.updated_at
                """,
                (
                    int(client_id),
                    values["company_name"], values["logo_data_url"], values["primary_color"],
                    values["accent_color"], values["footer_text"], now,
                ),
            )
            connection.commit()
        return self.get_client_branding(int(client_id))

    def resolve_branding_for_scan(self, scan_id: int) -> dict[str, Any]:
        """Return effective branding to render for a scan: per-scan report
        branding (legacy) merged over per-client branding merged over the
        workspace default. Per-client wins for logo/colors; per-scan wins for
        company_name/report_title/client_name (tactical overrides). Empty
        strings are treated as 'inherit'."""
        ws = self.get_workspace_branding()
        client_id = self.get_client_id_for_scan(scan_id)
        cb = self.get_client_branding(int(client_id)) if client_id else {}
        rb = self.get_report_branding(int(scan_id)) or {}

        def pick(*candidates: Any) -> str:
            for c in candidates:
                if c:
                    return str(c)
            return ""

        return {
            "company_name": pick(rb.get("company_name"), cb.get("company_name"), ws.get("company_name")),
            "report_title": pick(rb.get("report_title")),
            "client_name": pick(rb.get("client_name")),
            "logo_data_url": pick(cb.get("logo_data_url"), ws.get("logo_data_url")),
            "primary_color": pick(cb.get("primary_color"), ws.get("primary_color")),
            "accent_color": pick(cb.get("accent_color"), ws.get("accent_color")),
            "footer_text": pick(cb.get("footer_text"), ws.get("footer_text")),
            "client_id": client_id,
        }

    def get_client_id_for_scan(self, scan_id: int) -> int | None:
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT client_id FROM scans WHERE id = ?", (int(scan_id),),
            ).fetchone()
            if not row or row["client_id"] is None:
                return None
            return int(row["client_id"])

    def find_demo_assets(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM assets WHERE name LIKE 'Demo · %' "
                "OR base_url = 'https://example.com' OR host = 'example.com'"
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_scan(self, scan_id: int) -> dict[str, int]:
        """Cascade-delete a single scan + all its child rows (findings,
        pages, scan_artifacts, scan_events, report_branding, alerts,
        report_shares). Returns a per-table rowcount map. Caller is
        responsible for permission checks (super_admin only)."""
        counts = {"findings": 0, "pages": 0, "scan_artifacts": 0,
                  "scan_events": 0, "report_branding": 0, "alerts": 0,
                  "report_shares": 0, "scans": 0}
        with self._lock, self._connect() as connection:
            row = connection.execute(
                "SELECT id FROM scans WHERE id = ?", (int(scan_id),)
            ).fetchone()
            if not row:
                return counts
            # Collect child IDs first so we can wipe their grandchildren
            # (finding_comments / finding_status_history / delivery_logs)
            # before deleting the parent rows. Without this the schema's
            # missing ON DELETE CASCADE leaves orphans behind.
            finding_ids = [int(r["id"]) for r in connection.execute(
                "SELECT id FROM findings WHERE scan_id = ?",
                (int(scan_id),)).fetchall()]
            alert_ids = [int(r["id"]) for r in connection.execute(
                "SELECT id FROM alerts WHERE scan_id = ?",
                (int(scan_id),)).fetchall()]
            if finding_ids:
                fph = ",".join("?" * len(finding_ids))
                for tbl in ("finding_comments", "finding_status_history"):
                    try:
                        connection.execute(
                            f"DELETE FROM {tbl} WHERE finding_id IN ({fph})",
                            finding_ids,
                        )
                    except sqlite3.OperationalError:
                        pass
            if alert_ids:
                aph = ",".join("?" * len(alert_ids))
                try:
                    connection.execute(
                        f"DELETE FROM delivery_logs WHERE alert_id IN ({aph})",
                        alert_ids,
                    )
                except sqlite3.OperationalError:
                    pass
            for tbl in ("pages", "findings", "scan_artifacts",
                        "scan_events", "report_branding", "alerts",
                        "report_shares"):
                try:
                    cur = connection.execute(
                        f"DELETE FROM {tbl} WHERE scan_id = ?", (int(scan_id),)
                    )
                    counts[tbl] = cur.rowcount or 0
                except sqlite3.OperationalError:
                    pass
            cur = connection.execute(
                "DELETE FROM scans WHERE id = ?", (int(scan_id),)
            )
            counts["scans"] = cur.rowcount or 0
            connection.commit()
        return counts

    def delete_demo_workspace(self) -> dict[str, int]:
        """Cascade-delete every asset that looks like sample/demo data plus
        all of its scans, findings, and related rows.  Returns a count map.
        """
        counts = {"assets": 0, "scans": 0, "findings": 0,
                  "pages": 0, "scan_artifacts": 0, "scan_events": 0,
                  "report_branding": 0, "alerts": 0, "report_shares": 0,
                  "scan_schedules": 0}
        with self._lock, self._connect() as connection:
            asset_rows = connection.execute(
                "SELECT id FROM assets WHERE name LIKE 'Demo · %' "
                "OR base_url = 'https://example.com' OR host = 'example.com'"
            ).fetchall()
            asset_ids = [int(r["id"]) for r in asset_rows]
            if not asset_ids:
                return counts
            placeholders = ",".join("?" * len(asset_ids))
            scan_rows = connection.execute(
                f"SELECT id FROM scans WHERE asset_id IN ({placeholders})",
                asset_ids,
            ).fetchall()
            scan_ids = [int(r["id"]) for r in scan_rows]
            if scan_ids:
                sph = ",".join("?" * len(scan_ids))
                for tbl in ("pages", "findings", "scan_artifacts",
                            "scan_events", "report_branding",
                            "alerts", "report_shares"):
                    try:
                        cur = connection.execute(
                            f"DELETE FROM {tbl} WHERE scan_id IN ({sph})",
                            scan_ids,
                        )
                        counts[tbl] = cur.rowcount or 0
                    except sqlite3.OperationalError:
                        pass
                cur = connection.execute(
                    f"DELETE FROM scans WHERE id IN ({sph})", scan_ids,
                )
                counts["scans"] = cur.rowcount or 0
            try:
                cur = connection.execute(
                    f"DELETE FROM scan_schedules WHERE asset_id IN ({placeholders})",
                    asset_ids,
                )
                counts["scan_schedules"] = cur.rowcount or 0
            except sqlite3.OperationalError:
                pass
            try:
                cur = connection.execute(
                    f"DELETE FROM findings WHERE asset_id IN ({placeholders})",
                    asset_ids,
                )
                counts["findings"] = (counts["findings"] or 0) + (cur.rowcount or 0)
            except sqlite3.OperationalError:
                pass
            cur = connection.execute(
                f"DELETE FROM assets WHERE id IN ({placeholders})", asset_ids,
            )
            counts["assets"] = cur.rowcount or 0
            connection.commit()
        return counts
