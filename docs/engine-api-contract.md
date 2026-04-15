# SiteWatch Engine API Contract

Contract version: `2026-04-15.engine.v1`

This document captures the backend payloads that the future frontend should treat as stable.

## Common rules

- Every JSON API response includes `contract_version`.
- Error responses use:
  - `ok: false`
  - `error.code`
  - `error.message`
  - `error.category`
  - `error.phase`
  - `error.retryable`
  - `error.details`
- Scan detail and JSON export share the same normalized report payload.

## Assets

`GET /api/assets`

- `assets`: array of asset rows
- asset rows include normalized scope fields, verification state, and optional `auth_profile_id`

`GET /api/assets/:id`

- `asset`
- `auth_profile`
- `scope`
- `verification`
- `scan_policies`
- `allowed_scan_modes`
- `recent_scans`
- `comparison`

## Verification

`POST /api/assets/:id/verify`

- Same shape as asset detail
- `verification.last_check` includes the most recent method results

## Scan submission

`POST /api/scans`

Success:

- scan row fields at the top level
- `contract_version`

Failure:

- `ok: false`
- `error` object using the common error shape

## Scan detail

`GET /api/scans/:id`

- scan row fields at the top level
- `recorded_contract_version`
- `scan_policy`
- `asset`
- `pages`
- `findings`
- `artifacts`
- `events`
- `comparison`
- `timeline`
- `summary`
- `display_groups`
- `report`

## Normalized report

- `contract_version`
- `metadata`
- `summary`
- `findings`
- `informational_results`
- `tool_outputs`
- `tool_errors`
- `raw_artifacts`
- `remediation`
- `comparison`
- `events`

`metadata` includes:

- `contract_version`
- `recorded_contract_version`
- `comparison_status`
- `scan_policy`
- redacted `auth_profile`
- asset verification and scope details

## Finding contract

Each normalized finding includes:

- `rule_id`
- `title`
- `severity`
- `confidence`
- `fingerprint`
- `url`
- `description`
- `evidence`
- `remediation`
- `recommendation`
- `source`
- `source_scanner`
- `scanner`
- `category`
- `status`
- `first_seen`
- `last_seen`
- `observation_state`
- `metadata`

## Comparison contract

- `status`
- `reason`
- `current_recorded_contract_version`
- `comparison_scope`
- `previous_scan`
- `new_findings`
- `recurring_findings`
- `resolved_findings`
- `not_rechecked_findings`
- `new_count`
- `recurring_count`
- `resolved_count`
- `not_rechecked_count`

`status` is one of:

- `comparable`
- `baseline_required`
- `legacy_scan`

## Auth profiles

`GET /api/auth-profiles`

- `auth_profiles`: array of redacted auth profiles
- each auth profile includes redacted `summary` plus `storage` metadata

`POST /api/auth-profiles`

- `auth_profile`: redacted auth profile
- secret-bearing profiles require the `SITEWATCH_AUTH_SECRET_KEY` environment variable so secrets can be encrypted at rest

`POST /api/assets/:id/auth-profile`

- Returns the standard asset detail payload after assignment
