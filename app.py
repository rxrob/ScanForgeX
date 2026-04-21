from __future__ import annotations

from pathlib import Path

from sitewatch.config import load_config
from sitewatch.db import Database
from sitewatch.job_queue import JobQueue
from sitewatch.logging_setup import configure_logging
from sitewatch.scan_manager import ScanManager
from sitewatch.server import create_server


def _scan_job_handler(scan_manager: ScanManager):
    def handler(job, _db):
        scan_manager.execute_scan_payload(job["payload"])
    return handler


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    config = load_config(base_dir)
    configure_logging(config.log_path)
    database = Database(config.database_path)
    # With the persistent JobQueue, scans interrupted by a restart are
    # recovered by requeueing their jobs — not by failing the scan rows.
    # We still re-queue any 'running' jobs left over from the previous
    # process so workers in the new process can pick them up.
    recovered = database.requeue_running_jobs(note="process restart")
    # Reset scans left in 'running' from the dead process back to 'requested'
    # so the UI doesn't show ghost progress while we wait for a worker to
    # re-claim the requeued job (which then flips it back to 'running').
    orphaned_scans = database.requeue_orphaned_running_scans()
    admin = database.seed_admin_user()
    database.seed_workspace_user("Rob", "rob@peptivafit.com", "Summer69!", role="admin")
    # Platform-operator account. seed_workspace_user is idempotent and
    # self-heals stale password hashes; the startup migration in
    # `_migrate_super_admin_and_owner_backfill` then promotes this email
    # to super_admin. Temp password — change it from the profile after
    # first login.
    operator = database.seed_workspace_user(
        "Rob", "rob@scanforgex.com", "ScanForgex!Temp2026", role="admin")
    # The migration auto-promotes this email to super_admin, but on the
    # very first boot the account doesn't exist yet when migrations run,
    # so promote here too. Idempotent — no-op if already super_admin.
    if operator and operator.get("role") != "super_admin":
        database.update_user(int(operator["id"]), role="super_admin")

    # Boot-time cleanup: remove any leftover demo/sample workspace data
    # (the old "Demo · example.com" asset + its scans + findings). The
    # demo seeding feature has been retired — every scan in production
    # must be a real customer scan, never a fake one.
    try:
        purged = database.delete_demo_workspace()
        if any(v for v in purged.values()):
            print(f"Removed legacy demo data on boot: {purged}")
    except Exception as exc:
        print(f"Demo workspace cleanup skipped: {exc}")

    # Persistent job queue. The legacy in-memory scan workers are disabled —
    # all scan jobs flow through the SQLite-backed `jobs` table so they survive
    # restarts and can be observed/retried from the UI.
    scan_manager = ScanManager(config, database, start_inline_workers=False)
    job_queue = JobQueue(
        database,
        num_workers=max(1, config.queue.max_concurrent_scans),
    )
    job_queue.register("scan", _scan_job_handler(scan_manager))
    scan_manager.set_job_queue(job_queue)
    job_queue.start()

    server = create_server(config, database, scan_manager, base_dir, job_queue=job_queue)

    print(
        f"{config.app_name} listening on http://{config.host}:{config.port} "
        f"(authorized assets only)"
    )
    if admin:
        print(f"Admin user: {admin['email']} (role: {admin['role']})")
    if recovered:
        print(f"Requeued {recovered} interrupted job(s) from prior process.")
    if orphaned_scans:
        print(f"Reset {orphaned_scans} orphaned running scan(s) to 'requested'.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        job_queue.stop()
        scan_manager.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
