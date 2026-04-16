from __future__ import annotations

from pathlib import Path

from sitewatch.config import load_config
from sitewatch.db import Database
from sitewatch.logging_setup import configure_logging
from sitewatch.scan_manager import ScanManager
from sitewatch.server import create_server


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    config = load_config(base_dir)
    configure_logging(config.log_path)
    database = Database(config.database_path)
    recovered = database.fail_incomplete_scans("Scan interrupted because SiteWatch restarted.")
    admin = database.seed_admin_user()
    scan_manager = ScanManager(config, database)
    server = create_server(config, database, scan_manager, base_dir)

    print(
        f"{config.app_name} listening on http://{config.host}:{config.port} "
        f"(authorized assets only)"
    )
    if admin:
        print(f"Admin user: {admin['email']} (role: {admin['role']})")
    if recovered:
        print(f"Recovered {recovered} interrupted scan(s).")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        scan_manager.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
