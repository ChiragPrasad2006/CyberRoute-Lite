"""Initialize the SQLite database schema for CyberRoute Lite."""

import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "database" / "cyberroute.db"


def init_db(db_path: Path = DB_PATH) -> None:
    """Create the analysis_runs and security_alerts tables if they do not exist."""
    db_path.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                total_records INTEGER NOT NULL,
                normal_count INTEGER NOT NULL,
                attack_count INTEGER NOT NULL
            );
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol INTEGER NOT NULL,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (severity IN ('High', 'Medium')),
                confidence REAL NOT NULL,
                FOREIGN KEY (run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE
            );
            """
        )

        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_alerts_run_id
            ON security_alerts (run_id);
            """
        )

        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;"
            ).fetchall()
        ]
        conn.commit()

    print(f"Initialized SQLite database at {db_path}")
    print(f"Tables: {', '.join(tables)}")


if __name__ == "__main__":
    init_db()
