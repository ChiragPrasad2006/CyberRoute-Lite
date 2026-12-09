"""Flask backend API for CyberRoute Lite Network Intrusion Detection."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any

from flask import Flask, jsonify, render_template, request, send_file
import joblib
import pandas as pd

from db_init import init_db

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "rf_ids_model.joblib"
DB_PATH = BASE_DIR / "database" / "cyberroute.db"
SAMPLE_DATA_PATH = BASE_DIR / "data" / "sample_network_traffic.csv"
REPORT_PATH = BASE_DIR / "data" / "last_analysis_report.csv"

SEVERITY_MAP: dict[str, str] = {
    "DoS": "High",
    "BruteForce": "High",
    "PortScan": "Medium",
    "BENIGN": "Normal",
}

PROTOCOL_MAP: dict[int, str] = {
    6: "TCP",
    17: "UDP",
}

# Load trained Random Forest model and expected feature schema once at startup.
_artifact = joblib.load(MODEL_PATH)
MODEL = _artifact["model"]
FEATURE_COLUMNS: list[str] = list(_artifact["feature_columns"])

# In-memory cache of the latest annotated DataFrame.
latest_report_df: pd.DataFrame | None = None

app = Flask(__name__)


def get_db_connection() -> sqlite3.Connection:
    """Return a SQLite connection with Row factory and foreign keys enabled."""
    if not DB_PATH.exists():
        init_db(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def map_protocol(protocol_num: Any) -> str:
    """Map numeric IP protocol number to display name."""
    try:
        return PROTOCOL_MAP.get(int(protocol_num), "OTHER")
    except (TypeError, ValueError):
        return "OTHER"


def map_severity(label: str) -> str:
    """Map predicted traffic class to alert severity."""
    return SEVERITY_MAP.get(label, "Medium")


def _parse_use_sample_flag() -> bool:
    """Check whether the request specifies use_sample=true via JSON, form, or query."""
    json_body = request.get_json(silent=True)
    if isinstance(json_body, dict):
        val = json_body.get("use_sample")
        if isinstance(val, bool):
            return val
        if isinstance(val, str) and val.strip().lower() == "true":
            return True

    form_val = request.form.get("use_sample") or request.args.get("use_sample")
    if isinstance(form_val, str) and form_val.strip().lower() == "true":
        return True

    return False


def _run_analysis(df: pd.DataFrame, filename: str) -> dict[str, Any]:
    """Validate features, run ML inference, persist results to SQLite/CSV, and return payload."""
    global latest_report_df

    if df.empty:
        raise ValueError("Uploaded CSV contains no rows.")

    missing_cols = [col for col in FEATURE_COLUMNS if col not in df.columns]
    if missing_cols:
        raise ValueError(
            f"Missing required feature columns: {', '.join(missing_cols)}"
        )

    X = df[FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce")
    if X.isna().any().any():
        raise ValueError(
            "Feature columns contain missing or non-numeric values."
        )

    predictions = [str(label) for label in MODEL.predict(X)]
    probabilities = MODEL.predict_proba(X)
    confidences = [round(float(prob) * 100, 2) for prob in probabilities.max(axis=1)]
    severities = [map_severity(label) for label in predictions]

    annotated_df = df.copy()
    annotated_df["Predicted_Label"] = predictions
    annotated_df["Confidence"] = confidences
    annotated_df["Severity"] = severities

    total_records = len(annotated_df)
    normal_count = sum(1 for label in predictions if label == "BENIGN")
    attack_count = total_records - normal_count
    run_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    src_ips = (
        annotated_df["Src_IP"].fillna("Unknown").astype(str).tolist()
        if "Src_IP" in annotated_df.columns
        else ["Unknown"] * total_records
    )
    dst_ips = (
        annotated_df["Dst_IP"].fillna("Unknown").astype(str).tolist()
        if "Dst_IP" in annotated_df.columns
        else ["Unknown"] * total_records
    )
    dst_ports = X["Destination_Port"].astype(int).tolist()
    protocols = X["Protocol"].astype(int).tolist()

    alert_rows = [
        (
            run_timestamp,
            src_ips[idx] or "Unknown",
            dst_ips[idx] or "Unknown",
            dst_ports[idx],
            protocols[idx],
            predictions[idx],
            severities[idx],
            confidences[idx],
        )
        for idx in range(total_records)
        if predictions[idx] != "BENIGN"
    ]

    with get_db_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO analysis_runs (
                filename, timestamp, total_records, normal_count, attack_count
            )
            VALUES (?, ?, ?, ?, ?);
            """,
            (filename, run_timestamp, total_records, normal_count, attack_count),
        )
        run_id = cursor.lastrowid

        if alert_rows:
            conn.executemany(
                """
                INSERT INTO security_alerts (
                    run_id, timestamp, src_ip, dst_ip, dst_port,
                    protocol, attack_type, severity, confidence
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                [(run_id, *row) for row in alert_rows],
            )
        conn.commit()

        run_row = conn.execute(
            "SELECT * FROM analysis_runs WHERE id = ?;", (run_id,)
        ).fetchone()
        payload = _build_run_payload(conn, run_row)

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    annotated_df.to_csv(REPORT_PATH, index=False)
    latest_report_df = annotated_df

    return payload


def _build_run_payload(
    conn: sqlite3.Connection, run_row: sqlite3.Row
) -> dict[str, Any]:
    """Assemble standardized analysis response JSON for a given analysis_runs row."""
    run_id = int(run_row["id"])
    total_records = int(run_row["total_records"])
    normal_count = int(run_row["normal_count"])
    attack_count = int(run_row["attack_count"])
    threat_rate = (
        round((attack_count / total_records) * 100, 2) if total_records > 0 else 0.0
    )

    attack_breakdown: dict[str, int] = {"BENIGN": normal_count}
    for row in conn.execute(
        """
        SELECT attack_type, COUNT(*) AS cnt
        FROM security_alerts
        WHERE run_id = ?
        GROUP BY attack_type;
        """,
        (run_id,),
    ).fetchall():
        attack_breakdown[str(row["attack_type"])] = int(row["cnt"])

    protocol_breakdown: dict[str, int] = {"TCP": 0, "UDP": 0, "OTHER": 0}
    for row in conn.execute(
        """
        SELECT protocol, COUNT(*) AS cnt
        FROM security_alerts
        WHERE run_id = ?
        GROUP BY protocol;
        """,
        (run_id,),
    ).fetchall():
        proto_name = map_protocol(row["protocol"])
        protocol_breakdown[proto_name] += int(row["cnt"])

    top_targeted_ports = [
        {"port": int(row["dst_port"]), "count": int(row["cnt"])}
        for row in conn.execute(
            """
            SELECT dst_port, COUNT(*) AS cnt
            FROM security_alerts
            WHERE run_id = ?
            GROUP BY dst_port
            ORDER BY cnt DESC, dst_port ASC
            LIMIT 5;
            """,
            (run_id,),
        ).fetchall()
    ]

    alerts = [
        {
            "id": int(row["id"]),
            "run_id": int(row["run_id"]),
            "timestamp": row["timestamp"],
            "src_ip": row["src_ip"],
            "dst_ip": row["dst_ip"],
            "dst_port": int(row["dst_port"]),
            "protocol": map_protocol(row["protocol"]),
            "attack_type": row["attack_type"],
            "severity": row["severity"],
            "confidence": float(row["confidence"]),
        }
        for row in conn.execute(
            """
            SELECT id, run_id, timestamp, src_ip, dst_ip, dst_port,
                   protocol, attack_type, severity, confidence
            FROM security_alerts
            WHERE run_id = ?
            ORDER BY id DESC
            LIMIT 50;
            """,
            (run_id,),
        ).fetchall()
    ]

    return {
        "run_id": run_id,
        "filename": run_row["filename"],
        "summary": {
            "total_records": total_records,
            "normal_count": normal_count,
            "attack_count": attack_count,
            "threat_rate": threat_rate,
        },
        "attack_breakdown": attack_breakdown,
        "protocol_breakdown": protocol_breakdown,
        "top_targeted_ports": top_targeted_ports,
        "alerts": alerts,
    }


@app.route("/", methods=["GET"])
def index() -> str:
    """Render the main dashboard page."""
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze_traffic():
    """Analyze uploaded CSV network traffic or sample dataset."""
    use_sample = _parse_use_sample_flag()

    if use_sample:
        if not SAMPLE_DATA_PATH.exists():
            return jsonify({"error": "Sample dataset not found."}), 404
        try:
            df = pd.read_csv(SAMPLE_DATA_PATH)
        except Exception as exc:
            return jsonify({"error": f"Failed to read sample CSV: {exc}"}), 400
        filename = SAMPLE_DATA_PATH.name
    else:
        uploaded_file = request.files.get("file")
        if uploaded_file is None or not uploaded_file.filename:
            return (
                jsonify(
                    {
                        "error": (
                            "No CSV file provided. Upload a 'file' or set "
                            "use_sample=true."
                        )
                    }
                ),
                400,
            )
        filename = Path(uploaded_file.filename).name
        try:
            df = pd.read_csv(uploaded_file)
        except Exception as exc:
            return jsonify({"error": f"Invalid CSV file: {exc}"}), 400

    try:
        payload = _run_analysis(df, filename)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(payload), 200


@app.route("/api/dashboard-data", methods=["GET"])
def dashboard_data():
    """Return latest analysis run data and recent runs, auto-seeding if empty."""
    with get_db_connection() as conn:
        latest_run = conn.execute(
            "SELECT * FROM analysis_runs ORDER BY id DESC LIMIT 1;"
        ).fetchone()

    if latest_run is None:
        if not SAMPLE_DATA_PATH.exists():
            return jsonify({"error": "No analysis runs and sample dataset missing."}), 404
        sample_df = pd.read_csv(SAMPLE_DATA_PATH)
        payload = _run_analysis(sample_df, SAMPLE_DATA_PATH.name)
    else:
        with get_db_connection() as conn:
            payload = _build_run_payload(conn, latest_run)

    with get_db_connection() as conn:
        recent_runs = [
            {
                "id": int(row["id"]),
                "filename": row["filename"],
                "timestamp": row["timestamp"],
                "total_records": int(row["total_records"]),
                "normal_count": int(row["normal_count"]),
                "attack_count": int(row["attack_count"]),
                "threat_rate": (
                    round(
                        (int(row["attack_count"]) / int(row["total_records"])) * 100, 2
                    )
                    if int(row["total_records"]) > 0
                    else 0.0
                ),
            }
            for row in conn.execute(
                "SELECT * FROM analysis_runs ORDER BY id DESC LIMIT 5;"
            ).fetchall()
        ]

    payload["recent_runs"] = recent_runs
    return jsonify(payload), 200


@app.route("/api/export-report", methods=["GET"])
def export_report():
    """Stream the latest classified CSV report as a downloadable attachment."""
    if not REPORT_PATH.exists():
        if latest_report_df is not None:
            REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
            latest_report_df.to_csv(REPORT_PATH, index=False)
        else:
            return jsonify({"error": "No analysis report has been generated yet."}), 404

    return send_file(
        REPORT_PATH,
        mimetype="text/csv",
        as_attachment=True,
        download_name="cyberroute_security_report.csv",
    )


@app.route("/api/reset-history", methods=["POST"])
def reset_history():
    """Clear all stored analysis runs, security alerts, and exported CSV report."""
    global latest_report_df

    with get_db_connection() as conn:
        conn.execute("DELETE FROM security_alerts;")
        conn.execute("DELETE FROM analysis_runs;")
        conn.commit()

    latest_report_df = None
    if REPORT_PATH.exists():
        REPORT_PATH.unlink()

    return jsonify({"message": "Analysis history and report cleared successfully."}), 200


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
