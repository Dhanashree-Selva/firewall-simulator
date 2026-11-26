"""Local CSV-backed threat alerts and adaptive policy recommendations."""
from pathlib import Path
from datetime import datetime, timezone
import pandas as pd
BASE = Path(__file__).resolve().parents[1]
ALERT_FILE = BASE / "logs" / "threat_alerts.csv"

def severity(label, risk):
    label = str(label).upper()
    if label == "MALICIOUS" or float(risk) >= 80: return "CRITICAL"
    if label == "SUSPICIOUS" or float(risk) >= 50: return "HIGH"
    if float(risk) >= 25: return "MEDIUM"
    return "LOW"

def create_alert(event):
    if str(event.get("classification", "")).upper() == "NORMAL" and float(event.get("risk_score", 0)) < 25:
        return
    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)
    row = {"timestamp_utc": datetime.now(timezone.utc).isoformat(),
           "src_ip": event.get("src_ip", ""), "dst_ip": event.get("dst_ip", ""),
           "classification": event.get("classification", ""), "risk_score": event.get("risk_score", 0),
           "severity": severity(event.get("classification", ""), event.get("risk_score", 0)),
           "action": event.get("action", ""), "reason": event.get("explanation", ""), "status": "OPEN"}
    df = pd.DataFrame([row]); df.to_csv(ALERT_FILE, mode="a", header=not ALERT_FILE.exists(), index=False)

def get_alerts():
    return pd.read_csv(ALERT_FILE) if ALERT_FILE.exists() else pd.DataFrame(columns=["timestamp_utc","src_ip","dst_ip","classification","risk_score","severity","action","reason","status"])

def save_alerts(df):
    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True); df.to_csv(ALERT_FILE, index=False)

def adaptive_recommendations(logs, threshold=3):
    if logs.empty or "src_ip" not in logs or "classification" not in logs: return pd.DataFrame()
    suspicious = logs[logs["classification"].astype(str).str.upper().isin(["SUSPICIOUS", "MALICIOUS"])]
    if suspicious.empty: return pd.DataFrame()
    counts = suspicious.groupby("src_ip").size().reset_index(name="suspicious_events")
    rec = counts[counts["suspicious_events"] >= threshold].copy()
    rec["recommended_action"] = "Recommend simulated BLOCK rule"
    return rec.sort_values("suspicious_events", ascending=False)
