"""Optional Random Forest training and inference for labelled traffic CSV files."""
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

BASE = Path(__file__).resolve().parents[1]
MODEL_PATH = BASE / "models" / "traffic_random_forest.joblib"
FEATURES = ["dst_port", "flow_duration", "packets_per_sec", "bytes_per_sec", "protocol_code"]

def prepare_features(df):
    x = pd.DataFrame(index=df.index)
    for col in ["dst_port", "flow_duration", "packets_per_sec", "bytes_per_sec"]:
        x[col] = pd.to_numeric(df.get(col, 0), errors="coerce").fillna(0)
    protocol = df.get("protocol", pd.Series("TCP", index=df.index)).astype(str).str.upper()
    x["protocol_code"] = protocol.map({"TCP": 1, "UDP": 2, "ICMP": 3}).fillna(0)
    return x[FEATURES]

def train_model(df, label_column):
    if label_column not in df.columns:
        raise ValueError(f"Label column '{label_column}' was not found.")
    y = df[label_column].astype(str).str.upper().str.strip()
    valid = y.notna() & (y != "")
    x, y = prepare_features(df.loc[valid]), y.loc[valid]
    if len(y) < 10 or y.nunique() < 2:
        raise ValueError("Provide at least 10 labelled rows containing at least two classes.")
    counts = y.value_counts()
    stratify = y if counts.min() >= 2 else None
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.25, random_state=42, stratify=stratify
    )
    model = RandomForestClassifier(n_estimators=150, random_state=42, class_weight="balanced")
    model.fit(x_train, y_train)
    pred = model.predict(x_test)
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    return {"accuracy": accuracy_score(y_test, pred), "report": classification_report(y_test, pred, zero_division=0),
            "matrix": confusion_matrix(y_test, pred, labels=model.classes_), "classes": list(model.classes_),
            "importance": dict(zip(FEATURES, model.feature_importances_)), "test_rows": len(y_test)}

def predict(df):
    if not MODEL_PATH.exists():
        return None
    model = joblib.load(MODEL_PATH)
    x = prepare_features(df)
    return model.predict(x), model.predict_proba(x).max(axis=1)

def model_exists():
    return MODEL_PATH.exists()
