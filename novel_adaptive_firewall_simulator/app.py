import streamlit as st
import pandas as pd

from src.policy_engine import load_rules, save_rules, evaluate_policy
from src.traffic import demo_traffic, normalize
from src.detector import classify
from src.ml_engine import predict as ml_predict, model_exists, train_model
from src.response_engine import create_alert, get_alerts, save_alerts, adaptive_recommendations
from src.audit import (
    log_event,
    get_logs,
    encrypt_logs,
    decrypt_logs,
    verify_log_integrity
)


st.set_page_config(
    page_title="Adaptive Firewall Simulator",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Novel Adaptive Firewall and Explainable Intrusion Response Simulator")
st.caption("Virtual educational simulation only. It does not change your real firewall.")

rules = load_rules()


def run_simulation(raw_data, current_rules):
    """Classify traffic, apply firewall policies and save events."""

    rows = []

    normalized_data = normalize(raw_data)

    for _, row in normalized_data.iterrows():

        label, risk, explanation = classify(row)
        model_used = "Heuristic fallback"
        prediction = ml_predict(pd.DataFrame([row]))
        if prediction is not None:
            ml_label, confidence = prediction
            label = str(ml_label[0]).upper()
            risk = round(float(confidence[0]) * 100, 1)
            model_used = "Random Forest"
            explanation = (f"Random Forest predicted {label} with {risk:.1f}% confidence. "
                           "Feature importance is available in the ML Model section; confidence is not a calibrated risk probability.")
        policy, matched_rule = evaluate_policy(row, current_rules)

        if matched_rule:
            action = policy
        elif label == "SUSPICIOUS":
            action = "ALERT"
        else:
            action = "ALLOW"

        item = {
            **row.to_dict(),
            "classification": label,
            "risk_score": risk,
            "action": action,
            "matched_rule": matched_rule or "None",
            "explanation": explanation,
            "model_used": model_used
        }
        from src.response_engine import severity
        item["severity"] = severity(label, risk)
        log_event(item)
        create_alert(item)
        rows.append(item)

    return pd.DataFrame(rows)


t1, t2, t3, t4, t5, t6, t7, t8 = st.tabs([
    "Dashboard",
    "Firewall Policies",
    "Traffic Simulator",
    "Security Logs",
    "Cryptography",
    "Security Analytics",
    "ML Model",
    "Threat Alerts"
])


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

with t1:

    logs = get_logs()

    a, b, c, d = st.columns(4)

    a.metric("Firewall rules", len(rules))
    b.metric("Events", len(logs))

    c.metric(
        "Simulated blocks",
        int((logs["action"] == "BLOCK").sum())
        if not logs.empty else 0
    )

    d.metric(
        "Alerts",
        int((logs["action"] == "ALERT").sum())
        if not logs.empty else 0
    )

    st.subheader("Recent events")

    if not logs.empty:
        st.dataframe(logs.tail(10), use_container_width=True)
    else:
        st.info("Run a traffic simulation to create events.")


# --------------------------------------------------
# FIREWALL POLICIES
# --------------------------------------------------

with t2:

    st.subheader("Firewall Policy Configuration")

    if rules:
        st.dataframe(pd.DataFrame(rules), use_container_width=True)
    else:
        st.info("No firewall rules configured.")

    st.markdown("### Add a new firewall rule")

    with st.form("add_rule_form"):

        name = st.text_input("Rule name", "New rule")

        protocol = st.selectbox(
            "Protocol",
            ["ANY", "TCP", "UDP", "ICMP"]
        )

        port = st.text_input("Destination port (ANY or number)", "80")

        ip = st.text_input("Source IP (ANY or exact IP)", "ANY")

        action = st.selectbox(
            "Action",
            ["ALLOW", "BLOCK", "ALERT"]
        )

        priority = st.number_input(
            "Priority (lower runs first)",
            min_value=1,
            max_value=999,
            value=40
        )

        submitted = st.form_submit_button("Add rule")

        if submitted:

            if not name.strip():
                st.error("Please enter a rule name.")

            else:
                new_rule = {
                    "name": name.strip(),
                    "protocol": protocol,
                    "dst_port": port.upper().strip(),
                    "src_ip": ip.upper().strip(),
                    "action": action,
                    "priority": int(priority)
                }

                rules.append(new_rule)

                save_rules(
                    sorted(rules, key=lambda x: x["priority"])
                )

                st.success("Firewall rule added successfully.")
                st.rerun()

    st.markdown("### Delete a firewall rule")

    if rules:

        selected = st.selectbox(
            "Choose a rule",
            range(len(rules)),
            format_func=lambda i: rules[i]["name"]
        )

        if st.button("Delete selected rule"):

            rules.pop(selected)
            save_rules(rules)

            st.success("Rule deleted successfully.")
            st.rerun()


# --------------------------------------------------
# TRAFFIC SIMULATOR
# --------------------------------------------------

with t3:

    st.subheader("Network Traffic Classification and Response Simulation")

    mode = st.radio(
        "Choose traffic input method",
        ["Manual Traffic Entry", "Demo Traffic", "Upload CSV"],
        horizontal=True
    )

    # MANUAL TRAFFIC ENTRY
    if mode == "Manual Traffic Entry":

        st.markdown("### Enter network traffic details")

        with st.form("manual_traffic_form"):

            col1, col2 = st.columns(2)

            with col1:
                src_ip = st.text_input(
                    "Source IP address",
                    "192.168.1.10"
                )

                dst_ip = st.text_input(
                    "Destination IP address",
                    "192.168.1.20"
                )

                protocol = st.selectbox(
                    "Protocol",
                    ["TCP", "UDP", "ICMP"]
                )

                dst_port = st.number_input(
                    "Destination port",
                    min_value=0,
                    max_value=65535,
                    value=23
                )

            with col2:

                duration = st.number_input(
                    "Flow duration (seconds)",
                    min_value=0.0,
                    value=10.0
                )

                packets = st.number_input(
                    "Packets per second",
                    min_value=0.0,
                    value=150.0
                )

                byte_rate = st.number_input(
                    "Bytes per second",
                    min_value=0.0,
                    value=5000.0
                )

            submitted = st.form_submit_button(
                "Analyze and simulate traffic",
                type="primary"
            )

        if submitted:

            manual_data = pd.DataFrame([{
                "src_ip": src_ip.strip(),
                "dst_ip": dst_ip.strip(),
                "protocol": protocol,
                "dst_port": int(dst_port),
                "flow_duration": float(duration),
                "packets_per_sec": float(packets),
                "bytes_per_sec": float(byte_rate)
            }])

            try:

                results = run_simulation(manual_data, rules)

                st.session_state["results"] = results

                st.success(
                    "Traffic analysis completed. "
                    "No real network traffic was blocked."
                )

            except Exception as error:
                st.error(f"Simulation error: {error}")

    # DEMO TRAFFIC
    elif mode == "Demo Traffic":

        raw = demo_traffic()

        st.markdown("### Sample network traffic")
        st.dataframe(raw, use_container_width=True)

        if st.button(
            "Analyze demo traffic",
            type="primary"
        ):

            try:

                results = run_simulation(raw, rules)

                st.session_state["results"] = results

                st.success("Demo traffic simulation completed.")

            except Exception as error:
                st.error(f"Simulation error: {error}")

    # CSV UPLOAD
    elif mode == "Upload CSV":

        uploaded_file = st.file_uploader(
            "Upload network traffic CSV",
            type=["csv"]
        )

        if uploaded_file is not None:

            try:

                raw = pd.read_csv(uploaded_file)

                st.markdown("### Uploaded traffic preview")
                st.dataframe(raw.head(20), use_container_width=True)

                if st.button(
                    "Analyze uploaded traffic",
                    type="primary"
                ):

                    results = run_simulation(raw, rules)

                    st.session_state["results"] = results

                    st.success("CSV traffic analysis completed.")

            except Exception as error:
                st.error(f"CSV processing error: {error}")

    # DISPLAY RESULTS
    if "results" in st.session_state:

        st.markdown("### Simulation results")

        results = st.session_state["results"]

        st.dataframe(results, use_container_width=True)

        st.markdown("### Decision summary")

        st.write(
            "ALLOW:",
            int((results["action"] == "ALLOW").sum())
        )

        st.write(
            "BLOCK:",
            int((results["action"] == "BLOCK").sum())
        )

        st.write(
            "ALERT:",
            int((results["action"] == "ALERT").sum())
        )

        st.download_button(
            "Download simulation results",
            results.to_csv(index=False),
            "simulation_results.csv",
            "text/csv"
        )


# --------------------------------------------------
# SECURITY LOGS
# --------------------------------------------------

with t4:

    st.subheader("Security Logs")

    logs = get_logs()

    if not logs.empty:

        st.dataframe(logs, use_container_width=True)

        st.download_button(
            "Download security logs",
            logs.to_csv(index=False),
            "security_logs.csv",
            "text/csv"
        )

    else:
        st.info("No security events recorded yet.")


# --------------------------------------------------
# CRYPTOGRAPHY
# --------------------------------------------------

with t5:

    st.subheader("AES-256-GCM Log Encryption")

    st.write(
        "Encrypts the stored security log and provides "
        "authentication of the encrypted data."
    )

    st.warning(
        "Educational demonstration: the key is stored locally. "
        "This is not production key management."
    )

    if st.button("Encrypt security logs"):

        try:

            output_file, key_file = encrypt_logs()

            st.success(
                f"Encryption successful: {output_file.name}"
            )

            st.download_button(
                "Download encrypted log",
                output_file.read_bytes(),
                output_file.name
            )

            st.download_button(
                "Download encryption key",
                key_file.read_bytes(),
                key_file.name
            )

        except FileNotFoundError as error:
            st.warning(str(error))

        except ImportError:
            st.error("Run: pip install -r requirements.txt")

        except Exception as error:
            st.error(f"Encryption error: {error}")
        
    st.divider()

    st.subheader("Decryption and Integrity Verification")

    if st.button("Verify encrypted log integrity"):
        try:
            if verify_log_integrity():
                st.success(
                    "Integrity verified! Encrypted log is authentic."
                )
            else:
                st.error(
                    "Integrity verification failed! "
                    "Data may have been modified."
                )

        except (FileNotFoundError, ValueError) as e:
            st.error(str(e))

    if st.button("Decrypt security logs"):
        try:
            output = decrypt_logs()

            st.success("Decryption successful!")

            st.download_button(
                "Download decrypted security logs",
                output.read_bytes(),
                output.name,
                mime="text/csv"
            )

        except (FileNotFoundError, ValueError) as e:
            st.error(str(e))

# --------------------------------------------------
# SECURITY ANALYTICS AND PERFORMANCE EVALUATION
# --------------------------------------------------

with t6:

    st.subheader("Security Analytics and Performance Evaluation")
    logs = get_logs()

    if logs.empty:
        st.info("No security events are available yet. Run traffic simulations first.")
    else:
        required_columns = {"action", "classification", "risk_score"}
        missing_columns = required_columns - set(logs.columns)

        if missing_columns:
            st.error(
                "Analytics cannot be displayed because these log columns "
                f"are missing: {', '.join(sorted(missing_columns))}"
            )
        else:
            # Normalize columns for reliable calculations.
            analytics_logs = logs.copy()
            analytics_logs["action"] = (
                analytics_logs["action"].astype(str).str.upper().str.strip()
            )
            analytics_logs["classification"] = (
                analytics_logs["classification"].astype(str).str.upper().str.strip()
            )
            analytics_logs["risk_score"] = pd.to_numeric(
                analytics_logs["risk_score"], errors="coerce"
            )

            total_events = len(analytics_logs)
            blocked_events = int((analytics_logs["action"] == "BLOCK").sum())
            alert_events = int((analytics_logs["action"] == "ALERT").sum())
            allowed_events = int((analytics_logs["action"] == "ALLOW").sum())
            suspicious_events = int(
                (analytics_logs["classification"] == "SUSPICIOUS").sum()
            )
            malicious_events = int(
                (analytics_logs["classification"] == "MALICIOUS").sum()
            )
            average_risk = analytics_logs["risk_score"].mean()

            st.markdown("### Security overview")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Total events", total_events)
            m2.metric("Blocked events", blocked_events)
            m3.metric("Suspicious events", suspicious_events)
            m4.metric(
                "Average risk score",
                f"{average_risk:.1f}" if pd.notna(average_risk) else "N/A"
            )

            st.markdown("### Firewall decision distribution")
            action_counts = (
                analytics_logs["action"]
                .value_counts()
                .reindex(["ALLOW", "BLOCK", "ALERT"], fill_value=0)
            )
            st.bar_chart(action_counts)

            st.markdown("### Traffic classification distribution")
            classification_counts = analytics_logs["classification"].value_counts()
            st.bar_chart(classification_counts)

            st.markdown("### Risk score analysis")
            risk_data = analytics_logs.dropna(subset=["risk_score"])
            if not risk_data.empty:
                st.bar_chart(risk_data["risk_score"].reset_index(drop=True))
                st.caption(
                    "Each bar represents the risk score of one recorded event. "
                    "Scores are produced by the current classifier."
                )
            else:
                st.info("No valid risk scores are available.")

            st.markdown("### Security events over time")
            if "timestamp_utc" in analytics_logs.columns:
                analytics_logs["timestamp_utc"] = pd.to_datetime(
                    analytics_logs["timestamp_utc"], errors="coerce", utc=True
                )
                timed_logs = analytics_logs.dropna(subset=["timestamp_utc"]).copy()

                if not timed_logs.empty:
                    timed_logs["event_time"] = (
                        timed_logs["timestamp_utc"].dt.floor("h")
                    )
                    events_over_time = (
                        timed_logs.groupby("event_time")
                        .size()
                        .rename("Events")
                        .sort_index()
                    )
                    st.line_chart(events_over_time)
                else:
                    st.info("No valid timestamps are available for the trend chart.")
            else:
                st.info("The log file does not contain timestamp_utc.")

            st.markdown("### Firewall action summary")
            summary = pd.DataFrame({
                "Action": ["ALLOW", "BLOCK", "ALERT"],
                "Count": [allowed_events, blocked_events, alert_events]
            })
            st.dataframe(summary, hide_index=True, use_container_width=True)

            st.markdown("### Advanced threat analytics")
            if "src_ip" in analytics_logs.columns:
                st.write("Top suspicious source IP addresses")
                suspicious_by_ip = analytics_logs[analytics_logs["classification"].isin(["SUSPICIOUS", "MALICIOUS"])].groupby("src_ip").size().sort_values(ascending=False).head(5)
                if not suspicious_by_ip.empty: st.bar_chart(suspicious_by_ip)
                else: st.info("No suspicious source IPs recorded.")
            if "dst_port" in analytics_logs.columns:
                st.write("Most targeted destination ports")
                top_ports = analytics_logs["dst_port"].astype(str).value_counts().head(10)
                st.bar_chart(top_ports)
            if "protocol" in analytics_logs.columns:
                st.write("Protocol distribution")
                st.bar_chart(analytics_logs["protocol"].astype(str).str.upper().value_counts())
            if "severity" in analytics_logs.columns:
                st.write("Threat severity distribution")
                st.bar_chart(analytics_logs["severity"].astype(str).value_counts().reindex(["LOW","MEDIUM","HIGH","CRITICAL"], fill_value=0))

            st.markdown("### Classification performance metrics")
            # Metrics require independently supplied ground-truth labels.
            truth_column = next(
                (
                    column for column in
                    ["true_label", "actual_label", "ground_truth", "expected_label"]
                    if column in analytics_logs.columns
                ),
                None
            )

            if truth_column is None:
                st.info(
                    "Accuracy, precision, recall and F1-score are not calculated "
                    "because the current security logs do not contain independently "
                    "verified ground-truth labels. Add a true_label column to a "
                    "labelled evaluation dataset to calculate these metrics."
                )
            else:
                from sklearn.metrics import (
                    accuracy_score,
                    precision_score,
                    recall_score,
                    f1_score
                )

                evaluation = analytics_logs[
                    [truth_column, "classification"]
                ].dropna().copy()

                evaluation[truth_column] = (
                    evaluation[truth_column].astype(str).str.upper().str.strip()
                )
                evaluation["classification"] = (
                    evaluation["classification"].astype(str).str.upper().str.strip()
                )

                if not evaluation.empty:
                    y_true = evaluation[truth_column]
                    y_pred = evaluation["classification"]
                    positive_labels = {"MALICIOUS", "ATTACK", "INTRUSION"}
                    binary_true = y_true.isin(positive_labels)
                    binary_pred = y_pred.isin(positive_labels)

                    p1, p2, p3, p4 = st.columns(4)
                    p1.metric(
                        "Accuracy",
                        f"{accuracy_score(y_true, y_pred) * 100:.2f}%"
                    )
                    p2.metric(
                        "Precision",
                        f"{precision_score(binary_true, binary_pred, zero_division=0) * 100:.2f}%"
                    )
                    p3.metric(
                        "Recall",
                        f"{recall_score(binary_true, binary_pred, zero_division=0) * 100:.2f}%"
                    )
                    p4.metric(
                        "F1-score",
                        f"{f1_score(binary_true, binary_pred, zero_division=0) * 100:.2f}%"
                    )
                    st.caption(
                        "Precision, recall and F1 treat MALICIOUS, ATTACK and "
                        "INTRUSION as positive classes. Ensure your ground-truth "
                        "labels use a consistent scheme."
                    )
                else:
                    st.warning("No labelled rows are available for evaluation.")

            st.download_button(
                "Download analytics source logs",
                logs.to_csv(index=False),
                "security_analytics_logs.csv",
                "text/csv",
                key="download_analytics_logs"
            )



# --------------------------------------------------
# RANDOM FOREST MODEL TRAINING AND EVALUATION
# --------------------------------------------------
with t7:
    st.subheader("Random Forest Traffic Classification")
    st.info("Upload a labelled network-traffic CSV. The required traffic features are src_ip, dst_ip, protocol, dst_port, flow_duration, packets_per_sec, bytes_per_sec plus a label column such as label or classification.")
    st.warning("The model is optional. Until you train it with a suitable labelled dataset, the application uses the existing heuristic detector.")
    dataset = st.file_uploader("Upload labelled training CSV", type=["csv"], key="ml_dataset")
    if dataset is not None:
        try:
            train_df = pd.read_csv(dataset)
            st.dataframe(train_df.head(10), use_container_width=True)
            label_col = st.selectbox("Select ground-truth label column", train_df.columns.tolist(), index=(train_df.columns.tolist().index("label") if "label" in train_df.columns else 0))
            if st.button("Train Random Forest model", type="primary"):
                with st.spinner("Training and evaluating model..."):
                    metrics = train_model(train_df, label_col)
                st.success("Random Forest model trained and saved successfully.")
                st.metric("Holdout accuracy", f"{metrics['accuracy']*100:.2f}%")
                st.write("Test rows:", metrics["test_rows"])
                st.text("Classification report\n" + metrics["report"])
                st.write("Confusion matrix (class order: " + ", ".join(metrics["classes"]) + ")")
                st.dataframe(pd.DataFrame(metrics["matrix"], index=metrics["classes"], columns=metrics["classes"]))
                st.write("Global feature importance")
                st.bar_chart(pd.Series(metrics["importance"]).sort_values(ascending=False))
        except Exception as e:
            st.error(f"Dataset/training error: {e}")
    if model_exists():
        st.success("A trained Random Forest model is available and will be used for new traffic simulations.")
    else:
        st.caption("No trained model found yet. Current classification remains heuristic-based.")

# --------------------------------------------------
# THREAT ALERT MANAGEMENT
# --------------------------------------------------
with t8:
    st.subheader("Threat Alert Management")
    alerts = get_alerts()
    if alerts.empty:
        st.info("No threat alerts yet. Run traffic simulations to create alerts.")
    else:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total alerts", len(alerts))
        c2.metric("Open", int((alerts["status"] == "OPEN").sum()))
        c3.metric("High", int((alerts["severity"] == "HIGH").sum()))
        c4.metric("Critical", int((alerts["severity"] == "CRITICAL").sum()))
        st.dataframe(alerts, use_container_width=True)
        choices = list(alerts.index[alerts["status"].astype(str).str.upper() == "OPEN"])
        if choices:
            selected_alert = st.selectbox("Select an open alert to acknowledge", choices, format_func=lambda i: f"{alerts.loc[i, 'severity']} | {alerts.loc[i, 'src_ip']} | {alerts.loc[i, 'timestamp_utc']}")
            if st.button("Acknowledge selected alert"):
                alerts.loc[selected_alert, "status"] = "ACKNOWLEDGED"
                save_alerts(alerts)
                st.success("Alert acknowledged.")
                st.rerun()
        st.download_button("Download threat alerts", alerts.to_csv(index=False), "threat_alerts.csv", "text/csv")
    st.divider()
    st.subheader("Adaptive firewall recommendations")
    logs_for_adaptation = get_logs()
    recommendations = adaptive_recommendations(logs_for_adaptation, threshold=3)
    st.caption("Recommendations are generated when the same source IP has at least three SUSPICIOUS or MALICIOUS events. No real firewall changes are made.")
    if recommendations.empty:
        st.info("No repeated suspicious source IP has reached the recommendation threshold yet.")
    else:
        st.dataframe(recommendations, use_container_width=True)
        ip_to_block = st.selectbox("Choose source IP for a simulated block rule", recommendations["src_ip"].astype(str).tolist())
        if st.button("Approve simulated BLOCK rule"):
            current = load_rules()
            rule_name = f"Adaptive_Block_{ip_to_block}"
            if not any(r.get("name") == rule_name for r in current):
                current.append({"name": rule_name, "protocol": "ANY", "dst_port": "ANY", "src_ip": ip_to_block, "action": "BLOCK", "priority": 1})
                save_rules(sorted(current, key=lambda x: int(x["priority"])))
                st.success("Simulated adaptive BLOCK rule added. It affects only future simulator decisions.")
                st.rerun()
            else:
                st.warning("An adaptive rule for this IP already exists.")
