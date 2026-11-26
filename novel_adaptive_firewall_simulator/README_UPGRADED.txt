NOVEL ADAPTIVE FIREWALL AND EXPLAINABLE INTRUSION RESPONSE SIMULATOR
UPGRADED BUILD - 19 NOVEMBER 2026

INSTALLATION (Windows PowerShell)
1. Extract this ZIP. Open the extracted project folder in VS Code.
2. Create environment: python -m venv .venv
3. Activate: .\.venv\Scripts\Activate.ps1
4. Install: python -m pip install -r requirements.txt
5. Run: streamlit run app.py

NEW FEATURES
- Detailed decision explanations and severity labels (LOW/MEDIUM/HIGH/CRITICAL).
- Optional Random Forest training from a labelled CSV in the ML Model tab.
- When a saved model exists, it is used for new simulations; otherwise the heuristic detector is used.
- Advanced analytics: top suspicious source IPs, destination ports, protocols and severity.
- Threat alert records with OPEN/ACKNOWLEDGED status and CSV download.
- Adaptive policy recommendations after at least 3 suspicious/malicious events from the same source IP. Approved rules affect only simulator decisions.
- Existing firewall policies, traffic simulator, security logs and AES-256-GCM functionality are retained.

LABELLED DATASET FORMAT
The uploaded CSV should contain these feature columns (or the app's equivalent defaults):
protocol, dst_port, flow_duration, packets_per_sec, bytes_per_sec, and a label column.
Example labels: BENIGN, SUSPICIOUS, MALICIOUS. Use a trustworthy labelled dataset and ensure labels match your feature definitions.
At least 10 rows and 2 classes are required; larger balanced datasets are strongly recommended.

IMPORTANT LIMITATIONS
- This is a virtual educational simulator. It does not capture live packets or modify the operating-system firewall.
- No trained model is bundled. Do not claim Random Forest classification is active until you upload labelled data and successfully train it.
- The heuristic fallback is a demonstration rule-based classifier, not machine learning.
- Model confidence is shown as a score, not a calibrated probability of attack.
- Adaptive recommendations are based on repeated events in the local CSV log and require administrator approval.
- AES key files are generated at runtime. Keep the key secure; losing it prevents decryption.

TESTING
After starting the app, run Demo Traffic, inspect the simulation results, then check Security Analytics and Threat Alerts. Train a model only after obtaining a labelled dataset.
