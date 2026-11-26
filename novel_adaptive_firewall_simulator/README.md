# Novel Adaptive Firewall and Explainable Intrusion Response Simulator

## Scope
A virtual simulation aligned with the four PPT modules:
1. Firewall Policy Configuration
2. Network Traffic Classification
3. Adaptive Threat Response Simulation
4. Security Analytics and Performance Evaluation

It does NOT capture live packets, change Windows/Linux firewall settings, or block real connections.

## Windows / PowerShell setup
```powershell
cd path\to\novel_adaptive_firewall_simulator
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```
If activation is blocked:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```
Open the localhost URL printed in the terminal (usually http://localhost:8501).

## First run
1. Inspect Firewall Policies.
2. In Traffic Simulator, click Analyze traffic and simulate response.
3. Inspect Dashboard and Security Logs.
4. In Cryptography, encrypt logs using AES-256-GCM.

## CSV columns
`src_ip,dst_ip,protocol,dst_port,flow_duration,packets_per_sec,bytes_per_sec`
For CICIDS2017, map its actual columns into this schema in a preprocessing step; column names and labels will not match automatically.

## Current implementation status
Implemented: editable JSON firewall rules, sample traffic, transparent heuristic classification, simulated ALLOW/BLOCK/ALERT actions, CSV logs, dashboard, AES-256-GCM log encryption.
Not implemented yet: trained ML classifier, SHAP explanations, live packet capture, real firewall enforcement, production key management.
The detector is a baseline heuristic, NOT Random Forest or a trained ML model. Do not report ML accuracy until a model has been trained and evaluated.
The demo saves the AES key locally for learning only. In a real deployment, store keys separately and securely.

## Next development stages
1. Run and test the starter.
2. Prepare and map a labeled network dataset.
3. Train/test a classifier; report accuracy, precision, recall, F1 and confusion matrix.
4. Add SHAP explanations for the trained model.
5. Improve and test adaptive policy logic.
6. Add authenticated decryption/verification and safer key management.
7. Capture screenshots and document test cases/results.
