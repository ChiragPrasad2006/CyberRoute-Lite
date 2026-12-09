# CyberRoute Lite — ML-Based Network Intrusion Detection & Cisco Packet Tracer Integration

**CyberRoute Lite** is a lightweight, full-stack Network Intrusion Detection System (NIDS) built for the **VTU Computer Networks & Security (CNS)** academic project. It pairs a **Cisco Packet Tracer** enterprise network simulation with a **Flask + scikit-learn Random Forest** web application that inspects CIC-IDS2017-schema network flow captures, classifies traffic into `BENIGN`, `DoS`, `PortScan`, and `BruteForce`, logs security alerts to SQLite, and guides Layer-2/Layer-3 mitigation using Cisco IOS Port Security and Extended ACLs.

---

## Folder Structure

```text
cyberroute_lite/
├── app.py                          # Flask backend API & ML inference engine (/api/analyze, etc.)
├── db_init.py                      # SQLite schema initializer (analysis_runs, security_alerts)
├── generate_dataset.py             # Generates CIC-IDS2017-schema training & sample CSVs
├── generate_pt_demo.py             # Generates 250-row Cisco Packet Tracer topology capture CSV
├── train_model.py                  # Trains & serializes RandomForestClassifier to models/
├── requirements.txt                # Python dependencies (flask, pandas, numpy, scikit-learn, joblib)
├── CISCO_PACKET_TRACER_GUIDE.md    # Step-by-step .pkt build, IOS CLI, and Simulation walkthrough
├── README.md                       # Project documentation & VTU CNS Viva Cheat Sheet
├── data/
│   ├── cicids2017_train.csv        # 8,000-row balanced training dataset
│   ├── sample_network_traffic.csv  # 300-row quick-test sample dataset
│   └── packet_tracer_capture.csv   # 250-row Packet Tracer topology capture (192.168.10.0/24 & .20.0/24)
├── database/
│   └── cyberroute.db               # SQLite database storing analysis runs & alerts
├── models/
│   └── rf_ids_model.joblib         # Trained Random Forest model & feature schema artifact
├── static/
│   ├── css/style.css               # Dashboard styling
│   └── js/dashboard.js             # Charting, upload, and alert table interactivity
└── templates/
    └── index.html                  # CyberRoute Lite web dashboard
```

---

## 3-Step Setup & Run

1. **Install dependencies**:
   ```bash
   cd cyberroute_lite
   pip install -r requirements.txt
   ```

2. **(Optional) Regenerate data & retrain model** *(already pre-built in `data/` and `models/`)*:
   ```bash
   python generate_dataset.py
   python train_model.py
   python generate_pt_demo.py
   ```

3. **Start the CyberRoute Lite web server**:
   ```bash
   python app.py
   ```
   Open **`http://127.0.0.1:5000`** in your browser and upload `data/packet_tracer_capture.csv` (or click **Analyze Sample Traffic**).

---

## End-to-End Workflow

1. **Simulate Topology in Cisco Packet Tracer**: Follow [CISCO_PACKET_TRACER_GUIDE.md](CISCO_PACKET_TRACER_GUIDE.md) to connect `Server0` (`192.168.10.10`) and `IDS-Monitor-PC` (`192.168.10.20`) on `192.168.10.0/24` with `User-PC1` (`192.168.20.10`), `User-PC2` (`192.168.20.11`), and `Attacker-Laptop` (`192.168.20.99`) on `192.168.20.0/24` via `Router0`.
2. **Generate Topology Flow Capture**: `generate_pt_demo.py` produces `data/packet_tracer_capture.csv` (250 flows) matching the exact 10 behavioral features used by `train_model.py` (`Destination_Port`, `Protocol`, `Flow_Duration`, `Total_Fwd_Packets`, `Total_Bwd_Packets`, `Packet_Length_Mean`, `Flow_Bytes_s`, `Flow_Packets_s`, `SYN_Flag_Count`, `ACK_Flag_Count`).
3. **Detect Threats via ML (`POST /api/analyze`)**: `app.py` validates the CSV, runs `RandomForestClassifier` inference, maps severities (`DoS`/`BruteForce` -> `High`, `PortScan` -> `Medium`, `BENIGN` -> `Normal`), persists runs and alerts to `database/cyberroute.db`, and flags `192.168.20.99` as the primary threat source.
4. **Enforce Cisco IOS Mitigation**: Apply **Extended ACL 101** on `Router0` (`Gig0/1` inbound) and **Port Security** on `Switch1` to drop subsequent packets from `192.168.20.99`.

---

## VTU CNS Viva Cheat Sheet

| CNS Syllabus Topic | How It Maps to CyberRoute Lite | Key Viva Talking Points |
| :--- | :--- | :--- |
| **TCP vs. UDP Headers** | `Protocol` (`6` = TCP, `17` = UDP) and `SYN_Flag_Count` / `ACK_Flag_Count` in flow features | TCP is connection-oriented (3-way handshake, flags, ports 80/443/22/21); UDP is connectionless & lightweight (DNS port 53). |
| **3-Way Handshake & SYN Flood (DoS)** | `DoS` class: `192.168.20.99` -> `192.168.10.10:80` with high `SYN_Flag_Count` and near-zero `ACK_Flag_Count` | Normal TCP completes `SYN -> SYN-ACK -> ACK`. A SYN flood sends rapid `SYN` packets without completing `ACK`, exhausting server half-open connection tables. |
| **Port Scanning** | `PortScan` class: sequential TCP `SYN` probes across ports `20`–`1024` with tiny `Flow_Duration` & 40–64B packets | Reconnaissance phase where an attacker probes open ports/services before launching targeted exploits. |
| **Brute-Force Attacks** | `BruteForce` class: repeated TCP connections to `Server0` on SSH (`22`) and FTP (`21`) | Automated credential guessing against authentication services; mitigated via strong passwords, rate-limiting, and IDS alerting. |
| **Access Control Lists (ACLs)** | Extended `ACL 101` on `Router0` (`Gig0/1` inbound): `deny ip host 192.168.20.99 192.168.10.0 0.0.0.255` | Extended ACLs filter by **Source IP, Destination IP, Protocol, and Port**. Placed closest to the source (`Gig0/1 in`) to stop attack traffic before it crosses the router. |
| **Switch Port Security (Layer 2)** | `Switch1` (`Fa0/2`–`Fa0/4`): `switchport port-security maximum 1`, `violation restrict` | Prevents MAC flooding and unauthorized rogue devices from plugging into access ports. |
| **Random Forest ML Classification** | `RandomForestClassifier(n_estimators=100)` trained in `train_model.py` on 10 behavioral flow features | Ensemble of 100 decision trees using majority voting; robust to noisy flow metrics and avoids overfitting without relying on IP addresses (`Src_IP`/`Dst_IP` dropped during training). |
| **UN SDGs Alignment** | **SDG 9** (Industry, Innovation & Infrastructure) & **SDG 16** (Peace, Justice & Strong Institutions) | **SDG 9**: Builds resilient, secure network infrastructure. **SDG 16**: Protects digital institutions against cyberattacks and unauthorized access. |
