# OT/ICS Modbus TCP Security Monitor & Anomaly Detection Engine

[![Security Standard](https://img.shields.io/badge/Compliance-ISA%2FIEC%2062443%20%7C%20NIST%20800--82-red.svg)](#standards-and-compliance)
[![Threat Model](https://img.shields.io/badge/Threat%20Model-MITRE%20ATT%26CK%20ICS-blue.svg)](#mitre-attck-for-ics-mapping)

An advanced network security monitoring engine specifically built for **Operational Technology (OT) and Industrial Control Systems (ICS)** networks. 

This engine implements Deep Packet Inspection (DPI) signatures and real-time statistical anomaly detection to identify industrial cyber attacks on Modbus TCP traffic (such as rogue write command injection, address reconnaissance scanning, and timing-based Denial of Service).

---

## 🏗️ Architecture and Flow

```
                      [ Industrial Control Network ]
                             
    SCADA Master (192.168.1.50)           Rogue Hacker (192.168.1.75)
            │                                      │
     (Normal Polling)                     (Attacks & Injections)
            │                                      │
            └───────────────► [ SWITCH ] ◄─────────┘
                                  │
                          (SPAN/Mirror Port)
                                  │
                                  ▼
                    ┌────────────────────────────┐
                    │ OT Security Monitor Engine │
                    ├────────────────────────────┤
                    │ • Deep Packet Inspection   │
                    │ • Statistical Z-score      │
                    │   Polling Verification     │
                    └─────────────┬──────────────┘
                                  ▼
                         [ SIEM / syslog Alert ]
```

---

## 🛡️ Detection Methodologies

Securing OT networks requires understanding the strict, repetitive polling behavior typical of industrial automation. This engine employs a dual-layered detection approach:

### 1. Deep Packet Inspection (DPI) Signature Rules
Monitors specific fields inside the Modbus Application Protocol (MBAP) header and Protocol Data Unit (PDU):
- **IP Address Access Control Lists (ACL):** Flags any transaction originating from an IP address not registered in the SCADA Master whitelist.
- **Unauthorized Write Commands:** Inspects Modbus function codes ($FC=5, 6, 15, 16$) which alter coils or holding registers (e.g., changing valve positions or motor states).
- **Out-of-Bounds Register Scan:** Flags reads/writes directed at registers outside the mapped telemetry address range (e.g., scanning database limits).

### 2. Statistical Polling Interval Anomaly Detection
Industrial polling loops are highly deterministic. A deviation in the packet transmission frequency indicates anomalous behavior, such as a Denial of Service (DoS) flood, packet replaying, or rogue PLC command flooding.

The system establishes a baseline during normal operations, learning the Mean Polling Interval ($\mu$) and Standard Deviation ($\sigma$). During runtime, it calculates the Z-Score of the time interval between consecutive packets ($x$):

$$Z = \frac{|x - \mu|}{\sigma}$$

An anomaly is declared if:
- $Z > 4.5$ (statistically significant deviation).
- The interval $x$ is shorter than $\mu$ (indicating high-frequency flooding).

---

## 🚀 Key Features

- **Protocol Inspection:** Modbus TCP packet analyzer.
- **Statistical Timing Model:** Z-score tracking detects polling rate deviations with low false-positive rates.
- **MITRE ATT&CK Mapping:** Aligns alerts to known industrial attack patterns.

---

## 💻 Installation & Usage

### 1. Running the Monitor
Execute the monitor script:
```bash
python src/anomaly_detector.py
```

### 2. Output and Alerts
The script trains its baseline on normal telemetry traffic, then processes a stream containing injected scanning, unauthorized command injection, and flood attacks:

```text
[DETECTOR INITIALIZED] Baseline trained on 100 packets.
                       Mean Polling Interval: 500.2ms, Std Dev: 11.0ms

Processing Live OT Network Stream...
Time(s) Source IP       FC      Reg     Status  Alerts / Details
----------------------------------------------------------------------------------------------------
51.00s  192.168.1.50    3       1002    [OK]    Normal Telemetry Polling
...
60.99s  192.168.1.75    3       1000    [ALARM] CRITICAL: Unauthorized IP 192.168.1.75 interacting with PLC 192.168.1.100
61.04s  192.168.1.75    3       1005    [ALARM] CRITICAL: Unauthorized IP 192.168.1.75 interacting with PLC 192.168.1.100
61.04s  192.168.1.75    3       1005    [ALARM] ANOMALY: High-frequency polling rate deviation (Interval: 50.0ms, Z-Score: 40.96)
...
70.66s  192.168.1.75    6       2005    [ALARM] CRITICAL: Rogue write command FC=6 to Reg 2005 with Val=100 from 192.168.1.75
70.66s  192.168.1.75    6       2005    [ALARM] WARNING: Out-of-bounds register access to Address 2005 (Reconnaissance Scan)
...
==========================================================
DETECTOR SUMMARY REPORT
Total Network Transactions Analyzed: 62
Total Cyber Threat Alerts Generated: 58
Security Posture: Critical Alarms Raised. Threat Contained.
==========================================================
```

---

## 🛡️ Standards and Compliance

- **ISA/IEC 62443-4-2 (Technical security requirements for IACS components):** Implements components of Network Segment Monitoring (SP-1) and User Authentication/Access control at the application layer.
- **NIST SP 800-82 (Guide to Industrial Control Systems Security):** Adheres to recommendations on implementing network anomaly detection and intrusion detection systems in industrial environments.
- **MITRE ATT&CK for ICS Mapping:**
  - *T0843 (Network Sniffing / Reconnaissance)* - Detected via out-of-bounds registry access.
  - *T0855 (Unauthorized Command Message)* - Detected via unauthorized function code write commands.
  - *T0814 (Denial of Service)* - Detected via high-frequency timing analysis.
