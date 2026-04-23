# P4-DL Shield: A Hybrid P4 + Machine Learning Framework for LDDoS Detection in SDN

## Overview

P4-DL Shield is a real-time detection and mitigation framework designed to protect Software-Defined Networks (SDN) against Low-Rate Distributed Denial-of-Service (LDDoS) and control-plane attacks. The system combines programmable data-plane capabilities using P4 with a machine learning–based controller to enable fast, adaptive, and scalable network defense.

The data plane performs in-switch validation, feature extraction, and initial filtering, while the control plane applies deep learning to classify traffic and dynamically enforce mitigation policies.

---

## Key Features

* In-switch MAC/IP spoof detection
* Flow-level feature extraction in the data plane
* Digest-based telemetry export to controller
* Deep Neural Network (DNN) for traffic classification
* Dynamic mitigation using P4Runtime
* Real-time attack detection and response
* Multi-controller SDN architecture
* Integration of system-level telemetry (CPU, memory, I/O)

---

## System Architecture

The framework follows a hybrid architecture:

* **Data Plane (P4 Switches)**

  * Parses Ethernet, IPv4, TCP, UDP, and ARP headers
  * Performs spoof detection using match-action tables
  * Extracts flow-level features
  * Generates and exports compact digests

* **Control Plane (Python Controller)**

  * Receives and processes digests
  * Augments features with system telemetry
  * Uses a trained DNN model for classification
  * Installs mitigation rules in switches

---

## Repository Structure

```
p4-dl-shield-lddos-sdn/
├── ddos_detect.p4              # Main P4 program (parser, match-action tables, digests)
├── topo.py                     # Mininet topology setup (4 switches, 2 controllers, 8 hosts)
├── build/                      # Compiled P4 artifacts (JSON)
│   └── ddos_detect.json
├── p4src/
│   └── build/
│       └── s1.json
├── controller/
│   ├── ddos_ml_ctrl.py         # Main controller: gRPC setup, rule installation, orchestration
│   ├── digest_handler.py       # Decodes P4 digests and builds feature vectors
│   ├── dnn_model.py            # DNN architecture definition and inference wrapper
│   ├── policy_manager.py       # Installs/removes mitigation rules via P4Runtime
│   ├── system_monitor.py       # Background thread collecting CPU, memory, I/O telemetry
│   ├── utils.py                # Feature normalization, encoding, formatting helpers
│   └── combine_logs.py         # Merges flow logs with system telemetry for offline analysis
├── models/
│   └── ddos_dnn.pth            # Pre-trained DNN model weights
├── logs/                       # Runtime logs and prediction records
├── results/                    # Evaluation results and plots
├── RTT_and_PACKET_LOSS_Comparision.ipynb  # Analysis notebook
├── experiment_attack.txt       # Attack experiment commands and notes
└── requirements.txt
```

---


## Network Topology

* 2 Controllers
* 4 P4Runtime switches (BMv2)
* 8 hosts (2 per switch)
* Linear topology: `s1 — s2 — s3 — s4`

---

## Requirements

### System Requirements

* Ubuntu/Linux environment
* Python 3.8+
* Mininet
* BMv2 (`simple_switch_grpc`)
* P4 compiler (`p4c`)

---

## Setup Instructions

### 1. Clone the repository

```
git clone <repo-url>
cd p4-dl-shield-lddos-sdn
```

### 2. Install Python dependencies

```
pip3 install -r requirements.txt
```
## Compiling the P4 Program

If you need to recompile the P4 source:

```bash
p4c --target bmv2 --arch v1model \
    --p4runtime-files build/ddos_detect.p4info.txt \
    -o build/ddos_detect.json \
    ddos_detect.p4
```

---

## Running the Framework

### Step 1 — Launch the Mininet Topology

Open a terminal and start the SDN testbed:

```bash
sudo python3 topo.py
```

This will:
- Spin up 4 BMv2 `simple_switch_grpc` instances (s1–s4) on gRPC ports 50051–50054
- Create 8 hosts (h1–h8) across subnet segments `10.0.<i>.0/24`
- Assign controller c0 (`127.0.0.1:6653`) to s1/s2 and c1 (`127.0.0.1:6654`) to s3/s4

### Step 2 — Start the ML-Enabled Controller

In a second terminal:

```bash
python3 controller/ddos_ml_ctrl.py
```

The controller will:
- Connect to all switches over gRPC
- Install forwarding, spoof protection, and ARP rules
- Load the pre-trained DNN from `models/ddos_dnn.pth`
- Begin listening for flow digests from the data plane

### Step 3 — Generate Traffic

From the Mininet CLI, run benign or attack traffic:

```bash
# Connectivity test
mininet> pingall

# Benign traffic
mininet> iperf h1 h8

```
See `experiment_attack.txt` for the full list of tested attack commands.

### Step 4 — Monitor and Analyze

Logs are written to `logs/` and system telemetry to `logs/system_profile.csv`. Open the notebook for RTT and packet loss analysis:

```bash
jupyter notebook RTT_and_PACKET_LOSS_Comparision.ipynb
```

---

## Workflow

1. Packets enter the P4 switch
2. Spoof detection and feature extraction are performed
3. Feature digests are sent to the controller
4. The DNN model classifies traffic as benign or malicious
5. If malicious, mitigation rules are installed in the switch
6. Subsequent packets are blocked or rate-limited

---

## Experimental Results

* Validation Accuracy: 96.46%
* ROC-AUC: 0.9926
* Near-zero packet loss after mitigation

---
## Network Performance

With mitigation enabled, the framework achieves:

- **RTT** maintained below 10 ms at low–moderate attack rates (vs. 1200+ ms without mitigation)
- **Packet loss** reduced to < 0.5% across all tested attack rates
- **Controller CPU** consistently below 2%; memory stable around 26%

---

## Datasets

The model was trained on SDN telemetry collected from the Mininet–BMv2 testbed and validated on:

- **CICDDoS2019** — [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ddos-2019.html)
- **IEEE SDN–SlowRate** — [IEEE DataPort](https://ieee-dataport.org/documents/sdn-slowrate-ddos-dataset)
- **LR–HR DDoS 2024** — [Kaggle](https://www.kaggle.com/datasets/abdussalamahmed/lr-hr-ddos-2024-dataset-for-sdn-based-networks)

---


