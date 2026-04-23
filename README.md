# P4-DL-Shield: A Hybrid P4–Deep Learning Framework for Real-Time LDDoS Detection and Mitigation in SDN

## Overview

**P4-DL-Shield** is a real-time security framework for Software-Defined Networks (SDN) that integrates a P4-programmable data plane with a deep neural network (DNN)-based control plane for detection and mitigation of Distributed Denial-of-Service (DDoS) attacks, including stealthy Low-Rate DDoS (LDDoS) variants that evade traditional threshold-based defenses.

The system runs on BMv2 software switches with a custom P4 program and a Python-based SDN controller using P4Runtime. The controller fuses in-switch flow telemetry with live system metrics, classifies traffic using a trained DNN, and dynamically enforces mitigation policies at line rate.

### Key Results

| Metric | Value |
|--------|-------|
| Validation Accuracy | 96.46% |
| ROC-AUC | 0.9926 |
| Mitigation | Line-rate via P4Runtime |
| Controller overhead | Significantly reduced via in-switch offloading |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                          Control Plane                          │
│   ┌─────────────────┐   ┌──────────────┐   ┌───────────────┐    │
│   │  Flow Telemetry │──▶│  DNN-based   │──▶│  P4Runtime    │    │
│   │    Receiver     │   │  Classifier  │   │   Enforcer    │    │
│   └─────────────────┘   └──────────────┘   └───────────────┘    │
└────────────────────────────────┬────────────────────────────────┘
                                 │ P4Runtime API
┌────────────────────────────────▼────────────────────────────────┐
│                           Data Plane                            │
│   ┌──────────────┐   ┌──────────────┐   ┌────────────────────┐  │
│   │    Spoof     │──▶│    Packet    │──▶│ Feature Extraction │  │
│   │  Detection   │   │   Tagging    │   │  + Digest Export   │  │
│   └──────────────┘   └──────────────┘   └────────────────────┘  │
│              BMv2 Switches (s1 – s2 – s3 – s4)                  │
└─────────────────────────────────────────────────────────────────┘
```

## Data Plane Features (P4)

- Parsing of Ethernet, IPv4, TCP, and UDP headers
- Flow-level feature extraction and digest export to controller
- MAC and IP spoof detection
- Packet tagging for flow classification
- Rate limiting and packet dropping at line rate
- Telemetry generation for controller-side analysis

## Control Plane Features (Controller)

- Real-time flow monitoring via P4Runtime digest API
- DNN-based traffic classification (benign vs. attack)
- Dynamic mitigation policy enforcement via P4Runtime table entries
- System telemetry fusion for improved detection context
- Logging and behavioral analysis of network flows

---

## Project Structure

```
p4-dl-shield-lddos-sdn/
│
├── build/
│   ├── ddos_detect.json              # Compiled P4 pipeline
│   └── ddos_detect.p4info.txt        # P4Info file for P4Runtime
│
├── controller/
│   ├── ddos_ml_ctrl.py               # Main controller with DNN inference
│   ├── system_monitor.py             # Live system telemetry collection
│   ├── p4runtime_lib/                # P4Runtime gRPC helper utilities
│   └── logs/                         # Controller logs
│
├── models/
│   └── ddos_dnn.pth                  # Pre-trained DNN model weights
│
├── data/
│   ├── processed/                    # Preprocessed flow feature CSVs
│   └── dataset_info/                 # Dataset sources and feature descriptions
│
├── evaluation/
│   ├── scripts/                      # Scripts to reproduce paper results
│   ├── results/                      # Output metrics (accuracy, AUC, F1)
│   └── figures/                      # ROC curve, confusion matrix, plots
│
├── topo.py                           # Mininet topology definition
├── ddos_detect.p4                    # Main P4 program
├── run.sh                            # One-command launch script
├── requirements.txt                  # Python dependencies
├── CITATION.cff                      # Citation metadata
└── LICENSE                           # License
```

---

## Requirements

### System
- Ubuntu 20.04 or 22.04
- Python 3.8 or higher
- Mininet
- BMv2 (`simple_switch_grpc`)
- P4 compiler (`p4c`)
- gRPC

### Python Dependencies
See `requirements.txt`. Key packages:
- `torch` — DNN inference
- `grpcio`, `grpcio-tools` — P4Runtime communication
- `scapy` — packet analysis
- `scikit-learn`, `pandas`, `numpy` — feature processing and evaluation
- `matplotlib`, `seaborn` — result visualization

---

## Installation

**1. Clone the repository**
```bash
git clone https://github.com/YOUR_USERNAME/p4-dl-shield-lddos-sdn.git
cd p4-dl-shield-lddos-sdn
```

**2. Create and activate a virtual environment**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**3. Install Python dependencies**
```bash
pip install -r requirements.txt
```

**4. Compile the P4 program**
```bash
p4c --target bmv2 --arch v1model ddos_detect.p4 -o build/
```

---

## Running the System

### Step 1 — Clean previous state
```bash
sudo mn -c
pkill -f simple_switch_grpc
pkill -f ddos_ml_ctrl.py
```

### Step 2 — Start Mininet topology
```bash
sudo python3 topo.py
```

### Step 3 — Start the controller (in a new terminal)
```bash
cd ~/p4-dl-shield-lddos-sdn
source .venv/bin/activate
export PYTHONPATH="$(pwd):$(pwd)/controller:$HOME/p4-protos:$PYTHONPATH"
python3 controller/ddos_ml_ctrl.py
```
Wait until the controller prints that bootstrapping is complete.

### Step 4 — Test connectivity
```bash
pingall
```

---

## Attack Simulation

DDoS attacks can be simulated using `hping3` or custom scripts from the Mininet CLI.

**High-rate SYN flood:**
```bash
h11 hping3 -S -p 80 --flood 10.0.2.1
```

**Low-rate slow attack:**
```bash
h11 hping3 -S -p 80 --interval u500000 10.0.2.1
```

---

## Performance Evaluation

### Connectivity and latency
```bash
h21 ping -c 20 10.0.2.2
```

### Reproducing paper results
```bash
python3 evaluation/scripts/evaluate.py \
  --data data/processed/test_features.csv \
  --model models/ddos_dnn.pth \
  --output evaluation/results/
```

### Generating figures
```bash
python3 evaluation/scripts/plot_results.py \
  --results evaluation/results/ \
  --output evaluation/figures/
```

Metrics measured:
- Classification accuracy and ROC-AUC
- Precision, recall, and F1-score
- Average RTT and packet loss under attack
- Throughput under normal and attack conditions
- Detection latency and controller CPU overhead

---

## Machine Learning Model

- **Architecture**: Deep Neural Network (DNN)
- **Framework**: PyTorch
- **Input**: Flow-level features extracted by the P4 data plane
- **Output**: Binary classification — benign or attack
- **Weights**: `models/ddos_dnn.pth`
- **Validation accuracy**: 96.46%
- **ROC-AUC**: 0.9926

---
