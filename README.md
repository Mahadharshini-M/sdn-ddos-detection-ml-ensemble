# Intelligent DDoS Attack Detection in Software Defined Networks Using Ensemble Learning

## Project Overview
This project presents an intelligent, lightweight, and explainable DDoS attack detection system for Software Defined Networks (SDN). The system monitors OpenFlow switch traffic via a Ryu SDN controller, extracts flow-level statistics, applies data preprocessing and feature selection, and uses a Voting Ensemble (Decision Tree, Random Forest, K-Nearest Neighbors) to classify network flows in real-time as **NORMAL** or **DDoS ATTACK**.

---

## 1. System Architecture

```text
                 SDN ENVIRONMENT
                       ↓
              Mininet Topology (h1, h2, h3, s1)
                       ↓
                 OpenFlow 1.3 Switch
                       ↓
                 Ryu Controller (Port 6653)
                       ↓
            Flow Statistics Collection (OFPFlowStatsRequest)
                       ↓
              Feature Extraction (Rates, Durations, Byte counts)
                       ↓
              Data Preprocessing & Scaling
                       ↓
               Feature Selection (SelectKBest / Feature Importance)
                       ↓
          ┌────────────┼────────────┐
          ↓            ↓            ↓
    Decision Tree  Random Forest   KNN
          └────────────┼────────────┘
                       ↓
              Voting Ensemble (Soft/Hard Voting)
                       ↓
              DDoS Classification
                  ↙          ↘
             NORMAL        DDOS
                  ↘          ↙
                    ↓
               Web Dashboard
```

---

## 2. Directory Structure

```text
project/
├── sdn/
│   ├── topology.py             # Mininet 3-host 1-switch topology definition
│   └── traffic_generator.py    # Safe normal & controlled DDoS traffic script
├── controller/
│   └── ryu_controller.py       # Ryu OpenFlow 1.3 switch & flow statistics monitor
├── data/
│   ├── raw/                    # Collected raw CSV flow statistics
│   └── processed/              # Scaled and preprocessed training datasets
├── ml/
│   ├── preprocessing.py        # Cleaning, encoding, scaling pipeline
│   ├── feature_selection.py    # Feature selection & correlation
│   ├── train_models.py         # Individual DT, RF, KNN training
│   ├── ensemble_model.py       # Voting ensemble classifier
│   └── evaluate.py             # Metrics, confusion matrix, ROC
├── models/                     # Saved model artifacts (.joblib)
├── backend/
│   ├── main.py                 # FastAPI backend server
│   └── requirements.txt        # Python package dependencies
├── results/                    # Generated charts & evaluation metrics
└── README.md                   # Project documentation
```

---

## 3. Step 1: SDN Environment Setup & Flow Collection

### Step 1.1: Start Ryu Controller
```bash
ryu-manager controller/ryu_controller.py
```

### Step 1.2: Launch Mininet Topology
```bash
sudo python3 sdn/topology.py
```

### Step 1.3: Generate Controlled Traffic
- Normal traffic:
  ```bash
  python3 sdn/traffic_generator.py --mode normal --target 10.0.0.3 --duration 30
  ```
- Controlled DDoS flooding traffic:
  ```bash
  python3 sdn/traffic_generator.py --mode ddos --target 10.0.0.3 --duration 30 --rate 300
  ```
