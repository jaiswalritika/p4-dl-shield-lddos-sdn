#!/usr/bin/env python3

import argparse, os, random
import numpy as np, pandas as pd, torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset, WeightedRandomSampler
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from sklearn.metrics import classification_report, roc_auc_score, confusion_matrix
import matplotlib.pyplot as plt

# ------------------------------------------------------
# CLI args
# ------------------------------------------------------
parser = argparse.ArgumentParser()
parser.add_argument("--csv", required=True)
parser.add_argument("--epochs", type=int, default=30)
parser.add_argument("--batch", type=int, default=256)
parser.add_argument("--valsplit", type=float, default=0.2)
args = parser.parse_args()

# ------------------------------------------------------
# Seed + device
# ------------------------------------------------------
SEED = 42
random.seed(SEED); np.random.seed(SEED)
torch.manual_seed(SEED); torch.cuda.manual_seed_all(SEED)
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
print(f"Using device: {device}")

# ------------------------------------------------------
# Load dataset
# ------------------------------------------------------
df = pd.read_csv(args.csv).fillna(0)
print(f"Dataset loaded: {df.shape}")

# Drop label-leaking columns
df = df.drop(columns=["FlowID","Timestamp"], errors="ignore")
print(f"Dataset loaded after dropping: {df.shape}")

features = [
    "DeviceID","IP_Src","IP_Dst","Mac_Src","Mac_Dst",
    "Port_Src","Port_Dst","Protocol",
    "Bytes","Packets","Life",
    "cpu","mem","tx","rx"
]
target = "Label"

cat_cols = ["DeviceID","IP_Src","IP_Dst","Mac_Src","Mac_Dst",
            "Port_Src","Port_Dst","Protocol"]
num_cols = ["Bytes","Packets","Life","cpu","mem","tx","rx"]

# Encode categoricals
for col in cat_cols:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col].astype(str))

# Split dataset first (no scaling leakage)
X_train, X_val, y_train, y_val = train_test_split(
    df[features], df[target], test_size=args.valsplit, stratify=df[target], random_state=SEED
)

# Scale numeric columns within train/val only
scaler = StandardScaler()
X_train[num_cols] = scaler.fit_transform(X_train[num_cols])
X_val[num_cols]   = scaler.transform(X_val[num_cols])

X_train = X_train.astype(np.float32).values
X_val   = X_val.astype(np.float32).values
y_train = y_train.astype(np.float32).values
y_val   = y_val.astype(np.float32).values

# ------------------------------------------------------
# Model definition
# ------------------------------------------------------
class DDoS_DNN(nn.Module):
    def __init__(self, input_dim=15):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 128),
            nn.BatchNorm1d(128), nn.ReLU(), nn.Dropout(0.5),
            nn.Linear(128, 64),
            nn.BatchNorm1d(64), nn.ReLU(), nn.Dropout(0.5),
            nn.Linear(64, 1)
        )
    def forward(self, x): return self.net(x).squeeze(1)

# ------------------------------------------------------
# Dataloaders + balancing
# ------------------------------------------------------
cls = np.unique(y_train)
weights = compute_class_weight('balanced', classes=cls, y=y_train)
sample_weights = np.array([weights[int(t)] for t in y_train])
sampler = WeightedRandomSampler(sample_weights, len(sample_weights))

train_ds = TensorDataset(torch.tensor(X_train), torch.tensor(y_train))
val_ds   = TensorDataset(torch.tensor(X_val), torch.tensor(y_val))
train_loader = DataLoader(train_ds, batch_size=args.batch, sampler=sampler)
val_loader   = DataLoader(val_ds, batch_size=args.batch)

# ------------------------------------------------------
# Train
# ------------------------------------------------------
model = DDoS_DNN(input_dim=15).to(device)
criterion = nn.BCEWithLogitsLoss(pos_weight=torch.tensor(weights[0]/weights[1]).to(device))
optimizer = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-4)
scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, factor=0.5, patience=3)

best_val = float("inf"); patience, counter = 5, 0

for epoch in range(1, args.epochs+1):
    # ---- Train ----
    model.train(); tot_loss = 0
    for xb, yb in train_loader:
        xb, yb = xb.to(device), yb.to(device)
        optimizer.zero_grad()
        loss = criterion(model(xb), yb)
        loss.backward(); optimizer.step()
        tot_loss += loss.item() * len(yb)
    train_loss = tot_loss / len(train_loader.dataset)

    # ---- Validate ----
    model.eval(); vloss = 0
    with torch.no_grad():
        for xb, yb in val_loader:
            xb, yb = xb.to(device), yb.to(device)
            vloss += criterion(model(xb), yb).item() * len(yb)
    val_loss = vloss / len(val_loader.dataset)
    scheduler.step(val_loss)

    print(f"Epoch {epoch:02d} | TrainLoss {train_loss:.5f} | ValLoss {val_loss:.5f}")

    if val_loss < best_val:
        best_val, counter = val_loss, 0
        torch.save(model.state_dict(), "models/ddos_dnn.pth")
    else:
        counter += 1
        if counter >= patience:
            print("Early stopping triggered")
            break

# ------------------------------------------------------
# Evaluate
# ------------------------------------------------------
model.load_state_dict(torch.load("models/ddos_dnn.pth"))
model.eval()
y_true, y_pred, y_prob = [], [], []
with torch.no_grad():
    for xb, yb in val_loader:
        xb = xb.to(device)
        probs = torch.sigmoid(model(xb)).cpu().numpy()
        preds = (probs >= 0.5).astype(int)
        y_true.extend(yb.numpy()); y_pred.extend(preds); y_prob.extend(probs)

auc = roc_auc_score(y_true, y_prob)
report = classification_report(y_true, y_pred, digits=4)
print("\nValidation Results")
print(report)
print(f"ROC-AUC: {auc:.4f}")

plt.figure(figsize=(6,4))
plt.hist(y_prob, bins=30, color="skyblue", edgecolor="k")
plt.title("Predicted Probability Distribution")
plt.xlabel("Predicted Probability"); plt.ylabel("Count")
plt.show()

print("Model saved → models/ddos_dnn.pth")
