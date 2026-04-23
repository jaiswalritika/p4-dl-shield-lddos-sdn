#!/usr/bin/env python3
# combine_logs.py
import pandas as pd
import os
import glob
import argparse
from datetime import datetime

parser = argparse.ArgumentParser()
parser.add_argument("--ml", default="logs/ml_predictions.csv")
parser.add_argument("--sysglob", default="/tmp/*_sysmon.csv")
parser.add_argument("--out", default="dataset_combined.csv")
args = parser.parse_args()

if not os.path.exists(args.ml):
    print("ML predictions file not found:", args.ml)
    raise SystemExit(1)

print("Loading ML predictions:", args.ml)
ml = pd.read_csv(args.ml)

# read all host system monitors and keep latest metrics per host timestamp
sys_files = glob.glob(args.sysglob)
host_stats = {}
for sf in sys_files:
    try:
        df = pd.read_csv(sf)
        # assume header: timestamp,cpu%,mem%,tx_bytes,rx_bytes,packets_sent,packets_recv
        # convert timestamp to int if needed
        df = df.dropna()
        df['timestamp'] = df['timestamp'].astype(int)
        host = os.path.basename(sf).split('_')[0]  # h11_sysmon.csv -> h11
        host_stats[host] = df
    except Exception as e:
        print("Warning reading", sf, e)

# helper to find nearest host sys stat for the current timestamp
def get_nearest(hostdf, t):
    # hostdf['timestamp'] sorted? ensure sorted
    hostdf = hostdf.sort_values('timestamp')
    idx = (hostdf['timestamp'] - t).abs().idxmin()
    return hostdf.loc[idx]

# We'll merge CPU/mem from controller system_profile (if present) as fallback
controller_sys = None
if os.path.exists("logs/system_profile.csv"):
    controller_sys = pd.read_csv("logs/system_profile.csv")
    controller_sys['timestamp'] = controller_sys['timestamp'].astype(int)
    controller_sys = controller_sys.sort_values('timestamp')

def find_controller_stats(t):
    if controller_sys is None:
        return {}
    idx = (controller_sys['timestamp'] - t).abs().idxmin()
    row = controller_sys.loc[idx]
    return {'ctrl_cpu': row['cpu%'], 'ctrl_mem': row['mem%'], 'ctrl_tx': row['tx_bytes'], 'ctrl_rx': row['rx_bytes']}

# Build merged rows
out_rows = []
for _, r in ml.iterrows():
    # ml entries may not have timestamp; try to use current time or skip
    t = r.get('timestamp', None)
    if pd.isna(t):
        t = int(datetime.now().timestamp())
    else:
        t = int(t)
    # identify source host name by src_ip: e.g., 10.0.1.1 -> h11
    sip = str(r['src_ip'])
    parts = sip.split('.')
    host = f"h{parts[2]}{parts[3]}" if len(parts) >= 4 else None
    host_row = {}
    if host in host_stats:
        nearest = get_nearest(host_stats[host], t)
        host_row = {
            'host_cpu': nearest['cpu%'],
            'host_mem': nearest['mem%'],
            'host_tx_bytes': nearest['tx_bytes'],
            'host_rx_bytes': nearest['rx_bytes']
        }
    else:
        host_row = {'host_cpu': None, 'host_mem': None, 'host_tx_bytes': None, 'host_rx_bytes': None}

    ctrl = find_controller_stats(t)
    merged = r.to_dict()
    merged.update(host_row)
    merged.update(ctrl)
    out_rows.append(merged)

out_df = pd.DataFrame(out_rows)
out_df.to_csv(args.out, index=False)
print("Saved merged dataset to", args.out)
