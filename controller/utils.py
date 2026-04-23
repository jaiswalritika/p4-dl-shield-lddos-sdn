#!/usr/bin/env python3
"""
utils.py — common helpers (CSV, IP conversions, logging, system metrics)

"""

import csv
import os
import time
import ipaddress

# ============================================================
# CSV Writing Helper
# ============================================================
def append_csv_row(file_path, row):
    """Append a new record to CSV, creating header if missing."""
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    new_file = not os.path.exists(file_path)
    with open(file_path, "a", newline="") as f:
        w = csv.writer(f)
        if new_file:
            header = [
                "device_id", "src_ip", "dst_ip", "proto", "sport", "dport",
                "tag", "cpu", "mem", "tx_MB", "rx_MB", "prob", "label"
            ]
            w.writerow(header)
        w.writerow(row)

# ============================================================
# IP and Time Utilities
# ============================================================
def ip_int_to_str(ip_int):
    """Convert IPv4 integer to dotted string."""
    return str(ipaddress.IPv4Address(ip_int))

def timestamp():
    """Return current epoch timestamp."""
    return int(time.time())

# ============================================================
# System Metric Reader (for ML feature fusion)
# ============================================================
def get_latest_system_stats(log_path="logs/system_profile.csv"):
    """
    Fetch latest [cpu_norm, mem_norm, tx_MB, rx_MB] from system_profile.csv.
    Returns [0,0,0,0] if unavailable.
    """
    try:
        if not os.path.exists(log_path):
            return [0, 0, 0, 0]

        with open(log_path, "r") as f:
            lines = f.readlines()
            if len(lines) < 2:
                return [0, 0, 0, 0]

            last = lines[-1].strip().split(",")
            cpu = float(last[1])
            mem = float(last[2])
            tx_mb = float(last[3]) / 1e6
            rx_mb = float(last[4]) / 1e6

            # Normalize CPU and memory to 0–1 range
            return [cpu / 100.0, mem / 100.0, tx_mb, rx_mb]

    except Exception as e:
        print(f"[Utils] Error reading system stats: {e}")
        return [0, 0, 0, 0]
