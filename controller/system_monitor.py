#!/usr/bin/env python3
"""
system_monitor.py — collects CPU, memory, and network I/O stats

"""

import psutil
import csv
import time
import os
import argparse
import threading

def monitor_system(log_path="logs/system_profile.csv", interval=2):
    """Continuously collect CPU, memory, and network I/O stats."""
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    newfile = not os.path.exists(log_path)

    with open(log_path, "a", newline="") as f:
        writer = csv.writer(f)
        if newfile:
            writer.writerow([
                "timestamp", "cpu%", "mem%", "tx_bytes", "rx_bytes",
                "packets_sent", "packets_recv"
            ])
        while True:
            ts = int(time.time())
            cpu = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory().percent
            net = psutil.net_io_counters()
            writer.writerow([
                ts, cpu, mem,
                net.bytes_sent, net.bytes_recv,
                net.packets_sent, net.packets_recv
            ])
            f.flush()
            time.sleep(interval)

def start_monitor_thread(interval=2, log_path="logs/system_profile.csv"):
    """Launch system monitor as a daemon thread (for controller use)."""
    t = threading.Thread(target=monitor_system, args=(log_path, interval), daemon=True)
    t.start()
    print(f"[SystemMonitor] Started background profiler thread → {log_path}")
    return t

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="System resource monitor")
    parser.add_argument("--interval", type=int, default=2,
                        help="Sampling interval in seconds")
    parser.add_argument("--log", type=str, default="logs/system_profile.csv",
                        help="Path to CSV log file")
    args = parser.parse_args()

    print(f"[SystemMonitor] Logging every {args.interval}s → {args.log}")
    monitor_system(args.log, args.interval)
