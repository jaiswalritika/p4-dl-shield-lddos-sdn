#!/usr/bin/env python3
"""
digest_handler.py — parses feature_digest_t from P4 and runs DNN inference

"""

from dnn_model import predict_flow
from policy_manager import apply_mitigation
from utils import append_csv_row, get_latest_system_stats

ENABLE_MITIGATION = True

def handle_digest(digest_msg, sw_conn, model, device):
    """Process digest from switch -> run DNN -> take mitigation if needed."""
    try:
        for data in digest_msg.data:
            values = [int(v) for v in data.struct.members]
            if len(values) < 7:
                print("[Digest] Unexpected payload length:", len(values))
                continue

            device_id, src_ip, dst_ip, proto, sport, dport, tag = values

            # utils.get_latest_system_stats() already returns:
            # [cpu_norm, mem_norm, tx_MB, rx_MB]
            sys_metrics = get_latest_system_stats()

            # Keep total feature size aligned with model input_dim=15
            # 7 base features + 4 padding + 4 system metrics = 15
            features = [
                device_id, src_ip, dst_ip, proto, sport, dport, tag,
                0, 0, 0, 0,
                *sys_metrics
            ]

            label, prob = predict_flow(model, device, features)

            append_csv_row(
                "logs/ml_predictions.csv",
                [device_id, src_ip, dst_ip, proto, sport, dport, tag,
                 *sys_metrics, prob, label]
            )

            if label == 1:
                if ENABLE_MITIGATION:
                    apply_mitigation(sw_conn, src_ip, dst_ip, proto, sport, dport)
                print(f"[ML] Attack flow {src_ip}->{dst_ip}:{dport} prob={prob:.3f}")
            else:
                print(f"[ML] Normal flow {src_ip}->{dst_ip}:{dport} prob={prob:.3f}")

    except Exception as e:
        print(f"[DigestHandler] Error parsing digest: {e}")