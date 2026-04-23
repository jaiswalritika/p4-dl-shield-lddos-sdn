#!/usr/bin/env python3
"""
policy_manager.py — installs mitigation rules for malicious flows

"""

def apply_mitigation(sw_conn, src_ip, dst_ip, proto, sport, dport):
    try:
        p4info_helper = getattr(sw_conn, "p4info_helper", None)
        if not p4info_helper:
            raise AttributeError("Switch connection missing p4info_helper reference")

        entry = p4info_helper.buildTableEntry(
            table_name="MyIngress.flow_guard",
            match_fields={
                "hdr.ipv4.srcAddr": src_ip,
                "hdr.ipv4.dstAddr": dst_ip,
                "hdr.ipv4.protocol": proto,
                "meta.feat.sport": sport,
                "meta.feat.dport": dport,
            },
            action_name="MyIngress.drop",
            action_params={}
        )
        sw_conn.WriteTableEntry(entry)
        print(f"[Policy] Blocked {src_ip}->{dst_ip}:{dport}")

    except Exception as e:
        print(f"[Policy] Failed to apply mitigation: {e}")