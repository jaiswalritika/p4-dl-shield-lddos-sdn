#!/usr/bin/env python3

from mininet.net import Mininet
from mininet.node import Switch
from mininet.link import TCLink
from mininet.log import setLogLevel, info
from mininet.cli import CLI

import os
import shutil
import subprocess
import time

DEFAULT_P4JSON = "build/ddos_detect.json"
BMV2_BINARY = "simple_switch_grpc"


class P4RuntimeSwitch(Switch):
    def __init__(self, name, sw_path=BMV2_BINARY, json_path=None,
                 grpc_port=None, device_id=0, **kwargs):
        super().__init__(name, **kwargs)
        self.sw_path = shutil.which(sw_path) or sw_path
        self.json_path = os.path.abspath(json_path or DEFAULT_P4JSON)
        self.grpc_port = grpc_port
        self.device_id = device_id
        self.process = None
        self.log_file = f"/tmp/{self.name}.log"
        self.pid_file = f"/tmp/{self.name}.pid"

    def start(self, controllers):
        if not os.path.exists(self.json_path):
            raise FileNotFoundError(f"P4 JSON not found: {self.json_path}")

        if_options = []
        for intf_obj, port_no in sorted(self.ports.items(), key=lambda kv: kv[1]):
            intf_name = getattr(intf_obj, "name", str(intf_obj))
            if intf_name == "lo":
                continue
            if_options.extend(["-i", f"{port_no}@{intf_name}"])

        cmd = [
            self.sw_path,
            "--device-id", str(self.device_id),
            "--log-console",
        ]

        cmd.extend(if_options)
        cmd.append(self.json_path)
        cmd.extend(["--", self.name, "--grpc-server-addr", f"127.0.0.1:{self.grpc_port}"])

        info(f"*** Starting BMv2 for {self.name}: {' '.join(cmd)}\n")

        with open(self.log_file, "w") as lf:
            self.process = subprocess.Popen(
                cmd,
                stdout=lf,
                stderr=lf,
                preexec_fn=os.setsid
            )

        with open(self.pid_file, "w") as pf:
            pf.write(str(self.process.pid))

        time.sleep(2)

        if self.process.poll() is not None:
            raise RuntimeError(f"{self.name} failed to start. Check {self.log_file}")

    def stop(self):
        try:
            if self.process and self.process.poll() is None:
                info(f"*** Stopping BMv2 for {self.name} (pid {self.process.pid})\n")
                try:
                    os.killpg(os.getpgid(self.process.pid), 15)
                except Exception:
                    self.process.terminate()

                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(self.process.pid), 9)
                    except Exception:
                        self.process.kill()

            if os.path.exists(self.pid_file):
                os.remove(self.pid_file)

        except Exception as e:
            info(f"Warning stopping switch {self.name}: {e}\n")

        super().stop()


def build_net(p4_json=DEFAULT_P4JSON):
    net = Mininet(controller=None, link=TCLink)

    info("*** Adding P4 switches\n")
    switches = []
    for i in range(1, 5):
        sw = net.addSwitch(
            f"s{i}",
            cls=P4RuntimeSwitch,
            sw_path=BMV2_BINARY,
            json_path=p4_json,
            grpc_port=50050 + i,
            device_id=i
        )
        switches.append(sw)

    info("*** Adding hosts and links (2 hosts per switch)\n")
    for idx, sw in enumerate(switches, start=1):
        mac_a = f"00:00:00:00:{idx:02x}:01"
        mac_b = f"00:00:00:00:{idx:02x}:02"

        h1 = net.addHost(f"h{idx}1", ip=f"10.0.{idx}.1/24", mac=mac_a)
        h2 = net.addHost(f"h{idx}2", ip=f"10.0.{idx}.2/24", mac=mac_b)

        net.addLink(h1, sw)
        net.addLink(h2, sw)

    info("*** Creating inter-switch links (linear chain s1-s2-s3-s4)\n")
    for i in range(len(switches) - 1):
        net.addLink(switches[i], switches[i + 1])

    info("*** Building network\n")
    net.build()

    info("*** Starting switches\n")
    for sw in switches:
        sw.start([])

    info("*** Starting system monitors inside each host namespace\n")
    monitor_script = os.path.join(os.path.dirname(__file__), "controller", "system_monitor.py")
    for h in net.hosts:
        log_file = f"/tmp/{h.name}_sysmon.csv"
        cmd = f"python3 {monitor_script} --interval 2 --log {log_file} &"
        h.cmd(cmd)
        info(f"  ↳ {h.name}: system monitor started → {log_file}\n")

    info("*** Installing static ARP entries on hosts\n")
    arp_map = {
        "h11": [("10.0.1.2", "00:00:00:00:01:02", "h11-eth0")],
        "h12": [("10.0.1.1", "00:00:00:00:01:01", "h12-eth0")],
        "h21": [("10.0.2.2", "00:00:00:00:02:02", "h21-eth0")],
        "h22": [("10.0.2.1", "00:00:00:00:02:01", "h22-eth0")],
        "h31": [("10.0.3.2", "00:00:00:00:03:02", "h31-eth0")],
        "h32": [("10.0.3.1", "00:00:00:00:03:01", "h32-eth0")],
        "h41": [("10.0.4.2", "00:00:00:00:04:02", "h41-eth0")],
        "h42": [("10.0.4.1", "00:00:00:00:04:01", "h42-eth0")],
    }

    for h in net.hosts:
        if h.name in arp_map:
            for ip, mac, iface in arp_map[h.name]:
                out = h.cmd(f"ip neigh replace {ip} lladdr {mac} dev {iface} nud permanent")
                info(f"  ↳ {h.name}: ip neigh replace {ip} lladdr {mac} dev {iface} nud permanent\n")
                if out.strip():
                    info(f"     output: {out}\n")
    info("*** Installing default routes and gateway ARP on hosts\n")
    
    for h in net.hosts:
        parts = h.IP().split(".")
        subnet = parts[2]
        gw_ip = f"10.0.{subnet}.254"
        gw_mac = f"00:aa:00:00:{int(subnet):02x}:00"

        h.cmd(f"ip route replace default via {gw_ip}")
        h.cmd(f"ip neigh replace {gw_ip} lladdr {gw_mac} dev {h.name}-eth0 nud permanent")
        info(f"  ↳ {h.name}: default via {gw_ip}, gw_mac {gw_mac}\n")

    info("*** Network ready. Use the Mininet CLI to interact.\n")
    return net


def main():
    setLogLevel("info")
    p4_json = DEFAULT_P4JSON

    if os.environ.get("P4_JSON"):
        p4_json = os.environ["P4_JSON"]
        info(f"Using P4 JSON from environment: {p4_json}\n")

    net = build_net(p4_json=p4_json)
    try:
        CLI(net)
    finally:
        info("*** Shutting down network\n")
        net.stop()


if __name__ == "__main__":
    main()