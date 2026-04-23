# SPDX-License-Identifier: Apache-2.0
# Copyright 2017-present Open Networking Foundation

from p4.v1 import p4runtime_pb2
from p4.config.v1 import p4info_pb2

# ~/cybersecure_sdn/controller/p4runtime_lib/bmv2.py

from .switch import SwitchConnection

def buildDeviceConfig(bmv2_json_file_path=None):
    """Return raw bytes of the BMv2 JSON (what simple_switch_grpc expects)."""
    if not bmv2_json_file_path:
        return b""
    with open(bmv2_json_file_path, "rb") as f:
        return f.read()

class Bmv2SwitchConnection(SwitchConnection):
    def buildDeviceConfig(self, **kwargs):
        return buildDeviceConfig(**kwargs)