"""Guided setup security, discovery-safety, and compatibility tests."""

from __future__ import annotations

import base64
import json
import os
import socketserver
import struct
import tempfile
import threading
import time as time_module
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pymodbus.constants import Endian

from novena_gateway.connectors.modbus.bytes_modbus_uplink_converter import BytesModbusUplinkConverter
from novena_gateway.gateway.deployment_setup import canonical_bytes, checksum
from novena_gateway.gateway.discovery_service import DiscoveryService
from novena_gateway.gateway.governed_commands import (
    GovernedCommandGuard,
    GovernedCommandRejected,
)
from novena_gateway.gateway.remote_config_handler import RemoteConfigHandler
from novena_gateway.gateway.redaction import redact_diagnostics


class CountingGateway:
    def __init__(self, config):
        self._config = config
        self._connectors = []
        self.start_count = 0

    def _stop_connectors(self):
        self._connectors.clear()

    def _start_connectors(self):
        self.start_count += 1
        return []

    @staticmethod
    def validate_config(config):
        return [] if {"gateway", "mqtt", "connectors"} <= set(config) else ["invalid"]


class SignedConfigEnvelopeTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.config_path = os.path.join(self.directory.name, "config.json")
        self.initial = {
            "gateway": {"serial_number": "NF-GUIDED"},
            "mqtt": {"host": "localhost", "port": 1883},
            "connectors": [],
        }
        with open(self.config_path, "w", encoding="utf-8") as handle:
            json.dump(self.initial, handle)
        self.private_key = Ed25519PrivateKey.generate()
        public_key = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.publisher = MagicMock()
        self.gateway = CountingGateway(dict(self.initial))
        self.handler = RemoteConfigHandler(
            gateway=self.gateway,
            publisher=self.publisher,
            serial_number="NF-GUIDED",
            config_path=self.config_path,
            config={
                "enabled": True,
                "trusted_clock": True,
                "trusted_config_keys": {"setup-key": base64.b64encode(public_key).decode()},
                "config_journal_path": os.path.join(self.directory.name, "config-journal.json"),
                "last_known_good_path": os.path.join(self.directory.name, "last-good.json"),
            },
        )

    def tearDown(self):
        self.directory.cleanup()

    def envelope(self, *, revision=1, idempotency_key="setup-1", target="NF-GUIDED"):
        config = {"connectors": []}
        body = {
            "schema_version": 1,
            "request_id": f"request-{revision}",
            "idempotency_key": idempotency_key,
            "target": {"gateway_serial": target},
            "revision": revision,
            "checksum": checksum(config),
            "issued_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            "action": "connector_update",
            "config": config,
        }
        signature = self.private_key.sign(canonical_bytes(body))
        return {
            **body,
            "signing_key_id": "setup-key",
            "signature": base64.b64encode(signature).decode(),
        }

    def test_signed_config_is_accepted_and_applied(self):
        self.handler._on_config_update("topic", self.envelope())

        calls = self.publisher.publish_attributes.call_args_list
        self.assertEqual(calls[0].args[0]["attributes"]["config_update_status"], "accepted")
        self.assertEqual(calls[-1].args[0]["attributes"]["config_update_status"], "success")
        self.assertEqual(calls[-1].args[0]["attributes"]["config_revision"], 1)
        self.assertEqual(self.gateway.start_count, 1)

    def test_duplicate_idempotency_key_replays_result_without_reapplying(self):
        envelope = self.envelope()
        self.handler._on_config_update("topic", envelope)
        self.handler._on_config_update("topic", envelope)

        last = self.publisher.publish_attributes.call_args.args[0]["attributes"]
        self.assertTrue(last["config_replayed"])
        self.assertEqual(last["config_update_status"], "success")
        self.assertEqual(self.gateway.start_count, 1)

    def test_stale_revision_and_wrong_gateway_are_rejected(self):
        self.handler._on_config_update("topic", self.envelope(revision=2, idempotency_key="setup-2"))
        self.handler._on_config_update("topic", self.envelope(revision=1, idempotency_key="setup-stale"))
        stale = self.publisher.publish_attributes.call_args.args[0]["attributes"]
        self.assertEqual(stale["config_update_status"], "failed")
        self.assertIn("stale", stale["config_update_error"].lower())

        self.handler._on_config_update(
            "topic",
            self.envelope(revision=3, idempotency_key="wrong-target", target="NF-OTHER"),
        )
        wrong = self.publisher.publish_attributes.call_args.args[0]["attributes"]
        self.assertEqual(wrong["config_update_status"], "failed")
        self.assertIn("different Gateway", wrong["config_update_error"])

    def test_unsigned_payload_is_rejected_without_applying(self):
        self.handler._on_config_update(
            "topic",
            {
                "request_id": "legacy",
                "action": "connector_update",
                "config": {"connectors": []},
            },
        )
        last = self.publisher.publish_attributes.call_args.args[0]["attributes"]
        self.assertEqual(last["config_update_status"], "failed")
        self.assertEqual(last["config_update_error_code"], "config_rejected")
        self.assertEqual(self.gateway.start_count, 0)

    def test_guided_setup_capability_tracks_live_clock_readiness(self):
        clock = {"ready": False}
        handler = RemoteConfigHandler(
            gateway=self.gateway,
            publisher=self.publisher,
            serial_number="NF-GUIDED",
            config_path=self.config_path,
            config=self.handler._handler_config,
            clock_ready=lambda: clock["ready"],
        )

        self.assertEqual(handler.capabilities, [])
        clock["ready"] = True
        self.assertEqual(handler.capabilities, ["guided_setup_v1"])


class SafeDiscoveryTargetTest(unittest.TestCase):
    def setUp(self):
        self.service = DiscoveryService(
            gateway=MagicMock(),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={"enabled": True, "tcp_subnet_scan": False},
        )

    def test_guided_tcp_targets_are_explicit_and_bounded(self):
        self.assertEqual(
            self.service._approved_tcp_targets(["192.168.1.50:502"]),
            [("192.168.1.50", 502)],
        )
        self.assertEqual(
            self.service._approved_tcp_targets([{"host": "10.0.0.20", "port": 1502}]),
            [("10.0.0.20", 1502)],
        )
        with self.assertRaises(ValueError):
            self.service._approved_tcp_targets(["not-an-ip"])
        with self.assertRaises(ValueError):
            self.service._approved_tcp_targets(["224.0.0.1"])
        with self.assertRaises(ValueError):
            self.service._approved_tcp_targets(["127.0.0.1:502"])
        with self.assertRaises(ValueError):
            self.service._approved_tcp_targets(["192.168.1.50:70000"])

    def test_on_demand_is_enabled_without_background_threads_by_default(self):
        self.service.start()
        self.assertIsNone(self.service._scan_thread)
        self.assertIsNone(self.service._periodic_thread)

    def test_sync_modbus_client_can_be_constructed_in_gateway_worker_thread(self):
        from pymodbus.client import ModbusTcpClient

        failures = []

        def construct_client():
            try:
                client = ModbusTcpClient("192.0.2.1", port=502, timeout=1)
                client.close()
            except Exception as exc:  # pragma: no cover - assertion reports the upstream error
                failures.append(exc)

        worker = threading.Thread(target=construct_client, name="GuidedDiscoveryRegression")
        worker.start()
        worker.join(timeout=2)

        self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [])

    def test_attached_tcp_discovery_uses_cm4_tolerant_timeout_default(self):
        service = DiscoveryService(
            gateway=MagicMock(),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={"enabled": True},
        )

        self.assertEqual(service._tcp_scan_timeout_ms, 1500)
        self.assertEqual(service._tcp_scan_workers, 32)
        self.assertEqual(service._tcp_scan_max_seconds, 120)
        self.assertEqual(service._tcp_probe_slave_ids, [1, 255])
        self.assertEqual(service._tcp_probe_registers, [0, 1, 3000])
        self.assertEqual(service._tcp_probe_attempts, 3)
        self.assertEqual(service._tcp_probe_retry_delay_ms, 200)

    def test_device_identification_uses_supported_pymodbus_client_api(self):
        response = MagicMock()
        response.isError.return_value = False
        response.information = {0x00: b"Novena", 0x01: b"NCH-200"}
        client = MagicMock()
        client.read_device_information.return_value = response
        service = DiscoveryService(
            gateway=MagicMock(), publisher=MagicMock(), serial_number="NF-GUIDED"
        )

        identity = service._identify_device_tcp(client, 1)

        self.assertEqual(identity["vendor"], "Novena")
        self.assertEqual(identity["model"], "NCH-200")
        client.read_device_information.assert_called_once_with(read_code=0x01, slave=1)

    def test_discovery_does_not_guess_vendor_from_private_registers(self):
        client = MagicMock()
        client.read_device_information.side_effect = TimeoutError("unsupported")
        service = DiscoveryService(gateway=MagicMock(), publisher=MagicMock(), serial_number="NF-GUIDED")

        identity = service._identify_device_tcp(client, 7)

        self.assertEqual(identity["signature"], "Unknown Modbus Device")
        client.read_holding_registers.assert_not_called()

    def test_tcp_probe_uses_single_protocol_connection_without_raw_socket_precheck(self):
        response = MagicMock()
        response.isError.return_value = False
        client = MagicMock()
        client.connect.return_value = True
        client.read_holding_registers.return_value = response
        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={"enabled": True, "tcp_probe_slave_ids": [1], "tcp_probe_all_unit_ids": False},
        )

        with patch(
            "novena_gateway.gateway.discovery_service.socket.create_connection",
            side_effect=AssertionError("raw socket precheck should not run"),
        ), patch.object(service, "_identify_device_tcp", return_value={"signature": "Test Modbus"}), patch.object(
            service, "_count_registers", return_value=1
        ):
            device = service._probe_tcp_target(lambda *_args, **_kwargs: client, "10.0.0.20", 502, 1.5)[0]

        self.assertEqual(device["interface"], "10.0.0.20:502")
        self.assertTrue(device["protocol_verified"])
        client.read_holding_registers.assert_called_once_with(0, count=1, slave=1)

    def test_tcp_probe_keeps_reachable_endpoint_when_common_registers_do_not_respond(self):
        client = MagicMock()
        client.connect.return_value = True
        client.read_holding_registers.return_value = None
        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={"enabled": True, "tcp_probe_attempts": 1, "tcp_probe_all_unit_ids": False},
        )

        device = service._probe_tcp_target(
            lambda *_args, **_kwargs: client,
            "10.0.0.20",
            1502,
            1.5,
        )[0]

        self.assertEqual(device["interface"], "10.0.0.20:1502")
        self.assertEqual(device["host"], "10.0.0.20")
        self.assertEqual(device["port"], 1502)
        self.assertFalse(device["protocol_verified"])
        self.assertNotIn("slave_id", device)
        self.assertEqual(device["probe"]["status"], "tcp_reachable")

    def test_tcp_probe_accepts_falsey_modbus_exception_response(self):
        class FalseyExceptionResponse:
            registers = []

            def __bool__(self):
                return False

            def isError(self):
                return True

        client = MagicMock()
        client.connect.return_value = True
        client.read_holding_registers.side_effect = [None, None, FalseyExceptionResponse()]
        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={"enabled": True, "tcp_probe_slave_ids": [1], "tcp_probe_all_unit_ids": False},
        )

        with patch.object(service, "_identify_device_tcp", return_value={"signature": "Exception Modbus"}), patch.object(
            service, "_count_registers", return_value=0
        ):
            device = service._probe_tcp_target(lambda *_args, **_kwargs: client, "10.0.0.20", 502, 1.5)[0]

        self.assertEqual(device["signature"], "Exception Modbus")
        self.assertEqual(device["probe"]["register"], 3000)
        self.assertTrue(device["probe"]["exception_response"])

    def test_tcp_probe_retries_candidate_before_giving_up(self):
        response = MagicMock()
        response.isError.return_value = False
        failed_client = MagicMock()
        failed_client.connect.return_value = False
        successful_client = MagicMock()
        successful_client.connect.return_value = True
        successful_client.read_holding_registers.return_value = response
        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={
                "enabled": True,
                "tcp_probe_attempts": 2,
                "tcp_probe_retry_delay_ms": 0,
                "tcp_probe_slave_ids": [1],
                "tcp_probe_all_unit_ids": False,
            },
        )

        with patch.object(service, "_identify_device_tcp", return_value={"signature": "Retry Modbus"}), patch.object(
            service, "_count_registers", return_value=1
        ):
            device = service._probe_tcp_target(
                MagicMock(side_effect=[failed_client, successful_client]),
                "10.0.0.20",
                502,
                1.5,
            )[0]

        self.assertEqual(device["interface"], "10.0.0.20:502")
        self.assertEqual(device["probe"]["attempt"], 2)

    def test_tcp_bridge_discovers_several_units_and_omits_only_configured_unit(self):
        response = MagicMock()
        response.exception_code = 2  # legal Modbus reply: register 0 is absent
        response.registers = []
        response.isError.return_value = True
        client = MagicMock()
        client.connect.return_value = True
        client.read_holding_registers.side_effect = (
            lambda _address, *, count, slave: response if slave in {2, 7, 255} else None
        )
        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(), serial_number="NF-BRIDGE",
            config={"enabled": True, "tcp_probe_attempts": 1},
        )

        with patch.object(service, "_identify_device_tcp", return_value={"signature": "Unknown Modbus Device"}):
            devices = service._probe_tcp_target(
                lambda *_args, **_kwargs: client, "10.0.0.20", 502, 1.5,
                configured_units={("10.0.0.20", 502, 2)},
            )

        self.assertEqual([device["slave_id"] for device in devices], [255, 7])
        self.assertTrue(all(device["protocol_verified"] for device in devices))
        self.assertIn(247, [call.kwargs["slave"] for call in client.read_holding_registers.call_args_list])

    def test_tcp_sweep_finds_255_with_legacy_preferred_unit_list(self):
        response = MagicMock()
        response.exception_code = 2
        response.registers = []
        response.isError.return_value = True
        client = MagicMock()
        client.connect.return_value = True
        client.read_holding_registers.side_effect = (
            lambda _address, *, count, slave: response if slave == 255 else None
        )
        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(),
            serial_number="NF-LEGACY",
            config={
                "enabled": True,
                "tcp_probe_attempts": 1,
                "tcp_probe_slave_ids": [1],
                "tcp_probe_registers": [0],
            },
        )

        with patch.object(service, "_identify_device_tcp", return_value={"signature": "Modbus device"}):
            devices = service._probe_tcp_target(lambda *_args, **_kwargs: client, "10.0.0.20", 502, 0.3)

        self.assertEqual([device["slave_id"] for device in devices], [255])
        self.assertTrue(devices[0]["protocol_verified"])

    def test_tcp_bridge_scan_uses_real_modbus_framing_for_five_units(self):
        class BridgeHandler(socketserver.BaseRequestHandler):
            def handle(self):
                def receive(count):
                    data = b""
                    while len(data) < count:
                        chunk = self.request.recv(count - len(data))
                        if not chunk:
                            return b""
                        data += chunk
                    return data

                while header := receive(7):
                    transaction, protocol, length, unit = struct.unpack(">HHHB", header)
                    request_pdu = receive(length - 1)
                    if not request_pdu:
                        return
                    function = request_pdu[0]
                    code = 2 if unit in {2, 7, 12, 31, 255} else 11
                    response_pdu = bytes((function | 0x80, code))
                    response = struct.pack(">HHHB", transaction, protocol, len(response_pdu) + 1, unit)
                    self.request.sendall(response + response_pdu)

        class BridgeServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(), serial_number="NF-BRIDGE",
            config={"enabled": True, "tcp_probe_attempts": 1},
        )
        with BridgeServer(("127.0.0.1", 0), BridgeHandler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                from pymodbus.client import ModbusTcpClient

                found = service._probe_tcp_target(
                    ModbusTcpClient, "127.0.0.1", server.server_address[1], 0.3,
                )
            finally:
                server.shutdown()
                worker.join(timeout=2)

        self.assertEqual({device["slave_id"] for device in found}, {2, 7, 12, 31, 255})

    def test_direct_rtu_scan_finds_multiple_units_on_one_serial_port(self):
        response = MagicMock()
        response.exception_code = 2
        response.isError.return_value = True
        client = MagicMock()
        client.connect.return_value = True
        client.read_holding_registers.side_effect = (
            lambda _address, *, count, slave: response if slave in {2, 4} else None
        )
        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(), serial_number="NF-RTU",
            config={"enabled": True, "rtu_slave_range": [1, 5], "rtu_baud_rates": [9600]},
        )

        with patch("pymodbus.client.ModbusSerialClient", return_value=client), patch.object(
            service, "_identify_device_rtu", return_value={"signature": "Unknown Modbus Device"}
        ), patch.object(service, "_count_registers", return_value=0):
            found = service._scan_rtu_interface("/dev/ttyUSB0")

        self.assertEqual([device["slave_id"] for device in found], [2, 4])
        self.assertTrue(all(device["connection"] == "modbus_rtu" for device in found))

    def test_unit_id_insensitive_tcp_endpoint_is_not_reported_as_many_devices(self):
        response = MagicMock()
        response.exception_code = 2
        response.registers = []
        response.isError.return_value = True
        client = MagicMock()
        client.connect.return_value = True
        client.read_holding_registers.return_value = response
        service = DiscoveryService(
            gateway=MagicMock(_config={"connectors": []}),
            publisher=MagicMock(), serial_number="NF-DIRECT",
            config={"enabled": True, "tcp_probe_attempts": 1},
        )

        with patch.object(service, "_identify_device_tcp", return_value={"signature": "Unknown Modbus Device"}):
            devices = service._probe_tcp_target(lambda *_args, **_kwargs: client, "10.0.0.20", 502, 1.5)

        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["probe"]["status"], "unit_id_ambiguous")
        self.assertNotIn("slave_id", devices[0])

    @patch.object(DiscoveryService, "_configured_tcp_targets", return_value=[("10.0.0.20", 502)])
    def test_tcp_scan_deadline_returns_when_reachability_worker_stalls(self, _targets):
        service = DiscoveryService(
            gateway=MagicMock(),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={
                "enabled": True,
                "tcp_scan_workers": 1,
                "tcp_scan_max_seconds": 1,
            },
        )
        progress = []

        def stalled_probe(*_args, **_kwargs):
            time_module.sleep(2)
            return None

        started = time_module.monotonic()
        with patch.object(service, "_tcp_endpoint_reachable", side_effect=stalled_probe):
            devices = service._scan_tcp_network(progress_callback=lambda _partial, completed, total: progress.append((completed, total)))

        self.assertEqual(devices, [])
        self.assertEqual(progress, [])
        self.assertTrue(service._last_tcp_scan_timed_out)
        self.assertLess(time_module.monotonic() - started, 1.8)

    def test_tcp_scan_protocol_probes_only_reachable_candidates(self):
        service = DiscoveryService(
            gateway=MagicMock(),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={
                "enabled": True,
                "tcp_scan_workers": 2,
            },
        )
        device = {"interface": "10.0.0.20:502", "connection": "modbus_tcp"}

        def reachable(ip, _port, _timeout):
            return ip == "10.0.0.20"

        with patch.object(service, "_tcp_endpoint_reachable", side_effect=reachable), patch.object(
            service, "_probe_tcp_target", return_value=[device]
        ) as probe:
            devices = service._scan_tcp_network(
                approved_targets=[("10.0.0.19", 502), ("10.0.0.20", 502), ("10.0.0.21", 502)]
            )

        self.assertEqual(devices, [device])
        probe.assert_called_once()
        self.assertEqual(probe.call_args.args[1:3], ("10.0.0.20", 502))

    @patch("novena_gateway.gateway.discovery_service.os.path.exists", return_value=True)
    @patch("novena_gateway.gateway.discovery_service.subprocess.check_output")
    def test_attached_network_scan_is_private_physical_and_bounded(self, check_output, _exists):
        check_output.return_value = json.dumps(
            [
                {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "10.0.0.10", "prefixlen": 16}]},
                {"ifname": "wlan0", "addr_info": [{"family": "inet", "local": "192.168.0.20", "prefixlen": 24}]},
                {"ifname": "docker0", "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}]},
                {"ifname": "eth1", "addr_info": [{"family": "inet", "local": "8.8.8.8", "prefixlen": 24}]},
                {"ifname": "wwan0", "addr_info": [{"family": "inet", "local": "10.20.30.40", "prefixlen": 24}]},
            ]
        )

        interfaces = self.service._enumerate_private_network_interfaces()
        targets = self.service._targets_for_network_interfaces(interfaces)

        self.assertEqual([item["name"] for item in interfaces], ["eth0"])
        self.assertEqual(len(targets), 253)
        self.assertIn(("10.0.0.20", 502), targets)
        self.assertNotIn(("10.0.0.10", 502), targets)
        self.assertNotIn(("192.168.0.101", 502), targets)

    def test_attached_network_scan_does_not_escape_smaller_subnet(self):
        targets = self.service._targets_for_network_interfaces(
            [{"name": "eth0", "address": "10.0.0.9", "prefixlen": 30}]
        )

        self.assertEqual(targets, [("10.0.0.10", 502)])

    def test_duplicate_terminal_scan_republishes_without_restarting(self):
        report = {"scan_id": "scan-1", "status": "complete", "discovered_devices": []}
        self.service._reports_by_scan_id["scan-1"] = report

        result = self.service.start_guided_scan({"scan_id": "scan-1", "scope": "attached_interfaces"})

        self.assertEqual(result["status"], "replayed")
        self.service._publisher.publish_attributes.assert_called_once()

    def test_cancel_must_match_active_scan(self):
        self.service._active_scan_id = "scan-1"
        with self.assertRaisesRegex(ValueError, "not active"):
            self.service.cancel_current_scan("scan-2")

    def test_duplicate_active_scan_is_idempotent_and_concurrent_scan_is_rejected(self):
        self.service._active_scan_id = "scan-1"
        self.service._scan_lock.acquire()
        try:
            duplicate = self.service.start_guided_scan({"scan_id": "scan-1"})
            self.assertEqual(duplicate["status"], "running")
            with self.assertRaisesRegex(RuntimeError, "already running"):
                self.service.start_guided_scan({"scan_id": "scan-2"})
        finally:
            self.service._scan_lock.release()

    @patch.object(DiscoveryService, "_inventory_non_modbus_interfaces", return_value=[])
    @patch.object(DiscoveryService, "_enumerate_serial_ports", return_value=[])
    @patch.object(DiscoveryService, "_targets_for_network_interfaces")
    @patch.object(DiscoveryService, "_enumerate_private_network_interfaces")
    @patch.object(DiscoveryService, "_scan_tcp_network", return_value=[])
    def test_configured_tcp_unit_does_not_hide_other_units_on_same_endpoint(
        self, scan_tcp, enumerate_network, network_targets, _serial, _inventory
    ):
        service = DiscoveryService(
            gateway=MagicMock(
                _config={
                    "connectors": [
                        {
                            "config": {
                                "master": {
                                    "slaves": [
                                        {"type": "tcp", "host": "10.0.0.20", "port": 502}
                                    ]
                                }
                            }
                        }
                    ]
                }
            ),
            publisher=MagicMock(),
            serial_number="NF-GUIDED",
            config={"enabled": True},
        )
        enumerate_network.return_value = [{"name": "eth0", "address": "10.0.0.10", "prefixlen": 24}]
        network_targets.return_value = [("10.0.0.20", 502), ("10.0.0.21", 502)]

        report = service.scan(options={"scan_id": "scan-1", "scope": "attached_interfaces"})

        self.assertEqual(scan_tcp.call_args.kwargs["approved_targets"], [("10.0.0.20", 502), ("10.0.0.21", 502)])
        self.assertIn(("10.0.0.20", 502, 1), scan_tcp.call_args.kwargs["configured_units"])
        self.assertEqual(report["skipped_configured"][0]["interface"], "10.0.0.20:502")
        self.assertEqual(report["skipped_configured"][0]["slave_id"], 1)
        self.assertEqual(report["status"], "complete")
        self.assertIn("completed_at", report)

    @patch.object(DiscoveryService, "_enumerate_serial_ports", return_value=[])
    @patch.object(DiscoveryService, "_scan_tcp_network", return_value=[])
    def test_guided_scan_passes_only_approved_targets(self, scan_tcp, _serial):
        self.service.scan(
            scan_type="guided",
            options={"tcp_hosts": [{"host": "192.168.1.50", "port": 502}]},
        )

        scan_tcp.assert_called_once()
        self.assertEqual(
            scan_tcp.call_args.kwargs["approved_targets"],
            [("192.168.1.50", 502)],
        )
        self.assertTrue(callable(scan_tcp.call_args.kwargs["progress_callback"]))

    def test_validation_decodes_type_scale_and_assesses_plausibility(self):
        encoded = struct.pack(">f", 230.5)
        words = [
            int.from_bytes(encoded[0:2], byteorder="big"),
            int.from_bytes(encoded[2:4], byteorder="big"),
        ]
        value = self.service._decode_validation_value(
            words,
            {
                "data_type": "float32",
                "scale": 1,
                "quality": {"min": 200, "max": 260},
            },
            {"byteOrder": "BIG", "wordOrder": "BIG"},
        )
        self.assertAlmostEqual(value, 230.5)

        warning, blocking = self.service._validation_value_assessment(
            1000,
            {"quality": {"max": 500}},
            validation_profile="site_defined",
        )
        self.assertTrue(blocking)
        self.assertIn("safety maximum", warning)

        warning, blocking = self.service._validation_value_assessment(
            9000,
            {"key": "temperature", "unit": "°C"},
            validation_profile="site_defined",
        )
        self.assertTrue(blocking)
        self.assertIn("physically plausible", warning)

    def test_site_defined_impossible_values_and_normal_warnings(self):
        cases = [
            (101, {"key": "humidity", "unit": "%"}),
            (1.2, {"key": "power_factor"}),
            (-1, {"key": "absolute_pressure", "unit": "bar"}),
        ]
        for value, datapoint in cases:
            with self.subTest(value=value, datapoint=datapoint):
                warning, blocking = self.service._validation_value_assessment(
                    value,
                    datapoint,
                    validation_profile="site_defined",
                )
                self.assertTrue(blocking)
                self.assertTrue(warning)

        warning, blocking = self.service._validation_value_assessment(
            85,
            {"key": "temperature", "unit": "°C", "normal": {"min": 20, "max": 80}},
            validation_profile="site_defined",
        )
        self.assertFalse(blocking)
        self.assertIn("normal maximum", warning)

        warning, blocking = self.service._validation_value_assessment(
            -0.5,
            {"key": "gauge_pressure", "unit": "bar"},
            validation_profile="site_defined",
        )
        self.assertFalse(blocking)
        self.assertFalse(warning)

    @patch("pymodbus.client.ModbusTcpClient")
    def test_advisory_signal_warning_preserves_raw_and_decoded_values(self, client_class):
        client = client_class.return_value
        client.connect.return_value = True
        response = MagicMock()
        response.isError.return_value = False
        response.registers = [85]
        response.bits = None
        client.read_holding_registers.return_value = response

        result = self.service.validate_modbus(
            {
                "protocol": "modbus_tcp",
                "connection": {"host": "192.168.1.50", "port": 502, "slave_id": 255},
                "validation_profile": "site_defined",
                "mapping_checksum": "map-checksum",
                "datapoints": [
                    {
                        "key": "temperature",
                        "address": 10,
                        "functionCode": 3,
                        "objectsCount": 1,
                        "data_type": "uint16",
                        "unit": "°C",
                        "normal": {"max": 80},
                    }
                ],
            }
        )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["warning_count"], 1)
        signal = result["signals"][0]
        self.assertEqual(signal["status"], "warning")
        self.assertEqual(signal["raw_value"], [85])
        self.assertEqual(signal["decoded_value"], 85)
        self.assertFalse(signal["blocking"])
        self.assertIn("normal maximum", signal["warning_message"])
        client.read_holding_registers.assert_called_with(10, count=1, slave=255)

    @patch("pymodbus.client.ModbusTcpClient")
    def test_connection_only_validation_does_not_read_registers(self, client_class):
        client = client_class.return_value
        client.connect.return_value = True

        result = self.service.validate_modbus(
            {
                "protocol": "modbus_tcp",
                "connection": {"host": "192.168.1.50", "port": 502, "slave_id": 255},
                "connection_only": True,
            }
        )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["mode"], "connection")
        client.read_holding_registers.assert_not_called()
        client.close.assert_called_once()

    def test_rtu_rejects_tcp_only_unit_id_255(self):
        with self.assertRaisesRegex(ValueError, "between 1 and 247"):
            self.service.validate_modbus(
                {
                    "protocol": "modbus_rtu",
                    "connection": {"serial_port": "/dev/ttyUSB0", "slave_id": 255},
                    "connection_only": True,
                }
            )

    def test_deployed_modbus_conversion_applies_multiplier_then_offset(self):
        converter = object.__new__(BytesModbusUplinkConverter)

        value = converter.decode_data(
            [100],
            {
                "functionCode": 3,
                "type": "16uint",
                "objectsCount": 1,
                "multiplier": 0.1,
                "offset": -5,
            },
            Endian.BIG,
            Endian.BIG,
        )

        self.assertEqual(value, 5)


class SignedDeploymentDiagnosticTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.private_key = Ed25519PrivateKey.generate()
        public_key = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.config = {
            "trusted_clock": True,
            "diagnostic_clock_skew_seconds": 120,
            "trusted_command_keys": {
                "setup-key": base64.b64encode(public_key).decode()
            },
            "command_journal_path": os.path.join(self.directory.name, "commands.json"),
            "command_policy_path": os.path.join(self.directory.name, "policy.json"),
        }
        self.guard = GovernedCommandGuard(
            serial_number="NF-GUIDED",
            gateway=MagicMock(),
            config=self.config,
        )

    def tearDown(self):
        self.directory.cleanup()

    def envelope(self, *, method="deployment_preflight", issued_at=None, expires_at=None):
        now = datetime.now(timezone.utc)
        issued_at = issued_at or now
        body = {
            "schema_version": 1,
            "request_id": "rpc-request",
            "command_id": "diagnostic-command",
            "idempotency_key": "diagnostic-once",
            "target": {"gateway_serial": "NF-GUIDED", "device_id": None},
            "method": method,
            "params": {},
            "risk": "diagnostic",
            "control_epoch": 0,
            "sequence_number": 1,
            "revisions": {"template": 0, "commissioning": 0, "policy": 0},
            "policy_checksum": "",
            "issued_at": issued_at.isoformat(),
            "expires_at": (expires_at or (now + timedelta(minutes=2))).isoformat(),
        }
        return {
            **body,
            "signing_key_id": "setup-key",
            "signature": base64.b64encode(
                self.private_key.sign(canonical_bytes(body))
            ).decode(),
        }

    def test_signed_diagnostic_is_verified_without_control_policy(self):
        verified = self.guard.validate_diagnostic(self.envelope())
        self.assertEqual(verified["method"], "deployment_preflight")

    def test_signed_diagnostic_waits_for_live_clock_synchronization(self):
        guard = GovernedCommandGuard(
            serial_number="NF-GUIDED",
            gateway=MagicMock(),
            config=self.config,
            clock_ready=lambda: False,
        )

        self.assertFalse(guard.readiness()["remote_control_clock_ready"])
        self.assertEqual(guard.readiness()["remote_control_clock_status"], "synchronizing")
        with self.assertRaisesRegex(GovernedCommandRejected, "not synchronized"):
            guard.validate_diagnostic(self.envelope())

    def test_tampered_diagnostic_is_rejected(self):
        envelope = self.envelope()
        envelope["target"]["gateway_serial"] = "NF-OTHER"
        with self.assertRaises(GovernedCommandRejected):
            self.guard.validate_diagnostic(envelope)

    def test_discovery_and_legacy_alias_require_a_valid_unexpired_signature(self):
        for method in ("deployment_discover", "scan_devices"):
            with self.subTest(method=method):
                verified = self.guard.validate_diagnostic(self.envelope(method=method))
                self.assertEqual(verified["method"], method)

        unsigned = self.envelope(method="deployment_discover")
        unsigned.pop("signature")
        with self.assertRaises(GovernedCommandRejected):
            self.guard.validate_diagnostic(unsigned)

        expired = self.envelope(
            method="deployment_discover",
            expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        with self.assertRaisesRegex(GovernedCommandRejected, "expired"):
            self.guard.validate_diagnostic(expired)

    def test_diagnostic_allows_small_future_clock_skew(self):
        issued_at = datetime.now(timezone.utc) + timedelta(seconds=60)
        verified = self.guard.validate_diagnostic(
            self.envelope(
                method="deployment_discover",
                issued_at=issued_at,
                expires_at=issued_at + timedelta(minutes=2),
            )
        )
        self.assertEqual(verified["method"], "deployment_discover")

    def test_diagnostic_rejects_large_future_clock_skew(self):
        issued_at = datetime.now(timezone.utc) + timedelta(seconds=121)
        with self.assertRaisesRegex(GovernedCommandRejected, "trusted window"):
            self.guard.validate_diagnostic(
                self.envelope(
                    method="deployment_discover",
                    issued_at=issued_at,
                    expires_at=issued_at + timedelta(minutes=2),
                )
            )

    def test_diagnostic_evidence_redacts_nested_inline_credentials(self):
        redacted = redact_diagnostics(
            {
                "connector_results": [
                    {"error": "connection failed password=secret-value"}
                ]
            }
        )
        self.assertNotIn("secret-value", str(redacted))
        self.assertIn("[REDACTED]", str(redacted))


if __name__ == "__main__":
    unittest.main()
