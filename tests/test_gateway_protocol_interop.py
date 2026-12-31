# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Real C#/Python wire compatibility using synthetic bindings; no native effects."""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("gateway_interop", ROOT / "src" / "gateway-linux-supervisor.py")
gateway = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gateway)


@unittest.skipUnless(os.name == "nt", "Windows x64 .NET Framework compiler required")
class InteropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="hw-gateway-wire-")
        cls.executable = pathlib.Path(cls.directory.name) / "GatewayOwner.Offline.exe"
        compiler = pathlib.Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        sources = [ROOT / "services" / ("GatewayOwner." + name + ".cs") for name in ("Policy", "Native", "Profile", "Worker", "WorkerNative", "Pipe", "Protocol", "Supervision", "State", "StateNative", "Provision", "Removal", "RemovalArchive", "InterruptedRemoval", "Inspection", "WslControl", "WslOwnership", "OwnerConfig", "Controller", "Bundle", "Staging", "ImportInput", "ImportAttempt", "InitializationKey", "KeyRecovery", "InterruptedImport", "InitializedRollback", "InitializedRollback.Native", "InitializedRollback.Client", "InitializedRollback.Archive", "ImportCompletion", "ImportOrigin", "ImportStop", "ImportTransition", "ImportPublication", "PublicationRecovery", "RecoveryStop", "CommittedWitness", "Retirement", "RetirementNative", "RetirementStop", "RetirementExecution", "RuntimeAdmission", "RuntimeAdmissionNative", "RuntimeController", "Configuration", "ImportHistoryV2", "ImportNamespace", "ProcessKernel", "ImportClient", "ImportSession", "ImportHardening", "ConfigurationImage", "ConfigurationImageNative", "ConfigurationImageMetadata", "ConfigurationResource", "ConfigurationParent", "InitializationParent", "Exchange", "ExchangeClient", "ImportCoordinator", "RuntimeKey", "RuntimeKeyNative", "Completion", "CompletionNative", "TokenBroker", "TokenBrokerNative", "WebAdmission", "TransportGrant", "HostRuntime", "Preparation", "PreparationNative", "Installation", "InstallationNative", "InstallationDirectories", "InstallationStore", "Setup", "SetupNative", "LifecycleNative")]
        result = subprocess.run([str(compiler), "/nologo", "/warnaserror+", "/target:exe", "/main:GatewayOwnerOffline", "/platform:x64", "/optimize+", "/reference:System.dll", "/reference:System.Core.dll", "/reference:System.Security.dll",
                                 "/out:" + str(cls.executable), *map(str, sources), str(ROOT / "services/GatewayOwner.LifecycleNative.cs"), str(ROOT / "tests/GatewayOwner.Offline.cs"), str(ROOT / "tests/GatewayOwner.Transport.cs"), str(ROOT / "tests/GatewayOwner.Lifecycle.cs"), str(ROOT / "tests/GatewayOwner.WslControl.cs"), str(ROOT / "tests/GatewayOwner.Bundle.cs"), str(ROOT / "tests/GatewayOwner.Staging.cs"), str(ROOT / "tests/GatewayOwner.ImportInput.cs"), str(ROOT / "tests/GatewayOwner.ImportAttempt.cs"), str(ROOT / "tests/GatewayOwner.InitializationKey.cs"), str(ROOT / "tests/GatewayOwner.KeyRecovery.cs"), str(ROOT / "tests/GatewayOwner.InterruptedImport.cs"), str(ROOT / "tests/GatewayOwner.InterruptedRemoval.cs"), str(ROOT / "tests/GatewayOwner.InitializedRollback.cs"), str(ROOT / "tests/GatewayOwner.ImportCompletion.cs"), str(ROOT / "tests/GatewayOwner.ImportOrigin.cs"), str(ROOT / "tests/GatewayOwner.ImportStop.cs"), str(ROOT / "tests/GatewayOwner.ImportTransition.cs"), str(ROOT / "tests/GatewayOwner.ImportPublication.cs"), str(ROOT / "tests/GatewayOwner.PublicationRecovery.cs"), str(ROOT / "tests/GatewayOwner.RecoveryStop.cs"), str(ROOT / "tests/GatewayOwner.CommittedWitness.cs"), str(ROOT / "tests/GatewayOwner.Retirement.cs"), str(ROOT / "tests/GatewayOwner.RetirementNative.cs"), str(ROOT / "tests/GatewayOwner.RetirementStop.cs"), str(ROOT / "tests/GatewayOwner.RetirementExecution.cs"), str(ROOT / "tests/GatewayOwner.RuntimeAdmission.cs"), str(ROOT / "tests/GatewayOwner.Configuration.cs"), str(ROOT / "tests/GatewayOwner.ImportHistoryV2.cs"), str(ROOT / "tests/GatewayOwner.ImportNamespace.cs"), str(ROOT / "tests/GatewayOwner.ImportClient.cs"), str(ROOT / "tests/GatewayOwner.ImportHardening.cs"), str(ROOT / "tests/GatewayOwner.Exchange.cs"), str(ROOT / "tests/GatewayOwner.ConfigurationResource.cs"), str(ROOT / "tests/GatewayOwner.ConfigurationParent.cs"), str(ROOT / "tests/GatewayOwner.InitializationParent.cs"), str(ROOT / "tests/GatewayOwner.ConfigurationMetadata.cs"), str(ROOT / "tests/GatewayOwner.ConfigurationImage.cs"), str(ROOT / "tests/GatewayOwner.ImportCoordinator.cs"), str(ROOT / "tests/GatewayOwner.RuntimeKey.cs"), str(ROOT / "tests/GatewayOwner.Completion.cs"), str(ROOT / "tests/GatewayOwner.TokenBroker.cs"), str(ROOT / "tests/GatewayOwner.TransportGrant.cs"), str(ROOT / "tests/GatewayOwner.HostRuntime.cs"), str(ROOT / "tests/GatewayOwner.Preparation.cs"), str(ROOT / "tests/GatewayOwner.Installation.cs"), str(ROOT / "tests/GatewayOwner.Setup.cs")], capture_output=True, timeout=30)
        if result.returncode:
            cls.directory.cleanup()
            raise AssertionError(result.stdout.decode(errors="replace"))

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def statuses(self):
        result = subprocess.run([str(self.executable), "--protocol-control"], capture_output=True, check=True, timeout=10)
        frames = [gateway.parse_frame(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(frames), 3)
        binding = frames[0]
        installation = {name: binding[name] for name in ("installationId", "sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid")}
        installation.update(formatVersion=1, packageVersion="1.3.7", schemaVersion=9, runUid=10001, runGid=10001)
        control = gateway.Control(installation)
        reporter = gateway.Reporter()
        reporter.control = control
        reporter.web_pin = 'f'*64  # Synthetic identity, no native TLS claim.
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            for frame, now, state in zip(frames, (0, 2, 4), ("running-unverified", "lease-ack", "stopped")):
                control.accept(frame, now)
                reporter.write(state)
        raw = output.getvalue().encode()
        for line in raw.splitlines():
            record = json.loads(line)
            self.assertFalse(record["gatewayVerified"])
            self.assertFalse(record["guestSessionVerified"])
            self.assertEqual(record["sourceTree"], installation["sourceTree"])
        return raw

    def test_actual_csharp_control_and_python_status_round_trip(self):
        result = subprocess.run([str(self.executable), "--protocol-status"], input=self.statuses(), capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b"PASS_OFFLINE_CROSS_LANGUAGE_PROTOCOL_ONLY")

    def test_actual_csharp_status_parser_rejects_stale_python_identity(self):
        raw = self.statuses().replace(b'"sourceTree":"' + b"b" * 40, b'"sourceTree":"' + b"e" * 40)
        result = subprocess.run([str(self.executable), "--protocol-status"], input=raw, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"PASS", result.stdout)
        self.assertIn(b"GW_PROTOCOL_REJECTED", result.stderr)

    def initialization_packet(self):
        result = subprocess.run([str(self.executable), "--initialize-control"], capture_output=True, check=True, timeout=10)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(len(result.stdout.splitlines()), 1)
        stream = io.BytesIO(result.stdout)
        value = gateway.initialization_input(lambda count: stream.read(min(count, 17)), lambda: True, lambda: 0)
        self.assertEqual(result.stdout, (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode())
        self.assertEqual(value["operation"], "initialize")
        self.assertEqual(set(value), {"operation", "operationId", "installation", "keyGeneration", "nonce", "secretKey"})
        return value

    def initialization_ack(self, value):
        # Exercise the actual initializer and native publication algorithm with
        # the explicit in-memory POSIX kernel; no host/WSL/Linux effects.
        spec = importlib.util.spec_from_file_location("initialization_interop_fixture", ROOT / "tests/test_gateway_initialize.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        kernel = fixture.PosixFake()
        result = fixture.run_native(value,kernel)
        self.assertEqual(kernel.fds, {})
        self.assertFalse(result["gatewayVerified"])
        self.assertFalse(result["guestSessionVerified"])
        raw = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.assertNotIn(value["secretKey"].encode(), raw)
        return raw

    def test_actual_csharp_initialization_packet_and_python_native_algorithm_ack(self):
        raw = self.initialization_ack(self.initialization_packet())
        result = subprocess.run([str(self.executable), "--initialize-status"], input=raw, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b"PASS_OFFLINE_INITIALIZATION_WIRE_ONLY")
        self.assertEqual(result.stderr, b"")

    def test_actual_csharp_initialization_rejects_valid_but_foreign_key_or_binding(self):
        original = self.initialization_packet()
        for field in ("secretKey", "nonce", "operationId", "keyGeneration", "sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid", "installationId"):
            with self.subTest(field=field):
                value = json.loads(json.dumps(original))
                target = value if field in value else value["installation"]
                if field in ("operationId", "keyGeneration", "installationId"):
                    target[field] = "55555555-5555-4555-8555-555555555555"
                elif field == "windowsOwnerSid":
                    target[field] = "S-1-5-21-1001-2002-3003-1005"
                else:
                    target[field] = "e" * len(target[field])
                raw = self.initialization_ack(value)
                result = subprocess.run([str(self.executable), "--initialize-status"], input=raw, capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"PASS", result.stdout)
                self.assertIn(b"GW_INITIALIZE_REJECTED", result.stderr)
                self.assertNotIn(value["secretKey"].encode(), result.stdout + result.stderr)

    def test_actual_csharp_initialization_rejects_blocked_or_extra_output(self):
        raw = self.initialization_ack(self.initialization_packet())
        for invalid in (b'{"state":"initialization-blocked","reason":"initialization-failed"}\n', raw + raw, raw[:-1], raw + b"log\n"):
            result = subprocess.run([str(self.executable), "--initialize-status"], input=invalid, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"PASS", result.stdout)
            self.assertIn(b"GW_INITIALIZE_REJECTED", result.stderr)

    def conversation(self, delayed_operation, delay_seconds, *, mode="--protocol-conversation"):
        process = subprocess.Popen([str(self.executable), mode], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        errors, transcript = [], []

        def respond():
            try:
                control, reporter = None, gateway.Reporter()
                reporter.web_pin = 'f'*64
                for state in ("running-unverified", "lease-ack", "stopped"):
                    raw = process.stdout.readline()
                    transcript.append(raw)
                    frame = gateway.parse_frame(raw.rstrip(b"\n"))
                    if control is None:
                        installation = {name: frame[name] for name in ("installationId", "sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid")}
                        installation.update(formatVersion=1, packageVersion="1.3.7", schemaVersion=9, runUid=10001, runGid=10001)
                        control = gateway.Control(installation)
                        reporter.control = control
                    control.accept(frame, time.monotonic())
                    if frame["operation"] == delayed_operation:
                        time.sleep(delay_seconds)
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        reporter.write(state)
                    process.stdin.write(output.getvalue().encode())
                    process.stdin.flush()
                transcript.append(process.stdout.readline())
            except Exception as error:
                errors.append(error)

        thread = threading.Thread(target=respond, daemon=True)
        thread.start()
        try:
            process.wait(timeout=15)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            thread.join(timeout=5)
            stderr = process.stderr.read()
            for stream in (process.stdin, process.stdout, process.stderr):
                try:
                    stream.close()
                except OSError:
                    if stream is not process.stdin or process.returncode == 0:
                        raise
        self.assertFalse(thread.is_alive())
        return process.returncode, transcript, stderr, errors

    def test_delayed_python_stop_ack_through_real_conversation_and_pipe(self):
        # Allow the two-second TERM grace before the synthetic peer replies.
        code, transcript, stderr, errors = self.conversation("stop", 2.1)
        self.assertEqual(code, 0, (stderr, errors))
        self.assertFalse(errors)
        self.assertEqual(transcript[-1].strip(), b"PASS_OFFLINE_DELAYED_CONVERSATION_ONLY")

    def test_heartbeat_ack_within_budget_completes_conversation(self):
        code, transcript, stderr, errors = self.conversation("heartbeat", 2.1)
        self.assertEqual(code, 0, (stderr, errors))
        self.assertFalse(errors)
        self.assertEqual(transcript[-1].strip(), b"PASS_OFFLINE_DELAYED_CONVERSATION_ONLY")

    def test_heartbeat_ack_past_budget_faults_without_replay(self):
        # A heartbeat has eight seconds to be answered.
        code, transcript, stderr, errors = self.conversation("heartbeat", 9.0)
        self.assertNotEqual(code, 0, (stderr, errors))
        self.assertIn(b"GW_PROTOCOL_TRANSPORT_FAILED", stderr)
        operations = [gateway.parse_frame(raw.rstrip(b"\n"))["operation"] for raw in transcript]
        self.assertEqual(operations, ["start", "heartbeat"])

    def test_autonomous_lease_and_stderr_lifetime_with_python_peer(self):
        code, transcript, stderr, errors = self.conversation("stop", 2.1, mode="--supervision-conversation")
        self.assertEqual(code, 0, (stderr, errors))
        self.assertFalse(errors)
        self.assertEqual(transcript[-1].strip(), b"PASS_OFFLINE_AUTONOMOUS_SUPERVISION_ONLY")


if __name__ == "__main__":
    unittest.main()
