"""Run defensive health checks against a private Open5GS NRF/NSSF lab."""

from __future__ import annotations

import argparse
import asyncio
from copy import deepcopy
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ResponseReceived
from h2.exceptions import H2Error

from stage54 import stage54_single_nrf as core
from stage56 import final_4000_integrity as integrity
from stage57.diagnosis import Challenge, Health, Maintenance, Probe, Process, Scope, diagnose, signature


PROBE_TIMEOUT = 1.0
PROBE_SPACING = 0.25
NSSF_PATH = "/nnssf-nsselection/v2/network-slice-information"


@dataclass(frozen=True)
class NF:
    scope: Scope
    process: subprocess.Popen
    endpoint: tuple[str, int]
    enrolled: dict
    start_ticks: str


def process_stat(pid: int) -> tuple[str, str]:
    # The state follows the final ')' because the process name may contain spaces.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return fields[0], fields[19]


def observed_process(nf: NF) -> Process:
    try:
        state, start_ticks = process_stat(nf.process.pid)
        if start_ticks != nf.start_ticks:
            return Process.EXITED
    except (FileNotFoundError, ProcessLookupError):
        return Process.EXITED
    except (OSError, IndexError):
        return Process.UNKNOWN
    return Process.EXITED if state in {"Z", "X", "x"} else Process.RUNNING


async def nssf_http_response(endpoint: tuple[str, int]) -> Probe:
    host, port = endpoint
    reader, writer = await asyncio.open_connection(host, port)
    try:
        connection = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
        connection.initiate_connection()
        connection.send_headers(1, [
            (":method", "GET"), (":scheme", "http"),
            (":authority", f"{host}:{port}"), (":path", NSSF_PATH),
        ], end_stream=True)
        writer.write(connection.data_to_send())
        await writer.drain()
        while data := await reader.read(8192):
            for event in connection.receive_data(data):
                if isinstance(event, ResponseReceived) and event.stream_id == 1:
                    status = int(dict(event.headers)[":status"])
                    return Probe.OK if 200 <= status < 500 else Probe.ERROR
        return Probe.ERROR
    finally:
        writer.close()


async def sbi_probe(endpoint) -> Probe:
    try:
        return await asyncio.wait_for(nssf_http_response(endpoint), timeout=PROBE_TIMEOUT)
    except TimeoutError:
        return Probe.TIMEOUT
    except (ConnectionRefusedError, ConnectionResetError):
        return Probe.UNREACHABLE
    except (OSError, H2Error, ValueError, KeyError):
        return Probe.ERROR


async def registry_probe(instance_id: str) -> tuple[Probe, dict | None]:
    try:
        status, body = await asyncio.wait_for(
            core.h2_get(f"/nnrf-nfm/v1/nf-instances/{instance_id}", timeout=PROBE_TIMEOUT),
            timeout=PROBE_TIMEOUT,
        )
        if status == 404:
            return Probe.MISSING, None
        if status == 200:
            profile = json.loads(body)
            if isinstance(profile, dict):
                return Probe.OK, profile
    except TimeoutError:
        return Probe.TIMEOUT, None
    except (ConnectionRefusedError, ConnectionResetError):
        return Probe.UNREACHABLE, None
    except (OSError, RuntimeError, H2Error, ValueError):
        pass
    return Probe.ERROR, None


def profile_findings(nf: NF, document: dict, state: Process, authority_key: bytes) -> list[str]:
    row = deepcopy(nf.enrolled)
    services = document.get("nfServices", [])
    if not isinstance(services, list) or any(
        not isinstance(item, dict) or not isinstance(item.get("serviceName"), str)
        for item in services
    ):
        return ["nf_service"]
    row["profile"] = {
        "nfInstanceId": str(document.get("nfInstanceId", "")).lower(),
        "nfType": document.get("nfType"),
        "nfStatus": document.get("nfStatus"),
        "services": [item["serviceName"] for item in services],
    }
    if state == Process.EXITED:
        row["witness"]["process_alive"] = False
    return integrity.deep_violations(row, authority_key)


async def collect(nf: NF, peer: NF, challenge: Challenge, authority_key: bytes):
    process_before = observed_process(nf)
    target_readings, peer_readings, nrf_readings = [], [], []
    findings = set()
    for attempt in range(2):
        if attempt:
            await asyncio.sleep(PROBE_SPACING)
        target_sbi, peer_sbi, (nrf, profile) = await asyncio.gather(
            sbi_probe(nf.endpoint), sbi_probe(peer.endpoint), registry_probe(nf.scope.instance_id),
        )
        target_readings.append(target_sbi)
        peer_readings.append(peer_sbi)
        nrf_readings.append(nrf)
        if profile is not None:
            findings.update(profile_findings(nf, profile, process_before, authority_key))
    process_after = observed_process(nf)
    process = process_after if process_before == process_after else Process.UNKNOWN
    if process == Process.EXITED:
        findings.add("runtime_not_alive")
    return Health(
        challenge, time.time(), process, tuple(target_readings),
        tuple(peer_readings), tuple(nrf_readings), nrf_readings == [Probe.OK, Probe.OK],
    ), sorted(findings)


def start(binary: str, config: str, name: str, output: Path, processes: list) -> subprocess.Popen:
    path = output / f"{name}.yaml"
    path.write_text(config)
    env = {**os.environ, "STAGE38_WITNESS_DIR": str(core.WITNESS)}
    with (output / f"{name}.log").open("wb") as log:
        proc = subprocess.Popen(
            [binary, "-c", str(path.resolve())], stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True, env=env,
        )
    processes.append(proc)
    return proc


async def enroll(proc, endpoint, slot, authority_key) -> NF:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and proc.poll() is None:
        witness = core.read_witness().get(proc.pid)
        if witness:
            instance_id = witness["nf_instance_id"]
            nrf, profile = await registry_probe(instance_id)
            if nrf == Probe.OK and await sbi_probe(endpoint) == Probe.OK:
                if profile["nfStatus"] == "REGISTERED":
                    row, = integrity.enroll({instance_id: profile}, {proc.pid: witness})
                    row["slot"] = slot
                    integrity.attach_authority([row], authority_key)
                    if integrity.deep_violations(row, authority_key):
                        raise RuntimeError(f"invalid enrollment for slot {slot}")
                    return NF(Scope(slot, instance_id), proc, endpoint, row, process_stat(proc.pid)[1])
        await asyncio.sleep(0.1)
    raise RuntimeError(f"NSSF slot {slot} did not register or return a valid HTTP/2 response")


async def run(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    core.WITNESS = output.resolve() / "native-witness"
    core.WITNESS.mkdir()
    authority_key, health_key = secrets.token_bytes(32), secrets.token_bytes(32)
    processes, cases = [], []

    async def record(name, node, peer, expected, ticket=None, ticket_tag=""):
        challenge = Challenge(node.scope, secrets.token_hex(16), time.time())
        health, findings = await collect(node, peer, challenge, authority_key)
        decision = diagnose(
            findings, challenge, health, signature(health, health_key),
            health_key=health_key, authority_key=authority_key, now=time.time(),
            maintenance=ticket, maintenance_tag=ticket_tag,
        )
        case = {
            "case": name, "expected": expected, "observation": asdict(health),
            "legacy_findings": findings, "decision": asdict(decision),
            "maintenance": asdict(ticket) if ticket else None,
            "pass": [decision.verdict, decision.fault] == expected,
        }
        cases.append(case)
        with (output / "observations.jsonl").open("a", encoding="utf-8") as evidence:
            evidence.write(json.dumps(case, sort_keys=True) + "\n")
        print(json.dumps(case, sort_keys=True), flush=True)

    try:
        nrf = start(core.NRF_BIN, core.nrf_config(128), "nrf", output, processes)
        core.wait_tcp(core.NRF_HOST, core.PORT)
        nodes = []
        for slot in range(3):
            endpoint = core.endpoint_for(0, slot + 1)
            proc = start(core.NSSF_BIN, core.nssf_config(*endpoint), f"nssf-{slot}", output, processes)
            nodes.append(await enroll(proc, endpoint, slot, authority_key))
        test, planned, peer = nodes

        await record("baseline", test, peer, ["normal", None])
        test.process.send_signal(signal.SIGSTOP)
        try:
            await record("paused_nssf", test, peer, ["technical_fault", "nf_sbi_unavailable"])
        finally:
            test.process.send_signal(signal.SIGCONT)
        await record("after_nssf_resume", test, peer, ["normal", None])

        nrf.send_signal(signal.SIGSTOP)
        try:
            await record("paused_nrf", test, peer, ["technical_fault", "nrf_sbi_unavailable"])
        finally:
            nrf.send_signal(signal.SIGCONT)
        await record("after_nrf_resume", test, peer, ["normal", None])

        test.process.kill()
        test.process.wait(timeout=10)
        await record("unplanned_nssf_exit", test, peer, ["technical_fault", "nf_process_exit"])

        maintenance_start = time.time()
        ticket = Maintenance(planned.scope, maintenance_start, maintenance_start + 30)
        ticket_tag = signature(ticket, authority_key)
        planned.process.terminate()
        planned.process.wait(timeout=10)
        await record(
            "authorized_nssf_stop", planned, peer,
            ["authorized_maintenance", "nf_process_exit"], ticket, ticket_tag,
        )
    finally:
        core.terminate(processes)
        for proc in processes:
            proc.wait(timeout=10)

    summary = {
        "open5gs": "2.7.6",
        "cases": len(cases),
        "passed": sum(case["pass"] for case in cases),
        "verdicts": {case["case"]: case["decision"] for case in cases},
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    if summary["passed"] != 7:
        raise SystemExit("Open5GS diagnosis scenario expectation failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    asyncio.run(run(parser.parse_args().out))
