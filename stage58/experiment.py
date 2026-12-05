"""Expanded fault diagnosis experiment with the frozen Stage57 detector."""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
import random
import secrets
import signal
import time
from urllib.parse import urlencode

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded

from stage54 import stage54_single_nrf as core
from stage57.diagnosis import Challenge, Maintenance, diagnose, signature
from stage57.live_faults import NSSF_PATH, PROBE_TIMEOUT, collect, enroll, start


# The truth manifest is used for scheduling and scoring only.
FAULTS = {
    "nssf_exit": ("technical_fault", "nf_process_exit"),
    "nssf_sbi_stall": ("technical_fault", "nf_sbi_unavailable"),
    "nrf_sbi_stall": ("technical_fault", "nrf_sbi_unavailable"),
    "authorized_stop": ("authorized_maintenance", "nf_process_exit"),
    "expired_maintenance": ("technical_fault", "nf_process_exit"),
    "wrong_scope_maintenance": ("technical_fault", "nf_process_exit"),
    "joint_nssf_nrf_stall": ("undetermined", None),
    "control_nf_stall": ("undetermined", None),
    "one_failed_sbi_probe": ("undetermined", None),
    "missing_health_observation": ("undetermined", None),
}
NORMAL = ("normal", None)


async def select_slice(endpoint, caller_id):
    """Send a valid, read-only NSSF request and verify its response body."""
    host, port = endpoint
    query = urlencode({
        "nf-id": caller_id, "nf-type": "AMF",
        "slice-info-request-for-pdu-session": json.dumps({
            "sNssai": {"sst": 1, "sd": "000001"},
            "roamingIndication": "NON_ROAMING",
        }, separators=(",", ":")),
    })
    reader, writer = await asyncio.open_connection(host, port)
    connection = H2Connection(H2Configuration(client_side=True, header_encoding="utf-8"))
    try:
        connection.initiate_connection()
        connection.send_headers(1, [
            (":method", "GET"), (":scheme", "http"),
            (":authority", f"{host}:{port}"), (":path", f"{NSSF_PATH}?{query}"),
        ], end_stream=True)
        writer.write(connection.data_to_send())
        await writer.drain()
        status, body = None, bytearray()
        while data := await reader.read(8192):
            for event in connection.receive_data(data):
                if isinstance(event, ResponseReceived):
                    status = int(dict(event.headers)[":status"])
                elif isinstance(event, DataReceived):
                    body.extend(event.data)
                    connection.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    return status == 200 and bool(json.loads(body).get("nsiInformation"))
            pending = connection.data_to_send()
            if pending:
                writer.write(pending)
                await writer.drain()
        return False
    finally:
        writer.close()
        await writer.wait_closed()


async def workload(nodes, rate, feed, caller_id, counters):
    period = 1 / rate
    tick = asyncio.get_running_loop().time()
    while True:
        try:
            target = nodes[feed.randrange(len(nodes))]
            success = await asyncio.wait_for(select_slice(target.endpoint, caller_id), timeout=1.0)
            counters["http_200_verified" if success else "unexpected_response"] += 1
        except (OSError, TimeoutError):
            counters["transport_error"] += 1
        tick += period
        delay = tick - asyncio.get_running_loop().time()
        if delay < 0:
            counters["late_ticks"] += 1
            tick = asyncio.get_running_loop().time()
        await asyncio.sleep(max(0, delay))


class Experiment:
    def __init__(self, args):
        self.args = args
        self.output = args.out
        self.output.mkdir(parents=True, exist_ok=True)
        core.WITNESS = self.output.resolve() / "native-witness"
        core.WITNESS.mkdir()
        self.rng = random.Random(args.seed)
        self.feed = random.Random(args.seed + 100_000)
        self.authority_key = secrets.token_bytes(32)
        self.health_key = secrets.token_bytes(32)
        self.caller_id = "00000000-0000-4000-8000-000000005800"
        self.processes, self.nodes = [], []
        self.rows = 0

    async def launch(self, slot):
        endpoint = core.endpoint_for(0, slot + 1)
        config = core.nssf_config(*endpoint).replace("sd: 1", "sd: '000001'")
        process = start(
            core.NSSF_BIN, config, f"nssf-{slot}-{len(self.processes)}",
            self.output, self.processes,
        )
        return await enroll(process, endpoint, slot, self.authority_key)

    def write(self, name, record):
        with (self.output / name).open("a", encoding="utf-8") as file:
            file.write(json.dumps(record, sort_keys=True) + "\n")

    async def observe(self, target, peer, label, ticket=None, tag="", missing=False):
        challenge = Challenge(target.scope, secrets.token_hex(16), time.time())
        health, findings = await collect(target, peer, challenge, self.authority_key)
        candidate = None if missing else health
        decision = diagnose(
            findings, challenge, candidate, signature(candidate, self.health_key) if candidate else "",
            health_key=self.health_key, authority_key=self.authority_key,
            now=time.time(), maintenance=ticket, maintenance_tag=tag,
        )
        self.rows += 1
        self.write("observations.jsonl", {
            "row": self.rows, "peer_slot": peer.scope.slot, "health": asdict(health),
            "health_delivered": candidate is not None, "profile_findings": findings,
            "decision": asdict(decision), "maintenance": asdict(ticket) if ticket else None,
            "decision_elapsed_s": time.monotonic() - label["onset_monotonic"],
        })
        self.write("truth.jsonl", {"row": self.rows, **label})

    async def observed_background(self, duration, name):
        start_time = time.monotonic()
        tick = start_time
        window = 0
        while tick < start_time + duration:
            await asyncio.sleep(max(0, tick - time.monotonic()))
            target, peer = self.rng.sample(self.nodes, 2)
            await self.observe(target, peer, {
                "phase": name, "episode": f"{name}-{window}", "case": name,
                "expected": NORMAL, "onset_monotonic": tick,
            })
            window += 1
            # Keep labels tied to actual observation times if a slow probe overruns.
            tick = max(tick + 1, time.monotonic())

    async def episode(self, name, episode_id):
        target, peer = self.rng.sample(self.nodes, 2)
        ticket = tag = None
        stopped, resumable, recovery_task = False, [], None
        if name in {"authorized_stop", "expired_maintenance", "wrong_scope_maintenance"}:
            starts = time.time()
            scope = peer.scope if name == "wrong_scope_maintenance" else target.scope
            ends = starts + (0.25 if name == "expired_maintenance" else 30)
            ticket = Maintenance(scope, starts, ends)
            tag = signature(ticket, self.authority_key)
            if name == "expired_maintenance":
                await asyncio.sleep(0.35)

        onset = time.monotonic()
        try:
            if name in {"nssf_exit", "expired_maintenance", "wrong_scope_maintenance"}:
                target.process.kill()
                target.process.wait(timeout=10)
                stopped = True
            elif name == "authorized_stop":
                target.process.terminate()
                target.process.wait(timeout=10)
                stopped = True
            else:
                if name in {"nssf_sbi_stall", "joint_nssf_nrf_stall", "one_failed_sbi_probe"}:
                    resumable.append(target.process)
                if name in {"nrf_sbi_stall", "joint_nssf_nrf_stall"}:
                    resumable.append(self.nrf)
                if name == "control_nf_stall":
                    resumable.append(peer.process)
                for process in resumable:
                    process.send_signal(signal.SIGSTOP)
            # Vary the phase of the first observation after onset.
            await asyncio.sleep(self.rng.uniform(0.04, 0.30))
            samples = 1 if name == "one_failed_sbi_probe" else 2
            if name == "one_failed_sbi_probe":
                async def resume_after_first_probe():
                    await asyncio.sleep(PROBE_TIMEOUT + 0.10)
                    target.process.send_signal(signal.SIGCONT)
                recovery_task = asyncio.create_task(resume_after_first_probe())
            for window in range(samples):
                await self.observe(target, peer, {
                    "phase": "incident", "episode": episode_id, "case": name,
                    "expected": FAULTS[name], "window": window, "onset_monotonic": onset,
                }, ticket=ticket, tag=tag or "", missing=name == "missing_health_observation")
        finally:
            if recovery_task:
                recovery_task.cancel()
                await asyncio.gather(recovery_task, return_exceptions=True)
            for process in resumable:
                if process.poll() is None:
                    process.send_signal(signal.SIGCONT)
        recovered_at = time.monotonic()
        if stopped:
            previous_instance = target.scope.instance_id
            target = await self.launch(target.scope.slot)
            if target.scope.instance_id == previous_instance:
                raise RuntimeError("restarted NSSF reused its old enrolled identity")
            self.nodes[target.scope.slot] = target
        await self.observe(target, peer, {
            "phase": "recovery", "episode": episode_id, "case": name,
            "expected": NORMAL, "onset_monotonic": recovered_at,
        })

    async def run(self):
        try:
            self.nrf = start(core.NRF_BIN, core.nrf_config(128), "nrf", self.output, self.processes)
            core.wait_tcp(core.NRF_HOST, core.PORT)
            for slot in range(self.args.nodes):
                self.nodes.append(await self.launch(slot))
            if not await asyncio.wait_for(select_slice(self.nodes[0].endpoint, self.caller_id), 2):
                raise RuntimeError("valid NSSF slice selection did not return HTTP 200 with nsiInformation")

            print(f"seed={self.args.seed} live_nssf={len(self.nodes)} slice_selection_verified=true", flush=True)
            await self.observed_background(self.args.idle, "healthy_idle")
            counters = Counter()
            load = asyncio.create_task(workload(self.nodes, self.args.rate, self.feed, self.caller_id, counters))
            try:
                await self.observed_background(self.args.busy, "healthy_load")
                normal_load = dict(counters)
                if normal_load.get("http_200_verified", 0) < 100:
                    raise RuntimeError("normal load did not complete enough genuine slice selections")

                for block in range(self.args.blocks):
                    order = list(FAULTS)
                    self.rng.shuffle(order)
                    for index, name in enumerate(order):
                        await self.episode(name, f"{block}-{index}")
                    print(f"seed={self.args.seed} incident_block={block + 1} rows={self.rows}", flush=True)
            finally:
                if not load.done():
                    load.cancel()
                response, = await asyncio.gather(load, return_exceptions=True)
                if not isinstance(response, asyncio.CancelledError):
                    raise RuntimeError("slice selection workload quit") from response
            (self.output / "run.json").write_text(json.dumps({
                "seed": self.args.seed, "nodes": self.args.nodes,
                "idle_seconds": self.args.idle, "busy_seconds": self.args.busy,
                "rate": self.args.rate, "blocks": self.args.blocks,
                "rows": self.rows, "healthy_load": normal_load,
                "load_total": dict(counters),
            }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        finally:
            core.terminate(self.processes)
            for process in self.processes:
                process.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--nodes", type=int, choices=[4, 8, 16], required=True)
    parser.add_argument("--rate", type=int, choices=[12, 32], required=True)
    parser.add_argument("--idle", type=int, default=60)
    parser.add_argument("--busy", type=int, default=120)
    parser.add_argument("--blocks", type=int, default=2)
    asyncio.run(Experiment(parser.parse_args()).run())
