"""Correlate NFProfile integrity with authenticated operational observations."""

from dataclasses import asdict, dataclass
from enum import StrEnum
import hashlib
import hmac
import json
import math


class Probe(StrEnum):
    OK = "ok"
    TIMEOUT = "timeout"
    UNREACHABLE = "unreachable"
    ERROR = "error"
    MISSING = "missing"


class Process(StrEnum):
    RUNNING = "running"
    EXITED = "exited"
    UNKNOWN = "unknown"


FAILURES = {Probe.TIMEOUT, Probe.UNREACHABLE}
REGISTRY_RESPONSES = {Probe.OK, Probe.MISSING}


@dataclass(frozen=True)
class Scope:
    slot: int
    instance_id: str


@dataclass(frozen=True)
class Challenge:
    scope: Scope
    nonce: str
    issued_at: float


@dataclass(frozen=True)
class Health:
    challenge: Challenge
    observed_at: float
    process: Process
    nssf: tuple[Probe, Probe]
    peer: tuple[Probe, Probe]
    nrf: tuple[Probe, Probe]
    profiles_verified: bool


@dataclass(frozen=True)
class Maintenance:
    scope: Scope
    starts_at: float
    ends_at: float


@dataclass(frozen=True)
class Decision:
    verdict: str
    integrity_findings: tuple[str, ...] = ()
    fault: str | None = None
    reason: str | None = None


def signature(payload: Health | Maintenance, key: bytes) -> str:
    message = json.dumps(asdict(payload), sort_keys=True, separators=(",", ":"), allow_nan=False)
    domain = f"open5gs-diagnosis-v1/{type(payload).__name__}/"
    return hmac.digest(key, (domain + message).encode(), hashlib.sha256).hex()


def authentic(payload: Health | Maintenance, tag: str, key: bytes) -> bool:
    try:
        return hmac.compare_digest(signature(payload, key), tag)
    except (TypeError, ValueError):
        return False


def maintenance_active(ticket, challenge, end, tag, authority_key) -> bool:
    return (
        ticket is not None
        and ticket.scope == challenge.scope
        and math.isfinite(ticket.starts_at)
        and math.isfinite(ticket.ends_at)
        and ticket.starts_at <= challenge.issued_at <= end < ticket.ends_at
        and authentic(ticket, tag, authority_key)
    )


def diagnose(
    findings,
    challenge: Challenge,
    health: Health | None,
    health_tag: str,
    *,
    health_key: bytes,
    authority_key: bytes,
    now: float,
    maintenance: Maintenance | None = None,
    maintenance_tag: str = "",
) -> Decision:
    """Preserve integrity evidence even when an operational fault co-occurs."""
    source_findings = set(findings)
    integrity = tuple(sorted(source_findings - {"runtime_not_alive"}))
    fresh = (
        health is not None
        and health.challenge == challenge
        and challenge.issued_at <= health.observed_at <= now <= challenge.issued_at + 10
        and all(len(readings) == 2 for readings in (health.nssf, health.peer, health.nrf))
        and authentic(health, health_tag, health_key)
    )
    fault = None
    verdict = "undetermined"
    reason = "health_evidence_unavailable"
    if fresh:
        nssf_ok = all(probe == Probe.OK for probe in health.nssf)
        peer_ok = all(probe == Probe.OK for probe in health.peer)
        nrf_ok = all(probe == Probe.OK for probe in health.nrf)
        nrf_observed = all(probe in REGISTRY_RESPONSES for probe in health.nrf)
        nssf_down = all(probe in FAILURES for probe in health.nssf)
        nrf_down = all(probe in FAILURES for probe in health.nrf)
        reason = "operational_evidence_inconclusive"
        if nssf_down and peer_ok and nrf_observed:
            if health.process == Process.EXITED:
                fault = "nf_process_exit"
            elif health.process == Process.RUNNING:
                fault = "nf_sbi_unavailable"
        elif nrf_down and nssf_ok and peer_ok and health.process == Process.RUNNING:
            fault = "nrf_sbi_unavailable"
        elif (
            nssf_ok and peer_ok and nrf_ok and health.profiles_verified
            and health.process == Process.RUNNING and "runtime_not_alive" not in source_findings
        ):
            verdict = "normal"
            reason = None
        if fault is not None:
            verdict = "technical_fault"
            reason = None
            if fault.startswith("nf_") and maintenance_active(
                maintenance, challenge, health.observed_at, maintenance_tag, authority_key
            ):
                verdict = "authorized_maintenance"
    if integrity:
        return Decision("integrity_violation", integrity, fault, reason)
    return Decision(verdict, fault=fault, reason=reason)
