from dataclasses import replace
import unittest

from stage57.diagnosis import Challenge, Health, Maintenance, Probe, Process, Scope, diagnose, signature


class DiagnosisTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope(4, "test-nf")
        self.challenge = Challenge(self.scope, "nonce", 100.0)
        self.health_key = b"health-key"
        self.authority_key = b"authority-key"
        self.ok = (Probe.OK, Probe.OK)
        self.down = (Probe.TIMEOUT, Probe.UNREACHABLE)
        self.health = Health(
            self.challenge, 102.0, Process.RUNNING, self.ok, self.ok, self.ok, True,
        )

    def classify(self, health, findings=(), tag=None, **options):
        if tag is None:
            tag = signature(health, self.health_key) if health else ""
        now = options.pop("now", 103.0)
        return diagnose(
            findings, self.challenge, health, tag, health_key=self.health_key,
            authority_key=self.authority_key, now=now, **options,
        )

    def test_normal_and_single_failure(self):
        self.assertEqual(self.classify(self.health).verdict, "normal")
        transient = replace(self.health, nssf=(Probe.OK, Probe.TIMEOUT))
        self.assertEqual(self.classify(transient).verdict, "undetermined")

    def test_persistent_sbi_outage_with_healthy_peer(self):
        hung = replace(self.health, nssf=self.down)
        self.assertEqual(self.classify(hung).fault, "nf_sbi_unavailable")
        self.assertEqual(
            self.classify(replace(hung, peer=self.down)).verdict, "undetermined",
        )
        self.assertEqual(
            self.classify(replace(hung, process=Process.UNKNOWN)).verdict, "undetermined",
        )

    def test_no_fault_from_missing_profile_or_empty_samples(self):
        for health in (
            replace(self.health, nrf=(Probe.MISSING, Probe.MISSING), profiles_verified=False),
            replace(self.health, nssf=()),
            replace(self.health, nrf=(Probe.ERROR, Probe.ERROR)),
        ):
            self.assertEqual(self.classify(health).verdict, "undetermined")

    def test_registry_unavailability_requires_healthy_nssf(self):
        unavailable = replace(self.health, nrf=self.down, profiles_verified=False)
        self.assertEqual(self.classify(unavailable).fault, "nrf_sbi_unavailable")
        self.assertEqual(
            self.classify(replace(unavailable, nssf=self.down)).verdict, "undetermined",
        )

    def test_exit_with_authorized_maintenance_and_independent_signature(self):
        stopped = replace(self.health, process=Process.EXITED, nssf=self.down)
        result = self.classify(stopped, ("runtime_not_alive",))
        self.assertEqual((result.verdict, result.fault), ("technical_fault", "nf_process_exit"))
        ticket = Maintenance(self.scope, 99.0, 110.0)
        tag = signature(ticket, self.authority_key)
        self.assertEqual(
            self.classify(stopped, maintenance=ticket, maintenance_tag=tag).verdict,
            "authorized_maintenance",
        )
        self.assertEqual(
            self.classify(stopped, maintenance=ticket, maintenance_tag="unverified").verdict,
            "technical_fault",
        )
        for invalid in (
            replace(ticket, scope=Scope(4, "old-instance")),
            replace(ticket, starts_at=101.0),
            replace(ticket, ends_at=102.0),
        ):
            self.assertEqual(self.classify(
                stopped, maintenance=invalid, maintenance_tag=signature(invalid, self.authority_key),
            ).verdict, "technical_fault")

    def test_integrity_findings_survive_simultaneous_fault(self):
        exited = replace(self.health, process=Process.EXITED, nssf=self.down)
        result = self.classify(exited, ("nf_service", "runtime_not_alive"))
        self.assertEqual(result.verdict, "integrity_violation")
        self.assertEqual(result.integrity_findings, ("nf_service",))
        self.assertEqual(result.fault, "nf_process_exit")

    def test_missing_stale_or_wrong_observer_evidence(self):
        captured_elsewhere = replace(
            self.health, challenge=replace(self.challenge, nonce="old-nonce"),
        )
        original_tag = signature(self.health, self.health_key)
        tampered = replace(self.health, process=Process.EXITED, nssf=self.down)
        for result in (
            self.classify(None),
            self.classify(self.health, now=111.0),
            self.classify(captured_elsewhere),
            self.classify(tampered, tag=original_tag),
        ):
            self.assertEqual(result.verdict, "undetermined")
        self.assertEqual(
            self.classify(None, ("authority_hmac_invalid",)).verdict, "integrity_violation",
        )


if __name__ == "__main__":
    unittest.main()
