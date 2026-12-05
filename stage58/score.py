"""Score independently recorded Open5GS observations and scenario truth."""

import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import statistics


DESIGN = {(nodes, rate) for nodes in (4, 8, 16) for rate in (12, 32)}
EPISODE_CASES = {
    "nssf_exit", "nssf_sbi_stall", "nrf_sbi_stall", "authorized_stop",
    "expired_maintenance", "wrong_scope_maintenance", "joint_nssf_nrf_stall",
    "control_nf_stall", "one_failed_sbi_probe", "missing_health_observation",
}


def rows(path):
    records = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        number = item["row"]
        if number in records:
            raise ValueError(f"{path}: duplicate row {number}")
        records[number] = item
    return records


def stats(values):
    if not values:
        return None
    samples = sorted(values)
    return {
        "n": len(samples),
        "median_s": round(statistics.median(samples), 3),
        "p95_s": round(samples[math.ceil(0.95 * len(samples)) - 1], 3),
        "max_s": round(samples[-1], 3),
    }


def label(verdict, fault):
    return verdict if not fault else f"{verdict}/{fault}"


def score(input_dir):
    case_counts = defaultdict(Counter)
    traffic, normal_traffic = Counter(), Counter()
    confusion = defaultdict(Counter)
    phase_counts = defaultdict(Counter)
    timings = defaultdict(list)
    runs, design = [], set()
    for path in sorted(input_dir.rglob("run.json")):
        meta = json.loads(path.read_text(encoding="utf-8"))
        run_dir = path.parent
        source = (run_dir.parent / "source_commit.txt").read_text().strip()
        core = (run_dir.parent / "open5gs_commit.txt").read_text().strip()
        if runs and (source, core) != (runs[0]["source_commit"], runs[0]["open5gs_commit"]):
            raise ValueError("the runs were produced with different code or Open5GS binaries")
        meta.update(source_commit=source, open5gs_commit=core)
        configuration = (meta["nodes"], meta["rate"])
        if configuration in design or any(record["seed"] == meta["seed"] for record in runs):
            raise ValueError("duplicate seed or configuration")
        design.add(configuration)
        runs.append(meta)
        normal_traffic.update(meta["healthy_load"])
        traffic.update(meta["load_total"])
        observations = rows(run_dir / "observations.jsonl")
        truth = rows(run_dir / "truth.jsonl")
        if observations.keys() != truth.keys() or len(truth) != meta["rows"]:
            raise ValueError(f"{path}: truth/observation mismatch")
        if min(meta["idle_seconds"], meta["busy_seconds"]) < 60 or meta["blocks"] != 2:
            raise ValueError(f"{path}: incomplete run duration/design")
        episode_hits = defaultdict(list)
        episode_windows = Counter()
        recoveries = set()
        incident_episode_types = {}
        phases = Counter()
        for number, expected in truth.items():
            observation = observations[number]
            decision = observation["decision"]
            observed = label(decision["verdict"], decision["fault"])
            desired = label(*expected["expected"])
            phase, case, episode = (expected[k] for k in ("phase", "case", "episode"))
            phases[phase] += 1
            confusion[desired][observed] += 1
            counters = phase_counts[phase]
            counters["windows"] += 1
            counters["correct"] += int(observed == desired)
            counters["fault_alarms"] += int(decision["verdict"] == "technical_fault")
            counters["integrity_alarms"] += int(decision["verdict"] == "integrity_violation")
            counters["undetermined"] += int(decision["verdict"] == "undetermined")
            counters["legacy_integrity_flags"] += int(bool(observation["profile_findings"]))
            if phase == "incident":
                previous_case = incident_episode_types.setdefault(episode, case)
                if previous_case != case:
                    raise ValueError("episode contains multiple truth labels")
                episode_windows[episode] += 1
                case_counts[case]["windows"] += 1
                case_counts[case]["correct_windows"] += int(observed == desired)
                case_counts[case]["legacy_flag_windows"] += int(bool(observation["profile_findings"]))
                if case == "one_failed_sbi_probe" and observation["health"]["nssf"] != ["timeout", "ok"]:
                    case_counts[case]["fixture_mismatches"] += 1
                if case == "missing_health_observation" and observation["health_delivered"]:
                    case_counts[case]["fixture_mismatches"] += 1
                if observed == desired:
                    episode_hits[episode].append(observation["decision_elapsed_s"])
            elif phase == "recovery":
                if episode in recoveries:
                    raise ValueError("duplicate recovery observation")
                recoveries.add(episode)
                case_counts[case]["recovery_windows"] += 1
                if observed == desired:
                    case_counts[case]["correct_recovery"] += 1
                    timings["recovery"].append(observation["decision_elapsed_s"])
        if recoveries != incident_episode_types.keys():
            raise ValueError("missing recovery observation")
        if min(phases["healthy_idle"], phases["healthy_load"]) < 45:
            raise ValueError("healthy background data incomplete")
        if Counter(incident_episode_types.values()) != Counter({case: 2 for case in EPISODE_CASES}):
            raise ValueError("incomplete or unexpected incident set")
        for episode, case in incident_episode_types.items():
            required = 1 if case == "one_failed_sbi_probe" else 2
            if episode_windows[episode] != required:
                raise ValueError("incomplete episode window sequence")
            counters = case_counts[case]
            counters["episodes"] += 1
            if episode_hits[episode]:
                counters["matched_episodes"] += 1
                timings[case].append(min(episode_hits[episode]))
    if design != DESIGN:
        raise ValueError(f"missing configurations: {sorted(DESIGN - design)}")
    totals = Counter()
    for counts in case_counts.values():
        totals.update(counts)
    return {
        "runs": runs, "window_confusion": confusion, "by_phase": phase_counts,
        "cases": case_counts, "incident_totals": totals,
        "timing": {key: stats(values) for key, values in sorted(timings.items())},
        "healthy_load": normal_traffic, "load_total": traffic,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(exist_ok=True, parents=True)
    report = score(args.input)
    encoded = json.dumps(report, sort_keys=True, indent=2)
    args.output.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
