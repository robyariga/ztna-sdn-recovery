#!/usr/bin/env python3
import json

ROOT = "/home/controller/zta-skripsi/results/paper-recovery-dynamics-redo"

# ---- H2: port_scan, c=0.6 tunggal (default, tidak di-sweep), n=4 tiap durasi ----
h2 = []
for dur in [15, 30, 45, 60, 90, 120]:
    for rep in range(1, 5):
        h2.append({
            "scenario": "port_scan", "c_value": "0.6", "rep": rep,
            "attack_duration": dur,
            "out_dir": f"{ROOT}/h2_portscan_duration",
            "prefix": f"h2_portscan_dur{dur}",
        })
with open(f"{ROOT}/scripts/spec_h2.json", "w") as f:
    json.dump(h2, f, indent=1)
print(f"h2: {len(h2)} runs")

# ---- Per-c blocks: H1 (60s, 3 skenario), H1-nuance (15s, 2 skenario), Normal ----
for c in ["0.4", "0.6", "0.8"]:
    specs = []
    # H1 main (60s attack): bad_posture, port_scan, ping_flood -- n=5
    for scenario, dur in [("bad_posture", 60), ("port_scan", 60), ("ping_flood", 60)]:
        for rep in range(1, 6):
            specs.append({
                "scenario": scenario, "c_value": c, "rep": rep,
                "attack_duration": dur,
                "out_dir": f"{ROOT}/h1_main_60s/c{c}",
                "prefix": f"h1_{scenario}_c{c}",
            })
    # H1-nuance (15s attack): port_scan, ping_flood -- n=5 (bad_posture TIDAK diulang)
    for scenario in ["port_scan", "ping_flood"]:
        for rep in range(1, 6):
            specs.append({
                "scenario": scenario, "c_value": c, "rep": rep,
                "attack_duration": 15,
                "out_dir": f"{ROOT}/h1_nuance_15s/c{c}",
                "prefix": f"h1n_{scenario}_c{c}",
            })
    # Normal baseline -- n=5
    for rep in range(1, 6):
        specs.append({
            "scenario": "normal", "c_value": c, "rep": rep,
            "attack_duration": 0,
            "out_dir": f"{ROOT}/normal_baseline/c{c}",
            "prefix": f"normal_c{c}",
        })
    with open(f"{ROOT}/scripts/spec_c{c}.json", "w") as f:
        json.dump(specs, f, indent=1)
    print(f"c={c}: {len(specs)} runs")

total = len(h2) + 3 * (3 * 5 + 2 * 5 + 5)
print(f"TOTAL: {total} runs")
