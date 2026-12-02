#!/usr/bin/env python3
"""
run_scenario.py -- satu run lengkap (reset -> baseline -> fase -> CSV),
memakai mekanisme tail-log-live capture_lib.py.

Pemakaian:
  python3 run_scenario.py <scenario> <c_value> <rep> <out_csv> [--attack-duration N] [--interval N]

scenario: normal | port_scan | ping_flood | bad_posture
"""
import argparse
import csv
import sys
import time

sys.path.insert(0, "/home/controller/zta-skripsi/results/paper-recovery-dynamics-redo/scripts")
import capture_lib as lib

SCHEMA = [
    "timestamp", "run_id", "scenario", "c_value", "rep", "phase", "elapsed_s",
    "behavior_score", "network_score", "device_score", "threat_history",
    "trust_positive", "trust_positive_smoothed",
    "R1", "R3", "R4", "R5", "R6", "risk_score",
    "trust_score",
    "quarantine_count", "quarantine_active",
    "access_allowed", "decision",
    "attack_duration_s",
]


def build_phases(scenario, attack_duration):
    p10 = lambda e: {"packet_rate": "10.00", "port_scan": 0, "icmp_rate": "0.00"}
    p_scan = lambda e: {"packet_rate": "10.00", "port_scan": 1, "icmp_rate": "0.00"}
    p_flood = lambda e: {"packet_rate": "10.00", "port_scan": 0, "icmp_rate": "150.00"}

    if scenario == "normal":
        return [("NORMAL", 180, p10, None)]
    if scenario == "port_scan":
        return [
            ("NORMAL", 60, p10, None),
            ("ATTACK", attack_duration, p_scan, None),
            ("RECOVERY", 300, p10, None),
        ]
    if scenario == "ping_flood":
        return [
            ("NORMAL", 60, p10, None),
            ("ATTACK", attack_duration, p_flood, None),
            ("RECOVERY", 300, p10, None),
        ]
    if scenario == "bad_posture":
        return [
            ("NORMAL", 60, p10, lambda: lib.submit_posture(True, True, True)),
            ("ATTACK", 60, p10, lambda: lib.submit_posture(False, False, False)),
            ("RECOVERY", 60, p10, lambda: lib.submit_posture(True, True, True)),
        ]
    raise ValueError(f"scenario tidak dikenal: {scenario}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["normal", "port_scan", "ping_flood", "bad_posture"])
    ap.add_argument("c_value")
    ap.add_argument("rep", type=int)
    ap.add_argument("out_csv")
    ap.add_argument("--attack-duration", type=int, default=60)
    ap.add_argument("--interval", type=int, default=10)
    args = ap.parse_args()

    run_id = f"c{args.c_value}_{args.scenario}_rep{args.rep}"
    attack_duration_s = args.attack_duration if args.scenario != "normal" else 0

    print(f"=== {run_id} START {time.strftime('%Y-%m-%d %H:%M:%S')} ===", flush=True)

    lib.reset_device()
    if args.scenario in ("port_scan", "ping_flood", "normal"):
        # Cegah kontaminasi device_score dari bad_posture run sebelumnya pd device
        # yg sama (ZtnaPostureProvider tdk py reset -- insiden Exp2 c=0.4 pingflood).
        lib.submit_posture(False, False, False)

    tailer = lib.LogTailer()
    login_resp = lib.login()
    if lib.is_error(login_resp):
        raise lib.CaptureError(f"login awal gagal: {login_resp}")
    baseline = tailer.capture_for_call()
    print(f"[baseline] {baseline}", flush=True)

    if (baseline["quarantine_count"] != 0
            or baseline["quarantine_active"] is not False
            or baseline["access_allowed"] is not True
            or float(baseline["threat_history"]) != 100.0):
        raise lib.CaptureError(f"BASELINE TIDAK VALID setelah reset: {baseline}")

    session_holder = [login_resp["ztna-auth:output"]["session-id"]]

    phases = build_phases(args.scenario, args.attack_duration)
    n_rows = 0
    with open(args.out_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=SCHEMA)
        writer.writeheader()
        f.flush()

        for label, duration, param_fn, on_start in phases:
            if on_start:
                on_start()
            print(f"[{label}] {duration}s", flush=True)
            start = time.time()
            while True:
                elapsed = int(time.time() - start)
                if elapsed >= duration:
                    break
                params = param_fn(elapsed)
                fields = lib.do_tick(tailer, session_holder, params)
                row = {
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "run_id": run_id,
                    "scenario": args.scenario,
                    "c_value": args.c_value,
                    "rep": args.rep,
                    "phase": label,
                    "elapsed_s": elapsed,
                    "attack_duration_s": attack_duration_s,
                    **fields,
                }
                for k in SCHEMA:
                    if row.get(k, None) in (None, ""):
                        raise lib.CaptureError(f"Kolom '{k}' kosong pd baris: {row}")
                writer.writerow(row)
                f.flush()
                n_rows += 1
                print(f"  [{elapsed:4d}s] TS={fields['trust_score']:>6} "
                      f"decision={fields['decision']:<10} "
                      f"quarantine_active={fields['quarantine_active']} "
                      f"q_count={fields['quarantine_count']}", flush=True)
                time.sleep(args.interval)

    print(f"=== {run_id} DONE {time.strftime('%Y-%m-%d %H:%M:%S')} -- {n_rows} baris, "
          f"0 kolom kosong ===", flush=True)


if __name__ == "__main__":
    main()
