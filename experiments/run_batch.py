#!/usr/bin/env python3
"""
run_batch.py <spec.json> <master_log>

Jalankan sederet run_scenario.py SEKUENSIAL sesuai spec.json (list of
dict: scenario, c_value, rep, attack_duration, out_dir, prefix).

Berhenti TOTAL (exit 1) begitu SATU run gagal (exit code != 0) -- TIDAK
melanjutkan ke run berikutnya dgn diam-diam melewati yang gagal. Sesuai
prinsip "run tidak dihitung, ulang sebelum lanjut".
"""
import json
import os
import subprocess
import sys
import time

RUN_SCENARIO = "/home/controller/zta-skripsi/results/paper-recovery-dynamics-redo/scripts/run_scenario.py"


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def run_one(spec, master_log):
    out_dir = spec["out_dir"]
    log_dir = os.path.join(out_dir, "logs")
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)

    fname = f"{spec['prefix']}_rep{spec['rep']}.csv"
    out_csv = os.path.join(out_dir, fname)
    log_path = os.path.join(log_dir, f"{spec['prefix']}_rep{spec['rep']}.log")

    with open(master_log, "a") as ml:
        ml.write(f"[{now()}] {spec['scenario']} c={spec['c_value']} rep={spec['rep']} "
                  f"dur={spec['attack_duration']} out={out_csv} START\n")
        ml.flush()

    cmd = ["python3", RUN_SCENARIO, spec["scenario"], str(spec["c_value"]), str(spec["rep"]),
           out_csv, "--attack-duration", str(spec["attack_duration"])]
    with open(log_path, "w") as lf:
        result = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT)

    status = "OK" if result.returncode == 0 else f"FAILED(exit={result.returncode})"
    with open(master_log, "a") as ml:
        ml.write(f"[{now()}] {spec['scenario']} c={spec['c_value']} rep={spec['rep']} "
                  f"dur={spec['attack_duration']} END status={status}\n")
        ml.flush()
    return result.returncode == 0


def main():
    spec_file, master_log = sys.argv[1], sys.argv[2]
    with open(spec_file) as f:
        specs = json.load(f)

    with open(master_log, "a") as ml:
        ml.write(f"===== BATCH START {now()} -- {len(specs)} run(s) dari {spec_file} =====\n")

    for i, spec in enumerate(specs, start=1):
        ok = run_one(spec, master_log)
        if not ok:
            with open(master_log, "a") as ml:
                ml.write(f"===== BATCH HALTED {now()} pd run {i}/{len(specs)}: {spec} =====\n")
            print(f"HALTED at run {i}/{len(specs)}: {spec}", file=sys.stderr)
            sys.exit(1)

    with open(master_log, "a") as ml:
        ml.write(f"===== BATCH DONE {now()} -- {len(specs)}/{len(specs)} run sukses =====\n")
    print(f"ALL {len(specs)} RUNS OK")


if __name__ == "__main__":
    main()
