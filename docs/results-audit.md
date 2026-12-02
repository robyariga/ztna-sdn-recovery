# Results and evidence inventory

## Final APWiMob campaign

Source directory on the controller is `~/zta-skripsi/results/paper-recovery-dynamics-redo/`. Counts below come from the four VM summaries. Runs were grouped within each block by duration and run ID because H2 reuses identifiers across durations. Terminal values use the last recorded row per run in each summary.

| Block | Runs | Rows | Empty cells |
| --- | ---: | ---: | ---: |
| H2 duration sweep | 24 | 1,012 | 0 |
| H1 60 s | 45 | 1,529 | 0 |
| H1 15 s validation | 30 | 1,140 | 0 |
| Normal | 15 | 270 | 0 |
| Total | 114 | 3,951 | 0 |

| Block | Terminal observations |
| --- | --- |
| H2 | At each of 15, 30 and 45 s, all four repetitions finished at q=1, TS=60.00, Restricted. At each of 60, 90 and 120 s, all four finished at q=2, TS=57.50, Deny. |
| H1 60 s | q=0 in 15 runs, q=1 in 10 runs and q=2 in 20 runs. Final decisions were 10 Trusted, 14 Restricted and 21 Deny. Run `c0.6_ping_flood_rep5` finished at 52.50 and remains in the dataset. |
| H1 15 s | All 30 finished at q=1. Final decisions were 20 Restricted and 10 Deny. |
| Normal | All 15 finished at q=0 and Restricted. Ten finished at 70.00 and five at 60.00. |

The H2 history change of 50 to 25, weighted at 0.1, accounts for the 2.5-point steady-state decrease with other components fixed. At q=2, N=100 and zero residual risk, access at Restricted or above requires `0.4B + 0.2D ≥ 27.5`. Equation (11) generalizes the weighted relation. The D=100 figure marker illustrates the analytical boundary.

## Other evidence on the VMs

| Evidence | Location and audit status |
| --- | --- |
| Earlier paper campaign | Controller `~/zta-skripsi/results/paper-recovery-dynamics/` contains four summaries with 24, 1,155, 1,110 and 270 lines after the header in experiments 1–4, respectively. Mininet `~/ztna-tests/results/paper-recovery-dynamics/` has four experiment directories and a separate validation directory. |
| Early H2 implementation issue | The supplied archive separates the immediate-retry records under `_confounded_bug_immediate_retry`. Those records were excluded from the four final summaries used here. |
| Network-load exploratory check | Controller `n_network_load/` contains a dry-test CSV and log. Inventoried outside the 114-run cohort. |
| Thesis and feature checks | Mininet `~/ztna-tests/results/` has feature directories for lateral movement (two CSVs), ping flood (one), ARP spoofing (one) and IP spoofing (one), plus manual and repetition records. The controller also contains a `hasil testing/` tree. Their outcomes require a separate log-by-log review. |

## Final VM summary fingerprints

All four VM summaries match the corresponding files in the supplied ZIP byte for byte, as verified by SHA-256.

| File | SHA-256 |
| --- | --- |
| `h2_summary.csv` | `3efd9f038f57bfc02d275ba8d0cf5f67f465dbd81361407a8e1e7acb4f4ffaf6` |
| `h1_summary.csv` | `4a2462457134de731f7bb55326338c821fcd163af0c16b141b3835829a2fbffd` |
| `h1_nuance_summary.csv` | `2492d979e3433214d13b04bcd3e9af7be8b3810907a7a50d4166af7e8c744b13` |
| `normal_summary.csv` | `1863a89bcaf725ff211fb9e97b37f98a8fe8097a7792a3a92ee5f665d2f51b08` |
