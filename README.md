# ZTNA over SDN recovery experiments

Replication materials for *Analysis of Trust Score Recovery Dynamics in Zero-Trust Network Access over Software-Defined Networks*, IEEE APWiMob 2026, paper 1571346414.

| Directory | Contents |
| --- | --- |
| `controller-odl/` | Maven project with Java providers, YANG schemas, and a SQLite schema for lab identities |
| `karaf-config/` | Sanitized OpenDaylight configuration snapshots and the installed feature descriptor |
| `mininet/` | Line and ring topology definitions from the network-emulation VM |
| `experiments/` | Campaign runners, capture library, and the four original campaign specifications |
| `results/` | 114 per-run CSVs, four campaign summaries, and SHA-256 checksums |
| `docs/` | Build and deployment notes, evidence mapping, and source provenance |

Start with the [replication guide](docs/replication.md) and [results audit](docs/results-audit.md). The experiments study controller-side recovery from controlled RESTCONF inputs. Mininet/OVS provides the testbed context. Packet-derived detection and data-plane performance are outside the reported campaign.
