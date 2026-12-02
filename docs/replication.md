# Replication guide

## Build and deployment

Use a dedicated Linux lab with Java 21, Maven, OpenDaylight 0.23.1 (Karaf 4.4.10 in the inspected installation), Python 3 and curl. From `controller-odl/`, run `mvn clean install`. The source builds the `ztna-api` and `ztna-impl` bundles and the `odl-ztna-all` feature descriptor at version `1.0.0-SNAPSHOT`.

Configure Karaf's Maven resolver to resolve the built artifacts from the lab Maven repository. In Karaf, register `mvn:org.opendaylight.ztna/odl-ztna-all/1.0.0-SNAPSHOT/xml/features` with `feature:repo-add`, install `odl-ztna-all` with `feature:install`, and check `feature:list -i` and `bundle:list`. For boot loading, merge the repository and feature entries into the distribution's configuration. The files in `karaf-config/etc/` are reference snapshots. Merge settings selectively because machine-specific paths and sanitized placeholders may require local values. The captured RESTCONF HTTP port is 8181. Keep it on the isolated lab network.

The authentication provider expects SQLite at `/opt/ztna/ztna.db`. The included `controller-odl/db/schema.sql` creates the two tables. Provision a fresh BYOD account and an owned `h1` device with locally generated credentials using `controller-odl/db/provision_lab.py`. Run it as an account with permission to create the target database, then grant the Karaf service account the access it needs. Set up a separate RESTCONF account in Karaf. The original credential-bearing seed and live database are excluded.

## Campaign controls

The capture library reads `ZTNA_ODL_HOST` (default localhost), `ZTNA_ODL_PORT` (default 8181), `ZTNA_ODL_USER`, `ZTNA_ODL_PASSWORD`, `ZTNA_TEST_USER`, `ZTNA_TEST_PASSWORD` and `ZTNA_KARAF_LOG`. Supply local lab values through the environment. Run the capture on a machine with direct read access to the active Karaf log. Store generated results in `local-runs/`.

Initialize the controller for each smoothing block with the matching JVM property `ztna.smoothing.c`. The runner's `c_value` labels the run. Verify the controller's effective value separately. Source and paper both use `S(t) = cS(t−1) + (1−c)X(t)`. Start with a normal-control smoke test and inspect one RPC to one evaluation, baseline access, and populated CSV fields before running the campaign. The runner options are available through `python3 experiments/run_scenario.py --help`.

The H2 reference runs use `c=0.6`, a baseline `B=62.5, N=100, D=0`, and evaluation at roughly 10-second intervals. Compare terminal score and quarantine count within that configuration. A wall-clock change in behavior score can change the access decision. See paper Eqs. (11)–(12) for the analytical boundary and the audit for empirical terminal values.

## Provenance and verification

The controller Java files were fetched from the VM's `~/odl/` source tree. The source provenance manifest compares them with the current Maven sources JAR on that VM. The historical campaign used a snapshot version, and its exact binary identity has not been established.

The experiment runners are from the supplied final campaign ZIP. The archive and current VM have different copies of `run_scenario.py`. This package uses the archived copy and changes credential and path configuration in `capture_lib.py` to environment inputs. The final summary CSVs match the VM byte-for-byte. The per-run selection includes the 114 final runs and excludes dry runs and early H2 trials affected by the retry bug.
