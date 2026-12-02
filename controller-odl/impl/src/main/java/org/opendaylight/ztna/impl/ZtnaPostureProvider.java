/*
 * Copyright (c) 2026 ZTNA Project and others.  All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 */

package org.opendaylight.ztna.impl;

import com.google.common.util.concurrent.ListenableFuture;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.inject.Inject;
import javax.inject.Singleton;
import org.opendaylight.mdsal.binding.api.RpcProviderService;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.EvaluatePosture;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.EvaluatePostureInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.EvaluatePostureOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.EvaluatePostureOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.SubmitPosture;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.SubmitPostureInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.SubmitPostureOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.SubmitPostureOutputBuilder;
import org.opendaylight.yangtools.concepts.Registration;
import org.opendaylight.yangtools.yang.common.Decimal64;
import org.opendaylight.yangtools.yang.common.RpcResult;
import org.opendaylight.yangtools.yang.common.RpcResultBuilder;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Sumber faktor D (Device Status) -- Jeong &amp; Yang (2025) Table 4.
 *
 * <p><b>Cakupan jujur.</b> Dari 5 sub-item Table 4, yang benar-benar terpetakan hanya
 * item(1) Security Patch Status ({@code os-patched}) dan item(5) Device Encryption
 * ({@code disk-encrypted}). {@code firewall-enabled} adalah kontrol keamanan serupa
 * item(2) Antivirus Status tapi bukan item yang sama. Item(3) Device Authentication dan
 * item(4) Device Integrity belum punya sumber data.
 *
 * <p><b>Batas arsitektural.</b> Ketiga nilai berasal dari laporan device SENDIRI lewat
 * RPC submit-posture -- device yang berbohong akan dipercaya. Ini bukan kelalaian
 * implementasi: OpenFlow secara desain tidak membawa informasi L4-7/status OS
 * (lih. Jarschel et al., 2014, Future Internet 6(2)), sehingga postur perangkat memang
 * TIDAK dapat diverifikasi dari sisi controller SDN tanpa agent di endpoint.
 */
@Singleton
@Component(service = ZtnaPostureProvider.class, immediate = true)
public final class ZtnaPostureProvider implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(ZtnaPostureProvider.class);

    private static final double FULL_SCALE = 100.0;

    /** Syarat postur per device_type. Setara policy_config.posture_requirement. */
    private static final Map<String, List<String>> REQUIRED_CHECKS = Map.of(
        "iot", List.of("firewall_enabled"),
        "byod", List.of("os_patched", "firewall_enabled", "disk_encrypted"));

    /**
     * Syarat untuk device_type yang tidak ada di {@link #REQUIRED_CHECKS}.
     *
     * <p><b>PERBAIKAN FAIL-OPEN.</b> Versi lama mengembalikan skor SEMPURNA (100) saat
     * daftar syarat kosong. Karena seed.sql memberi {@code device_type='unknown'} untuk
     * h1/h2/h4, dimensi D praktis MATI untuk 3 dari 4 host -- D selalu 100 berapa pun
     * postur aslinya. Itu bertentangan dengan premis zero trust: tidak dikenal seharusnya
     * TIDAK otomatis dipercaya.
     */
    private static final List<String> DEFAULT_REQUIRED_CHECKS =
        List.of("os_patched", "firewall_enabled", "disk_encrypted");

    private final Map<String, Map<String, Boolean>> reports = new ConcurrentHashMap<>();
    private final Map<String, String> reportedAt = new ConcurrentHashMap<>();
    private final Registration reg;

    @Inject
    @Activate
    public ZtnaPostureProvider(@Reference final RpcProviderService rpcProviderService) {
        this.reg = rpcProviderService.registerRpcImplementations(
                (SubmitPosture) this::invokeSubmit,
                (EvaluatePosture) this::invokeEvaluate);
    }

    public ListenableFuture<RpcResult<SubmitPostureOutput>> invokeSubmit(
            final SubmitPostureInput input) {
        final String deviceId = input.getDeviceId();
        reports.put(deviceId, Map.of(
                "os_patched", Boolean.TRUE.equals(input.getOsPatched()),
                "firewall_enabled", Boolean.TRUE.equals(input.getFirewallEnabled()),
                "disk_encrypted", Boolean.TRUE.equals(input.getDiskEncrypted())));
        reportedAt.put(deviceId, Instant.now().toString());
        LOG.info("[POSTURE] laporan diterima device={} os={} fw={} disk={}",
                deviceId, input.getOsPatched(), input.getFirewallEnabled(),
                input.getDiskEncrypted());
        return RpcResultBuilder.success(new SubmitPostureOutputBuilder()
                .setAccepted(Boolean.TRUE).build()).buildFuture();
    }

    public ListenableFuture<RpcResult<EvaluatePostureOutput>> invokeEvaluate(
            final EvaluatePostureInput input) {
        final String deviceId = input.getDeviceId();
        final List<String> required =
                REQUIRED_CHECKS.getOrDefault(input.getDeviceType(), DEFAULT_REQUIRED_CHECKS);
        final double score = calculateScore(reports.get(deviceId), required);
        LOG.info("[POSTURE] device={} type={} D={}", deviceId, input.getDeviceType(), score);
        return RpcResultBuilder.success(new EvaluatePostureOutputBuilder()
                .setPostureScore(Decimal64.valueOf(String.format("%.1f", score)))
                .build()).buildFuture();
    }

    /**
     * [A] D = proporsi pemeriksaan yang lolos x 100 (bobot seragam per pemeriksaan).
     *
     * <p>Device yang belum pernah mengirim laporan dinilai 0.0 -- FAIL-CLOSED.
     */
    private double calculateScore(final Map<String, Boolean> report, final List<String> required) {
        if (required.isEmpty()) {
            return FULL_SCALE;
        }
        if (report == null) {
            LOG.warn("[POSTURE] belum ada laporan postur -- D=0.0 (fail-closed)");
            return 0.0;
        }
        long passed = required.stream().filter(check ->
                Boolean.TRUE.equals(report.get(check))).count();
        return (double) passed / required.size() * FULL_SCALE;
    }

    @Override
    @Deactivate
    public void close() {
        reg.close();
    }
}
