/*
 * Copyright (c) 2026 ZTNA Project and others.  All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 */

package org.opendaylight.ztna.impl;

import com.google.common.util.concurrent.ListenableFuture;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import javax.inject.Inject;
import javax.inject.Singleton;
import org.opendaylight.mdsal.binding.api.DataBroker;
import org.opendaylight.mdsal.binding.api.ReadTransaction;
import org.opendaylight.mdsal.binding.api.RpcProviderService;
import org.opendaylight.mdsal.common.api.LogicalDatastoreType;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.common.rev260801.VlanDecision;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EnforceSegmentation;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EnforceSegmentationInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EnforceSegmentationOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EnforceSegmentationOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EvaluatePolicy;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EvaluatePolicyInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EvaluatePolicyOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EvaluatePolicyOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.PolicyConfig;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.policy.config.Rule;
import org.opendaylight.yangtools.binding.DataObjectIdentifier;
import org.opendaylight.yangtools.concepts.Registration;
import org.opendaylight.yangtools.yang.common.RpcResult;
import org.opendaylight.yangtools.yang.common.RpcResultBuilder;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Policy Administrator (PA) -- memetakan trust score jadi VlanDecision.
 *
 * <p><b>[E] Batas tier 80/60</b> diselaraskan ke pita tiga tingkat Jeong &amp; Yang (2025):
 * {@code TS>=80 Allow}, {@code 60<=TS<80 autentikasi tambahan}, {@code TS<60 Block}.
 *
 * <p>Pita tengah paper mensyaratkan MFA. Sistem ini TIDAK punya mekanisme MFA
 * (ztna-auth.yang eksplisit tanpa mfa-verified), sehingga dipetakan ulang ke tier
 * <b>Restricted</b> yang sudah ada di PEP: jalur ke segmen Server diblokir, hub-spoke
 * tetap berlaku. Ini pemetaan sadar ke kapabilitas yang tersedia, bukan adopsi harfiah.
 *
 * <p><b>Restricted TIDAK meminta login ulang.</b> Alasannya bukan sekadar penyederhanaan:
 * memaksa re-login akan menaikkan hitungan Login Frequency (Table 2 item 1), yang justru
 * MENURUNKAN faktor B -- device di zona borderline bisa terdorong dari Restricted ke Deny,
 * kebalikan dari maksud "verifikasi ulang supaya lebih yakin".
 */
@Singleton
@Component(service = ZtnaPolicyProvider.class, immediate = true)
public final class ZtnaPolicyProvider implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(ZtnaPolicyProvider.class);

    /** [E] Jeong & Yang -- batas Allow. */
    private static final double TIER_TRUSTED_MIN = 80.0;
    /** [E] Jeong & Yang -- batas Block. */
    private static final double TIER_RESTRICTED_MIN = 60.0;

    private final DataBroker dataBroker;
    private final Registration reg;

    @Inject
    @Activate
    public ZtnaPolicyProvider(@Reference final RpcProviderService rpcProviderService,
                              @Reference final DataBroker dataBroker) {
        this.dataBroker = dataBroker;
        this.reg = rpcProviderService.registerRpcImplementations(
                (EvaluatePolicy) this::invokeEvaluate,
                (EnforceSegmentation) this::invokeEnforce);
    }

    public ListenableFuture<RpcResult<EvaluatePolicyOutput>> invokeEvaluate(
            final EvaluatePolicyInput input) {
        final double trust = input.getTrustScore() != null
                ? input.getTrustScore().doubleValue() : 0.0;
        final VlanDecision decision = matchRules(input, trust).orElseGet(() -> tierOf(trust));
        LOG.info("[POLICY] role={} dept={} type={} TS={} -> {}",
                input.getRole(), input.getDepartment(), input.getDeviceType(),
                trust, decision);
        return RpcResultBuilder.success(new EvaluatePolicyOutputBuilder()
                .setVlanDecision(decision).build()).buildFuture();
    }

    /**
     * Tier global [E]. Dipakai kalau tidak ada rule JSON Policy yang cocok.
     */
    private static VlanDecision tierOf(final double trust) {
        if (trust >= TIER_TRUSTED_MIN) {
            return VlanDecision.Trusted;
        }
        if (trust >= TIER_RESTRICTED_MIN) {
            return VlanDecision.Restricted;
        }
        return VlanDecision.Quarantine;
    }

    /**
     * RBAC/ABAC dari container policy-config (bisa di-PUT lewat RESTCONF tanpa rebuild).
     *
     * <p>PENTING -- interaksi dengan tier global: rule yang cocok DAN memenuhi min-trust
     * akan mengembalikan vlan-decision rule itu, MENIMPA hasil {@link #tierOf}. Kalau
     * min-trust rule tidak terpenuhi, rule dilewati dan evaluasi jatuh ke tier global.
     * Dengan begitu min-trust per-rule berperan sebagai syarat TAMBAHAN, bukan sumber
     * kebenaran yang bertentangan dengan batas 80/60.
     */
    private Optional<VlanDecision> matchRules(final EvaluatePolicyInput input, final double trust) {
        final List<Rule> rules = readRules();
        return rules.stream()
                .sorted(Comparator.comparingInt(rule ->
                        rule.getPriority() != null ? -rule.getPriority().intValue() : 0))
                .filter(rule -> matches(rule.getRole(), input.getRole()))
                .filter(rule -> matches(rule.getDepartment(), input.getDepartment()))
                .filter(rule -> matches(rule.getDeviceType(), input.getDeviceType()))
                .filter(rule -> rule.getMinTrust() == null
                        || trust >= rule.getMinTrust().doubleValue())
                .map(Rule::getVlanDecision)
                .filter(java.util.Objects::nonNull)
                .findFirst();
    }

    private static boolean matches(final String ruleValue, final String actual) {
        return ruleValue == null || ruleValue.isEmpty() || ruleValue.equals(actual);
    }

    private List<Rule> readRules() {
        final DataObjectIdentifier<PolicyConfig> path =
                DataObjectIdentifier.builder(PolicyConfig.class).build();
        try (ReadTransaction tx = dataBroker.newReadOnlyTransaction()) {
            final Optional<PolicyConfig> config =
                    tx.read(LogicalDatastoreType.CONFIGURATION, path).get();
            if (config.isPresent() && config.orElseThrow().getRule() != null) {
                return List.copyOf(config.orElseThrow().getRule().values());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.warn("baca policy-config terinterupsi, pakai tier global", e);
        } catch (ExecutionException e) {
            LOG.warn("baca policy-config gagal, pakai tier global", e);
        }
        return List.of();
    }

    /**
     * Stub -- matriks segmentasi penuh belum diimplementasi. Yang benar-benar ditegakkan
     * saat ini adalah proteksi jalur ke segmen Server + hub-spoke, keduanya dilakukan
     * ZtnaFlowProgrammer lewat orkestrasi ZtnaAuthProvider.
     */
    public ListenableFuture<RpcResult<EnforceSegmentationOutput>> invokeEnforce(
            final EnforceSegmentationInput input) {
        LOG.info("[POLICY] enforce-segmentation device={} decision={} (stub)",
                input.getDeviceId(), input.getVlanDecision());
        return RpcResultBuilder.success(new EnforceSegmentationOutputBuilder()
                .setSuccess(Boolean.TRUE).build()).buildFuture();
    }

    @Override
    @Deactivate
    public void close() {
        reg.close();
    }
}
