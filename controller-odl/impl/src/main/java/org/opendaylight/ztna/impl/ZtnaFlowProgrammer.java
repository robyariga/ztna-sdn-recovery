/*
 * Copyright (c) 2026 ZTNA Project and others.  All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 */
package org.opendaylight.ztna.impl;

import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.inject.Inject;
import javax.inject.Singleton;
import org.opendaylight.mdsal.binding.api.DataBroker;
import org.opendaylight.mdsal.binding.api.ReadWriteTransaction;
import org.opendaylight.mdsal.common.api.LogicalDatastoreType;
import org.opendaylight.yang.gen.v1.urn.ietf.params.xml.ns.yang.ietf.inet.types.rev130715.Uri;
import org.opendaylight.yang.gen.v1.urn.ietf.params.xml.ns.yang.ietf.yang.types.rev130715.MacAddress;
import org.opendaylight.yang.gen.v1.urn.opendaylight.action.types.rev131112.action.action.OutputActionCaseBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.action.types.rev131112.action.action.output.action._case.OutputActionBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.action.types.rev131112.action.list.Action;
import org.opendaylight.yang.gen.v1.urn.opendaylight.action.types.rev131112.action.list.ActionBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.action.types.rev131112.action.list.ActionKey;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.inventory.rev130819.FlowCapableNode;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.inventory.rev130819.FlowId;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.inventory.rev130819.tables.Table;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.inventory.rev130819.tables.TableKey;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.inventory.rev130819.tables.table.Flow;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.inventory.rev130819.tables.table.FlowBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.inventory.rev130819.tables.table.FlowKey;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.types.rev131026.flow.Instructions;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.types.rev131026.flow.InstructionsBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.types.rev131026.flow.MatchBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.types.rev131026.instruction.Instruction;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.types.rev131026.instruction.instruction.ApplyActionsCaseBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.types.rev131026.instruction.instruction.apply.actions._case.ApplyActionsBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.types.rev131026.instruction.list.InstructionBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.flow.types.rev131026.instruction.list.InstructionKey;
import org.opendaylight.yang.gen.v1.urn.opendaylight.inventory.rev130819.NodeConnectorId;
import org.opendaylight.yang.gen.v1.urn.opendaylight.inventory.rev130819.NodeId;
import org.opendaylight.yang.gen.v1.urn.opendaylight.inventory.rev130819.Nodes;
import org.opendaylight.yang.gen.v1.urn.opendaylight.inventory.rev130819.nodes.Node;
import org.opendaylight.yang.gen.v1.urn.opendaylight.inventory.rev130819.nodes.NodeKey;
import org.opendaylight.yang.gen.v1.urn.opendaylight.model.match.types.rev131026.ethernet.match.fields.EthernetDestinationBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.model.match.types.rev131026.ethernet.match.fields.EthernetSourceBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.model.match.types.rev131026.match.EthernetMatchBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.common.rev260801.VlanDecision;
import org.opendaylight.yangtools.binding.DataObjectIdentifier;
import org.opendaylight.yangtools.yang.common.Uint16;
import org.opendaylight.yangtools.yang.common.Uint8;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * ZtnaFlowProgrammer -- pengganti odl_client.py.
 *
 * <p>KOREKSI PENTING dari draf sebelumnya: cara modern menegakkan flow BUKAN
 * memanggil SalFlowService.addFlow() (RPC), melainkan MENULIS objek Flow
 * langsung ke config datastore lewat DataBroker. ForwardingRulesManager
 * bawaan ODL yang otomatis mendeteksi perubahan ini dan mendorongnya ke
 * switch lewat OpenFlow.
 *
 * <p><b>v6 -- SEMUA import Match/Instructions/Ethernet* diperbaiki berdasar
 * bukti langsung isi jar model-flow-base-0.21.3.jar &amp; model-flow-service-
 * 0.21.3.jar</b> (bukan tebakan lagi seperti v3-v5). Perbedaan dari tebakan
 * sebelumnya:
 * <ul>
 *   <li>{@code Match}/{@code MatchBuilder} &amp; {@code Instructions}/
 *       {@code InstructionsBuilder} level-Flow ada di paket
 *       {@code flow.types.rev131026.flow.*} (bukan langsung di
 *       {@code flow.types.rev131026.*})</li>
 *   <li>{@code EthernetMatchBuilder} ada di modul TERPISAH
 *       {@code model.match.types.rev131026.match.*}, bukan di {@code flow.types}</li>
 *   <li>{@code EthernetSourceBuilder}/{@code EthernetDestinationBuilder} ada di
 *       {@code model.match.types.rev131026.ethernet.match.fields.*} (ada
 *       "fields" jamak di akhir)</li>
 *   <li>{@code FlowId} satu modul dengan {@code Flow}/{@code Table}, yaitu
 *       {@code flow.inventory.rev130819}, BUKAN {@code flow.types.rev131026}</li>
 * </ul>
 *
 * <p><b>Yang MASIH belum diverifikasi</b> (bukan penyebab error compile
 * sebelumnya, tapi belum dibuktikan benar juga): tipe {@code Uint16} untuk
 * {@code Flow.setPriority()} (bisa saja {@code Integer}), rantai
 * {@code DataObjectIdentifier.builder()...child()...augmentation()}, dan
 * apakah {@code InstructionsBuilder.setInstruction()} menerima
 * {@code Map&lt;InstructionKey,Instruction&gt;} (diasumsikan, konsisten
 * dengan {@code instruction/list/InstructionKey.class} yang memang ada
 * di jar) atau {@code List&lt;Instruction&gt;}.
 */
@Singleton
@Component(service = ZtnaFlowProgrammer.class, immediate = true)
public final class ZtnaFlowProgrammer {

    private static final Logger LOG = LoggerFactory.getLogger(ZtnaFlowProgrammer.class);

    private static final int QUARANTINE_PRIORITY = 500;
    private static final int HUBSPOKE_PRIORITY = 450;
    private static final int RESTRICT_PRIORITY = 400;
    /** Izin dasar per-device (Trusted/Restricted) di switch akses -- di bawah semua drop rule di atas. */
    private static final int BASE_ALLOW_PRIORITY = 10;
    /** Forward antar-switch backbone -- SELALU terbuka, tidak terikat status login device manapun. */
    private static final int BACKBONE_BOOTSTRAP_PRIORITY = 5;
    private static final short TABLE_ID = 0;

    /** MAC segmen Server (h4) -- resource yang dilindungi. TODO: konfigurasi/dinamis. */
    private static final String PROTECTED_SEGMENT_MAC = "00:00:00:00:00:04";
    /** Node switch akses h4. TODO: konfigurasi/dinamis, sinkron dgn DEVICE_NODE_MAP di ZtnaAuthProvider. */
    private static final String SERVER_NODE_ID = "openflow:4";

    /**
     * KALIBRASI (bug ditemukan 2026-08-21 lewat verifikasi dataplane nyata, lihat laporan
     * sesi): enforceTier() awalnya HANYA memasang flow DROP (quarantine/hub-spoke/restrict).
     * Cabang "ALLOW penuh" (Trusted) tidak pernah memasang flow apa pun, mengandalkan
     * default table-miss OVS -- yang di fail_mode=secure berarti DROP, bukan ALLOW. Live test
     * (h1 login Trusted, ping h1->h4) membuktikan traffic legitimate pun mati total.
     *
     * <p>Perbaikan: (1) base-allow FLOOD per-device di switch akses, dipasang enforceTier()
     * untuk decision Trusted/Restricted (match src=device SAJA, prioritas di bawah semua drop
     * di atas supaya drop spesifik tetap menang). (2) forward FLOOD di PORT BACKBONE
     * (antar-switch), SELALU terbuka sejak boot topologi, tidak terikat login device manapun --
     * karena topologi topo.py berbentuk chain (s1-s2-s3-s4), traffic lintas-device HARUS lewat
     * switch tengah yang buta terhadap status login siapa pun. (3) allow statis untuk server h4
     * (bukan bagian enforceTier, karena h4 adalah resource pasif yang tidak "login" -- kontrol
     * akses ke h4 sudah terjadi di sisi CLIENT lewat RESTRICT_PRIORITY, bukan di h4 sendiri).
     *
     * <p>Port backbone di bawah HARDCODE berdasarkan bukti langsung `ovs-ofctl -O OpenFlow13
     * show sX` + urutan addLink() di topo.py (host dulu baru backbone), BUKAN dari discovery
     * dinamis (LLDP topology saat verifikasi menunjukkan 0 link ter-discover). Valid HANYA
     * selama topo.py tidak diubah -- re-verifikasi kalau topologi berubah.
     */
    private static final Map<String, List<Integer>> BACKBONE_PORTS = Map.of(
            "openflow:1", List.of(2),
            "openflow:2", List.of(2, 3),
            "openflow:3", List.of(2, 3),
            "openflow:4", List.of(2));

    private final DataBroker dataBroker;

    @Inject
    @Activate
    public ZtnaFlowProgrammer(@Reference final DataBroker dataBroker) {
        this.dataBroker = dataBroker;
        initBootstrapFlows();
    }

    /**
     * Pasang flow yang SELALU terbuka, tidak terikat status login device manapun:
     * forward FLOOD di tiap port backbone (antar-switch), dan allow statis untuk server h4.
     * Dipanggil sekali saat komponen aktif -- aman dipanggil walau switch belum connect,
     * karena ini menulis ke config datastore (ForwardingRulesManager akan mendorongnya
     * begitu node tersedia, sama seperti pola enforceTier()).
     */
    private void initBootstrapFlows() {
        ReadWriteTransaction tx = dataBroker.newReadWriteTransaction();

        for (Map.Entry<String, List<Integer>> entry : BACKBONE_PORTS.entrySet()) {
            String nodeId = entry.getKey();
            for (int port : entry.getValue()) {
                String flowId = backboneFlowId(nodeId, port);
                LOG.info("Bootstrap: forward backbone in_port={} di node={}", port, nodeId);
                tx.mergeParentStructurePut(LogicalDatastoreType.CONFIGURATION, buildFlowPath(nodeId, flowId),
                        buildInPortFloodFlow(flowId, BACKBONE_BOOTSTRAP_PRIORITY, nodeId, port));
            }
        }

        String serverFlowId = "ztna-bootstrap-server-allow";
        LOG.info("Bootstrap: allow statis server (mac={}) di node={}", PROTECTED_SEGMENT_MAC, SERVER_NODE_ID);
        tx.mergeParentStructurePut(LogicalDatastoreType.CONFIGURATION, buildFlowPath(SERVER_NODE_ID, serverFlowId),
                buildSourceOnlyFloodFlow(serverFlowId, BASE_ALLOW_PRIORITY, PROTECTED_SEGMENT_MAC));

        tx.commit();
    }

    /**
     * PEP -- pasang SEMUA flow untuk satu keputusan enforcement (hub-spoke + cabut
     * flow tier lama + pasang flow tier baru kalau ada) dalam SATU transaksi atomik.
     *
     * <p>KALIBRASI (bug ditemukan lewat verifikasi dataplane 2026-08-19, race
     * condition ditemukan saat memperbaikinya, lihat dataplane-verification*.log):
     * versi lama memanggil {@code enforceHubSpoke()}, {@code clearEnforcement()},
     * dan {@code quarantineDevice()}/{@code restrictToServer()} sebagai method
     * TERPISAH, masing-masing membuka {@link ReadWriteTransaction} SENDIRI dan
     * commit() SENDIRI tanpa menunggu/mengecek hasilnya. Kalau dua transaksi
     * menyentuh flow-id yang SAMA dalam rentang milidetik (persis yang terjadi
     * saat clearEnforcement() menghapus flow Restricted lama tepat sebelum
     * restrictToServer() memasang yang baru), MD-SAL menolak salah satu transaksi
     * dengan "Conflicting modification" -- SILENT, karena futurenya tidak pernah
     * di-await. Hasilnya: flow yang seharusnya terpasang malah hilang.
     *
     * <p>Satu transaksi atomik menghilangkan race ini sepenuhnya -- tidak ada lagi
     * transaksi lain yang bisa menyisip di antara hapus-lama dan pasang-baru.
     */
    public void enforceTier(final String nodeId, final String macAddress, final String deviceId,
                             final Set<String> peerMacs, final VlanDecision decision) {
        ReadWriteTransaction tx = dataBroker.newReadWriteTransaction();

        int peerIndex = 0;
        for (String peerMac : peerMacs) {
            String flowId = hubSpokeFlowId(deviceId, peerIndex++);
            LOG.info("Hub-spoke: blokir device={} (mac={}) -> peer (mac={}) di node={}",
                    deviceId, macAddress, peerMac, nodeId);
            tx.mergeParentStructurePut(LogicalDatastoreType.CONFIGURATION, buildFlowPath(nodeId, flowId),
                    buildSourceDestDropFlow(flowId, HUBSPOKE_PRIORITY, macAddress, peerMac));
        }

        LOG.info("cabut flow tier lama (quarantine/restrict-server/base-allow) device={} di node={} kalau ada",
                deviceId, nodeId);
        tx.delete(LogicalDatastoreType.CONFIGURATION,
                buildFlowPath(nodeId, quarantineFlowId(deviceId)));
        tx.delete(LogicalDatastoreType.CONFIGURATION,
                buildFlowPath(nodeId, restrictServerFlowId(deviceId)));
        tx.delete(LogicalDatastoreType.CONFIGURATION,
                buildFlowPath(nodeId, baseAllowFlowId(deviceId)));

        if (decision == VlanDecision.Quarantine) {
            String flowId = quarantineFlowId(deviceId);
            LOG.info("DENY total device={} (mac={}) di node={}", deviceId, macAddress, nodeId);
            tx.mergeParentStructurePut(LogicalDatastoreType.CONFIGURATION, buildFlowPath(nodeId, flowId),
                    buildSourceOnlyDropFlow(flowId, macAddress));
        } else if (decision == VlanDecision.Restricted) {
            String restrictFlowId = restrictServerFlowId(deviceId);
            LOG.info("ALLOW LIMITED device={} (mac={}) di node={} -- akses ke segmen Server diblokir",
                    deviceId, macAddress, nodeId);
            tx.mergeParentStructurePut(LogicalDatastoreType.CONFIGURATION, buildFlowPath(nodeId, restrictFlowId),
                    buildSourceDestDropFlow(restrictFlowId, RESTRICT_PRIORITY, macAddress, PROTECTED_SEGMENT_MAC));
            String allowFlowId = baseAllowFlowId(deviceId);
            tx.mergeParentStructurePut(LogicalDatastoreType.CONFIGURATION, buildFlowPath(nodeId, allowFlowId),
                    buildSourceOnlyFloodFlow(allowFlowId, BASE_ALLOW_PRIORITY, macAddress));
        } else {
            LOG.info("ALLOW penuh device={} di node={}", deviceId, nodeId);
            String allowFlowId = baseAllowFlowId(deviceId);
            tx.mergeParentStructurePut(LogicalDatastoreType.CONFIGURATION, buildFlowPath(nodeId, allowFlowId),
                    buildSourceOnlyFloodFlow(allowFlowId, BASE_ALLOW_PRIORITY, macAddress));
        }

        tx.commit();
    }

    private static String quarantineFlowId(final String deviceId) {
        return "ztna-quarantine-" + deviceId;
    }

    private static String restrictServerFlowId(final String deviceId) {
        return "ztna-restrict-server-" + deviceId;
    }

    private static String hubSpokeFlowId(final String deviceId, final int peerIndex) {
        return "ztna-hubspoke-" + deviceId + "-" + peerIndex;
    }

    private static String baseAllowFlowId(final String deviceId) {
        return "ztna-base-allow-" + deviceId;
    }

    private static String backboneFlowId(final String nodeId, final int port) {
        return "ztna-bootstrap-backbone-" + nodeId.replace(':', '-') + "-" + port;
    }

    private DataObjectIdentifier<Flow> buildFlowPath(final String nodeId, final String flowId) {
        return DataObjectIdentifier.builder(Nodes.class)
                .child(Node.class, new NodeKey(new NodeId(nodeId)))
                .augmentation(FlowCapableNode.class)
                .child(Table.class, new TableKey(Uint8.valueOf(TABLE_ID)))
                .child(Flow.class, new FlowKey(new FlowId(flowId)))
                .build();
    }

    private Flow buildSourceOnlyDropFlow(final String flowId, final String srcMac) {
        EthernetMatchBuilder ethMatch = new EthernetMatchBuilder()
                .setEthernetSource(new EthernetSourceBuilder().setAddress(new MacAddress(srcMac)).build());
        return buildDropFlow(flowId, QUARANTINE_PRIORITY, ethMatch);
    }

    private Flow buildSourceDestDropFlow(final String flowId, final int priority,
                                          final String srcMac, final String dstMac) {
        EthernetMatchBuilder ethMatch = new EthernetMatchBuilder()
                .setEthernetSource(new EthernetSourceBuilder().setAddress(new MacAddress(srcMac)).build())
                .setEthernetDestination(new EthernetDestinationBuilder().setAddress(new MacAddress(dstMac)).build());
        return buildDropFlow(flowId, priority, ethMatch);
    }

    /** Instructions kosong (tanpa apply-actions) = drop menurut spesifikasi OpenFlow. */
    private Flow buildDropFlow(final String flowId, final int priority, final EthernetMatchBuilder ethMatch) {
        MatchBuilder match = new MatchBuilder().setEthernetMatch(ethMatch.build());
        return new FlowBuilder()
                .setId(new FlowId(flowId))
                .setTableId(Uint8.valueOf(TABLE_ID))
                .setPriority(Uint16.valueOf(priority))
                .setMatch(match.build())
                .setInstructions(new InstructionsBuilder().setInstruction(Map.of()).build())
                .build();
    }

    /** Flow: match src=srcMac SAJA (dst bebas), actions=FLOOD. Dipakai utk base-allow per-device. */
    private Flow buildSourceOnlyFloodFlow(final String flowId, final int priority, final String srcMac) {
        EthernetMatchBuilder ethMatch = new EthernetMatchBuilder()
                .setEthernetSource(new EthernetSourceBuilder().setAddress(new MacAddress(srcMac)).build());
        MatchBuilder match = new MatchBuilder().setEthernetMatch(ethMatch.build());
        return new FlowBuilder()
                .setId(new FlowId(flowId))
                .setTableId(Uint8.valueOf(TABLE_ID))
                .setPriority(Uint16.valueOf(priority))
                .setMatch(match.build())
                .setInstructions(buildFloodInstructions())
                .build();
    }

    /** Flow: match in_port=port SAJA, actions=FLOOD. Dipakai utk forward backbone antar-switch. */
    private Flow buildInPortFloodFlow(final String flowId, final int priority, final String nodeId, final int port) {
        MatchBuilder match = new MatchBuilder().setInPort(new NodeConnectorId(nodeId + ":" + port));
        return new FlowBuilder()
                .setId(new FlowId(flowId))
                .setTableId(Uint8.valueOf(TABLE_ID))
                .setPriority(Uint16.valueOf(priority))
                .setMatch(match.build())
                .setInstructions(buildFloodInstructions())
                .build();
    }

    /**
     * Instructions berisi satu apply-actions: FLOOD (OFPP_FLOOD -- semua port kecuali in_port).
     *
     * <p>KALIBRASI (bug ditemukan lewat verifikasi dump-flows 2026-08-21): percobaan pertama
     * pakai {@code FloodActionCase} (case terpisah di YANG model action.types.rev131112)
     * menghasilkan {@code actions=drop} di switch nyata -- openflowplugin runtime TIDAK
     * mengimplementasikan converter untuk case ini, jadi action-nya diabaikan diam-diam,
     * menyisakan instructions efektif kosong (yang sama artinya dengan drop). Ganti ke
     * {@code OutputActionCase} dengan port reserved simbolik "FLOOD" (dikonversi ke
     * OFPP_FLOOD oleh openflowplugin's Output converter, jalur yang SAMA dipakai untuk
     * output ke port normal) -- diverifikasi ulang via dump-flows setelah ganti.
     */
    private Instructions buildFloodInstructions() {
        Action floodAction = new ActionBuilder()
                .withKey(new ActionKey(0))
                .setOrder(0)
                .setAction(new OutputActionCaseBuilder()
                        .setOutputAction(new OutputActionBuilder().setOutputNodeConnector(new Uri("FLOOD")).build())
                        .build())
                .build();

        Instruction applyActions = new ApplyActionsCaseBuilder()
                .setApplyActions(new ApplyActionsBuilder().setAction(Map.of(floodAction.key(), floodAction)).build())
                .build();

        var instruction = new InstructionBuilder()
                .withKey(new InstructionKey(0))
                .setOrder(0)
                .setInstruction(applyActions)
                .build();

        return new InstructionsBuilder().setInstruction(Map.of(instruction.key(), instruction)).build();
    }
}
