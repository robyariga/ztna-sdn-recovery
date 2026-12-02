/*
 * Copyright (c) 2026 ZTNA Project and others.  All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 */

package org.opendaylight.ztna.impl;

import com.google.common.util.concurrent.ListenableFuture;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.DayOfWeek;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.inject.Inject;
import javax.inject.Singleton;
import org.opendaylight.mdsal.binding.api.RpcProviderService;
import org.opendaylight.mdsal.binding.api.RpcService;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.Login;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.LoginInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.LoginOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.LoginOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.RefreshSession;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.RefreshSessionInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.RefreshSessionInputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.RefreshSessionOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.RefreshSessionOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.ResetAuthState;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.ResetAuthStateInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.ResetAuthStateOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.ResetAuthStateOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.SetCvScheduler;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.SetCvSchedulerInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.SetCvSchedulerOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.SetCvSchedulerOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.ValidateSession;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.ValidateSessionInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.ValidateSessionOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.auth.rev260816.ValidateSessionOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.common.rev260801.VlanDecision;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EvaluatePolicy;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.policy.rev260801.EvaluatePolicyInputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.EvaluatePosture;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.posture.rev260801.EvaluatePostureInputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.CalculateTrustScore;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.CalculateTrustScoreInputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.CalculateTrustScoreOutput;
import org.opendaylight.yangtools.concepts.Registration;
import org.opendaylight.yangtools.yang.common.Decimal64;
import org.opendaylight.yangtools.yang.common.ErrorType;
import org.opendaylight.yangtools.yang.common.RpcResult;
import org.opendaylight.yangtools.yang.common.RpcResultBuilder;
import org.opendaylight.yangtools.yang.common.Uint16;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Orkestrator ZTNA: Auth Gate -&gt; PE -&gt; PA -&gt; PEP.
 *
 * <p>Catatan alur nyata: PA TIDAK memanggil PEP langsung. Kelas inilah yang menerima
 * keputusan PA lalu memanggil ZtnaFlowProgrammer. Diagram sederhana boleh menyembunyikan
 * detail ini, tapi perlu diketahui kalau ditanya rinci.
 *
 * <p><b>Faktor B</b> dihitung di sini (bukan di PE) karena sumbernya event autentikasi:
 * Jeong &amp; Yang Table 2 item(1) Login Frequency + item(3) Off-Hours Login.
 */
@Singleton
@Component(service = ZtnaAuthProvider.class, immediate = true)
public final class ZtnaAuthProvider implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(ZtnaAuthProvider.class);

    private static final String DB_URL = "jdbc:sqlite:/opt/ztna/ztna.db";

    // ===== Parameter PBKDF2. HARUS sama persis dengan yang dipakai men-generate seed.sql =====
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int PBKDF2_KEY_BITS = 256;

    /** Kunci device setelah sekian gagal-login beruntun. */
    private static final int LOCKOUT_THRESHOLD = 10;

    private static final double FULL_SCALE = 100.0;

    /** TODO: ganti device inventory nyata (mis. host-tracker ODL). */
    private static final Map<String, String> DEVICE_NODE_MAP = Map.of(
            "h1", "openflow:1", "h2", "openflow:2", "h3", "openflow:3", "h4", "openflow:4");
    private static final Map<String, String> DEVICE_MAC_MAP = Map.of(
            "h1", "00:00:00:00:00:01", "h2", "00:00:00:00:00:02",
            "h3", "00:00:00:00:00:03", "h4", "00:00:00:00:00:04");

    // ===== Interval continuous verification, DETIK =====
    // STATUS: belum ada rujukan akademik untuk angka pastinya. Prinsip adaptif (makin
    // berisiko makin sering) sejalan konsep industri CARTA, tapi nilainya masuk daftar
    // kalibrasi bersama SMOOTHING_C dan baseline/ceiling packet-rate. Dipilih dalam
    // satuan DETIK supaya pengambilan data eksperimen cepat.
    private static final int CV_INTERVAL_TRUSTED_SEC = 30;
    private static final int CV_INTERVAL_RESTRICTED_SEC = 15;
    private static final int CV_INTERVAL_PROBATION_SEC = 5;
    private static final int CV_TICK_SEC = 1;

    private final Map<String, Integer> failedLoginCounts = new ConcurrentHashMap<>();
    private final Map<String, DailyLoginCounter> dailyLoginCounts = new ConcurrentHashMap<>();
    private final Map<String, SessionInfo> sessions = new ConcurrentHashMap<>();

    /**
     * [R5/R6] Binding table IP-MAC, Fitur 3+4.
     *
     * <p>Dua peta, DUA ARAH lookup pada satu konsep binding yang sama -- "pasangan
     * IP-MAC dicatat saat device pertama login" (spesifikasi tugas), diimplementasikan
     * dengan {@code putIfAbsent}: entri pertama untuk sebuah IP/MAC MENANG dan tidak
     * pernah ditimpa oleh entri berikutnya -- persis sifat yang dibutuhkan supaya
     * binding table jadi REFERENSI TETAP untuk dibandingkan pada login/refresh
     * berikutnya, bukan cache yang ikut berubah mengikuti klaim terbaru (kalau
     * ditimpa, spoofing yang BERHASIL pada percobaan pertama akan otomatis "sah" pada
     * percobaan kedua -- kebalikan dari yang dimaksud fitur ini).
     * <ul>
     *   <li>{@code ipToMacBinding}: IP -&gt; MAC pertama yang terlihat. Dipakai R5:
     *       kalau IP yang SAMA sekarang datang dengan MAC BERBEDA, itu pola ARP
     *       spoofing/cache-poisoning klasik (penyerang merebut identitas IP korban).</li>
     *   <li>{@code macToIpBinding}: MAC -&gt; IP pertama yang terlihat. Dipakai R6:
     *       kalau MAC yang SAMA sekarang mengklaim IP BERBEDA, itu device yang
     *       (berdasarkan identitas L2 aslinya) mencoba memakai alamat IP milik
     *       pihak lain -- IP spoofing.</li>
     * </ul>
     *
     * <p>KETERBATASAN YANG DIAKUI (harus ditulis di bab Keterbatasan, pola sama seperti
     * catatan kejujuran packet-rate/icmp-packet-rate): ip-address dan mac-address di
     * sini adalah field yang DIKIRIM pemanggil RPC, BUKAN dibaca ODL sendiri dari
     * ARP table/header paket nyata (belum ada packet-in listener). Device yang
     * berbohong soal ip/mac-nya sendiri saat PERTAMA login akan membuat binding table
     * mencatat pasangan palsu sebagai "sah" -- deteksi ini efektif untuk PERUBAHAN
     * identitas SETELAH binding pertama terbentuk (skenario ARP/IP spoofing yang
     * sesungguhnya diuji), bukan untuk pemalsuan identitas SEJAK awal.
     *
     * <p>In-memory, hilang saat Karaf restart -- sama seperti {@link #sessions} dan
     * state di {@link DeviceTrustState}, bukan regresi baru.
     */
    private final Map<String, String> ipToMacBinding = new ConcurrentHashMap<>();
    private final Map<String, String> macToIpBinding = new ConcurrentHashMap<>();

    private final RpcService rpcService;
    private final ZtnaFlowProgrammer flowProgrammer;
    private final Connection dbConnection;
    private final Registration reg;
    private final ScheduledExecutorService cvExecutor;
    private final AtomicBoolean cvRunning = new AtomicBoolean(false);

    @Inject
    @Activate
    public ZtnaAuthProvider(@Reference final RpcProviderService rpcProviderService,
                            @Reference final RpcService rpcService,
                            @Reference final ZtnaFlowProgrammer flowProgrammer)
            throws SQLException {
        this.rpcService = rpcService;
        this.flowProgrammer = flowProgrammer;

        try {
            Class.forName("org.sqlite.JDBC");
        } catch (ClassNotFoundException e) {
            throw new SQLException("SQLite JDBC driver tidak ditemukan", e);
        }

        this.dbConnection = DriverManager.getConnection(DB_URL);

        this.cvExecutor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "ztna-cv-scheduler");
            thread.setDaemon(true);
            return thread;
        });
        this.reg = rpcProviderService.registerRpcImplementations(
                (Login) this::invokeLogin,
                (RefreshSession) this::invokeRefresh,
                (ValidateSession) this::invokeValidate,
                (SetCvScheduler) this::invokeSetCvScheduler,
                (ResetAuthState) this::invokeResetAuthState);
        this.cvExecutor.scheduleAtFixedRate(this::cvTick, CV_TICK_SEC, CV_TICK_SEC,
                TimeUnit.SECONDS);
    }

    // =====================================================================================
    // RPC: login
    // =====================================================================================
    public ListenableFuture<RpcResult<LoginOutput>> invokeLogin(final LoginInput input) {
        final String deviceId = input.getDeviceId();
        try {
            if (isLockedOut(deviceId)) {
                LOG.warn("[LOGIN] device={} TERKUNCI ({} gagal beruntun)",
                        deviceId, failedLoginCounts.get(deviceId));
                return failLogin("device locked out");
            }
            if (!verifyCredentials(input.getUsername(), input.getPassword())) {
                failedLoginCounts.merge(deviceId, 1, Integer::sum);
                LOG.warn("[LOGIN] device={} user={} KREDENSIAL SALAH (gagal ke-{})",
                        deviceId, input.getUsername(), failedLoginCounts.get(deviceId));
                return failLogin("invalid credentials");
            }

            final String deviceType = lookupDeviceType(deviceId);
            final BindingCheckResult binding = checkIpMacBinding(deviceId,
                    input.getIpAddress(), input.getMacAddress());
            final TrustEvaluation evaluation = evaluateTrust(deviceId, deviceType,
                    behaviorScore(deviceId), toDouble(input.getPacketRate()),
                    toDouble(input.getIcmpPacketRate()), false,
                    binding.arpAnomaly(), binding.ipSpoofing());
            final CalculateTrustScoreOutput trust = evaluation.trust();

            if (!Boolean.TRUE.equals(trust.getAccessAllowed())) {
                LOG.warn("[LOGIN] DITOLAK device={} TS={} Risk={} quarantine={}",
                        deviceId, trust.getTrustScore(), trust.getRiskScore(),
                        trust.getQuarantineActive());
                return failLogin(Boolean.TRUE.equals(trust.getQuarantineActive())
                        ? "device dalam masa karantina" : "trust score di bawah threshold");
            }

            // Hanya login yang BENAR-BENAR granted yang dihitung ke Login Frequency.
            // Kalau dicatat sebelum cek ini, percobaan yang ditolak karena trust rendah
            // ikut menaikkan hitungan -> B makin turun tiap dicoba ulang -> device
            // menghukum diri sendiri (bug yang pernah terjadi di v3).
            failedLoginCounts.remove(deviceId);
            recordLogin(deviceId);

            final VlanDecision decision = evaluatePolicy(input.getUsername(), deviceType,
                    trust.getTrustScore());
            enforceNetworkDecision(deviceId, decision);

            final String sessionId = UUID.randomUUID().toString();
            sessions.put(sessionId, new SessionInfo(deviceId, input.getUsername(),
                    System.currentTimeMillis(), decision));

            LOG.info("[LOGIN] SUKSES device={} user={} TS={} decision={} session={}",
                    deviceId, input.getUsername(), trust.getTrustScore(), decision, sessionId);

            return RpcResultBuilder.success(new LoginOutputBuilder()
                    .setSessionId(sessionId)
                    .setVlanDecision(decision)
                    .setTrustScore(trust.getTrustScore())
                    .setPostureScore(dec1(evaluation.posture()))
                    .setBehaviorScore(dec1(evaluation.behavior()))
                    .setNetworkScore(dec1(evaluation.network()))
                    .setThreatHistoryScore(trust.getThreatHistoryScore())
                    .setRiskScore(trust.getRiskScore())
                    .build()).buildFuture();

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return failLogin("interrupted");
        } catch (ExecutionException e) {
            LOG.error("[LOGIN] gagal memanggil RPC internal", e);
            return failLogin("internal rpc failure");
        }
    }

    // =====================================================================================
    // RPC: refresh-session (continuous verification)
    // =====================================================================================
    public ListenableFuture<RpcResult<RefreshSessionOutput>> invokeRefresh(
            final RefreshSessionInput input) {
        final String deviceId = input.getDeviceId();
        final String sessionId = input.getSessionId();
        final SessionInfo session = sessions.get(sessionId);
        if (session == null || !session.deviceId().equals(deviceId)) {
            return RpcResultBuilder.<RefreshSessionOutput>failed()
                    .withError(ErrorType.APPLICATION, "session tidak dikenal").buildFuture();
        }
        try {
            final boolean portScan = input.getSimulatePortScan() != null
                    && input.getSimulatePortScan().intValue() > 0;
            final String deviceType = lookupDeviceType(deviceId);
            final BindingCheckResult binding = checkIpMacBinding(deviceId,
                    input.getIpAddress(), input.getMacAddress());

            // B item(1) beku sepanjang sesi (tidak ada login baru); item(3) DIEVALUASI
            // ULANG dengan jam saat ini -- inilah yang membuat B tetap hidup sebagai
            // sinyal pemantauan, mis. sesi yang berlanjut sampai lewat tengah malam.
            final TrustEvaluation evaluation = evaluateTrust(deviceId, deviceType,
                    behaviorScore(deviceId), toDouble(input.getPacketRate()),
                    toDouble(input.getIcmpPacketRate()), portScan,
                    binding.arpAnomaly(), binding.ipSpoofing());
            final CalculateTrustScoreOutput trust = evaluation.trust();

            if (!Boolean.TRUE.equals(trust.getAccessAllowed())) {
                enforceNetworkDecision(deviceId, VlanDecision.Quarantine);
                sessions.remove(sessionId);
                LOG.warn("[CV] SESI DIPUTUS device={} TS={} Risk={} quarantine={}",
                        deviceId, trust.getTrustScore(), trust.getRiskScore(),
                        trust.getQuarantineActive());
                return RpcResultBuilder.<RefreshSessionOutput>failed()
                        .withError(ErrorType.APPLICATION,
                                Boolean.TRUE.equals(trust.getQuarantineActive())
                                        ? "device dalam masa karantina"
                                        : "trust score di bawah threshold")
                        .buildFuture();
            }

            final VlanDecision decision = evaluatePolicy(session.username(), deviceType,
                    trust.getTrustScore());
            enforceNetworkDecision(deviceId, decision);

            final String newSessionId = UUID.randomUUID().toString();
            sessions.remove(sessionId);
            sessions.put(newSessionId, new SessionInfo(deviceId, session.username(),
                    System.currentTimeMillis(), decision));

            LOG.info("[CV] device={} TS={} decision={} session baru={}",
                    deviceId, trust.getTrustScore(), decision, newSessionId);

            return RpcResultBuilder.success(new RefreshSessionOutputBuilder()
                    .setNewSessionId(newSessionId)
                    .setVlanDecision(decision)
                    .setTrustScore(trust.getTrustScore())
                    .setPostureScore(dec1(evaluation.posture()))
                    .setBehaviorScore(dec1(evaluation.behavior()))
                    .setNetworkScore(dec1(evaluation.network()))
                    .setThreatHistoryScore(trust.getThreatHistoryScore())
                    .setRiskScore(trust.getRiskScore())
                    .build()).buildFuture();

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return RpcResultBuilder.<RefreshSessionOutput>failed()
                    .withError(ErrorType.APPLICATION, "interrupted").buildFuture();
        } catch (ExecutionException e) {
            LOG.error("[CV] gagal memanggil RPC internal", e);
            return RpcResultBuilder.<RefreshSessionOutput>failed()
                    .withError(ErrorType.APPLICATION, "internal rpc failure").buildFuture();
        }
    }

    public ListenableFuture<RpcResult<ValidateSessionOutput>> invokeValidate(
            final ValidateSessionInput input) {
        final SessionInfo session = sessions.get(input.getSessionId());
        final boolean valid = session != null && session.deviceId().equals(input.getDeviceId());
        return RpcResultBuilder.success(new ValidateSessionOutputBuilder()
                .setValid(valid)
                .setUsername(valid ? session.username() : null)
                .setRole(valid ? lookupRole(session.username()) : null)
                .setDepartment(valid ? lookupDepartment(session.username()) : null)
                .build()).buildFuture();
    }

    /**
     * Dipakai skrip pengujian: hapus failed-login-count DAN hitungan login harian
     * supaya repetisi skenario pada device_id yang sama benar-benar independen.
     *
     * <p>TERPISAH dari {@code ztna-trust:reset-trust-state} SENGAJA -- state di sini
     * (failedLoginCounts, dailyLoginCounts) tersimpan di ZtnaAuthProvider, bukan
     * ZtnaTrustProvider, jadi RPC di modul ztna-trust tidak bisa dan tidak akan
     * menyentuhnya. Terbukti lewat pengujian: device yang loginnya sudah melewati
     * ambang hitungan harian (mis. login ke-17 di hari yang sama) tetap DITOLAK
     * walau ztna-trust:reset-trust-state sudah dipanggil sebelumnya.
     */
    public ListenableFuture<RpcResult<ResetAuthStateOutput>> invokeResetAuthState(
            final ResetAuthStateInput input) {
        final String deviceId = input.getDeviceId();
        final int clearedFailed;
        final int clearedDaily;
        if (deviceId == null || deviceId.isEmpty()) {
            clearedFailed = failedLoginCounts.size();
            clearedDaily = dailyLoginCounts.size();
            failedLoginCounts.clear();
            dailyLoginCounts.clear();
            LOG.info("reset-auth-state: SELURUH state dihapus (failed={} daily={})",
                    clearedFailed, clearedDaily);
        } else {
            clearedFailed = failedLoginCounts.remove(deviceId) != null ? 1 : 0;
            clearedDaily = dailyLoginCounts.remove(deviceId) != null ? 1 : 0;
            LOG.info("reset-auth-state: device={} failed_dihapus={} daily_dihapus={}",
                    deviceId, clearedFailed, clearedDaily);
        }
        return RpcResultBuilder.success(new ResetAuthStateOutputBuilder()
                .setClearedFailedLoginCount(Uint16.valueOf(clearedFailed))
                .setClearedDailyLoginCount(Uint16.valueOf(clearedDaily))
                .build()).buildFuture();
    }

    public ListenableFuture<RpcResult<SetCvSchedulerOutput>> invokeSetCvScheduler(
            final SetCvSchedulerInput input) {
        cvRunning.set(Boolean.TRUE.equals(input.getEnabled()));
        LOG.info("[CV] scheduler otomatis {}", cvRunning.get() ? "AKTIF" : "MATI");
        return RpcResultBuilder.success(new SetCvSchedulerOutputBuilder()
                .setRunning(cvRunning.get())
                .setTrackedSessions(Uint16.valueOf(sessions.size()))
                .build()).buildFuture();
    }

    // =====================================================================================
    // Scheduler continuous verification
    // =====================================================================================

    /**
     * Dipanggil tiap detik. Setiap sesi punya jatuh-tempo sendiri sesuai tier terakhirnya,
     * sehingga interval adaptif tercapai tanpa perlu menjadwal ulang task per sesi.
     */
    private void cvTick() {
        if (!cvRunning.get()) {
            return;
        }
        final long now = System.currentTimeMillis();
        for (Map.Entry<String, SessionInfo> entry : Map.copyOf(sessions).entrySet()) {
            final SessionInfo session = entry.getValue();
            final long dueMillis = session.lastCheckMillis()
                    + (long) intervalSecondsFor(session.tier()) * 1000L;
            if (now < dueMillis) {
                continue;
            }
            try {
                invokeRefresh(new RefreshSessionInputBuilder()
                        .setDeviceId(session.deviceId())
                        .setSessionId(entry.getKey())
                        .setSimulatePortScan(org.opendaylight.yangtools.yang.common.Uint8.ZERO)
                        .setPacketRate(Decimal64.valueOf("0.00"))
                        .build());
            } catch (IllegalStateException | IllegalArgumentException e) {
                // NullPointerException SENGAJA tidak ditangkap di sini (SpotBugs
                // DCN_NULLPOINTER_EXCEPTION) -- NPE berarti ada bug nyata di kode,
                // menangkapnya cuma menutupi, bukan menangani. invokeRefresh() sudah
                // memvalidasi session != null sendiri di awal, jadi NPE dari situ
                // genuinely tidak diharapkan terjadi.
                //
                // Tangkapan dipersempit ke 2 jenis unchecked yang masuk akal (bukan
                LOG.warn("[CV] siklus otomatis gagal untuk device={}", session.deviceId(), e);
            }
        }
    }

    private static int intervalSecondsFor(final VlanDecision tier) {
        if (tier == VlanDecision.Quarantine) {
            return CV_INTERVAL_PROBATION_SEC;
        }
        if (tier == VlanDecision.Restricted) {
            return CV_INTERVAL_RESTRICTED_SEC;
        }
        return CV_INTERVAL_TRUSTED_SEC;
    }

    // =====================================================================================
    // Faktor B -- Jeong & Yang Table 2 item(1) + item(3)
    // =====================================================================================

    /**
     * [A] B = (poin item(1) + poin item(3)) / 40 x 100.
     *
     * <p>Dua dari lima sub-item Table 2 yang layak dipakai di lingkungan ini. Yang TIDAK
     * dipakai: item(2) Failed Login Attempts sudah menjadi R3 di sisi Risk (memakainya
     * lagi di sini berarti satu sinyal menyumbang ke dua arah berlawanan); item(4) New
     * Location Login butuh geolocation yang tidak ada pada IP privat 10.0.0.x; item(5)
     * Data Volume duplikat dengan N/packet-rate.
     *
     * <p>CELAH YANG DIAKUI: Table 2 tidak punya item untuk reliabilitas login jangka
     * panjang (rasio sukses/gagal seumur hidup). Ini keterbatasan model rujukan, bukan
     * kelalaian implementasi -- ditulis eksplisit di bab Keterbatasan.
     */
    private double behaviorScore(final String deviceId) {
        final LocalDateTime now = LocalDateTime.now();
        return (loginFrequencyPoints(deviceId) + offHoursPoints(now)) / 40.0 * FULL_SCALE;
    }

    /** Table 2 item(1): 1-5x/hari=20, 6-10=15, 11-15=10, 16-29=5, 30+=0. */
    private int loginFrequencyPoints(final String deviceId) {
        final int count = todaysLoginCount(deviceId);
        if (count <= 5) {
            return 20;
        } else if (count <= 10) {
            return 15;
        } else if (count <= 15) {
            return 10;
        } else if (count <= 29) {
            return 5;
        }
        return 0;
    }

    /**
     * Table 2 item(3): 09:00-18:00=20, 18:00-22:00=15, 22:00-02:00=10, akhir pekan=5,
     * 02:00-05:00=0.
     *
     * <p>Dua hal yang dicatat jujur karena paper aslinya tidak menjelaskan: (a) rentang
     * 05:00-09:00 TIDAK tercakup pita manapun -- di sini dipetakan ke 10 poin (setara
     * 22:00-02:00, sama-sama di luar jam kerja tapi bukan dini hari ekstrem); (b) akhir
     * pekan diperlakukan sebagai kondisi tingkat-hari yang menimpa pita jam, sehingga
     * Sabtu siang (5) bernilai lebih rendah dari Senin 23:00 (10) -- itu konsekuensi
     * urutan poin di tabel aslinya, bukan tambahan kami.
     */
    private int offHoursPoints(final LocalDateTime now) {
        final DayOfWeek day = now.getDayOfWeek();
        if (day == DayOfWeek.SATURDAY || day == DayOfWeek.SUNDAY) {
            return 5;
        }
        final int hour = now.getHour();
        if (hour >= 9 && hour < 18) {
            return 20;
        } else if (hour >= 18 && hour < 22) {
            return 15;
        } else if (hour >= 22 || hour < 2) {
            return 10;
        } else if (hour < 5) {
            return 0;
        }
        return 10;
    }

    private int todaysLoginCount(final String deviceId) {
        final DailyLoginCounter counter = dailyLoginCounts.get(deviceId);
        if (counter == null || !counter.date().equals(LocalDate.now())) {
            return 0;
        }
        return counter.count();
    }

    private void recordLogin(final String deviceId) {
        final LocalDate today = LocalDate.now();
        dailyLoginCounts.compute(deviceId, (id, existing) ->
                existing == null || !existing.date().equals(today)
                        ? new DailyLoginCounter(today, 1)
                        : new DailyLoginCounter(today, existing.count() + 1));
    }

    // =====================================================================================
    // Orkestrasi internal
    // =====================================================================================

    /**
     * Hasil satu siklus evaluasi. Dikembalikan sebagai record supaya nilai pecahan
     * faktor (B/N/D) tidak perlu disimpan di field bersama -- field volatile akan
     * tercampur antar-request kalau dua device dievaluasi bersamaan.
     */
    private record TrustEvaluation(CalculateTrustScoreOutput trust, double behavior,
                                    double network, double posture) { }

    private TrustEvaluation evaluateTrust(final String deviceId, final String deviceType,
                                           final double behavior, final double packetRate,
                                           final double icmpPacketRate, final boolean portScan,
                                           final boolean arpAnomaly, final boolean ipSpoofing)
            throws InterruptedException, ExecutionException {
        final var postureResult = rpcService.getRpc(EvaluatePosture.class)
                .invoke(new EvaluatePostureInputBuilder()
                        .setDeviceId(deviceId)
                        .setDeviceType(deviceType)
                        .build())
                .get();
        final double posture = postureResult.getResult().getPostureScore().doubleValue();

        final var trustResult = rpcService.getRpc(CalculateTrustScore.class)
                .invoke(new CalculateTrustScoreInputBuilder()
                        .setDeviceId(deviceId)
                        .setBehaviorScore(dec2(behavior))
                        .setPacketRate(dec2(packetRate))
                        .setIcmpPacketRate(dec2(icmpPacketRate))
                        .setPostureScore(dec2(posture))
                        .setPortScanIndicated(org.opendaylight.yangtools.yang.common.Uint8
                                .valueOf(portScan ? 1 : 0))
                        .setArpAnomalyIndicated(org.opendaylight.yangtools.yang.common.Uint8
                                .valueOf(arpAnomaly ? 1 : 0))
                        .setIpSpoofingIndicated(org.opendaylight.yangtools.yang.common.Uint8
                                .valueOf(ipSpoofing ? 1 : 0))
                        .setFailedLoginCount(Uint16.valueOf(
                                failedLoginCounts.getOrDefault(deviceId, 0)))
                        .build())
                .get();
        return new TrustEvaluation(trustResult.getResult(), behavior,
                networkFrom(packetRate), posture);
    }

    /** Duplikasi kecil dari PE, khusus untuk pelaporan pecahan faktor di output RPC. */
    private static double networkFrom(final double packetRate) {
        final double baseline = 20.0;
        final double ceiling = 500.0;
        final double normalized;
        if (packetRate <= baseline) {
            normalized = 0.0;
        } else if (packetRate >= ceiling) {
            normalized = 1.0;
        } else {
            normalized = (packetRate - baseline) / (ceiling - baseline);
        }
        return (1.0 - normalized) * FULL_SCALE;
    }

    /** [R5/R6] Hasil satu pemeriksaan binding table IP-MAC, lihat {@link #ipToMacBinding}. */
    private record BindingCheckResult(boolean arpAnomaly, boolean ipSpoofing) { }

    /**
     * [R5/R6] Bandingkan (ip, mac) request ini terhadap binding table, DAN catat
     * sebagai binding pertama kalau IP/MAC itu belum pernah terlihat (side effect
     * yang disengaja -- lihat javadoc {@link #ipToMacBinding}).
     *
     * <p>ip/mac kosong (device lama yang belum mengirim field baru ini, atau test
     * yang sengaja tidak mengisinya) -&gt; keduanya false, TIDAK mencatat binding
     * kosong. Ini yang membuat field baru ini backward-compatible: skrip uji lama
     * (test01-08, sebelum Fitur 3-4) tetap jalan tanpa berubah perilakunya.
     */
    private BindingCheckResult checkIpMacBinding(final String deviceId, final String ip,
                                                  final String mac) {
        if (ip == null || ip.isEmpty() || mac == null || mac.isEmpty()) {
            return new BindingCheckResult(false, false);
        }
        final String boundMac = ipToMacBinding.putIfAbsent(ip, mac);
        final boolean arpAnomaly = boundMac != null && !boundMac.equals(mac);

        final String boundIp = macToIpBinding.putIfAbsent(mac, ip);
        final boolean ipSpoofing = boundIp != null && !boundIp.equals(ip);

        if (arpAnomaly) {
            LOG.warn("[R5] device={} ip={} MAC BERUBAH: binding awal={} sekarang={}",
                    deviceId, ip, boundMac, mac);
        }
        if (ipSpoofing) {
            LOG.warn("[R6] device={} mac={} IP TIDAK COCOK: binding awal={} sekarang={}",
                    deviceId, mac, boundIp, ip);
        }
        return new BindingCheckResult(arpAnomaly, ipSpoofing);
    }

    private VlanDecision evaluatePolicy(final String username, final String deviceType,
                                         final Decimal64 trustScore)
            throws InterruptedException, ExecutionException {
        final var policyResult = rpcService.getRpc(EvaluatePolicy.class)
                .invoke(new EvaluatePolicyInputBuilder()
                        .setRole(lookupRole(username))
                        .setDepartment(lookupDepartment(username))
                        .setDeviceType(deviceType)
                        .setTrustScore(trustScore)
                        .build())
                .get();
        return policyResult.getResult().getVlanDecision();
    }

    /**
     * PEP. Hub-spoke SELALU dipasang untuk semua tier (anti lateral movement), lalu
     * enforcement spesifik per tier di atasnya.
     */
    private void enforceNetworkDecision(final String deviceId, final VlanDecision decision) {
        final String nodeId = DEVICE_NODE_MAP.get(deviceId);
        final String mac = DEVICE_MAC_MAP.get(deviceId);
        if (nodeId == null || mac == null) {
            LOG.warn("[PEP] device={} tidak ada di inventory, enforcement dilewati", deviceId);
            return;
        }
        // KALIBRASI (bug ditemukan lewat verifikasi dataplane 2026-08-19, lihat
        // dataplane-verification.log): versi lama memanggil enforceHubSpoke(),
        // clearEnforcement(), quarantineDevice()/restrictToServer() sebagai method
        // TERPISAH -- clearEnforcement() cuma jalan di cabang Trusted, sehingga
        // transisi Restricted->Quarantine (atau sebaliknya) menumpuk DUA flow drop
        // sekaligus (400 lama + 500 baru) sampai device akhirnya balik ke Trusted.
        // Percobaan pertama menambah clearEnforcement() tanpa syarat di SETIAP cabang
        // JUSTRU memunculkan bug baru: clearEnforcement() dan restrictToServer()/
        // quarantineDevice() masing-masing buka ReadWriteTransaction sendiri, dan
        // kalau menyentuh flow-id yang sama dalam rentang milidetik, MD-SAL menolak
        // salah satunya ("Conflicting modification") secara SENYAP karena futurenya
        // tidak pernah di-await -- flow yang seharusnya terpasang malah hilang.
        // Fix final: satu method enforceTier() yang membungkus SEMUA perubahan flow
        // (hub-spoke + cabut tier lama + pasang tier baru) dalam SATU transaksi
        // atomik di ZtnaFlowProgrammer, menghilangkan race-nya sepenuhnya.
        flowProgrammer.enforceTier(nodeId, mac, deviceId, lookupPeerMacs(deviceId), decision);
    }

    // =====================================================================================
    // Authentication (PBKDF2) & Identity Management
    // =====================================================================================

    private boolean verifyCredentials(final String username, final String password) {
        try (PreparedStatement ps = dbConnection.prepareStatement(
                "SELECT password_hash, salt FROM users WHERE username = ?")) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return false;
                }
                final String storedHash = rs.getString("password_hash");
                final byte[] salt = Base64.getDecoder().decode(rs.getString("salt"));
                final String computed = pbkdf2Hash(password, salt);
                return computed != null && constantTimeEquals(storedHash, computed);
            }
        } catch (SQLException e) {
            LOG.error("verifikasi kredensial gagal untuk user={}", username, e);
            return false;
        }
    }

    private String pbkdf2Hash(final String password, final byte[] salt) {
        try {
            final KeySpec spec = new PBEKeySpec(password.toCharArray(), salt,
                    PBKDF2_ITERATIONS, PBKDF2_KEY_BITS);
            final SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return Base64.getEncoder().encodeToString(factory.generateSecret(spec).getEncoded());
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            LOG.error("gagal menghitung PBKDF2 hash", e);
            return null;
        }
    }

    private boolean constantTimeEquals(final String left, final String right) {
        if (left == null || right == null || left.length() != right.length()) {
            return false;
        }
        int diff = 0;
        for (int charIndex = 0; charIndex < left.length(); charIndex++) {
            diff |= left.charAt(charIndex) ^ right.charAt(charIndex);
        }
        return diff == 0;
    }

    private boolean isLockedOut(final String deviceId) {
        return failedLoginCounts.getOrDefault(deviceId, 0) >= LOCKOUT_THRESHOLD;
    }

    private String lookupDeviceType(final String deviceId) {
        return queryScalar("SELECT device_type FROM devices WHERE device_id = ?",
                deviceId, "unknown");
    }

    private String lookupRole(final String username) {
        return queryScalar("SELECT role FROM users WHERE username = ?", username, "unknown");
    }

    private String lookupDepartment(final String username) {
        return queryScalar("SELECT department FROM users WHERE username = ?",
                username, "unknown");
    }

    private String queryScalar(final String sql, final String param, final String fallback) {
        try (PreparedStatement ps = dbConnection.prepareStatement(sql)) {
            ps.setString(1, param);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    final String value = rs.getString(1);
                    return value != null ? value : fallback;
                }
            }
        } catch (SQLException e) {
            LOG.warn("query gagal ({}), pakai fallback '{}'", sql, fallback, e);
        }
        return fallback;
    }

    private Set<String> lookupPeerMacs(final String deviceId) {
        final String serverMac = DEVICE_MAC_MAP.get("h4");
        return DEVICE_MAC_MAP.entrySet().stream()
                .filter(entry -> !entry.getKey().equals(deviceId))
                .filter(entry -> !entry.getValue().equals(serverMac))
                .map(Map.Entry::getValue)
                .collect(Collectors.toSet());
    }

    private static ListenableFuture<RpcResult<LoginOutput>> failLogin(final String message) {
        return RpcResultBuilder.<LoginOutput>failed()
                .withError(ErrorType.APPLICATION, message).buildFuture();
    }

    private static double toDouble(final Decimal64 value) {
        return value != null ? value.doubleValue() : 0.0;
    }

    private static Decimal64 dec1(final double value) {
        return Decimal64.valueOf(String.format("%.1f", value));
    }

    private static Decimal64 dec2(final double value) {
        return Decimal64.valueOf(String.format("%.2f", value));
    }

    @Override
    @Deactivate
    public void close() throws SQLException {
        cvExecutor.shutdownNow();
        reg.close();
        dbConnection.close();
    }

    /** Hitungan login per hari kalender, sumber Table 2 item(1). */
    private record DailyLoginCounter(LocalDate date, int count) { }

    /**
     * Sesi aktif + tier hasil evaluasi terakhir. Tier disimpan (bukan dihitung ulang)
     * supaya scheduler bisa memilih interval adaptif: device Restricted dicek lebih
     * sering daripada Trusted.
     */
    private record SessionInfo(String deviceId, String username, long lastCheckMillis,
                                VlanDecision tier) { }

    /**
     * Instance tunggal, dipakai ulang lintas panggilan. SecureRandom mahal untuk
     * diinisialisasi (perlu mengumpulkan entropi) -- membuat instance baru tiap
     * panggilan lalu langsung dibuang itu pemborosan (SpotBugs DMI_RANDOM_USED_ONLY_ONCE).
     * SecureRandom sendiri thread-safe, aman dipakai bersama tanpa sinkronisasi tambahan.
     */
    private static final SecureRandom SALT_RANDOM = new SecureRandom();

    /** Tidak dipakai langsung; disiapkan untuk generate hash saat menambah user baru. */
    static String generateSalt() {
        final byte[] salt = new byte[16];
        SALT_RANDOM.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }
}
