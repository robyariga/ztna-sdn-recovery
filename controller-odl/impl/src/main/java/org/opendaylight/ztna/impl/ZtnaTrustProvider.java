/*
 * Copyright (c) 2026 ZTNA Project and others.  All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 */

package org.opendaylight.ztna.impl;

import com.google.common.util.concurrent.ListenableFuture;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.inject.Inject;
import javax.inject.Singleton;
import org.opendaylight.mdsal.binding.api.RpcProviderService;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.CalculateTrustScore;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.CalculateTrustScoreInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.CalculateTrustScoreOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.CalculateTrustScoreOutputBuilder;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.ResetTrustState;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.ResetTrustStateInput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.ResetTrustStateOutput;
import org.opendaylight.yang.gen.v1.urn.opendaylight.params.xml.ns.yang.ztna.trust.rev260816.ResetTrustStateOutputBuilder;
import org.opendaylight.yangtools.concepts.Registration;
import org.opendaylight.yangtools.yang.common.Decimal64;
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
 * Policy Engine (PE) -- implementasi rumus final v4.
 *
 * <pre>
 *  [A] Trust_pos(t) = 0.4B + 0.3N + 0.2D + 0.1T   -- Jeong &amp; Yang (2025) Eq.1, bobot
 *                                                    dipakai APA ADANYA (tanpa renormalisasi,
 *                                                    karena T tidak dibuang)
 *  [B] EWMA warm-start                            -- Guo et al. (2023) Eq.4
 *  [C] Risk(t)  = 1-(1-R1)(1-R3)(1-R4)(1-R5)(1-R6)  -- Wasif et al. (2026) Sec III-B Eq.1,
 *                                                    R4 (ping flood) ditambahkan 2026-08-21,
 *                                                    R5/R6 (ARP/IP spoofing) ditambahkan
 *                                                    2026-08-22, lihat V_PING_FLOOD/
 *                                                    ICMP_FLOOD_*, V_ARP_SPOOFING/
 *                                                    V_IP_SPOOFING -- struktur noisy-OR
 *                                                    TIDAK diubah, tiap term baru masuk
 *                                                    sbg pasangan (v,R) tambahan
 *  [D] TS(t)    = Trust_pos_smoothed x (1-Risk)   -- Mao et al. (2025) Formula 12
 *  [E] 80 / 60                                    -- Jeong &amp; Yang, pita Allow/MFA/Block
 *  [F] fast-drop 3 siklus + N_quarantine          -- prinsip fast-drop/slow-rise, sitasi
 *                                                    utama Wang, Gu &amp; Ye (2026) Sensors
 *                                                    26(12):3808 Eq.27-28 (paling baru,
 *                                                    paling detail formulanya). Kang &amp; Wu
 *                                                    (2014), Mendoza &amp; Kleinschmidt (2015),
 *                                                    Sun (2026) sebagai akar konsep
 *                                                    pendukung (prinsip sama, mekanisme
 *                                                    Wang yang benar-benar diadopsi).
 * </pre>
 *
 * <p><b>Skala.</b> SEMUA faktor 0..100 mengikuti skala asli Jeong &amp; Yang, sehingga
 * bobot 0.4/0.3/0.2/0.1 dan batas 80/60 dipakai langsung tanpa konversi tersembunyi.
 * Hanya {@code Risk} yang berskala 0..1 (mengikuti Wasif).
 *
 * <p><b>Kenapa fusi [D] multiplikatif, bukan aditif.</b> Kalau Risk dijadikan suku
 * pengurang biasa ({@code Trust_pos - w*Risk}), device dengan reputasi bagus
 * (Trust_pos=90) yang SEDANG di-brute-force (Risk=0.9) masih lolos: 90-0.3(90)=63 &gt; 60.
 * Dengan fusi multiplikatif: 90x(1-0.9)=9 -- DITOLAK. Sifat "veto" ini yang membuat
 * reputasi historis tidak bisa menutupi serangan yang sedang berlangsung.
 *
 * <p><b>Status konstanta</b> (3 kategori, lihat Rumus-Final.md):
 * <ul>
 *   <li>KATEGORI 1 (dikalibrasi 2026-08-19 dari data eksperimen mininet+ODL, lihat
 *       komentar masing-masing untuk derivasi): {@code SMOOTHING_C} (sudah dikalibrasi).
 *       Masih menunggu kalibrasi lanjutan: {@code PACKET_RATE_BASELINE},
 *       {@code PACKET_RATE_CEILING} (nilai 20/500 belum diuji dengan traffic mininet
 *       nyata, baru dengan nilai sintetis tetap 10/1000 dari skrip uji);
 *       {@code ICMP_FLOOD_BASELINE}/{@code ICMP_FLOOD_CEILING} (5/100, ditambahkan
 *       2026-08-21, sama-sama nilai sintetis-utk-pengujian, belum divalidasi dgn
 *       serangan ping flood produksi nyata -- lihat komentar konstanta utk derivasi).
 *       R5/R6 (ditambahkan 2026-08-22) TIDAK punya konstanta baseline/ceiling --
 *       SENGAJA, biner tanpa "derajat" (lihat komentar di atas {@code TIER_RESTRICTED_MIN}
 *       kenapa R5/R6 beda sifat dari R4). Satu-satunya keputusan yg butuh justifikasi
 *       di sana bukan angka, tapi kebijakan binding "yang pertama menang" --
 *       trust-on-first-use, KETERBATASAN diakui eksplisit di komentar yg sama.</li>
 *   <li>KATEGORI 2 (tidak ada jembatan formal dari paper ke representasi sistem):
 *       pita T, fungsi normalize N, {@code V_PORTSCAN}/{@code V_AUTH_ANOMALY}/
 *       {@code V_PING_FLOOD}/{@code V_ARP_SPOOFING}/{@code V_IP_SPOOFING}</li>
 *   <li>KATEGORI 3 (kebijakan keamanan, tidak akan pernah dibuktikan matematis --
 *       trade-off keamanan-vs-ketersediaan, HARUS didokumentasikan sebagai keputusan
 *       sadar, bukan angka yang "diturunkan"): {@code CRITICAL_RISK},
 *       {@code QUARANTINE_CYCLES}, {@code QUARANTINE_MIN_CYCLE_MILLIS} (lihat
 *       komentar konstanta itu untuk trade-off spesifiknya).</li>
 * </ul>
 */
@Singleton
@Component(service = ZtnaTrustProvider.class, immediate = true)
public final class ZtnaTrustProvider implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(ZtnaTrustProvider.class);

    // ===== [A] Bobot -- Jeong & Yang (2025) Eq.1, PERSIS tanpa renormalisasi =====
    private static final double W_BEHAVIOR = 0.4;
    private static final double W_NETWORK  = 0.3;
    private static final double W_DEVICE   = 0.2;
    private static final double W_THREAT   = 0.1;

    // ===== [A] Normalisasi trafik untuk N -- KATEGORI 1 =====
    private static final double PACKET_RATE_BASELINE = 20.0;
    private static final double PACKET_RATE_CEILING  = 500.0;

    // ===== [B] EWMA -- Guo et al. (2023) Eq.4. Paper hanya menyatakan 0<c<1. KATEGORI 1 =====
    //
    // KALIBRASI (data eksperimen mininet+ODL, 2026-08-19, lihat ztna-tests/results):
    // C=0.8 (nilai lama) TERLALU LAMBAT -- smoothed butuh ~19 siklus refresh untuk
    // pulih 95% ke baseline setelah serangan berhenti (C^n<=0.05 -> n=log(0.05)/log(0.8)
    // ~ 13.4 siklus utk 95%, ~19 utk 99%). Pada INTERVAL uji 10 detik, itu 2-3+ menit --
    // lebih lama dari jendela RECOVERY (60 detik) di test02/dst, sehingga device yang
    // baru saja diserang TERKUNCI di bawah TIER_RESTRICTED_MIN untuk semua pengujian
    // BERIKUTNYA yang memakai device_id sama (state per-device tidak direset antar
    // skenario) -- device_id lain (state baru) langsung lolos dengan kondisi input
    // yang identik, membuktikan ini soal skala waktu smoothing, bukan formulanya.
    //
    // C dipilih supaya pulih ke ~95% baseline dalam N=6 siklus (~60 detik di INTERVAL
    // 10 detik, cocok dengan durasi fase RECOVERY skenario uji): C^6<=0.05 -> C<=0.61.
    // Dibulatkan ke 0.6. Tetap >0 (bukan nilai instan/0) supaya satu sampel noise
    // (mis. satu paket burst wajar) tidak langsung menjatuhkan smoothed trust --
    // sifat "stabil" tetap terjaga, hanya kecepatan pulih yang dikalibrasi ulang.
    // Override HANYA untuk eksperimen paper terpisah (results/paper-recovery-dynamics/),
    // lewat -Dztna.smoothing.c=X di etc/system.properties. Kalau properti tidak
    // di-set, nilai TETAP 0.6 -- default final skripsi tidak berubah.
    private static final double SMOOTHING_C =
            Double.parseDouble(System.getProperty("ztna.smoothing.c", "0.6"));

    // ===== [C] Kredibilitas indikator noisy-OR -- KATEGORI 2 =====
    private static final double V_PORTSCAN     = 1.0;
    private static final double V_AUTH_ANOMALY = 1.0;
    /** Sama seperti V_PORTSCAN/V_AUTH_ANOMALY -- tidak ada dasar empiris utk membedakan. */
    private static final double V_PING_FLOOD   = 1.0;
    /**
     * [C] R5/R6 -- Fitur 3+4 (ARP/IP spoofing), 2026-08-22. Sama seperti V_PING_FLOOD:
     * tidak ada dasar empiris utk membedakan kredibilitas R5/R6 dari 3 indikator yang
     * sudah ada, jadi disamakan 1.0 (lihat javadoc {@link #noisyOr} soal kenapa v_i
     * TIDAK direbalance ulang tiap kali indikator baru ditambah).
     */
    private static final double V_ARP_SPOOFING = 1.0;
    private static final double V_IP_SPOOFING  = 1.0;

    // ===== [C] R4 -- ping flood, KATEGORI 1 (kalibrasi implementasi, BUKAN dari paper
    // manapun -- 4 paper rujukan Risk tidak membahas ICMP/ping flood sama sekali) =====
    //
    // TERPISAH dari PACKET_RATE_BASELINE/CEILING ([A] N) dengan sengaja: N mengukur
    // SEMUA traffic (indikator kesehatan jaringan umum, makin tinggi = makin "sibuk"
    // tapi belum tentu jahat -- baseline 20pps mengakomodasi traffic aplikasi legitimate
    // yang wajar ramai). ICMP MURNI berbeda karakter: pemakaian sah HAMPIR SELALU
    // ringan (ping manual manusia ~1 pps sesuai default interval util `ping`, atau
    // health-check otomatis berkala) -- tidak ada alasan sah bagi SATU host mengirim
    // ICMP puluhan pps terus-menerus. Karena itu baseline ping flood dipilih JAUH lebih
    // rendah dari baseline N, dan diperlakukan sebagai SINYAL RISK (noisy-OR, searah
    // dengan portscan/auth-anomaly), bukan cuma faktor penurun skor N generik.
    //
    // DERIVASI EMPIRIS (diukur langsung di topologi lab Mininet ini, 2026-08-22,
    // host h1, lihat raw log verifikasi sesi -- BUKAN dugaan kualitatif semata,
    // meski BUKAN kalibrasi penuh sekelas SMOOTHING_C yang py target waktu recovery
    // presisi; di sini targetnya "titik operasi" bukan "waktu konvergensi"):
    //
    //   (a) `ping` NORMAL (interval default util, TANPA -f): 5 paket / 4919ms
    //       -> 1.017 pps. KONFIRMASI persis dugaan "1 sesi ping manual = ~1pps"
    //       (default interval ping Linux memang 1 detik).
    //   (b) `ping -f` KE HOST REACHABLE (ada balasan cepat, LOOPBACK 10.0.0.1,
    //       RTT~0.02ms): 200 paket / 11ms -> ~18.182 pps. Ini KEMAMPUAN MAKSIMAL
    //       serangan flood sungguhan -- SESUAI man ping: flood mode kirim paket
    //       baru SETIAP menerima balasan (rate ~1/RTT), atau minimal 100 pps,
    //       mana yang lebih cepat.
    //
    //       KETERBATASAN PENGUKURAN INI (harus ditulis jujur, ditanyakan saat
    //       review): (b) diukur LOOPBACK (h1 ke dirinya sendiri), yang TIDAK
    //       melewati switch/OVS/TCLink sama sekali -- RTT loopback jauh lebih
    //       kecil dari RTT h1->host lain lewat topologi penuh (s1-s2-s3-s4
    //       chain, tiap link TCLink bw=100Mbit). Percobaan mengukur ULANG lewat
    //       jalur nyata (h1->mgmt-plane, yang selalu terbuka tanpa ZTNA
    //       enforcement, supaya tidak perlu status Trusted) GAGAL DILAKUKAN
    //       -- infrastruktur bantu pengujian (proses topo.py CLI + FIFO
    //       command channel) berulang kali mati sendiri akibat race condition
    //       saat proses induk terputus dari sesi SSH, root cause belum
    //       terpecahkan. (b)=18.182pps HARUS dibaca sebagai BATAS ATAS
    //       OPTIMISTIS (paling menguntungkan penyerang), BUKAN estimasi rate
    //       serangan h1->h4 yang sesungguhnya -- rate lewat topologi penuh
    //       kemungkinan LEBIH RENDAH (RTT lebih tinggi, ada overhead
    //       forwarding tiap switch). Kesimpulan CEILING=100 "jauh di bawah
    //       kemampuan maksimal" TETAP VALID secara konservatif meski rate asli
    //       ternyata jauh lebih rendah dari 18.182pps -- CEILING masih akan
    //       tetap tercapai cepat oleh serangan sungguhan, hanya MARGIN-nya
    //       (seberapa jauh di bawah kemampuan maksimal) yang belum pasti.
    //   (c) `ping -f` KE HOST TIDAK REACHABLE (100% packet loss, spt sebelum
    //       device login/default-deny, LEWAT TOPOLOGI ASLI s1-s4 bukan
    //       loopback): 200 paket / 4153-14527ms -> ~14-48 pps. JAUH lebih
    //       lambat dari (b) -- tanpa balasan, kernel tidak bisa memacu rate
    //       lewat feedback RTT, throttle ke kisaran lebih rendah.
    //
    // ICMP_FLOOD_BASELINE=5.0 pps: 5x lipat (a) -- mengakomodasi SAMPAI 5 proses
    // ping/diagnostic manual berjalan BERSAMAAN (beberapa admin/tool monitoring
    // tumpang tindih, skenario BYOD yang masih wajar) sebelum dianggap risiko.
    // Bukan turunan tunggal dari satu angka (a), tapi kelipatan konservatif di
    // atasnya, sama pola dgn PACKET_RATE_BASELINE=20 yg juga bukan 1x traffic
    // dasar melainkan margin toleransi.
    //
    // ICMP_FLOOD_CEILING=100.0 pps: dipilih SENGAJA JAUH DI BAWAH kemampuan
    // maksimal (b)=18.182pps -- BUKAN mencoba menandingi rate serangan penuh,
    // tapi supaya normalize() mencapai risk=1.0 SANGAT CEPAT (dalam <1 detik
    // pertama serangan aktif, sebelum rate sempat naik ke puluhan ribu pps),
    // prinsip fail-fast utk sistem keamanan: lebih baik terlalu sensitif
    // daripada menunggu serangan mencapai kecepatan penuh sebelum terdeteksi.
    // Sekaligus CUKUP DI ATAS (c)=~48pps (rate MAKSIMAL yang teramati saat
    // target TIDAK reachable) supaya probe/diagnostic yang gagal terhubung
    // TIDAK false-positive sbg flood.
    private static final double ICMP_FLOOD_BASELINE = 5.0;
    private static final double ICMP_FLOOD_CEILING = 100.0;

    // ===== [C] R5/R6 -- ARP/IP spoofing, Fitur 3+4 2026-08-22. TIDAK PUNYA konstanta
    // baseline/ceiling seperti R4, dan ini SENGAJA, bukan kelalaian -- TABEL KEJUJURAN
    // PARAMETER untuk R5/R6:
    //
    // R4 (ping flood) perlu baseline/ceiling karena sumbernya kontinu (pps, banyak
    // titik operasi di antara "normal" dan "flood"). R5/R6 sumbernya DISKRIT: satu
    // pertanyaan ya/tidak per request -- "apakah MAC untuk IP ini SAMA dengan binding
    // pertama?" (R5) dan "apakah IP untuk MAC ini SAMA dengan binding pertama?" (R6).
    // Tidak ada "derajat" ARP-spoof-25%-selesai yang bisa dinormalisasi ke [0,1] --
    // begitu MAC/IP tidak cocok dengan binding, pelanggaran SUDAH terjadi penuh, sama
    // seperti R1 (port-scan-indicated) yang juga biner tanpa baseline/ceiling.
    //
    // Satu-satunya "parameter" yang sebenarnya dipilih di sini BUKAN angka, tapi
    // KEBIJAKAN binding: siapa yang menang kalau IP/MAC yang sama terlihat berkali-
    // kali dengan pasangan berbeda -- dipilih "yang PERTAMA menang" (putIfAbsent di
    // ZtnaAuthProvider, TIDAK PERNAH ditimpa entri berikutnya). Trade-off yang harus
    // ditulis jujur: kebijakan ini rentan terhadap "pemenang balapan" -- kalau
    // PENYERANG (bukan device sah) kebetulan menjadi request PERTAMA yang membentuk
    // binding untuk sebuah IP/MAC baru (mis. race saat topologi baru dinyalakan),
    // binding table mencatat IDENTITAS PENYERANG sebagai "sah", dan justru device
    // ASLI yang login belakangan akan ditandai R5/R6. Ini KETERBATASAN YANG DIAKUI,
    // sama sifatnya dengan device yang berbohong soal ip/mac SEJAK awal (lihat javadoc
    // {@link ZtnaAuthProvider#ipToMacBinding}) -- bukan cacat implementasi, tapi
    // batasan inheren dari model "trust-on-first-use" yang dipilih (dipilih karena
    // sederhana dan cukup utk membuktikan deteksi PERUBAHAN identitas SETELAH binding
    // terbentuk, yang menjadi fokus pengujian fitur ini).

    // ===== [E] Batas tier -- Jeong & Yang, pita Allow(>=80)/MFA(60-79)/Block(<60) =====
    private static final double TIER_RESTRICTED_MIN = 60.0;

    // KALIBRASI: toleransi floating-point pada gerbang akses. EWMA yang mengejar
    // target TEPAT di batas tier (mis. Trust_pos=60.00 persis, terjadi saat login
    // off-hours karena B=50 pas menghasilkan trust_positive=60) SECARA MATEMATIS
    // hanya mendekati batas itu tanpa pernah benar-benar menyentuhnya (konvergensi
    // geometris C^n -> 0, tidak pernah post 0 dalam presisi double). Akibatnya log
    // bisa menampilkan "60.00" (dibulatkan 2 desimal) padahal double mentahnya
    // 59.997xx -- device terkunci Restricted SELAMANYA meski sudah pulih penuh
    // secara praktis. EPSILON menyamakan gerbang akses dengan presisi yang
    // ditampilkan (1 desimal, {@link #dec1}), bukan melonggarkan kebijakan.
    private static final double ACCESS_GATE_EPSILON = 0.05;

    // ===== [F] KATEGORI 3 -- kebijakan keamanan =====
    private static final double CRITICAL_RISK = 0.85;
    private static final int QUARANTINE_CYCLES = 3;

    /**
     * [F] Durasi MINIMUM nyata (ms) antar pengurangan siklus karantina.
     *
     * <p>KATEGORI 3 -- BUKAN turunan matematis seperti {@link #SMOOTHING_C}, angka
     * kebijakan keamanan murni. Kenapa 5000ms: nilai itu dipinjam dari
     * {@code CV_INTERVAL_PROBATION_SEC=5} di ZtnaAuthProvider supaya konsisten dengan
     * kadence yang SUDAH ada untuk device berstatus karantina/probation -- TAPI angka
     * itu sendiri juga ditandai belum berumus di file itu ("belum ada rujukan
     * akademik", dipilih untuk kecepatan eksperimen). Jadi 5000ms di sini mewarisi
     * ketidakpastian yang sama, bukan derivasi baru yang lebih kuat.
     *
     * <p><b>Yang PASTI benar secara desain</b> (terlepas dari angka persisnya):
     * karantina harus diukur waktu NYATA, bukan jumlah panggilan RPC -- tanpa batas
     * ini, "3 siklus" bisa dihabiskan lewat panggilan beruntun tanpa jeda (diuji:
     * 0.34 detik untuk 3 siklus, alih-alih ~15 detik yang dimaksud). Device TETAP
     * ditolak selama menunggu -- batas ini hanya mencegah hitung-mundur dipercepat,
     * bukan memperlambat penolakannya, jadi tidak menambah risiko keamanan baru.
     *
     * <p><b>Trade-off yang perlu ditulis eksplisit di bab Kejujuran Parameter</b>:
     * makin besar nilainya, makin kuat menahan penyerang yang mencoba menghabiskan
     * siklus dengan panggilan cepat, TAPI makin lama device yang kena karantina
     * karena SALAH deteksi (false-positive port-scan/auth-anomaly) tertahan sebelum
     * bisa mencoba lagi -- device yang TIDAK sedang dikarantina (belum pernah kena,
     * atau sudah keluar) sama sekali tidak terpengaruh batas ini (diuji: 5 login
     * beruntun tanpa jeda pada device bersih, semua langsung diterima).
     */
    private static final long QUARANTINE_MIN_CYCLE_MILLIS = 5_000L;

    /** Skala penuh satu faktor (Jeong &amp; Yang memakai 0..100). */
    private static final double FULL_SCALE = 100.0;

    private final Map<String, DeviceTrustState> deviceStates = new ConcurrentHashMap<>();
    private final Registration reg;

    @Inject
    @Activate
    public ZtnaTrustProvider(@Reference final RpcProviderService rpcProviderService) {
        this.reg = rpcProviderService.registerRpcImplementations(
                (CalculateTrustScore) this::invokeCalculate,
                (ResetTrustState) this::invokeReset);
    }

    /** Dipakai skrip pengujian: hapus state supaya tiap skenario mulai bersih tanpa restart. */
    public ListenableFuture<RpcResult<ResetTrustStateOutput>> invokeReset(
            final ResetTrustStateInput input) {
        final String deviceId = input.getDeviceId();
        final int cleared;
        if (deviceId == null || deviceId.isEmpty()) {
            cleared = deviceStates.size();
            deviceStates.clear();
            LOG.info("reset-trust-state: SELURUH state dihapus ({} device)", cleared);
        } else {
            cleared = deviceStates.remove(deviceId) != null ? 1 : 0;
            LOG.info("reset-trust-state: device={} dihapus={}", deviceId, cleared);
        }
        return RpcResultBuilder.success(new ResetTrustStateOutputBuilder()
                .setClearedCount(Uint16.valueOf(cleared))
                .build()).buildFuture();
    }

    public ListenableFuture<RpcResult<CalculateTrustScoreOutput>> invokeCalculate(
            final CalculateTrustScoreInput input) {

        final String deviceId = input.getDeviceId();
        final DeviceTrustState state =
                deviceStates.computeIfAbsent(deviceId, id -> new DeviceTrustState());

        final double behavior = toDouble(input.getBehaviorScore());
        final double posture  = toDouble(input.getPostureScore());
        final double packetRate = toDouble(input.getPacketRate());
        final double icmpPacketRate = toDouble(input.getIcmpPacketRate());
        final int failedLogins = input.getFailedLoginCount() != null
                ? input.getFailedLoginCount().intValue() : 0;
        final boolean portScan = input.getPortScanIndicated() != null
                && input.getPortScanIndicated().intValue() > 0;
        final boolean arpAnomaly = input.getArpAnomalyIndicated() != null
                && input.getArpAnomalyIndicated().intValue() > 0;
        final boolean ipSpoofing = input.getIpSpoofingIndicated() != null
                && input.getIpSpoofingIndicated().intValue() > 0;

        final double network;
        final double threatHistory;
        final double trustPositive;
        final double smoothed;
        final double risk;
        final double trustScore;
        final boolean accessAllowed;
        final boolean quarantineActive;
        final int quarantineCount;

        synchronized (state) {
            // ===== [A] N -- makin tinggi packet-rate, makin rendah skor jaringan =====
            network = (1.0 - normalize(packetRate, PACKET_RATE_BASELINE, PACKET_RATE_CEILING))
                    * FULL_SCALE;

            // ===== [A] T -- dari N_quarantine yang SUDAH selesai (bukan yang berjalan) =====
            threatHistory = threatHistoryScore(state.quarantineCount);

            trustPositive = (W_BEHAVIOR * behavior)
                    + (W_NETWORK * network)
                    + (W_DEVICE * posture)
                    + (W_THREAT * threatHistory);

            // ===== [B] EWMA dengan warm-start =====
            if (state.warmedUp) {
                state.smoothedTrustPositive =
                        (SMOOTHING_C * state.smoothedTrustPositive)
                        + ((1.0 - SMOOTHING_C) * trustPositive);
            } else {
                state.smoothedTrustPositive = trustPositive;
                state.warmedUp = true;
                LOG.debug("device={} warm-start: smoothed langsung = Trust_pos = {}",
                        deviceId, trustPositive);
            }
            smoothed = state.smoothedTrustPositive;

            // ===== [C] Risk = noisy-OR (R1 portscan, R3 anomali auth, R4 ping flood,
            // R5 ARP spoofing, R6 IP spoofing) =====
            final double riskPortScan = portScan ? 1.0 : 0.0;
            final double riskAuthAnomaly = authAnomalyScore(failedLogins);
            final double riskPingFlood = normalize(icmpPacketRate, ICMP_FLOOD_BASELINE,
                    ICMP_FLOOD_CEILING);
            final double riskArpSpoofing = arpAnomaly ? 1.0 : 0.0;
            final double riskIpSpoofing = ipSpoofing ? 1.0 : 0.0;
            risk = noisyOr(V_PORTSCAN, riskPortScan, V_AUTH_ANOMALY, riskAuthAnomaly,
                    V_PING_FLOOD, riskPingFlood, V_ARP_SPOOFING, riskArpSpoofing,
                    V_IP_SPOOFING, riskIpSpoofing);

            // ===== [D] TS =====
            trustScore = smoothed * (1.0 - risk);

            LOG.info("[TRUST] device={} B={} N={} D={} T={} -> Trust_pos={} smoothed={}"
                    + " R1={} R3={} R4={} R5={} R6={} Risk={} TS={}",
                    deviceId, fmt(behavior), fmt(network), fmt(posture), fmt(threatHistory),
                    fmt(trustPositive), fmt(smoothed), fmt(riskPortScan), fmt(riskAuthAnomaly),
                    fmt(riskPingFlood), fmt(riskArpSpoofing), fmt(riskIpSpoofing), fmt(risk),
                    fmt(trustScore));

            // ===== [F] Karantina menimpa [E] =====
            if (state.quarantineCyclesLeft > 0) {
                accessAllowed = false;
                quarantineActive = true;
                final long now = System.currentTimeMillis();
                final long sinceLastDecrement = now - state.lastQuarantineDecrementMillis;
                if (sinceLastDecrement < QUARANTINE_MIN_CYCLE_MILLIS) {
                    // Panggilan datang lebih cepat dari kadence yang dimaksud desain --
                    // TETAP ditolak, tapi hitung-mundur TIDAK dipercepat. Ini yang
                    // membuat "3 siklus" berarti durasi nyata, bukan cuma 3 panggilan.
                    LOG.warn("[QUARANTINE] device={} paksa-deny, sisa {} siklus"
                            + " (baru {}ms sejak siklus terakhir, min {}ms -- hitung-mundur"
                            + " DITAHAN)",
                            deviceId, state.quarantineCyclesLeft, sinceLastDecrement,
                            QUARANTINE_MIN_CYCLE_MILLIS);
                } else {
                    state.quarantineCyclesLeft--;
                    state.lastQuarantineDecrementMillis = now;
                    if (state.quarantineCyclesLeft == 0) {
                        // Episode SELESAI -> baru sekarang dihitung ke T. Ini yang menjaga
                        // T tetap independen dari Risk pada siklus yang sama.
                        state.quarantineCount++;
                        LOG.warn("[QUARANTINE] device={} keluar karantina."
                                + " N_quarantine sekarang={} -> T turun jadi {}",
                                deviceId, state.quarantineCount,
                                fmt(threatHistoryScore(state.quarantineCount)));
                    } else {
                        LOG.warn("[QUARANTINE] device={} paksa-deny, sisa {} siklus"
                                + " (TS={} diabaikan)",
                                deviceId, state.quarantineCyclesLeft, fmt(trustScore));
                    }
                }
            } else if (risk >= CRITICAL_RISK) {
                accessAllowed = false;
                quarantineActive = true;
                state.quarantineCyclesLeft = QUARANTINE_CYCLES;
                state.lastQuarantineDecrementMillis = System.currentTimeMillis();
                LOG.warn("[QUARANTINE] device={} Risk={} >= {} -- MASUK karantina {} siklus",
                        deviceId, fmt(risk), CRITICAL_RISK, QUARANTINE_CYCLES);
            } else {
                quarantineActive = false;
                accessAllowed = trustScore >= TIER_RESTRICTED_MIN - ACCESS_GATE_EPSILON;
            }
            quarantineCount = state.quarantineCount;
        }

        return RpcResultBuilder.success(new CalculateTrustScoreOutputBuilder()
                .setTrustScore(dec1(trustScore))
                .setRiskScore(dec3(risk))
                .setTrustPositive(dec1(trustPositive))
                .setTrustPositiveSmoothed(dec1(smoothed))
                .setThreatHistoryScore(dec1(threatHistory))
                .setQuarantineCount(Uint16.valueOf(quarantineCount))
                .setQuarantineActive(quarantineActive)
                .setAccessAllowed(accessAllowed)
                .build()).buildFuture();
    }

    /**
     * [A] T -- Threat History.
     *
     * <p>STATUS SITASI (KATEGORI 2): struktur "skor menurun berjenjang seiring jumlah
     * insiden historis" terinspirasi Jeong &amp; Yang Table 5 item(3) Account Compromise
     * History. Operasionalisasinya BUKAN turunan langsung:
     * <ul>
     *   <li>Definisi kejadian berbeda -- paper bicara "akun dibobol" (kejadian identitas),
     *       di sini "episode karantina selesai" (kejadian jaringan).</li>
     *   <li>Jumlah tingkat berbeda -- paper 5 tingkat (termasuk "dugaan, belum
     *       terkonfirmasi"); di sini 4, karena sistem ini tidak punya status "dugaan":
     *       begitu Risk &gt;= CRITICAL_RISK, langsung terkonfirmasi karantina.</li>
     * </ul>
     *
     * <p>PENAMAAN JUJUR: di dokumentasi sebut ini "Historical Quarantine Frequency",
     * JANGAN "Account Compromise History". Trigger karantina bisa berasal dari serangan
     * nyata, tapi bisa juga dari flag simulasi atau user asli yang salah ketik password
     * berkali-kali -- itu bukan bukti akun pernah dibobol.
     */
    private static double threatHistoryScore(final int quarantineCount) {
        final int points;
        if (quarantineCount == 0) {
            points = 20;
        } else if (quarantineCount == 1) {
            points = 10;
        } else if (quarantineCount <= 3) {
            points = 5;
        } else {
            points = 0;
        }
        return points / 20.0 * FULL_SCALE;
    }

    /**
     * [C] R3 -- anomali autentikasi. Step function 5 pita, VERBATIM dari Jeong &amp; Yang
     * Table 2 item(2) "Failed Login Attempts", dibalik arah: paper memberi poin trust
     * (20 = terbaik), di sini dikonversi jadi skor risiko (1 - poin/20). Konversi satuan,
     * bukan angka karangan.
     *
     * <pre>
     *   gagal 0-2   -&gt; 20 pts -&gt; 0.00      gagal 11-50 -&gt;  5 pts -&gt; 0.75
     *   gagal 3-5   -&gt; 15 pts -&gt; 0.25      gagal 50+   -&gt;  0 pts -&gt; 1.00
     *   gagal 6-10  -&gt; 10 pts -&gt; 0.50
     * </pre>
     *
     * <p>CATATAN PENGUJIAN: pita 0.75 dan 1.00 TIDAK dapat dicapai lewat jalur login
     * normal, karena LOCKOUT_THRESHOLD=10 di ZtnaAuthProvider mengunci device sebelum
     * percobaan ke-11. Untuk mengujinya perlu memanggil calculate-trust-score langsung
     * dengan failed-login-count &gt; 10.
     */
    private static double authAnomalyScore(final int failedLoginCount) {
        if (failedLoginCount <= 2) {
            return 0.00;
        } else if (failedLoginCount <= 5) {
            return 0.25;
        } else if (failedLoginCount <= 10) {
            return 0.50;
        } else if (failedLoginCount <= 50) {
            return 0.75;
        }
        return 1.00;
    }

    /**
     * [C] Noisy-OR -- Wasif et al. (2026) Sec III-B Eq.1: {@code 1 - PROD(1 - w_i*R_i)}.
     *
     * <p>CATATAN SITASI: paper aslinya mensyaratkan {@code SUM(w_i)=1} karena mereka butuh
     * identifikasi "dominant cue" untuk interpretability model RL mereka. Syarat itu
     * SENGAJA tidak diikuti: dengan N indikator (kini 3: portscan/auth-anomaly/ping-flood),
     * renormalisasi memberi v=1/N masing-masing, sehingga satu indikator kritis sendirian
     * (R=1) hanya menghasilkan Risk=1/N -- itu justru mematikan sifat "satu sinyal kuat =
     * risiko penuh" yang menjadi alasan noisy-OR dipilih. Keputusan sadar, perlu ditulis
     * eksplisit di bab Metodologi. Menambah indikator baru TIDAK mengubah keputusan ini --
     * v_i tiap indikator baru tetap independen (default 1.0 kalau tak ada dasar empiris
     * utk membedakan, lihat V_PING_FLOOD), bukan direbalance ulang.
     */
    private static double noisyOr(final double... credibilityIndicatorPairs) {
        double productSafe = 1.0;
        for (int pairIndex = 0; pairIndex < credibilityIndicatorPairs.length; pairIndex += 2) {
            productSafe *= 1.0 - (credibilityIndicatorPairs[pairIndex] * credibilityIndicatorPairs[pairIndex + 1]);
        }
        return 1.0 - productSafe;
    }

    private static double normalize(final double value, final double baseline, final double ceiling) {
        if (value <= baseline) {
            return 0.0;
        }
        if (value >= ceiling) {
            return 1.0;
        }
        return (value - baseline) / (ceiling - baseline);
    }

    private static double toDouble(final Decimal64 value) {
        return value != null ? value.doubleValue() : 0.0;
    }

    private static Decimal64 dec1(final double value) {
        return Decimal64.valueOf(String.format("%.1f", value));
    }

    private static Decimal64 dec3(final double value) {
        return Decimal64.valueOf(String.format("%.3f", value));
    }

    private static String fmt(final double value) {
        return String.format("%.2f", value);
    }

    @Override
    @Deactivate
    public void close() {
        reg.close();
    }
}
