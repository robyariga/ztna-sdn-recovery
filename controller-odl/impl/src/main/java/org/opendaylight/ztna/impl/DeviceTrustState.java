/*
 * Copyright (c) 2026 ZTNA Project and others.  All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 */

package org.opendaylight.ztna.impl;

/**
 * State per-device yang bertahan ANTAR panggilan RPC calculate-trust-score.
 *
 * <p>Inilah yang membuat sistem ini memenuhi kategori <i>contextual Trust Algorithm</i>
 * menurut NIST SP 800-207 Sec 3.3.1 -- NIST mensyaratkan PE menyimpan "state information"
 * lintas siklus. Tanpa kelas ini, sistem turun kelas ke <i>singular TA</i> yang NIST
 * sendiri sebut lebih rentan.
 *
 * <p>Tiga state disimpan, masing-masing beda peran:
 * <ul>
 *   <li>{@code smoothedTrustPositive} -- [B] EWMA, meredam fluktuasi wajar pada operasi
 *       SEHARI-HARI (di luar insiden). Ini yang tidak bisa digantikan dua state lain.</li>
 *   <li>{@code quarantineCyclesLeft} -- [F] fast-drop, aktif hanya ~3 siklus di SEKITAR
 *       insiden.</li>
 *   <li>{@code quarantineCount} -- sumber [A] T. Kumulatif SEUMUR HIDUP device, tidak
 *       pernah direset. Ini yang membuat T bukan duplikasi [F]: [F] diam setelah siklus
 *       paksa-deny habis, sedangkan T tetap menekan Trust_pos selamanya.</li>
 * </ul>
 *
 * <p>Semua modifikasi HARUS di dalam blok {@code synchronized (state)} supaya
 * baca-ubah-tulis atomik.
 *
 * <p>KETERBATASAN: state ini in-memory, hilang saat Karaf restart. Untuk data
 * eksperimen yang bertahan, perlu dipindah ke SQLite atau datastore operasional MD-SAL.
 */
final class DeviceTrustState {

    /** [B] Trust_pos setelah EWMA. Bermakna hanya kalau {@link #warmedUp} true. */
    double smoothedTrustPositive;

    /**
     * [B] Penanda warm-start. Siklus pertama sebuah device, EWMA TIDAK dicampur dengan
     * nilai awal tebakan -- langsung diisi Trust_pos apa adanya. Ini menghapus konstanta
     * INITIAL_TRUST=0.50 versi lama yang tidak punya rujukan dan menyebabkan device
     * bersih butuh ~10 siklus hanya untuk merangkak melewati threshold.
     */
    boolean warmedUp;

    /** [F] Sisa siklus paksa-deny. &gt;0 berarti sedang dikarantina. */
    int quarantineCyclesLeft;

    /** Sumber [A] T. Hanya bertambah saat episode karantina SELESAI, bukan saat dimulai. */
    int quarantineCount;

    /**
     * [F] Jam sistem (epoch ms) saat siklus karantina TERAKHIR kali berkurang.
     *
     * <p>KALIBRASI (temuan pengujian 2026-08-19): tanpa ini, "3 siklus paksa-deny" cuma
     * berarti "3 kali panggilan RPC", BUKAN durasi waktu nyata -- klien yang memanggil
     * calculate-trust-score/login secepat jaringan mengizinkan bisa menghabiskan ketiga
     * siklus dalam hitungan milidetik (diuji: 0.34 detik), jauh dari maksud desain
     * "karantina bertahan" (kutipan Mendoza &amp; Kleinschmidt di Bagian 8). Field ini
     * dipakai ZtnaTrustProvider untuk menolak MENGURANGI hitungan siklus kalau belum
     * cukup waktu nyata berlalu sejak pengurangan terakhir -- device tetap DITOLAK
     * selama itu (veto tidak melemah), hanya hitung-mundurnya yang tidak bisa dipercepat
     * dengan memanggil API lebih sering.
     */
    long lastQuarantineDecrementMillis;

    DeviceTrustState() {
        this.smoothedTrustPositive = 0.0;
        this.warmedUp = false;
        this.quarantineCyclesLeft = 0;
        this.quarantineCount = 0;
        this.lastQuarantineDecrementMillis = 0L;
    }
}
