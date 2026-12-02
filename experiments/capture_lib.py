"""
capture_lib.py -- mekanisme real-time log-tail-capture untuk redo Eksperimen 1-4.

Berjalan LOKAL di VM controller (bukan di VM Mininet spt skrip lama) --
RPC ditembak ke 127.0.0.1:8181 (loopback), karaf.log dibaca langsung dari
disk yang sama. Ini valid krn seluruh skenario serangan Eksperimen 1-4
disimulasikan lewat PARAMETER RPC (packet-rate/simulate-port-scan/
icmp-packet-rate), BUKAN lewat trafik paket sungguhan lewat topologi
Mininet -- device_id="h1" murni label string di controller, tidak
bergantung pada host Mininet nyata yang sedang hidup.

Prinsip inti: setiap RPC (login/refresh-session) memicu TEPAT SATU baris
[TRUST] di karaf.log (diverifikasi Langkah 0 -- lihat PROGRESS.md redo).
Skrip ini membaca baris log yang baru muncul PERSIS setelah tiap RPC,
menggabungkannya ke baris CSV yang sama -- termasuk saat RPC ditolak
(quarantine/below-threshold), yang TIDAK memiliki skor di body respons
RPC itu sendiri tapi TETAP tercatat lengkap di [TRUST].

Kalau di titik manapun jumlah baris [TRUST] atau baris keputusan
([LOGIN]/[CV]) yang cocok BUKAN tepat satu, RuntimeError dilempar --
BUKAN diam-diam pakai baris pertama/terakhir. Ini pengaman eksplisit
terhadap scheduler CV independen (ztna-auth:set-cv-scheduler) yang
SEHARUSNYA mati sepanjang eksperimen ini (lihat Langkah 0).
"""

import os
import json
import re
import subprocess
import time

ODL_HOST = os.environ.get("ZTNA_ODL_HOST", "127.0.0.1")
ODL_PORT = int(os.environ.get("ZTNA_ODL_PORT", "8181"))
ODL_USER = os.environ.get("ZTNA_ODL_USER")
ODL_PASS = os.environ.get("ZTNA_ODL_PASSWORD")
KARAF_LOG = os.environ.get("ZTNA_KARAF_LOG", "data/log/karaf.log")

DEVICE_ID = "h1"
USERNAME = os.environ.get("ZTNA_TEST_USER")
PASSWORD = os.environ.get("ZTNA_TEST_PASSWORD")

TRUST_RE = re.compile(
    r"\[TRUST\] device=(?P<device>\S+) B=(?P<B>[\d.]+) N=(?P<N>[\d.]+) D=(?P<D>[\d.]+) "
    r"T=(?P<T>[\d.]+) -> Trust_pos=(?P<Tpos>[\d.]+) smoothed=(?P<smoothed>[\d.]+) "
    r"R1=(?P<R1>[\d.]+) R3=(?P<R3>[\d.]+) R4=(?P<R4>[\d.]+) R5=(?P<R5>[\d.]+) R6=(?P<R6>[\d.]+) "
    r"Risk=(?P<Risk>[\d.]+) TS=(?P<TS>[\d.]+)"
)
QUAR_EXIT_RE = re.compile(
    r"\[QUARANTINE\] device=(?P<device>\S+) keluar karantina\. "
    r"N_quarantine sekarang=(?P<count>\d+)"
)
DECISION_OK_LOGIN_RE = re.compile(
    r"\[LOGIN\] SUKSES device=(?P<device>\S+) user=\S+ TS=[\d.]+ "
    r"decision=(?P<decision>\S+) session=(?P<session>\S+)"
)
DECISION_OK_CV_RE = re.compile(
    r"\[CV\] device=(?P<device>\S+) TS=[\d.]+ decision=(?P<decision>\S+) "
    r"session baru=(?P<session>\S+)"
)
DECISION_FAIL_LOGIN_RE = re.compile(
    r"\[LOGIN\] DITOLAK device=(?P<device>\S+) TS=[\d.]+ Risk=[\d.]+ "
    r"quarantine=(?P<quarantine>true|false)"
)
DECISION_FAIL_CV_RE = re.compile(
    r"\[CV\] SESI DIPUTUS device=(?P<device>\S+) TS=[\d.]+ Risk=[\d.]+ "
    r"quarantine=(?P<quarantine>true|false)"
)
ANY_DECISION_RE = re.compile(
    r"\[LOGIN\] SUKSES device=|\[CV\] device=.*decision=|"
    r"\[LOGIN\] DITOLAK device=|\[CV\] SESI DIPUTUS device="
)


class CaptureError(RuntimeError):
    pass


def curl_rpc(operation, payload, timeout=15):
    url = f"http://{ODL_HOST}:{ODL_PORT}/rests/operations/{operation}"
    cmd = [
        "curl", "-s", "--connect-timeout", "5", "--max-time", str(timeout),
        "-u", f"{ODL_USER}:{ODL_PASS}", "-X", "POST", url,
        "-H", "Content-Type: application/yang-data+json",
        "-d", json.dumps({"input": payload}),
    ]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
    text = out.stdout.strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"_raw": text}


def is_error(resp):
    return isinstance(resp, dict) and "errors" in resp


def error_message(resp):
    try:
        return resp["errors"]["error"][0]["error-message"]
    except (KeyError, IndexError, TypeError):
        return None


def reset_device(device_id=DEVICE_ID):
    r1 = curl_rpc("ztna-trust:reset-trust-state", {"device-id": device_id})
    r2 = curl_rpc("ztna-auth:reset-auth-state", {"device-id": device_id})
    if is_error(r1) or is_error(r2):
        raise CaptureError(f"reset gagal: trust={r1} auth={r2}")
    return r1, r2


def submit_posture(patched, firewall, encrypted, device_id=DEVICE_ID):
    resp = curl_rpc("ztna-posture:submit-posture", {
        "device-id": device_id,
        "os-patched": patched,
        "firewall-enabled": firewall,
        "disk-encrypted": encrypted,
    })
    if is_error(resp):
        raise CaptureError(f"submit-posture gagal: {resp}")
    return resp


def login(packet_rate="10.00", device_id=DEVICE_ID, username=USERNAME, password=PASSWORD):
    return curl_rpc("ztna-auth:login", {
        "username": username,
        "password": password,
        "device-id": device_id,
        "packet-rate": packet_rate,
    })


def refresh(session_id, packet_rate="10.00", port_scan=0, icmp_rate="0.00", device_id=DEVICE_ID):
    return curl_rpc("ztna-auth:refresh-session", {
        "device-id": device_id,
        "session-id": session_id,
        "packet-rate": packet_rate,
        "simulate-port-scan": port_scan,
        "icmp-packet-rate": icmp_rate,
    })


class LogTailer:
    """Tail karaf.log dari posisi SEKARANG (byte offset saat dibuat)."""

    def __init__(self, path=KARAF_LOG, device_id=DEVICE_ID):
        self.device_id = device_id
        self.f = open(path, "r")
        self.f.seek(0, 2)  # end of file -- hanya baris BARU yang dibaca
        self.quarantine_count = 0  # valid tepat setelah reset_device()

    def read_new_text(self, timeout=6.0, poll_interval=0.05):
        deadline = time.time() + timeout
        buf = ""
        while time.time() < deadline:
            line = self.f.readline()
            if line:
                buf += line
                if ANY_DECISION_RE.search(buf):
                    return buf
            else:
                time.sleep(poll_interval)
        return buf

    def capture_for_call(self):
        text = self.read_new_text()

        trust_matches = [m for m in TRUST_RE.finditer(text) if m.group("device") == self.device_id]
        if len(trust_matches) != 1:
            raise CaptureError(
                f"Diharapkan TEPAT SATU baris [TRUST] utk device={self.device_id}, "
                f"didapat {len(trust_matches)}. Raw teks baru:\n{text!r}"
            )
        trust = trust_matches[0].groupdict()

        for m in QUAR_EXIT_RE.finditer(text):
            if m.group("device") == self.device_id:
                self.quarantine_count = int(m.group("count"))

        ok_matches = (
            [m for m in DECISION_OK_LOGIN_RE.finditer(text) if m.group("device") == self.device_id]
            + [m for m in DECISION_OK_CV_RE.finditer(text) if m.group("device") == self.device_id]
        )
        fail_matches = (
            [m for m in DECISION_FAIL_LOGIN_RE.finditer(text) if m.group("device") == self.device_id]
            + [m for m in DECISION_FAIL_CV_RE.finditer(text) if m.group("device") == self.device_id]
        )
        total_decision = len(ok_matches) + len(fail_matches)
        if total_decision != 1:
            raise CaptureError(
                f"Diharapkan TEPAT SATU baris keputusan ([LOGIN]/[CV]) utk "
                f"device={self.device_id}, didapat {total_decision}. Raw teks baru:\n{text!r}"
            )

        if ok_matches:
            decision = ok_matches[0].group("decision")
            access_allowed = True
            quarantine_active = False
        else:
            q = fail_matches[0].group("quarantine") == "true"
            decision = "Quarantine" if q else "Deny"
            access_allowed = False
            quarantine_active = q

        return {
            "behavior_score": trust["B"],
            "network_score": trust["N"],
            "device_score": trust["D"],
            "threat_history": trust["T"],
            "trust_positive": trust["Tpos"],
            "trust_positive_smoothed": trust["smoothed"],
            "R1": trust["R1"],
            "R3": trust["R3"],
            "R4": trust["R4"],
            "R5": trust["R5"],
            "R6": trust["R6"],
            "risk_score": trust["Risk"],
            "trust_score": trust["TS"],
            "quarantine_count": self.quarantine_count,
            "quarantine_active": quarantine_active,
            "access_allowed": access_allowed,
            "decision": decision,
        }


def do_tick(tailer, session_holder, params, username=USERNAME, password=PASSWORD,
            device_id=DEVICE_ID):
    """
    Satu tick CV. session_holder adalah list 1-elemen [session_id] (mutable
    lewat referensi) supaya rotasi/relogin terlihat ke pemanggil.

    Kembalikan dict field lengkap (lihat LogTailer.capture_for_call) utk SATU
    baris CSV. TEPAT SATU panggilan RPC per tick: refresh() normal, ATAU
    login() sbg fallback kalau sesi sebelumnya sudah mati (dihapus server-
    side setelah deny tick sebelumnya) -- sama seperti try_relogin() di
    lib.sh lama.

    CATATAN (temuan dry-test Langkah 1, PENTING dibaca bareng README):
    RPC `login` TIDAK punya parameter simulate-port-scan/icmp-packet-rate
    sama sekali (beda dari `refresh-session`) -- kalau sesi mati dan baris
    tick ini diisi dari hasil login() fallback, R1/R4/risk_score baris itu
    akan tampak "bersih" (Risk=0) meski skenario bermaksud serangan MASIH
    berlangsung -- quarantine_active tetap True/akurat (krn quarantine gate
    berbasis counter independen dari risk panggilan ini), tapi risk score
    baris itu TIDAK mencerminkan input serangan. Ini SUDAH ada di metode
    lama jg (try_relogin() sama persis keterbatasannya), cuma dulu tidak
    kelihatan krn baris begini selalu kosong.

    PERNAH DICOBA & DIBATALKAN: menyusul login() sukses dgn refresh() ULANG
    ber-parameter serangan yg benar, SEGERA dlm tick yg sama. Ternyata itu
    menciptakan KESEMPATAN EVALUASI TAMBAHAN yg TIDAK ADA di kadence ~10
    detik asli -- dlm run nyata (port_scan dur45, c=0.6) itu memicu episode
    karantina KEDUA dlm jendela ATTACK yg SAMA (device yg dgn metode lama
    SELALU pulih 1 episode), menggeser titik potong H2 scr PALSU. Akar
    masalah: relogin+refresh langsung tanpa jeda = 2 evaluasi dlm hitungan
    milidetik yg TIDAK PERNAH terjadi di desain skenario asli (1 evaluasi/
    ~10 detik). Dibatalkan SETELAH terbukti dari cross-check karaf.log
    (lihat PROGRESS.md redo utk log lengkap) -- kembali ke desain SEDERHANA
    di bawah supaya kadence real-time PERSIS sama dgn metode lama, dgn
    trade-off risk score selama tick login-fallback TIDAK mencerminkan
    serangan (didokumentasikan, BUKAN dihilangkan diam-diam).
    """
    session_id = session_holder[0]
    resp = refresh(session_id, device_id=device_id, **params)

    if is_error(resp) and error_message(resp) == "session tidak dikenal":
        resp = login(packet_rate=params.get("packet_rate", "10.00"),
                      device_id=device_id, username=username, password=password)
        fields = tailer.capture_for_call()
        if fields["access_allowed"]:
            session_holder[0] = resp["ztna-auth:output"]["session-id"]
        return fields

    fields = tailer.capture_for_call()
    if fields["access_allowed"]:
        session_holder[0] = resp["ztna-auth:output"]["new-session-id"]
    else:
        # Sengaja invalid (string, BUKAN None/null -- ConcurrentHashMap.get(null) di
        # server melempar NullPointerException, bukan error aplikasi "session tidak
        # dikenal" yang bersih) -- tick berikutnya akan fallback ke login().
        session_holder[0] = "dead-session-placeholder"
    return fields
