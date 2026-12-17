#!/usr/bin/env python3
"""app/intern_portal_hardened.py uzerinde V1..V9 duzelishlerinin (FIX-1..FIX-9)
tesdiqlenmesi.

Ssenariler test_insecure_flow.py-dekilerle eynidir, lakin bu defe KECHDI o
demekdir ki, zeiflik artiq ishlemir. Yalniz lokal 127.0.0.1 müveqqeti
prosesine qarshi ishleyir.
"""
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.dont_write_bytecode = True
from local_harness import EvidenceLog, spin_up  # noqa: E402


def probe_v1_blocked(srv, log):
    log.heading("V1 / FIX-1  SQL Injection ilə autentifikasiyanın yan keçilməsi -- düzəldilib")
    payload = "nobody' UNION SELECT 'coordinator','x','coordinator' -- "
    reply = srv.attempt_login(payload, "x")
    log.write(reply.as_transcript())
    log.assert_case("V1", "UNION payload-i adi sehv passphrase kimi redd edilir (500 yox, 401)",
                    reply.status == 401)


def probe_v2_strong_hash(srv, log):
    log.heading("V2 / FIX-2  Passphrase-lərin duzsuz SHA-1 hash ilə saxlanması -- düzəldilib")
    import sqlite3
    con = sqlite3.connect(srv.db_path)
    rows = dict(con.execute("SELECT handle, secret_hash FROM interns").fetchall())
    con.close()
    sample = rows["coordinator"]
    log.write("coordinator -> " + sample)
    log.assert_case("V2", "Hash 'scrypt:' prefiksi ile bashlayir ve her defe fergli duzdur",
                    sample.startswith("scrypt:") and rows["mentor.aliyev"] != rows["mentor.quliyev"])


def probe_v3_throttled(srv, log):
    log.heading("V3 / FIX-3  Brute-force / rate-limit qorunmasının olmaması -- düzəldilib")
    start = time.perf_counter()
    statuses = [srv.attempt_login("coordinator", "wrong-%d" % i).status for i in range(10)]
    elapsed = time.perf_counter() - start
    processed = sum(1 for code in statuses if code == 401)
    throttled = sum(1 for code in statuses if code == 429)
    log.write("10 ardicil sehv cehdin statuslari: " + str(statuses))
    log.write("Olchu: 10 cehd %.3f saniyede getdi (~%.1f cehd/san); %d emal olundu (401), %d throttle edildi (429)"
              % (elapsed, 10 / elapsed if elapsed else 0, processed, throttled))
    log.assert_case("V3", "Bir nece sehv cehdden sonra 429 (artan gecikme) qaytarilir", throttled > 0)
    log.assert_case("V3", "Yalniz ilk bir nece cehd shifre yoxlamasina chatir (qalani 429 ile kesilir)",
                    processed <= 3)

    log.heading("V3b  2 sehv passphrase heqiqi intern-i bloklamir")
    time.sleep(0.2)
    first = srv.attempt_login("intern.07", "wrong-try-1").status
    second = srv.attempt_login("intern.07", "wrong-try-2").status
    success = srv.attempt_login("intern.07", "Welcome2024")
    log.write("1-ci sehv: %d, 2-ci sehv: %d, duzgun passphrase netice: %d" % (first, second, success.status))
    log.assert_case("V3", "2 sehv cehdden sonra heqiqi intern hele de normal daxil olur",
                    first == 401 and second == 401 and success.status == 302)

    log.heading("V3c  Paralel (eyni anda gelen) sorgulara qarshi qoruma (race-condition baglanib)")
    time.sleep(0.2)
    with ThreadPoolExecutor(max_workers=8) as pool:
        parallel_statuses = list(pool.map(
            lambda i: srv.attempt_login("mentor.quliyev", "parallel-wrong-%d" % i).status, range(8)))
    processed_parallel = sum(1 for code in parallel_statuses if code == 401)
    log.write("8 PARALEL (eyni anda gonderilen) sehv cehdin statuslari: " + str(parallel_statuses))
    log.write("Nece cehd heqiqeten shifre yoxlamasina chatdi (401): %d / 8" % processed_parallel)
    log.assert_case("V3", "8 paralel sorgudan YALNIZ ilk bir neche (GRACE_FAILURES+1) shifre yoxlamasina chatir "
                    "-- qalani '429 concurrent_request' ile kesilir (oracle/race qorumasi)",
                    processed_parallel <= 3)


def probe_v4_generic_notice(srv, log):
    log.heading("V4 / FIX-4  İstifadəçi hesablarının aşkarlanması (User Enumeration) -- düzəldilib")
    # "coordinator" evvelki V3 testinde artiq throttle edildiyi ucun burada
    # tezelikce sehv edilmemish "intern.07" hesabi isledilir (V3b-de ugurlu
    # girishden sonra onun sayghaci sifirlanib).
    unknown = srv.attempt_login("no-such-handle", "whatever-wrong")
    known = srv.attempt_login("intern.07", "whatever-wrong")
    log.write("Movcud olmayan -> " + repr(unknown.notice_text()))
    log.write("Movcud, sehv passphrase -> " + repr(known.notice_text()))
    log.assert_case("V4", "Her iki halda eyni umumi bildirish metni qaytarilir",
                    unknown.notice_text() == known.notice_text() != "" and unknown.status == known.status)

    log.heading("V4b  Cavab vaxti da hesabin movcudlugunu sizdirmir (olchulmush)")
    # "mentor.aliyev" henuz bu testde toxunulmayib -- 2 defe sehv (GRACE_FAILURES)
    # throttle-i ishe salmir, ona gore olchu temiz qalir.
    unknown_times, known_times = [], []
    for i in range(4):
        t0 = time.perf_counter()
        srv.attempt_login("no-such-handle-%d" % i, "whatever-wrong")
        unknown_times.append(time.perf_counter() - t0)
    for pw in ("probe-a", "probe-b"):
        t0 = time.perf_counter()
        srv.attempt_login("mentor.aliyev", pw)
        known_times.append(time.perf_counter() - t0)
    avg_unknown = statistics.mean(unknown_times)
    avg_known = statistics.mean(known_times)
    ratio = max(avg_unknown, avg_known) / min(avg_unknown, avg_known) if min(avg_unknown, avg_known) else 999
    log.write("Orta cavab vaxti -- mevcud olmayan hesab: %.1f ms, mevcud hesab: %.1f ms (nisbet: %.2fx)"
              % (avg_unknown * 1000, avg_known * 1000, ratio))
    log.assert_case("V4", "Iki halin orta cavab vaxti arasinda boyuk (>3x) ferq yoxdur (timing-based enumeration yoxdur)",
                    ratio < 3.0)


def probe_v5_xss_blocked(srv, log):
    log.heading("V5 / FIX-5  Reflected XSS: istifadəçi daxiletməsinin escape edilməməsi -- düzəldilib")
    payload = '<script>alert("nvpl-xss-poc")</script>'
    reply = srv.attempt_login(payload, "whatever-wrong")
    log.write(reply.as_transcript())
    log.assert_case("V5", "Cavab govdesinde payload ESCAPE OLUNMUSH (&lt;script&gt;) shekildedir",
                    "&lt;script&gt;" in reply.text and payload not in reply.text)
    log.assert_case("V5", "Elave mudafie qati: Content-Security-Policy script-src 'none' ehtiva edir",
                    "script-src 'none'" in (reply.header("Content-Security-Policy") or ""))


def probe_v6_fixed(srv, log):
    log.heading("V6 / FIX-6  Zəif sessiya idarəsi və cookie bayraqlarının olmaması -- düzəldilib")
    # Evvelki testlerde istifade olunmayan "mentor.aliyev" hesabi isledilir
    planted_sid = "offsite-planted-session-id"
    reply = srv.attempt_login("mentor.aliyev", "MentorKey77", cookies={"portal_sid": planted_sid})
    log.write(reply.as_transcript())
    fresh_sid = reply.cookie("portal_sid")
    log.assert_case("V6", "Login zamani yeni, >=32 simvollu tesaduf token verilir",
                    fresh_sid is not None and fresh_sid != planted_sid and len(fresh_sid) >= 32)
    stale_board = srv.request("GET", "/portal/dashboard", cookies={"portal_sid": planted_sid})
    log.assert_case("V6", "Hucumchunun oncden ashiladigi sid ile panel achilmir",
                    "<b>mentor.aliyev</b>" not in stale_board.text)
    set_cookie_value = reply.header("Set-Cookie") or ""
    log.assert_case("V6", "Cookie-de HttpOnly, Secure, SameSite bayraqlarinin hamisi var",
                    all(flag in set_cookie_value for flag in ("HttpOnly", "Secure", "SameSite")))


def probe_v7_blocked(srv, log):
    log.heading("V7 / FIX-7  Yoxlanılmayan next parametri ilə açıq yönləndirmə (Open Redirect) -- düzəldilib")
    offsite = "https://example-offsite.invalid/collect?from=intern-portal"
    reply = srv.attempt_login("intern.07", "Welcome2024", next_url=offsite)
    log.write(reply.as_transcript())
    log.assert_case("V7", "Xarici 'next' deyeri rədd edilir, defolt dashboard-a yonlenir",
                    reply.status == 302 and reply.header("Location") == "/portal/dashboard")

    log.heading("V7b  '//evil-host/..' kimi sxemsiz hiyle de rədd edilir")
    tricky = srv.attempt_login("intern.07", "Welcome2024", next_url="//example-offsite.invalid/evil")
    log.write(tricky.as_transcript())
    log.assert_case("V7", "Protokolsuz 'schemeless' hiyle de defolt yola yonlenir",
                    tricky.header("Location") == "/portal/dashboard")


def probe_v8_csrf_blocked(srv, log):
    log.heading("V8 / FIX-8  Login CSRF (Origin yoxlamasının olmaması) -- düzəldilib")
    reply = srv.attempt_login("coordinator", "Coord-2024!",
                              extra_headers={"Origin": "https://example-offsite.invalid"})
    log.write(reply.as_transcript())
    log.assert_case("V8", "Fergli Origin-den gelen cross-site POST 403 ile rədd edilir",
                    reply.status == 403)


def probe_v9_headers_present(srv, log):
    log.heading("V9 / FIX-9  Brauzer təhlükəsizlik header-lərinin olmaması -- düzəldilib")
    reply = srv.request("GET", "/portal/login")
    log.write(reply.as_transcript())
    checks = {
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Referrer-Policy": "same-origin",
    }
    all_ok = all(reply.header(name) == value for name, value in checks.items())
    csp_ok = "default-src 'none'" in (reply.header("Content-Security-Policy") or "")
    log.assert_case("V9", "X-Frame-Options/X-Content-Type-Options/Cache-Control/Referrer-Policy düzgündür",
                    all_ok)
    log.assert_case("V9", "Content-Security-Policy mövcuddur və 'default-src none' ehtiva edir", csp_ok)


def main():
    log = EvidenceLog("hardened_build_transcript.txt",
                      "NVPL Login Audit -- HARDENED build yoxlamasi")
    with spin_up("intern_portal_hardened.py") as srv:
        probe_v1_blocked(srv, log)
        probe_v2_strong_hash(srv, log)
        probe_v3_throttled(srv, log)
        probe_v4_generic_notice(srv, log)
        probe_v5_xss_blocked(srv, log)
        probe_v6_fixed(srv, log)
        probe_v7_blocked(srv, log)
        probe_v8_csrf_blocked(srv, log)
        probe_v9_headers_present(srv, log)
    return log.finish()


if __name__ == "__main__":
    sys.exit(main())
