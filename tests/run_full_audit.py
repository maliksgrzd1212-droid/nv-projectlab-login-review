#!/usr/bin/env python3
"""Tek bir emrle butun NVPL-CY-01 auditini ishe salir:

  1) app/intern_portal_insecure.py uzerinde V1..V9-u subut edir
  2) app/intern_portal_hardened.py uzerinde FIX-1..FIX-9-u tesdiqleyir
  3) evidence/*.txt transkriptlerini yazir
  4) evidence/vulnerabilities_report.json-u yeniler
  5) ASCII === SUMMARY === cedvelini ekrana chap edir

Butun sorgular yalniz 127.0.0.1-deki muveqqeti proseslere gedir (bax:
local_harness.spin_up, ALLOWED_HOSTS).
"""
import sys

sys.dont_write_bytecode = True
from local_harness import EvidenceLog, spin_up  # noqa: E402
from vulnerabilities_catalog import CATALOG, self_check  # noqa: E402

import test_hardened_flow as hardened_probes  # noqa: E402
import test_insecure_flow as insecure_probes  # noqa: E402


def run_insecure():
    log = EvidenceLog("insecure_build_transcript.txt",
                      "NVPL Login Audit -- INSECURE build yoxlamasi")
    with spin_up("intern_portal_insecure.py") as srv:
        insecure_probes.probe_v1_sql_injection(srv, log)
        insecure_probes.probe_v2_weak_hashing(srv, log)
        insecure_probes.probe_v3_no_throttle(srv, log)
        insecure_probes.probe_v4_enumeration(srv, log)
        insecure_probes.probe_v5_reflected_xss(srv, log)
        insecure_probes.probe_v6_session_weakness(srv, log)
        insecure_probes.probe_v7_open_redirect(srv, log)
        insecure_probes.probe_v8_login_csrf(srv, log)
        insecure_probes.probe_v9_missing_headers(srv, log)
    exit_code = log.finish()
    return exit_code, log.per_finding()


def run_hardened():
    log = EvidenceLog("hardened_build_transcript.txt",
                      "NVPL Login Audit -- HARDENED build yoxlamasi")
    with spin_up("intern_portal_hardened.py") as srv:
        hardened_probes.probe_v1_blocked(srv, log)
        hardened_probes.probe_v2_strong_hash(srv, log)
        hardened_probes.probe_v3_throttled(srv, log)
        hardened_probes.probe_v4_generic_notice(srv, log)
        hardened_probes.probe_v5_xss_blocked(srv, log)
        hardened_probes.probe_v6_fixed(srv, log)
        hardened_probes.probe_v7_blocked(srv, log)
        hardened_probes.probe_v8_csrf_blocked(srv, log)
        hardened_probes.probe_v9_headers_present(srv, log)
    exit_code = log.finish()
    return exit_code, log.per_finding()


def print_summary(insecure_status, hardened_status):
    rows = []
    for entry in CATALOG:
        vid = entry["id"]
        insecure_verdict = "EXPLOITABLE" if insecure_status.get(vid) else "NOT-CONFIRMED"
        hardened_verdict = "MITIGATED" if hardened_status.get(vid) else "STILL-VULNERABLE"
        rows.append((vid, entry["title"], entry["severity"], insecure_verdict, hardened_verdict))

    headers = ("ID", "Finding", "Risk", "Insecure App", "Hardened App")
    widths = [max(len(headers[i]), max(len(str(r[i])) for r in rows)) for i in range(5)]
    # "Finding" sutunu chox uzun ola biler -- 72 simvolla mehdudlashdiririk
    widths[1] = min(widths[1], 72)

    def clip(text, width):
        text = str(text)
        return text if len(text) <= width else text[: width - 1] + "…"

    def line(values):
        return "| " + " | ".join(clip(v, widths[i]).ljust(widths[i]) for i, v in enumerate(values)) + " |"

    separator = "+-" + "-+-".join("-" * w for w in widths) + "-+"

    out = ["", "=== SUMMARY ===", separator, line(headers), separator]
    for row in rows:
        out.append(line(row))
    out.append(separator)
    total_exploitable = sum(1 for r in rows if r[3] == "EXPLOITABLE")
    total_mitigated = sum(1 for r in rows if r[4] == "MITIGATED")
    out.append("")
    out.append("Insecure build: %d/%d tapinti EXPLOITABLE kimi tesdiqlendi." % (total_exploitable, len(rows)))
    out.append("Hardened build: %d/%d tapinti MITIGATED kimi tesdiqlendi." % (total_mitigated, len(rows)))
    text = "\n".join(out)
    print(text)
    return text, total_exploitable == len(rows) and total_mitigated == len(rows)


def main():
    self_check()
    insecure_exit, insecure_status = run_insecure()
    hardened_exit, hardened_status = run_hardened()
    summary_text, all_good = print_summary(insecure_status, hardened_status)

    import os
    from local_harness import EVIDENCE_DIR
    with open(os.path.join(EVIDENCE_DIR, "summary.txt"), "w", encoding="utf-8") as handle:
        handle.write(summary_text + "\n")

    if insecure_exit != 0:
        print("\n[XEBERDARLIQ] insecure build testlerinde gozlenilmeyen netice (bax yuxari).")
    if hardened_exit != 0:
        print("\n[XEBERDARLIQ] hardened build testlerinde gozlenilmeyen netice (bax yuxari).")

    return 0 if (insecure_exit == 0 and hardened_exit == 0 and all_good) else 1


if __name__ == "__main__":
    sys.exit(main())
