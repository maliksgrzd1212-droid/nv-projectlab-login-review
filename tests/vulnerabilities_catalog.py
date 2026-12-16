"""Tapilan zeifliklerin (V1..V9) metadatasi ve CVSS v3.1 baza balinin
proqramla hesablanmasi (FIRST.org CVSS v3.1 spesifikasiyasinin rəsmi
düsturu)."""

CATALOG = [
    {"id": "V1", "title": "SQL Injection ile autentifikasiyanin yan kechilmesi",
     "location": "POST /portal/login -- 'handle'", "cwe": "CWE-89", "severity": "Critical",
     "cvss_score": 9.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
     "owasp": "A03:2021 Injection", "remedy_file": "fixes/v1_sql_injection.py",
     "fix_id": "FIX-1"},
    {"id": "V2", "title": "Passphrase-lerin duzsuz SHA-1 ile saxlanmasi",
     "location": "interns.secret_hash (POST /portal/login, 'passphrase')",
     "cwe": "CWE-916, CWE-759", "severity": "High", "cvss_score": 7.5,
     "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
     "owasp": "A02:2021 Cryptographic Failures", "remedy_file": "fixes/v2_weak_hashing.py",
     "fix_id": "FIX-2"},
    {"id": "V3", "title": "Cehd meheduyyetinin (rate limiting) olmamasi",
     "location": "POST /portal/login -- bütün endpoint", "cwe": "CWE-307", "severity": "High",
     "cvss_score": 8.2, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
     "owasp": "A07:2021 Identification & Authentication Failures",
     "remedy_file": "fixes/v3_rate_limiting.py", "fix_id": "FIX-3"},
    {"id": "V4", "title": "Hesab movcudlugunun ifshasi (user enumeration)",
     "location": "POST /portal/login -- bildirish metni", "cwe": "CWE-204", "severity": "Medium",
     "cvss_score": 5.3, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
     "owasp": "A07:2021 Identification & Authentication Failures",
     "remedy_file": "fixes/v4_user_enumeration.py", "fix_id": "FIX-4"},
    {"id": "V5", "title": "Reflected XSS (cehd edilen handle-in HTML-e echo olunmasi)",
     "location": "POST /portal/login -- bildirish paneli ('attempted' sahesi)",
     "cwe": "CWE-79", "severity": "Medium", "cvss_score": 6.1,
     "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
     "owasp": "A03:2021 Injection", "remedy_file": "fixes/v5_reflected_xss.py",
     "fix_id": "FIX-5"},
    {"id": "V6", "title": "Zeif sessiya idaresi (fixation / teximinedilen id / cookie bayraqlari)",
     "location": "POST /portal/login, POST /portal/logout -- 'portal_sid' cookie",
     "cwe": "CWE-384, CWE-340, CWE-1004, CWE-614", "severity": "Medium", "cvss_score": 6.8,
     "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
     "owasp": "A07:2021 Identification & Authentication Failures",
     "remedy_file": "fixes/v6_session_management.py", "fix_id": "FIX-6"},
    {"id": "V7", "title": "Achiq yonlendirme (open redirect) 'next' parametri ile",
     "location": "POST /portal/login -- 'next' sahesi", "cwe": "CWE-601", "severity": "Medium",
     "cvss_score": 6.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
     "owasp": "A01:2021 Broken Access Control", "remedy_file": "fixes/v7_open_redirect.py",
     "fix_id": "FIX-7"},
    {"id": "V8", "title": "Login CSRF (Origin/Sec-Fetch-Site yoxlamasinin olmamasi)",
     "location": "POST /portal/login -- 'Origin' basligi yoxlanilmir", "cwe": "CWE-352",
     "severity": "Low", "cvss_score": 3.1,
     "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
     "owasp": "A01:2021 Broken Access Control", "remedy_file": "fixes/v8_login_csrf.py",
     "fix_id": "FIX-8"},
    {"id": "V9", "title": "Tehlukesizlik header-lerinin chatishmazligi",
     "location": "Butun HTTP cavablari -- CSP/X-Frame-Options/X-Content-Type-Options",
     "cwe": "CWE-693, CWE-1021", "severity": "Low", "cvss_score": 3.7,
     "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
     "owasp": "A05:2021 Security Misconfiguration",
     "remedy_file": "fixes/v9_security_headers.py", "fix_id": "FIX-9"},
]


def _cvss31_base_score(vector):
    metrics = dict(part.split(":") for part in vector.split("/")[1:])
    scope_changed = metrics["S"] == "C"
    attack_vector = {"N": .85, "A": .62, "L": .55, "P": .2}[metrics["AV"]]
    attack_complexity = {"L": .77, "H": .44}[metrics["AC"]]
    privileges_required = {"N": .85, "L": .68 if scope_changed else .62,
                           "H": .5 if scope_changed else .27}[metrics["PR"]]
    user_interaction = {"N": .85, "R": .62}[metrics["UI"]]
    conf, integ, avail = ({"H": .56, "L": .22, "N": 0}[metrics[k]] for k in "CIA")
    impact_subscore = 1 - (1 - conf) * (1 - integ) * (1 - avail)
    if scope_changed:
        impact = 7.52 * (impact_subscore - .029) - 3.25 * (impact_subscore - .02) ** 15
    else:
        impact = 6.42 * impact_subscore
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * attack_vector * attack_complexity * privileges_required * user_interaction
    total = min((1.08 if scope_changed else 1) * (impact + exploitability), 10)
    scaled = round(total * 100000)
    return scaled / 100000 if scaled % 10000 == 0 else (scaled // 10000 + 1) / 10


def _severity_band(score):
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def self_check():
    """Cedveldeki her CVSS deyerinin düstur netijesi ile üst-üste düshdüyünü teyid edir."""
    for entry in CATALOG:
        computed = _cvss31_base_score(entry["cvss_vector"])
        assert computed == entry["cvss_score"], (entry["id"], "hesablanan=" + str(computed))
        assert _severity_band(computed) == entry["severity"], (entry["id"], "band mismatch")
    assert len({e["id"] for e in CATALOG}) == len(CATALOG), "ID tekrarlanir"
    assert len(CATALOG) == 9, "Katalog 9 tapinti ehtiva etmelidir"


if __name__ == "__main__":
    self_check()
    for item in CATALOG:
        print(item["id"], item["fix_id"], item["severity"], item["cvss_score"])
