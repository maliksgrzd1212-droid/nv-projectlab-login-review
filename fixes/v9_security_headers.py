"""V9 -- Tehlukesizlik header-lerinin chatishmazligi (CWE-693, CWE-1021)."""

INSECURE_SNIPPET = '''
# Insecure build-de HECH BIR `after_request` hook-u yoxdur --
# cavablarda X-Content-Type-Options, X-Frame-Options,
# Content-Security-Policy, Referrer-Policy, Cache-Control YOXDUR.
'''

HARDENED_SNIPPET = '''
@app.after_request
def _security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'none'; style-src 'self' 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    return response
'''

NOTES = """
1) Sade dilde nedir?
Brauzerler ucun bezi "qoruyucu qaydalar" (header-ler) var ki, onlar
brauzere "bu sehifeni bashqa saytin ichine qoyma", "bu faylin novunu
deyishdirme" kimi gosterishler verir. Zeif versiyamiz bu qaydalarin
HEÇ BIRINI gondermir.

2) Niye tehlukelidir?
Bu qaydalar olmadiqda, sehife bashqa bir saytin gorunmez cherchivesine
(iframe) salina biler (clickjacking), brauzer fayllari sehv nov kimi
oxuya biler, ve diger zeifliklerin (mes. XSS-in) tesiri daha asan
yayila biler. Tek bashina agir deyil, amma diger problemleri
guchlendiren bir "boshluqdur".

3) Nece duzeldildi (FIX-9)?
Server indi HER cavabina bir deste qoruyucu header elave edir: "bu
sehifeni cherchiveye salma" (X-Frame-Options), "faylin novunu
deyishdirme" (X-Content-Type-Options), "skriptlere icaze verme"
(Content-Security-Policy) ve s.

4) Subut ve yoxlama:
Zeif versiyada login sehifesinin cavabinda bu header-lerin HEÇ BIRI
yoxdur. Duzeldilmish versiyada butun bu header-ler her cavabda, dogru
deyerlerle movcuddur.
Avtomatik test: tests/test_hardened_flow.py::probe_v9_headers_present
"""
