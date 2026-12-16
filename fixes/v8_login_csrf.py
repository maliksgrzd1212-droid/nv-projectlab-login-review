"""V8 -- Login CSRF (Origin / Sec-Fetch-Site yoxlamasinin olmamasi, CWE-352)."""

INSECURE_SNIPPET = '''
@app.before_request
def _guard_host():
    if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
        abort(400)
    # `Origin` basligi HECH VAXT yoxlanilmir -- POST /portal/login
    # istenilen xarici sehifeden cross-site formla chagirila biler.
'''

HARDENED_SNIPPET = '''
@app.before_request
def _guard_host():
    if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
        abort(400)
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and origin != request.host_url.rstrip("/"):
        abort(403)
'''

NOTES = """
1) Sade dilde nedir?
Login sorgusu hardan geldiyini (hansi saytdan) yoxlamir. Yeni bashqa
bir veb-saytdaki gizli bir forma da bizim login sehifemize sorgu
gondere biler, elebil o sorgu bizim oz saytimizdan gelib.

2) Niye tehlukelidir?
Hucumchu bele bir hiyle ile qurbani OZ (hucumchunun) hesabina
"mecburi login" etdire biler -- qurban bunun ferqine varmadan sonra
shexsi melumat daxil ede biler, bu da yanlishlikla hucumchunun hesabina
yazilir. (Bu daha az tehlukeli bir zeiflikdir, ona gore "Low"dur.)

3) Nece duzeldildi (FIX-8)?
Server indi her login sorgusunda "Origin" basligina baxir -- yeni sorgu
heqiqeten bizim oz saytimizdan gelib, ya yox. Bashqa saytdan gelen
sorgular redd edilir (403).

4) Subut ve yoxlama:
Zeif versiyada "men bashqa saytdanam" deyen bir sorgu normal qebul
olunur. Duzeldilmish versiyada eyni sorgu artiq redd edilir (403 xeta).
Avtomatik test: tests/test_hardened_flow.py::probe_v8_csrf_blocked
"""
