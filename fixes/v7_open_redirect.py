"""V7 -- Yoxlanılmayan next parametri ilə açıq yönləndirmə (Open Redirect)."""

INSECURE_SNIPPET = '''
# `next` parametri hech bir yoxlama olmadan Location-a qoyulur
target = request.form.get("next") or "/portal/dashboard"
response = redirect(target)
'''

HARDENED_SNIPPET = '''
from urllib.parse import urlsplit

def _safe_relative(target):
    if not target:
        return "/portal/dashboard"
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return "/portal/dashboard"
    return target

destination = _safe_relative(request.form.get("next"))
response = redirect(destination)
'''

NOTES = """
1) Sade dilde nedir?
Login linkinde gizli bir "bundan sonra hara get" sahesi var (`next`).
Tetbiq bu saheye yazilan unvana hech yoxlamadan yonlendirir -- hetta bu
unvan tamam bashqa bir sayt olsa bele.

2) Niye tehlukelidir?
Hucumchu qurbana "bizim oz saytimizin linki" kimi gorunen, amma gizlice
bashqa (saxta) saytin unvanini dashiyan bir link gondere biler. Qurban
oz heqiqi hesabi ile login olsa bele, girish ugurlu olandan sonra
avtomatik hemin saxta sayta aparilir -- bu, fishing ucun ela fursetdir.

3) Nece duzeldildi (FIX-7)?
Server artiq `next` sahesini yoxlayir: yalniz oz saytinin daxili
sehifelerine (mes. /portal/dashboard) yonlendirmeye icaze verir. Xarici
unvan varsa, bunu redd edib defolt sehifeye gonderir.

4) Subut ve yoxlama:
Zeif versiyada `next=https://yad-sayt.com` yazsan, login-den sonra
heqiqeten o xarici sayta aparilirsan. Duzeldilmish versiyada eyni cehd
redd edilir, hemishe oz daxili "dashboard" sehifesine yonlendirilirsen.
Avtomatik test: tests/test_hardened_flow.py -- "V7" ve "V7b" bolmeleri.
"""
