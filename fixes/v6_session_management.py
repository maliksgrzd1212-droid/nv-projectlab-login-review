"""V6 -- Zeif sessiya idaresi (fixation, teximinedilen id, cookie bayraqlari)."""

INSECURE_SNIPPET = '''
sequence_box = {"next": 7000}   # ardicil, teximinedilen

sid = request.cookies.get("portal_sid")
if not sid:
    sequence_box["next"] += 1
    sid = "intern-sess-%d" % sequence_box["next"]
live_sessions[sid] = (row[0], row[2])
response.set_cookie("portal_sid", sid)   # HttpOnly/Secure/SameSite yoxdur
'''

HARDENED_SNIPPET = '''
old = request.cookies.get("portal_sid")
if old:
    sessions.pop(token_id(old), None)       # kohne sessiya legv edilir
token = secrets.token_urlsafe(32)           # 256 bit tesaduf token
sessions[token_id(token)] = {"handle": row[0], "role": row[2],
                              "created": now, "seen": now}
response.set_cookie("portal_sid", token, max_age=ABSOLUTE_TIMEOUT,
                     secure=True, httponly=True, samesite="Strict")
'''

NOTES = """
1) Sade dilde nedir?
Login-dan sonra server sene bir "bilet" (sessiya cookie-si) verir ki,
her sehifede yeniden shifre yazmayasan. Üch problem var: server
brauzerden gelen bileti oldugu kimi qebul edir, biletler sade ardicil
reqemlerdir, ve bilet uzerinde hech bir qoruma bayragi yoxdur.

2) Niye tehlukelidir?
Hucumchu qurbana ozunun sechdiyi bir "bilet" gondere biler (link ile).
Qurban login olanda, o bilet aktiv olur -- hucumchu da eyni bileti
istifade edib qurbanin hesabina daxil ola biler.

3) Nece duzeldildi (FIX-6)?
Her ugurlu login-den sonra server hemishe YENI, tam tesadufi bir bilet
yaradir; kohne bilet legv edilir. Bilet de indi uc qoruma bayragi ile
gonderilir: HttpOnly (JavaScript oxuya bilmez), Secure (yalniz
shifreli baglantida), SameSite (bashqa saytdan gonderile bilmez).

4) Subut ve yoxlama:
Zeif versiyada hucumchunun "ekdiyi" bilet login-den sonra da deyishmir
-- o bilet ile hesaba daxil olmaq mumkundur. Duzeldilmish versiyada
login-den sonra hemishe tamam yeni bilet yaranir, kohne artiq ishlemir.
Avtomatik test: tests/test_hardened_flow.py::probe_v6_fixed
"""
