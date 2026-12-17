"""V1 -- SQL Injection ilə autentifikasiyanın yan keçilməsi (POST /portal/login, 'handle')

Tam fayllar: app/intern_portal_insecure.py (zeif) ve
app/intern_portal_hardened.py (duzeldilmish)."""

INSECURE_SNIPPET = '''
sql = "SELECT handle, secret_hash, role FROM interns WHERE handle = '%s'" % handle
row = con.execute(sql).fetchone()
'''

HARDENED_SNIPPET = '''
row = con.execute(
    "SELECT handle, secret_hash, role FROM interns WHERE handle = ?",
    (handle,)
).fetchone()
'''

NOTES = """
1) Sade dilde nedir?
Login formasindaki "istifadechi adi" sahesi heç yoxlanmadan birbasha
verilenler bazasi sorgusunun ichine yapishdirilir. Hucumchu bu sahaye
adi ad eveziyne SQL kodu yaza bilir ve server onu emr kimi icra edir.

2) Niye tehlukelidir?
Hucumchu heç bir shifre bilmeden, sadece bu saheye xususi bir metn
yazaraq istenilen hesaba (mes. admin-e) daxil ola biler. Bu, en agir
zeiflikdir -- bütün sistemin qapisini achiq qoyur.

3) Nece duzeldildi (FIX-1)?
"Yapishdirma" usulu eveziyne parametrleshdirilmish sorgu (`?` yer
tutucusu) istifade olundu. Bu usulda daxil edilen metn HECH VAXT emr
kimi oxunmur, yalniz sade bir "deyer" kimi baxilir.

4) Subut ve yoxlama:
Zeif versiyada xususi bir UNION SELECT metni yazanda server heç bir
shifre yoxlamadan "coordinator" hesabina daxil edir (302 cavabi +
panel achilir). Duzeldilmish versiyada eyni metn sadece "yanlish
shifre" kimi qebul edilir (401 cavabi).
Avtomatik test: tests/test_insecure_flow.py::probe_v1_sql_injection
Delil: evidence/shot_02_insecure_sqli_bypass_dashboard.png
"""
