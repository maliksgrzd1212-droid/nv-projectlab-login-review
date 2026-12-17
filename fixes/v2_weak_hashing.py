"""V2 -- Passphrase-lərin duzsuz SHA-1 hash ilə saxlanması."""

INSECURE_SNIPPET = '''
def _legacy_digest(text):
    return hashlib.sha1(text.encode()).hexdigest()

con.executemany(
    "INSERT INTO interns(handle,secret_hash,role) VALUES(?,?,?)",
    [(h, _legacy_digest(p), r) for h, p, r in ROSTER])

# login zamani:
if _legacy_digest(passphrase) != row[1]:
    return render(401, notice="Passphrase sehvdir")
'''

HARDENED_SNIPPET = '''
from werkzeug.security import generate_password_hash, check_password_hash

con.executemany(
    "INSERT INTO interns(handle,secret_hash,role) VALUES(?,?,?)",
    [(h, generate_password_hash(p), r) for h, p, r in ROSTER])

# login zamani:
succeeded = row is not None and check_password_hash(row[1], passphrase)
'''

NOTES = """
1) Sade dilde nedir?
Shifre birbasha deyil, "hash"e (chevrilmish formaya) saxlanilir -- bu
duzgundur. Amma istifade olunan usul (SHA-1) kohne ve zeifdir, "duz"
(her shifreye elave olunan tesadufi element) de istifade olunmur.

2) Niye tehlukelidir?
Baza hansisa yolla ele keçse (mes. V1 vasitesile), bu zeif hash-leri
chox tez geri achmaq olar. Eyni shifreni istifade eden iki neferin
hash-i EYNI olur -- bu da shifreni tapmagi asanlashdirir.

3) Nece duzeldildi (FIX-2)?
SHA-1 eveziyne scrypt adli, qesden yavash ve her defe fergli netice
veren (duzlu) bir usul istifade olundu (`werkzeug.security`
kitabxanasi ile). Bu, her shifreni ayri-ayri, tapilmasi chox chetin
formaya salir.

4) Subut ve yoxlama:
Zeif versiyada eyni shifreli iki istifadechinin hash-i tamamile
eynidir. Duzeldilmish versiyada hash "scrypt:..." ile bashlayir ve iki
istifadechi uchun tamamile ferglidir (hetta shifreleri eyni olsa belə).
Avtomatik test: tests/test_insecure_flow.py::probe_v2_weak_hashing
"""
