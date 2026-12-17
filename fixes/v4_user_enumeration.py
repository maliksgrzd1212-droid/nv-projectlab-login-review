"""V4 -- İstifadəçi hesablarının aşkarlanması (User Enumeration)."""

INSECURE_SNIPPET = '''
if row is None:
    return render(401, notice="Bele bir intern hesabi tapilmadi")
if _legacy_digest(passphrase) != row[1]:
    return render(401, notice="Passphrase sehvdir")
'''

HARDENED_SNIPPET = '''
GENERIC_NOTICE = "Hesab kodu ve ya passphrase yanlishdir"
dummy_hash = generate_password_hash(secrets.token_urlsafe(24))  # mevcud olmayan uchun

succeeded = row is not None and check_password_hash(row[1], passphrase)
if not (row is not None):
    check_password_hash(dummy_hash, passphrase)   # cavab vaxtini sabitlemek ucun

if not succeeded:
    return render(401, notice=GENERIC_NOTICE)
'''

NOTES = """
1) Sade dilde nedir?
Login sehv olanda tetbiq IKI fergli mesaj verir: "bele hesab yoxdur"
ve "shifre sehvdir".

2) Niye tehlukelidir?
Bu ferq hucumchuya komek edir: boyuk bir ad siyahisi sinayaraq, hansi
hesablarin heqiqeten movcud oldugunu oyrene biler. Sonra yalniz o real
hesablara hucum ede biler.

3) Nece duzeldildi (FIX-4)?
Iki fergli mesaj eveziyne, HER IKI halda eyni, umumi mesaj gosterilir.
Hetta hesab movcud olmasa bele, server eyni hesablama vaxtini serf edir
ki, cavab suretinden de hech ne bilinmesin.

4) Subut ve yoxlama:
Zeif versiyada mevcud olmayan ad uchun "bele hesab yoxdur", mevcud ad
uchun ise "shifre sehvdir" -- fergli mesajlar gelir. Duzeldilmish
versiyada her iki halda eyni mesaj gelir.
Avtomatik test: tests/test_hardened_flow.py::probe_v4_generic_notice
"""
