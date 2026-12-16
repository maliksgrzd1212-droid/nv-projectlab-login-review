"""V5 -- Reflected XSS (cehd edilen handle-in HTML-e echo olunmasi, CWE-79)."""

INSECURE_SNIPPET = '''
# Shablonda:
{% if attempted %}<p class="notice">Cehd: {{ attempted|safe }}</p>{% endif %}

# login_submit() daxilinde:
return render(401, notice=GENERIC_OR_SPECIFIC, attempted=handle)
'''

HARDENED_SNIPPET = '''
# Shablonda -- `|safe` filtri goturulub, Jinja-nin DEFOLT autoescape-i
# `<`, `>`, `&`, `"` simvollarini avtomatik HTML-entity-e chevirir:
{% if attempted %}<p class="notice">Cehd: {{ attempted }}</p>{% endif %}

# Elave olaraq _security_headers()-de serth Content-Security-Policy:
response.headers["Content-Security-Policy"] = "default-src 'none'; script-src 'none'"
'''

NOTES = """
1) Sade dilde nedir?
Girish sehv olanda tetbiq "sen bunu yazmishdin: ..." deyib yazdigin
metni geri gosterir. Problem odur ki, bu metn heç temizlenmeden
sehifeye qoyulur -- eger orada HTML/kod varsa, o da icra olunur.

2) Niye tehlukelidir?
Hucumchu bu saheye zererli kod (mes. JavaScript) yaza biler. Sonra bu
linki bashqa birine gondersse, hemin shexs linke klikleyende kod ONUN
brauzerinde ishe dushur -- bununla hucumchu qurbanin sehifesini
deyishe, melumatlarini oglaya biler.

3) Nece duzeldildi (FIX-5)?
Server artiq yazilan metni "tehlukesiz rejimde" gosterir -- yeni `<`,
`>` kimi xususi ishareleri adi metne chevirir (escape edir). Elave
qoruma kimi, brauzere "burada skript ishe salma" deyen bir qayda (CSP)
de elave olundu.

4) Subut ve yoxlama:
Zeif versiyada `<b>XSS PROOF</b>` yazsan, sehife bunu heqiqeten QALIN
metn kimi gosterir (kod icra olunub). Duzeldilmish versiyada eyni metn
indi sadece adi, duz metn kimi gorunur (`<b>` artiq ishlemir).
Deliller: evidence/shot_06_insecure_xss_proof.png,
evidence/shot_07_hardened_xss_escaped.png
"""
