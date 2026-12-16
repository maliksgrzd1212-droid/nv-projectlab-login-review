"""V3 -- Cehd meheduyyetinin (rate limiting / brute-force qorumasi) olmamasi.

Bu fayl eyni zamanda README-deki "Dushunme hissesi" sualinin (dequiqede
1000 sehv cehdi) ishlek numunesidir. Tam sinif: app/intern_portal_hardened.py
-> AttemptThrottle.
"""

INSECURE_SNIPPET = '''
@app.post("/portal/login")
def login_submit():
    ...
    # Hech bir cehd sayghaci, gecikme ve ya meheduyyet yoxdur.
    if _legacy_digest(passphrase) != row[1]:
        return render(401, notice="Passphrase sehvdir")
'''

HARDENED_SNIPPET = '''
class AttemptThrottle:
    GRACE_FAILURES = 2          # ilk 2 sehv -> gecikme yoxdur
    DELAY_CAP = 45

    def evaluate(self, handle, ip):
        ...
        if now < blocked_until:
            return ThrottleVerdict(False, wait_seconds, "pair_backoff")
        if ip_recent >= self.IP_FAILURE_CEIL:
            return ThrottleVerdict(False, 60, "ip_ceiling")
        if handle_recent >= self.HANDLE_FAILURE_CEIL:
            return ThrottleVerdict(False, 120, "handle_ceiling")
        return ThrottleVerdict(True)

    def record(self, handle, ip, succeeded):
        if succeeded:
            self._pair_state.pop((handle, ip), None)   # yalniz ugur sifirlayir
            return
        fails += 1
        if fails > self.GRACE_FAILURES:
            delay = min(2 ** (fails - self.GRACE_FAILURES - 1), self.DELAY_CAP)
'''

NOTES = """
Ətraflı cavab README.md-nin "Düşünmə hissəsi" bölməsindədir. Burada
yalnız qısa, sadə izah.

1) Sade dilde nedir?
Login formasina istedigin qeder, istedigin suretle shifre yoxlamasi
gondere bilirsen -- tetbiq heç vaxt "dayan, chox cehd etdin" demir.

2) Niye tehlukelidir?
Hucumchu bir proqramla saniyede onlarla (hetta yuzlerle) shifre yoxlaya
biler ve ged-gec duzgun shifreni tapa biler.

3) Nece duzeldildi (FIX-3)?
`AttemptThrottle` sinifi elave olundu: ilk 2 sehv cehdde (GRACE_FAILURES)
hech bir gecikme yoxdur (adi istifadechi narahat olmur), amma 3-cu
sehvden sonra gecikme get-gede artir (45 saniyeye qeder). Elave olaraq,
eyni IP-den ve ya eyni hesaba heddden artiq cehd olunsa, muveqqeti
olaraq bloklanir. Diqqet: sabit "N cehdden sonra tam kilidle" usulu
ISTIFADE OLUNMUR, chunki bu usul hucumchuya qurbanin hesabini (onun
shifresini bilmeden) kilidleme imkani verir (DoS) ve 2-3 defe sehv
yazan normal istifadechini de cezalandirir.

4) Subut ve yoxlama:
Zeif versiyada 25 ardicil sehv cehdin hamisi eyni suretle 401 qaytarir.
Duzeldilmish versiyada bir nece cehdden sonra 429 ("chox cehd") qaytarilir,
AMMA 2 sehv yazan heqiqi istifadechi hele de normal daxil olur.
Avtomatik test: tests/test_hardened_flow.py -- "V3" ve "V3b" bolmeleri.
"""
