# NV ProjectLab — Login Security Review (NVPL-CY-01)

**Ssenari:** Intern Access Portal · **Hazırlayan:** Malik Asgarzada · **Nəticə:** 9/9 zəiflik təsdiqləndi, 9/9 düzəliş yoxlandı

> **Təhlükəsizlik qaydası:** bütün testlər yalnız lokal mühitdə (`127.0.0.1` / `localhost`) aparılıb.
> Hər iki tətbiq `127.0.0.1` ünvanında dinləyir və başqa `Host` başlığı ilə gələn sorğunu rədd edir.
> Test kodu yalnız `127.0.0.1`, `localhost` və `::1` ünvanlarına icazə verir.
> `app/intern_portal_insecure.py` qəsdən zəif yazılıb: onu heç vaxt internetə açmayın.

---

## Mündəricat

1. [Layihə haqqında](#1-layihə-haqqında)
2. [Test mühiti və işə salma](#2-test-mühiti-və-işə-salma)
3. [Zəifliklər və risk səviyyələri](#3-zəifliklər-və-risk-səviyyələri)
4. [Həll yolları](#4-həll-yolları)
5. [Brute-force qorunması və istifadəçi rahatlığı](#5-brute-force-qorunması-və-istifadəçi-rahatlığı)
6. [Yoxlama nəticələri və məhdudiyyətlər](#6-yoxlama-nəticələri-və-məhdudiyyətlər)

---

## 1. Layihə haqqında

### Məqsəd

Tapşırıq bir login sisteminin təhlükəsizlik analizidir: zəiflikləri tapmaq, riski qiymətləndirmək və işlək həll göstərmək.
Bunun üçün eyni funksiyaya malik iki tətbiq yazılıb.

| Fayl | Təsvir |
|---|---|
| `app/intern_portal_insecure.py` | Zəif versiya: V1–V9 zəiflikləri qəsdən saxlanılıb |
| `app/intern_portal_hardened.py` | Düzəldilmiş versiya: FIX-1–FIX-9 tətbiq olunub |
| `tests/run_full_audit.py` | Hər iki tətbiqi işə salıb yoxlayan skript |
| `tests/test_insecure_flow.py`, `tests/test_hardened_flow.py` | Zəiflik sübutları və düzəliş yoxlamaları |
| `tests/local_harness.py` | Testlərin ortaq köməkçisi (yalnız lokal ünvanlar) |
| `fixes/` | Hər zəiflik üçün ayrıca qısa kod parçası və izah |
| `evidence/` | Test transkriptləri, `summary.txt` və JSON hesabat |
| `build_report_pdf.py` | Bu README-dən PDF hesabat yaradır |
| `MalikAsgarzada_NVPL_Cyber.pdf` | Hesabatın PDF versiyası |

### Login axını

```
Brauzer -- POST /portal/login (handle, passphrase, next) --> Flask --> SQLite (interns)
        <-- 302 + Set-Cookie: portal_sid ------------------+

GET  /portal/login      giriş forması
GET  /portal/dashboard  yalnız sessiyası olan istifadəçi üçün
POST /portal/logout     çıxış
```

### Test hesabları

Hesablar uydurmadır və yalnız bu lab üçündür:

| handle | passphrase | Rol |
|---|---|---|
| `coordinator` | `Coord-2024!` | coordinator |
| `mentor.aliyev` | `MentorKey77` | mentor |
| `mentor.quliyev` | `MentorKey77` | mentor (eyni passphrase V2-ni göstərmək üçündür) |
| `intern.07` | `Welcome2024` | intern |

---

## 2. Test mühiti və işə salma

### Texnologiyalar

| Komponent | Seçim | Səbəb |
|---|---|---|
| Dil | Python 3.11 | Tətbiq və testlər eyni dildədir |
| Web framework | Flask 3.1.3 | Kiçik və oxunaqlıdır |
| Verilənlər bazası | SQLite | Ayrıca server tələb etmir |
| Passphrase hash-i | scrypt (`werkzeug.security`) | Duzlu və qəsdən yavaşdır |
| Yoxlama | Python standart kitabxanası | `http.client` və `sqlite3` |
| Əl ilə yoxlama | brauzer, `curl` | Cookie və header-ləri görmək üçün |

Burp Suite və ya OWASP ZAP da istifadə oluna bilərdi. Burada yoxlamalar Python skriptinə yazılıb ki, nəticəni bir əmrlə təkrarlamaq mümkün olsun.

### Quraşdırma

```bash
git clone https://github.com/maliksgrzd1212-droid/nv-projectlab-login-review.git
cd nv-projectlab-login-review
python3.11 -m venv .venv
.venv/bin/pip install Flask==3.1.3 Werkzeug==3.1.9 reportlab==5.1.3
```

### Avtomatik yoxlama (tövsiyə olunan yol)

```bash
cd tests
../.venv/bin/python3 run_full_audit.py
```

Skript hər iki tətbiqi boş portda və müvəqqəti baza ilə özü işə salır, yoxlayır və dayandırır.
Bütün yoxlamalar keçəndə çıxış kodu `0` olur. Ayrı-ayrı işlətmək istəsəniz:

```bash
../.venv/bin/python3 test_insecure_flow.py     # 13/13 gözlənilir
../.venv/bin/python3 test_hardened_flow.py     # 18/18 gözlənilir
../.venv/bin/python3 build_evidence_json.py    # evidence/vulnerabilities_report.json
cd .. && .venv/bin/python3 build_report_pdf.py # PDF hesabat
```

### Əl ilə yoxlama

```bash
# Terminal 1: zəif versiya
.venv/bin/python3 app/intern_portal_insecure.py --port 6161
# Terminal 2: düzəldilmiş versiya
.venv/bin/python3 app/intern_portal_hardened.py --port 6162
```

Ünvanlar: `http://127.0.0.1:6161/portal/login` və `http://127.0.0.1:6162/portal/login`.
İstəyə bağlı Docker variantı (portlar yalnız `127.0.0.1`-ə açılır): `cd app && docker compose up --build`.

---

## 3. Zəifliklər və risk səviyyələri

Bal CVSS v3.1 baza düsturu ilə `tests/vulnerabilities_catalog.py` faylında proqramla hesablanır.
Metriklərin seçimi (vektor) müəllifin qiymətləndirməsidir.

| ID | Zəiflik | Risk | CVSS | OWASP Top 10 (2021) |
|---|---|---|---|---|
| V1 | SQL Injection ilə autentifikasiyanın yan keçilməsi | 🔴 Critical | 9.1 | A03 Injection |
| V2 | Passphrase-lərin duzsuz SHA-1 hash ilə saxlanması | 🟠 High | 7.5 | A02 Cryptographic Failures |
| V3 | Brute-force / rate-limit qorunmasının olmaması | 🟠 High | 8.2 | A07 Authentication Failures |
| V4 | İstifadəçi hesablarının aşkarlanması (User Enumeration) | 🟡 Medium | 5.3 | A07 Authentication Failures |
| V5 | Reflected XSS: istifadəçi daxiletməsinin escape edilməməsi | 🟡 Medium | 6.1 | A03 Injection |
| V6 | Zəif sessiya idarəsi və cookie bayraqlarının olmaması | 🟡 Medium | 6.8 | A07 Authentication Failures |
| V7 | Yoxlanılmayan next parametri ilə açıq yönləndirmə (Open Redirect) | 🟡 Medium | 6.1 | A01 Broken Access Control |
| V8 | Login CSRF (Origin yoxlamasının olmaması) | 🟢 Low | 3.1 | A01 Broken Access Control |
| V9 | Brauzer təhlükəsizlik header-lərinin olmaması | 🟢 Low | 3.7 | A05 Security Misconfiguration |

### V1: SQL Injection ilə autentifikasiyanın yan keçilməsi · 🔴 Critical

**Nədir?** `handle` dəyəri SQL sorğusunun mətninə birbaşa yapışdırılır, ona görə istifadəçi sorğunun məntiqini dəyişə bilir.

**Sübut:** `passphrase` sahəsinə `x`, `handle` sahəsinə aşağıdakı mətn yazılır. Uzun sətir `x` sözünün SHA-1 hash-idir.

```
nobody' UNION SELECT 'coordinator','11f6ad8ec52a2984abaafd7c3b516503785c2072','coordinator' -- 
```

Zəif versiya `302` qaytarır və `coordinator` panelini açır. Tək dırnaq `'` göndərildikdə isə `500` cavabında daxili SQLite xətası görünür.

**Təsir:** passphrase bilmədən istənilən rol ilə giriş və bazadan məlumat oxumaq mümkündür. **CWE-89.**

### V2: Passphrase-lərin duzsuz SHA-1 hash ilə saxlanması · 🟠 High

**Nədir?** Passphrase-lər sürətli və duzsuz SHA-1 ilə saxlanılır.

**Sübut:** iki mentorun passphrase-i eynidir və bazadakı hash-ləri də eyni çıxır:

```
mentor.aliyev    66c1558cfb7c539eb0dd37041beeca71e6b4472f
mentor.quliyev   66c1558cfb7c539eb0dd37041beeca71e6b4472f
```

**Təsir:** baza sızarsa, passphrase-lər offline çox sürətlə tapıla bilər. **CWE-916, CWE-759.**

### V3: Brute-force / rate-limit qorunmasının olmaması · 🟠 High

**Nədir?** `/portal/login` istənilən sayda cəhdi gecikmədən yoxlayır.

**Sübut:** 25 ardıcıl səhv cəhdin hamısı `401` alır, heç biri gecikdirilmir və ya bloklanmır.

**Təsir:** zəif passphrase-lər avtomatik sınaqla tapıla bilər. **CWE-307.**

### V4: İstifadəçi hesablarının aşkarlanması (User Enumeration) · 🟡 Medium

**Nədir?** Mövcud olmayan hesab və səhv passphrase üçün fərqli mesajlar qaytarılır.

**Sübut:**

```
no-such-handle  ->  Bele bir intern hesabi tapilmadi
coordinator     ->  Passphrase sehvdir
```

**Təsir:** hücumçu real hesabların siyahısını toplayıb yalnız onlara hücum edə bilər. **CWE-204.**

### V5: Reflected XSS: istifadəçi daxiletməsinin escape edilməməsi · 🟡 Medium

**Nədir?** Uğursuz girişdən sonra yazılan `handle` səhifəyə `|safe` filtri ilə, yəni escape edilmədən qaytarılır.

**Sübut:** `handle` sahəsinə `<script>alert("nvpl-xss-poc")</script>` yazılır. Cavab `401`-dir və teq səhifədə olduğu kimi qayıdır. Brauzer onu icra edir.

**Təsir:** hücumçu gizli forma ilə qurbanın brauzerində kod işlədə bilər. Cookie-də `HttpOnly` olmadığı üçün sessiya da oğurlana bilər. **CWE-79.**

### V6: Zəif sessiya idarəsi və cookie bayraqlarının olmaması · 🟡 Medium

**Nədir?** Sessiya ilə bağlı dörd problem var:

- brauzerin göndərdiyi `portal_sid` olduğu kimi qəbul edilir (session fixation);
- yeni ID-lər ardıcıldır: `intern-sess-7001`, `intern-sess-7002`;
- cookie-də `HttpOnly`, `Secure`, `SameSite` yoxdur;
- logout cookie-ni silir, amma server tərəfdəki sessiyanı silmir.

**Sübut:** əvvəlcədən yerləşdirilmiş ID girişdən sonra dəyişmir:

```
Cookie:     portal_sid=offsite-planted-session-id
Set-Cookie: portal_sid=offsite-planted-session-id; Path=/
```

**Təsir:** hücumçu qurbanın sessiyasını ələ keçirə bilər. **CWE-384, CWE-340, CWE-1004, CWE-614.**

### V7: Yoxlanılmayan next parametri ilə açıq yönləndirmə (Open Redirect) · 🟡 Medium

**Nədir?** Girişdən sonra istifadəçi `next` sahəsindəki istənilən ünvana yönləndirilir.

**Sübut:**

```
next=https://example-offsite.invalid/collect  ->  Location: https://example-offsite.invalid/collect
```

**Təsir:** istifadəçi real portalda giriş edib saxta sayta düşə bilər (phishing). **CWE-601.**

### V8: Login CSRF (Origin yoxlamasının olmaması) · 🟢 Low

**Nədir?** Login sorğusunun hansı saytdan gəldiyi yoxlanılmır.

**Sübut:** `Origin: https://example-offsite.invalid` başlığı ilə göndərilən giriş `302` alır.

**Təsir:** qurban xəbəri olmadan hücumçunun hesabına daxil edilə və ora məlumat yaza bilər. **CWE-352.**

### V9: Brauzer təhlükəsizlik header-lərinin olmaması · 🟢 Low

**Nədir?** Cavablarda `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` və `Cache-Control` yoxdur.

**Sübut:**

```bash
curl -si http://127.0.0.1:6161/portal/login | grep -iE "x-frame|content-security"
# heç nə çıxmır
```

**Təsir:** səhifə iframe-ə salına bilər (clickjacking) və XSS-ə qarşı ikinci müdafiə qatı olmur. **CWE-693, CWE-1021.**

---

## 4. Həll yolları

Bütün düzəlişlər `app/intern_portal_hardened.py` faylındadır. Aşağıdakı kodlar qısaldılmış formadadır.

### FIX-1: Parametrli SQL sorğusu

**❌ Zəif:**

```python
sql = "SELECT handle, secret_hash, role FROM interns WHERE handle = '%s'" % handle
row = con.execute(sql).fetchone()
```

**✅ Təhlükəsiz:**

```python
row = con.execute("SELECT handle, secret_hash, role FROM interns WHERE handle = ?",
                  (handle,)).fetchone()
```

`?` ilə ötürülən dəyər həmişə məlumat sayılır, SQL əmri kimi icra olunmur. V1-dəki mətn indi `401` alır.

### FIX-2: scrypt ilə hash

**❌ Zəif:**

```python
hashlib.sha1(passphrase.encode()).hexdigest()
```

**✅ Təhlükəsiz:**

```python
generate_password_hash(passphrase)          # scrypt, hər hesaba ayrıca duz
check_password_hash(row[1], passphrase)
```

Eyni passphrase-lər artıq fərqli hash verir, hər yoxlama isə qəsdən yavaşdır.

### FIX-3: Artan gecikmə

**❌ Zəif:**

```python
# hər cəhd dərhal yoxlanılır, sayğac yoxdur
if _legacy_digest(passphrase) != row[1]:
    return render(401, notice="Passphrase sehvdir")
```

**✅ Təhlükəsiz:**

```python
verdict = throttle.evaluate(handle, ip)     # passphrase yoxlanmazdan ƏVVƏL
if not verdict.allowed:
    return render(429, {"Retry-After": str(verdict.wait_seconds)}, ...)
# ... passphrase yoxlanılır
throttle.record(handle, ip, succeeded)
```

Ətraflı izah [5-ci bölmədədir](#5-brute-force-qorunması-və-istifadəçi-rahatlığı).

### FIX-4: Eyni mesaj və yaxın cavab vaxtı

**❌ Zəif:**

```python
if row is None:
    return render(401, notice="Bele bir intern hesabi tapilmadi")
return render(401, notice="Passphrase sehvdir")
```

**✅ Təhlükəsiz:**

```python
succeeded = row is not None and check_password_hash(row[1], passphrase)
if row is None:
    check_password_hash(dummy_hash, passphrase)   # vaxt fərqini gizlədir
if not succeeded:
    return render(401, notice=GENERIC_NOTICE)
```

Mesaj və status eynidir. Hesab olmasa da scrypt işlədiyi üçün cavab vaxtı da yaxındır.

### FIX-5: Avtomatik escape

**❌ Zəif:**

```jinja2
{{ attempted|safe }}
```

**✅ Təhlükəsiz:**

```jinja2
{{ attempted }}
```

Jinja `<`, `>` və dırnaq simvollarını mətnə çevirir. FIX-9-dakı `script-src 'none'` qaydası ikinci müdafiə qatıdır.

### FIX-6: Təhlükəsiz sessiya

**❌ Zəif:**

```python
sid = request.cookies.get("portal_sid") or next_sequential_id()
response.set_cookie("portal_sid", sid)
```

**✅ Təhlükəsiz:**

```python
token = secrets.token_urlsafe(32)           # hər girişdə yeni, 256 bit
sessions[sha256(token)] = {...}             # serverdə tokenin özü saxlanmır
response.set_cookie("portal_sid", token, secure=True, httponly=True, samesite="Strict")
```

Köhnə sessiya girişdə və logout-da server tərəfdə silinir. Sessiya 15 dəqiqə fəaliyyətsizlikdən və ya 8 saatdan sonra bitir.

### FIX-7: Yalnız daxili yönləndirmə

**❌ Zəif:**

```python
redirect(request.form.get("next") or "/portal/dashboard")
```

**✅ Təhlükəsiz:**

```python
parts = urlsplit(target)
if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
    return "/portal/dashboard"
return target
```

### FIX-8: Origin yoxlaması

**❌ Zəif:**

```python
# before_request yalnız Host başlığını yoxlayır, Origin nəzərə alınmır
```

**✅ Təhlükəsiz:**

```python
origin = request.headers.get("Origin")
if request.method == "POST" and origin and origin != request.host_url.rstrip("/"):
    abort(403)
```

Başqa saytdan gələn brauzer sorğusu `403` alır. Cookie-dəki `SameSite=Strict` əlavə qorumadır.

### FIX-9: Təhlükəsizlik header-ləri

**❌ Zəif:**

```python
# after_request yoxdur, qoruyucu header göndərilmir
```

**✅ Təhlükəsiz:**

```python
response.headers["Cache-Control"] = "no-store"
response.headers["X-Content-Type-Options"] = "nosniff"
response.headers["X-Frame-Options"] = "DENY"
response.headers["Referrer-Policy"] = "same-origin"
response.headers["Content-Security-Policy"] = (
    "default-src 'none'; script-src 'none'; style-src 'self' 'unsafe-inline'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
```

---

## 5. Brute-force qorunması və istifadəçi rahatlığı

> **Sual:** hücumçu bir hesaba dəqiqədə 1000 passphrase yoxlayırsa, bunun qarşısını necə alardınız?
> Passphrase-i 2 dəfə səhv yazan real istifadəçini necə qoruyardınız?

### Qısa cavab

Bir qayda əvəzinə bir neçə qat istifadə olunur. Əsas limit `handle + IP` cütünə qoyulur və gecikmə hər səhvdən sonra artır.
İlk 2 səhvdə istifadəçi heç bir maneə görmür.

### Qatlar

| Qat | Qayda (kodda) | Nəyin qarşısını alır |
|---|---|---|
| Artan gecikmə (`handle + IP`) | 3-cü səhvdən sonra 1, 2, 4, 8 ... saniyə, ən çoxu 45 | Bir mənbədən sürətli sınaq |
| IP limiti | 5 dəqiqədə 80 səhv | Bir IP-dən çox hesaba hücum (password spraying) |
| Hesab limiti | 1 saatda 60 səhv | Çox IP-dən bir hesaba hücum |
| Paralel sorğu qoruması | Yoxlanışda olan cəhdlər də sayılır | Eyni anda göndərilən sorğularla limiti keçmək |
| scrypt | Hər cəhd hesablama tələb edir | Sınağın ucuz olması |
| Ümumi mesaj | Hər uğursuz cəhddə eyni cavab | Hədəf hesabı seçmək |

### Necə işləyir

- **Limit passphrase-dən əvvəl yoxlanılır.** Bloklanmış sorğuda passphrase ümumiyyətlə müqayisə olunmur, ona görə `429` cavabı onun düzgün olub-olmadığını bildirmir.
- **Gecikmə düsturu:** `n`-ci səhvdən sonra (`n` 3 və ya daha böyük) gözləmə `min(2^(n-3), 45)` saniyədir.
- **Uğurlu giriş** həmin `handle + IP` cütünün sayğacını sıfırlayır. IP və hesab sayğacları öz vaxt pəncərəsi bitənə qədər qalır.
- **Xəbərdarlıq loqları:** bir cütdə 6-cı səhvdə və bir hesaba 5 fərqli IP-dən cəhd olduqda loqa hadisə yazılır. Bu, yalnız loqdur, CAPTCHA işə düşmür.

### Rəqəmlərlə

Bir IP-dən bir hesaba dayanmadan hücum simulyasiyası (`AttemptThrottle`):

```
Cəhd vaxtları (saniyə): 0, 0, 0, 1, 3, 7, 15, 31, 63, 108, 153, 198, ...
İlk dəqiqədə passphrase yoxlamasına çatan cəhd: 8  (hücumçunun istədiyi 1000 əvəzinə)
Sonra: təxminən 45 saniyədə 1 cəhd
```

Test nəticəsi:

```
8 paralel səhv cəhd       ->  3-ü yoxlanıldı (401), 5-i rədd edildi (429)
2 səhv, sonra düzgün      ->  401, 401, 302 (real istifadəçi daxil oldu)
```

### Zəif tərəf: hesab limiti istifadəçini də bloklaya bilər

60 səhv dolduqda hesab müvəqqəti olaraq **bütün IP-lər üçün** `429` qaytarır, düzgün passphrase də qəbul edilmir.
Bir IP ilə bu həddə təxminən 40 dəqiqəyə, çox IP ilə daha tez çatmaq olar. Yəni hücumçu real istifadəçini müvəqqəti kənarda saxlaya bilər (DoS).

Sərt account lockout-dan fərqi: hədd daha yüksəkdir və pəncərə keçdikcə özü açılır. Real sistemdə bu qatı bloklama yerinə CAPTCHA və ya MFA tələbi ilə əvəz etmək lazımdır.

### Əlavə tövsiyələr (bu layihədə yoxdur)

- Şübhəli davranışda CAPTCHA və ya MFA, mümkünsə passkey (WebAuthn).
- Tanınmış cihaz cookie-si: əvvəl uğurla daxil olmuş brauzer hücum zamanı da daxil ola bilsin.
- Çox instansiyalı mühitdə sayğacları Redis kimi ortaq yerdə saxlamaq.
- Reverse proxy və ya WAF səviyyəsində ümumi rate limit.
- Loqları monitorinqə göndərib alert qurmaq.

---

## 6. Yoxlama nəticələri və məhdudiyyətlər

### Avtomatik auditin nəticəsi

`tests/run_full_audit.py` çıxışının qısaldılmış forması (tam mətn: `evidence/summary.txt`):

| ID | Zəiflik | Zəif versiya | Düzəldilmiş versiya |
|---|---|---|---|
| V1 | SQL Injection ilə autentifikasiyanın yan keçilməsi | EXPLOITABLE | MITIGATED |
| V2 | Passphrase-lərin duzsuz SHA-1 hash ilə saxlanması | EXPLOITABLE | MITIGATED |
| V3 | Brute-force / rate-limit qorunmasının olmaması | EXPLOITABLE | MITIGATED |
| V4 | İstifadəçi hesablarının aşkarlanması (User Enumeration) | EXPLOITABLE | MITIGATED |
| V5 | Reflected XSS: istifadəçi daxiletməsinin escape edilməməsi | EXPLOITABLE | MITIGATED |
| V6 | Zəif sessiya idarəsi və cookie bayraqlarının olmaması | EXPLOITABLE | MITIGATED |
| V7 | Yoxlanılmayan next parametri ilə açıq yönləndirmə (Open Redirect) | EXPLOITABLE | MITIGATED |
| V8 | Login CSRF (Origin yoxlamasının olmaması) | EXPLOITABLE | MITIGATED |
| V9 | Brauzer təhlükəsizlik header-lərinin olmaması | EXPLOITABLE | MITIGATED |

Ayrı-ayrı testlər: `test_insecure_flow.py` 13/13, `test_hardened_flow.py` 18/18.

### Məhdudiyyətlər

- Sayğaclar və sessiyalar yaddaşdadır: server yenidən başlayanda sıfırlanır.
- TLS yoxdur, testlər lokal HTTP üzərindədir. `Secure` cookie real mühitdə HTTPS tələb edir.
- `Origin` başlığı olmayan POST sorğusu qəbul edilir, ayrıca CSRF token yoxdur.
- `Server` başlığı hər iki versiyada Werkzeug və Python versiyasını göstərir.
- Flask-ın daxili serveri istifadə olunur, bu, production üçün deyil.
- Tətbiqlər yalnız IPv4 (`127.0.0.1`) üzərində dinləyir.

### Hüquqi və etik qeyd

Bütün sınaqlar müəllifin bu tapşırıq üçün qurduğu lokal lab-da aparılıb. Heç bir xarici və ya real sistemə hücum edilməyib.
`example-offsite.invalid` ünvanı real sayt deyil və ona sorğu göndərilmir: yalnız serverin qaytardığı başlıqlar oxunur.
