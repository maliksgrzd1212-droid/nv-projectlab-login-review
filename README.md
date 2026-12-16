# NV ProjectLab — Login Security Review (NVPL-CY-01)
### Ssenari: **Intern Access Portal** — sıfırdan dizayn edilmiş lokal login laboratoriyası

> **Status:** 9/9 zəiflik aşkarlandı · 9/9 düzəliş yoxlanıldı · Yalnız `127.0.0.1`

---

## ⚠️ Təhlükəsizlik və Mühit Qaydası

> **Bu layihə YALNIZ `127.0.0.1` / `localhost` / `::1` üzərində işləməyə nəzərdə tutulub.**
> Hər iki Flask tətbiqi (`app/intern_portal_insecure.py`, `app/intern_portal_hardened.py`)
> `before_request` səviyyəsində `Host` başlığını yoxlayır və bundan kənar hər sorğunu
> rədd edir. Test alətimiz (`tests/local_harness.py`) isə `ALLOWED_HOSTS` siyahısından
> kənar heç bir ünvana qoşulma icazəsi vermir (`ScopeViolation` istisna edilir).
> Heç bir xarici sayta, real sistemə və ya icazəsiz hədəfə sorğu/skan göndərilmir.
> Bütün hesablar və məlumatlar uydurmadır. Ətraflı: [§10 Hüquqi və Etik Qaydalar](#10-hüquqi-və-etik-qaydalar).

---

## Mündəricat

1. [Sürətli Lokal Yoxlama (Mən və Qiymətləndirən Şəxs Üçün)](#1-sürətli-lokal-yoxlama-mən-və-qiymətləndirən-şəxs-üçün)
2. [İcmal, İcra Xülasəsi və Alət Seçimi](#2-icmal-icra-xülasəsi-və-alət-seçimi)
3. [Arxitektura və Test Mühiti](#3-arxitektura-və-test-mühiti)
4. [İşə Salma və Yoxlama Təlimatı](#4-işə-salma-və-yoxlama-təlimatı)
5. [Tapıntıların İcmal Cədvəli (V1–V9)](#5-tapıntıların-icmal-cədvəli-v1v9)
6. [Düşünmə Hissəsi — Brute-Force Mühəndisliyi (15 bal)](#6-düşünmə-hissəsi--brute-force-mühəndisliyi-15-bal)
7. [Yoxlama Nəticələrinin Yekunu](#7-yoxlama-nəticələrinin-yekunu)
8. [Repozitoriya Strukturu](#8-repozitoriya-strukturu)
9. [Məhdudiyyətlər](#9-məhdudiyyətlər)
10. [Hüquqi və Etik Qaydalar](#10-hüquqi-və-etik-qaydalar)

---

## 1. Sürətli Lokal Yoxlama (Mən və Qiymətləndirən Şəxs Üçün)

Bu bölmə yalnız **lokal doğrulama** üçündür — nə müəllif (mən), nə də bu
repozitoriyanı klonlayan hər hansı digər şəxs başqa heç bir addım
atmadan, sırf aşağıdakı əmrləri öz kompüterində icra edərək bütün
`V1`–`V9` tapıntılarını və onların düzəlişlərini özü gözləri ilə görə
bilsin. Hər iki ssenari (mənim öz lokalım və qiymətləndirən şəxsin öz
lokalı) eyni addımlarla işləyir, çünki heç bir xarici asılılıq
(server, hesab, API açarı) yoxdur.

### A) Tək əmrlə tam avtomatik audit (ən sürətli yol)

```bash
git clone https://github.com/maliksgrzd1212-droid/nv-projectlab-login-review.git
cd nv-projectlab-login-review

python3.11 -m venv .venv
.venv/bin/pip install Flask reportlab playwright
.venv/bin/python3 -m playwright install chromium   # yalniz skrinshot ucun lazimdir

cd tests
../.venv/bin/python3 run_full_audit.py
```

Bu tək əmr: (1) `intern_portal_insecure.py`-ni müvəqqəti portda qaldırır
və bütün `V1`–`V9`-u sübut edir, (2) `intern_portal_hardened.py`-ni
qaldırır və bütün düzəlişləri (`FIX-1`–`FIX-9`) təsdiqləyir, (3) ekrana
bu formatda bir `=== SUMMARY ===` cədvəli çap edir:

```
=== SUMMARY ===
+----+--------------------------------------------------+----------+--------------+--------------+
| ID | Finding                                          | Risk     | Insecure App | Hardened App |
+----+--------------------------------------------------+----------+--------------+--------------+
| V1 | SQL Injection ile autentifikasiyanin yan kechil… | Critical | EXPLOITABLE  | MITIGATED    |
| ...                                                                                            |
+----+--------------------------------------------------+----------+--------------+--------------+
Insecure build: 9/9 tapinti EXPLOITABLE kimi tesdiqlendi.
Hardened build: 9/9 tapinti MITIGATED kimi tesdiqlendi.
```

Gözlənilən nəticə: skript **exit code `0`** ilə bitir, `Insecure App`
sütununda bütün sətirlərdə `EXPLOITABLE`, `Hardened App` sütununda isə
hamısında `MITIGATED` görünür. Tam transkriptlər: `evidence/*.txt`.

### B) İki build-i yan-yana qaldırıb əllə yoxlamaq

Zəif və düzəldilmiş versiyaları EYNI ANDA, fərqli portlarda qaldır:

```bash
# Terminal 1 -- ZƏİF versiya
.venv/bin/python3 app/intern_portal_insecure.py --port 6161
# http://127.0.0.1:6161/portal/login

# Terminal 2 -- DÜZƏLDİLMİŞ versiya
.venv/bin/python3 app/intern_portal_hardened.py --port 6162
# http://127.0.0.1:6162/portal/login
```

Hər ikisi işə düşəndən sonra, eyni sınağı hər iki portda **brauzerdə
və ya `curl` ilə** təkrarlayaraq fərqi öz gözünlə görə bilərsən. Üç qısa
nümunə (qalan `V1`–`V9` üçün tam addımlar [V1](#v1--sql-injection-ilə-autentifikasiyanın-yan-keçilməsi)–[V9](#v9--təhlükəsizlik-header-lərinin-çatışmazlığı) bölmələrində):

**V1 (SQLi) — brauzerdə:** `http://127.0.0.1:6161/portal/login` səhifəsində
`Istifadechi kodu` sahəsinə
`nobody' UNION SELECT 'coordinator','<hash>','coordinator' -- ` yaz,
istənilən passphrase daxil et → **6161**-də admin panelinə daxil olursan,
**6162**-də isə adi "yanlış" mesajı alırsan.

**V4/V9 (enumeration + header-lər) — `curl` ilə:**
```bash
curl -i http://127.0.0.1:6161/portal/login | grep -E "X-Frame|Content-Security"
# -> hech ne chap olunmur (header-ler yoxdur)
curl -i http://127.0.0.1:6162/portal/login | grep -E "X-Frame|Content-Security"
# -> X-Frame-Options: DENY ve Content-Security-Policy gorunur
```

**V3 (rate limiting) — `curl` ilə ardıcıl 5 səhv cəhd:**
```bash
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -d "handle=coordinator&passphrase=wrong-$i" \
    http://127.0.0.1:6162/portal/login
done
# -> 401, 401, 401, 429, 429 (6161-de hamisi 401 olaraq qalir)
```

### C) Tək-tək avtomatik testlər (daha ətraflı çıxış istəyənlər üçün)

```bash
cd tests
../.venv/bin/python3 test_insecure_flow.py     # 13/13 PASS gözlənilir
../.venv/bin/python3 test_hardened_flow.py     # 15/15 PASS gözlənilir
../.venv/bin/python3 capture_screenshots.py    # evidence/shot_*.png yenilenir
cd ..
.venv/bin/python3 build_report_pdf.py          # MalikAsgarzada_NVPL_Cyber.pdf yenidən yaranır
```

> **Xatırlatma:** Bütün bu addımlar, skriptlər və `curl`/brauzer
> sınaqları YALNIZ `127.0.0.1`/`localhost` ünvanına qarşıdır. Heç bir
> xarici domenə və ya real sistemə sorğu getmir (bax [§10](#10-hüquqi-və-etik-qaydalar)).

[⬆ Mündəricata qayıt](#mündəricat)

---

## 2. İcmal, İcra Xülasəsi və Alət Seçimi

NV ProjectLab-in daxili təcrübəçi idarəetmə sistemini simulyasiya edən
**"Intern Access Portal"** login axını iki paralel Flask tətbiqi üzərində
qurulub:

| Build | Fayl | Rol |
|---|---|---|
| **Insecure** | `app/intern_portal_insecure.py` | 9 zəifliyin (V1–V9) bilərəkdən saxlanıldığı "əvvəl" vəziyyəti |
| **Hardened** | `app/intern_portal_hardened.py` | Eyni funksionallıq, bütün V1–V9 düzəldilmiş ("FIX-1"–"FIX-9") "sonra" vəziyyəti |

Hər iki build, `tests/` qovluğundakı avtomatlaşdırılmış skriptlərlə
sınanılır; nəticə `evidence/` qovluğuna (mətn transkriptləri, JSON,
Playwright ekran şəkilləri, `=== SUMMARY ===` cədvəli) yazılır və
`build_report_pdf.py` ilə peşəkar PDF hesabata çevrilir.

**Əsas nəticə:** 9 fərqli autentifikasiya zəifliyi modelləşdirildi,
`tests/run_full_audit.py` ilə tək əmrlə avtomatik sübut olundu, sonra
düzəldildi və yenidən doğrulandı — **9/9 EXPLOITABLE → 9/9 MITIGATED**,
sıfır aşağı düşmə (regression).

### Niyə bu stek və yanaşma seçildi

Python + Flask + SQLite seçildi, çünki hər üçü əlavə quraşdırma tələb
etmir (Flask yüngüldür, SQLite tək fayldır) və test skriptini də eyni
dildə (Python-un öz standart kitabxanası, `http.client`+`sqlite3`) yazmaq
mümkün olur — yəni qiymətləndirən şəxs başqa bir runtime quraşdırmadan,
tək `pip install` ilə bütün auditi öz kompüterində təkrarlaya bilir.
Burp Suite və ya OWASP ZAP kimi alətlər də istifadə oluna bilərdi, lakin
bütün PoC-lər bilərəkdən **təkrarlanan Python skriptinə** (`tests/`)
köçürülüb ki, nəticə bir əmrlə, avtomatik və hər dəfə eyni şəkildə
yoxlanıla bilsin.

**Risk qiymətləndirmə metodologiyası:** hər tapıntının riski **ehtimal ×
təsir** prinsipi ilə qiymətləndirilir — bu, FIRST.org-un CVSS v3.1 baza
düsturu (§5-dəki cədvəldə hər tapıntı üçün tam vektor və bal verilib,
`tests/vulnerabilities_catalog.py`-də proqramla hesablanıb) və OWASP Top
10 (2021) kateqoriyalarının birgə tətbiqidir. Yəni "Critical/High/
Medium/Low" etiketləri sadəcə subyektiv rəy deyil, hər dəfə eyni
nəticəni verən riyazi düsturun çıxışıdır.

---

## 3. Arxitektura və Test Mühiti

### 3.1 Login axını (hər iki build üçün ümumi struktur)

```
┌─────────────┐   POST /portal/login    ┌──────────────────────────┐
│             │  (handle, passphrase,   │   Flask tətbiqi           │
│   Brauzer   │───────next sahəsi)─────▶│   (insecure ya hardened)  │
│  (və ya     │                          │                           │
│  test       │◀── 302/401/403/429 ────│  ┌─────────────────────┐  │
│  skripti)   │   + Set-Cookie          │  │  SQLite (müvəqqəti)  │  │
└─────────────┘   + Security Headers    │  │  interns cədvəli    │  │
                                          │  └─────────────────────┘  │
                                          │  ┌─────────────────────┐  │
                                          │  │ sessiya yaddaşı      │  │
                                          │  │ (dict, proses daxili)│  │
                                          │  └─────────────────────┘  │
                                          │  ┌─────────────────────┐  │
                                          │  │ AttemptThrottle      │  │
                                          │  │ (yalnız hardened)    │  │
                                          │  └─────────────────────┘  │
                                          └──────────────────────────┘
                                                      │
                                           yalnız 127.0.0.1/localhost/::1
                                           (before_request yoxlaması)
```

### 3.2 Test mühitinin təcrid olunması

```
tests/local_harness.py
        │
        ├─ spin_up("intern_portal_*.py")   # boş TCP port + müvəqqəti SQLite
        │        │
        │        ▼
        │   ┌─────────────────────────────┐
        │   │ Müvəqqəti alt-proses          │  yalnız bu testin ömrü qədər
        │   │ 127.0.0.1:<random-port>       │  yaşayır, test bitəndə dayanır
        │   └─────────────────────────────┘
        │
        └─ Server.request() / attempt_login()
                 │
                 ▼
         ALLOWED_HOSTS = {127.0.0.1, localhost, ::1}
         (bundan kənar hədəf → ScopeViolation istisna)
```

| | |
|---|---|
| Hədəf | Yalnız bu layihənin özünün işə saldığı iki Flask tətbiqi |
| Host | Yalnız `127.0.0.1` / `localhost` / `::1` |
| Portlar (default) | Insecure: `6161`, Hardened: `6162` (test skriptləri hər dəfə boş, təsadüfi port seçir) |
| Məlumat bazası | Müvəqqəti SQLite faylı, hər test işə salınmasında sıfırdan yaradılır |
| Hesablar (uydurma) | `coordinator`, `mentor.aliyev`, `mentor.quliyev`, `intern.07` |

---

## 4. İşə Salma və Yoxlama Təlimatı

```bash
# 1) Virtual mühit
python3.11 -m venv .venv
.venv/bin/pip install Flask reportlab playwright
.venv/bin/python3 -m playwright install chromium

# 2) Tətbiqləri əllə işə salmaq (istəyə bağlı, brauzerdə baxmaq üçün)
.venv/bin/python3 app/intern_portal_insecure.py --port 6161
# http://127.0.0.1:6161/portal/login
.venv/bin/python3 app/intern_portal_hardened.py --port 6162
# http://127.0.0.1:6162/portal/login

# 3) BÜTÜN auditi tək əmrlə işə salmaq (tövsiyə olunur)
cd tests
../.venv/bin/python3 run_full_audit.py
# -> evidence/insecure_build_transcript.txt, hardened_build_transcript.txt,
#    evidence/summary.txt, ekrana === SUMMARY === cədvəli

# 3b) Və ya ayrı-ayrılıqda:
../.venv/bin/python3 test_insecure_flow.py     # V1..V9-un sübutu
../.venv/bin/python3 test_hardened_flow.py     # FIX-1..FIX-9-un təsdiqi
../.venv/bin/python3 build_evidence_json.py    # evidence/vulnerabilities_report.json
../.venv/bin/python3 capture_screenshots.py    # evidence/shot_*.png (Playwright, headless Chromium)

# 4) PDF hesabatın yaradılması
cd ..
.venv/bin/python3 build_report_pdf.py          # REPORT_AUTHOR dəyişənini redaktə edib işə salın
```

İstəyə bağlı Docker orkestrasiyası (portlar yalnız `127.0.0.1`-ə açıq):
```bash
cd app && docker compose up --build
```

---

## 5. Tapıntıların İcmal Cədvəli (V1–V9)

Hər sətirdəki `ID` sütunu birbaşa həmin tapıntının öz bölməsinə keçid
verir — klikləyib tam izaha (texniki səbəb, sübut, düzəliş kodu) keçə
bilərsiniz.

| ID | Zəiflik | Risk | CVSS v3.1 | OWASP Top 10 (2021) | Düzəliş |
|:--:|---|:--:|:--:|---|:--:|
| [V1](#v1--sql-injection-ilə-autentifikasiyanın-yan-keçilməsi) | SQL Injection (auth bypass) | 🔴 **Critical** | **9.1** | A03:2021 Injection | FIX-1 ✅ |
| [V2](#v2--passphrase-lərin-düzsüz-sha-1-ilə-saxlanması) | Düzsüz SHA-1 hash | 🟠 High | **7.5** | A02:2021 Cryptographic Failures | FIX-2 ✅ |
| [V3](#v3--cəhd-məhdudiyyətinin-rate-limiting-olmaması) | Cəhd məhdudiyyəti yoxdur | 🟠 High | **8.2** | A07:2021 Auth Failures | FIX-3 ✅ |
| [V4](#v4--hesab-mövcudluğunun-ifşası-user-enumeration) | Hesab sadalanması | 🟡 Medium | **5.3** | A07:2021 Auth Failures | FIX-4 ✅ |
| [V5](#v5--reflected-xss-cehd-edilen-handle-in-html-e-echo-olunmasi) | Reflected XSS | 🟡 Medium | **6.1** | A03:2021 Injection | FIX-5 ✅ |
| [V6](#v6--zəif-sessiya-idarəsi-fixation-təxminedilən-id-cookie-bayraqları) | Zəif sessiya idarəsi | 🟡 Medium | **6.8** | A07:2021 Auth Failures | FIX-6 ✅ |
| [V7](#v7--açıq-yönləndirmə-open-redirect-next-parametri-ilə) | Açıq yönləndirmə (open redirect) | 🟡 Medium | **6.1** | A01:2021 Broken Access Control | FIX-7 ✅ |
| [V8](#v8--login-csrf-origin-yoxlamasının-olmaması) | Login CSRF | 🟢 Low | **3.1** | A01:2021 Broken Access Control | FIX-8 ✅ |
| [V9](#v9--təhlükəsizlik-header-lərinin-çatışmazlığı) | Təhlükəsizlik header-lərinin çatışmazlığı | 🟢 Low | **3.7** | A05:2021 Security Misconfiguration | FIX-9 ✅ |

CVSS balları `tests/vulnerabilities_catalog.py`-də FIRST.org CVSS v3.1 baza
düsturu ilə **proqramla** hesablanır və `self_check()` funksiyası ilə hər
dəfə doğrulanır — bu rəqəmlər əl ilə uydurulmayıb.

---

## V1 — SQL Injection ilə autentifikasiyanın yan keçilməsi

<table>
<tr><td><b>Yer</b></td><td><code>POST /portal/login</code> — sahə <code>handle</code></td></tr>
<tr><td><b>Risk</b></td><td>🔴 <b>Critical</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>9.1</b> — <code>AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A03:2021 Injection</td></tr>
<tr><td><b>CWE</b></td><td>CWE-89</td></tr>
</table>

**1. Sadə dildə nədir?** Login formasına yazılan "istifadəçi adı" (handle)
sahəsi birbaşa, heç yoxlanmadan verilənlər bazası sorğusunun içinə
yapışdırılır. Nəticədə hücumçu bu sahəyə adi ad əvəzinə **SQL kodu**
yaza bilir və server onu əmr kimi icra edir.

**2. Niyə təhlükəlidir?** Hücumçu heç bir şifrə bilmədən, sadəcə bu
sahəyə xüsusi bir mətn yazaraq **istənilən hesaba (məsələn admin-ə)
daxil ola bilir**. Bu, ən ağır zəiflikdir, çünki bütün sistemin
qapısını açıq qoyur.

**3. Necə düzəldildi (FIX-1)?** "Yapışdırma" üsulu əvəzinə
**parametrləşdirilmiş sorğu** istifadə olundu — `?` işarəsi ilə.
Bu üsulda daxil edilən mətn HEÇ VAXT əmr kimi oxunmur, yalnız sadə bir
"dəyər" kimi baxılır. Beləliklə, nə yazılsa yazılsın, o, SQL əmrinə
çevrilə bilmir.

**4. Sübut və yoxlama:**
- **Zəif versiyada:** `handle = "nobody' UNION SELECT 'coordinator','<hash>','coordinator' -- "`
  yazılanda server heç bir şifrə yoxlamadan "coordinator" hesabına
  daxil edir (302 cavabı + admin paneli açılır).
- **Düzəldilmiş versiyada:** eyni mətn göndəriləndə server onu sadəcə
  "yanlış şifrə" kimi qəbul edir (401 cavabı) — SQL kodu kimi işləmir.
- Ətraflı kod: `fixes/v1_sql_injection.py`. Avtomatik test:
  `tests/test_insecure_flow.py::probe_v1_sql_injection`.

![Zəif versiyada eyni payload admin panelini açır](evidence/shot_02_insecure_sqli_bypass_dashboard.png)

![Düzəldilmiş versiyada eyni payload sadəcə "yanlış şifrə" kimi rədd edilir](evidence/shot_05_hardened_sqli_rejected.png)

```python
# ZƏİF (app/intern_portal_insecure.py)
sql = "SELECT handle, secret_hash, role FROM interns WHERE handle = '%s'" % handle
row = con.execute(sql).fetchone()

# DÜZƏLDİLMİŞ (app/intern_portal_hardened.py)
row = con.execute(
    "SELECT handle, secret_hash, role FROM interns WHERE handle = ?",
    (handle,)
).fetchone()
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## V2 — Passphrase-lərin düzsüz SHA-1 ilə saxlanması

<table>
<tr><td><b>Yer</b></td><td><code>interns.secret_hash</code> sütunu (<code>POST /portal/login</code>, <code>passphrase</code>)</td></tr>
<tr><td><b>Risk</b></td><td>🟠 <b>High</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>7.5</b> — <code>AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A02:2021 Cryptographic Failures</td></tr>
<tr><td><b>CWE</b></td><td>CWE-916, CWE-759</td></tr>
</table>

**1. Sadə dildə nədir?** İstifadəçinin şifrəsi birbaşa saxlanmır,
"hash"-ə (şifrələnmiş formaya) çevrilib saxlanılır — bu özü düzgündür.
Amma istifadə olunan üsul (SHA-1) **köhnə və zəifdir**, həm də "duz"
(hər şifrəyə əlavə olunan təsadüfi element) istifadə olunmur.

**2. Niyə təhlükəlidir?** Əgər verilənlər bazası hər hansı yolla ələ
keçsə (məsələn V1 vasitəsilə), hücumçu bu zəif hash-ləri çox tez geri
aça bilər — xüsusilə eyni şifrəni istifadə edən iki nəfərin hash-i
EYNİ olur, bu da onların şifrəsini tapmağı asanlaşdırır.

**3. Necə düzəldildi (FIX-2)?** SHA-1 əvəzinə **scrypt** adlı, qəsdən
yavaş və hər dəfə fərqli nəticə verən (duzlu) bir üsul istifadə olundu
(`werkzeug.security` kitabxanası ilə). Bu, hər şifrəni ayrı-ayrı,
tapılması çox çətin formaya salır.

**4. Sübut və yoxlama:**
- **Zəif versiyada:** `mentor.aliyev` və `mentor.quliyev` eyni
  şifrəni istifadə edir və ikisinin hash-i tamamilə eynidir:
  `66c1558cfb7c539eb0dd37041beeca71e6b4472f`.
- **Düzəldilmiş versiyada:** hash `scrypt:...` ilə başlayır və iki
  istifadəçi üçün tamamilə fərqlidir (hətta şifrələri eyni olsa belə).
- Ətraflı kod: `fixes/v2_weak_hashing.py`. Test:
  `tests/test_insecure_flow.py::probe_v2_weak_hashing`.

```python
# ZƏİF
def _legacy_digest(text):
    return hashlib.sha1(text.encode()).hexdigest()

# DÜZƏLDİLMİŞ
from werkzeug.security import generate_password_hash, check_password_hash
succeeded = row is not None and check_password_hash(row[1], passphrase)
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## V3 — Cəhd məhdudiyyətinin (rate limiting) olmaması

<table>
<tr><td><b>Yer</b></td><td><code>POST /portal/login</code> — bütün endpoint</td></tr>
<tr><td><b>Risk</b></td><td>🟠 <b>High</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>8.2</b> — <code>AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A07:2021 Identification & Authentication Failures</td></tr>
<tr><td><b>CWE</b></td><td>CWE-307</td></tr>
</table>

**1. Sadə dildə nədir?** Login formasına istədiyin qədər, istədiyin
sürətlə şifrə yoxlaması göndərə bilirsən — tətbiq heç vaxt "dayan,
çox cəhd etdin" demir.

**2. Niyə təhlükəlidir?** Hücumçu bir proqramla saniyədə onlarla,
hətta yüzlərlə şifrə yoxlaya bilər (bruteforce) və gec-tez düzgün
şifrəni tapa bilər — xüsusilə sadə şifrələr üçün.

**3. Necə düzəldildi (FIX-3)?** `AttemptThrottle` adlı bir mexanizm
əlavə olundu: ilk 2 səhv cəhddə heç nə baş vermir (adi istifadəçi
narahat olmur), amma 3-cü səhvdən sonra gecikmə get-gedə artır (1
saniyə, 2 saniyə, 4 saniyə...). Əlavə olaraq, eyni IP-dən və ya eyni
hesaba həddən artıq cəhd olunsa, müvəqqəti olaraq tam bağlanır.

**4. Sübut və yoxlama:**
- **Zəif versiyada:** 25 dəfə ardıcıl səhv şifrə yazsan belə, hamısı
  eyni sürətlə "səhvdir" cavabı verir — heç bir maneə yoxdur.
  Ətraflı: [§6 Düşünmə Hissəsi](#6-düşünmə-hissəsi--brute-force-mühəndisliyi-15-bal).
- **Düzəldilmiş versiyada:** bir neçə səhvdən sonra server "çox cəhd
  etdin, gözlə" deyir (429 cavabı). AMMA 2 dəfə səhv yazan HƏQİQİ
  istifadəçi heç nə hiss etmir, 3-cü cəhddə (düzgün şifrə ilə) normal
  daxil olur.
- Ətraflı kod: `fixes/v3_rate_limiting.py`.

```python
class AttemptThrottle:
    GRACE_FAILURES = 2   # ilk 2 səhv -> heç bir gecikmə yoxdur
    DELAY_CAP = 45       # gecikmə maksimum 45 saniyəyə qədər artır
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## V4 — Hesab mövcudluğunun ifşası (user enumeration)

<table>
<tr><td><b>Yer</b></td><td><code>POST /portal/login</code> — bildiriş mətni</td></tr>
<tr><td><b>Risk</b></td><td>🟡 <b>Medium</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>5.3</b> — <code>AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A07:2021 Identification & Authentication Failures</td></tr>
<tr><td><b>CWE</b></td><td>CWE-204</td></tr>
</table>

**1. Sadə dildə nədir?** Login səhv olanda tətbiq İKİ fərqli mesaj
verir: "belə hesab yoxdur" (hesab mövcud deyil) və "şifrə səhvdir"
(hesab var, amma şifrə yanlışdır).

**2. Niyə təhlükəlidir?** Bu fərq hücumçuya kömək edir: o, böyük bir
ad siyahısı sınayaraq, mesajlara baxıb **hansı hesabların həqiqətən
mövcud olduğunu** öyrənə bilir. Sonra yalnız o real hesablara hücum
edə bilər (vaxtını boşa xərcləmir).

**3. Necə düzəldildi (FIX-4)?** İki fərqli mesaj əvəzinə, HƏR İKİ
halda eyni, ümumi mesaj göstərilir: "hesab kodu və ya şifrə
yanlışdır". Hətta hesab mövcud olmasa belə, server eyni hesablama
vaxtını sərf edir ki, cavab sürətindən də heç nə bilinməsin.

**4. Sübut və yoxlama:**
- **Zəif versiyada:** mövcud olmayan ad üçün "belə hesab yoxdur",
  mövcud ad üçün isə "şifrə səhvdir" — fərqli mesajlar.
- **Düzəldilmiş versiyada:** hər iki halda eyni mesaj: "hesab kodu
  və ya şifrə yanlışdır".
- Ətraflı kod: `fixes/v4_user_enumeration.py`.

```python
# ZƏİF -- iki fərqli mesaj
if row is None:
    return render(401, notice="Bele bir intern hesabi tapilmadi")
# DÜZƏLDİLMİŞ -- hər iki halda eyni mesaj
GENERIC_NOTICE = "Hesab kodu ve ya passphrase yanlishdir"
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## V5 — Reflected XSS (cehd edilen handle-in HTML-e echo olunmasi)

<table>
<tr><td><b>Yer</b></td><td><code>POST /portal/login</code> — bildiriş paneli (<code>attempted</code> sahəsi)</td></tr>
<tr><td><b>Risk</b></td><td>🟡 <b>Medium</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>6.1</b> — <code>AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A03:2021 Injection</td></tr>
<tr><td><b>CWE</b></td><td>CWE-79</td></tr>
</table>

**1. Sadə dildə nədir?** Giriş səhv olanda, tətbiq "sən bunu yazmışdın:
..." deyərək yazdığın mətni geri göstərir. Problem odur ki, bu mətn
HEÇ TƏMİZLƏNMƏDƏN səhifəyə qoyulur — əgər orada HTML/kod varsa, o da
icra olunur.

**2. Niyə təhlükəlidir?** Hücumçu bu sahəyə zərərli kod (məsələn
JavaScript) yaza bilər. Sonra bu linki başqa birinə göndərsə, həmin
şəxs linkə klikləyəndə kod ONUN brauzerində işə düşür — bununla
hücumçu qurbanın səhifəsini dəyişə, məlumatlarını oğurlaya bilər.

**3. Necə düzəldildi (FIX-5)?** Server artıq yazılan mətni "təhlükəsiz
rejimdə" göstərir — yəni `<`, `>` kimi xüsusi işarələri adi mətnə
çevirir (escape edir), beləliklə onlar artıq kod kimi işləmir, sadəcə
görünən mətndir. Əlavə qoruma kimi, brauzerə "burada skript işə
salma" deyən bir qayda (CSP) da əlavə olundu.

**4. Sübut və yoxlama:**
- **Zəif versiyada:** `<b style='color:red'>XSS PROOF</b>` yazsan,
  səhifədə bu mətn əslində QALIN və QIRMIZI rəngdə göstərilir — yəni
  kod icra olunub.
- **Düzəldilmiş versiyada:** eyni mətn indi sadəcə adi, düz mətn kimi
  görünür — `<b>` artıq işləmir, sadəcə hərflər kimi göstərilir.
- Ətraflı kod: `fixes/v5_reflected_xss.py`.

![Zəif versiyada payload HTML kimi icra olunur (QALIN, QIRMIZI mətn)](evidence/shot_06_insecure_xss_proof.png)

![Düzəldilmiş versiyada eyni payload escape olunmuş, zərərsiz mətn kimi görünür](evidence/shot_07_hardened_xss_escaped.png)

```jinja2
{# ZƏİF -- |safe teqlisi avtomatik qorumani bypass edir #}
{{ attempted|safe }}

{# DÜZƏLDİLMİŞ -- |safe chixarilib, mətn avtomatik "təmizlənir" #}
{{ attempted }}
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## V6 — Zəif sessiya idarəsi (fixation, təxminedilən id, cookie bayraqları)

<table>
<tr><td><b>Yer</b></td><td><code>POST /portal/login</code>, <code>POST /portal/logout</code> — <code>portal_sid</code> cookie</td></tr>
<tr><td><b>Risk</b></td><td>🟡 <b>Medium</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>6.8</b> — <code>AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A07:2021 Identification & Authentication Failures</td></tr>
<tr><td><b>CWE</b></td><td>CWE-384, CWE-340, CWE-1004, CWE-614</td></tr>
</table>

**1. Sadə dildə nədir?** Login olduqdan sonra server sənə bir "bilet"
(sessiya nişanı/cookie) verir ki, hər səhifədə yenidən şifrə yazmayasan.
Burada üç problem var: (1) server brauzerdən gələn bileti olduğu kimi
qəbul edir, (2) biletlər sadə, ardıcıl rəqəmlərdir (təxmin edilə
bilər), (3) bilet üzərində heç bir qoruma bayrağı yoxdur.

**2. Niyə təhlükəlidir?** Hücumçu qurbana özünün seçdiyi bir "bilet"
göndərə bilər (link vasitəsilə). Qurban login olanda, o bilet artıq
AKTİV olur — hücumçu da eyni bileti istifadə edib qurbanın hesabına
daxil ola bilər (biletini özü "əkib", sonra "yığır").

**3. Necə düzəldildi (FIX-6)?** Hər uğurlu login-dən sonra server
HƏMİŞƏ YENİ, tam təsadüfi (çox uzun, təxmin edilməsi mümkün olmayan)
bir bilet yaradır; köhnə bilet ləğv edilir. Bilet də indi üç qoruma
bayrağı ilə göndərilir: `HttpOnly` (JavaScript oxuya bilməz), `Secure`
(yalnız şifrəli bağlantıda), `SameSite` (başqa saytdan göndərilə bilməz).

**4. Sübut və yoxlama:**
- **Zəif versiyada:** hücumçunun əkdiyi bilet login-dən sonra da
  dəyişmir — o bilet ilə hesaba daxil olmaq mümkündür.
- **Düzəldilmiş versiyada:** login-dən sonra həmişə tamam yeni bilet
  yaranır, köhnə (hücumçunun əkdiyi) artıq işləmir.
- Ətraflı kod: `fixes/v6_session_management.py`.

```python
# ZƏİF -- brauzerdən gələn bilet olduğu kimi qəbul edilir
sid = request.cookies.get("portal_sid") or new_sequential_id()

# DÜZƏLDİLMİŞ -- hər login-də tamam yeni, təsadüfi bilet
token = secrets.token_urlsafe(32)
response.set_cookie("portal_sid", token, secure=True, httponly=True, samesite="Strict")
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## V7 — Açıq yönləndirmə (open redirect) `next` parametri ilə

<table>
<tr><td><b>Yer</b></td><td><code>POST /portal/login</code> — gizli form sahəsi <code>next</code></td></tr>
<tr><td><b>Risk</b></td><td>🟡 <b>Medium</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>6.1</b> — <code>AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A01:2021 Broken Access Control</td></tr>
<tr><td><b>CWE</b></td><td>CWE-601</td></tr>
</table>

**1. Sadə dildə nədir?** Login linkində gizli bir "bundan sonra hara
get" sahəsi var (`next`). Tətbiq bu sahəyə yazılan ünvana HEÇ
YOXLAMADAN yönləndirir — hətta bu ünvan tamam başqa bir sayt olsa belə.

**2. Niyə təhlükəlidir?** Hücumçu qurbana "bizim öz saytımızın linki"
kimi görünən, amma içində gizli şəkildə başqa (saxta) saytın ünvanını
daşıyan bir link göndərə bilər. Qurban öz həqiqi hesabı ilə login olsa
belə, giriş UĞURLU olandan SONRA avtomatik həmin saxta sayta aparılır
— bu, fişinq (phishing) üçün əla fürsətdir.

**3. Necə düzəldildi (FIX-7)?** Server artıq `next` sahəsini yoxlayır:
yalnız öz saytının DAXİLİ səhifələrinə (məsələn `/portal/dashboard`)
yönləndirməyə icazə verir. Əgər orada xarici ünvan (başqa sayt) varsa,
bunu rədd edib default səhifəyə göndərir.

**4. Sübut və yoxlama:**
- **Zəif versiyada:** `next=https://yad-sayt.com` yazsan, login-dən
  sonra HƏQİQƏTƏN o xarici sayta aparılırsan.
- **Düzəldilmiş versiyada:** eyni cəhd rədd edilir, həmişə öz
  daxili "dashboard" səhifəsinə yönləndirilirsən.
- Ətraflı kod: `fixes/v7_open_redirect.py`.

```python
# ZƏİF -- next heç yoxlanmadan istifadə olunur
response = redirect(request.form.get("next") or "/portal/dashboard")

# DÜZƏLDİLMİŞ -- yalnız daxili, nisbi yola icazə verilir
def _safe_relative(target):
    if not target or urlsplit(target).netloc or target.startswith("//"):
        return "/portal/dashboard"
    return target
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## V8 — Login CSRF (Origin yoxlamasının olmaması)

<table>
<tr><td><b>Yer</b></td><td><code>POST /portal/login</code> — <code>Origin</code> başlığı yoxlanılmır</td></tr>
<tr><td><b>Risk</b></td><td>🟢 <b>Low</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>3.1</b> — <code>AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A01:2021 Broken Access Control</td></tr>
<tr><td><b>CWE</b></td><td>CWE-352</td></tr>
</table>

**1. Sadə dildə nədir?** Login sorğusu HARDAN gəldiyini (hansı saytdan)
yoxlamır. Yəni başqa bir veb-saytdakı gizli bir forma da bizim login
səhifəmizə sorğu göndərə bilər, elə bil o sorğu bizim öz saytımızdan
gəlib.

**2. Niyə təhlükəlidir?** Hücumçu belə bir hiylə ilə qurbanı ÖZ (hücumçunun) hesabına
"məcburi login" etdirə bilər — qurban bunun fərqinə varmadan sonra
şəxsi məlumat daxil edə bilər, bu da yanlışlıqla hücumçunun hesabına
yazılar. (Bu daha az təhlükəli bir zəiflikdir, ona görə "Low" səviyyəsindədir.)

**3. Necə düzəldildi (FIX-8)?** Server indi hər login sorğusunda
"Origin" başlığına baxır — yəni sorğu REALLY bizim öz saytımızdan
gəlib, ya yox. Başqa saytdan gələn sorğular rədd edilir (403).

**4. Sübut və yoxlama:**
- **Zəif versiyada:** "mən başqa saytdanam" (`Origin: https://yad-sayt.com`)
  deyən bir sorğu normal qəbul olunur.
- **Düzəldilmiş versiyada:** eyni sorğu artıq rədd edilir (403 xəta).
- Ətraflı kod: `fixes/v8_login_csrf.py`.

```python
# DÜZƏLDİLMİŞ -- sorğunun hardan gəldiyi yoxlanılır
origin = request.headers.get("Origin")
if request.method == "POST" and origin and origin != request.host_url.rstrip("/"):
    abort(403)
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## V9 — Təhlükəsizlik header-lərinin çatışmazlığı

<table>
<tr><td><b>Yer</b></td><td>Bütün HTTP cavabları — CSP/X-Frame-Options/X-Content-Type-Options</td></tr>
<tr><td><b>Risk</b></td><td>🟢 <b>Low</b></td></tr>
<tr><td><b>CVSS 3.1</b></td><td><b>3.7</b> — <code>AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N</code></td></tr>
<tr><td><b>OWASP</b></td><td>A05:2021 Security Misconfiguration</td></tr>
<tr><td><b>CWE</b></td><td>CWE-693, CWE-1021</td></tr>
</table>

**1. Sadə dildə nədir?** Brauzerlər üçün bəzi "qoruyucu qaydalar"
(header-lər) var ki, onlar brauzerə "bu səhifəni başqa saytın içinə
qoyma", "bu faylın növünü dəyişdirmə" kimi göstərişlər verir. Bizim
zəif versiyamız bu qaydaların HEÇ BİRİNİ göndərmir.

**2. Niyə təhlükəlidir?** Bu qaydalar olmadıqda, səhifə başqa bir
saytın görünməz çərçivəsinə (iframe) salına bilər (clickjacking),
brauzer faylları səhv növ kimi oxuya bilər, və digər zəifliklərin
(məsələn XSS-in) təsiri daha asan yayıla bilər. Tək başına ağır
deyil, amma digər problemləri gücləndirən bir "boşluqdur".

**3. Necə düzəldildi (FIX-9)?** Server indi HƏR cavabına bir dəstə
qoruyucu header əlavə edir: "bu səhifəni çərçivəyə salma"
(X-Frame-Options), "faylın növünü dəyişdirmə" (X-Content-Type-Options),
"skriptlərə icazə vermə" (Content-Security-Policy) və s.

**4. Sübut və yoxlama:**
- **Zəif versiyada:** login səhifəsinin cavabında bu header-lərin
  HEÇ BİRİ yoxdur.
- **Düzəldilmiş versiyada:** bütün bu header-lər hər cavabda, doğru
  dəyərlərlə mövcuddur.
- Ətraflı kod: `fixes/v9_security_headers.py`.

```python
# DÜZƏLDİLMİŞ -- hər cavaba qoruyucu header-lər əlavə olunur
@app.after_request
def _security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'none'; script-src 'none'; ..."
    return response
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## 6. Düşünmə Hissəsi — Brute-Force Mühəndisliyi (15 bal)

> **Sual:** Hücumçu bir hesaba dəqiqədə 1000 şifrə yoxlayırsa, bunun
> qarşısını necə alardınız — özü də şifrəni 2 dəfə səhv yazan real
> istifadəçini bloklamadan?

### 6.0 Qısa xülasə

Sabit "N cəhddən sonra tam kilidlə" yanaşması əvəzinə, **çoxqatlı,
heç vaxt hesabı tam bağlamayan** bir müdafiə qururuq: ilk 2 səhv
cəhddə heç bir maneə yoxdur (real istifadəçi normal işləyir), 3-cü
səhvdən sonra gecikmə eksponensial artır, paralel olaraq IP və hesab
üzrə ayrı limitlər, yavaş hash (scrypt) və hər iki halda eyni cavab
(user-enumeration qarşısı) tətbiq olunur. Bu, dəqiqədə 1000 cəhdi bir
neçə saniyədə praktiki sıfıra endirir, 2 səhv yazan insanı isə
toxunmadan buraxır.

### 6.1 Niyə sadə sərt bloklama (`N cəhddən sonra kilidlə`) yanlışdır

| Problem | Nəticə |
|---|---|
| **DoS riski** | Hücumçu qurbanın passphrase-ini bilmədən, sadəcə handle-i bilib bilərəkdən yanlış passphrase ilə N dəfə cəhd edib qurbanı öz hesabından kilidləyə bilər (CWE-645/799) |
| **Real istifadəçi təcrübəsi** | Adi insanlar tez-tez passphrase-lərini 1-2 dəfə səhv yazırlar. Sabit "N-də kilidlənmə" bu normal səhvləri də cəzalandırır |
| **Dəstək yükü** | Hər yanlış kilidlənmə passphrase-reset tələbi yaradır, bu da operativ yükü artırır |

### 6.2 Çoxqatlı müdafiə cədvəli (rəqəmlərlə)

| Qat | Nə edir | Parametr (bu layihədə) | 1000 cəhd/dəq-ə təsiri |
|---|---|---|---|
| **1. Progressiv gecikmə** | İlk 2 səhvdə gecikmə yox, sonra `2^(n-2)` saniyə | `GRACE_FAILURES=2`, `DELAY_CAP=45` | 7-8-ci cəhddən sonra cəhd sürəti dəqiqədə ~1-2-yə düşür |
| **2. Adaptiv challenge** | Həddi keçəndə CAPTCHA/step-up MFA (konseptual, bax §6.3) | aktivasiya həddi: 6 ardıcıl səhv | avtomatlaşdırılmış skripti dayandırır, insanı yavaşlatmır |
| **3. IP üzrə limit** | Bir IP-dən bütün hesablara olan sürəti məhdudlaşdırır | `IP_FAILURE_CEIL=80` / 5 dəq | paylanmış password-spraying-i tutur |
| **4. Hesab üzrə limit** | Bir hesaba çox sayda fərqli IP-dən olan sürəti məhdudlaşdırır | `HANDLE_FAILURE_CEIL=60` / saat | distributed brute-force-u tutur |
| **5. Yavaş hash (FIX-2)** | Hər cəhd scrypt hesablaması tələb edir (~50-100ms) | `generate_password_hash` (scrypt) | offline/online cəhd sürətini özü-özlüyündə azaldır |
| **6. Ümumi cavab (FIX-4)** | Hesabın mövcudluğunu sızdırmır, sabit vaxt | `GENERIC_NOTICE` + dummy-hash | hədəf seçimini (hansı hesab mövcuddur) çətinləşdirir |
| **7. Uğurda sıfırlama** | Yalnız UĞURLU giriş sayğacı sıfırlayır | `AttemptThrottle.record(succeeded=True)` | real istifadəçi heç vaxt əlavə sürtünmə görmür |
| **8. Paralel sorğu qoruması** | Eyni anda (paralel) gələn sorğuları da dərhal sayır — "yarış" (race) ilə limiti keçmək mümkün deyil | `AttemptThrottle._inflight` sayğacı | botnet/skript eyni anda 100 sorğu göndərsə belə, yalnız ilk bir neçəsi şifrəyə çatır |

### 6.3 Niyə "oracle" yoxdur və paralel hücuma qarşı necə qorunulur

**Oracle yoxdur** — limit aşılanda (429 cavabı) server **şifrəni heç
yoxlamır**. Kodda `throttle.evaluate()` çağırışı `check_password_hash()`-dan
**əvvəl** gəlir (bax `app/intern_portal_hardened.py::login_submit`). Yəni
hücumçu limitə ilişəndə "şifrə düzgün idi, sadəcə bloklandım" və ya "şifrə
səhv idi" arasındakı fərqi HEÇ BİR formada görə bilmir — hər iki halda
eyni 429 cavabı gəlir. Bu, limitin özünün yeni bir "sızma kanalı"na
çevrilməsinin qarşısını alır.

**Paralel (eyni anda gələn) sorğulara qarşı qoruma** — `evaluate()`
icazə verərkən bir "rezervasiya" sayğacını (`_inflight`) artırır,
`record()` isə onu bağlayır. Beləliklə, eyni (hesab, IP) cütünə eyni
anda 8 sorğu göndərilsə belə, hamısı "fails=0, icazə var" görüb birdən
keçə bilmir — növbəti sorğular artıq "rezerv edilmiş" cəhdləri də
hesaba qatır. Bunu `tests/test_hardened_flow.py::probe_v3_throttled`
("V3c" bölməsi) 8 paralel sorğu ilə ölçür:

```
8 PARALEL sehv cehdin statuslari: [401, 401, 401, 429, 429, 429, 429, 429]
Nece cehd heqiqeten shifre yoxlamasina chatdi (401): 3 / 8
```

### 6.4 Seçilmiş çoxqatlı həll (`app/intern_portal_hardened.py::AttemptThrottle`)

```python
def on_login_attempt(handle, ip, passphrase_ok):
    fails, blocked_until = throttle_state(handle, ip)
    if now() < blocked_until:
        return "WAIT", blocked_until - now()            # progressive delay
    if too_many_from(ip) or too_many_for(handle):
        return "WAIT", LONGER_DELAY                       # cox olchulu limit

    if passphrase_ok:
        reset_counter(handle, ip)                          # ugurda sifirlama
        return "ALLOW"
    else:
        fails += 1
        if fails > GRACE_FAILURES:                          # ilk 2 sehv -> cerime yoxdur
            blocked_until = now() + min(2 ** (fails - GRACE_FAILURES - 1), MAX_DELAY)
        log_security_event("login.failed", handle, ip)
        return "DENY"
```

### 6.5 UX tövsiyələri və əlavə praktik müdafiə qatları

- İlk 2 səhv cəhddə istifadəçiyə heç bir əlavə maneə göstərmə; yalnız
  3-cü səhvdən sonra "bir az gözləyin" mesajı göstər.
- Progressiv gecikməni server tərəfdə saxla (client-side manipulyasiyanın
  qarşısını almaq üçün), amma UI-da gözləmə vaxtını aydın bildir
  (`Retry-After` başlığı, bax FIX-3).
- CAPTCHA/step-up-u yalnız şübhəli davranış aşkarlananda göstər, hər
  girişdə deyil.
- **Tanınmış cihaz (device cookie):** əvvəllər uğurla daxil olmuş
  brauzer imzalı bir cookie alır; həmin cihaz sonrakı hücum zamanı da
  challenge-siz, daha yüngül limitlə daxil ola bilər.
- **MFA / passkeys (WebAuthn):** şifrə tapılsa belə hesabı qoruyan ən
  effektiv qat — bu layihənin əhatəsindən kənardır, amma production-da
  ilk tövsiyə budur.
- **Sızmış şifrə yoxlaması** (HaveIBeenPwned-in k-anonymity API-si
  kimi): qeydiyyat zamanı məlum sızmış şifrələr (`sunshine1` kimi)
  qəbul edilməsin.
- **Monitorinq və alert:** bu layihədə artıq `_audit()` funksiyası ilə
  `login.throttled`, `alert.repeated_failures`,
  `alert.distributed_attempts` kimi hadisələr JSON formatında loqlanır
  — real mühitdə bu loqlar SIEM-ə göndərilər.
- **Kənar qat (WAF/reverse proxy):** Cloudflare, Nginx `limit_req` kimi
  alətlər kütləvi trafiki tətbiqə çatmadan kəsə bilər — tətbiq daxili
  limitin tamamlayıcısıdır, əvəzedicisi deyil.

### 6.6 Dürüst texniki məhdudiyyətlər

| Məhdudiyyət | Təsir | Production tövsiyəsi |
|---|---|---|
| Yaddaşda saxlanılan vəziyyət (Python dict, in-memory) | Çox-instanslı mühitdə hər instans öz sayğacını ayrı saxlayır, proses yenidən başlayanda sıfırlanır | Paylaşılan store (**Redis** və s.) |
| Sadə challenge (bu layihədə yoxdur, konseptualdır) | Real CAPTCHA/reCAPTCHA inteqrasiyası tələb edir, bu demo onu kod səviyyəsində icra etmir | reCAPTCHA/hCaptcha və ya WebAuthn step-up |
| Lokal HTTP test (TLS yoxdur) | `Secure` cookie bayrağı yalnız real HTTPS-də effektivdir; testlər `http://127.0.0.1` üzərindədir | Production-da məcburi TLS (HSTS) |
| `request.remote_addr` | Reverse-proxy arxasında bütün trafik eyni IP-dən görünə bilər | Yalnız etibarlı proxy-dən `X-Forwarded-For` oxu |

**Nəticə:** Hücumçunun dəqiqədə 1000 cəhdi artıq ilk bir neçə saniyədən
sonra praktiki olaraq dayandırılır (həm ardıcıl, həm paralel göndərilsə
belə), lakin passphrase-ini 2 dəfə səhv yazan real istifadəçi heç bir
əlavə maneə ilə qarşılaşmır. Bu, `tests/test_hardened_flow.py`
faylındakı "V3", "V3b" və "V3c" testləri ilə ölçülmüş rəqəmlərlə
(cəhd/saniyə, paralel sorğu nəticəsi) ayrı-ayrılıqda sübut olunub.

[⬆ Mündəricata qayıt](#mündəricat)

---

## 7. Yoxlama Nəticələrinin Yekunu

`tests/run_full_audit.py` tək əmrlə hər iki buildi sınayır və bu
formatda ASCII cədvəl çap edir (canlı çıxış: `evidence/summary.txt`):

```
=== SUMMARY ===
+----+--------------------------------------------------+----------+--------------+--------------+
| ID | Finding                                          | Risk     | Insecure App | Hardened App |
+----+--------------------------------------------------+----------+--------------+--------------+
| V1 | SQL Injection ile autentifikasiyanin yan kechil… | Critical | EXPLOITABLE  | MITIGATED    |
| V2 | Passphrase-lerin duzsuz SHA-1 ile saxlanmasi     | High     | EXPLOITABLE  | MITIGATED    |
| V3 | Cehd meheduyyetinin (rate limiting) olmamasi     | High     | EXPLOITABLE  | MITIGATED    |
| V4 | Hesab movcudlugunun ifshasi (user enumeration)   | Medium   | EXPLOITABLE  | MITIGATED    |
| V5 | Reflected XSS (cehd edilen handle-in HTML-e ech… | Medium   | EXPLOITABLE  | MITIGATED    |
| V6 | Zeif sessiya idaresi (fixation / teximinedilen … | Medium   | EXPLOITABLE  | MITIGATED    |
| V7 | Achiq yonlendirme (open redirect) 'next' parame… | Medium   | EXPLOITABLE  | MITIGATED    |
| V8 | Login CSRF (Origin/Sec-Fetch-Site yoxlamasinin … | Low      | EXPLOITABLE  | MITIGATED    |
| V9 | Tehlukesizlik header-lerinin chatishmazligi      | Low      | EXPLOITABLE  | MITIGATED    |
+----+--------------------------------------------------+----------+--------------+--------------+

Insecure build: 9/9 tapinti EXPLOITABLE kimi tesdiqlendi.
Hardened build: 9/9 tapinti MITIGATED kimi tesdiqlendi.
```

| Test faylı | Build | Ssenari sayı | Nəticə |
|---|---|:--:|:--:|
| `tests/test_insecure_flow.py` | Insecure | 13 | ✅ **13/13** — bütün V1–V9 sübut olundu |
| `tests/test_hardened_flow.py` | Hardened | 18 | ✅ **18/18** — bütün FIX-1–FIX-9 təsdiqləndi (ölçülmüş rəqəmlərlə) |
| `tests/run_full_audit.py` | Hər ikisi | 9+9 | ✅ **9/9 EXPLOITABLE → 9/9 MITIGATED** |

[⬆ Mündəricata qayıt](#mündəricat)

---

## 8. Repozitoriya Strukturu

```
NVPL-Login-Audit/
├── README.md                      bu fayl
├── build_report_pdf.py            PDF hesabat generator-u
├── MalikAsgarzada_NVPL_Cyber.pdf   yaradilmish PDF hesabat
│
├── app/
│   ├── intern_portal_insecure.py  V1..V9 bilerekden saxlanilan build
│   ├── intern_portal_hardened.py  duzeldilmish build (+ AttemptThrottle)
│   ├── requirements.txt
│   ├── Dockerfile                 (istege bagli)
│   └── docker-compose.yml         (istege bagli)
│
├── tests/
│   ├── local_harness.py           ortaq test komekchisi (yalniz 127.0.0.1/::1)
│   ├── vulnerabilities_catalog.py V1..V9 metadatasi + CVSS hesablamasi
│   ├── test_insecure_flow.py      zeifliklerin subutu    -> evidence/
│   ├── test_hardened_flow.py      duzelishlerin tesdiqi  -> evidence/
│   ├── run_full_audit.py          HER IKISINI ishe salir + === SUMMARY ===
│   ├── build_evidence_json.py     evidence/vulnerabilities_report.json
│   └── capture_screenshots.py     Playwright skrinshotlari -> evidence/
│
├── fixes/
│   ├── v1_sql_injection.py
│   ├── v2_weak_hashing.py
│   ├── v3_rate_limiting.py
│   ├── v4_user_enumeration.py
│   ├── v5_reflected_xss.py
│   ├── v6_session_management.py
│   ├── v7_open_redirect.py
│   ├── v8_login_csrf.py
│   └── v9_security_headers.py
│
└── evidence/
    ├── vulnerabilities_report.json
    ├── insecure_build_transcript.txt
    ├── hardened_build_transcript.txt
    ├── summary.txt
    └── shot_01..07_*.png
```

[⬆ Mündəricata qayıt](#mündəricat)

---

## 9. Məhdudiyyətlər

- Bu, təhsil/qiymətləndirmə məqsədli, qəsdən sadələşdirilmiş bir lab
  mühitidir; production-level sessiya store-u (Redis), real CAPTCHA/MFA
  inteqrasiyası kimi elementlər kodda deyil, yalnız
  [§6.6](#66-dürüst-texniki-məhdudiyyətlər)-də konseptual olaraq izah
  olunub.
- `AttemptThrottle` və sessiya cədvəli yaddaşda saxlanılır; proses
  yenidən başlayanda sıfırlanır.
- Bütün testlər `http://127.0.0.1` (TLS-siz) üzərindədir; `Secure`
  cookie bayrağı yalnız real HTTPS mühitində tam effektivdir.
- Bütün yoxlamalar sırf lokal, müvəqqəti SQLite bazası üzərindədir;
  real istifadəçi məlumatı ehtiva etmir.

[⬆ Mündəricata qayıt](#mündəricat)

---

## 10. Hüquqi və Etik Qaydalar

- Bütün kod, skript və testlər **yalnız lokal test mühitində
  (127.0.0.1 / localhost / ::1)** işləyir və işləmək üçün yazılıb. Hər
  iki Flask tətbiqi `before_request` səviyyəsində `Host` başlığını
  yoxlayır; `tests/local_harness.py` isə `ALLOWED_HOSTS` siyahısından
  kənar hər hədəfə qoşulma cəhdini `ScopeViolation` ilə dayandırır.
- Heç bir xarici sayta, ictimai domenə və ya icazəsiz hədəfə heç bir
  sorğu və ya skan göndərilmir. V7 (open redirect) və V8 (CSRF)
  testlərində istifadə olunan `https://example-offsite.invalid/...`
  ünvanı HEÇ VAXT faktiki çağırılmır — test yalnız serverin qaytardığı
  HTTP başlıqlarını oxuyur.
- Bütün istifadəçi adları/passphrase-ləri uydurmadır, real heç kimlə
  əlaqəli deyil. Başqa heç bir şəxsin işi kopyalanmayıb; "Intern Access
  Portal" ssenarisi, bütün dəyişən/sinif adları (`AttemptThrottle`,
  `ThrottleVerdict`, `local_harness` və s.) və kod məntiqi sıfırdan bu
  tapşırıq üçün yazılıb.
- Cəhd məhdudiyyəti testi (V3) şüurlu şəkildə az sayda (25 və ya 10)
  ardıcıl sorğu ilə məhdudlaşdırılıb.
- Nəticə: bu, müəllifin özü tərəfindən sıfırdan qurulmuş və işə
  salınmış bir lokal lab mühitinin öz-özünü yoxlamasıdır.

[⬆ Mündəricata qayıt](#mündəricat)
