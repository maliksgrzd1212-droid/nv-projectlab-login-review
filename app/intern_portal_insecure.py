"""NVPL Login Audit -- INSECURE build of the "Intern Access Portal".

Bu fayl NV ProjectLab-in daxili tedris mehsulu olan qondarma "Intern
Access Portal" login axinini simulyasiya edir. Butun hesablar ve
melumatlar uydurmadir, hech bir real sheksle elaqesi yoxdur. Tetbiq
yalniz 127.0.0.1 / localhost uzerinde ishlemek ucun yazilib (`_guard_host`
funksiyasi her sorguda bunu teyid edir).

Bu buildde DOQQUZ zeiflik qesden saxlanilib (V1..V9, bax README.md):
  V1  SQL Injection ilə autentifikasiyanın yan keçilməsi
        -> /portal/login, 'handle' sahəsi
  V2  Passphrase-lərin duzsuz SHA-1 hash ilə saxlanması
        -> interns.secret_hash
  V3  Brute-force / rate-limit qorunmasının olmaması
        -> /portal/login
  V4  İstifadəçi hesablarının aşkarlanması (User Enumeration)
        -> fərqli xəta mətnləri
  V5  Reflected XSS: istifadəçi daxiletməsinin escape edilməməsi
        -> bildiriş panelində 'attempted'
  V6  Zəif sessiya idarəsi və cookie bayraqlarının olmaması
        -> portal_sid cookie
  V7  Yoxlanılmayan next parametri ilə açıq yönləndirmə (Open Redirect)
        -> /portal/login, 'next' sahəsi
  V8  Login CSRF (Origin yoxlamasının olmaması)
        -> POST /portal/login
  V9  Brauzer təhlükəsizlik header-lərinin olmaması
        -> bütün HTTP cavabları
"""
import argparse
import hashlib
import os
import sqlite3
import tempfile

from flask import Flask, abort, redirect, render_template_string, request

# Yalniz lokal demo ucun uydurma hesablar
ROSTER = [
    # (handle, passphrase, vezife)
    ("coordinator", "Coord-2024!", "coordinator"),
    ("mentor.aliyev", "MentorKey77", "mentor"),
    ("mentor.quliyev", "MentorKey77", "mentor"),   # eyni passphrase -> V2 subutu
    ("intern.07", "Welcome2024", "intern"),
]

PAGE = """<!doctype html><html lang="az"><head><meta charset="utf-8">
<title>Intern Access Portal -- INSECURE build</title><style>
body{font-family:"Helvetica Neue",Arial,sans-serif;background:#241b17;margin:0;padding:48px}
.panel{max-width:460px;margin:auto;background:#fff;border-radius:14px;padding:30px;
       border-left:10px solid #b8420f;box-shadow:0 6px 18px rgba(0,0,0,.25)}
input{display:block;width:100%;box-sizing:border-box;padding:11px;margin:6px 0 16px;
      border:1px solid #c7c2bd;border-radius:8px}
button{background:#b8420f;color:#fff;border:0;padding:11px 24px;border-radius:8px;font-weight:600}
.notice{background:#fbe3d4;padding:11px;border-radius:8px;word-break:break-all}
small{color:#8a817c}</style></head><body><div class="panel">
<h2>Intern Access Portal</h2>
<small>INSECURE build -- yalniz 127.0.0.1 lab mühiti</small>
{% if notice %}<p class="notice">{{ notice }}</p>{% endif %}
{% if attempted %}<p class="notice">Cehd edilen hesab kodu: {{ attempted|safe }}</p>{% endif %}
{% if handle %}
  <p>Salam, <b>{{ handle }}</b> ({{ role }})</p>
  <form method="post" action="/portal/logout"><button>Chixish</button></form>
{% else %}
  <form method="post" action="/portal/login">
    <input type="hidden" name="next" value="{{ next_url }}">
    <label>Istifadechi kodu (handle)<input name="handle" autocomplete="off"></label>
    <label>Passphrase<input name="passphrase" type="password"></label>
    <button>Daxil ol</button>
  </form>
{% endif %}
</div></body></html>"""


def _legacy_digest(text):
    # V2: duzsuz, kriptoqrafik olaraq zeif hash
    return hashlib.sha1(text.encode()).hexdigest()


def _seed_database(path):
    con = sqlite3.connect(path)
    with con:
        con.execute("DROP TABLE IF EXISTS interns")
        con.execute("CREATE TABLE interns(id INTEGER PRIMARY KEY, handle TEXT UNIQUE,"
                    " secret_hash TEXT, role TEXT)")
        con.executemany("INSERT INTO interns(handle,secret_hash,role) VALUES(?,?,?)",
                        [(h, _legacy_digest(p), r) for h, p, r in ROSTER])
    con.close()


def build_app(db_path):
    _seed_database(db_path)
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    live_sessions = {}
    sequence_box = {"next": 7000}   # V6: ardicil, teximinedilen

    @app.before_request
    def _guard_host():
        if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
            abort(400)
        # V8: `Origin` basligi HECH VAXT yoxlanilmir -- POST /portal/login
        # istenilen xarici sehifeden cross-site formla chagirila biler
        # (login CSRF). V9: hech bir tehlukesizlik basligi elave olunmur
        # (bax: bu faylda `after_request` hook-unun olmamasi).

    def render(status=200, **ctx):
        ctx.setdefault("next_url", request.args.get("next", "/portal/dashboard"))
        return render_template_string(PAGE, **ctx), status

    @app.get("/portal/login")
    def login_form():
        return render()

    @app.post("/portal/login")
    def login_submit():
        handle = request.form.get("handle", "")
        passphrase = request.form.get("passphrase", "")
        con = sqlite3.connect(db_path)
        try:
            # V1: handle birbasha SQL metnine yapishdirilir
            sql = "SELECT handle, secret_hash, role FROM interns WHERE handle = '%s'" % handle
            row = con.execute(sql).fetchone()
        except sqlite3.Error as exc:
            return render(500, notice="Daxili sorgu xetasi: %s" % exc, attempted=handle)
        finally:
            con.close()

        # V3: cehd sayghaci, gecikme ve ya meheduyyet yoxdur
        if row is None:
            # V4: mevcud olmayan/mevcud hesab ucun fergli metnler (enumeration)
            # V5: `attempted` deyeri |safe ile HTML-e echo olunur (reflected XSS)
            return render(401, notice="Bele bir intern hesabi tapilmadi", attempted=handle)
        if _legacy_digest(passphrase) != row[1]:
            return render(401, notice="Passphrase sehvdir", attempted=handle)       # V4, V5

        # V6: brauzerden gelen sid oldugu kimi qebul edilir (fixation)
        sid = request.cookies.get("portal_sid")
        if not sid:
            sequence_box["next"] += 1
            sid = "intern-sess-%d" % sequence_box["next"]
        live_sessions[sid] = (row[0], row[2])

        # V7: `next` parametri hech bir yoxlama olmadan Location-a qoyulur
        target = request.form.get("next") or "/portal/dashboard"
        response = redirect(target)
        response.set_cookie("portal_sid", sid)   # V6: HttpOnly/Secure/SameSite yoxdur
        return response

    @app.get("/portal/dashboard")
    def dashboard():
        data = live_sessions.get(request.cookies.get("portal_sid", ""))
        if not data:
            return redirect("/portal/login")
        return render(handle=data[0], role=data[1])

    @app.post("/portal/logout")
    def logout():
        response = redirect("/portal/login")
        response.delete_cookie("portal_sid")   # server-deki sessiya qalır
        return response

    return app


def main():
    parser = argparse.ArgumentParser(description="Intern Access Portal -- insecure build")
    parser.add_argument("--port", type=int, default=6161)
    parser.add_argument("--db", default=os.path.join(tempfile.gettempdir(), "intern_portal_insecure.db"))
    args = parser.parse_args()
    host = "0.0.0.0" if os.environ.get("LAB_CONTAINER") == "1" else "127.0.0.1"
    build_app(args.db).run(host=host, port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
