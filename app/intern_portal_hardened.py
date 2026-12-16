"""NVPL Login Audit -- HARDENED build of the "Intern Access Portal".

Eyni funksionalligi tekrarlayir, lakin app/intern_portal_insecure.py-de
qesden saxlanilan V1..V9 zeifliklerinin hamisi burada aradan qaldirilib.
Yalniz lokal tedris muhitinde (127.0.0.1) ishlemek ucundur.

Duzelishler (FIX-1..FIX-9):
  FIX-1  Parametrleshdirilmish SQL sorgusu
  FIX-2  werkzeug.security (scrypt) ile duzlu, bahali hash
  FIX-3  AttemptThrottle: artan gecikme + choxolchulu (handle/IP) sayghaclar
  FIX-4  Vahid umumi xeta metni + sabit hesablama (timing mudafiesi)
  FIX-5  `attempted` deyeri `|safe` olmadan (avtomatik escape ile) gosterilir
  FIX-6  Tesaduf sessiya token-i, login-de yeniden yaradilma, tehlukesiz cookie
  FIX-7  `next` parametrinin yalniz nisbi yola icazesi (open redirect baglanib)
  FIX-8  POST sorgulari ucun `Origin` basligi yoxlanilir (login CSRF baglanib)
  FIX-9  Tehlukesizlik basliqlari (CSP/X-Frame-Options/s.) elave olunub
"""
import argparse
import collections
import hashlib
import json
import logging
import math
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from flask import Flask, abort, redirect, render_template_string, request
from werkzeug.security import check_password_hash, generate_password_hash

ROSTER = [
    ("coordinator", "Coord-2024!", "coordinator"),
    ("mentor.aliyev", "MentorKey77", "mentor"),
    ("mentor.quliyev", "MentorKey77", "mentor"),
    ("intern.07", "Welcome2024", "intern"),
]
GENERIC_NOTICE = "Hesab kodu ve ya passphrase yanlishdir"
audit_log = logging.getLogger("intern_portal.audit")

PAGE = """<!doctype html><html lang="az"><head><meta charset="utf-8">
<title>Intern Access Portal -- HARDENED build</title><style>
body{font-family:"Helvetica Neue",Arial,sans-serif;background:#13241d;margin:0;padding:48px}
.panel{max-width:460px;margin:auto;background:#fff;border-radius:14px;padding:30px;
       border-left:10px solid #1b7a4a;box-shadow:0 6px 18px rgba(0,0,0,.25)}
input{display:block;width:100%;box-sizing:border-box;padding:11px;margin:6px 0 16px;
      border:1px solid #c7c2bd;border-radius:8px}
button{background:#1b7a4a;color:#fff;border:0;padding:11px 24px;border-radius:8px;font-weight:600}
.notice{background:#e1f3e8;padding:11px;border-radius:8px}
small{color:#8a817c}</style></head><body><div class="panel">
<h2>Intern Access Portal</h2>
<small>HARDENED build -- yalniz 127.0.0.1 lab mühiti</small>
{% if notice %}<p class="notice">{{ notice }}</p>{% endif %}
{% if attempted %}<p class="notice">Cehd edilen hesab kodu: {{ attempted }}</p>{% endif %}
{% if handle %}
  <p>Salam, <b>{{ handle }}</b> ({{ role }})</p>
  <form method="post" action="/portal/logout"><button>Chixish</button></form>
{% else %}
  <form method="post" action="/portal/login">
    <input type="hidden" name="next" value="{{ next_url }}">
    <label>Istifadechi kodu (handle)<input name="handle" autocomplete="username" maxlength="64"></label>
    <label>Passphrase<input name="passphrase" type="password" maxlength="128"></label>
    <button>Daxil ol</button>
  </form>
{% endif %}
</div></body></html>"""


# ------------------------------------------------------------------ FIX-3 muhafize qati
@dataclass
class ThrottleVerdict:
    allowed: bool
    wait_seconds: int = 0
    reason: str = ""


class AttemptThrottle:
    """Hesabi hech vaxt tam kilidlemeden, choxolchulu artan gecikme tetbiq edir."""

    GRACE_FAILURES = 2          # ilk 2 sehv -> gecikme yoxdur
    DELAY_CAP = 45
    HANDLE_WINDOW_LIMIT = 6      # bir handle+IP cutunden sonra uzun gecikme
    IP_WINDOW_SECONDS = 300
    IP_FAILURE_CEIL = 80         # bir IP-den butun hesablara brute-force
    HANDLE_WINDOW_SECONDS = 3600
    HANDLE_FAILURE_CEIL = 60     # bir hesaba chox sayda IP-den (spraying)

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._pair_state = {}                                   # (handle, ip) -> [fails, blocked_until, last]
        self._ip_failures = collections.defaultdict(collections.deque)
        self._handle_failures = collections.defaultdict(collections.deque)
        self._distinct_ips_per_handle = collections.defaultdict(set)
        # "Inflight" sayghaci: eyni (handle, ip) cutune paralel/eyni anda
        # gelen sorgular evaluate()-in hamisini "icaze verilir" netijesi
        # ile kechmesin deye -- hesablanmish, henuz record() ile tesdiqlenmemish
        # cehdleri de derhal sayir. Bu olmasa, N paralel sorgu eyni anda
        # fails=0 gorub hamisi bir-birinden xebersiz icazeni ala biler
        # (klassik "race condition" / TOCTOU problemi).
        self._inflight = collections.Counter()

    def _trim(self, dq, window, now):
        while dq and now - dq[0] > window:
            dq.popleft()
        return len(dq)

    def evaluate(self, handle, ip):
        now = self._clock()
        with self._lock:
            pair_key = (handle, ip)
            fails, blocked_until, _ = self._pair_state.get(pair_key, (0, 0.0, now))
            pending = self._inflight[pair_key]
            if now < blocked_until:
                return ThrottleVerdict(False, math.ceil(blocked_until - now), "pair_backoff")
            if fails + pending > self.GRACE_FAILURES and pending > 0:
                # Artiq ne ise prosesde olan (henuz netijelenmemish) bir
                # cehd var -- bu, eyni cutun paralel sorgusu ola biler,
                # ona gore ehtiyatli davranib eyni anda ikinci cehde icaze
                # vermirik (pessimistic / qabaqcadan sayma).
                return ThrottleVerdict(False, 1, "concurrent_request")

            ip_recent = self._trim(self._ip_failures[ip], self.IP_WINDOW_SECONDS, now)
            if ip_recent >= self.IP_FAILURE_CEIL:
                return ThrottleVerdict(False, 60, "ip_ceiling")

            handle_recent = self._trim(self._handle_failures[handle], self.HANDLE_WINDOW_SECONDS, now)
            if handle_recent >= self.HANDLE_FAILURE_CEIL:
                return ThrottleVerdict(False, 120, "handle_ceiling")

            self._inflight[pair_key] += 1   # cehd rezerv olunur, record() ile sonlanacaq
            return ThrottleVerdict(True)

    def record(self, handle, ip, succeeded):
        now = self._clock()
        with self._lock:
            pair_key = (handle, ip)
            if self._inflight[pair_key] > 0:
                self._inflight[pair_key] -= 1
                if self._inflight[pair_key] == 0:
                    del self._inflight[pair_key]
            if succeeded:
                self._pair_state.pop(pair_key, None)
                return
            fails, _, _ = self._pair_state.get(pair_key, (0, 0.0, now))
            fails += 1
            delay = 0.0
            if fails > self.GRACE_FAILURES:
                delay = min(2 ** (fails - self.GRACE_FAILURES - 1), self.DELAY_CAP)
            self._pair_state[pair_key] = (fails, now + delay, now)

            self._ip_failures[ip].append(now)
            self._handle_failures[handle].append(now)
            self._distinct_ips_per_handle[handle].add(ip)
            if fails == self.HANDLE_WINDOW_LIMIT:
                _audit("alert.repeated_failures", handle=handle, ip=ip, fails=fails)
            if len(self._distinct_ips_per_handle[handle]) == 5:
                _audit("alert.distributed_attempts", handle=handle, distinct_ips=5)
            if len(self._pair_state) > 20000:    # yaddash tavani
                self._pair_state = {k: v for k, v in self._pair_state.items() if now - v[2] < 3600}


def _audit(event, **fields):
    audit_log.warning(json.dumps({"event": event, **fields}, ensure_ascii=False))


def _safe_relative(target):
    """FIX-7: `next` deyerinin yalniz tetbiq daxili, nisbi yol oldugunu teyid edir."""
    if not target:
        return "/portal/dashboard"
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return "/portal/dashboard"
    return target


def _seed_database(path):
    con = sqlite3.connect(path)
    with con:
        con.execute("DROP TABLE IF EXISTS interns")
        con.execute("CREATE TABLE interns(id INTEGER PRIMARY KEY, handle TEXT UNIQUE,"
                    " secret_hash TEXT, role TEXT)")
        con.executemany("INSERT INTO interns(handle,secret_hash,role) VALUES(?,?,?)",
                        [(h, generate_password_hash(p), r) for h, p, r in ROSTER])
    con.close()


def build_app(db_path, throttle=None):
    _seed_database(db_path)
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    throttle = throttle or AttemptThrottle()
    sessions = {}             # sha256(token) -> dict
    lock = threading.Lock()
    IDLE_TIMEOUT, ABSOLUTE_TIMEOUT = 15 * 60, 8 * 3600
    dummy_hash = generate_password_hash(secrets.token_urlsafe(24))

    def token_id(token):
        return hashlib.sha256(token.encode()).hexdigest()

    @app.before_request
    def _guard_host():
        if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
            abort(400)
        # FIX-8: POST sorgulari ucun `Origin` tetbiqin oz host_url-u ile
        # muqayise olunur (login CSRF baglanib)
        origin = request.headers.get("Origin")
        if request.method == "POST" and origin and origin != request.host_url.rstrip("/"):
            abort(403)

    @app.after_request
    def _security_headers(response):
        # FIX-9: tehlukesizlik basliqlari -- MIME-sniffing, clickjacking,
        # kesh sizmasi ve (V5-in elave mudafie qati kimi) skript icrasinin
        # qarshisini alir
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'none'; style-src 'self' 'unsafe-inline'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        return response

    def render(status=200, headers=None, **ctx):
        ctx.setdefault("next_url", _safe_relative(request.args.get("next")))
        body = render_template_string(PAGE, **ctx)
        return app.make_response((body, status, headers or {}))

    @app.get("/portal/login")
    def login_form():
        return render()

    @app.post("/portal/login")
    def login_submit():
        handle = request.form.get("handle", "").strip().lower()
        passphrase = request.form.get("passphrase", "")
        ip = request.remote_addr
        if not (1 <= len(handle) <= 64 and 1 <= len(passphrase) <= 128):
            return render(401, notice=GENERIC_NOTICE)

        verdict = throttle.evaluate(handle, ip)
        if not verdict.allowed:
            _audit("login.throttled", handle=handle, ip=ip, reason=verdict.reason)
            return render(429, {"Retry-After": str(verdict.wait_seconds)},
                         notice="Chox sayda cehd. %d saniye sonra yeniden cehd edin." % verdict.wait_seconds)

        con = sqlite3.connect(db_path)
        try:
            # FIX-1: parametrleshdirilmish sorgu
            row = con.execute("SELECT handle, secret_hash, role FROM interns WHERE handle = ?",
                              (handle,)).fetchone()
        finally:
            con.close()

        # FIX-4: istifadechi tapilmasa belə eyni hesablama icra olunur
        succeeded = row is not None and check_password_hash(row[1], passphrase)
        if not (row is not None):
            check_password_hash(dummy_hash, passphrase)   # vaxt bercesteliyini saxlamaq ucun
        throttle.record(handle, ip, succeeded)

        if not succeeded:
            _audit("login.failed", handle=handle, ip=ip)
            # FIX-5: `attempted` Jinja-nin DEFOLT autoescape-i ile (|safe
            # OLMADAN) gosterilir -- XSS payload-i artiq ICRA olunmur
            return render(401, notice=GENERIC_NOTICE, attempted=handle)

        # FIX-6: hemishe yeni, tesaduf token; kohne cookie legv edilir
        now = time.time()
        with lock:
            old = request.cookies.get("portal_sid")
            if old:
                sessions.pop(token_id(old), None)
            token = secrets.token_urlsafe(32)
            sessions[token_id(token)] = {"handle": row[0], "role": row[2], "created": now, "seen": now}

        # FIX-7: `next` yalniz nisbi yol olduqda qebul edilir
        destination = _safe_relative(request.form.get("next"))
        response = redirect(destination)
        response.set_cookie("portal_sid", token, max_age=ABSOLUTE_TIMEOUT,
                            secure=True, httponly=True, samesite="Strict")
        _audit("login.success", handle=handle, ip=ip)
        return response

    @app.get("/portal/dashboard")
    def dashboard():
        key = token_id(request.cookies.get("portal_sid", ""))
        now = time.time()
        with lock:
            data = sessions.get(key)
            if data and (now - data["seen"] > IDLE_TIMEOUT or now - data["created"] > ABSOLUTE_TIMEOUT):
                del sessions[key]
                data = None
            if data:
                data["seen"] = now
        if not data:
            return redirect("/portal/login")
        return render(handle=data["handle"], role=data["role"])

    @app.post("/portal/logout")
    def logout():
        with lock:
            sessions.pop(token_id(request.cookies.get("portal_sid", "")), None)
        response = redirect("/portal/login")
        response.delete_cookie("portal_sid", secure=True, httponly=True, samesite="Strict")
        return response

    return app


def main():
    parser = argparse.ArgumentParser(description="Intern Access Portal -- hardened build")
    parser.add_argument("--port", type=int, default=6162)
    parser.add_argument("--db", default=os.path.join(tempfile.gettempdir(), "intern_portal_hardened.db"))
    args = parser.parse_args()
    logging.basicConfig(format="%(asctime)s %(name)s %(message)s")
    host = "0.0.0.0" if os.environ.get("LAB_CONTAINER") == "1" else "127.0.0.1"
    build_app(args.db).run(host=host, port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
