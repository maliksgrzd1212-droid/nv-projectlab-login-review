"""Butun test skriptleri ucun ortaq lokal test kömekchisi.

Yalniz 127.0.0.1 unvaninda, bu layihenin özünün ishe saldigi müveqqeti
proseslere HTTP sorgulari gonderir. `ALLOWED_HOSTS`-dan kenar hech bir
hedefe qoshulma icazesi yoxdur -- `Server.request()` hər chagirishda
bunu tesdiqleyir.
"""
import contextlib
import hashlib
import http.client
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.join(ROOT, "app")
EVIDENCE_DIR = os.path.join(ROOT, "evidence")
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
sys.dont_write_bytecode = True


class ScopeViolation(RuntimeError):
    """Test harness `ALLOWED_HOSTS`-dan kenar hedefe qoshulmaga chalishanda qaldirilir."""


def _free_tcp_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@contextlib.contextmanager
def spin_up(script_name):
    """Verilen Flask skriptini bosh portda, muveqqeti SQLite bazasi ile ishe salir."""
    port = _free_tcp_port()
    with tempfile.TemporaryDirectory() as workdir:
        log_file = os.path.join(workdir, "server.log")
        db_file = os.path.join(workdir, "lab.db")
        with open(log_file, "w") as handle:
            proc = subprocess.Popen(
                [sys.executable, "-B", os.path.join(APP_DIR, script_name),
                 "--port", str(port), "--db", db_file],
                stdout=handle, stderr=subprocess.STDOUT,
                env={k: v for k, v in os.environ.items() if k != "LAB_CONTAINER"})
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(open(log_file).read())
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Tetbiq vaxtinda ayaga qalxmadi: " + script_name)
            yield Server(port, db_file)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


class Server:
    def __init__(self, port, db_path):
        self.port = port
        self.db_path = db_path

    def request(self, method, path, form=None, cookies=None, extra_headers=None, host="127.0.0.1"):
        if host not in ALLOWED_HOSTS:
            raise ScopeViolation("Yalniz lokal hostlara icaze var: " + host)
        headers = dict(extra_headers or {})
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookies:
            headers["Cookie"] = "; ".join(k + "=" + v for k, v in cookies.items())
        conn = http.client.HTTPConnection(host, self.port, timeout=30)
        try:
            conn.request(method, path, body, headers)
            res = conn.getresponse()
            return Exchange(method, path, host, self.port, headers, body,
                            res.status, res.getheaders(), res.read().decode())
        finally:
            conn.close()

    def attempt_login(self, handle, passphrase, next_url=None, **kw):
        form = {"handle": handle, "passphrase": passphrase}
        if next_url is not None:
            form["next"] = next_url
        return self.request("POST", "/portal/login", form, **kw)


class Exchange:
    def __init__(self, method, path, host, port, req_headers, req_body, status, headers, text):
        self.method, self.path, self.host, self.port = method, path, host, port
        self.req_headers, self.req_body = req_headers, req_body
        self.status, self.headers, self.text = status, headers, text

    def header(self, name):
        return next((v for k, v in self.headers if k.lower() == name.lower()), None)

    def cookie(self, name):
        for key, value in self.headers:
            if key.lower() != "set-cookie":
                continue
            cname, _, rest = value.split(";")[0].partition("=")
            if cname == name:
                return rest
        return None

    def notice_text(self):
        if 'class="notice">' not in self.text:
            return ""
        return self.text.split('class="notice">')[1].split("</p>")[0]

    def as_transcript(self):
        lines = ["> " + self.method + " " + self.path + " HTTP/1.1",
                "> Host: " + self.host + ":" + str(self.port)]
        lines += ["> " + k + ": " + v for k, v in self.req_headers.items()]
        if self.req_body:
            lines += [">", "> " + self.req_body]
        lines.append("< HTTP/1.1 " + str(self.status))
        keep = ("location", "set-cookie", "retry-after")
        lines += ["< " + k + ": " + v for k, v in self.headers if k.lower() in keep]
        if self.notice_text():
            lines.append("< [panel bildirishi] " + self.notice_text())
        return "\n".join(lines)


class EvidenceLog:
    """Terminal chixishini ve evidence/<fayl> faylini eyni anda doldurur."""

    def __init__(self, filename, heading):
        os.makedirs(EVIDENCE_DIR, exist_ok=True)
        self.target_path = os.path.join(EVIDENCE_DIR, filename)
        self._buffer = []
        self._results = []
        self.write(heading)
        self.write("Tarix: " + time.strftime("%Y-%m-%d %H:%M:%S %z"))
        self.write("Hedef dairesi: yalniz 127.0.0.1 / localhost (lokal lab)")

    def write(self, text=""):
        print(text)
        self._buffer.append(text)

    def heading(self, title):
        self.write("\n" + "-" * 74)
        self.write(title)
        self.write("-" * 74)

    def assert_case(self, vuln_id, label, condition, note=""):
        status = "KECHDI" if condition else "ALINMADI"
        self.write("[%s] %s%s" % (status, label, (" -- " + note) if note else ""))
        self._results.append({"vuln": vuln_id, "label": label, "passed": bool(condition), "note": note})

    def per_finding(self):
        """Her 'V<n>' ID-si ucun o ID-ye aid BUTUN yoxlamalarin PASS olub-olmadigini qaytarir."""
        status = {}
        for item in self._results:
            vid = item["vuln"]
            status[vid] = status.get(vid, True) and item["passed"]
        return status

    def finish(self, write_file=True):
        passed = sum(item["passed"] for item in self._results)
        total = len(self._results)
        self.heading("NETICE: %d/%d yoxlama ugurla kechdi" % (passed, total))
        if write_file:
            with open(self.target_path, "w", encoding="utf-8") as handle:
                handle.write("\n".join(self._buffer) + "\n")
        return 0 if total and passed == total else 1
