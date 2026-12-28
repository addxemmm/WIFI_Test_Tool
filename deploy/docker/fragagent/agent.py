#!/usr/bin/env python3
"""WiFi Test Tool - in-VM FragAttacks agent (Python stdlib only).

Runs inside the isolated Linux 5.8 FragAttacks VM. It exposes a small JSON HTTP
API on port 9000 (forwarded to 127.0.0.1 only by QEMU user networking) that the
Go backend uses to list wireless interfaces and execute fragattack.py commands.
"""
import json
import os
import re
import shlex
import signal
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RESEARCH_DIR = "/root/fragattacks/research"
FRAGATTACK_PY = os.path.join(RESEARCH_DIR, "fragattack.py")
AGENT_VERSION = "1.0.0"
MAX_LOG = 1024 * 1024

IFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")
CMD_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_,.\-]+$")

_jobs = {}
_lock = threading.Lock()


def wireless_interfaces():
    """List wireless interfaces from sysfs."""
    result = []
    base = "/sys/class/net"
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return result
    for name in names:
        if not os.path.exists(os.path.join(base, name, "wireless")):
            continue
        mac = ""
        driver = ""
        try:
            with open(os.path.join(base, name, "address")) as fh:
                mac = fh.read().strip()
        except OSError:
            pass
        try:
            link = os.path.join(base, name, "device", "driver")
            driver = os.path.basename(os.path.realpath(link))
        except OSError:
            pass
        result.append({"name": name, "mac": mac, "driver": driver, "type": "managed"})
    return result


def write_client_conf(ssid, psk):
    for value in (ssid, psk):
        if '"' in value or "\\" in value or "\n" in value or "\r" in value:
            raise ValueError("SSID/PSK contains unsupported characters")
    content = (
        "ctrl_interface=wpaspy_ctrl\n"
        "sae_pwe=2\n"
        "network={\n"
        '\tssid="%s"\n'
        '\tpsk="%s"\n'
        "}\n" % (ssid, psk)
    )
    path = os.path.join(RESEARCH_DIR, "client.conf")
    with open(path, "w") as fh:
        fh.write(content)


class Job:
    def __init__(self, job_id, argv, timeout):
        self.id = job_id
        self.argv = argv
        self.timeout = timeout
        self.status = "running"
        self.exit_code = None
        self.error = ""
        self.log = bytearray()
        self.started = time.time()
        self.ended = None
        self.proc = None
        self.stop_requested = False
        self.lock = threading.Lock()

    def append(self, data):
        with self.lock:
            if len(self.log) < MAX_LOG:
                remain = MAX_LOG - len(self.log)
                self.log += data[:remain]

    def chunk_from(self, offset):
        with self.lock:
            total = len(self.log)
            if offset < 0:
                offset = 0
            if offset > total:
                offset = total
            return bytes(self.log[offset:]).decode("utf-8", "replace"), total


def _get_job(job_id):
    with _lock:
        return _jobs.get(job_id)


def _kill_job(job, reason):
    with job.lock:
        if job.status != "running" or job.proc is None:
            if job.status == "running":
                job.status = reason
            return
        job.stop_requested = True
        job.status = reason
        proc = job.proc
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _run_job(job):
    env = os.environ.copy()
    env.update({"PYTHONUNBUFFERED": "1", "TERM": "dumb"})
    try:
        proc = subprocess.Popen(
            job.argv,
            cwd=RESEARCH_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
        job.proc = proc
    except Exception as exc:  # pragma: no cover - defensive
        with job.lock:
            job.status = "failed"
            job.error = "start failed: %s" % exc
            job.ended = time.time()
        return

    timer = threading.Timer(job.timeout, lambda: _kill_job(job, "timeout"))
    timer.daemon = True
    timer.start()
    try:
        while True:
            chunk = proc.stdout.read(4096)
            if not chunk:
                break
            job.append(chunk)
        code = proc.wait()
        with job.lock:
            if job.status == "running":
                job.status = "exited" if code == 0 else "failed"
            job.exit_code = code
            job.ended = time.time()
    except Exception as exc:  # pragma: no cover - defensive
        with job.lock:
            job.status = "failed"
            job.error = str(exc)
            job.ended = time.time()
    finally:
        timer.cancel()
        try:
            proc.kill()
        except Exception:
            pass


def _start_job(req):
    iface = str(req.get("interface", "")).strip()
    if not IFACE_RE.match(iface):
        raise ValueError("invalid interface name")
    available = [item["name"] for item in wireless_interfaces()]
    if iface not in available:
        raise ValueError(
            "interface %s is not a wireless interface inside the VM (available: %s)"
            % (iface, ", ".join(available) if available else "none")
        )
    mode = str(req.get("mode", "")).strip().lower()
    if mode not in ("ap", "sta"):
        raise ValueError("mode must be ap or sta")
    command = str(req.get("command", "")).strip()
    tokens = command.split()
    if not tokens or len(tokens) > 20:
        raise ValueError("invalid command")
    if not CMD_NAME_RE.match(tokens[0]):
        raise ValueError("invalid command name")
    for token in tokens[1:]:
        if not TOKEN_RE.match(token):
            raise ValueError("invalid command token: %s" % token)
    try:
        timeout = int(req.get("timeout_sec", 180))
    except (TypeError, ValueError):
        timeout = 180
    timeout = max(10, min(timeout, 1800))

    argv = ["/usr/bin/python3", "fragattack.py", iface]
    if mode == "ap":
        argv.append("--ap")
    else:
        ssid = str(req.get("ssid", ""))
        psk = str(req.get("psk", ""))
        if not ssid or len(ssid.encode("utf-8")) > 32:
            raise ValueError("STA mode requires a valid SSID")
        if len(psk) < 8 or len(psk) > 63:
            raise ValueError("STA mode requires an 8-63 character PSK")
        write_client_conf(ssid, psk)
    argv.extend(shlex.split(command))
    if not os.path.isfile(FRAGATTACK_PY):
        raise ValueError("fragattack.py is missing inside the VM")

    job = Job(uuid.uuid4().hex[:12], argv, timeout)
    with _lock:
        _jobs[job.id] = job
        if len(_jobs) > 60:
            finished = [j for j in _jobs.values() if j.status != "running"]
            finished.sort(key=lambda j: j.started)
            for old in finished[: max(0, len(_jobs) - 40)]:
                _jobs.pop(old.id, None)
    thread = threading.Thread(target=_run_job, args=(job,), daemon=True)
    thread.start()
    return job.id


class Handler(BaseHTTPRequestHandler):
    server_version = "FragAgent/" + AGENT_VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # silence per-request logging
        return

    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 1 << 20))
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send(
                200,
                {
                    "ok": True,
                    "kernel": os.uname().release,
                    "version": AGENT_VERSION,
                    "fragattack": os.path.isfile(FRAGATTACK_PY),
                },
            )
            return
        if path == "/interfaces":
            self._send(200, {"interfaces": wireless_interfaces()})
            return
        if path == "/jobs":
            with _lock:
                jobs = list(_jobs.values())
            self._send(
                200,
                {
                    "jobs": [
                        {"id": j.id, "status": j.status, "exit_code": j.exit_code}
                        for j in jobs[-50:]
                    ]
                },
            )
            return
        match = re.match(r"^/jobs/([0-9a-f]+)$", path)
        if match:
            job = _get_job(match.group(1))
            if not job:
                self._send(404, {"error": "job not found"})
                return
            offset = 0
            if "?" in self.path:
                query = self.path.split("?", 1)[1]
                for part in query.split("&"):
                    if part.startswith("offset="):
                        try:
                            offset = int(part.split("=", 1)[1])
                        except ValueError:
                            offset = 0
            chunk, total = job.chunk_from(offset)
            with job.lock:
                payload = {
                    "id": job.id,
                    "status": job.status,
                    "exit_code": job.exit_code,
                    "error": job.error,
                    "offset": total,
                    "chunk": chunk,
                }
            self._send(200, payload)
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/run":
            try:
                req = self._read_json()
                job_id = _start_job(req)
            except ValueError as exc:
                self._send(400, {"error": str(exc)})
                return
            except Exception as exc:  # pragma: no cover - defensive
                self._send(500, {"error": str(exc)})
                return
            self._send(202, {"id": job_id})
            return
        match = re.match(r"^/jobs/([0-9a-f]+)/stop$", path)
        if match:
            job = _get_job(match.group(1))
            if not job:
                self._send(404, {"error": "job not found"})
                return
            _kill_job(job, "killed")
            self._send(200, {"stopping": True})
            return
        self._send(404, {"error": "not found"})


def main():
    server = ThreadingHTTPServer(("0.0.0.0", 9000), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
