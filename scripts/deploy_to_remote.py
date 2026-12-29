#!/usr/bin/env python3
r"""Deploy WiFi Test Tool source to a Linux Docker host and build/start it.

Requires Python 3 and paramiko (pip install -r scripts/requirements.txt).
Credentials are read from options or environment variables; no secrets are
stored in the repository and local .env files are never uploaded.

Examples:
  WIFI_REMOTE_HOST=192.0.2.10 WIFI_REMOTE_USER=ops \
  WIFI_REMOTE_PASSWORD=... python3 scripts/deploy_to_remote.py \
      --remote-dir /opt/wifi-test-tool --up --smoke

  python3 scripts/deploy_to_remote.py --host 192.0.2.10 --user ops \
      --key ~/.ssh/id_ed25519 --remote-dir /opt/wifi-test-tool --up --smoke
"""
import argparse
import io
import os
import posixpath
import shlex
import subprocess
import sys
import tarfile
import time

try:
    import paramiko
    from paramiko.ssh_exception import AuthenticationException, PasswordRequiredException
except ImportError:
    print("paramiko is required: pip install -r scripts/requirements.txt", file=sys.stderr)
    sys.exit(2)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Directory names excluded at any depth.
EXCLUDE_DIR_NAMES = {
    ".git", ".github", "node_modules", "__pycache__", ".deploy", ".idea", ".vscode",
}
# Excluded only when they are a top-level project entry.
EXCLUDE_TOP_LEVEL_DIRS = {"data", "dist", "bin"}
# Excluded only at this exact project-relative path.
EXCLUDE_REL_DIRS = {"internal/webui/dist"}
EXCLUDE_FILES = {".DS_Store", "Thumbs.db"}
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".cap", ".pcap", ".pcapng", ".tar.gz", ".log")
# Environment variables forwarded to remote docker compose (build + runtime).
ENV_KEYS = (
    "WIFI_GO_MIRROR", "WIFI_NODE_MIRROR", "WIFI_NPM_REGISTRY",
    "WIFI_UBUNTU_IMAGE", "WIFI_GO_VERSION", "WIFI_NODE_VERSION",
    "WIFI_IMAGE", "WIFI_VERSION", "WIFI_REVISION",
    "WIFI_LISTEN", "WIFI_API_TOKEN", "WIFI_AP_IP", "WIFI_AP_DHCP_START", "WIFI_AP_DHCP_END",
    "WIFI_PORTAL_PORT", "TZ",
    "WIFI_DATA_DIR", "WIFI_CAPTURES_DIR", "WIFI_EVIDENCE_DIR", "WIFI_RUN_DIR",
)


def excluded_dir(rel_base, name):
    """Return True when a directory should be pruned from the source archive."""
    if name in EXCLUDE_DIR_NAMES or name.startswith(".codex"):
        return True
    rel = "%s/%s" % (rel_base, name) if rel_base else name
    return rel in EXCLUDE_TOP_LEVEL_DIRS or rel in EXCLUDE_REL_DIRS


def local_revision():
    """Return the local git short revision, or an empty string outside git."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            universal_newlines=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def default_base_url():
    """Build the default remote base URL, taking the port from WIFI_LISTEN."""
    explicit = os.environ.get("WIFI_REMOTE_BASE_URL", "").strip()
    if explicit:
        return explicit
    port = "18080"
    listen = os.environ.get("WIFI_LISTEN", "").strip()
    candidate = ""
    if listen:
        if ":" in listen:
            candidate = listen.rpartition(":")[2].strip()
        elif listen.isdigit():
            candidate = listen
    if candidate.isdigit() and 0 < int(candidate) < 65536:
        port = candidate
    return "http://127.0.0.1:%s" % port


def build_archive():
    """Pack the project source, excluding VCS data, local env files and large artifacts."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for base, dirs, files in os.walk(ROOT):
            rel_base = os.path.relpath(base, ROOT)
            rel_base_norm = "" if rel_base == "." else rel_base.replace(os.sep, "/")
            dirs[:] = [d for d in sorted(dirs) if not excluded_dir(rel_base_norm, d)]
            for name in sorted(files):
                is_env_secret = name.startswith(".env") and name != ".env.example"
                if name in EXCLUDE_FILES or is_env_secret or name.endswith(EXCLUDE_SUFFIXES):
                    continue
                full = os.path.join(base, name)
                rel = os.path.relpath(full, ROOT)
                arc = rel.replace(os.sep, "/")
                info = tf.gettarinfo(full, arc)
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                if info.isreg():
                    with open(full, "rb") as fh:
                        tf.addfile(info, fh)
                else:
                    tf.addfile(info)
    buf.seek(0)
    return buf.getvalue()


def run(ssh, command, timeout=None, echo=True):
    stdin, stdout, stderr = ssh.exec_command(command, timeout=timeout, get_pty=False)
    out_chunks = []
    err_chunks = []
    chan = stdout.channel
    while True:
        if chan.recv_ready():
            data = chan.recv(65536)
            text = data.decode("utf-8", "replace")
            out_chunks.append(text)
            if echo:
                sys.stdout.write(text)
                sys.stdout.flush()
        if chan.recv_stderr_ready():
            data = chan.recv_stderr(65536)
            text = data.decode("utf-8", "replace")
            err_chunks.append(text)
            if echo:
                sys.stderr.write(text)
                sys.stderr.flush()
        if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
            break
        time.sleep(0.05)
    code = chan.recv_exit_status()
    return code, "".join(out_chunks), "".join(err_chunks)


def load_private_key(path, passphrase):
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key_file(path, password=passphrase)
        except PasswordRequiredException:
            raise SystemExit("SSH key is encrypted; set WIFI_REMOTE_KEY_PASSPHRASE or use --password")
        except Exception:
            continue
    raise SystemExit("failed to load SSH private key: %s" % path)


def env_prefix():
    parts = []
    for key in ENV_KEYS:
        value = os.environ.get(key)
        if value:
            parts.append("%s=%s" % (key, shlex.quote(value)))
    return (" ".join(parts) + " ") if parts else ""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default=os.environ.get("WIFI_REMOTE_HOST", ""),
                        help="remote host (or WIFI_REMOTE_HOST)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("WIFI_REMOTE_PORT", "22")),
                        help="SSH port (default 22, or WIFI_REMOTE_PORT)")
    parser.add_argument("--user", default=os.environ.get("WIFI_REMOTE_USER", ""),
                        help="SSH user (or WIFI_REMOTE_USER)")
    parser.add_argument("--password", default=os.environ.get("WIFI_REMOTE_PASSWORD", ""),
                        help="SSH password (or WIFI_REMOTE_PASSWORD)")
    parser.add_argument("--key", default=os.environ.get("WIFI_REMOTE_KEY", ""),
                        help="SSH private key path (or WIFI_REMOTE_KEY); "
                             "without --password/--key the SSH agent and default keys are tried")
    parser.add_argument("--known-hosts", default=os.environ.get("WIFI_REMOTE_KNOWN_HOSTS", ""),
                        help="known_hosts file enabling strict host-key checking with RejectPolicy "
                             "(loads system known_hosts plus this file; or WIFI_REMOTE_KNOWN_HOSTS). "
                             "When omitted, unknown host keys are accepted as before")
    parser.add_argument("--remote-dir", default=os.environ.get("WIFI_REMOTE_DIR", "/opt/wifi-test-tool"),
                        help="remote deployment directory (default /opt/wifi-test-tool, or WIFI_REMOTE_DIR)")
    parser.add_argument("--base-url", default=default_base_url(),
                        help="remote health/smoke base URL (default http://127.0.0.1:<port from WIFI_LISTEN or 18080>, "
                             "or WIFI_REMOTE_BASE_URL)")
    parser.add_argument("--no-build", action="store_true", help="skip docker compose build")
    parser.add_argument("--up", action="store_true", help="docker compose up -d and wait for health")
    parser.add_argument("--smoke", action="store_true", help="run scripts/smoke.sh after --up")
    args = parser.parse_args()

    if not args.host:
        parser.error("--host or WIFI_REMOTE_HOST is required")
    if not args.user:
        parser.error("--user or WIFI_REMOTE_USER is required")
    if not args.remote_dir.startswith("/"):
        parser.error("--remote-dir must be an absolute path")
    if args.smoke and not args.up:
        parser.error("--smoke requires --up")

    if not os.environ.get("WIFI_REVISION"):
        revision = local_revision()
        if revision:
            os.environ["WIFI_REVISION"] = revision

    remote_dir = shlex.quote(args.remote_dir)
    base_url = args.base_url.rstrip("/")

    print("[*] packing source ...")
    archive = build_archive()
    print("[*] source archive: %.1f KiB" % (len(archive) / 1024.0))

    ssh = paramiko.SSHClient()
    if args.known_hosts:
        known_hosts = os.path.expanduser(args.known_hosts)
        if not os.path.isfile(known_hosts):
            raise SystemExit("known_hosts file not found: %s" % args.known_hosts)
        ssh.load_system_host_keys()
        try:
            ssh.load_host_keys(known_hosts)
        except (OSError, paramiko.SSHException) as exc:
            raise SystemExit("failed to load known_hosts %s: %s" % (args.known_hosts, exc))
        ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs = {
        "hostname": args.host,
        "port": args.port,
        "username": args.user,
        "timeout": 15,
        "banner_timeout": 15,
        "auth_timeout": 15,
    }
    if args.password:
        connect_kwargs["password"] = args.password
        connect_kwargs["look_for_keys"] = False
        connect_kwargs["allow_agent"] = False
    elif args.key:
        connect_kwargs["pkey"] = load_private_key(
            os.path.expanduser(args.key), os.environ.get("WIFI_REMOTE_KEY_PASSPHRASE") or None)
        connect_kwargs["look_for_keys"] = False
        connect_kwargs["allow_agent"] = False
    else:
        connect_kwargs["look_for_keys"] = True
        connect_kwargs["allow_agent"] = True

    try:
        ssh.connect(**connect_kwargs)
    except AuthenticationException as exc:
        raise SystemExit("SSH authentication failed: %s (provide --password/--key or configure SSH keys)" % exc)
    except paramiko.SSHException as exc:
        raise SystemExit("SSH connection failed: %s" % exc)

    try:
        code, _, _ = run(ssh, "mkdir -p %s/.deploy" % remote_dir)
        if code != 0:
            raise SystemExit("failed to create remote directory")

        print("[*] uploading source ...")
        sftp = ssh.open_sftp()
        try:
            sftp.putfo(io.BytesIO(archive), posixpath.join(args.remote_dir, ".deploy", "source.tgz"))
        finally:
            sftp.close()

        code, out, _ = run(
            ssh,
            "if [ -f %s/.env ]; then echo yes; fi" % remote_dir,
            echo=False,
        )
        env_file = " --env-file .env" if code == 0 and out.strip() == "yes" else ""
        compose = "docker compose -f deploy/docker/docker-compose.yml" + env_file
        prefix = env_prefix()
        code, _, _ = run(
            ssh,
            "set -eu; cd %s; "
            "tar -tzf .deploy/source.tgz >/dev/null; "
            "if tar -tzf .deploy/source.tgz | grep -Eq '(^/|(^|/)\\.\\.(/|$))'; then "
            "echo 'unsafe archive member path' >&2; exit 1; fi; "
            "rm -rf web internal cmd scripts deploy docs; "
            "tar --no-same-owner --no-same-permissions -xzf .deploy/source.tgz; "
            "chmod +x deploy/docker/entrypoint.sh scripts/*.sh scripts/*.py; "
            "echo extracted" % remote_dir,
        )
        if code != 0:
            raise SystemExit("extract failed")

        if not args.no_build:
            print("[*] docker compose build ...")
            code, _, _ = run(
                ssh,
                "cd %s && %s%s build" % (remote_dir, prefix, compose),
                timeout=None,
            )
            if code != 0:
                raise SystemExit("docker build failed")

        if args.up:
            print("[*] docker compose up -d ...")
            code, _, _ = run(ssh, "cd %s && %s%s up -d" % (remote_dir, prefix, compose))
            if code != 0:
                raise SystemExit("docker compose up failed")
            run(ssh, "cd %s && %s%s ps" % (remote_dir, prefix, compose))
            print("[*] waiting for health ...")
            deadline = time.time() + 120
            healthy = False
            health_url = base_url + "/api/v1/health"
            while time.time() < deadline:
                code, out, _ = run(
                    ssh,
                    "curl -fsS -m 3 %s || true" % shlex.quote(health_url),
                    echo=False,
                )
                if '"status":"ok"' in out:
                    healthy = True
                    print("[ok] health: " + out.strip())
                    break
                time.sleep(2)
            if not healthy:
                run(ssh, "docker logs --tail 80 wifi-test-tool || true")
                raise SystemExit("service did not become healthy")
            run(ssh, "curl -fsS -m 5 %s | head -c 600; echo" % shlex.quote(base_url + "/api/v1/system"))
            if args.smoke:
                print("[*] running smoke test ...")
                code, _, _ = run(ssh, "cd %s && bash scripts/smoke.sh %s" % (remote_dir, shlex.quote(base_url)))
                if code != 0:
                    raise SystemExit("smoke test failed")
    finally:
        ssh.close()
    print("[done]")


if __name__ == "__main__":
    main()
