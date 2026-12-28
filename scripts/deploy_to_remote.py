#!/usr/bin/env python3
"""Deploy WiFi Test Tool source to a Linux Docker host and build/start it.

Requires paramiko (pip install paramiko). Credentials are read from options or
environment variables; no secrets are stored in the repository.

Example:
  WIFI_REMOTE_PASSWORD=... python scripts/deploy_to_remote.py \
      --host 192.168.100.247 --user emba \
      --remote-dir /home/emba/workspace/WIFI_Test_Tool \
      --frag-tar ../Fragattacks/docker_image/fragattacks.tar.gz --up
"""
import argparse
import io
import os
import stat
import sys
import tarfile
import time

try:
    import paramiko
except ImportError:
    print("paramiko is required: pip install paramiko", file=sys.stderr)
    sys.exit(2)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCLUDE_DIRS = {".git", "node_modules", "dist", "bin", "data", ".deploy", "__pycache__", "vm", ".idea", ".vscode"}
EXCLUDE_FILES = {".DS_Store", "Thumbs.db"}


def build_archive():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for base, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in sorted(dirs) if d not in EXCLUDE_DIRS and not d.startswith(".codex")]
            rel_base = os.path.relpath(base, ROOT)
            if rel_base.startswith("web" + os.sep + "node_modules"):
                continue
            for name in sorted(files):
                if name in EXCLUDE_FILES or name.endswith((".pyc", ".pyo")):
                    continue
                full = os.path.join(base, name)
                rel = os.path.relpath(full, ROOT)
                if rel.startswith("deploy" + os.sep + "vm" + os.sep):
                    continue
                if rel.startswith("internal" + os.sep + "webui" + os.sep + "dist" + os.sep) and name != ".gitkeep":
                    continue
                if name.endswith((".cap", ".pcap", ".tar.gz", ".qcow2")):
                    continue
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


def upload(ssh, local_path, remote_path):
    sftp = ssh.open_sftp()
    try:
        sftp.put(local_path, remote_path, callback=lambda done, total: None)
    finally:
        sftp.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default=os.environ.get("WIFI_REMOTE_HOST", "192.168.100.247"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("WIFI_REMOTE_PORT", "22")))
    parser.add_argument("--user", default=os.environ.get("WIFI_REMOTE_USER", "emba"))
    parser.add_argument("--password", default=os.environ.get("WIFI_REMOTE_PASSWORD", ""))
    parser.add_argument("--remote-dir", default="/home/emba/workspace/WIFI_Test_Tool")
    parser.add_argument("--frag-tar", default="", help="legacy fragattacks.tar.gz to upload and load if fragattacks:1.0 is missing")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--up", action="store_true", help="docker compose up -d and wait for health")
    args = parser.parse_args()

    if not args.password:
        print("missing password: pass --password or set WIFI_REMOTE_PASSWORD", file=sys.stderr)
        sys.exit(2)

    print("[*] packing source ...")
    archive = build_archive()
    print("[*] source archive: %.1f KiB" % (len(archive) / 1024.0))

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(args.host, port=args.port, username=args.user, password=args.password, timeout=15)
    try:
        code, _, _ = run(ssh, "mkdir -p '%s/.deploy'" % args.remote_dir)
        if code != 0:
            raise SystemExit("failed to create remote directory")

        print("[*] uploading source ...")
        sftp = ssh.open_sftp()
        sftp.putfo(io.BytesIO(archive), "%s/.deploy/source.tgz" % args.remote_dir)
        sftp.close()

        code, _, _ = run(
            ssh,
            "set -eu; cd '%s'; rm -rf web internal cmd scripts deploy/docker deploy/wordlists docs; "
            "tar --no-same-owner --no-same-permissions -xzf .deploy/source.tgz; "
            "chmod +x deploy/docker/entrypoint.sh scripts/*.sh scripts/*.py deploy/docker/fragagent/init.sh deploy/docker/fragagent/agent.py; "
            "echo extracted" % args.remote_dir,
        )
        if code != 0:
            raise SystemExit("extract failed")

        if args.frag_tar:
            abs_tar = os.path.abspath(args.frag_tar)
            if not os.path.isfile(abs_tar):
                raise SystemExit("frag tar not found: %s" % abs_tar)
            code, out, _ = run(ssh, "docker image inspect fragattacks:1.0 >/dev/null 2>&1 && echo yes || echo no")
            if "yes" not in out:
                remote_tar = "%s/deploy/vm/fragattacks.tar.gz" % args.remote_dir
                run(ssh, "mkdir -p '%s/deploy/vm'" % args.remote_dir)
                print("[*] uploading %s (%.1f MiB) ..." % (abs_tar, os.path.getsize(abs_tar) / 1024.0 / 1024.0))
                upload(ssh, abs_tar, remote_tar)
                print("[*] docker load ...")
                code, _, _ = run(ssh, "docker load -i '%s'" % remote_tar)
                if code != 0:
                    raise SystemExit("docker load failed")
            else:
                print("[ok] fragattacks:1.0 already loaded")

        if not args.no_build:
            print("[*] docker compose build ...")
            code, _, _ = run(ssh, "cd '%s' && docker compose -f deploy/docker/docker-compose.yml build" % args.remote_dir, timeout=None)
            if code != 0:
                raise SystemExit("docker build failed")

        if args.up:
            print("[*] docker compose up -d ...")
            code, _, _ = run(ssh, "cd '%s' && docker compose -f deploy/docker/docker-compose.yml up -d" % args.remote_dir)
            if code != 0:
                raise SystemExit("docker compose up failed")
            print("[*] waiting for health ...")
            deadline = time.time() + 90
            healthy = False
            while time.time() < deadline:
                code, out, _ = run(ssh, "curl -fsS -m 3 http://127.0.0.1:18080/api/v1/health || true", echo=False)
                if '"status":"ok"' in out:
                    healthy = True
                    print("[ok] health: " + out.strip())
                    break
                time.sleep(2)
            if not healthy:
                run(ssh, "docker logs --tail 60 wifi-test-tool || true")
                raise SystemExit("service did not become healthy")
            run(ssh, "curl -fsS -m 5 http://127.0.0.1:18080/api/v1/system | head -c 600; echo")
    finally:
        ssh.close()
    print("[done]")


if __name__ == "__main__":
    main()
