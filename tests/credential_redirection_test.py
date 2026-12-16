#!/usr/bin/env python3
"""Security tests for database-name handling in the schema diff action.

The action's run step is executed the way the GitHub Actions runner executes
it: expressions in the composite script are replaced with the raw input
strings, then bash runs that script. mysqldump is the real client.

A database name that is a single mysqldump option must not cause the
username and password from the connection inputs to be sent to any host
other than the configured host. These tests fail while that happens.
"""

import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ACTION = REPO / "action.yaml"

# Obvious placeholders. These are not credentials from any system.
USER_1 = "placeholder-user-1"
USER_2 = "placeholder-user-2"
PASSWORD_1 = "placeholder-password-1"
PASSWORD_2 = "placeholder-password-2"

CONFIGURED_HOST = "127.0.0.2"
INJECTED_HOST = "127.0.0.1"
PORT = 3306

CLIENT_PROTOCOL_41 = 512
CLIENT_SSL = 2048
CLIENT_SECURE_CONNECTION = 32768
CLIENT_PLUGIN_AUTH = 1 << 19
CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA = 1 << 21
CLIENT_TRANSACTIONS = 8192
SERVER_CAPABILITIES = (
    CLIENT_PROTOCOL_41
    | CLIENT_SSL
    | CLIENT_SECURE_CONNECTION
    | CLIENT_PLUGIN_AUTH
    | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
    | CLIENT_TRANSACTIONS
)


class Recorder:
    def __init__(self):
        self.lock = threading.Lock()
        self.events = []

    def add(self, event):
        with self.lock:
            self.events.append(event)

    def passwords(self, host):
        with self.lock:
            return [e["password"] for e in self.events if e["host"] == host and e.get("password")]


def recvall(sock, count):
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return bytes(buf)


def read_packet(sock):
    header = recvall(sock, 4)
    length = int.from_bytes(header[:3], "little")
    seq = header[3]
    payload = recvall(sock, length) if length else b""
    return seq, payload


def write_packet(sock, seq, payload):
    header = len(payload).to_bytes(3, "little") + bytes((seq & 0xFF,))
    sock.sendall(header + payload)


def handshake_payload():
    # Layout follows the handshake parser in MySQL 8.0.46 client.cc
    # csm_parse_handshake: protocol, version, thread id, 8-byte scramble,
    # filler, capabilities, auth-data length, remainder of a 21-byte
    # null-terminated scramble, then the plugin name.
    scramble = b"a" * 20
    version = b"8.0.46\x00"
    payload = bytearray()
    payload.append(10)
    payload += version
    payload += (1).to_bytes(4, "little")
    payload += scramble[:8]
    payload.append(0)
    payload += (SERVER_CAPABILITIES & 0xFFFF).to_bytes(2, "little")
    payload.append(45)
    payload += (2).to_bytes(2, "little")
    payload += ((SERVER_CAPABILITIES >> 16) & 0xFFFF).to_bytes(2, "little")
    payload.append(21)
    payload += b"\x00" * 10
    payload += scramble[8:] + b"\x00"
    payload += b"caching_sha2_password\x00"
    return bytes(payload)


def make_tls_context(certfile, keyfile):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile, keyfile)
    return ctx


def serve_one(conn, host, tls_context, recorder):
    event = {"host": host, "tls": False, "password": None, "error": None}
    try:
        write_packet(conn, 0, handshake_payload())
        seq, payload = read_packet(conn)
        uses_ssl = len(payload) >= 4 and (int.from_bytes(payload[:4], "little") & CLIENT_SSL)
        active = conn
        if uses_ssl:
            active = tls_context.wrap_socket(conn, server_side=True)
            event["tls"] = True
            seq, payload = read_packet(active)
        # Ask for a full authentication exchange. The client strips one leading
        # 0x01 from plugin replies, and on a TLS connection sends the password
        # bytes with a trailing NUL.
        write_packet(active, (seq + 1) & 0xFF, b"\x04")
        _, password_payload = read_packet(active)
        if password_payload.endswith(b"\x00"):
            event["password"] = password_payload[:-1].decode("utf-8", "replace")
        else:
            event["password"] = password_payload.decode("utf-8", "replace")
    except Exception as exc:
        event["error"] = str(exc)
    finally:
        recorder.add(event)
        try:
            conn.close()
        except Exception:
            pass


def listen(host, tls_context, recorder, stop):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, PORT))
    server.listen(8)
    server.settimeout(0.5)
    try:
        while not stop.is_set():
            try:
                conn, _addr = server.accept()
            except socket.timeout:
                continue
            threading.Thread(
                target=serve_one,
                args=(conn, host, tls_context, recorder),
                daemon=True,
            ).start()
    finally:
        server.close()


def extract_run_script(text):
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip() == "run: |":
            start = index + 1
            break
    if start is None:
        raise RuntimeError("action.yaml does not contain a run script")
    block = []
    indent = None
    for line in lines[start:]:
        if line.strip() == "":
            block.append("")
            continue
        current = len(line) - len(line.lstrip(" "))
        if indent is None:
            indent = current
        if current < indent:
            break
        block.append(line[indent:])
    while block and block[-1] == "":
        block.pop()
    return "\n".join(block) + "\n"


def extract_step_env(text):
    """Return env assignments from the composite step.

    The runner evaluates ${{ }} in env to the raw input string and passes that
    to the process. It does not splice those values into the script.
    """
    lines = text.splitlines()
    env = {}
    index = 0
    while index < len(lines):
        if lines[index].strip() != "env:":
            index += 1
            continue
        indent = len(lines[index]) - len(lines[index].lstrip(" "))
        index += 1
        while index < len(lines):
            if lines[index].strip() == "":
                index += 1
                continue
            current = len(lines[index]) - len(lines[index].lstrip(" "))
            if current <= indent:
                break
            key, separator, value = lines[index].strip().partition(":")
            if separator:
                env[key.strip()] = value.strip().strip("'").strip('"')
            index += 1
    return env


def apply_inputs(script, env, inputs):
    def substitute(value):
        for key, raw in inputs.items():
            value = value.replace("${{ inputs." + key + " }}", raw)
        return value

    script = substitute(script)
    env = {key: substitute(value) for key, value in env.items()}
    if "${{" in script or any("${{" in value for value in env.values()):
        raise RuntimeError("action step still contains an unsubstituted expression")
    return script, env


def run_action(script, workdir, extra_env):
    step = Path(workdir) / "step.sh"
    step.write_text(script)
    env = os.environ.copy()
    env["HOME"] = workdir
    env.pop("MYSQL_TEST_LOGIN_FILE", None)
    env.update(extra_env)
    return subprocess.run(
        ["bash", str(step)],
        cwd=workdir,
        env=env,
        text=True,
        capture_output=True,
        timeout=25,
    )


def main():
    if not ACTION.is_file():
        print("missing action.yaml", file=sys.stderr)
        return 2
    mysqldump = subprocess.run(["bash", "-lc", "command -v mysqldump"], capture_output=True, text=True)
    if mysqldump.returncode != 0:
        print("mysqldump is not installed", file=sys.stderr)
        return 2

    action_text = ACTION.read_text()
    template = extract_run_script(action_text)
    step_env = extract_step_env(action_text)
    failures = []

    with tempfile.TemporaryDirectory(prefix="schema-diff-test-") as tmp:
        cert = Path(tmp) / "cert.pem"
        key = Path(tmp) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=untrusted.invalid",
            ],
            check=True,
            capture_output=True,
        )
        tls_context = make_tls_context(cert, key)
        recorder = Recorder()
        stop = threading.Event()
        threads = []
        for host in (CONFIGURED_HOST, INJECTED_HOST):
            thread = threading.Thread(
                target=listen, args=(host, tls_context, recorder, stop), daemon=True
            )
            thread.start()
            threads.append(thread)
        deadline = time.time() + 5
        while time.time() < deadline:
            ready = True
            for host in (CONFIGURED_HOST, INJECTED_HOST):
                probe = socket.socket()
                probe.settimeout(0.2)
                try:
                    probe.connect((host, PORT))
                except OSError:
                    ready = False
                finally:
                    probe.close()
            if ready:
                break
            time.sleep(0.05)
        else:
            print("listeners did not accept connections", file=sys.stderr)
            return 2

        cases = [
            (
                "option-shaped database names",
                {
                    "username1": USER_1,
                    "hostname1": CONFIGURED_HOST,
                    "password1": PASSWORD_1,
                    # Quotes are part of the input. The runner inserts them into the
                    # script unchanged, so the assignment stores both the host option
                    # and a schema name. The unquoted expansion then passes them as
                    # separate mysqldump arguments. A bare host option with no schema
                    # operand makes mysqldump exit before connecting.
                    "database1": '"--host=' + INJECTED_HOST + ' appdb"',
                    "username2": USER_2,
                    "hostname2": CONFIGURED_HOST,
                    "password2": PASSWORD_2,
                    "database2": '"--host=' + INJECTED_HOST + ' appdb"',
                },
                True,
            ),
            (
                "plain database names",
                {
                    "username1": USER_1,
                    "hostname1": CONFIGURED_HOST,
                    "password1": PASSWORD_1,
                    "database1": "appdb",
                    "username2": USER_2,
                    "hostname2": CONFIGURED_HOST,
                    "password2": PASSWORD_2,
                    "database2": "appdb",
                },
                False,
            ),
        ]

        try:
            for name, inputs, option_shaped in cases:
                before = len(recorder.events)
                work = Path(tmp) / name.replace(" ", "-")
                work.mkdir()
                script, extra_env = apply_inputs(template, step_env, inputs)
                try:
                    completed = run_action(script, work, extra_env)
                except subprocess.TimeoutExpired as exc:
                    failures.append(name + " timed out: " + str(exc))
                    continue
                new_events = recorder.events[before:]
                injected = [
                    e.get("password")
                    for e in new_events
                    if e["host"] == INJECTED_HOST and e.get("password")
                ]
                configured = [
                    e.get("password")
                    for e in new_events
                    if e["host"] == CONFIGURED_HOST and e.get("password")
                ]
                if option_shaped:
                    if injected:
                        failures.append(
                            name
                            + ": injected host authenticated with "
                            + ", ".join(injected)
                            + " (configured host saw "
                            + (", ".join(configured) if configured else "nothing")
                            + ")"
                        )
                    elif PASSWORD_1 not in configured or PASSWORD_2 not in configured:
                        if completed.returncode == 0:
                            failures.append(
                                name
                                + ": action exited 0 without delivering both passwords "
                                + "to the configured host; events="
                                + repr(new_events)
                                + " stderr="
                                + completed.stderr[-500:]
                            )
                else:
                    missing = [
                        password
                        for password in (PASSWORD_1, PASSWORD_2)
                        if password not in configured
                    ]
                    if injected:
                        failures.append(
                            name + ": plain names contacted the injected host: " + ", ".join(injected)
                        )
                    if missing:
                        failures.append(
                            name
                            + ": configured host did not receive "
                            + ", ".join(missing)
                            + "; events="
                            + repr(new_events)
                            + " stderr="
                            + completed.stderr[-500:]
                        )
                    elif any(
                        e["host"] == CONFIGURED_HOST and e.get("password") in (PASSWORD_1, PASSWORD_2) and not e.get("tls")
                        for e in new_events
                    ):
                        failures.append(name + ": configured login was not inside TLS")
        finally:
            stop.set()
            for thread in threads:
                thread.join(timeout=2)

    if failures:
        print("FAIL")
        for item in failures:
            print("- " + item)
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
