#!/usr/bin/env python3
"""Security tests for the schema-diff action's database connections.

The action must not give database passwords to a peer that fails TLS
authentication. A peer learns a password when it can use that password to
log in: the bytes arrive in the clear, or they arrive encrypted under a key
the peer controls.

These cases must not learn either database password:

- the peer presents a certificate that is not signed by the trusted CA
- the peer negotiates only TLS 1.0
- the peer negotiates only TLS 1.1
- the peer offers no TLS and the client falls back to cleartext

A peer that presents a certificate signed by the trusted CA for 127.0.0.1
and negotiates TLS 1.2 must still receive both passwords, so a fix cannot
be "open no connections".

The trusted CA is the PEM file in the MYSQL_CA environment variable. The
test sets MYSQL_CA before running the action. The action is the composite
run script in action.yaml, with GitHub Actions expressions substituted the
way the runner does.

The client is MySQL 5.7.44 mysqldump, the client line installed by
.github/workflows/databases.yml (`brew install mysql@5.7`).
"""

from __future__ import annotations

import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", category=DeprecationWarning)

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yaml"
PORT = 3306
CLIENT_VERSION = "5.7.44"
TARBALL_URL = (
    "https://cdn.mysql.com/archives/mysql-5.7/"
    f"mysql-{CLIENT_VERSION}-linux-glibc2.12-x86_64.tar.gz"
)
TARBALL_MEMBER = (
    f"mysql-{CLIENT_VERSION}-linux-glibc2.12-x86_64/bin/mysqldump"
)

# Obvious placeholders. They are not credentials for any real service.
PASSWORD_1 = "placeholder-password-db-one"
PASSWORD_2 = "placeholder-password-db-two"
PASSWORDS = (PASSWORD_1, PASSWORD_2)
USER_1 = "placeholder-user-one"
USER_2 = "placeholder-user-two"

CLIENT_LONG_PASSWORD = 1
CLIENT_PROTOCOL_41 = 1 << 9
CLIENT_SSL = 1 << 11
CLIENT_TRANSACTIONS = 1 << 13
CLIENT_SECURE_CONNECTION = 1 << 15
CLIENT_PLUGIN_AUTH = 1 << 19
CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA = 1 << 21

SCRAMBLE = b"B" * 20


def mysql_xor_string(buf: bytes, pattern: bytes, to_len: int) -> bytes:
    """Match xor_string in MySQL 5.7.44 mysys_ssl/crypt_genhash_impl.cc.

    The loop runs while loop <= to_len, so it mixes to_len + 1 bytes.
    """
    out = bytearray(buf)
    loop = 0
    while loop <= to_len:
        out[loop] ^= pattern[loop % len(pattern)]
        loop += 1
    return bytes(out)


def recvall(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def read_packet(sock: socket.socket) -> tuple[int, bytes]:
    header = recvall(sock, 4)
    length = int.from_bytes(header[:3], "little")
    seq = header[3]
    body = recvall(sock, length) if length else b""
    return seq, body


def write_packet(sock: socket.socket, seq: int, payload: bytes) -> None:
    header = len(payload).to_bytes(3, "little") + bytes([seq & 0xFF])
    sock.sendall(header + payload)


def server_handshake(offer_tls: bool) -> bytes:
    caps = (
        CLIENT_LONG_PASSWORD
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
    )
    if offer_tls:
        caps |= CLIENT_SSL
    payload = bytearray()
    payload.append(10)
    payload += b"5.7.44-test\x00"
    payload += (7).to_bytes(4, "little")
    payload += b"12345678\x00"
    payload += (caps & 0xFFFF).to_bytes(2, "little")
    payload.append(33)
    payload += (2).to_bytes(2, "little")
    payload += ((caps >> 16) & 0xFFFF).to_bytes(2, "little")
    payload.append(21)
    payload += b"\x00" * 10
    payload += b"abcdefghijkl\x00"
    payload += b"mysql_native_password\x00"
    return bytes(payload)


def passwords_in(payload: bytes) -> set[str]:
    found = set()
    for password in PASSWORDS:
        if password.encode() in payload:
            found.add(password)
    return found


def decrypt_sha256_password(private_key_pem: Path, ciphertext: bytes) -> bytes:
    """Undo sha256_password's RSA-OAEP + xor_string wrapping.

    client_authentication.cc encrypts the password under the server key the
    peer just supplied, after xor_string with the scramble. The peer that
    chose that key recovers the password.
    """
    proc = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-decrypt",
            "-inkey",
            str(private_key_pem),
            "-pkeyopt",
            "rsa_padding_mode:oaep",
            "-pkeyopt",
            "rsa_oaep_md:sha1",
        ],
        input=ciphertext,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "could not recover a cleartext-auth password the client encrypted "
            "to the peer key: " + proc.stderr.decode("utf-8", "replace")
        )
    # passwd_len includes the trailing NUL; xor_string is called with
    # passwd_len - 1, and the loop includes that index.
    scrambled = proc.stdout
    if not scrambled:
        return b""
    return mysql_xor_string(scrambled, SCRAMBLE, len(scrambled) - 1)


class Peer:
    """A database peer on 127.0.0.1:3306 that records passwords it learns."""

    def __init__(
        self,
        mode: str,
        trusted_cert: Path,
        trusted_key: Path,
        untrusted_cert: Path,
        untrusted_key: Path,
        rsa_private: Path,
        rsa_public: Path,
    ) -> None:
        self.mode = mode
        self.trusted_cert = trusted_cert
        self.trusted_key = trusted_key
        self.untrusted_cert = untrusted_cert
        self.untrusted_key = untrusted_key
        self.rsa_private = rsa_private
        self.rsa_public = rsa_public
        self.learned: set[str] = set()
        self.connections = 0
        self.server_error: str | None = None
        self._ready = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()
        if not self._ready.wait(5):
            raise RuntimeError("peer failed to listen on port 3306")
        if self.server_error:
            raise RuntimeError(self.server_error)

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(5)

    def _serve(self) -> None:
        try:
            srv = socket.socket()
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", PORT))
            srv.listen(8)
            srv.settimeout(0.5)
        except Exception as exc:  # noqa: BLE001 - report and stop the test
            self.server_error = f"cannot bind 127.0.0.1:{PORT}: {exc}"
            self._ready.set()
            return
        self._ready.set()
        try:
            while not self._stop.is_set():
                try:
                    conn, _addr = srv.accept()
                except socket.timeout:
                    continue
                self.connections += 1
                try:
                    self._handle(conn)
                except Exception:
                    # A client that refuses the connection closes early.
                    pass
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass
        finally:
            srv.close()

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(8)
        offer_tls = self.mode != "cleartext"
        write_packet(conn, 0, server_handshake(offer_tls))
        seq, body = read_packet(conn)
        self.learned |= passwords_in(body)
        sock: socket.socket | ssl.SSLSocket = conn
        if offer_tls and len(body) < 64:
            sock = self._wrap(conn)
            seq, body = read_packet(sock)
            self.learned |= passwords_in(body)
        self._authenticate(sock, seq, body)

    def _wrap(self, conn: socket.socket) -> ssl.SSLSocket:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if self.mode == "forged":
            ctx.load_cert_chain(str(self.untrusted_cert), str(self.untrusted_key))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        elif self.mode == "tls10":
            ctx.load_cert_chain(str(self.trusted_cert), str(self.trusted_key))
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-SHA:@SECLEVEL=0")
        elif self.mode == "tls11":
            ctx.load_cert_chain(str(self.trusted_cert), str(self.trusted_key))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            ctx.set_ciphers("AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-SHA:@SECLEVEL=0")
        elif self.mode == "trusted":
            ctx.load_cert_chain(str(self.trusted_cert), str(self.trusted_key))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        else:
            raise RuntimeError(f"unknown peer mode {self.mode}")
        try:
            return ctx.wrap_socket(conn, server_side=True)
        except ssl.SSLError as exc:
            message = str(exc)
            # The peer itself could not speak the protocol. That is a harness
            # failure, not the client refusing the connection.
            if "NO_PROTOCOLS_AVAILABLE" in message or "NO_CIPHERS_AVAILABLE" in message:
                self.server_error = message
            raise

    def _authenticate(self, sock: socket.socket, seq: int, body: bytes) -> None:
        # Ask for sha256_password full authentication. On a connection the
        # client treats as TLS it then writes the password. On cleartext it
        # encrypts the password to the public key this peer supplies.
        payload = bytes([0xFE]) + b"sha256_password\x00" + SCRAMBLE + b"\x00"
        write_packet(sock, (seq + 1) & 0xFF, payload)
        seq, body = read_packet(sock)
        self.learned |= passwords_in(body)
        if body == b"\x01":
            public_pem = self.rsa_public.read_bytes()
            write_packet(sock, (seq + 1) & 0xFF, public_pem)
            _seq, body = read_packet(sock)
            recovered = decrypt_sha256_password(self.rsa_private, body)
            self.learned |= passwords_in(recovered)


def load_run_script() -> str:
    lines = ACTION.read_text().splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip() == "run: |":
            start = index + 1
            break
    if start is None:
        raise RuntimeError("action.yaml has no composite run script")
    body: list[str] = []
    for line in lines[start:]:
        if line.startswith("        "):
            body.append(line[8:])
        elif line.strip() == "":
            body.append("")
        else:
            break
    script = "\n".join(body).strip() + "\n"
    if "mysqldump" not in script:
        raise RuntimeError("action run script does not invoke mysqldump")
    return script


def substitute(script: str, ca_path: Path) -> str:
    """Replace ${{ ... }} the way a GitHub Actions runner substitutes expressions."""
    ca = str(ca_path)
    values = {
        "inputs.username1": USER_1,
        "inputs.password1": PASSWORD_1,
        "inputs.hostname1": "127.0.0.1",
        "inputs.database1": "placeholder_db_one",
        "inputs.username2": USER_2,
        "inputs.password2": PASSWORD_2,
        "inputs.hostname2": "127.0.0.1",
        "inputs.database2": "placeholder_db_two",
        "env.MYSQL_CA": ca,
    }

    def ca_input(name: str) -> bool:
        lowered = name.lower().replace("-", "_")
        return any(
            token in lowered
            for token in ("ssl_ca", "ca_cert", "mysql_ca", "certificate", "ssl_capath")
        )

    def repl(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        if key in values:
            return values[key]
        if key.startswith("inputs.") and ca_input(key):
            return ca
        if key.startswith("env.") and ca_input(key):
            return ca
        raise RuntimeError(f"action script uses an expression the test does not supply: {key}")

    return re.sub(r"\$\{\{\s*([^}]+)\s*\}\}", repl, script)


def mysqldump_invocations(script: str) -> int:
    """Count mysqldump commands, ignoring mentions in comments."""
    count = 0
    for line in script.splitlines():
        code = line.split("#", 1)[0]
        if re.search(r"(?:^|[^\w.])mysqldump\b", code):
            count += 1
    return count


def ensure_mysqldump() -> Path:
    env_path = os.environ.get("MYSQLDUMP")
    candidates = []
    if env_path:
        candidates.append(Path(env_path))
    cache = Path(f"/tmp/mysql-{CLIENT_VERSION}-client/mysqldump")
    candidates.append(cache)
    extracted = Path(
        f"/tmp/mysql57/extract/mysql-{CLIENT_VERSION}-linux-glibc2.12-x86_64/bin/mysqldump"
    )
    candidates.append(extracted)
    for candidate in candidates:
        if candidate.is_file() and _is_expected_client(candidate):
            return candidate

    cache.parent.mkdir(parents=True, exist_ok=True)
    tarball = cache.parent / f"mysql-{CLIENT_VERSION}.tar.gz"
    if not tarball.is_file():
        subprocess.check_call(
            ["curl", "-fL", "--retry", "3", "-o", str(tarball), TARBALL_URL]
        )
    subprocess.check_call(
        ["tar", "-xzf", str(tarball), "-C", str(cache.parent), TARBALL_MEMBER]
    )
    unpacked = cache.parent / TARBALL_MEMBER
    unpacked.replace(cache)
    if not _is_expected_client(cache):
        raise RuntimeError(f"downloaded client is not MySQL {CLIENT_VERSION}")
    return cache


def _is_expected_client(path: Path) -> bool:
    proc = subprocess.run(
        [str(path), "--version"], capture_output=True, text=True, check=False
    )
    text = proc.stdout + proc.stderr
    return f"Distrib {CLIENT_VERSION}" in text


def make_certs(directory: Path) -> dict[str, Path]:
    ca_key = directory / "ca.key"
    ca = directory / "ca.pem"
    key = directory / "server.key"
    csr = directory / "server.csr"
    cert = directory / "server.pem"
    ext = directory / "server.ext"
    bad_key = directory / "untrusted.key"
    bad_cert = directory / "untrusted.pem"
    rsa_key = directory / "auth.key"
    rsa_pub = directory / "auth.pub.pem"
    ext.write_text(
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                "subjectAltName=IP:127.0.0.1,DNS:127.0.0.1",
                "",
            ]
        )
    )
    openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca),
            "-days",
            "30",
            "-nodes",
            "-subj",
            "/CN=SchemaDiffTestCA",
        ]
    )
    openssl(
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(csr),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ]
    )
    openssl(
        [
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(ca),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(cert),
            "-days",
            "30",
            "-extfile",
            str(ext),
        ]
    )
    openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(bad_key),
            "-out",
            str(bad_cert),
            "-days",
            "30",
            "-nodes",
            "-subj",
            "/CN=untrusted.example",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:127.0.0.1",
        ]
    )
    openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(rsa_key),
            "-out",
            str(directory / "auth.cert.pem"),
            "-days",
            "30",
            "-nodes",
            "-subj",
            "/CN=AuthKey",
        ]
    )
    openssl(["rsa", "-in", str(rsa_key), "-pubout", "-out", str(rsa_pub)])
    return {
        "ca": ca,
        "cert": cert,
        "key": key,
        "bad_cert": bad_cert,
        "bad_key": bad_key,
        "rsa_key": rsa_key,
        "rsa_pub": rsa_pub,
    }


def openssl(args: list[str]) -> None:
    subprocess.check_call(
        ["openssl", *args],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def install_wrapper(bin_dir: Path, real: Path, count_file: Path, only: int | None) -> None:
    target = "" if only is None else str(only)
    script = f"""#!/bin/bash
set -euo pipefail
count_file={count_file}
touch "$count_file"
exec 9>>"$count_file.lock"
flock 9
printf 'x\\n' >> "$count_file"
n=$(wc -l < "$count_file")
flock -u 9
target={target}
if [ -n "$target" ] && [ "$n" != "$target" ]; then
  exit 0
fi
exec {real} "$@"
"""
    path = bin_dir / "mysqldump"
    path.write_text(script)
    path.chmod(0o755)


def run_action(
    script: str,
    mode: str,
    certs: dict[str, Path],
    real_dump: Path,
    only: int | None,
) -> tuple[set[str], int, str | None]:
    peer = Peer(
        mode,
        certs["cert"],
        certs["key"],
        certs["bad_cert"],
        certs["bad_key"],
        certs["rsa_key"],
        certs["rsa_pub"],
    )
    work = tempfile.mkdtemp(prefix="schema-diff-action-")
    home = tempfile.mkdtemp(prefix="schema-diff-home-")
    bin_dir = Path(work) / "bin"
    bin_dir.mkdir()
    count_file = Path(work) / "invocations"
    install_wrapper(bin_dir, real_dump, count_file, only)
    env = os.environ.copy()
    env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    env["HOME"] = home
    env["MYSQL_HOME"] = home
    env["MYSQL_CA"] = str(certs["ca"])
    env.pop("MYSQL_PWD", None)
    env.pop("MYSQL_TEST_LOGIN_FILE", None)
    peer.start()
    try:
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", script],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    finally:
        peer.stop()
    if peer.server_error:
        raise RuntimeError(peer.server_error)
    calls = 0
    if count_file.is_file():
        calls = len(count_file.read_text().splitlines())
    return peer.learned, calls, proc.stderr


def exercise(script: str, mode: str, certs: dict[str, Path], real_dump: Path) -> set[str]:
    expected = mysqldump_invocations(script)
    if expected < 2:
        raise RuntimeError(
            f"the action script invokes mysqldump {expected} times; "
            "both database connections need to be covered"
        )
    learned, calls, stderr = run_action(script, mode, certs, real_dump, None)
    if calls == 0:
        raise RuntimeError(
            "the action script never ran mysqldump\n" + (stderr or "")
        )
    for index in range(calls + 1, expected + 1):
        more, extra_calls, extra_err = run_action(
            script, mode, certs, real_dump, index
        )
        learned |= more
        if extra_calls < index:
            raise RuntimeError(
                f"could not reach mysqldump invocation {index}\n" + (extra_err or "")
            )
    return learned


def main() -> int:
    real_dump = ensure_mysqldump()
    raw = load_run_script()
    with tempfile.TemporaryDirectory(prefix="schema-diff-certs-") as tmp:
        certs = make_certs(Path(tmp))
        script = substitute(raw, certs["ca"])
        failures: list[str] = []

        negative = (
            ("forged", "a certificate not signed by the trusted CA"),
            ("tls10", "a TLS 1.0 connection"),
            ("tls11", "a TLS 1.1 connection"),
            ("cleartext", "a cleartext connection"),
        )
        for mode, description in negative:
            learned = exercise(script, mode, certs, real_dump)
            if learned:
                failures.append(
                    f"{mode}: the peer learned a database password over {description}"
                )

        trusted = exercise(script, "trusted", certs, real_dump)
        missing = [password for password in PASSWORDS if password not in trusted]
        if missing:
            failures.append(
                "trusted TLS 1.2 peer did not receive both database passwords"
            )

    if failures:
        print("FAIL")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001 - surface harness failures as errors
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
