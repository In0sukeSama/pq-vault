"""Black-box checks for PQ-Vault. Do NOT give this file to the model that writes the code.

Usage (inside the project's virtual environment, after `pip install -e .`):
    python conformance_test.py
Set PQVAULT_CMD to override the command, e.g. "python -m pqvault".
"""
import hashlib, os, shlex, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CMD = shlex.split(os.environ.get("PQVAULT_CMD", "pq-vault"))
PW = "correct horse battery"
CHUNK, ENC, HDR, SIG = 65536, 65552, 1192, 3373
sha256 = lambda b: hashlib.sha256(b).digest()
results = []


def run(*args, pw=PW):
    env = dict(os.environ, PQVAULT_PASSPHRASE=pw, PYTHONIOENCODING="utf-8")
    return subprocess.run(CMD + [str(a) for a in args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env, timeout=600,
                          stdin=subprocess.DEVNULL)


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"\n       {detail}"))


def info(p):
    return f"exit={p.returncode} stderr={p.stderr.strip()[-300:]!r}"


def ok_run(name, *args, **kw):
    p = run(*args, **kw)
    check(name, p.returncode == 0, info(p))
    return p


# ---------- independent implementation of the spec ----------
def load_sec(path):
    b = Path(path).read_bytes()
    assert len(b) == 223 and b[:7] == b"PQVSEC\x01", "bad .sec layout"
    mem, it, lanes = struct.unpack(">III", b[7:19])
    assert (mem, it, lanes) == (65536, 3, 4), f"Argon2 params {mem},{it},{lanes}"
    key = Argon2id(salt=b[19:35], length=32, iterations=it, lanes=lanes, memory_cost=mem).derive(PW.encode())
    s = AESGCM(key).decrypt(b[35:47], b[47:], b[:47])
    return (X25519PrivateKey.from_private_bytes(s[:32]), MLKEM768PrivateKey.from_seed_bytes(s[32:96]),
            Ed25519PrivateKey.from_private_bytes(s[96:128]), MLDSA65PrivateKey.from_seed_bytes(s[128:]))


def load_pub(path):
    b = Path(path).read_bytes()
    assert len(b) == 3207 and b[:7] == b"PQVPUB\x01", "bad .pub layout"
    return b[7:39], b[39:1223], b[1223:1255], b[1255:]


def dek(ss_pq, ss_x, header, xpk, mpk):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"pq-vault-v1-file-key" + sha256(header + xpk + mpk)).derive(ss_pq + ss_x)


def nonce(i, final):
    return i.to_bytes(11, "big") + (b"\x01" if final else b"\x00")


def ref_encrypt(plain, pub, signer=None, chunks=None):
    xpk, mpk, _, _ = load_pub(pub)
    eph = X25519PrivateKey.generate()
    ss_pq, ct = MLKEM768PublicKey.from_public_bytes(mpk).encapsulate()
    sid = sha256(Path(signer[0]).read_bytes()) if signer else bytes(32)
    header = (b"PQVLT1\x01" + bytes([1 if signer else 0]) + sha256(Path(pub).read_bytes()) + sid
              + eph.public_key().public_bytes_raw() + ct)
    aes = AESGCM(dek(ss_pq, eph.exchange(X25519PublicKey.from_public_bytes(xpk)), header, xpk, mpk))
    if chunks is None:
        chunks = [plain[i:i + CHUNK] for i in range(0, len(plain), CHUNK)] or [b""]
    body = b"".join(aes.encrypt(nonce(i, i == len(chunks) - 1), c, sha256(header)) for i, c in enumerate(chunks))
    if signer:
        keys = load_sec(signer[1])
        msg = b"pq-vault-v1-signature" + hashlib.sha512(header + body).digest()
        body += keys[2].sign(msg) + keys[3].sign(msg)
    return header + body


def ref_decrypt(blob, sec, sender_pub=None):
    x, m, _, _ = load_sec(sec)
    header, body = blob[:HDR], blob[HDR:]
    if header[7] & 1:
        body, sig = body[:-SIG], body[-SIG:]
        _, _, ed, mld = load_pub(sender_pub)
        assert header[40:72] == sha256(Path(sender_pub).read_bytes()), "signer ID"
        msg = b"pq-vault-v1-signature" + hashlib.sha512(header + body).digest()
        Ed25519PublicKey.from_public_bytes(ed).verify(sig[:64], msg)
        MLDSA65PublicKey.from_public_bytes(mld).verify(sig[64:], msg)
    xpk, mpk = x.public_key().public_bytes_raw(), m.public_key().public_bytes_raw()
    ss_x = x.exchange(X25519PublicKey.from_public_bytes(header[72:104]))
    aes = AESGCM(dek(m.decapsulate(header[104:]), ss_x, header, xpk, mpk))
    parts = [body[i:i + ENC] for i in range(0, len(body), ENC)]
    return b"".join(aes.decrypt(nonce(i, i == len(parts) - 1), c, sha256(header)) for i, c in enumerate(parts))


# ---------- tests ----------
def main(d):
    keys, outdir = d / "keys", d / "out"
    outdir.mkdir()
    for n in ("alice", "bob", "eve"):
        ok_run(f"keygen {n}", "keygen", "--name", n, "--out-dir", keys)
    a_pub, a_sec, b_pub, b_sec = (keys / f for f in ("alice.pub", "alice.sec", "bob.pub", "bob.sec"))
    if not all(p.exists() for p in (a_pub, a_sec, b_pub, b_sec)):
        return check("key files exist", False, "keygen did not create them; stopping")

    for who in ("alice", "bob"):
        x, m, e, s = load_sec(keys / f"{who}.sec")
        derived = tuple(k.public_key().public_bytes_raw() for k in (x, m, e, s))
        check(f"{who}: .sec matches .pub and format", derived == load_pub(keys / f"{who}.pub"))

    before = b_sec.read_bytes()
    p = run("keygen", "--name", "bob", "--out-dir", keys)
    check("keygen refuses to overwrite", p.returncode == 1 and b_sec.read_bytes() == before, info(p))
    p = run("fingerprint", b_pub)
    check("fingerprint", sha256(b_pub.read_bytes()).hex() in p.stdout, info(p))

    src, pqv, out = d / "plain.bin", d / "file.pqv", outdir / "result.bin"

    def clear():
        for f in outdir.iterdir():
            f.unlink()

    for size in (0, 1, 65535, 65536, 65537, 200000):
        for signed in (False, True):
            tag = f"{size} bytes {'signed' if signed else 'unsigned'}"
            data = os.urandom(size)
            src.write_bytes(data)
            clear()
            sign = ["--sign-key", a_sec] if signed else []
            sender = ["--sender-pub", a_pub] if signed else []
            p = run("encrypt", src, "--recipient-pub", b_pub, *sign, "--out", pqv, "--force")
            expect = HDR + size + 16 * max(1, -(-size // CHUNK)) + (SIG if signed else 0)
            good = p.returncode == 0 and pqv.stat().st_size == expect
            check(f"encrypt {tag}, exact size", good, info(p))
            if not good:
                continue
            p = run("decrypt", pqv, "--priv-key", b_sec, *sender, "--out", out)
            check(f"round trip {tag}", p.returncode == 0 and out.read_bytes() == data, info(p))
            try:
                check(f"format interop (read) {tag}", ref_decrypt(pqv.read_bytes(), b_sec, a_pub) == data)
            except Exception as exc:
                check(f"format interop (read) {tag}", False, repr(exc))
            clear()
            pqv.write_bytes(ref_encrypt(data, b_pub, (a_pub, a_sec) if signed else None))
            p = run("decrypt", pqv, "--priv-key", b_sec, *sender, "--out", out)
            check(f"format interop (write) {tag}", p.returncode == 0 and out.read_bytes() == data, info(p))

    data = os.urandom(CHUNK * 2 + 100)
    unsigned = ref_encrypt(data, b_pub)
    signed = ref_encrypt(data, b_pub, (a_pub, a_sec))

    def rejects(name, blob, sec=b_sec, extra=(), pw=PW, code=1):
        clear()
        bad = d / "bad.pqv"
        bad.write_bytes(blob)
        p = run("decrypt", bad, "--priv-key", sec, *extra, "--out", out, pw=pw)
        left = [f.name for f in outdir.iterdir()]
        check("rejects " + name, p.returncode == code and not left and "Traceback" not in p.stderr + p.stdout,
              info(p) + f" leftovers={left}")

    def flip(b, i):
        return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]

    sender = ("--sender-pub", a_pub)
    for label, off in (("magic", 0), ("version", 6), ("flags", 7), ("recipient ID", 8), ("signer ID", 40),
                       ("X25519 key", 72), ("ML-KEM ciphertext", 104), ("chunk 1", HDR), ("tag 1", HDR + ENC - 1),
                       ("last chunk", len(unsigned) - 20)):
        rejects(f"bit flip in {label}", flip(unsigned, off))
    rejects("bit flip in Ed25519 signature", flip(signed, len(signed) - SIG), extra=sender)
    rejects("bit flip in ML-DSA signature", flip(signed, len(signed) - 1), extra=sender)
    rejects("bit flip in signed body", flip(signed, HDR + 5), extra=sender)
    c = [unsigned[HDR + i * ENC: HDR + (i + 1) * ENC] for i in range(3)]
    h = unsigned[:HDR]
    rejects("truncation after 1 chunk", h + c[0])
    rejects("truncation after 2 chunks", h + c[0] + c[1])
    rejects("swapped chunks", h + c[1] + c[0] + c[2])
    rejects("duplicated chunk", h + c[0] + c[0] + c[1] + c[2])
    rejects("appended bytes", unsigned + b"x" * 40)
    rejects("header only", h)
    rejects("cut header", h[:500])
    rejects("empty file", b"")
    rejects("random garbage", os.urandom(5000))
    rejects("empty trailing chunk", ref_encrypt(b"", b_pub, chunks=[bytes(CHUNK), b""]))
    stripped = signed[:7] + b"\x00" + signed[8:-SIG]
    rejects("stripped signature", stripped)
    rejects("unsigned file when sender expected", unsigned, extra=sender)
    rejects("signed file without sender key", signed)
    rejects("wrong sender", signed, extra=("--sender-pub", keys / "eve.pub"))
    rejects("wrong recipient", unsigned, sec=keys / "eve.sec")
    rejects("wrong passphrase", unsigned, pw="not the passphrase")
    rejects("--sender-pub with --no-verify", signed, extra=(*sender, "--no-verify"), code=2)
    evil = d / "evil.sec"
    evil.write_bytes(b_sec.read_bytes()[:7] + struct.pack(">I", 2 ** 32 - 1) + b_sec.read_bytes()[11:])
    rejects("huge Argon2 memory in key file", unsigned, sec=evil)

    pqv.write_bytes(signed)
    clear()
    p = run("decrypt", pqv, "--priv-key", b_sec, "--no-verify", "--out", out)
    check("--no-verify decrypts with a warning", p.returncode == 0 and out.read_bytes() == data and p.stderr, info(p))
    out.write_bytes(b"keep me")
    p = run("decrypt", pqv, "--priv-key", b_sec, *sender, "--out", out)
    check("existing output is protected", p.returncode == 1 and out.read_bytes() == b"keep me", info(p))
    p = run("decrypt", pqv, "--priv-key", b_sec, *sender, "--out", out, "--force")
    check("--force overwrites", p.returncode == 0 and out.read_bytes() == data, info(p))
    p = run("decrypt", pqv, "--priv-key", b_sec, *sender, "--out", pqv, "--force")
    check("output cannot equal input", p.returncode == 1 and pqv.read_bytes() == signed, info(p))
    for label, args, key in (
        ("decrypt cannot overwrite the private key",
         ("decrypt", pqv, "--priv-key", b_sec, *sender, "--out", b_sec, "--force"), b_sec),
        ("encrypt cannot overwrite the recipient key",
         ("encrypt", src, "--recipient-pub", b_pub, "--out", b_pub, "--force"), b_pub)):
        saved = key.read_bytes()
        p = run(*args)
        check(label, p.returncode == 1 and key.read_bytes() == saved, info(p))
        key.write_bytes(saved)
    p = run("fingerprint", b_sec)
    check("fingerprint rejects a non-.pub file", p.returncode == 1, info(p))
    ok_run("verify good signature", "verify", pqv, "--sender-pub", a_pub)
    p = run("verify", pqv, "--sender-pub", keys / "eve.pub")
    check("verify rejects wrong sender", p.returncode == 1, info(p))
    p = run("encrypt", d / "missing", "--recipient-pub", b_pub, "--out", d / "x.pqv")
    check("missing input is a clean error", p.returncode in (1, 2) and "Traceback" not in p.stderr, info(p))
    p = run("encrypt", src)
    check("usage error exits 2", p.returncode == 2, info(p))
    ok_run("bench runs", "bench", "--size", "1MB", "--runs", "1")

    if sys.platform != "win32":
        import resource
        big = d / "big.bin"
        with big.open("wb") as f:
            for _ in range(300):
                f.write(bytes(1024 * 1024))
        ok_run("encrypt 300 MB", "encrypt", big, "--recipient-pub", b_pub, "--out", d / "big.pqv")
        ok_run("decrypt 300 MB", "decrypt", d / "big.pqv", "--priv-key", b_sec, "--out", d / "big.out")
        peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        peak_mb = peak / (1024 * 1024 if sys.platform == "darwin" else 1024)
        check(f"peak memory {peak_mb:.0f} MB < 250", peak_mb < 250)
    else:
        print("SKIP memory check (Windows): watch Task Manager while encrypting a large file")

    bad = []
    for f in Path("src").rglob("*.py"):
        text = f.read_text(encoding="utf-8")
        for word in ("import oqs", "from oqs", "from Crypto", "pqcrypto", "kyber_py", "NotImplementedError", "TODO"):
            if word in text:
                bad.append(f"{f}: {word}")
    check("no forbidden libraries or stubs in src/", Path("src").is_dir() and not bad, bad or "run from project root")


if __name__ == "__main__":
    if not shutil.which(CMD[0]):
        sys.exit(f"Command not found: {CMD[0]}. Activate the venv and run: pip install -e .")
    with tempfile.TemporaryDirectory() as tmp:
        try:
            main(Path(tmp))
        except Exception as exc:
            check("test run completed", False, repr(exc))
    print(f"\n{sum(map(bool, results))}/{len(results)} passed")
    sys.exit(0 if results and all(results) else 1)
