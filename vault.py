"""Encrypted append-only mail snapshots. A collector only needs the public key."""

import hashlib
import json
import secrets
import struct
from pathlib import PurePosixPath

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BLOCK = 12 * 1024 * 1024
PAD = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"mailroom-v1"
)
MAGIC = b"MAILROOM"


def make_pair():
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return (
        k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()),
        k.public_key().public_bytes(
            ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo
        ),
    )


def safe(name):
    p = PurePosixPath(name)
    if (
        not name
        or p.is_absolute()
        or ".." in p.parts
        or "\\" in name
        or ":" in name
        or str(p) != name
    ):
        raise ValueError("unsafe relative path")
    return p


def seal(pub, entries, sink):
    """entries yields (relative name, bytes). Each object is independently restorable."""
    pk = ser.load_pem_public_key(pub)
    key = secrets.token_bytes(32)
    aes = AESGCM(key)
    wrapped = pk.encrypt(key, PAD)
    prefix = secrets.token_bytes(8)
    meta, payload = [], bytearray()

    def emit(index):
        header = MAGIC + wrapped + prefix + struct.pack(">I", index)
        blob = header + aes.encrypt(header[-12:], bytes(payload), header)
        name = hashlib.sha256(blob).hexdigest()
        sink(name, blob)
        payload.clear()
        return name

    names = set()
    for name, content in entries:
        safe(name)
        if name in names:
            raise ValueError("duplicate archive entry")
        names.add(name)
        meta.append([name, len(content), hashlib.sha256(content).hexdigest()])
        if len(payload) + len(content) > 96 * 1024 * 1024:
            raise ValueError("batch limit")
        payload.extend(content)
        # Snapshot sizes are bounded by the caller.
    if not meta:
        return None
    data = bytes(payload)
    payload.clear()
    chunks = []
    for pos in range(0, len(data), BLOCK):
        payload.extend(data[pos : pos + BLOCK])
        chunks.append(emit(1 + len(chunks)))
    payload.extend(
        json.dumps(dict(entries=meta, chunks=chunks), ensure_ascii=False).encode()
    )
    return emit(0)


def unseal(priv, root, source):
    sk = ser.load_pem_private_key(priv, None)
    end = 8 + sk.key_size // 8

    def read(name, i):
        if len(name) != 64 or any(c not in "0123456789abcdef" for c in name):
            raise ValueError("bad ID")
        b = source(name)
        if hashlib.sha256(b).hexdigest() != name or b[:8] != MAGIC:
            raise ValueError("invalid object")
        if b[end + 8 : end + 12] != struct.pack(">I", i):
            raise ValueError("invalid sequence")
        return b

    master = read(root, 0)
    key = sk.decrypt(master[8:end], PAD)

    def decrypt(b):
        if b[: end + 8] != master[: end + 8]:
            raise ValueError("wrong snapshot")
        return AESGCM(key).decrypt(b[end : end + 12], b[end + 12 :], b[: end + 12])

    info = json.loads(decrypt(master))
    buf = bytearray()
    for i, part in enumerate(info["chunks"], 1):
        buf.extend(decrypt(read(part, i)))
    offset = 0
    for name, size, check in info["entries"]:
        safe(name)
        content = bytes(buf[offset : offset + size])
        if len(content) != size or hashlib.sha256(content).hexdigest() != check:
            raise ValueError("integrity failure")
        offset += size
        yield name, content
    if offset != len(buf):
        raise ValueError("unexpected bytes")


def put(folder, name, data):
    if hashlib.sha256(data).hexdigest() != name:
        raise ValueError("object hash")
    path = folder / "objects" / name[:2] / (name + ".bin")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError("collision")
        return
    with path.open("xb") as f:
        f.write(data)


def restore(folder, private, destination=None):
    count = size = 0

    def get(name):
        return (folder / "objects" / name[:2] / (name + ".bin")).read_bytes()

    for marker in sorted((folder / "snapshots").glob("*.ref")):
        if marker.read_text().strip() != marker.stem:
            raise ValueError("unexpected marker")
        for name, data in unseal(private, marker.stem, get):
            if destination:
                p = destination / safe(name)
                if not p.resolve().is_relative_to(destination.resolve()):
                    raise ValueError("unsafe destination")
                p.parent.mkdir(parents=True, exist_ok=True)
                if p.exists():
                    if p.read_bytes() != data:
                        raise FileExistsError("conflicting restore")
                else:
                    with p.open("xb") as out:
                        out.write(data)
            count += 1
            size += len(data)
    return count, size
