"""Irisan 2 — HKDF RFC 5869: kasus uji resmi + diferensial."""
import sys

sys.path.insert(0, ".")

from cryptography.hazmat.primitives.hashes import SHA1, SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from kdfku import hkdf, hkdf_expand, hkdf_extract

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1


def h(s):
    return bytes.fromhex(s)


# Kasus 1 (SHA-256, garam & info ada)
ikm = b"\x0b" * 22
garam = bytes(range(0x00, 0x0D))
info = bytes(range(0xF0, 0xFA))
prk = hkdf_extract(garam, ikm)
cek(prk == h("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50"
             "f9c3122ec844ad7c2b3e5"), "5869 k1 PRK")
cek(hkdf_expand(prk, info, 42) == h(
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02"
    "d56ecc4c5bf34007208d5b887185865"), "5869 k1 OKM")

# Kasus 2 (SHA-256, masukan panjang 80 byte)
ikm2 = bytes(range(0x00, 0x50))
garam2 = bytes(range(0x60, 0xB0))
info2 = bytes(range(0xB0, 0x100))
cek(hkdf(ikm2, garam2, info2, 82) == h(
    "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc"
    "4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f"
    "09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d"
    "87"), "5869 k2 OKM")

# Kasus 3 (SHA-256, tanpa garam & info)
cek(hkdf(b"\x0b" * 22, b"", b"", 42) == h(
    "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454"
    "e5f3c738d2d9d201395faa4b61a96c8"), "5869 k3 OKM")

# Kasus 4 (SHA-1 dasar)
cek(hkdf(b"\x0b" * 11, bytes(range(0x00, 0x0D)),
         bytes(range(0xF0, 0xFA)), 42, "sha1") == h(
    "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cd"
    "d4f155fda2c22e422478d305f3f896"), "5869 k4 OKM (SHA-1)")

# Diferensial vs cryptography
import random
rng = random.Random(401)
for i in range(10):
    ikm_r = bytes(rng.randrange(256)
                  for _ in range(rng.randrange(1, 60)))
    garam_r = bytes(rng.randrange(256)
                    for _ in range(rng.randrange(0, 30)))
    info_r = bytes(rng.randrange(256)
                   for _ in range(rng.randrange(0, 30)))
    panjang = rng.choice([16, 32, 42, 100])
    wasit = HKDF(algorithm=SHA256(), length=panjang,
                 salt=garam_r or None, info=info_r).derive(ikm_r)
    cek(hkdf(ikm_r, garam_r, info_r, panjang) == wasit,
        f"diferensial {i}")

print(f"irisan 2: {lulus} cek lulus")
