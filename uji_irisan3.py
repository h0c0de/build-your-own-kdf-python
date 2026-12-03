"""Irisan 3 — scrypt RFC 7914: vektor resmi + diferensial."""
import hashlib
import sys

sys.path.insert(0, ".")

from kdfku import salsa20_8, scrypt

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1


def h(s):
    return bytes.fromhex(s)


# Vektor resmi RFC 7914 pasal 12 (tiga set terjangkau;
# set N=2^20 tidak dijalankan di Python murni — lihat RENCANA)
cek(scrypt(b"", b"", 16, 1, 1, 64) == h(
    "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdff"
    "a3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e"
    "0d3628cf35e20c38d18906"), "7914 vektor 1 (kosong)")
cek(scrypt(b"password", b"NaCl", 1024, 8, 16, 64) == h(
    "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e773"
    "76634b3731622eaf30d92e22a3886ff109279d9830dac727afb94"
    "a83ee6d8360cbdfa2cc0640"), "7914 vektor 2")
cek(scrypt(b"pleaseletmein", b"SodiumChloride",
           16384, 8, 1, 64) == h(
    "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b5"
    "43f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0"
    "d651e40dfcf017b45575887"), "7914 vektor 3")

# Diferensial vs hashlib.scrypt (parameter kecil-menengah)
import random
rng = random.Random(402)
for i, (n, r, p) in enumerate([(16, 1, 1), (64, 4, 2),
                                (256, 8, 1), (1024, 8, 1)]):
    sandi = bytes(rng.randrange(256) for _ in range(12))
    garam = bytes(rng.randrange(256) for _ in range(12))
    cek(scrypt(sandi, garam, n, r, p, 48)
        == hashlib.scrypt(sandi, salt=garam, n=n, r=r, p=p,
                          dklen=48, maxmem=2 ** 30),
        f"diferensial {i} (N={n}, r={r}, p={p})")

# Salsa20/8 deterministik & peka masukan
cek(salsa20_8(bytes(64)) != salsa20_8(b"\x01" + bytes(63)),
    "salsa peka satu byte masukan")
cek(len(salsa20_8(bytes(64))) == 64, "salsa keluaran 64 byte")

print(f"irisan 3: {lulus} cek lulus")
