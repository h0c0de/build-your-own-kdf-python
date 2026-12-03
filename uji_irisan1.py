"""Irisan 1 — HMAC (RFC 4231) + PBKDF2 (RFC 6070 & 7914)."""
import hashlib
import sys

sys.path.insert(0, ".")

from kdfku import hmac_digest, pbkdf2

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1


def h(s):
    return bytes.fromhex(s)


# HMAC-SHA-256 RFC 4231 kasus 1, 2, 6 (kunci > blok)
cek(hmac_digest(b"\x0b" * 20, b"Hi There") == h(
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e937"
    "6c2e32cff7"), "4231 kasus 1")
cek(hmac_digest(b"Jefe", b"what do ya want for nothing?")
    == h("5bdcc146bf60754e6a042426089575c75a003f089d273983"
         "9dec58b964ec3843"), "4231 kasus 2")
cek(hmac_digest(b"\xaa" * 131,
                b"Test Using Larger Than Block-Size Key - "
                b"Hash Key First")
    == h("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c514"
         "0546040f0ee37f54"), "4231 kasus 6 (kunci panjang)")

# PBKDF2-HMAC-SHA1 RFC 6070
cek(pbkdf2(b"password", b"salt", 1, 20, "sha1") == h(
    "0c60c80f961f0e71f3a9b524af6012062fe037a6"), "6070 c=1")
cek(pbkdf2(b"password", b"salt", 2, 20, "sha1") == h(
    "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"), "6070 c=2")
cek(pbkdf2(b"password", b"salt", 4096, 20, "sha1") == h(
    "4b007901b765489abead49d926f721d065a429c1"), "6070 c=4096")
cek(pbkdf2(b"passwordPASSWORDpassword",
           b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
           4096, 25, "sha1") == h(
    "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
    "6070 garam panjang dkLen 25")

# PBKDF2-HMAC-SHA256 RFC 7914 pasal 11
cek(pbkdf2(b"password", b"salt", 1, 32) == h(
    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc354808059"
    "87cb70be17b"), "7914-11 c=1")
cek(pbkdf2(b"password", b"salt", 2, 32) == h(
    "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2"
    "d85a95474c43"), "7914-11 c=2")
cek(pbkdf2(b"password", b"salt", 4096, 32) == h(
    "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963"
    "873aa98134a"), "7914-11 c=4096")

# Diferensial vs hashlib pada kasus acak kecil
import random
rng = random.Random(400)
for i in range(10):
    sandi = bytes(rng.randrange(256)
                  for _ in range(rng.randrange(0, 30)))
    garam = bytes(rng.randrange(256)
                  for _ in range(rng.randrange(0, 20)))
    c = rng.choice([1, 2, 7, 100])
    dklen = rng.choice([16, 32, 50])
    nama = rng.choice(["sha1", "sha256", "sha512"])
    cek(pbkdf2(sandi, garam, c, dklen, nama)
        == hashlib.pbkdf2_hmac(nama, sandi, garam, c, dklen),
        f"diferensial {i} ({nama}, c={c})")

print(f"irisan 1: {lulus} cek lulus")
