# Rencana — Build 40: Trio KDF (PBKDF2 + HKDF + scrypt)

Sumber: teks RFC 6070 (vektor PBKDF2), RFC 5869 (HKDF),
RFC 7914 (scrypt + vektor PBKDF2-HMAC-SHA256 §11) — semua
di `../kdf-ref/`. HMAC dibangun dari primitif hash
(hashlib) dengan tangan; keluarga SHA-2 adalah build 26.
Wasit: vektor resmi ketiga RFC (byte-exact) + diferensial
`hashlib.pbkdf2_hmac` / `hashlib.scrypt` dan HKDF dari
`cryptography`.

## Lingkup

- HMAC generik (kunci lebih panjang dari blok di-hash
  dulu, lebih pendek di-nol-kan).
- PBKDF2 (RFC 8018): fungsi F rantai-XOR, indeks blok
  big-endian 32-bit.
- HKDF (RFC 5869): extract (garam kosong -> nol sepanjang
  HashLen) + expand (penghitung 1 byte, maks 255 blok).
- scrypt (RFC 7914): PBKDF2-HMAC-SHA256 + ROMix/BlockMix +
  inti Salsa20/8 dari definisinya.
- Vektor lambat raksasa (PBKDF2 c=16.777.216 RFC 6070 dan
  scrypt N=2^20 RFC 7914) TIDAK dijalankan di Python murni
  — dicatat terbuka, bukan disembunyikan.
- Pendidikan semata — bukan untuk data sungguhan.

## Irisan

- [x] Irisan 1 — HMAC (kasus RFC 4231) + PBKDF2: vektor
      RFC 6070 (SHA-1) dan RFC 7914 §11 (SHA-256) byte-exact.
- [x] Irisan 2 — HKDF: kasus uji RFC 5869 (SHA-256 1–3,
      SHA-1) termasuk PRK antara; diferensial cryptography.
- [x] Irisan 3 — scrypt: vektor RFC 7914 byte-exact (tiga
      set parameter yang terjangkau) + diferensial
      hashlib.scrypt.
- [x] README + CATATAN lengkap. Total 44 cek (20+15+9), semua lulus.
- [x] Terbit di github.com/h0c0de/build-your-own-kdf-python
