# Build Your Own KDF Trio (PBKDF2 + HKDF + scrypt)

Tiga fungsi penurun kunci dari nol dalam satu modul Python
murni: PBKDF2 (rantai HMAC), HKDF (extract-expand), dan
scrypt (memory-hard, dengan inti Salsa20/8 ditulis dari
definisinya). HMAC dibangun dari primitif hash dengan
tangan.

Bagian dari seri *build-your-own-x* (build ke-40).

> **Pendidikan semata** — lambat menurut desain Python
> murni; jangan pakai untuk kata sandi sungguhan.

## Isi

- `kdfku.py` — implementasinya: `hmac_digest`, `pbkdf2`,
  `hkdf_extract` / `hkdf_expand` / `hkdf`, `salsa20_8`,
  `scrypt`.
- `uji_irisan1.py` — HMAC RFC 4231 + PBKDF2 RFC 6070 dan
  RFC 7914 §11, byte-exact.
- `uji_irisan2.py` — HKDF RFC 5869 kasus 1–4 + diferensial.
- `uji_irisan3.py` — scrypt RFC 7914 + diferensial
  hashlib.scrypt.
- `CATATAN.md` — konsep inti dan temuan.
- `RENCANA.md` — rencana irisan dan pagar selesai.

## Bukti

- **44 cek, semua lulus** — seluruh vektor resmi ketiga
  RFC yang terjangkau cocok byte-exact, ditambah
  diferensial acak melawan `hashlib` dan `cryptography`.
- Dua vektor raksasa (PBKDF2 16,7 juta iterasi, scrypt
  N=2^20) tidak dijalankan di Python murni; dinyatakan
  terbuka di RENCANA/CATATAN.

## Menjalankan uji

```bash
python3 -m venv venv && venv/bin/pip install cryptography
venv/bin/python uji_irisan1.py
venv/bin/python uji_irisan2.py
venv/bin/python uji_irisan3.py   # ±1 menit: scrypt murni
```

## Contoh pakai

```python
from kdfku import hkdf, pbkdf2, scrypt

kunci = pbkdf2(b"kata sandi", b"garam acak", 600_000, 32)
bahan = hkdf(b"rahasia dh", b"", b"konteks aplikasi", 32)
kuat = scrypt(b"kata sandi", b"garam acak", 2 ** 15, 8, 1, 32)
```
