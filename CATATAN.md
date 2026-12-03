# Catatan — Build 40: Trio KDF (PBKDF2 + HKDF + scrypt)

## Konsep inti

- Ketiganya menurunkan kunci, tetapi dengan janji berbeda.
  PBKDF2 membeli waktu dengan pengulangan HMAC. HKDF tidak
  membeli waktu sama sekali — ia *mengekstrak* entropi dari
  bahan yang sudah acak lalu *mengembangkan*-nya menjadi
  banyak kunci terpisah konteks (itulah sebabnya HKDF tidak
  boleh dipakai untuk kata sandi). scrypt membeli waktu
  DAN memori: ROMix memaksa penyerang menyimpan atau
  menghitung ulang tabel raksasa untuk setiap tebakan.
- HMAC sendiri hanya dua lapis hash dengan kunci yang
  di-XOR dua konstanta berbeda (ipad/opad) — kasus 6
  RFC 4231 membuktikan aturan "kunci lebih panjang dari
  blok di-hash dulu" yang paling sering salah diterapkan.
- Di dalam scrypt bersembunyi Salsa20/8: fungsi inti cipher
  aliran (kerabat dekat ChaCha build 37, sama-sama ARX)
  yang di sini dipakai sebagai pengacak blok, bukan
  pengenkripsi.

## Temuan

- OKM kasus 2 RFC 5869 yang kutulis dari ingatan salah
  total (bahkan keluarganya beda) — pola berulang seri ini:
  konstanta uji selalu menang dari teks sumber, bukan dari
  hafalan. Implementasinya benar; yang salah transkripnya.
- Kecepatan jujur: vektor scrypt N=16384 (parameter
  "interaktif" tahun 2009) membutuhkan ±1 menit di Python
  murni untuk satu penurunan 64 byte — vektor resmi
  N=2^20 sengaja tidak dijalankan dan dicatat terbuka di
  RENCANA. hashlib.scrypt (C/OpenSSL) menyelesaikan set
  yang sama dalam milidetik; jurang ±10.000x itu adalah
  harga kemurnian implementasi pendidikan.
- `hashlib.scrypt` menolak parameter besar tanpa `maxmem`
  eksplisit (bawaan OpenSSL 32 MiB) — uji diferensial
  menaikannya; bukan cacat implementasi mana pun, hanya
  pagar wasit.
- HKDF kasus 3 menguji aturan yang paling mudah dilupakan:
  garam absen diganti string nol sepanjang HashLen, bukan
  string kosong ke HMAC apa adanya.

## Hasil uji

- Irisan 1: 20 cek — HMAC RFC 4231 kasus 1/2/6; PBKDF2
  RFC 6070 (c=1/2/4096 + garam panjang) dan RFC 7914 §11
  (SHA-256) byte-exact; 10 diferensial acak vs hashlib.
- Irisan 2: 15 cek — HKDF RFC 5869 kasus 1 (PRK + OKM),
  2, 3, dan 4 (SHA-1) byte-exact; 10 diferensial acak vs
  `cryptography`.
- Irisan 3: 9 cek — scrypt RFC 7914 tiga vektor byte-exact
  (kosong, N=1024 p=16, N=16384); 4 diferensial vs
  hashlib.scrypt; sifat dasar Salsa20/8.

Total: **44 cek, semua lulus.**
