# 🔐 Custom Block Cipher — CBC Mode

Aplikasi enkripsi dan dekripsi data digital yang dibangun **dari nol** tanpa library kriptografi eksternal. Mengimplementasikan block cipher 128-bit dengan mode operasi **CBC (Cipher Block Chaining)** dan empat fungsi dasar kriptografi.

> Dibuat sebagai tugas implementasi kriptografi — seluruh algoritma ditulis manual menggunakan Python standar.

---

## ✨ Fitur

- ✅ **Block Cipher 128-bit** — ukuran blok 16 byte
- ✅ **Mode CBC** — Cipher Block Chaining dengan IV acak
- ✅ **Ukuran kunci fleksibel** — 128-bit (10 round), 192-bit (12 round), 256-bit (14 round)
- ✅ **4 fungsi kriptografi dari scratch** — S-Box, P-Box, Key Schedule, CBC Chaining
- ✅ **Input teks langsung**, file `.txt`, maupun **file biner** (gambar, PDF, dll)
- ✅ **Tanpa dependensi eksternal** — hanya Python stdlib

---

## 🏗️ Arsitektur Kriptografi

### 1. S-Box — Substitusi Non-Linear (Confusion)
Dibangun menggunakan **multiplicative inverse di GF(2⁸)** dengan irreducible polynomial `x⁸+x⁴+x³+x+1`, dilanjutkan **affine transform** identik dengan konstruksi AES.

```
plaintext_byte → GF(2⁸) inverse → affine transform → substituted_byte
```

InvS-Box dibangun otomatis sebagai kebalikannya untuk proses dekripsi.

---

### 2. P-Box — Permutasi Bit (Diffusion)
Melakukan **permutasi 128 bit** per blok secara deterministik. Setiap bit direlokasi ke posisi baru berdasarkan tabel permutasi tetap, memastikan setiap bit output bergantung pada banyak bit input.

```
[bit_0, bit_1, ..., bit_127] → shuffle deterministik → [bit_p0, bit_p1, ..., bit_p127]
```

---

### 3. Key Schedule — Ekspansi Round Key
Menghasilkan round key berbeda untuk setiap round enkripsi dari satu master key. Menggunakan:
- **RotWord** — rotasi 4 byte
- **SubWord** — substitusi via S-Box
- **RCON** — round constant berbasis GF(2⁸)

| Ukuran Key | Round | Total Round Key |
|-----------|-------|-----------------|
| 128-bit   | 10    | 11              |
| 192-bit   | 12    | 13              |
| 256-bit   | 14    | 15              |

---

### 4. CBC Mode — Cipher Block Chaining

```
Enkripsi:
  C[i] = Encrypt(P[i] XOR C[i-1])   ;  C[0] = Encrypt(P[0] XOR IV)

Dekripsi:
  P[i] = Decrypt(C[i]) XOR C[i-1]   ;  P[0] = Decrypt(C[0]) XOR IV
```

IV (Initialization Vector) dibangkitkan acak 16 byte via `os.urandom` dan disimpan bersama ciphertext.

---

### Alur Enkripsi Per Blok

```
Plaintext Block (16 byte)
        │
        ▼
 ┌─ AddRoundKey (XOR round_key[0]) ─────────────────┐
 │                                                   │
 │  ┌── untuk r = 1 .. N_round ───────────────────┐ │
 │  │  1. SubBytes  (S-Box per byte)              │ │
 │  │  2. PermuteBits (P-Box 128 bit)             │ │
 │  │  3. AddRoundKey (XOR round_key[r])          │ │
 │  └─────────────────────────────────────────────┘ │
 └───────────────────────────────────────────────────┘
        │
        ▼
 Ciphertext Block (16 byte)
```

---

### Derivasi Key dari Password

Password teks bebas diubah menjadi key byte menggunakan:
1. XOR-fold ke seed 64-byte
2. **1024 iterasi mixing** via S-Box

```python
key = derive_key("password_saya", key_size=16)  # 128-bit key
```

---

## 🚀 Cara Pakai

### Prasyarat

- Python 3.7 atau lebih baru
- Tidak ada instalasi tambahan

### Menjalankan

```bash
python3 cipher_app.py
```

### Menu Utama

```
╔══════════════════════════════════════════════════════════╗
║          CUSTOM BLOCK CIPHER  —  CBC MODE               ║
║  Fungsi kriptografi:                                    ║
║    ✔ S-Box (GF(2^8) multiplicative inverse + affine)   ║
║    ✔ P-Box (bit permutation, 128-bit)                   ║
║    ✔ Key Schedule (round key expansion via SBOX/RCON)   ║
║    ✔ CBC chaining (XOR IV/prev-block)                   ║
║  Mode: CBC  |  Block: 128-bit  |  Key: 128/192/256-bit  ║
╚══════════════════════════════════════════════════════════╝

MENU UTAMA
  [1] Enkripsi
  [2] Dekripsi
  [3] Demo otomatis
  [0] Keluar
```

---

## 📋 Contoh Penggunaan

### Enkripsi Teks Langsung

```
Pilihan: 1
Pilih ukuran kunci:
  [1] 128-bit  → Pilih 1
Password/kunci: ****

— Mode ENKRIPSI —
  [1] Input teks langsung   → Pilih 1
Masukkan teks: Ini pesan rahasia saya

✔ Berhasil dienkripsi dalam 12.45 ms
  Ukuran plaintext  : 23 byte
  Ukuran ciphertext : 32 byte

[HASIL HEX]
3a9f12c4...  (simpan untuk dekripsi)
```

### Enkripsi File Gambar

```
— Mode ENKRIPSI —
  [3] Baca dari file biner   → Pilih 3
Path file biner: foto.jpg

✔ Berhasil dienkripsi dalam 843.21 ms
  Ukuran plaintext  : 204800 byte
  Ukuran ciphertext : 204816 byte
```

### Demo Otomatis

```
Pilihan: 3

=== DEMO OTOMATIS ===
  ✔ [Teks pendek] 32B → 48B (cipher) → 32B (recover)
  ✔ [Teks panjang] 140B → 144B (cipher) → 140B (recover)
```

---

## 📁 Struktur File Output

Ciphertext disimpan dalam format:

```
[ IV (16 byte) ][ Ciphertext (N byte) ]  →  disimpan sebagai hex string
```

Contoh isi file `cipher_out.txt`:

```
a3f1cc2b...00e8d912...
```

Saat dekripsi, 32 karakter hex pertama otomatis diambil sebagai IV.

---

## 📂 Struktur Repositori

```
├── cipher_app.py      # Aplikasi utama (semua implementasi dalam satu file)
└── README.md          # Dokumentasi ini
```

---

## 🔬 Detail Implementasi

| Komponen | Detail |
|----------|--------|
| Ukuran blok | 128 bit (16 byte) |
| Mode operasi | CBC (Cipher Block Chaining) |
| Padding | PKCS#7 |
| IV | 16 byte acak via `os.urandom` |
| Ukuran key | 128 / 192 / 256 bit |
| Jumlah round | 10 / 12 / 14 |
| S-Box basis | GF(2⁸) inverse + affine transform |
| P-Box | Permutasi 128 bit deterministik |
| Key derivasi | XOR-fold + 1024× S-Box mixing |
| Dependensi | Hanya Python stdlib (`os`, `time`, `getpass`) |

---

## ⚠️ Catatan

> Aplikasi ini dibuat untuk **keperluan akademik dan demonstrasi**. Belum diaudit untuk penggunaan produksi. Untuk keamanan tingkat produksi, gunakan implementasi yang telah terstandarisasi seperti AES dari library yang terverifikasi.

---

## 📜 Lisensi

MIT License — bebas digunakan dan dimodifikasi dengan atribusi.
