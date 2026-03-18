"""
====================================================================
  BLOCK CIPHER ENCRYPTION APP
  Metode  : Custom Block Cipher (128-bit block, 128/192/256-bit key)
  Mode    : CBC (Cipher Block Chaining)
  Fungsi kriptografi yang diimplementasikan dari scratch:
    1. Substitusi non-linear (S-Box + InvS-Box)   -- confusion
    2. Permutasi bit (P-Box)                        -- diffusion
    3. Key Schedule (key expansion via round keys)  -- key diversity
    4. XOR chaining (CBC mode)                      -- mode operasi
  Input   : teks langsung, file .txt, atau file biner (misal .png/.jpg)
====================================================================
"""

import os
import sys
import struct
import time

# ──────────────────────────────────────────────
# 1.  S-BOX  (256-entry, dibangun dari konstruksi
#     multiplicative inverse di GF(2^8) + affine)
# ──────────────────────────────────────────────

def _gf256_mul(a: int, b: int) -> int:
    """Perkalian dua byte di GF(2^8), irreducible poly x^8+x^4+x^3+x+1."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

def _gf256_inv(a: int) -> int:
    """Invers perkalian di GF(2^8); 0 -> 0."""
    if a == 0:
        return 0
    result = 1
    base = a
    exp = 254  # a^(255-1) = a^254
    while exp:
        if exp & 1:
            result = _gf256_mul(result, base)
        base = _gf256_mul(base, base)
        exp >>= 1
    return result

def _build_sbox():
    sbox = []
    for i in range(256):
        inv = _gf256_inv(i)
        # Affine transform (seperti AES)
        b = 0
        for bit in range(8):
            val = ((inv >> bit) ^ (inv >> ((bit + 4) % 8)) ^
                   (inv >> ((bit + 5) % 8)) ^ (inv >> ((bit + 6) % 8)) ^
                   (inv >> ((bit + 7) % 8)) ^ (0x63 >> bit)) & 1
            b |= val << bit
        sbox.append(b)
    return sbox

SBOX = _build_sbox()
INV_SBOX = [0] * 256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i

# ──────────────────────────────────────────────
# 2.  P-BOX  (permutasi 128 bit, fixed)
# ──────────────────────────────────────────────

def _build_pbox(size=128):
    """Buat P-Box deterministik dari konstanta sederhana (bukan random)."""
    pbox = list(range(size))
    # Dua tahap shuffle deterministik
    for i in range(size - 1, 0, -1):
        j = (i * 31 + 17) % (i + 1)
        pbox[i], pbox[j] = pbox[j], pbox[i]
    inv = [0] * size
    for i, p in enumerate(pbox):
        inv[p] = i
    return pbox, inv

PBOX, INV_PBOX = _build_pbox(128)

def permute_bits(block_bytes: bytes, pbox: list) -> bytes:
    """Permutasi bit sesuai pbox; block_bytes harus 16 byte."""
    # Kumpulkan semua bit
    bits = []
    for byte in block_bytes:
        for bit in range(7, -1, -1):
            bits.append((byte >> bit) & 1)
    # Permuatasikan
    permuted = [0] * 128
    for i, p in enumerate(pbox):
        permuted[p] = bits[i]
    # Kembalikan ke bytes
    out = bytearray(16)
    for i in range(16):
        val = 0
        for bit in range(8):
            val = (val << 1) | permuted[i * 8 + bit]
        out[i] = val
    return bytes(out)

# ──────────────────────────────────────────────
# 3.  KEY SCHEDULE
# ──────────────────────────────────────────────

ROUND_COUNTS = {16: 10, 24: 12, 32: 14}  # key_bytes -> rounds

_RCON = [1]
for _ in range(29):
    _RCON.append(_gf256_mul(_RCON[-1], 2))

def key_schedule(key: bytes) -> list:
    """Hasilkan round keys dari key 16/24/32 byte."""
    key_len = len(key)
    if key_len not in ROUND_COUNTS:
        raise ValueError("Key harus 16, 24, atau 32 byte")
    rounds = ROUND_COUNTS[key_len]
    Nk = key_len // 4
    Nr = rounds
    total_words = 4 * (Nr + 1)

    W = []
    for i in range(Nk):
        W.append(list(key[i*4:(i+1)*4]))

    for i in range(Nk, total_words):
        temp = list(W[i - 1])
        if i % Nk == 0:
            # RotWord + SubWord + Rcon
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= _RCON[i // Nk - 1]
        elif Nk > 6 and i % Nk == 4:
            temp = [SBOX[b] for b in temp]
        W.append([W[i - Nk][j] ^ temp[j] for j in range(4)])

    # Kelompokkan jadi round keys 16-byte
    round_keys = []
    for r in range(Nr + 1):
        rk = bytearray()
        for w in W[r*4:(r+1)*4]:
            rk.extend(w)
        round_keys.append(bytes(rk))
    return round_keys

# ──────────────────────────────────────────────
# 4.  BLOCK CIPHER  (satu blok 16 byte)
# ──────────────────────────────────────────────

def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def encrypt_block(plaintext: bytes, round_keys: list) -> bytes:
    """Enkripsi satu blok 16 byte."""
    rounds = len(round_keys) - 1
    state = _xor_bytes(plaintext, round_keys[0])  # Initial AddRoundKey

    for r in range(1, rounds + 1):
        # (a) SubBytes
        state = bytes(SBOX[b] for b in state)
        # (b) Permutasi bit (diffusion)
        state = permute_bits(state, PBOX)
        # (c) AddRoundKey
        state = _xor_bytes(state, round_keys[r])

    return state

def decrypt_block(ciphertext: bytes, round_keys: list) -> bytes:
    """Dekripsi satu blok 16 byte."""
    rounds = len(round_keys) - 1
    state = ciphertext

    for r in range(rounds, 0, -1):
        # Balik AddRoundKey
        state = _xor_bytes(state, round_keys[r])
        # Balik Permutasi bit
        state = permute_bits(state, INV_PBOX)
        # Balik SubBytes
        state = bytes(INV_SBOX[b] for b in state)

    state = _xor_bytes(state, round_keys[0])
    return state

# ──────────────────────────────────────────────
# 5.  MODE CBC  (Cipher Block Chaining)
# ──────────────────────────────────────────────

BLOCK_SIZE = 16

def pad_pkcs7(data: bytes) -> bytes:
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len] * pad_len)

def unpad_pkcs7(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len == 0 or pad_len > BLOCK_SIZE:
        raise ValueError("Padding tidak valid")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Padding rusak (kunci salah?)")
    return data[:-pad_len]

def cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    round_keys = key_schedule(key)
    padded = pad_pkcs7(plaintext)
    prev = iv
    ciphertext = b""
    for i in range(0, len(padded), BLOCK_SIZE):
        block = padded[i:i + BLOCK_SIZE]
        block = _xor_bytes(block, prev)       # XOR dengan IV/ciphertext sebelumnya
        enc = encrypt_block(block, round_keys)
        ciphertext += enc
        prev = enc
    return ciphertext

def cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    round_keys = key_schedule(key)
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Panjang ciphertext bukan kelipatan 16")
    prev = iv
    plaintext = b""
    for i in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[i:i + BLOCK_SIZE]
        dec = decrypt_block(block, round_keys)
        plaintext += _xor_bytes(dec, prev)    # XOR balik
        prev = block
    return unpad_pkcs7(plaintext)

# ──────────────────────────────────────────────
# 6.  UTILITAS  (hex, key derivasi sederhana)
# ──────────────────────────────────────────────

def derive_key(password: str, key_size: int = 16) -> bytes:
    """
    Derivasi key dari password tanpa library:
    XOR-fold + iterasi hash sederhana (tidak sekuat PBKDF2,
    tapi cukup untuk demo akademik).
    """
    pw_bytes = password.encode('utf-8')
    # Buat seed 64 byte dari password
    seed = bytearray(64)
    for i, b in enumerate(pw_bytes):
        seed[i % 64] ^= b ^ ((b * 31 + i) & 0xFF)

    # Iterasi mixing 1024x
    for _ in range(1024):
        new_seed = bytearray(64)
        for i in range(64):
            new_seed[i] = SBOX[(seed[i] ^ seed[(i + 13) % 64] ^ (i * 7 + 3)) & 0xFF]
        seed = new_seed

    return bytes(seed[:key_size])

def generate_iv() -> bytes:
    """IV acak 16 byte dari os.urandom."""
    return os.urandom(BLOCK_SIZE)

def to_hex(data: bytes) -> str:
    return data.hex()

def from_hex(s: str) -> bytes:
    return bytes.fromhex(s)

# ──────────────────────────────────────────────
# 7.  ANTARMUKA CLI
# ──────────────────────────────────────────────

def print_banner():
    banner = r"""
╔══════════════════════════════════════════════════════════╗
║          CUSTOM BLOCK CIPHER  —  CBC MODE               ║
║  Fungsi kriptografi:                                    ║
║    ✔ S-Box (GF(2^8) multiplicative inverse + affine)   ║
║    ✔ P-Box (bit permutation, 128-bit)                   ║
║    ✔ Key Schedule (round key expansion via SBOX/RCON)   ║
║    ✔ CBC chaining (XOR IV/prev-block)                   ║
║  Mode: CBC  |  Block: 128-bit  |  Key: 128/192/256-bit  ║
╚══════════════════════════════════════════════════════════╝
"""
    print(banner)

def choose_key_size() -> int:
    print("Pilih ukuran kunci:")
    print("  [1] 128-bit  (16 byte)  — 10 round")
    print("  [2] 192-bit  (24 byte)  — 12 round")
    print("  [3] 256-bit  (32 byte)  — 14 round")
    choice = input("Pilihan (1/2/3) [default=1]: ").strip() or "1"
    return {1: 16, 2: 24, 3: 32}.get(int(choice), 16)

def get_password(prompt="Password/kunci (teks bebas): ") -> str:
    import getpass
    try:
        return getpass.getpass(prompt)
    except Exception:
        return input(prompt)

def input_choice_menu(mode: str) -> tuple:
    """Kembalikan (data_bytes, source_label, is_binary)."""
    print(f"\n— Mode {mode} —")
    print("  [1] Input teks langsung")
    print("  [2] Baca dari file .txt")
    print("  [3] Baca dari file biner (gambar/pdf/dll)")
    choice = input("Pilihan (1/2/3): ").strip()

    if choice == "1":
        text = input("Masukkan teks: ")
        return text.encode('utf-8'), "<teks_langsung>", False
    elif choice == "2":
        path = input("Path file .txt: ").strip()
        with open(path, 'r', encoding='utf-8') as f:
            data = f.read().encode('utf-8')
        return data, path, False
    elif choice == "3":
        path = input("Path file biner: ").strip()
        with open(path, 'rb') as f:
            data = f.read()
        return data, path, True
    else:
        print("Pilihan tidak valid, default teks langsung.")
        text = input("Masukkan teks: ")
        return text.encode('utf-8'), "<teks_langsung>", False

def run_encrypt():
    key_size = choose_key_size()
    password = get_password()
    key = derive_key(password, key_size)
    iv = generate_iv()

    data, label, is_binary = input_choice_menu("ENKRIPSI")

    t0 = time.perf_counter()
    ciphertext = cbc_encrypt(data, key, iv)
    elapsed = time.perf_counter() - t0

    # Simpan: IV (16 byte) + ciphertext
    combined = iv + ciphertext
    combined_hex = to_hex(combined)

    print(f"\n✔ Berhasil dienkripsi dalam {elapsed*1000:.2f} ms")
    print(f"  Ukuran plaintext  : {len(data)} byte")
    print(f"  Ukuran ciphertext : {len(ciphertext)} byte")
    print(f"\n[HASIL HEX — simpan ini untuk dekripsi]\n{combined_hex}\n")

    save = input("Simpan ke file? (y/n) [n]: ").strip().lower()
    if save == 'y':
        out_path = input("Nama file output [cipher_out.txt]: ").strip() or "cipher_out.txt"
        with open(out_path, 'w') as f:
            f.write(combined_hex)
        print(f"  → Tersimpan di: {out_path}")

def run_decrypt():
    key_size = choose_key_size()
    password = get_password()
    key = derive_key(password, key_size)

    print("\n— Mode DEKRIPSI —")
    print("  [1] Tempel hex ciphertext langsung")
    print("  [2] Baca dari file hex")
    c = input("Pilihan (1/2): ").strip()

    if c == "1":
        hex_str = input("Hex ciphertext: ").strip()
    else:
        path = input("Path file hex: ").strip()
        with open(path, 'r') as f:
            hex_str = f.read().strip()

    combined = from_hex(hex_str)
    if len(combined) < BLOCK_SIZE + BLOCK_SIZE:
        print("Data terlalu pendek / tidak valid.")
        return

    iv = combined[:BLOCK_SIZE]
    ciphertext = combined[BLOCK_SIZE:]

    try:
        t0 = time.perf_counter()
        plaintext = cbc_decrypt(ciphertext, key, iv)
        elapsed = time.perf_counter() - t0
    except Exception as e:
        print(f"\n✘ Dekripsi gagal: {e}")
        return

    print(f"\n✔ Berhasil didekripsi dalam {elapsed*1000:.2f} ms")
    print(f"  Ukuran ciphertext : {len(ciphertext)} byte")
    print(f"  Ukuran plaintext  : {len(plaintext)} byte")

    # Coba tampilkan sebagai teks
    try:
        text = plaintext.decode('utf-8')
        print(f"\n[HASIL TEKS]\n{text}\n")
    except UnicodeDecodeError:
        print("\n[Data biner — tidak bisa ditampilkan sebagai teks]")

    save = input("Simpan ke file? (y/n) [n]: ").strip().lower()
    if save == 'y':
        out_path = input("Nama file output: ").strip()
        mode = 'wb' if out_path else 'wb'
        with open(out_path, 'wb') as f:
            f.write(plaintext)
        print(f"  → Tersimpan di: {out_path}")

def run_demo():
    """Demo enkripsi-dekripsi otomatis tanpa input user."""
    print("\n=== DEMO OTOMATIS ===")
    password = "kunci_rahasia_123"
    key = derive_key(password, 16)
    iv = generate_iv()

    samples = [
        ("Teks pendek", b"Hello, World! Ini pesan rahasia."),
        ("Teks panjang", b"A" * 128 + b"Akhir pesan." ),
    ]

    for label, pt in samples:
        ct = cbc_encrypt(pt, key, iv)
        recovered = cbc_decrypt(ct, key, iv)
        ok = "✔" if recovered == pt else "✘"
        print(f"  {ok} [{label}] {len(pt)}B → {len(ct)}B (cipher) → {len(recovered)}B (recover)")

    print("\nDemo selesai.\n")

def main():
    print_banner()
    while True:
        print("MENU UTAMA")
        print("  [1] Enkripsi")
        print("  [2] Dekripsi")
        print("  [3] Demo otomatis")
        print("  [0] Keluar")
        choice = input("\nPilihan: ").strip()

        if choice == "1":
            run_encrypt()
        elif choice == "2":
            run_decrypt()
        elif choice == "3":
            run_demo()
        elif choice == "0":
            print("Sampai jumpa!")
            break
        else:
            print("Pilihan tidak dikenal.\n")

if __name__ == "__main__":
    main()
