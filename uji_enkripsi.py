#!/Library/Developer/CommandLineTools/usr/bin/python3
"""
Program Pengujian Enkripsi Citra Digital Berlapis: DES dan TEA.
Menguji skema enkripsi tunggal dan berlapis (DES, TEA, DES-TEA, TEA-DES),
mengukur metrik keamanan dan waktu komputasi, menyimpan citra hasil,
serta mengekspor seluruh hasil ke file Excel hasil_uji.xlsx.
"""

import os
import sys
import math
import time
import struct
import random
import re
import platform
import argparse
from datetime import datetime
from PIL import Image
import numpy as np
import pandas as pd
import openpyxl
from openpyxl.worksheet.formula import ArrayFormula
from Crypto.Cipher import AES, DES


# ==============================================================================
# 0. KONSTANTA & FUNGSI DASAR TEA SESUAI SPESIFIKASI WHEELER & NEEDHAM (1994)
# ==============================================================================
MASK = 0xFFFFFFFF
DELTA = 0x9E3779B9

# Tabel lookup cepat untuk menghitung jumlah bit 1 (popcount) pada byte 0..255
POPCOUNT_TABLE = np.array([bin(i).count('1') for i in range(256)], dtype=np.uint8)

# Pemetaan nama folder volume standar
VOLUME_MAP = {
    'aerials': 'Aerials',
    'misc': 'Miscellaneous',
    'sequences': 'Sequences',
    'textures': 'Textures'
}


def _f(v, s, ka, kb):
    """Fungsi pembantu putaran Feistel algoritma TEA."""
    return ((((v << 4) + ka) & MASK) ^ ((v + s) & MASK) ^ (((v >> 5) + kb) & MASK))


def tea_encrypt_block(block8, key16):
    """Enkripsi satu blok 8-byte menggunakan kunci 16-byte dengan algoritma TEA."""
    v0, v1 = struct.unpack(">2I", block8)
    k = struct.unpack(">4I", key16)
    s = 0
    for _ in range(32):
        s = (s + DELTA) & MASK
        v0 = (v0 + _f(v1, s, k[0], k[1])) & MASK
        v1 = (v1 + _f(v0, s, k[2], k[3])) & MASK
    return struct.pack(">2I", v0, v1)


def tea_decrypt_block(block8, key16):
    """Dekripsi satu blok 8-byte menggunakan kunci 16-byte dengan algoritma TEA."""
    v0, v1 = struct.unpack(">2I", block8)
    k = struct.unpack(">4I", key16)
    s = (DELTA * 32) & MASK
    for _ in range(32):
        v1 = (v1 - _f(v0, s, k[2], k[3])) & MASK
        v0 = (v0 - _f(v1, s, k[0], k[1])) & MASK
        s = (s - DELTA) & MASK
    return struct.pack(">2I", v0, v1)


# ==============================================================================
# 1. PADDING PKCS#7 & PEMBERSIHAN NAMA
# ==============================================================================
def pad_pkcs7(data: bytes, block_size: int = 8) -> bytes:
    """Menerapkan padding PKCS#7 ke kelipatan block_size (8 byte)."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def unpad_pkcs7(data: bytes, block_size: int = 8) -> bytes:
    """Menghilangkan padding PKCS#7 dari data terdekripsi."""
    if not data:
        return data
    pad_len = data[-1]
    if 1 <= pad_len <= block_size and data[-pad_len:] == bytes([pad_len] * pad_len):
        return data[:-pad_len]
    return data


def sanitize_name(name: str) -> str:
    """
    Mengganti karakter yang tidak aman untuk nama file/folder dengan garis bawah.
    Karakter titik pada nama citra tetap dipertahankan.
    """
    return re.sub(r'[/\\:\s]', '_', str(name))


def map_volume_name(dir_name: str) -> str:
    """Memetakan nama folder volume sesuai aturan (aerials->Aerials, misc->Miscellaneous, dll)."""
    cleaned = dir_name.strip()
    return VOLUME_MAP.get(cleaned.lower(), cleaned)


def flip_key_bit(key: bytes) -> bytes:
    """
    Membalik bit kedua (nilai 0x02) dari byte pertama kunci.
    Bit terendah tiap byte tidak dipakai karena DES mengabaikan bit paritas (bit terendah setiap byte kunci).
    """
    k = bytearray(key)
    k[0] ^= 0x02
    return bytes(k)


# ==============================================================================
# 2. IMPLEMENTASI FUNGSI-FUNGSI UTAMA SESUAI SPESIFIKASI TUGAS
# ==============================================================================
def verify_tea():
    """
    Memverifikasi kebenaran implementasi TEA terhadap vektor uji acuan
    dari Wheeler dan Needham (1994) serta uji konsistensi round-trip.
    Hentikan program jika verifikasi gagal.
    """
    print("[*] Menjalankan verifikasi mandatori algoritma TEA...", flush=True)
    # Vektor Uji 1: Kunci 0 dan Plaintext 0 -> Ciphertext: 41ea3a0a94baa940
    k0 = b'\x00' * 16
    p0 = b'\x00' * 8
    expected_c0 = bytes.fromhex("41ea3a0a94baa940")
    c0 = tea_encrypt_block(p0, k0)
    if c0 != expected_c0:
        print(f"[FATAL] Verifikasi TEA gagal pada Vektor Uji 1 (Kunci 0): hasil={c0.hex()}, ekspektasi={expected_c0.hex()}", flush=True)
        sys.exit(1)

    dec_p0 = tea_decrypt_block(c0, k0)
    if dec_p0 != p0:
        print("[FATAL] Verifikasi TEA gagal pada dekripsi Vektor Uji 1!", flush=True)
        sys.exit(1)

    # Vektor Uji 2: Nilai uji variatif
    k1 = b'\xa5\x6b\xab\xcd\x00\x00\x00\x00\xff\xff\xff\xff\xab\xcd\xef\x01'
    p1 = b'\x01\x23\x45\x67\x89\xab\xcd\xef'
    expected_c1 = bytes.fromhex("a0761126d09724fd")
    c1 = tea_encrypt_block(p1, k1)
    if c1 != expected_c1:
        print(f"[FATAL] Verifikasi TEA gagal pada Vektor Uji 2: hasil={c1.hex()}, ekspektasi={expected_c1.hex()}", flush=True)
        sys.exit(1)

    dec_p1 = tea_decrypt_block(c1, k1)
    if dec_p1 != p1:
        print("[FATAL] Verifikasi TEA gagal pada dekripsi Vektor Uji 2!", flush=True)
        sys.exit(1)

    print("    -> Verifikasi TEA berhasil: 100% cocok dengan vektor acuan Wheeler & Needham (1994).\n", flush=True)


def parse_args():
    """Mem-parsing argumen command line."""
    parser = argparse.ArgumentParser(
        description="Program Pengujian Enkripsi Citra Berlapis: DES dan TEA",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "--input",
        type=str,
        default="citra/",
        help="Satu file citra, satu folder, atau beberapa path dipisahkan koma (default: citra/)"
    )
    parser.add_argument(
        "--metadata",
        type=str,
        default=None,
        help="Path file CSV metadata citra opsional (kolom: id_citra, nama_citra, volume, jenis_citra)"
    )
    parser.add_argument(
        "--output",
        type=str,
        default="hasil/",
        help="Folder penyimpanan citra hasil dan file Excel hasil_uji.xlsx (default: hasil/)"
    )
    parser.add_argument(
        "--reps",
        type=int,
        default=10,
        help="Jumlah ulangan pengukuran waktu enkripsi dan dekripsi (default: 10)"
    )
    parser.add_argument(
        "--seragam",
        dest="seragam",
        action="store_true",
        default=True,
        help="Menambahkan citra pembanding 'Seragam' 256x256 (default: aktif)"
    )
    parser.add_argument(
        "--no-seragam",
        dest="seragam",
        action="store_false",
        help="Menonaktifkan penambahan citra pembanding 'Seragam'"
    )
    return parser.parse_args()


def to_grayscale_8bit(pil_img: Image.Image, filename: str, log_list: list) -> Image.Image:
    """
    Mengonversi citra PIL ke grayscale 8-bit.
    - Mendukung mode 'L' (langsung) dan 'RGB' (Image.convert('L')).
    - Jika mode bernilai > 8-bit (I, I;16, I;16B, F), skalakan ke 0..255 dengan normalisasi min-max numpy lalu uint8.
    Tindakan dicatat pada log_list untuk dilaporkan di sheet lingkungan.
    """
    try:
        pil_img.seek(0)
    except Exception:
        pass

    mode = pil_img.mode
    if mode in ("I", "I;16", "I;16B", "F"):
        arr = np.array(pil_img, dtype=np.float64)
        min_val = float(arr.min())
        max_val = float(arr.max())
        if max_val > min_val:
            norm = (arr - min_val) / (max_val - min_val) * 255.0
        else:
            norm = np.zeros_like(arr, dtype=np.float64)
        arr_uint8 = np.clip(norm, 0, 255).astype(np.uint8)
        gray_img = Image.fromarray(arr_uint8)
        log_list.append(f"Citra '{filename}': mode '{mode}' dinormalisasi min-max ke 8-bit uint8.")
        return gray_img
    elif mode == "RGB":
        return pil_img.convert("L")
    elif mode == "L":
        return pil_img.copy()
    else:
        gray_img = pil_img.convert("L")
        return gray_img


def resize_square(pil_img: Image.Image, filename: str, log_list: list):
    """
    Memastikan citra berbentuk persegi 256x256 atau 512x512 piksel.
    Jika ukuran bukan 256 atau 512 piksel: potong bagian tengah menjadi persegi,
    lalu ubah ukurannya dengan resampling LANCZOS (512 jika sisi terpendek > 256, selain itu 256).
    Mengembalikan (pil_image_final, ukuran_str).
    """
    w, h = pil_img.size
    if w == h and w in (256, 512):
        return pil_img, f"{w}x{h}"

    min_dim = min(w, h)
    left = (w - min_dim) // 2
    top = (h - min_dim) // 2
    right = left + min_dim
    bottom = top + min_dim
    cropped = pil_img.crop((left, top, right, bottom))

    target_size = 512 if min_dim > 256 else 256
    resample_method = getattr(Image, 'Resampling', Image).LANCZOS
    resized = cropped.resize((target_size, target_size), resample=resample_method)

    log_list.append(
        f"Citra '{filename}': dipotong tengah dari {w}x{h} dan diubah ukuran ke {target_size}x{target_size} piksel (LANCZOS)."
    )
    return resized, f"{target_size}x{target_size}"


def load_images(input_arg: str, metadata_path: str, add_seragam: bool,
                log_conversion: list, log_failed: list, log_warnings: list):
    """
    Memuat seluruh citra dari input (file tunggal, folder, atau beberapa path dipisahkan koma),
    melewati file tersembunyi (diawali titik) dan file non-citra,
    mencocokkan metadata jika tersedia, melakukan konversi citra,
    memeriksa peringatan nomor urut berdekatan pada folder sequences,
    serta menambahkan citra Seragam jika parameter add_seragam bernilai True.
    """
    valid_exts = {'.png', '.tif', '.tiff', '.jpg', '.jpeg', '.bmp', '.pgm'}
    raw_paths = [p.strip().strip("'\"") for p in input_arg.split(",") if p.strip()]

    file_list = []
    for p in raw_paths:
        if os.path.isfile(p):
            fname = os.path.basename(p)
            if fname.startswith('.'):
                continue
            ext = os.path.splitext(p)[1].lower()
            if ext in valid_exts:
                file_list.append(os.path.abspath(p))
            else:
                log_failed.append(f"File '{p}' dilewati karena bukan ekstensi citra yang didukung.")
        elif os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in sorted(files):
                    if f.startswith('.'):
                        continue
                    ext = os.path.splitext(f)[1].lower()
                    if ext in valid_exts:
                        file_list.append(os.path.abspath(os.path.join(root, f)))
        else:
            log_failed.append(f"Path input '{p}' tidak ditemukan.")

    file_list = sorted(list(set(file_list)))

    if not file_list and not add_seragam:
        print(f"[FATAL] Tidak ada file citra yang ditemukan dari input: '{input_arg}'", flush=True)
        sys.exit(1)

    # Deteksi peringatan nomor urut berdekatan pada folder sequences
    seq_files = [f for f in file_list if os.path.basename(os.path.dirname(f)).lower() == 'sequences']
    for i in range(len(seq_files)):
        for j in range(i + 1, len(seq_files)):
            f1, f2 = os.path.basename(seq_files[i]), os.path.basename(seq_files[j])
            stem1, stem2 = os.path.splitext(f1)[0], os.path.splitext(f2)[0]
            m1 = re.match(r'^(.*?)(\d+)$', stem1)
            m2 = re.match(r'^(.*?)(\d+)$', stem2)
            if m1 and m2 and m1.group(1) == m2.group(1):
                n1 = int(m1.group(2))
                n2 = int(m2.group(2))
                if abs(n1 - n2) == 1:
                    w_msg = f"Peringatan sequences: {f1} dan {f2} memiliki nomor urut berdekatan ({n1} dan {n2})."
                    log_warnings.append(w_msg)

    # Muat metadata CSV jika diberikan
    meta_lookup = {}
    if metadata_path and os.path.exists(metadata_path):
        try:
            df_meta = pd.read_csv(metadata_path)
            for _, r in df_meta.iterrows():
                nama = str(r.get('nama_citra', '')).strip()
                if nama:
                    meta_lookup[nama] = {
                        'id_citra': str(r.get('id_citra', '')).strip(),
                        'nama_citra': nama,
                        'volume': str(r.get('volume', '')).strip(),
                        'jenis_citra': str(r.get('jenis_citra', 'Uji')).strip()
                    }
        except Exception as e:
            log_failed.append(f"Gagal membaca file metadata CSV '{metadata_path}': {e}")

    images_data = []
    curr_idx = 1

    for fpath in file_list:
        fname = os.path.basename(fpath)
        stem = os.path.splitext(fname)[0]
        raw_parent_dir = os.path.basename(os.path.dirname(fpath))
        mapped_vol = map_volume_name(raw_parent_dir)

        try:
            with Image.open(fpath) as opened_img:
                gray_img = to_grayscale_8bit(opened_img, fname, log_conversion)
                final_img, ukuran_str = resize_square(gray_img, fname, log_conversion)
                mat_np = np.array(final_img, dtype=np.uint8)
        except Exception as e:
            log_failed.append(f"Gagal membuka file citra '{fpath}': {e}")
            continue

        if stem in meta_lookup:
            m = meta_lookup[stem]
            id_citra = m.get('id_citra') or f"C{curr_idx:02d}"
            nama_citra = m.get('nama_citra') or stem
            volume = m.get('volume') or mapped_vol
            jenis_citra = m.get('jenis_citra') or "Uji"
        else:
            id_citra = f"C{curr_idx:02d}"
            nama_citra = stem
            volume = mapped_vol
            jenis_citra = "Uji"

        curr_idx += 1
        images_data.append({
            'id_citra': id_citra,
            'nama_citra': nama_citra,
            'volume': volume,
            'nama_file': fname,
            'ukuran_piksel': ukuran_str,
            'jenis_citra': jenis_citra,
            'matrix_np': mat_np,
            'pil_img': final_img
        })

    # Tambahkan citra Seragam jika aktif
    if add_seragam:
        seragam_mat = np.full((256, 256), 128, dtype=np.uint8)
        seragam_pil = Image.fromarray(seragam_mat)
        images_data.append({
            'id_citra': "C00",
            'nama_citra': "Seragam",
            'volume': "Pembanding",
            'nama_file': "Seragam",
            'ukuran_piksel': "256x256",
            'jenis_citra': "Pembanding",
            'matrix_np': seragam_mat,
            'pil_img': seragam_pil
        })

    if not images_data:
        print("[FATAL] Tidak ada citra valid yang berhasil diproses setelah validasi input.", flush=True)
        sys.exit(1)

    return images_data


def tea_encrypt_cbc(data_bytes: bytes, key16: bytes, iv8: bytes) -> bytes:
    """Enkripsi data bytes menggunakan algoritma TEA dalam mode CBC."""
    c_prev = iv8
    res = bytearray()
    for i in range(0, len(data_bytes), 8):
        block = data_bytes[i:i+8]
        xored = (int.from_bytes(block, 'big') ^ int.from_bytes(c_prev, 'big')).to_bytes(8, 'big')
        enc = tea_encrypt_block(xored, key16)
        res.extend(enc)
        c_prev = enc
    return bytes(res)


def tea_decrypt_cbc(data_bytes: bytes, key16: bytes, iv8: bytes) -> bytes:
    """Dekripsi data bytes menggunakan algoritma TEA dalam mode CBC."""
    c_prev = iv8
    res = bytearray()
    for i in range(0, len(data_bytes), 8):
        block = data_bytes[i:i+8]
        dec = tea_decrypt_block(block, key16)
        plain = (int.from_bytes(dec, 'big') ^ int.from_bytes(c_prev, 'big')).to_bytes(8, 'big')
        res.extend(plain)
        c_prev = block
    return bytes(res)


def des_encrypt_cbc(data_bytes: bytes, key8: bytes, iv8: bytes) -> bytes:
    """Enkripsi data bytes menggunakan algoritma DES mode CBC dari PyCryptodome."""
    cipher = DES.new(key8, DES.MODE_CBC, iv8)
    return cipher.encrypt(data_bytes)


def des_decrypt_cbc(data_bytes: bytes, key8: bytes, iv8: bytes) -> bytes:
    """Dekripsi data bytes menggunakan algoritma DES mode CBC dari PyCryptodome."""
    cipher = DES.new(key8, DES.MODE_CBC, iv8)
    return cipher.decrypt(data_bytes)


def aes_encrypt_cbc(data_bytes: bytes, key16: bytes, iv16: bytes) -> bytes:
    """Enkripsi AES-128 mode CBC. Data harus kelipatan 16 byte (sudah dipadatkan)."""
    return AES.new(key16, AES.MODE_CBC, iv16).encrypt(data_bytes)


def aes_decrypt_cbc(data_bytes: bytes, key16: bytes, iv16: bytes) -> bytes:
    """Dekripsi AES-128 mode CBC."""
    return AES.new(key16, AES.MODE_CBC, iv16).decrypt(data_bytes)


def blok_padding(scheme: str) -> int:
    """Ukuran blok padding: 16 byte jika skema memuat AES, selain itu 8 byte."""
    return 16 if "AES" in scheme else 8


def kunci_lapis_pertama_dibalik(scheme, k1, k2, k3):
    """
    Mengembalikan (k1, k2, k3) dengan bit kedua byte pertama dibalik pada kunci lapisan pertama.
    DES dan DES-TEA: K1. AES-128 dan AES-TEA: K3. TEA dan TEA-DES: K2.
    """
    if scheme in ("DES", "DES-TEA"):
        return flip_key_bit(k1), k2, k3
    if scheme in ("AES-128", "AES-TEA"):
        return k1, k2, flip_key_bit(k3)
    return k1, flip_key_bit(k2), k3


def encrypt_scheme(data_bytes: bytes, scheme: str, k1: bytes, k2: bytes, iv1: bytes, iv2: bytes, k3: bytes = None, iv3: bytes = None) -> bytes:
    """
    Menjalankan enkripsi sesuai skema (DES, TEA, DES-TEA, TEA-DES).
    Padding PKCS#7 diterapkan pada plaintext sebelum tahap enkripsi pertama.
    """
    padded = pad_pkcs7(data_bytes, blok_padding(scheme))
    if scheme == "DES":
        return des_encrypt_cbc(padded, k1, iv1)
    elif scheme == "TEA":
        return tea_encrypt_cbc(padded, k2, iv2)
    elif scheme == "AES-128":
        return aes_encrypt_cbc(padded, k3, iv3)
    elif scheme == "AES-TEA":
        l1 = aes_encrypt_cbc(padded, k3, iv3)
        return tea_encrypt_cbc(l1, k2, iv2)
    elif scheme == "DES-TEA":
        l1 = des_encrypt_cbc(padded, k1, iv1)
        return tea_encrypt_cbc(l1, k2, iv2)
    elif scheme == "TEA-DES":
        l1 = tea_encrypt_cbc(padded, k2, iv2)
        return des_encrypt_cbc(l1, k1, iv1)
    else:
        raise ValueError(f"Skema enkripsi tidak dikenal: {scheme}")


def decrypt_scheme(cipher_bytes: bytes, scheme: str, k1: bytes, k2: bytes, iv1: bytes, iv2: bytes, unpad: bool = True, k3: bytes = None, iv3: bytes = None) -> bytes:
    """
    Menjalankan dekripsi sesuai skema dalam urutan terbalik dari enkripsi.
    - DES-TEA: dekripsi TEA dulu (K2), lalu DES (K1).
    - TEA-DES: dekripsi DES dulu (K1), lalu TEA (K2).
    Padding PKCS#7 dibuang setelah tahap dekripsi terakhir jika unpad bernilai True.
    """
    if scheme == "DES":
        dec = des_decrypt_cbc(cipher_bytes, k1, iv1)
    elif scheme == "TEA":
        dec = tea_decrypt_cbc(cipher_bytes, k2, iv2)
    elif scheme == "AES-128":
        dec = aes_decrypt_cbc(cipher_bytes, k3, iv3)
    elif scheme == "AES-TEA":
        l1 = tea_decrypt_cbc(cipher_bytes, k2, iv2)
        dec = aes_decrypt_cbc(l1, k3, iv3)
    elif scheme == "DES-TEA":
        l1 = tea_decrypt_cbc(cipher_bytes, k2, iv2)
        dec = des_decrypt_cbc(l1, k1, iv1)
    elif scheme == "TEA-DES":
        l1 = des_decrypt_cbc(cipher_bytes, k1, iv1)
        dec = tea_decrypt_cbc(l1, k2, iv2)
    else:
        raise ValueError(f"Skema dekripsi tidak dikenal: {scheme}")

    return unpad_pkcs7(dec, blok_padding(scheme)) if unpad else dec


def compute_metrics(P_mat: np.ndarray, scheme: str, k1: bytes, k2: bytes, iv1: bytes, iv2: bytes, k3: bytes = None, iv3: bytes = None) -> dict:
    """
    Menghitung seluruh metrik keamanan citra cipher untuk satu skema:
    - Entropi Shannon
    - Uji Chi-Kuadrat Keseragaman Histogram
    - Koefisien Korelasi Pearson (Horizontal, Vertikal, Diagonal)
    - Analisis Diferensial (NPCR & UACI)
    - Avalanche Effect Kunci (%) menggunakan flip_key_bit
    - Sensitivitas Kunci (%) menggunakan flip_key_bit
    - Rekonstruksi (MSE & PSNR) dan Status Dekripsi
    """
    M, N = P_mat.shape
    total = M * N
    P_bytes = P_mat.tobytes()

    # 1. Enkripsi citra asli
    C_full_bytes = encrypt_scheme(P_bytes, scheme, k1, k2, iv1, iv2, k3, iv3)
    C_mat = np.frombuffer(C_full_bytes[:total], dtype=np.uint8).reshape((M, N))

    # 2. Dekripsi citra dengan kunci benar
    dec_bytes = decrypt_scheme(C_full_bytes, scheme, k1, k2, iv1, iv2, unpad=True, k3=k3, iv3=iv3)
    if len(dec_bytes) == total:
        dec_mat = np.frombuffer(dec_bytes, dtype=np.uint8).reshape((M, N))
    else:
        dec_mat = np.frombuffer(dec_bytes[:total], dtype=np.uint8).reshape((M, N))

    # a) Entropi Shannon
    flat_c = C_mat.flatten()
    counts = np.bincount(flat_c, minlength=256)
    probs = counts / total
    nonzero_probs = probs[probs > 0]
    entropi = float(-np.sum(nonzero_probs * np.log2(nonzero_probs)))

    # b) Chi-Kuadrat
    expected = total / 256.0
    chi_kuadrat = float(np.sum((counts - expected) ** 2 / expected))

    # c) Korelasi Pearson (Horizontal, Vertikal, Diagonal)
    rng_corr = random.Random(12345)
    coords = [(rng_corr.randrange(M - 1), rng_corr.randrange(N - 1)) for _ in range(3000)]

    x_h = np.array([C_mat[i, j] for i, j in coords], dtype=np.float64)
    y_h = np.array([C_mat[i, j + 1] for i, j in coords], dtype=np.float64)

    x_v = np.array([C_mat[i, j] for i, j in coords], dtype=np.float64)
    y_v = np.array([C_mat[i + 1, j] for i, j in coords], dtype=np.float64)

    x_d = np.array([C_mat[i, j] for i, j in coords], dtype=np.float64)
    y_d = np.array([C_mat[i + 1, j + 1] for i, j in coords], dtype=np.float64)

    def _pearson(x, y):
        x_diff = x - np.mean(x)
        y_diff = y - np.mean(y)
        denom = np.sqrt(np.sum(x_diff ** 2) * np.sum(y_diff ** 2))
        if denom == 0:
            return 0.0
        return float(np.sum(x_diff * y_diff) / denom)

    corr_h = _pearson(x_h, y_h)
    corr_v = _pearson(x_v, y_v)
    corr_d = _pearson(x_d, y_d)

    # d) NPCR & UACI
    P_prime = P_mat.copy()
    P_prime[0, 0] ^= 1
    C_prime_full = encrypt_scheme(P_prime.tobytes(), scheme, k1, k2, iv1, iv2, k3, iv3)
    C_prime_mat = np.frombuffer(C_prime_full[:total], dtype=np.uint8).reshape((M, N))

    diff_d = (C_mat != C_prime_mat)
    npcr = float(np.sum(diff_d) / total * 100.0)
    uaci = float(np.sum(np.abs(C_mat.astype(np.float64) - C_prime_mat.astype(np.float64))) / (255.0 * total) * 100.0)

    # e) Avalanche Kunci
    k1_mod, k2_mod, k3_mod = kunci_lapis_pertama_dibalik(scheme, k1, k2, k3)

    C_double_full = encrypt_scheme(P_bytes, scheme, k1_mod, k2_mod, iv1, iv2, k3_mod, iv3)
    C_double_mat = np.frombuffer(C_double_full[:total], dtype=np.uint8).reshape((M, N))

    xor_diff = np.bitwise_xor(C_mat, C_double_mat)
    diff_bits = np.sum(POPCOUNT_TABLE[xor_diff])
    avalanche_kunci = float(diff_bits / (8.0 * total) * 100.0)

    if scheme == "DES" and avalanche_kunci == 0.0:
        print("[PERINGATAN KRITIS] Nilai avalanche_kunci_persen untuk DES bernilai 0! Program dihentikan.", flush=True)
        sys.exit(1)

    # f) Sensitivitas Kunci
    dec_sens_bytes = decrypt_scheme(C_full_bytes, scheme, k1_mod, k2_mod, iv1, iv2, unpad=False, k3=k3_mod, iv3=iv3)
    dec_sens_mat = np.frombuffer(dec_sens_bytes[:total], dtype=np.uint8).reshape((M, N))
    diff_pixels = np.sum(dec_sens_mat != P_mat)
    sensitivitas_kunci = float(diff_pixels / total * 100.0)

    if scheme in ("DES", "DES-TEA", "AES-128", "AES-TEA") and sensitivitas_kunci == 0.0:
        print(f"[PERINGATAN KRITIS] Nilai sensitivitas_kunci_persen untuk {scheme} bernilai 0! Program dihentikan.", flush=True)
        sys.exit(1)

    # g) MSE & PSNR
    diff_recon = P_mat.astype(np.float64) - dec_mat.astype(np.float64)
    mse = float(np.mean(diff_recon ** 2))
    if mse == 0.0:
        psnr_db = ""
    else:
        psnr_db = round(float(10.0 * math.log10((255.0 ** 2) / mse)), 4)

    # h) Status Dekripsi
    is_ok = np.array_equal(P_mat, dec_mat)
    status_dekripsi = "OK" if is_ok else "GAGAL"
    if not is_ok:
        print(f"[PERINGATAN] Rekonstruksi citra untuk skema {scheme} TIDAK IDENTIK dengan citra asli!", flush=True)

    return {
        'C_mat': C_mat,
        'dec_mat': dec_mat,
        'C_full_bytes': C_full_bytes,
        'entropi': round(entropi, 4),
        'chi_kuadrat': round(chi_kuadrat, 4),
        'korelasi_horizontal': round(corr_h, 4),
        'korelasi_vertikal': round(corr_v, 4),
        'korelasi_diagonal': round(corr_d, 4),
        'npcr_persen': round(npcr, 4),
        'uaci_persen': round(uaci, 4),
        'avalanche_kunci_persen': round(avalanche_kunci, 4),
        'sensitivitas_kunci_persen': round(sensitivitas_kunci, 4),
        'mse': round(mse, 4),
        'psnr_db': psnr_db,
        'status_dekripsi': status_dekripsi
    }


def run_timing(plaintext_bytes: bytes, scheme: str, k1: bytes, k2: bytes, iv1: bytes, iv2: bytes, reps: int, k3: bytes = None, iv3: bytes = None) -> list:
    """
    Mengukur waktu komputasi enkripsi dan dekripsi sebanyak reps ulangan menggunakan time.perf_counter().
    Operasi I/O file tidak diikutsertakan dalam pengukuran waktu.
    """
    timing_records = []
    for r in range(1, reps + 1):
        t0 = time.perf_counter()
        cipher_bytes = encrypt_scheme(plaintext_bytes, scheme, k1, k2, iv1, iv2, k3, iv3)
        t_enc = time.perf_counter() - t0

        t1 = time.perf_counter()
        _ = decrypt_scheme(cipher_bytes, scheme, k1, k2, iv1, iv2, unpad=True, k3=k3, iv3=iv3)
        t_dec = time.perf_counter() - t1

        timing_records.append({
            'ulangan': r,
            'waktu_enkripsi_detik': t_enc,
            'waktu_dekripsi_detik': t_dec
        })
    return timing_records


def save_images(P_mat: np.ndarray, C_mat: np.ndarray, dec_mat: np.ndarray,
                scheme: str, volume: str, id_citra: str, nama_citra: str,
                output_folder: str, is_first_scheme_for_image: bool) -> tuple:
    """
    Menyimpan citra asli (hanya sekali per citra), citra terenkripsi, dan citra terdekripsi
    ke dalam folder: <output>/citra/<volume>/<id_citra>_<nama_citra>/
    Mengembalikan path relatif (file_terenkripsi, file_dekripsi) terhadap output_folder.
    """
    s_vol = sanitize_name(volume)
    s_name = sanitize_name(nama_citra)

    if volume == "Pembanding" and id_citra == "C00":
        rel_subfolder = os.path.join("citra", "Pembanding", "C00_Seragam")
    else:
        rel_subfolder = os.path.join("citra", s_vol, f"{id_citra}_{s_name}")

    full_target_dir = os.path.join(output_folder, rel_subfolder)
    os.makedirs(full_target_dir, exist_ok=True)

    if is_first_scheme_for_image:
        asli_path = os.path.join(full_target_dir, "asli.png")
        Image.fromarray(P_mat).save(asli_path)

    enc_filename = f"{scheme}_terenkripsi.png"
    dec_filename = f"{scheme}_dekripsi.png"

    enc_path = os.path.join(full_target_dir, enc_filename)
    dec_path = os.path.join(full_target_dir, dec_filename)

    Image.fromarray(C_mat).save(enc_path)
    Image.fromarray(dec_mat).save(dec_path)

    rel_enc = os.path.join(rel_subfolder, enc_filename).replace("\\", "/")
    rel_dec = os.path.join(rel_subfolder, dec_filename).replace("\\", "/")

    return rel_enc, rel_dec


def write_excel(df_metrik: pd.DataFrame, df_waktu: pd.DataFrame, df_lingkungan: pd.DataFrame, output_path: str):
    """
    Menulis hasil eksperimen ke file Excel hasil_uji.xlsx dengan 4 sheet:
    - metrik: data metrik keamanan per citra dan skema.
    - waktu: data waktu komputasi per ulangan.
    - lingkungan: spesifikasi sistem, log perlakuan citra, dan daftar peringatan.
    - ringkasan:
        1. Tabel Ringkasan Utama: rata-rata (AVERAGEIFS) dan simpangan baku (STDEV.S)
           per skema hanya untuk baris jenis_citra = 'Uji'.
        2. Tabel Ringkasan Kedua: per kombinasi skema dan ukuran_piksel (256 dan 512).
    Rumus STDEV.S ditulis sebagai ArrayFormula agar kompatibel dengan seluruh versi Excel.
    """
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    # 1. Tulis sheet mentah menggunakan pandas
    with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
        df_metrik.to_excel(writer, sheet_name="metrik", index=False)
        df_waktu.to_excel(writer, sheet_name="waktu", index=False)
        df_lingkungan.to_excel(writer, sheet_name="lingkungan", index=False)

    # 2. Buka dengan openpyxl untuk membuat sheet ringkasan secara terstruktur
    wb = openpyxl.load_workbook(output_path)
    ws_ringkasan = wb.create_sheet("ringkasan")

    schemes = ["DES", "TEA", "AES-128", "DES-TEA", "TEA-DES", "AES-TEA"]
    sizes = ["256", "512"]
    max_m_row = len(df_metrik) + 1
    max_w_row = len(df_waktu) + 1

    # Mapping metrik dari sheet metrik ke kolom Excel (1-based)
    metrics_map = [
        ("entropi", "H"),
        ("chi_kuadrat", "I"),
        ("korelasi_horizontal", "J"),
        ("korelasi_vertikal", "K"),
        ("korelasi_diagonal", "L"),
        ("npcr_persen", "M"),
        ("uaci_persen", "N"),
        ("avalanche_kunci_persen", "O"),
        ("sensitivitas_kunci_persen", "P"),
        ("mse", "Q"),
        ("psnr_db", "R")
    ]

    # --- TABEL 1: RINGKASAN UTAMA (PER SKEMA) ---
    headers_t1 = ["skema"]
    for m_name, _ in metrics_map:
        headers_t1.append(f"{m_name}_rata_rata")
        headers_t1.append(f"{m_name}_std")

    headers_t1.append("waktu_enkripsi_detik_rata_rata")
    headers_t1.append("waktu_enkripsi_detik_std")
    headers_t1.append("waktu_dekripsi_detik_rata_rata")
    headers_t1.append("waktu_dekripsi_detik_std")

    ws_ringkasan.append(headers_t1)

    for idx, sch in enumerate(schemes, start=2):
        curr_row = idx
        ws_ringkasan.cell(row=curr_row, column=1, value=sch)
        col_cursor = 2

        # Rumus metrik dari sheet metrik (hanya jenis_citra = "Uji")
        for _, col_letter in metrics_map:
            avg_formula = (
                f'=AVERAGEIFS(metrik!${col_letter}$2:${col_letter}${max_m_row}, '
                f'metrik!$F$2:$F${max_m_row}, "Uji", metrik!$G$2:$G${max_m_row}, A{curr_row})'
            )
            std_formula = (
                f'=IFERROR(_xlfn.STDEV.S(IF((metrik!$F$2:$F${max_m_row}="Uji")*'
                f'(metrik!$G$2:$G${max_m_row}=A{curr_row}), metrik!${col_letter}$2:${col_letter}${max_m_row})), "")'
            )
            ws_ringkasan.cell(row=curr_row, column=col_cursor, value=f'=IFERROR({avg_formula[1:]},"tidak ada data")')
            col_cursor += 1
            std_cell = ws_ringkasan.cell(row=curr_row, column=col_cursor)
            std_cell.value = ArrayFormula(ref=std_cell.coordinate, text=std_formula)
            col_cursor += 1

        # Rumus waktu dari sheet waktu (hanya citra Uji, mengecualikan id_citra C00)
        avg_enc_time = (
            f'=AVERAGEIFS(waktu!$D$2:$D${max_w_row}, '
            f'waktu!$B$2:$B${max_w_row}, A{curr_row}, waktu!$A$2:$A${max_w_row}, "<>C00")'
        )
        std_enc_time = (
            f'=IFERROR(_xlfn.STDEV.S(IF((waktu!$B$2:$B${max_w_row}=A{curr_row})*'
            f'(waktu!$A$2:$A${max_w_row}<>"C00"), waktu!$D$2:$D${max_w_row})), "")'
        )
        avg_dec_time = (
            f'=AVERAGEIFS(waktu!$E$2:$E${max_w_row}, '
            f'waktu!$B$2:$B${max_w_row}, A{curr_row}, waktu!$A$2:$A${max_w_row}, "<>C00")'
        )
        std_dec_time = (
            f'=IFERROR(_xlfn.STDEV.S(IF((waktu!$B$2:$B${max_w_row}=A{curr_row})*'
            f'(waktu!$A$2:$A${max_w_row}<>"C00"), waktu!$E$2:$E${max_w_row})), "")'
        )

        ws_ringkasan.cell(row=curr_row, column=col_cursor, value=avg_enc_time)
        col_cursor += 1
        std_enc_cell = ws_ringkasan.cell(row=curr_row, column=col_cursor)
        std_enc_cell.value = ArrayFormula(ref=std_enc_cell.coordinate, text=std_enc_time)
        col_cursor += 1

        ws_ringkasan.cell(row=curr_row, column=col_cursor, value=avg_dec_time)
        col_cursor += 1
        std_dec_cell = ws_ringkasan.cell(row=curr_row, column=col_cursor)
        std_dec_cell.value = ArrayFormula(ref=std_dec_cell.coordinate, text=std_dec_time)
        col_cursor += 1

    # Baris kosong pemisah
    ws_ringkasan.append([])

    # --- TABEL 2: RINGKASAN PER KOMBINASI SKEMA DAN UKURAN PIKSEL ---
    headers_t2 = ["skema", "ukuran_piksel"]
    for m_name, _ in metrics_map:
        headers_t2.append(f"{m_name}_rata_rata")
        headers_t2.append(f"{m_name}_std")

    headers_t2.append("waktu_enkripsi_detik_rata_rata")
    headers_t2.append("waktu_enkripsi_detik_std")
    headers_t2.append("waktu_dekripsi_detik_rata_rata")
    headers_t2.append("waktu_dekripsi_detik_std")

    ws_ringkasan.append(headers_t2)
    curr_t2_row = ws_ringkasan.max_row + 1

    for sch in schemes:
        for sz in sizes:
            ws_ringkasan.cell(row=curr_t2_row, column=1, value=sch)
            ws_ringkasan.cell(row=curr_t2_row, column=2, value=sz)
            col_cursor = 3

            # Rumus metrik dari sheet metrik (jenis_citra="Uji", skema=A, ukuran_piksel=B)
            for _, col_letter in metrics_map:
                avg_formula = (
                    f'=AVERAGEIFS(metrik!${col_letter}$2:${col_letter}${max_m_row}, '
                    f'metrik!$F$2:$F${max_m_row}, "Uji", metrik!$G$2:$G${max_m_row}, A{curr_t2_row}, '
                    f'metrik!$E$2:$E${max_m_row}, "*"&B{curr_t2_row}&"*")'
                )
                std_formula = (
                    f'=IFERROR(_xlfn.STDEV.S(IF((metrik!$F$2:$F${max_m_row}="Uji")*'
                    f'(metrik!$G$2:$G${max_m_row}=A{curr_t2_row})*'
                    f'(ISNUMBER(SEARCH(B{curr_t2_row}, metrik!$E$2:$E${max_m_row}))), '
                    f'metrik!${col_letter}$2:${col_letter}${max_m_row})), "")'
                )
                ws_ringkasan.cell(row=curr_t2_row, column=col_cursor, value=f'=IFERROR({avg_formula[1:]},"tidak ada data")')
                col_cursor += 1
                std_cell = ws_ringkasan.cell(row=curr_t2_row, column=col_cursor)
                std_cell.value = ArrayFormula(ref=std_cell.coordinate, text=std_formula)
                col_cursor += 1

            # Rumus waktu dari sheet waktu (mencocokkan id_citra yang memiliki ukuran_piksel terkait)
            avg_enc_time = (
                f'=IFERROR(AVERAGE(IF((waktu!$B$2:$B${max_w_row}=A{curr_t2_row})*'
                f'(ISNUMBER(MATCH(waktu!$A$2:$A${max_w_row}, '
                f'IF((metrik!$F$2:$F${max_m_row}="Uji")*(ISNUMBER(SEARCH(B{curr_t2_row}, metrik!$E$2:$E${max_m_row}))), '
                f'metrik!$A$2:$A${max_m_row}), 0))), waktu!$D$2:$D${max_w_row})), "")'
            )
            std_enc_time = (
                f'=IFERROR(_xlfn.STDEV.S(IF((waktu!$B$2:$B${max_w_row}=A{curr_t2_row})*'
                f'(ISNUMBER(MATCH(waktu!$A$2:$A${max_w_row}, '
                f'IF((metrik!$F$2:$F${max_m_row}="Uji")*(ISNUMBER(SEARCH(B{curr_t2_row}, metrik!$E$2:$E${max_m_row}))), '
                f'metrik!$A$2:$A${max_m_row}), 0))), waktu!$D$2:$D${max_w_row})), "")'
            )
            avg_dec_time = (
                f'=IFERROR(AVERAGE(IF((waktu!$B$2:$B${max_w_row}=A{curr_t2_row})*'
                f'(ISNUMBER(MATCH(waktu!$A$2:$A${max_w_row}, '
                f'IF((metrik!$F$2:$F${max_m_row}="Uji")*(ISNUMBER(SEARCH(B{curr_t2_row}, metrik!$E$2:$E${max_m_row}))), '
                f'metrik!$A$2:$A${max_m_row}), 0))), waktu!$E$2:$E${max_w_row})), "")'
            )
            std_dec_time = (
                f'=IFERROR(_xlfn.STDEV.S(IF((waktu!$B$2:$B${max_w_row}=A{curr_t2_row})*'
                f'(ISNUMBER(MATCH(waktu!$A$2:$A${max_w_row}, '
                f'IF((metrik!$F$2:$F${max_m_row}="Uji")*(ISNUMBER(SEARCH(B{curr_t2_row}, metrik!$E$2:$E${max_m_row}))), '
                f'metrik!$A$2:$A${max_m_row}), 0))), waktu!$E$2:$E${max_w_row})), "")'
            )

            avg_enc_cell = ws_ringkasan.cell(row=curr_t2_row, column=col_cursor)
            avg_enc_cell.value = ArrayFormula(ref=avg_enc_cell.coordinate, text=avg_enc_time)
            col_cursor += 1
            std_enc_cell = ws_ringkasan.cell(row=curr_t2_row, column=col_cursor)
            std_enc_cell.value = ArrayFormula(ref=std_enc_cell.coordinate, text=std_enc_time)
            col_cursor += 1

            avg_dec_cell = ws_ringkasan.cell(row=curr_t2_row, column=col_cursor)
            avg_dec_cell.value = ArrayFormula(ref=avg_dec_cell.coordinate, text=avg_dec_time)
            col_cursor += 1
            std_dec_cell = ws_ringkasan.cell(row=curr_t2_row, column=col_cursor)
            std_dec_cell.value = ArrayFormula(ref=std_dec_cell.coordinate, text=std_dec_time)
            col_cursor += 1

            curr_t2_row += 1

    wb.save(output_path)
    print(f"\n[+] Berhasil menyimpan seluruh hasil ke file Excel: '{output_path}'", flush=True)


# ==============================================================================
# 3. FUNGSI UTAMA (MAIN)
# ==============================================================================
def siapkan_folder_output(folder: str) -> str:
    """
    Mengembalikan folder keluaran yang belum dipakai.
    Jika folder belum ada atau masih kosong, folder itu dipakai apa adanya.
    Jika sudah berisi hasil sebelumnya, ditambahkan cap waktu (YYYYMMDD_HHMMSS)
    agar hasil lama tidak tertimpa.
    """
    base = folder.rstrip("/\\")
    if not os.path.isdir(base) or not os.listdir(base):
        return base
    return f"{base}_{datetime.now():%Y%m%d_%H%M%S}"


def main():
    """Alur eksekusi utama program uji enkripsi."""
    waktu_mulai = datetime.now()

    # 1. Verifikasi TEA wajib
    verify_tea()

    # 2. Parsing argumen CLI
    args = parse_args()
    args.output = siapkan_folder_output(args.output)
    print(f"[*] Folder keluaran: '{args.output}'", flush=True)

    log_conversion = []
    log_failed = []
    log_warnings = []

    # 3. Memuat citra
    print(f"[*] Memuat citra dari input: '{args.input}'...", flush=True)
    images = load_images(args.input, args.metadata, args.seragam, log_conversion, log_failed, log_warnings)
    print(f"[*] Berhasil memuat {len(images)} citra (termasuk citra pembanding jika aktif).", flush=True)

    schemes = ["DES", "TEA", "AES-128", "DES-TEA", "TEA-DES", "AES-TEA"]
    metrik_rows = []
    waktu_rows = []

    print(f"[*] Memulai pengujian {len(schemes)} skema ({', '.join(schemes)}) dengan ulangan timing reps={args.reps}...", flush=True)

    # 4. Iterasi pengujian per citra dan skema
    for img_idx, img_info in enumerate(images):
        id_citra = img_info['id_citra']
        nama_citra = img_info['nama_citra']
        volume = img_info['volume']
        nama_file = img_info['nama_file']
        ukuran_piksel = img_info['ukuran_piksel']
        jenis_citra = img_info['jenis_citra']
        P_mat = img_info['matrix_np']
        P_bytes = P_mat.tobytes()

        # Seed acak tetap: seed = 1000 + indeks citra (0-indexed)
        seed_citra = 1000 + img_idx
        rng = random.Random(seed_citra)
        k1 = rng.randbytes(8)
        k2 = rng.randbytes(16)
        iv1 = rng.randbytes(8)
        iv2 = rng.randbytes(8)
        k3 = rng.randbytes(16)
        iv3 = rng.randbytes(16)

        print(f"\n[{img_idx + 1}/{len(images)}] Citra: {id_citra} - {nama_citra} ({ukuran_piksel}) | Seed: {seed_citra}", flush=True)

        for s_idx, scheme in enumerate(schemes):
            # Pengukuran waktu komputasi (bebas operasi I/O file)
            timings = run_timing(P_bytes, scheme, k1, k2, iv1, iv2, args.reps, k3, iv3)
            for t in timings:
                waktu_rows.append({
                    'id_citra': id_citra,
                    'skema': scheme,
                    'ulangan': t['ulangan'],
                    'waktu_enkripsi_detik': t['waktu_enkripsi_detik'],
                    'waktu_dekripsi_detik': t['waktu_dekripsi_detik']
                })

            # Analisis metrik keamanan (dihitung pada ciphertext C akhir)
            m = compute_metrics(P_mat, scheme, k1, k2, iv1, iv2, k3, iv3)

            # Simpan citra (hanya untuk ulangan pertama dan di luar pengukuran waktu)
            rel_enc, rel_dec = save_images(
                P_mat, m['C_mat'], m['dec_mat'], scheme, volume,
                id_citra, nama_citra, args.output, is_first_scheme_for_image=(s_idx == 0)
            )

            metrik_rows.append({
                'id_citra': id_citra,
                'nama_citra': nama_citra,
                'volume': volume,
                'nama_file': nama_file,
                'ukuran_piksel': ukuran_piksel,
                'jenis_citra': jenis_citra,
                'skema': scheme,
                'entropi': m['entropi'],
                'chi_kuadrat': m['chi_kuadrat'],
                'korelasi_horizontal': m['korelasi_horizontal'],
                'korelasi_vertikal': m['korelasi_vertikal'],
                'korelasi_diagonal': m['korelasi_diagonal'],
                'npcr_persen': m['npcr_persen'],
                'uaci_persen': m['uaci_persen'],
                'avalanche_kunci_persen': m['avalanche_kunci_persen'],
                'sensitivitas_kunci_persen': m['sensitivitas_kunci_persen'],
                'mse': m['mse'],
                'psnr_db': m['psnr_db'],
                'status_dekripsi': m['status_dekripsi'],
                'seed_acak': seed_citra,
                'file_terenkripsi': rel_enc,
                'file_dekripsi': rel_dec
            })

            avg_t_enc = np.mean([t['waktu_enkripsi_detik'] for t in timings])
            print(f"    - {scheme:<8} | Entropi: {m['entropi']:.4f} | NPCR: {m['npcr_persen']:.4f}% | UACI: {m['uaci_persen']:.4f}% | Dekripsi: {m['status_dekripsi']} | Rata-rata Enk: {avg_t_enc*1000:.2f} ms", flush=True)

    waktu_selesai = datetime.now()

    # 5. Informasi lingkungan pengujian
    def get_cpu_info():
        try:
            import subprocess
            res = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True)
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        except Exception:
            pass
        return platform.processor() or platform.machine() or "Unknown Processor"

    def get_ram_info():
        try:
            import subprocess
            res = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True)
            if res.returncode == 0 and res.stdout.strip():
                bytes_ram = int(res.stdout.strip())
                gb = bytes_ram / (1024 ** 3)
                return f"{gb:.1f} GB ({bytes_ram} bytes)"
        except Exception:
            pass
        return "Unknown RAM"

    import PIL
    import Crypto

    df_metrik = pd.DataFrame(metrik_rows)
    df_waktu = pd.DataFrame(waktu_rows)

    lingkungan_data = [
        {"parameter": "prosesor", "nilai": get_cpu_info()},
        {"parameter": "RAM", "nilai": get_ram_info()},
        {"parameter": "sistem operasi", "nilai": f"{platform.system()} {platform.release()} ({platform.platform()})"},
        {"parameter": "versi Python", "nilai": platform.python_version()},
        {"parameter": "versi Pillow", "nilai": PIL.__version__},
        {"parameter": "versi PyCryptodome", "nilai": Crypto.__version__},
        {"parameter": "versi numpy", "nilai": np.__version__},
        {"parameter": "tanggal pengujian", "nilai": waktu_mulai.strftime("%Y-%m-%d %H:%M:%S")},
        {"parameter": "waktu mulai pengujian", "nilai": waktu_mulai.strftime("%Y-%m-%d %H:%M:%S")},
        {"parameter": "waktu selesai pengujian", "nilai": waktu_selesai.strftime("%Y-%m-%d %H:%M:%S")},
        {"parameter": "jumlah ulangan", "nilai": str(args.reps)},
        {"parameter": "folder_output", "nilai": os.path.abspath(args.output)},
        {
            "parameter": "daftar citra yang dikonversi atau diubah ukurannya beserta tindakannya",
            "nilai": "\n".join(log_conversion) if log_conversion else "Tidak ada konversi khusus."
        },
        {
            "parameter": "daftar citra yang gagal dibuka",
            "nilai": "\n".join(log_failed) if log_failed else "Tidak ada file gagal dibuka."
        },
        {
            "parameter": "daftar peringatan (termasuk peringatan frame berurutan pada sequences)",
            "nilai": "\n".join(log_warnings) if log_warnings else "Tidak ada peringatan."
        },
        {
            "parameter": "catatan bit kunci yang dibalik",
            "nilai": "Bit kunci yang dibalik adalah bit kedua dari byte pertama (nilai 0x02) menggunakan fungsi flip_key_bit karena DES mengabaikan bit paritas pada bit terendah."
        },
        {"parameter": "seed utama yang digunakan", "nilai": "1000 + indeks_citra (dimulai dari 0)"}
    ]
    df_lingkungan = pd.DataFrame(lingkungan_data)

    excel_file = os.path.join(args.output, "hasil_uji.xlsx")
    write_excel(df_metrik, df_waktu, df_lingkungan, excel_file)

    # Hitung jumlah citra uji dan pembanding
    n_uji = len([img for img in images if img['jenis_citra'] == "Uji"])
    n_pembanding = len([img for img in images if img['jenis_citra'] == "Pembanding"])

    # 6. Cetak ringkasan akhir sesuai spesifikasi
    print("\n" + "=" * 65, flush=True)
    print("                    RINGKASAN AKHIR EKSPERIMEN", flush=True)
    print("=" * 65, flush=True)
    print(f"- Jumlah baris sheet 'metrik'     : {len(df_metrik)}", flush=True)
    print(f"- Jumlah baris sheet 'waktu'      : {len(df_waktu)}", flush=True)
    print(f"- Jumlah baris sheet 'lingkungan' : {len(df_lingkungan)}", flush=True)
    print(f"- Jumlah baris sheet 'ringkasan'  : Tabel 1 (4 skema) + Tabel 2 (8 kombinasi skema x ukuran)", flush=True)
    print(f"- Jumlah citra uji                : {n_uji}", flush=True)
    print(f"- Jumlah citra pembanding         : {n_pembanding}", flush=True)
    print(f"- Jumlah citra gagal diproses     : {len(log_failed)}", flush=True)
    print(f"- Jumlah peringatan terdeteksi    : {len(log_warnings)}", flush=True)
    print(f"- Citra tersimpan di              : {os.path.abspath(os.path.join(args.output, 'citra'))}", flush=True)
    print(f"- Laporan Excel tersimpan di      : {os.path.abspath(excel_file)}", flush=True)
    print("=" * 65, flush=True)


if __name__ == "__main__":
    main()
