# DES-TEA Cascade Image Encryption

Program Python untuk menguji enkripsi citra digital berlapis dua block cipher, DES dan TEA, dalam mode CBC. Program menghitung metrik keamanan citra, mengukur waktu komputasi, menyimpan citra hasil, dan menulis hasil ke `hasil_uji.xlsx`.

Empat skema diuji: **DES**, **TEA**, **DES-TEA** (DES lalu TEA), dan **TEA-DES** (TEA lalu DES).

## Isi repositori

- `uji_enkripsi.py`: program utama
- `hasil_uji.xlsx`: hasil pengujian 10 ulangan (sheet `metrik`, `waktu`, `lingkungan`, `ringkasan`)
- `daftar_citra.csv`: metadata 40 citra uji dan 1 citra pembanding
- `requirements.txt`: daftar pustaka
- `README.md`: dokumen ini

Citra uji tidak disertakan. Citra diambil dari USC-SIPI Image Database (https://sipi.usc.edu/database/database.php) dan harus diunduh sendiri oleh pengguna.

## Instalasi

```bash
pip install -r requirements.txt
```

## Cara menjalankan

```bash
python uji_enkripsi.py --input citra/ --output hasil/
python uji_enkripsi.py --input citra/lena.tif,citra/baboon.png --reps 10
python uji_enkripsi.py --input citra/ --metadata daftar_citra.csv
python uji_enkripsi.py --input citra/ --reps 1 --output uji_coba/
```

Argumen:
- `--input`: satu file, satu folder (dibaca rekursif), atau beberapa path yang dipisahkan koma. Default `citra/`.
- `--metadata`: opsional, berkas CSV dengan kolom `id_citra, nama_citra, volume, jenis_citra`.
- `--output`: folder keluaran. Default `hasil/`.
- `--reps`: jumlah ulangan pengukuran waktu. Default 10.
- `--seragam`: menambahkan citra pembanding berwarna seragam. Aktif secara default.

## Pengolahan citra

- Format yang didukung: `.png`, `.tif`, `.tiff`, `.jpg`, `.jpeg`, `.bmp`, `.pgm`.
- Citra RGB diubah ke grayscale. Citra 16 bit atau float diskalakan min-max ke 8 bit.
- Citra yang bukan 256 atau 512 piksel dipotong persegi di tengah, lalu diubah ukurannya dengan LANCZOS.

## Skema dan kunci

- DES: PyCryptodome, mode CBC, kunci 8 byte, IV 8 byte.
- TEA: implementasi mandiri, mode CBC, blok 8 byte, kunci 16 byte, 32 siklus.
- Padding PKCS#7 dengan blok 8 byte.
- Kunci dibangkitkan dengan `random.Random(1000 + indeks citra)`. Seed disimpan di sheet `metrik`.

## Metrik

Entropi, chi-kuadrat, korelasi horizontal, vertikal, dan diagonal (3000 pasangan acak, seed 12345), NPCR, UACI, efek avalanche kunci, sensitivitas kunci, MSE, dan PSNR.

Efek avalanche dan sensitivitas kunci dihitung dengan membalik bit kedua dari byte pertama kunci lapisan pertama (`flip_key_bit`). Bit terendah tidak dipakai karena DES mengabaikan bit paritas. Pembalikan bit terendah menghasilkan nilai nol pada DES.

## Lingkungan pengujian

Intel Core i7-8557U 1,70 GHz, RAM 8 GB, macOS 15.8.3, Python 3.9.6, Pillow 11.3.0, PyCryptodome 4.1.0, numpy 2.0.2. Angka waktu bergantung pada perangkat keras dan beban sistem, sehingga dapat berbeda pada komputer lain.

## Catatan

- Metrik statistik adalah indikator, bukan bukti ketahanan kriptografis. DES memiliki kunci efektif 56 bit, dan mode CBC tidak menyediakan integritas.
- Kunci dalam program ini deterministik untuk keperluan pengujian. Jangan gunakan kunci tersebut untuk penggunaan nyata.

## Sitasi

Jika repositori ini digunakan, silakan merujuk naskah terkait (Jurnal Teknik Informatika/JUTIF).
