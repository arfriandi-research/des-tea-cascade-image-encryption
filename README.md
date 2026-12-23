# Trade-off between Time and Metrics in Image Encryption: DES, TEA, and AES-128

Program Python untuk membandingkan enam skema enkripsi citra digital dalam mode CBC: **DES**, **TEA**, **AES-128** (sebagai pembanding), serta kaskade dua lapis **DES-TEA** (DES lalu TEA), **TEA-DES** (TEA lalu DES), dan **AES-TEA** (AES lalu TEA). Program menghitung metrik keamanan citra, mengukur waktu komputasi, dan menulis hasil ke `hasil_uji.xlsx`.

## Isi repositori

- `uji_enkripsi.py`: program utama
- `requirements.txt`: daftar pustaka
- `daftar_citra.csv`: metadata 40 citra uji dan 1 citra pembanding (C00, citra seragam)
- `hasil_aes/hasil_uji.xlsx`: hasil pengujian 10 ulangan untuk enam skema (sheet `metrik`, `waktu`, `lingkungan`, `ringkasan`)
- `README.md`: dokumen ini

Citra uji tidak disertakan dalam repositori. Citra diambil dari USC-SIPI Image Database (https://sipi.usc.edu/database/database.php) dan harus diunduh sendiri oleh pengguna. Susun citra dalam folder `Test_Data/` dengan subfolder `aerials`, `misc`, `sequences`, dan `textures`, sesuai nama volume di `daftar_citra.csv`.

## Instalasi

```bash
pip install -r requirements.txt
```

## Cara menjalankan

```bash
python uji_enkripsi.py --input Test_Data --metadata daftar_citra.csv --output hasil/
python uji_enkripsi.py --input Test_Data/aerials/2.1.01.tiff --reps 1 --output uji_coba/
```

Argumen:
- `--input`: satu file, satu folder (dibaca rekursif), atau beberapa path yang dipisahkan koma. Default `citra/`.
- `--metadata`: opsional, berkas CSV dengan kolom `id_citra, nama_citra, volume, jenis_citra`.
- `--output`: folder keluaran. Default `hasil/`. Jika folder sudah berisi file, program menambahkan cap waktu pada nama folder agar hasil lama tidak tertimpa.
- `--reps`: jumlah ulangan pengukuran waktu. Default 10.
- `--seragam`: menambahkan citra pembanding berwarna seragam. Aktif secara default.

## Pengolahan citra

- Format yang didukung: `.png`, `.tif`, `.tiff`, `.jpg`, `.jpeg`, `.bmp`, `.pgm`.
- Citra RGB diubah ke grayscale. Citra 16 bit atau float diskalakan min-max ke 8 bit.
- Citra persegi berukuran 256 atau 512 piksel dibiarkan. Citra lain dipotong persegi di bagian tengah, lalu diubah ukurannya dengan LANCZOS: menjadi 512 x 512 jika sisi terpendek lebih dari 256 piksel, dan 256 x 256 jika tidak.
- Pada dataset USC-SIPI, hasilnya 15 citra berukuran 256 x 256 dan 25 citra berukuran 512 x 512.

## Skema dan kunci

- DES: PyCryptodome, mode CBC, kunci 8 byte, IV 8 byte.
- TEA: implementasi mandiri, mode CBC, blok 8 byte, kunci 16 byte, 32 siklus.
- AES-128: PyCryptodome, mode CBC, blok 16 byte, kunci 16 byte, IV 16 byte.
- Padding PKCS#7: blok 8 byte untuk skema tanpa AES, blok 16 byte untuk skema yang memuat AES.
- Urutan lapisan kaskade: DES-TEA mengenkripsi dengan DES lebih dulu, TEA-DES dengan TEA lebih dulu, dan AES-TEA dengan AES lebih dulu. Dekripsi dilakukan dalam urutan terbalik.
- Kunci dibangkitkan dengan `random.Random(1000 + indeks citra)` dengan urutan pengambilan K1, K2, IV1, IV2, K3, IV3. Seed disimpan di sheet `metrik`.

## Metrik

Entropi, chi-kuadrat (nilai kritis 293,25 pada α = 0,05 dan 255 derajat kebebasan), korelasi horizontal, vertikal, dan diagonal (3000 pasangan acak, seed 12345), NPCR, UACI, efek avalanche kunci, sensitivitas kunci, MSE, dan PSNR.

Efek avalanche dan sensitivitas kunci dihitung dengan membalik bit kedua dari byte pertama kunci lapisan pertama. Bit terendah tidak dipakai karena DES mengabaikan bit paritas. Untuk kaskade, lapisan pertama adalah lapisan yang diterapkan lebih dulu saat enkripsi.

PSNR tidak terdefinisi jika MSE bernilai nol. Dalam pengujian ini MSE bernilai nol pada semua skema, sehingga kolom PSNR di ringkasan menampilkan "tidak ada data".

## Lingkungan pengujian

Pengujian dijalankan pada 22 Desember 2026 pukul 14.33 sampai 16.20 WIB, dengan 10 ulangan.

- Prosesor: Intel(R) Core(TM) i7-8557U CPU @ 1.70GHz
- RAM: 8,0 GB
- Sistem operasi: macOS 15.8.3 (Darwin 24.6.0), x86_64
- Python 3.9.6, Pillow 11.3.0, PyCryptodome 4.1.0, numpy 2.0.2

Angka waktu bergantung pada perangkat keras dan beban sistem, sehingga dapat berbeda pada komputer lain.

## Catatan

- Metrik statistik adalah indikator, bukan bukti ketahanan kriptografis. DES memiliki kunci efektif 56 bit, dan mode CBC tidak menyediakan integritas.
- Kunci dalam program ini deterministik untuk keperluan pengujian. Jangan gunakan kunci tersebut untuk penggunaan nyata.

## Sitasi

Jika repositori ini digunakan, silakan merujuk naskah yang berkaitan dengan repositori ini, yang diajukan ke *Jurnal ELTIKOM*.
