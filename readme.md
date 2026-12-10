# SIMGUD A5

SIMGUD A5 adalah aplikasi web untuk mengelola persediaan dan arus transaksi barang gudang. Aplikasi menggunakan Node.js, Express, template EJS, session, dan MySQL.

## Fitur

- Login dengan verifikasi password Bcrypt, pembatasan percobaan login, dan blokir sementara.
- Dashboard dan hak akses terpisah untuk **Admin**, **Staf Gudang**, dan **Manajer**.
- Pengelolaan akun, master barang, supplier, serta kebijakan keamanan oleh Admin.
- Pencatatan barang masuk, barang keluar, dan retur oleh Staf Gudang.
- Validasi stok dan penyimpanan transaksi stok secara atomik.
- Laporan transaksi, ringkasan/grafik, serta ekspor CSV oleh Manajer.
- Lock sesi manual dan otomatis, pembatasan jam kerja staf, dan audit aktivitas.

## Teknologi

- Node.js dan Express
- EJS
- MySQL melalui `mysql2`
- `express-session`
- `bcryptjs` dan `dotenv`

## Prasyarat

- Node.js dan npm
- Server MySQL yang berjalan
- Database beserta tabel aplikasi yang sudah dibuat

> Project ini belum menyertakan berkas skema SQL atau migrasi. Nama tabel yang digunakan kode adalah `users`, `items`, `suppliers`, `stock_transactions`, `activity_logs`, dan `security_settings`. Siapkan tabel beserta kolom dan relasinya sebelum menjalankan aplikasi atau proses seed.

## Instalasi dan Konfigurasi

1. Pasang dependensi:

   ```bash
   npm install
   ```

2. Buat atau sesuaikan file `.env` di direktori utama:

   ```dotenv
   PORT=3000
   SESSION_SECRET=ganti_dengan_rahasia_acak_yang_panjang

   DB_HOST=127.0.0.1
   DB_PORT=3306
   DB_USER=root
   DB_PASSWORD=
   DB_NAME=db_gudang_a5
   ```

   `DB_PASSWORD` menyesuaikan konfigurasi MySQL lokal. Jangan gunakan rahasia contoh untuk deployment dan jangan commit file `.env`.

3. Pastikan database dan enam tabel yang disebutkan di atas sudah tersedia. Konfigurasi database bawaan pada `config/db.js` menggunakan host `127.0.0.1`, port `3306`, user `root`, dan nama database `db_gudang_a5` jika variabel terkait tidak diatur.

4. Jika ingin mengisi akun awal, jalankan:

   ```bash
   node seed.js
   ```

   Seed hanya mengisi/memperbarui akun pada tabel `users`; seed tidak membuat database atau tabel. Untuk username awal yang sudah ada, menjalankan ulang seed akan memperbarui nama, role, dan password-nya. Tinjau `seed.js` sebelum digunakan dan ganti kredensial awal sebelum aplikasi digunakan secara nyata.

## Menjalankan Aplikasi

Jalankan server dari direktori utama:

```bash
node server.js
```

Secara default aplikasi tersedia di [http://localhost:3000](http://localhost:3000). Ubah `PORT` di `.env` untuk menggunakan port lain.

`package.json` saat ini belum menyediakan skrip `start`. Skrip `test` juga masih placeholder dan akan keluar dengan error “no test specified”; belum ada test suite proyek yang dapat dijalankan melalui `npm test`.

## Catatan

- Session menggunakan `SESSION_SECRET`; tetapkan nilai rahasia yang kuat sebelum deployment.
- Catatan request disimpan di `logs/user_activity.log`, sedangkan audit peristiwa aplikasi disimpan di tabel `activity_logs`. Lindungi dan bersihkan data log sesuai kebijakan operasional.
- Template memuat beberapa font dan pustaka frontend dari CDN; browser memerlukan koneksi jaringan untuk mengambil aset tersebut.
- Detail struktur folder dan peran tiap file tersedia di [arsitektur.md](./arsitektur.md).
