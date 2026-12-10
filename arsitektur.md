# Arsitektur Project SIMGUD A5

Dokumen ini merangkum struktur kode aplikasi yang ada di direktori utama project. Direktori `node_modules/` tidak dirinci karena isinya adalah dependensi hasil instalasi npm, bukan kode aplikasi.

## Struktur Folder dan File

```text
simgud-a5/
├── .env
├── package.json
├── package-lock.json
├── seed.js
├── server.js
├── arsitektur.md
├── readme.md
├── config/
│   └── db.js
├── logs/
│   └── user_activity.log
├── middleware/
│   └── security.js
├── routes/
│   ├── admin.js
│   ├── manajer.js
│   └── staf.js
├── utils/
│   └── logger.js
└── views/
    ├── dashboard.ejs
    ├── error.ejs
    ├── lock.ejs
    ├── login.ejs
    ├── admin/
    │   ├── items.ejs
    │   ├── logs.ejs
    │   ├── settings.ejs
    │   ├── suppliers.ejs
    │   └── users.ejs
    ├── manajer/
    │   └── reports.ejs
    ├── partials/
    │   ├── footer.ejs
    │   └── header.ejs
    └── staf/
        └── transactions.ejs
```

`node_modules/` juga ada setelah dependensi diinstal. `.env` merupakan konfigurasi lokal dan dapat berisi rahasia, sehingga nilainya tidak dicantumkan di dokumentasi ini.

## Penjelasan File

### File di direktori utama

- **`server.js`** — Titik masuk aplikasi Express. Mengatur konfigurasi EJS, parsing request, session, middleware global, autentikasi dan logout, penguncian sesi, dashboard berdasarkan role, pemasangan router tiap role, halaman 404, serta penanganan error. Aplikasi mendengarkan pada port dari `PORT` atau port `3000`.
- **`seed.js`** — Mengisi atau memperbarui tiga akun awal di tabel `users`. Password disimpan dalam bentuk hash Bcrypt. Jika username sudah ada, perintah seed memperbarui nama, password, dan role akun tersebut.
- **`package.json`** — Metadata proyek, dependensi runtime, dan konfigurasi CommonJS. Skrip `test` yang ada masih berupa placeholder yang berakhir dengan status gagal; skrip `start` belum didefinisikan.
- **`package-lock.json`** — Mengunci versi terperinci dependensi npm agar instalasi dapat direproduksi.
- **`.env`** — Konfigurasi lokal yang dibaca oleh `dotenv`, termasuk opsi koneksi database, port aplikasi, dan rahasia session. Jangan menaruh nilai rahasia di dokumentasi atau membagikan file ini.
- **`arsitektur.md`** — Dokumen struktur dan peran komponen aplikasi.
- **`readme.md`** — Ringkasan aplikasi dan petunjuk konfigurasi, persiapan, serta menjalankannya.

### Konfigurasi, keamanan, dan pencatatan

- **`config/db.js`** — Membuat dan mengekspor connection pool MySQL melalui `mysql2/promise`. Parameter koneksi berasal dari variabel `DB_*`, dengan nilai lokal bawaan bila variabel tidak disetel.
- **`middleware/security.js`** — Middleware dan helper untuk mengambil kebijakan keamanan, menentukan dashboard berdasarkan role, mencatat lalu lintas, memblokir akses langsung ke lokasi sistem sensitif, memverifikasi sesi dan status akun, mengunci sesi idle, memeriksa role, serta membatasi akses staf ke jam kerja.
- **`utils/logger.js`** — Menulis peristiwa audit ke tabel `activity_logs` dan mencatat detail request ke file log. Folder `logs/` dibuat otomatis jika belum ada.
- **`logs/user_activity.log`** — File log lalu lintas request, termasuk waktu WIB, pengguna, IP, referrer, URL, metode HTTP, dan user-agent. File ini dapat memuat informasi operasional; jangan masukkan isinya ke repositori publik atau dokumentasi.

### Router

- **`routes/admin.js`** — Router khusus Admin untuk mengelola akun pengguna (tambah, aktif/nonaktif, reset blokir, hapus), supplier, master barang, kebijakan keamanan, dan audit log. Rute pada router ini dilindungi autentikasi, pemeriksaan lock sesi, dan role Admin.
- **`routes/staf.js`** — Router operasional Staf Gudang untuk mencatat barang masuk, barang keluar, dan retur. Memvalidasi input, memeriksa ketersediaan stok, memperbarui stok serta menyimpan transaksi dalam transaksi database, dan membatasi akses sesuai jam kerja.
- **`routes/manajer.js`** — Router Manajer untuk melihat laporan transaksi dengan filter, ringkasan dan grafik, mengekspor laporan CSV, serta membaca log audit. Ekspor CSV memitigasi formula injection; halaman log memakai template `admin/logs.ejs` yang sama. Aksesnya read-only terhadap fungsi-fungsi tersebut.

### Template EJS

- **`views/login.ejs`** — Halaman masuk dengan tampilan login dan pesan status/error. Termasuk aset visual serta skrip frontend yang dimuat dari CDN.
- **`views/dashboard.ejs`** — Dashboard utama yang menyesuaikan ringkasan serta konten yang ditampilkan menurut role Admin, Staf Gudang, atau Manajer.
- **`views/lock.ejs`** — Halaman penguncian sesi dan formulir untuk membuka kunci menggunakan password akun.
- **`views/error.ejs`** — Template umum untuk halaman error, misalnya akses ditolak, halaman tidak ditemukan, dan login yang diblokir sementara.
- **`views/partials/header.ejs`** — Bagian pembuka layout halaman internal, navigasi, informasi pengguna, dan judul halaman; digunakan oleh halaman modul.
- **`views/partials/footer.ejs`** — Penutup layout dan skrip frontend bersama, seperti ikon, jam WIB, pencarian tabel, dan penutupan modal.
- **`views/admin/users.ejs`** — Form pembuatan akun dan tabel pengelolaan status serta akses pengguna.
- **`views/admin/suppliers.ejs`** — Form tambah/edit supplier, tabel supplier, dan validasi input frontend.
- **`views/admin/items.ejs`** — Form tambah/edit master barang dan katalog inventaris.
- **`views/admin/settings.ejs`** — Form pengaturan jam kerja, timeout auto-lock, batas percobaan login, dan durasi blokir.
- **`views/admin/logs.ejs`** — Tampilan log audit database dan cuplikan terbaru log lalu lintas dari file.
- **`views/staf/transactions.ejs`** — Form dan riwayat transaksi Staf Gudang. Template yang sama digunakan untuk mode barang masuk, barang keluar, dan retur.
- **`views/manajer/reports.ejs`** — Filter laporan, ringkasan transaksi, grafik stok dan arus transaksi, tabel detail, serta kontrol ekspor CSV.

Template EJS menyertakan sebagian besar CSS dan JavaScript halaman secara langsung. Ikon, font, dan beberapa pustaka frontend dimuat dari CDN; tidak ada direktori aset frontend terpisah pada struktur aplikasi yang terdaftar.

## Gambaran Alur Aplikasi

1. `server.js` memuat konfigurasi lingkungan, membuat koneksi database melalui `config/db.js`, dan memasang middleware global.
2. Pengguna masuk melalui `/login`. Identitas dan role disimpan dalam session, sedangkan password diverifikasi menggunakan Bcrypt.
3. Middleware di `middleware/security.js` memeriksa autentikasi, status akun, lock sesi, role, dan jam kerja sesuai rute.
4. Router role menjalankan operasi aplikasi dan mengambil data dari MySQL menggunakan `config/db.js`.
5. Hasil ditampilkan melalui template di `views/`; aktivitas penting dicatat oleh `utils/logger.js`.

## Entitas Database yang Digunakan

Kode aplikasi merujuk pada tabel MySQL berikut:

- `users` — akun, role, status aktif, hash password, dan status blokir login.
- `items` — master barang, stok, stok minimum, satuan, kategori, dan relasi supplier.
- `suppliers` — data pemasok barang.
- `stock_transactions` — transaksi stok masuk, keluar, dan retur.
- `activity_logs` — catatan audit aktivitas aplikasi.
- `security_settings` — kebijakan jam kerja, timeout sesi, dan pembatasan login.

Tidak ada file skema atau migrasi database dalam struktur project ini. Struktur tabel harus disiapkan terpisah sebelum aplikasi dan `seed.js` dapat bekerja.
