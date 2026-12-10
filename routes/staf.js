const express = require('express');
const router = express.Router();

const db = require('../config/db');
const { logDb } = require('../utils/logger');
const {
    requireAuth,
    checkSessionLock,
    checkRole,
    checkWorkHours
} = require('../middleware/security');

// Semua rute Staf Gudang wajib login, tidak terkunci, role Staf Gudang, dan di dalam jam kerja
router.use(requireAuth, checkSessionLock, checkRole('Staf Gudang'), checkWorkHours);

const MAX_TRX_QTY = 100000;
const MAX_STOK_LIMIT = 2000000000;
const MAX_KETERANGAN_LENGTH = 255;
const MIN_RETUR_REASON_LENGTH = 5;

const MODE_CONFIG = {
    in: {
        tipe: 'MASUK',
        activeMenu: 'in',
        pageTitle: 'Transaksi Barang Masuk',
        pageSubtitle: 'Catat penerimaan barang dari supplier untuk menambah stok gudang',
        btnLabel: 'Catat Barang Masuk',
        prefix: 'TRX-IN'
    },
    out: {
        tipe: 'KELUAR',
        activeMenu: 'out',
        pageTitle: 'Transaksi Barang Keluar',
        pageSubtitle: 'Catat pengeluaran barang operasional (otomatis menolak jika stok tidak mencukupi)',
        btnLabel: 'Proses Barang Keluar',
        prefix: 'TRX-OUT'
    },
    return: {
        tipe: 'RETUR',
        activeMenu: 'return',
        pageTitle: 'Retur Barang ke Supplier',
        pageSubtitle: 'Catat pengembalian barang rusak atau tidak sesuai ke supplier (mengurangi stok)',
        btnLabel: 'Proses Retur Barang',
        prefix: 'TRX-RET'
    }
};

function redirectWithError(res, mode, message) {
    return res.redirect(`/staf/transactions/${mode}?error=${encodeURIComponent(message)}`);
}

async function renderTransactionPage(req, res, mode) {
    const cfg = MODE_CONFIG[mode];
    if (!cfg) {
        return res.status(404).render('error', {
            code: 404,
            title: 'Jenis Transaksi Tidak Valid',
            message: `Mode transaksi "${mode}" tidak dikenali oleh sistem.`,
            redirectUrl: '/staf/dashboard',
            autoRedirect: false
        });
    }

    try {
        const [items] = await db.execute(
            'SELECT id, kode_barang, nama_barang, satuan, stok, stok_minimum FROM items ORDER BY nama_barang ASC'
        );
        const [transactions] = await db.execute(
            `SELECT t.*, i.kode_barang, i.nama_barang, i.satuan, u.nama AS nama_petugas
             FROM stock_transactions t
             JOIN items i ON t.item_id = i.id
             LEFT JOIN users u ON t.user_id = u.id
             WHERE t.tipe = ?
             ORDER BY t.id DESC
             LIMIT 50`,
            [cfg.tipe]
        );

        res.render('staf/transactions', {
            user: req.session.user,
            mode,
            cfg,
            activeMenu: cfg.activeMenu,
            pageTitle: cfg.pageTitle,
            pageSubtitle: cfg.pageSubtitle,
            items,
            transactions,
            success: req.query.success || null,
            error: req.query.error || null
        });
    } catch (err) {
        console.error(`Error memuat halaman transaksi (${mode}):`, err);
        res.status(500).render('error', {
            code: 500,
            title: 'Gagal Memuat Halaman Transaksi',
            message: 'Terjadi gangguan saat mengambil data stok dari database. Silakan coba lagi beberapa saat.',
            redirectUrl: '/staf/dashboard',
            autoRedirect: false
        });
    }
}

router.get('/transactions/:mode', (req, res) => {
    renderTransactionPage(req, res, req.params.mode);
});

// Proses Simpan Transaksi + Validasi Input Ketat & Denying Access saat Stok Kurang
router.post('/transactions/:mode', async (req, res) => {
    const mode = req.params.mode;
    const cfg = MODE_CONFIG[mode];
    if (!cfg) {
        return res.status(400).render('error', {
            code: 400,
            title: 'Permintaan Transaksi Tidak Valid',
            message: `Mode transaksi "${mode}" tidak tersedia.`,
            redirectUrl: '/staf/dashboard',
            autoRedirect: false
        });
    }

    const body = req.body || {};
    const rawItemId = String(body.item_id || '').trim();
    const rawJumlah = String(body.jumlah || '').trim();
    const keterangan = String(body.keterangan || '').trim();

    // 1. Validasi pilihan barang (harus bilangan bulat positif murni)
    if (!rawItemId) {
        return redirectWithError(res, mode, 'Silakan pilih barang terlebih dahulu.');
    }
    if (!/^\d+$/.test(rawItemId) || Number(rawItemId) <= 0) {
        return redirectWithError(res, mode, 'ID barang tidak valid.');
    }
    const itemId = Number(rawItemId);

    // 2. Validasi jumlah unit (tolak kosong, 0, negatif, desimal, huruf, dan angka ekstrem)
    if (!rawJumlah) {
        return redirectWithError(res, mode, 'Jumlah unit wajib diisi.');
    }
    if (!/^\d+$/.test(rawJumlah)) {
        return redirectWithError(
            res,
            mode,
            'Jumlah unit harus berupa bilangan bulat positif (tanpa tanda minus, desimal, atau huruf).'
        );
    }
    const jumlah = Number(rawJumlah);
    if (!Number.isSafeInteger(jumlah) || jumlah < 1) {
        return redirectWithError(res, mode, 'Jumlah unit minimal 1.');
    }
    if (jumlah > MAX_TRX_QTY) {
        return redirectWithError(
            res,
            mode,
            `Jumlah unit melebihi batas maksimal ${MAX_TRX_QTY.toLocaleString('id-ID')} unit per transaksi.`
        );
    }

    // 3. Validasi keterangan (batas karakter & wajib diisi khusus Retur Barang)
    if (keterangan.length > MAX_KETERANGAN_LENGTH) {
        return redirectWithError(
            res,
            mode,
            `Keterangan terlalu panjang (maksimal ${MAX_KETERANGAN_LENGTH} karakter).`
        );
    }
    if (mode === 'return' && keterangan.length < MIN_RETUR_REASON_LENGTH) {
        return redirectWithError(
            res,
            mode,
            `Alasan retur barang wajib diisi minimal ${MIN_RETUR_REASON_LENGTH} karakter.`
        );
    }

    let conn;
    let inTransaction = false;

    try {
        conn = await db.getConnection();
        await conn.beginTransaction();
        inTransaction = true;

        // Kunci baris barang selama transaksi berlangsung untuk mencegah race condition
        const [rows] = await conn.execute(
            'SELECT id, kode_barang, nama_barang, stok, satuan FROM items WHERE id = ? FOR UPDATE',
            [itemId]
        );

        if (rows.length === 0) {
            await conn.rollback();
            inTransaction = false;
            return redirectWithError(
                res,
                mode,
                'Barang tidak ditemukan atau sudah dihapus oleh Admin.'
            );
        }

        const item = rows[0];

        // Cek batas aman stok maksimum saat Barang Masuk
        if (mode === 'in' && item.stok + jumlah > MAX_STOK_LIMIT) {
            await conn.rollback();
            inTransaction = false;
            return redirectWithError(
                res,
                mode,
                `Penambahan gagal karena total stok ${item.nama_barang} akan melebihi batas kapasitas sistem.`
            );
        }

        // ACCESS CONTROL: DENYING ACCESS (Tolak transaksi jika stok tidak mencukupi)
        if ((mode === 'out' || mode === 'return') && item.stok < jumlah) {
            await conn.rollback();
            inTransaction = false;

            await logDb({
                user: req.session.user,
                aksi: 'DENY_STOCK_ACCESS',
                tabelTerkait: 'stock_transactions',
                deskripsi: `Transaksi ${cfg.tipe} ditolak (Denying Access): ${item.kode_barang} - ${item.nama_barang} diminta ${jumlah} ${item.satuan}, stok tersedia hanya ${item.stok} ${item.satuan}`,
                ip: req.ip
            });

            const errMsg = `Akses Transaksi Ditolak: Stok ${item.nama_barang} tidak mencukupi (tersedia ${item.stok} ${item.satuan}, diminta ${jumlah} ${item.satuan}).`;
            return redirectWithError(res, mode, errMsg);
        }

        // Update stok barang
        if (mode === 'in') {
            await conn.execute('UPDATE items SET stok = stok + ? WHERE id = ?', [jumlah, item.id]);
        } else {
            await conn.execute('UPDATE items SET stok = stok - ? WHERE id = ?', [jumlah, item.id]);
        }

        // Buat nomor transaksi unik
        const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
        const rand = Math.floor(10000 + Math.random() * 90000);
        const noTransaksi = `${cfg.prefix}-${stamp}-${rand}`;

        await conn.execute(
            `INSERT INTO stock_transactions (no_transaksi, item_id, user_id, tipe, jumlah, keterangan)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [noTransaksi, item.id, req.session.user.id, cfg.tipe, jumlah, keterangan || '-']
        );

        await conn.commit();
        inTransaction = false;

        try {
            await logDb({
                user: req.session.user,
                aksi: `STOCK_${cfg.tipe}`,
                tabelTerkait: 'stock_transactions',
                deskripsi: `${noTransaksi}: ${cfg.tipe} ${jumlah} ${item.satuan} untuk ${item.kode_barang} (${item.nama_barang})`,
                ip: req.ip
            });
        } catch (logErr) {
            console.error('Gagal mencatat log transaksi stok:', logErr);
        }

        return res.redirect(
            `/staf/transactions/${mode}?success=${encodeURIComponent(`Transaksi ${noTransaksi} berhasil disimpan.`)}`
        );
    } catch (err) {
        if (conn && inTransaction) {
            try {
                await conn.rollback();
            } catch (rbErr) {
                console.error('Gagal melakukan rollback transaksi:', rbErr);
            }
        }
        console.error('Error transaksi stok:', err);

        let userMsg = 'Gagal memproses transaksi stok karena gangguan server. Silakan coba lagi.';
        if (err.code === 'ER_DATA_TOO_LONG') {
            userMsg = 'Data yang dimasukkan terlalu panjang untuk disimpan.';
        } else if (err.code === 'ER_DUP_ENTRY') {
            userMsg = 'Nomor transaksi bentrok, silakan klik kirim sekali lagi.';
        } else if (err.code === 'ECONNREFUSED' || err.code === 'PROTOCOL_CONNECTION_LOST') {
            userMsg = 'Koneksi ke database terputus. Pastikan layanan MySQL sedang berjalan.';
        }

        return redirectWithError(res, mode, userMsg);
    } finally {
        if (conn) conn.release();
    }
});

module.exports = router;