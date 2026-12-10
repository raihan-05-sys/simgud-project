const express = require('express');
const fs = require('fs');
const router = express.Router();

const db = require('../config/db');
const { logDb, logFile } = require('../utils/logger');
const {
    requireAuth,
    checkSessionLock,
    checkRole
} = require('../middleware/security');

// Semua rute Manajer wajib login, tidak terkunci, dan khusus role Manajer
router.use(requireAuth, checkSessionLock, checkRole('Manajer'));

const ALLOWED_TYPES = ['ALL', 'MASUK', 'KELUAR', 'RETUR'];

// ==================== HELPER VALIDASI & ERROR HANDLING ====================
function isValidDateString(str) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(str)) return false;
    const [year, month, day] = str.split('-').map(Number);
    if (year < 2000 || year > 2100) return false;
    const date = new Date(Date.UTC(year, month - 1, day));
    return (
        date.getUTCFullYear() === year &&
        date.getUTCMonth() === month - 1 &&
        date.getUTCDate() === day
    );
}

function buildFilterQuery(query) {
    const rawTipe = String(query.tipe || 'ALL').trim().toUpperCase();
    const start = String(query.start || '').trim();
    const end = String(query.end || '').trim();

    let validationError = null;
    const tipe = ALLOWED_TYPES.includes(rawTipe) ? rawTipe : 'ALL';

    if (!ALLOWED_TYPES.includes(rawTipe)) {
        validationError = 'Filter tipe transaksi tidak valid. Gunakan ALL, MASUK, KELUAR, atau RETUR.';
    } else if (start && !isValidDateString(start)) {
        validationError = 'Format "Dari Tanggal" tidak valid (gunakan YYYY-MM-DD dengan tanggal yang benar).';
    } else if (end && !isValidDateString(end)) {
        validationError = 'Format "Sampai Tanggal" tidak valid (gunakan YYYY-MM-DD dengan tanggal yang benar).';
    } else if (start && end && start > end) {
        validationError = 'Rentang tanggal tidak valid: "Dari Tanggal" tidak boleh lebih besar daripada "Sampai Tanggal".';
    }

    const conditions = [];
    const params = [];

    if (!validationError) {
        if (['MASUK', 'KELUAR', 'RETUR'].includes(tipe)) {
            conditions.push('t.tipe = ?');
            params.push(tipe);
        }
        if (start) {
            conditions.push('DATE(t.tanggal) >= ?');
            params.push(start);
        }
        if (end) {
            conditions.push('DATE(t.tanggal) <= ?');
            params.push(end);
        }
    }

    const whereClause = conditions.length > 0 ? 'WHERE ' + conditions.join(' AND ') : '';
    return { tipe, start, end, whereClause, params, validationError };
}

function buildReportRedirect(res, filters, errorMsg) {
    const qs = new URLSearchParams();
    if (filters.tipe && filters.tipe !== 'ALL') qs.set('tipe', filters.tipe);
    if (filters.start && isValidDateString(filters.start)) qs.set('start', filters.start);
    if (filters.end && isValidDateString(filters.end)) qs.set('end', filters.end);
    qs.set('error', errorMsg);
    return res.redirect(`/manajer/reports?${qs.toString()}`);
}

function escapeCsv(val) {
    let str = String(val ?? '');
    // Proteksi CSV / Formula Injection saat dibuka di Microsoft Excel atau Spreadsheet
    if (/^[=+@\t\r]/.test(str) || (/^-/.test(str) && str.length > 1)) {
        str = "'" + str;
    }
    return `"${str.replace(/"/g, '""')}"`;
}

async function safeLogDb(payload) {
    try {
        await logDb(payload);
    } catch (err) {
        console.error('Gagal mencatat log manajer:', err);
    }
}

function renderServerError(res, title, message) {
    return res.status(500).render('error', {
        code: 500,
        title,
        message,
        redirectUrl: '/manajer/dashboard',
        autoRedirect: false
    });
}

// ==================== 1. LAPORAN TRANSAKSI & GRAFIK ====================
router.get('/reports', async (req, res) => {
    const { tipe, start, end, whereClause, params, validationError } = buildFilterQuery(req.query || {});

    try {
        let transactions = [];
        const summary = { MASUK: 0, KELUAR: 0, RETUR: 0, totalTrx: 0 };

        // Hanya jalankan query transaksi jika filter valid (mencegah salah baca data)
        if (!validationError) {
            const [trxRows] = await db.execute(
                `SELECT t.*, i.kode_barang, i.nama_barang, i.satuan, u.nama AS nama_petugas
                 FROM stock_transactions t
                 JOIN items i ON t.item_id = i.id
                 LEFT JOIN users u ON t.user_id = u.id
                 ${whereClause}
                 ORDER BY t.id DESC
                 LIMIT 200`,
                params
            );
            transactions = trxRows;

            const [summaryRows] = await db.execute(
                `SELECT t.tipe, COUNT(*) AS jumlah_trx, COALESCE(SUM(t.jumlah), 0) AS total_unit
                 FROM stock_transactions t
                 ${whereClause}
                 GROUP BY t.tipe`,
                params
            );

            summaryRows.forEach(r => {
                summary[r.tipe] = Number(r.total_unit) || 0;
                summary.totalTrx += Number(r.jumlah_trx) || 0;
            });
        }

        const [topItems] = await db.execute(
            'SELECT kode_barang, nama_barang, stok, stok_minimum FROM items ORDER BY stok DESC LIMIT 8'
        );

        const chartData = {
            itemLabels: topItems.map(i => i.kode_barang),
            itemNames: topItems.map(i => i.nama_barang),
            itemStocks: topItems.map(i => Number(i.stok)),
            itemMins: topItems.map(i => Number(i.stok_minimum)),
            trxTotals: [summary.MASUK, summary.KELUAR, summary.RETUR]
        };

        res.render('manajer/reports', {
            user: req.session.user,
            activeMenu: 'reports',
            pageTitle: 'Laporan & Analitik Gudang',
            pageSubtitle: 'Visualisasi stok inventaris dan rekap transaksi keluar-masuk barang',
            filters: { tipe, start, end },
            summary,
            transactions,
            chartData,
            success: req.query.success || null,
            error: validationError || req.query.error || null
        });
    } catch (err) {
        console.error('Error memuat laporan manajer:', err);
        renderServerError(
            res,
            'Gagal Memuat Laporan',
            'Terjadi gangguan saat mengambil data laporan transaksi dari database.'
        );
    }
});

// ==================== 2. EXPORT LAPORAN KE CSV ====================
router.get('/reports/export', async (req, res) => {
    const { tipe, start, end, whereClause, params, validationError } = buildFilterQuery(req.query || {});

    if (validationError) {
        return buildReportRedirect(res, { tipe, start, end }, validationError);
    }

    try {
        const [rows] = await db.execute(
            `SELECT t.no_transaksi, t.tanggal, t.tipe, i.kode_barang, i.nama_barang, t.jumlah, i.satuan, u.nama AS petugas, t.keterangan
             FROM stock_transactions t
             JOIN items i ON t.item_id = i.id
             LEFT JOIN users u ON t.user_id = u.id
             ${whereClause}
             ORDER BY t.id DESC`,
            params
        );

        // Cegah unduhan file CSV kosong jika filter tidak menghasilkan data
        if (rows.length === 0) {
            return buildReportRedirect(
                res,
                { tipe, start, end },
                'Tidak ada data transaksi pada filter/periode tersebut untuk diekspor ke CSV.'
            );
        }

        await safeLogDb({
            user: req.session.user,
            aksi: 'EXPORT_REPORT',
            tabelTerkait: 'stock_transactions',
            deskripsi: `Mengunduh laporan transaksi CSV (${rows.length} baris data)`,
            ip: req.ip
        });

        const header = [
            'No Transaksi',
            'Tanggal',
            'Tipe',
            'Kode Barang',
            'Nama Barang',
            'Jumlah',
            'Satuan',
            'Petugas',
            'Keterangan'
        ];
        const csvLines = [header.join(',')];

        rows.forEach(r => {
            csvLines.push([
                r.no_transaksi,
                new Date(r.tanggal).toLocaleString('id-ID', { hour12: false }),
                r.tipe,
                r.kode_barang,
                r.nama_barang,
                r.jumlah,
                r.satuan,
                r.petugas || 'Sistem',
                r.keterangan || '-'
            ].map(escapeCsv).join(','));
        });

        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="laporan-transaksi-simgud.csv"');
        res.send('\uFEFF' + csvLines.join('\n'));
    } catch (err) {
        console.error('Error export CSV laporan:', err);
        return buildReportRedirect(
            res,
            { tipe, start, end },
            'Gagal mengekspor laporan CSV karena gangguan server. Silakan coba lagi.'
        );
    }
});

// ==================== 3. RIWAYAT AKTIVITAS (READ-ONLY AUDIT) ====================
router.get('/logs', async (req, res) => {
    try {
        const [logs] = await db.execute('SELECT * FROM activity_logs ORDER BY id DESC LIMIT 150');

        let fileLogPreview = 'Belum ada catatan pada logs/user_activity.log.';
        try {
            if (fs.existsSync(logFile)) {
                const raw = fs.readFileSync(logFile, 'utf8').trim();
                if (raw) {
                    const lines = raw.split('\n');
                    fileLogPreview = lines.slice(-70).join('\n');
                }
            }
        } catch (fileErr) {
            fileLogPreview = 'Gagal membaca file log lalu lintas.';
            console.error('Error baca file log manajer:', fileErr);
        }

        res.render('admin/logs', {
            user: req.session.user,
            activeMenu: 'logs',
            pageTitle: 'Riwayat Aktivitas & Audit',
            pageSubtitle: 'Pemantauan jejak operasional gudang dan aktivitas pengguna (Read-Only)',
            logs,
            fileLogPreview,
            success: null,
            error: null
        });
    } catch (err) {
        console.error('Error memuat riwayat aktivitas manajer:', err);
        renderServerError(
            res,
            'Gagal Memuat Riwayat Aktivitas',
            'Terjadi gangguan saat mengambil catatan audit dari database.'
        );
    }
});

module.exports = router;