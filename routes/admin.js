const express = require('express');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const router = express.Router();

const db = require('../config/db');
const { logDb, logFile } = require('../utils/logger');
const {
    getSecuritySettings,
    requireAuth,
    checkSessionLock,
    checkRole
} = require('../middleware/security');

// Semua rute di file ini wajib login, tidak terkunci, dan khusus role Admin
router.use(requireAuth, checkSessionLock, checkRole('Admin'));

const ALLOWED_ROLES = ['Admin', 'Staf Gudang', 'Manajer'];
const MAX_STOK_LIMIT = 2000000000;
const MAX_STOK_MIN_LIMIT = 1000000;

// ==================== HELPER VALIDASI & ERROR HANDLING ====================
function redirectError(res, basePath, message) {
    return res.redirect(`${basePath}?error=${encodeURIComponent(message)}`);
}

function redirectSuccess(res, basePath, message) {
    return res.redirect(`${basePath}?success=${encodeURIComponent(message)}`);
}

function parsePositiveId(raw) {
    const str = String(raw || '').trim();
    if (!/^\d+$/.test(str)) return null;
    const num = Number(str);
    return Number.isSafeInteger(num) && num > 0 ? num : null;
}

function parseNonNegativeInt(raw) {
    const str = String(raw ?? '').trim();
    if (!/^\d+$/.test(str)) return null;
    const num = Number(str);
    return Number.isSafeInteger(num) && num >= 0 ? num : null;
}

function isValidTimeFormat(str) {
    return /^([01]\d|2[0-3]):([0-5]\d)(:[0-5]\d)?$/.test(str);
}

function normalizeTime(str) {
    return str.length === 5 ? `${str}:00` : str;
}

function timeToSeconds(str) {
    const [h, m, s = '0'] = normalizeTime(str).split(':');
    return (Number(h) * 3600) + (Number(m) * 60) + Number(s);
}

function validatePhone(phone) {
    if (!phone) return null; // Opsional jika tidak diisi
    if (!/^[0-9+\-\s]+$/.test(phone)) {
        return 'Nomor telepon hanya boleh berisi angka, spasi, tanda +, atau tanda -.';
    }
    const digitCount = phone.replace(/\D/g, '').length;
    if (digitCount < 8 || digitCount > 15) {
        return 'Nomor telepon harus terdiri dari 8 hingga 15 digit angka.';
    }
    return null;
}

function mapDbError(err, fallbackMsg, dupMsg, fkMsg) {
    if (err.code === 'ER_DUP_ENTRY' && dupMsg) return dupMsg;
    if ((err.code === 'ER_ROW_IS_REFERENCED_2' || err.code === 'ER_ROW_IS_REFERENCED') && fkMsg) return fkMsg;
    if (err.code === 'ER_DATA_TOO_LONG') return 'Data yang dimasukkan melebihi panjang maksimal kolom database.';
    if (err.code === 'ECONNREFUSED' || err.code === 'PROTOCOL_CONNECTION_LOST') {
        return 'Koneksi ke database terputus. Pastikan layanan MySQL sedang berjalan.';
    }
    return fallbackMsg;
}

async function safeLogDb(payload) {
    try {
        await logDb(payload);
    } catch (err) {
        console.error('Gagal mencatat log admin:', err);
    }
}

function renderServerError(res, title, message) {
    return res.status(500).render('error', {
        code: 500,
        title,
        message,
        redirectUrl: '/admin/dashboard',
        autoRedirect: false
    });
}

// ==================== 1. MANAJEMEN PENGGUNA (+ REVOKING ACCESS) ====================
router.get('/users', async (req, res) => {
    try {
        const [users] = await db.execute(
            'SELECT id, username, nama, role, is_active, failed_attempts, locked_until, created_at FROM users ORDER BY id ASC'
        );
        res.render('admin/users', {
            user: req.session.user,
            activeMenu: 'users',
            pageTitle: 'Data Pengguna',
            pageSubtitle: 'Kelola akun karyawan, hak akses role, dan pencabutan akses (Revoking Access)',
            users,
            success: req.query.success || null,
            error: req.query.error || null
        });
    } catch (err) {
        console.error('Error memuat data pengguna:', err);
        renderServerError(res, 'Gagal Memuat Data Pengguna', 'Terjadi gangguan saat mengambil daftar pengguna dari database.');
    }
});

router.post('/users/add', async (req, res) => {
    const body = req.body || {};
    const username = String(body.username || '').trim();
    const nama = String(body.nama || '').trim();
    const password = String(body.password || '');
    const role = String(body.role || '').trim();

    if (!nama || nama.length < 2 || nama.length > 100) {
        return redirectError(res, '/admin/users', 'Nama lengkap wajib diisi (2–100 karakter).');
    }
    if (!username || !/^[a-zA-Z0-9._]{3,30}$/.test(username)) {
        return redirectError(
            res,
            '/admin/users',
            'Username wajib 3–30 karakter dan hanya boleh berisi huruf, angka, titik, atau underscore (tanpa spasi).'
        );
    }
    if (!password.trim() || password.length < 6 || password.length > 72) {
        return redirectError(res, '/admin/users', 'Password wajib diisi minimal 6 karakter (maksimal 72 karakter).');
    }
    if (!ALLOWED_ROLES.includes(role)) {
        return redirectError(res, '/admin/users', 'Role pengguna tidak valid.');
    }

    try {
        const hash = await bcrypt.hash(password, 10);
        await db.execute(
            'INSERT INTO users (username, nama, password, role, is_active) VALUES (?, ?, ?, ?, 1)',
            [username, nama, hash, role]
        );
        await safeLogDb({
            user: req.session.user,
            aksi: 'CREATE_USER',
            tabelTerkait: 'users',
            deskripsi: `Menambahkan akun baru "${username}" dengan role ${role}`,
            ip: req.ip
        });
        return redirectSuccess(res, '/admin/users', `Pengguna "${username}" berhasil ditambahkan.`);
    } catch (err) {
        console.error('Error tambah pengguna:', err);
        const msg = mapDbError(err, 'Gagal menambah pengguna baru.', 'Username sudah digunakan oleh akun lain.');
        return redirectError(res, '/admin/users', msg);
    }
});

// Revoking Access: Nonaktifkan atau Aktifkan kembali akun secara real-time
router.post('/users/toggle/:id', async (req, res) => {
    const targetId = parsePositiveId(req.params.id);
    if (!targetId) {
        return redirectError(res, '/admin/users', 'ID pengguna tidak valid.');
    }
    if (targetId === req.session.user.id) {
        return redirectError(res, '/admin/users', 'Anda tidak dapat menonaktifkan akun Anda sendiri.');
    }

    try {
        const [rows] = await db.execute('SELECT username, is_active FROM users WHERE id = ?', [targetId]);
        if (rows.length === 0) {
            return redirectError(res, '/admin/users', 'Pengguna tidak ditemukan.');
        }

        const newStatus = rows[0].is_active ? 0 : 1;
        await db.execute('UPDATE users SET is_active = ? WHERE id = ?', [newStatus, targetId]);

        await safeLogDb({
            user: req.session.user,
            aksi: newStatus ? 'ACTIVATE_USER' : 'REVOKE_USER',
            tabelTerkait: 'users',
            deskripsi: `${newStatus ? 'Mengaktifkan kembali' : 'Menonaktifkan (Revoking Access)'} akun "${rows[0].username}"`,
            ip: req.ip
        });

        return redirectSuccess(res, '/admin/users', `Status akun "${rows[0].username}" berhasil diperbarui.`);
    } catch (err) {
        console.error('Error toggle status pengguna:', err);
        const msg = mapDbError(err, 'Gagal memperbarui status akun pengguna.');
        return redirectError(res, '/admin/users', msg);
    }
});

// Buka blokir manual jika akun sedang terkunci salah password
router.post('/users/unlock-account/:id', async (req, res) => {
    const targetId = parsePositiveId(req.params.id);
    if (!targetId) {
        return redirectError(res, '/admin/users', 'ID pengguna tidak valid.');
    }

    try {
        const [rows] = await db.execute('SELECT username FROM users WHERE id = ?', [targetId]);
        if (rows.length === 0) {
            return redirectError(res, '/admin/users', 'Pengguna tidak ditemukan.');
        }

        await db.execute('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [targetId]);
        await safeLogDb({
            user: req.session.user,
            aksi: 'RESET_LOCKOUT',
            tabelTerkait: 'users',
            deskripsi: `Membuka blokir login untuk akun "${rows[0].username}"`,
            ip: req.ip
        });

        return redirectSuccess(res, '/admin/users', `Blokir login akun "${rows[0].username}" berhasil direset.`);
    } catch (err) {
        console.error('Error reset lockout pengguna:', err);
        const msg = mapDbError(err, 'Gagal mereset blokir login akun.');
        return redirectError(res, '/admin/users', msg);
    }
});

// Hapus akun permanen (Revoking Access)
router.post('/users/delete/:id', async (req, res) => {
    const targetId = parsePositiveId(req.params.id);
    if (!targetId) {
        return redirectError(res, '/admin/users', 'ID pengguna tidak valid.');
    }
    if (targetId === req.session.user.id) {
        return redirectError(res, '/admin/users', 'Anda tidak dapat menghapus akun Anda sendiri.');
    }

    try {
        const [rows] = await db.execute('SELECT username FROM users WHERE id = ?', [targetId]);
        if (rows.length === 0) {
            return redirectError(res, '/admin/users', 'Pengguna tidak ditemukan atau sudah dihapus.');
        }

        await db.execute('DELETE FROM users WHERE id = ?', [targetId]);
        await safeLogDb({
            user: req.session.user,
            aksi: 'DELETE_USER',
            tabelTerkait: 'users',
            deskripsi: `Menghapus akun "${rows[0].username}" secara permanen`,
            ip: req.ip
        });

        return redirectSuccess(res, '/admin/users', `Akun "${rows[0].username}" berhasil dihapus.`);
    } catch (err) {
        console.error('Error hapus pengguna:', err);
        const msg = mapDbError(
            err,
            'Gagal menghapus akun pengguna.',
            null,
            'Akun tidak dapat dihapus karena masih memiliki riwayat transaksi atau log audit. Gunakan fitur Nonaktifkan akun.'
        );
        return redirectError(res, '/admin/users', msg);
    }
});

// ==================== 2. MANAJEMEN SUPPLIER ====================
function validateSupplierInput(body) {
    const kode = String(body.kode_supplier || '').trim().toUpperCase();
    const nama = String(body.nama_supplier || '').trim();
    const alamat = String(body.alamat || '').trim();
    const telepon = String(body.telepon || '').trim();

    if (!kode || !/^[A-Z0-9._-]{2,30}$/.test(kode)) {
        return { error: 'Kode supplier wajib 2–30 karakter (huruf, angka, titik, -, atau _ tanpa spasi).' };
    }
    if (!nama || nama.length < 2 || nama.length > 100) {
        return { error: 'Nama supplier wajib diisi (2–100 karakter).' };
    }
    if (alamat.length > 255) {
        return { error: 'Alamat supplier maksimal 255 karakter.' };
    }
    const phoneErr = validatePhone(telepon);
    if (phoneErr) {
        return { error: phoneErr };
    }

    return { data: { kode, nama, alamat, telepon } };
}

router.get('/suppliers', async (req, res) => {
    try {
        const [suppliers] = await db.execute('SELECT * FROM suppliers ORDER BY id DESC');
        res.render('admin/suppliers', {
            user: req.session.user,
            activeMenu: 'suppliers',
            pageTitle: 'Data Supplier',
            pageSubtitle: 'Kelola daftar mitra pemasok barang gudang',
            suppliers,
            success: req.query.success || null,
            error: req.query.error || null
        });
    } catch (err) {
        console.error('Error memuat data supplier:', err);
        renderServerError(res, 'Gagal Memuat Data Supplier', 'Terjadi gangguan saat mengambil daftar supplier dari database.');
    }
});

router.post('/suppliers/add', async (req, res) => {
    const validated = validateSupplierInput(req.body || {});
    if (validated.error) {
        return redirectError(res, '/admin/suppliers', validated.error);
    }

    const { kode, nama, alamat, telepon } = validated.data;
    try {
        await db.execute(
            'INSERT INTO suppliers (kode_supplier, nama_supplier, alamat, telepon) VALUES (?, ?, ?, ?)',
            [kode, nama, alamat, telepon]
        );
        await safeLogDb({
            user: req.session.user,
            aksi: 'CREATE_SUPPLIER',
            tabelTerkait: 'suppliers',
            deskripsi: `Menambahkan supplier "${nama}" (${kode})`,
            ip: req.ip
        });
        return redirectSuccess(res, '/admin/suppliers', `Supplier "${nama}" berhasil ditambahkan.`);
    } catch (err) {
        console.error('Error tambah supplier:', err);
        const msg = mapDbError(err, 'Gagal menambahkan supplier.', 'Kode supplier sudah digunakan.');
        return redirectError(res, '/admin/suppliers', msg);
    }
});

router.post('/suppliers/edit/:id', async (req, res) => {
    const targetId = parsePositiveId(req.params.id);
    if (!targetId) {
        return redirectError(res, '/admin/suppliers', 'ID supplier tidak valid.');
    }

    const validated = validateSupplierInput(req.body || {});
    if (validated.error) {
        return redirectError(res, '/admin/suppliers', validated.error);
    }

    const { kode, nama, alamat, telepon } = validated.data;
    try {
        const [existing] = await db.execute('SELECT id FROM suppliers WHERE id = ?', [targetId]);
        if (existing.length === 0) {
            return redirectError(res, '/admin/suppliers', 'Data supplier tidak ditemukan.');
        }

        await db.execute(
            'UPDATE suppliers SET kode_supplier = ?, nama_supplier = ?, alamat = ?, telepon = ? WHERE id = ?',
            [kode, nama, alamat, telepon, targetId]
        );
        await safeLogDb({
            user: req.session.user,
            aksi: 'UPDATE_SUPPLIER',
            tabelTerkait: 'suppliers',
            deskripsi: `Memperbarui data supplier "${nama}" (${kode})`,
            ip: req.ip
        });
        return redirectSuccess(res, '/admin/suppliers', `Data supplier "${nama}" berhasil diperbarui.`);
    } catch (err) {
        console.error('Error edit supplier:', err);
        const msg = mapDbError(err, 'Gagal memperbarui data supplier.', 'Kode supplier sudah digunakan oleh supplier lain.');
        return redirectError(res, '/admin/suppliers', msg);
    }
});

router.post('/suppliers/delete/:id', async (req, res) => {
    const targetId = parsePositiveId(req.params.id);
    if (!targetId) {
        return redirectError(res, '/admin/suppliers', 'ID supplier tidak valid.');
    }

    try {
        const [rows] = await db.execute('SELECT nama_supplier FROM suppliers WHERE id = ?', [targetId]);
        if (rows.length === 0) {
            return redirectError(res, '/admin/suppliers', 'Supplier tidak ditemukan atau sudah dihapus.');
        }

        // Cek relasi eksplisit agar aman meskipun constraint DB diset ON DELETE RESTRICT atau SET NULL
        const [[{ usedCount }]] = await db.execute('SELECT COUNT(*) AS usedCount FROM items WHERE supplier_id = ?', [targetId]);
        if (usedCount > 0) {
            return redirectError(
                res,
                '/admin/suppliers',
                `Supplier "${rows[0].nama_supplier}" tidak dapat dihapus karena masih terhubung dengan ${usedCount} data barang.`
            );
        }

        await db.execute('DELETE FROM suppliers WHERE id = ?', [targetId]);
        await safeLogDb({
            user: req.session.user,
            aksi: 'DELETE_SUPPLIER',
            tabelTerkait: 'suppliers',
            deskripsi: `Menghapus supplier "${rows[0].nama_supplier}"`,
            ip: req.ip
        });
        return redirectSuccess(res, '/admin/suppliers', `Supplier "${rows[0].nama_supplier}" berhasil dihapus.`);
    } catch (err) {
        console.error('Error hapus supplier:', err);
        const msg = mapDbError(
            err,
            'Gagal menghapus supplier.',
            null,
            'Supplier tidak dapat dihapus karena masih terhubung dengan data barang.'
        );
        return redirectError(res, '/admin/suppliers', msg);
    }
});

// ==================== 3. MASTER BARANG ====================
async function validateItemInput(body) {
    const kode = String(body.kode_barang || '').trim().toUpperCase();
    const nama = String(body.nama_barang || '').trim();
    const kategori = String(body.kategori || '').trim();
    const satuan = String(body.satuan || '').trim();
    const rawStok = body.stok;
    const rawStokMin = body.stok_minimum;
    const rawSupplierId = String(body.supplier_id || '').trim();

    if (!kode || !/^[A-Z0-9._-]{2,30}$/.test(kode)) {
        return { error: 'Kode barang (SKU) wajib 2–30 karakter (huruf, angka, titik, -, atau _ tanpa spasi).' };
    }
    if (!nama || nama.length < 2 || nama.length > 120) {
        return { error: 'Nama barang wajib diisi (2–120 karakter).' };
    }
    if (!kategori || kategori.length < 2 || kategori.length > 60) {
        return { error: 'Kategori barang wajib diisi (2–60 karakter).' };
    }
    if (!satuan || satuan.length < 1 || satuan.length > 30) {
        return { error: 'Satuan barang wajib diisi (1–30 karakter).' };
    }

    const stok = parseNonNegativeInt(rawStok);
    if (stok === null || stok > MAX_STOK_LIMIT) {
        return { error: 'Stok awal harus berupa bilangan bulat 0 atau lebih (tanpa tanda minus, desimal, atau huruf).' };
    }

    const stokMinimum = parseNonNegativeInt(rawStokMin);
    if (stokMinimum === null || stokMinimum > MAX_STOK_MIN_LIMIT) {
        return { error: 'Stok minimum harus berupa bilangan bulat 0 hingga 1.000.000.' };
    }

    let supplierId = null;
    if (rawSupplierId !== '') {
        supplierId = parsePositiveId(rawSupplierId);
        if (!supplierId) {
            return { error: 'Pilihan supplier tidak valid.' };
        }
        const [supRows] = await db.execute('SELECT id FROM suppliers WHERE id = ? LIMIT 1', [supplierId]);
        if (supRows.length === 0) {
            return { error: 'Supplier yang dipilih tidak ditemukan di database.' };
        }
    }

    return {
        data: { kode, nama, kategori, satuan, stok, stokMinimum, supplierId }
    };
}

router.get('/items', async (req, res) => {
    try {
        const [items] = await db.execute(
            `SELECT i.*, s.nama_supplier
             FROM items i
             LEFT JOIN suppliers s ON i.supplier_id = s.id
             ORDER BY i.id DESC`
        );
        const [suppliers] = await db.execute('SELECT id, kode_supplier, nama_supplier FROM suppliers ORDER BY nama_supplier ASC');

        res.render('admin/items', {
            user: req.session.user,
            activeMenu: 'items',
            pageTitle: 'Master Barang',
            pageSubtitle: 'Kelola katalog SKU, stok awal, batas minimum, dan pemasok',
            items,
            suppliers,
            success: req.query.success || null,
            error: req.query.error || null
        });
    } catch (err) {
        console.error('Error memuat master barang:', err);
        renderServerError(res, 'Gagal Memuat Master Barang', 'Terjadi gangguan saat mengambil katalog barang dari database.');
    }
});

router.post('/items/add', async (req, res) => {
    try {
        const validated = await validateItemInput(req.body || {});
        if (validated.error) {
            return redirectError(res, '/admin/items', validated.error);
        }

        const { kode, nama, kategori, satuan, stok, stokMinimum, supplierId } = validated.data;
        await db.execute(
            `INSERT INTO items (kode_barang, nama_barang, kategori, satuan, stok, stok_minimum, supplier_id)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
            [kode, nama, kategori, satuan, stok, stokMinimum, supplierId]
        );
        await safeLogDb({
            user: req.session.user,
            aksi: 'CREATE_ITEM',
            tabelTerkait: 'items',
            deskripsi: `Menambahkan barang "${nama}" (${kode})`,
            ip: req.ip
        });
        return redirectSuccess(res, '/admin/items', `Barang "${nama}" (${kode}) berhasil ditambahkan.`);
    } catch (err) {
        console.error('Error tambah barang:', err);
        const msg = mapDbError(err, 'Gagal menambahkan barang baru.', 'Kode barang (SKU) sudah digunakan.');
        return redirectError(res, '/admin/items', msg);
    }
});

router.post('/items/edit/:id', async (req, res) => {
    const targetId = parsePositiveId(req.params.id);
    if (!targetId) {
        return redirectError(res, '/admin/items', 'ID barang tidak valid.');
    }

    try {
        const [existing] = await db.execute('SELECT id FROM items WHERE id = ?', [targetId]);
        if (existing.length === 0) {
            return redirectError(res, '/admin/items', 'Data barang tidak ditemukan.');
        }

        const validated = await validateItemInput(req.body || {});
        if (validated.error) {
            return redirectError(res, '/admin/items', validated.error);
        }

        const { kode, nama, kategori, satuan, stok, stokMinimum, supplierId } = validated.data;
        await db.execute(
            `UPDATE items
             SET kode_barang = ?, nama_barang = ?, kategori = ?, satuan = ?, stok = ?, stok_minimum = ?, supplier_id = ?
             WHERE id = ?`,
            [kode, nama, kategori, satuan, stok, stokMinimum, supplierId, targetId]
        );
        await safeLogDb({
            user: req.session.user,
            aksi: 'UPDATE_ITEM',
            tabelTerkait: 'items',
            deskripsi: `Memperbarui master barang "${nama}" (${kode})`,
            ip: req.ip
        });
        return redirectSuccess(res, '/admin/items', `Data barang "${nama}" berhasil diperbarui.`);
    } catch (err) {
        console.error('Error edit barang:', err);
        const msg = mapDbError(err, 'Gagal memperbarui data barang.', 'Kode barang (SKU) sudah digunakan oleh barang lain.');
        return redirectError(res, '/admin/items', msg);
    }
});

router.post('/items/delete/:id', async (req, res) => {
    const targetId = parsePositiveId(req.params.id);
    if (!targetId) {
        return redirectError(res, '/admin/items', 'ID barang tidak valid.');
    }

    try {
        const [rows] = await db.execute('SELECT nama_barang, kode_barang FROM items WHERE id = ?', [targetId]);
        if (rows.length === 0) {
            return redirectError(res, '/admin/items', 'Barang tidak ditemukan atau sudah dihapus.');
        }

        const [[{ trxCount }]] = await db.execute(
            'SELECT COUNT(*) AS trxCount FROM stock_transactions WHERE item_id = ?',
            [targetId]
        );
        if (trxCount > 0) {
            return redirectError(
                res,
                '/admin/items',
                `Barang "${rows[0].nama_barang}" tidak dapat dihapus karena sudah tercatat dalam ${trxCount} riwayat transaksi audit.`
            );
        }

        await db.execute('DELETE FROM items WHERE id = ?', [targetId]);
        await safeLogDb({
            user: req.session.user,
            aksi: 'DELETE_ITEM',
            tabelTerkait: 'items',
            deskripsi: `Menghapus barang "${rows[0].nama_barang}" (${rows[0].kode_barang})`,
            ip: req.ip
        });
        return redirectSuccess(res, '/admin/items', `Barang "${rows[0].nama_barang}" berhasil dihapus.`);
    } catch (err) {
        console.error('Error hapus barang:', err);
        const msg = mapDbError(
            err,
            'Gagal menghapus barang.',
            null,
            'Barang tidak dapat dihapus karena sudah memiliki riwayat transaksi audit.'
        );
        return redirectError(res, '/admin/items', msg);
    }
});

// ==================== 4. PENGATURAN KEAMANAN & AKSES DINAMIS ====================
router.get('/settings', async (req, res) => {
    try {
        const settings = await getSecuritySettings();
        res.render('admin/settings', {
            user: req.session.user,
            activeMenu: 'settings',
            pageTitle: 'Pengaturan Akses & Keamanan',
            pageSubtitle: 'Atur jam kerja Staf Gudang, batas auto-lock idle, dan proteksi percobaan login',
            settings,
            success: req.query.success || null,
            error: req.query.error || null
        });
    } catch (err) {
        console.error('Error memuat pengaturan keamanan:', err);
        renderServerError(res, 'Gagal Memuat Pengaturan', 'Terjadi gangguan saat mengambil konfigurasi keamanan dari database.');
    }
});

router.post('/settings', async (req, res) => {
    const body = req.body || {};
    const startRaw = String(body.jam_mulai_kerja || '').trim();
    const endRaw = String(body.jam_selesai_kerja || '').trim();
    const idleTimeout = parseNonNegativeInt(body.idle_timeout_menit);
    const maxAttempts = parseNonNegativeInt(body.max_login_attempts);
    const lockoutDetik = parseNonNegativeInt(body.lockout_detik);

    if (!isValidTimeFormat(startRaw) || !isValidTimeFormat(endRaw)) {
        return redirectError(res, '/admin/settings', 'Format jam kerja tidak valid. Gunakan format HH:MM (contoh: 08:00).');
    }
    if (timeToSeconds(startRaw) >= timeToSeconds(endRaw)) {
        return redirectError(res, '/admin/settings', 'Jam mulai kerja harus lebih awal daripada jam selesai kerja.');
    }
    if (idleTimeout === null || idleTimeout < 1 || idleTimeout > 120) {
        return redirectError(res, '/admin/settings', 'Batas Auto-Lock harus berupa bilangan bulat antara 1 hingga 120 menit.');
    }
    if (maxAttempts === null || maxAttempts < 1 || maxAttempts > 10) {
        return redirectError(res, '/admin/settings', 'Batas maksimal salah login harus antara 1 hingga 10 kali.');
    }
    if (lockoutDetik === null || lockoutDetik < 5 || lockoutDetik > 3600) {
        return redirectError(res, '/admin/settings', 'Durasi blokir login harus antara 5 hingga 3600 detik.');
    }

    const jamMulai = normalizeTime(startRaw);
    const jamSelesai = normalizeTime(endRaw);

    try {
        await db.execute(
            `UPDATE security_settings
             SET jam_mulai_kerja = ?, jam_selesai_kerja = ?, idle_timeout_menit = ?, max_login_attempts = ?, lockout_detik = ?
             ORDER BY id ASC LIMIT 1`,
            [jamMulai, jamSelesai, idleTimeout, maxAttempts, lockoutDetik]
        );
        await safeLogDb({
            user: req.session.user,
            aksi: 'UPDATE_SETTINGS',
            tabelTerkait: 'security_settings',
            deskripsi: `Mengubah kebijakan akses (Shift ${startRaw.slice(0, 5)}-${endRaw.slice(0, 5)}, Auto-Lock ${idleTimeout}m, Max Login ${maxAttempts}x/${lockoutDetik}s)`,
            ip: req.ip
        });
        return redirectSuccess(res, '/admin/settings', 'Pengaturan keamanan berhasil disimpan dan langsung aktif.');
    } catch (err) {
        console.error('Error simpan pengaturan keamanan:', err);
        const msg = mapDbError(err, 'Gagal menyimpan pengaturan keamanan.');
        return redirectError(res, '/admin/settings', msg);
    }
});

// ==================== 5. LOG AKTIVITAS (ACCOUNTABILITY DUAL LOG) ====================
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
            console.error('Error baca file log:', fileErr);
        }

        res.render('admin/logs', {
            user: req.session.user,
            activeMenu: 'logs',
            pageTitle: 'Log Aktivitas Sistem',
            pageSubtitle: 'Rekam jejak audit basis data dan file lalu lintas pengguna',
            logs,
            fileLogPreview
        });
    } catch (err) {
        console.error('Error memuat log aktivitas:', err);
        renderServerError(res, 'Gagal Memuat Log Aktivitas', 'Terjadi gangguan saat mengambil catatan audit dari database.');
    }
});

module.exports = router;