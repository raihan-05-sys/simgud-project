const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
require('dotenv').config();

const db = require('./config/db');
const adminRoutes = require('./routes/admin');
const stafRoutes = require('./routes/staf');
const manajerRoutes = require('./routes/manajer');
const { logDb } = require('./utils/logger');
const {
    getSecuritySettings,
    getDashboardPath,
    recordTraffic,
    protectSystemDirectories,
    requireAuth,
    checkSessionLock,
    checkRole,
    checkWorkHours
} = require('./middleware/security');

const app = express();
const PORT = process.env.PORT || 3000;

const MAX_USERNAME_INPUT = 100;
const MAX_PASSWORD_INPUT = 72; // Batas aman verifikasi Bcrypt

// Helper pencatatan log aman agar kegagalan log tidak menghentikan alur utama
async function safeLogDb(payload) {
    try {
        await logDb(payload);
    } catch (err) {
        console.error('Gagal mencatat log database:', err);
    }
}

// Setup View Engine (EJS) & Parser dengan batas ukuran payload aman
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true, limit: '100kb' }));
app.use(express.json({ limit: '100kb' }));

// Konfigurasi Session yang Aman
app.use(session({
    secret: process.env.SESSION_SECRET || 'simgud_secret_key',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true, // Cegah pencurian cookie via XSS
        sameSite: 'lax',
        maxAge: 2 * 60 * 60 * 1000 // 2 jam
    }
}));

// Middleware Global: Proteksi Direktori & File Logging (Accountability)
app.use(protectSystemDirectories);
app.use(recordTraffic);

// Redirect halaman root
app.get('/', (req, res) => {
    if (req.session && req.session.user) {
        return res.redirect(getDashboardPath(req.session.user.role));
    }
    res.redirect('/login');
});

// ==================== 1. AUTHENTICATION ====================
app.get('/login', (req, res) => {
    if (req.session && req.session.user && !req.session.isLocked) {
        return res.redirect(getDashboardPath(req.session.user.role));
    }
    res.render('login', {
        error: req.query.error || null,
        success: req.query.success || null,
        username: ''
    });
});

app.post('/login', async (req, res) => {
    const body = req.body || {};
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    const ip = req.ip;

    // 1. Validasi dasar input login sebelum menyentuh database
    if (!username || !password.trim()) {
        return res.status(400).render('login', {
            error: 'Username dan password wajib diisi.',
            success: null,
            username: username.slice(0, MAX_USERNAME_INPUT)
        });
    }
    if (username.length > MAX_USERNAME_INPUT) {
        return res.status(400).render('login', {
            error: `Panjang username maksimal ${MAX_USERNAME_INPUT} karakter.`,
            success: null,
            username: ''
        });
    }
    if (password.length > MAX_PASSWORD_INPUT) {
        return res.status(400).render('login', {
            error: `Panjang password maksimal ${MAX_PASSWORD_INPUT} karakter.`,
            success: null,
            username
        });
    }

    try {
        const settings = await getSecuritySettings();
        const maxAttempts = settings.max_login_attempts || 3;
        const lockoutSec = settings.lockout_detik || 30;

        // Cek blokir berbasis session (jika mencoba username acak yang tidak ada di DB)
        if (req.session.guestBlockedUntil && Date.now() < req.session.guestBlockedUntil) {
            const sisa = Math.ceil((req.session.guestBlockedUntil - Date.now()) / 1000);
            return res.redirect(`/blocked?wait=${sisa}`);
        }

        // Prepared Statement (anti SQL Injection)
        const [rows] = await db.execute(
            'SELECT * FROM users WHERE username = ? LIMIT 1',
            [username]
        );

        // Jika username tidak ditemukan
        if (rows.length === 0) {
            req.session.guestFailed = (req.session.guestFailed || 0) + 1;
            await safeLogDb({
                aksi: 'LOGIN_FAILED',
                tabelTerkait: 'users',
                deskripsi: `Gagal login dengan username tidak dikenal: "${username}" (Percobaan ke-${req.session.guestFailed})`,
                ip
            });

            if (req.session.guestFailed >= maxAttempts) {
                req.session.guestFailed = 0;
                req.session.guestBlockedUntil = Date.now() + (lockoutSec * 1000);
                return res.redirect(`/blocked?wait=${lockoutSec}`);
            }

            return res.status(401).render('login', {
                error: `Username atau password salah! (Kesalahan ${req.session.guestFailed}/${maxAttempts})`,
                success: null,
                username
            });
        }

        const user = rows[0];

        // Cek apakah akun dinonaktifkan (Revoking Access)
        if (user.is_active === 0) {
            await safeLogDb({
                user,
                aksi: 'LOGIN_REVOKED',
                tabelTerkait: 'users',
                deskripsi: 'Percobaan login pada akun yang telah dinonaktifkan Admin',
                ip
            });
            return res.status(403).render('login', {
                error: 'Akun Anda telah dinonaktifkan oleh Administrator.',
                success: null,
                username
            });
        }

        // Cek apakah akun sedang dalam masa blokir salah password
        if (user.locked_until && new Date(user.locked_until) > new Date()) {
            const sisa = Math.ceil((new Date(user.locked_until) - new Date()) / 1000);
            return res.redirect(`/blocked?wait=${sisa}&user=${encodeURIComponent(user.username)}`);
        }

        // Verifikasi Password dengan Bcrypt
        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch) {
            const attempts = (user.failed_attempts || 0) + 1;

            if (attempts >= maxAttempts) {
                await db.execute(
                    'UPDATE users SET failed_attempts = 0, locked_until = DATE_ADD(NOW(), INTERVAL ? SECOND) WHERE id = ?',
                    [lockoutSec, user.id]
                );
                await safeLogDb({
                    user,
                    aksi: 'LOGIN_BLOCKED',
                    tabelTerkait: 'users',
                    deskripsi: `Salah password ${maxAttempts} kali berturut-turut. Akun diblokir selama ${lockoutSec} detik.`,
                    ip
                });
                return res.redirect(`/blocked?wait=${lockoutSec}&user=${encodeURIComponent(user.username)}`);
            } else {
                await db.execute(
                    'UPDATE users SET failed_attempts = ? WHERE id = ?',
                    [attempts, user.id]
                );
                await safeLogDb({
                    user,
                    aksi: 'LOGIN_FAILED',
                    tabelTerkait: 'users',
                    deskripsi: `Password salah (Percobaan ke-${attempts} dari ${maxAttempts})`,
                    ip
                });
                return res.status(401).render('login', {
                    error: `Username atau password salah! (Kesalahan ${attempts}/${maxAttempts})`,
                    success: null,
                    username
                });
            }
        }

        // Login Berhasil: Reset counter gagal & simpan session
        await db.execute(
            'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?',
            [user.id]
        );
        req.session.guestFailed = 0;
        req.session.user = {
            id: user.id,
            username: user.username,
            nama: user.nama,
            role: user.role
        };
        req.session.isLocked = false;
        req.session.lastActivity = Date.now();

        await safeLogDb({
            user: req.session.user,
            aksi: 'LOGIN_SUCCESS',
            tabelTerkait: 'users',
            deskripsi: 'Berhasil login ke dalam sistem SIMGUD',
            ip
        });

        return res.redirect(getDashboardPath(user.role));
    } catch (err) {
        console.error('Error login:', err);
        const msg = (err.code === 'ECONNREFUSED' || err.code === 'PROTOCOL_CONNECTION_LOST')
            ? 'Koneksi ke database terputus. Pastikan layanan MySQL sedang berjalan.'
            : 'Terjadi kesalahan server saat memproses login. Silakan coba lagi.';
        return res.status(500).render('login', {
            error: msg,
            success: null,
            username
        });
    }
});

// Halaman Tunggu Blokir Salah Password (Countdown)
app.get('/blocked', (req, res) => {
    const rawWait = parseInt(req.query.wait, 10);
    const wait = Number.isFinite(rawWait) ? Math.min(Math.max(rawWait, 1), 3600) : 30;
    const username = String(req.query.user || '').trim().slice(0, 50);

    res.status(429).render('error', {
        code: 429,
        title: 'Login Diblokir Sementara',
        message: `Anda telah mencapai batas kesalahan kombinasi username dan password${username ? ' pada akun "' + username + '"' : ''}. Silakan tunggu hingga penghitung selesai.`,
        redirectUrl: '/login',
        autoRedirect: true,
        waitSeconds: wait
    });
});

// ==================== SESSION LOCK (ACCESS CONTROL) ====================
app.get('/lock', requireAuth, async (req, res) => {
    if (!req.session.isLocked) {
        req.session.isLocked = true;
        await safeLogDb({
            user: req.session.user,
            aksi: 'MANUAL_LOCK',
            tabelTerkait: 'users',
            deskripsi: 'Pengguna mengunci layar sistem secara manual',
            ip: req.ip
        });
    }
    res.render('lock', {
        user: req.session.user,
        error: null
    });
});

app.post('/unlock', requireAuth, async (req, res) => {
    const password = String((req.body && req.body.password) || '');

    if (!password.trim()) {
        return res.status(400).render('lock', {
            user: req.session.user,
            error: 'Password wajib diisi untuk membuka kunci layar.'
        });
    }
    if (password.length > MAX_PASSWORD_INPUT) {
        return res.status(400).render('lock', {
            user: req.session.user,
            error: `Panjang password maksimal ${MAX_PASSWORD_INPUT} karakter.`
        });
    }

    try {
        const [rows] = await db.execute(
            'SELECT password, is_active FROM users WHERE id = ? LIMIT 1',
            [req.session.user.id]
        );
        if (rows.length === 0 || rows[0].is_active === 0) {
            return req.session.destroy(() => {
                res.redirect('/login?error=Sesi+berakhir+karena+akun+Anda+dinonaktifkan+atau+tidak+ditemukan');
            });
        }

        const isMatch = await bcrypt.compare(password, rows[0].password);
        if (!isMatch) {
            await safeLogDb({
                user: req.session.user,
                aksi: 'UNLOCK_FAILED',
                tabelTerkait: 'users',
                deskripsi: 'Gagal membuka kunci layar (password salah)',
                ip: req.ip
            });
            return res.status(401).render('lock', {
                user: req.session.user,
                error: 'Password salah! Sesi tetap terkunci.'
            });
        }

        req.session.isLocked = false;
        req.session.lastActivity = Date.now();
        await safeLogDb({
            user: req.session.user,
            aksi: 'UNLOCK_SUCCESS',
            tabelTerkait: 'users',
            deskripsi: 'Berhasil membuka kunci layar sistem',
            ip: req.ip
        });

        return res.redirect(getDashboardPath(req.session.user.role));
    } catch (err) {
        console.error('Error unlock layar:', err);
        const msg = (err.code === 'ECONNREFUSED' || err.code === 'PROTOCOL_CONNECTION_LOST')
            ? 'Koneksi ke database terputus. Pastikan layanan MySQL sedang berjalan.'
            : 'Gagal memverifikasi password karena gangguan server.';
        return res.status(500).render('lock', { user: req.session.user, error: msg });
    }
});

// Logout
app.get('/logout', async (req, res) => {
    if (req.session && req.session.user) {
        await safeLogDb({
            user: req.session.user,
            aksi: 'LOGOUT',
            tabelTerkait: 'users',
            deskripsi: 'Pengguna berhasil keluar dari sistem',
            ip: req.ip
        });
    }
    req.session.destroy(() => {
        res.redirect('/login?success=Anda+telah+berhasil+logout');
    });
});

// ==================== DASHBOARD TERISOLASI PER ROLE (LEAST PRIVILEGE) ====================
async function renderDashboard(req, res, activeRole) {
    try {
        const settings = await getSecuritySettings();
        let stats = {};
        let accountList = [];
        let items = [];
        let recentTransactions = [];
        let recentLogs = [];

        if (activeRole === 'Admin') {
            // Admin: Fokus pada Manajemen Akun, Master Data, & Keamanan
            const [[{ activeUsers }]] = await db.execute(
                'SELECT COUNT(*) AS activeUsers FROM users WHERE is_active = 1'
            );
            const [[{ restrictedUsers }]] = await db.execute(
                'SELECT COUNT(*) AS restrictedUsers FROM users WHERE is_active = 0 OR (locked_until IS NOT NULL AND locked_until > NOW())'
            );
            const [[{ securityIncidents }]] = await db.execute(
                `SELECT COUNT(*) AS securityIncidents FROM activity_logs
                 WHERE aksi LIKE '%FAIL%'
                    OR aksi LIKE '%BLOCK%'
                    OR aksi LIKE '%FORBIDDEN%'
                    OR aksi LIKE '%OUTSIDE%'
                    OR aksi LIKE '%DENY%'
                    OR aksi LIKE '%REVOKE%'`
            );
            const [[{ totalItems }]] = await db.execute('SELECT COUNT(*) AS totalItems FROM items');
            const [[{ totalSuppliers }]] = await db.execute('SELECT COUNT(*) AS totalSuppliers FROM suppliers');

            const [usersRows] = await db.execute(
                'SELECT id, username, nama, role, is_active, failed_attempts, locked_until FROM users ORDER BY id ASC'
            );
            const [logsRows] = await db.execute(
                'SELECT * FROM activity_logs ORDER BY id DESC LIMIT 6'
            );

            stats = {
                activeUsers,
                restrictedUsers,
                securityIncidents,
                totalMaster: totalItems + totalSuppliers,
                totalItems,
                totalSuppliers
            };
            accountList = usersRows;
            recentLogs = logsRows;
        } else if (activeRole === 'Staf Gudang') {
            // Staf Gudang: Fokus Operasional Stok (tanpa data supplier, user lain, maupun log global)
            const [[{ totalItems }]] = await db.execute('SELECT COUNT(*) AS totalItems FROM items');
            const [[{ lowStock }]] = await db.execute(
                'SELECT COUNT(*) AS lowStock FROM items WHERE stok <= stok_minimum'
            );
            const [[{ todayMyTrx }]] = await db.execute(
                'SELECT COUNT(*) AS todayMyTrx FROM stock_transactions WHERE user_id = ? AND DATE(tanggal) = CURDATE()',
                [req.session.user.id]
            );

            const [itemsRows] = await db.execute(
                'SELECT id, kode_barang, nama_barang, kategori, satuan, stok, stok_minimum FROM items ORDER BY id DESC'
            );
            const [logsRows] = await db.execute(
                'SELECT * FROM activity_logs WHERE username = ? ORDER BY id DESC LIMIT 6',
                [req.session.user.username]
            );

            stats = { totalItems, lowStock, todayMyTrx };
            items = itemsRows;
            recentLogs = logsRows;
        } else {
            // Manajer: Fokus Pengawasan Arus Barang, Restock, Supplier, & Audit Global (Read-Only)
            const [summaryRows] = await db.execute(
                'SELECT tipe, COALESCE(SUM(jumlah), 0) AS total_unit FROM stock_transactions GROUP BY tipe'
            );
            let totalMasuk = 0;
            let totalKeluar = 0;
            summaryRows.forEach(r => {
                if (r.tipe === 'MASUK') totalMasuk = Number(r.total_unit) || 0;
                if (r.tipe === 'KELUAR') totalKeluar = Number(r.total_unit) || 0;
            });

            const [[{ lowStock }]] = await db.execute(
                'SELECT COUNT(*) AS lowStock FROM items WHERE stok <= stok_minimum'
            );
            const [[{ totalSuppliers }]] = await db.execute(
                'SELECT COUNT(*) AS totalSuppliers FROM suppliers'
            );

            const [trxRows] = await db.execute(
                `SELECT t.no_transaksi, t.tipe, t.jumlah, t.keterangan, t.tanggal,
                        i.kode_barang, i.nama_barang, i.satuan,
                        u.nama AS nama_petugas
                 FROM stock_transactions t
                 JOIN items i ON t.item_id = i.id
                 LEFT JOIN users u ON t.user_id = u.id
                 ORDER BY t.id DESC
                 LIMIT 10`
            );
            const [logsRows] = await db.execute(
                'SELECT * FROM activity_logs ORDER BY id DESC LIMIT 6'
            );

            stats = { totalMasuk, totalKeluar, lowStock, totalSuppliers };
            recentTransactions = trxRows;
            recentLogs = logsRows;
        }

        res.render('dashboard', {
            user: req.session.user,
            activeRole,
            stats,
            accountList,
            items,
            recentTransactions,
            recentLogs,
            settings
        });
    } catch (err) {
        console.error('Error renderDashboard:', err);
        const msg = (err.code === 'ECONNREFUSED' || err.code === 'PROTOCOL_CONNECTION_LOST')
            ? 'Koneksi ke database terputus. Pastikan layanan MySQL sedang berjalan.'
            : 'Terjadi kesalahan saat mengambil data dashboard dari database.';
        res.status(500).render('error', {
            code: 500,
            title: 'Gagal Memuat Dashboard',
            message: msg,
            redirectUrl: '/login',
            autoRedirect: false
        });
    }
}

app.get('/admin/dashboard', requireAuth, checkSessionLock, checkRole('Admin'), (req, res) => {
    renderDashboard(req, res, 'Admin');
});

app.get('/staf/dashboard', requireAuth, checkSessionLock, checkRole('Staf Gudang'), checkWorkHours, (req, res) => {
    renderDashboard(req, res, 'Staf Gudang');
});

app.get('/manajer/dashboard', requireAuth, checkSessionLock, checkRole('Manajer'), (req, res) => {
    renderDashboard(req, res, 'Manajer');
});

// ==================== MODUL ADMIN, STAF & MANAJER ====================
app.use('/admin', adminRoutes);
app.use('/staf', stafRoutes);
app.use('/manajer', manajerRoutes);

// ==================== 404 NOT FOUND (AUTHORIZATION) ====================
app.use((req, res) => {
    res.status(404).render('error', {
        code: 404,
        title: 'Halaman Tidak Ditemukan',
        message: `Alamat "${req.originalUrl}" tidak tersedia pada sistem SIMGUD.`,
        redirectUrl: req.session && req.session.user ? getDashboardPath(req.session.user.role) : '/login',
        autoRedirect: false
    });
});

// ==================== GLOBAL ERROR HANDLER (ANTI INFO LEAK) ====================
app.use((err, req, res, next) => {
    console.error('Unhandled Server Error:', err);
    if (res.headersSent) {
        return next(err);
    }

    const fallbackUrl = req.session && req.session.user
        ? getDashboardPath(req.session.user.role)
        : '/login';

    if (err.type === 'entity.too.large') {
        return res.status(413).render('error', {
            code: 413,
            title: 'Ukuran Data Terlalu Besar',
            message: 'Permintaan ditolak karena ukuran data yang dikirim melebihi batas aman sistem.',
            redirectUrl: fallbackUrl,
            autoRedirect: false
        });
    }

    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
        return res.status(400).render('error', {
            code: 400,
            title: 'Format Permintaan Tidak Valid',
            message: 'Data yang dikirim tidak dapat diproses karena formatnya rusak.',
            redirectUrl: fallbackUrl,
            autoRedirect: false
        });
    }

    return res.status(500).render('error', {
        code: 500,
        title: 'Terjadi Gangguan Internal Server',
        message: 'Sistem mengalami kendala sementara saat memproses permintaan Anda. Silakan coba kembali beberapa saat.',
        redirectUrl: fallbackUrl,
        autoRedirect: false
    });
});

app.listen(PORT, () => {
    console.log(`Server SIMGUD berjalan di http://localhost:${PORT}`);
});