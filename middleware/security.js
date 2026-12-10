const db = require('../config/db');
const { logDb, logFileActivity } = require('../utils/logger');

// Helper agar kegagalan pencatatan log tidak menjatuhkan server
async function safeLogDb(payload) {
    try {
        await logDb(payload);
    } catch (err) {
        console.error('Gagal mencatat log keamanan:', err.message);
    }
}

// Ambil pengaturan keamanan dinamis dari database
async function getSecuritySettings() {
    try {
        const [rows] = await db.execute('SELECT * FROM security_settings ORDER BY id ASC LIMIT 1');
        if (rows.length > 0) return rows[0];
    } catch (err) {
        console.error('Gagal baca security_settings:', err.message);
    }
    return {
        jam_mulai_kerja: '08:00:00',
        jam_selesai_kerja: '17:00:00',
        idle_timeout_menit: 30,
        max_login_attempts: 3,
        lockout_detik: 30
    };
}

// Helper menentukan halaman beranda sesuai role
function getDashboardPath(role) {
    if (role === 'Admin') return '/admin/dashboard';
    if (role === 'Staf Gudang') return '/staf/dashboard';
    if (role === 'Manajer') return '/manajer/dashboard';
    return '/login';
}

// 1. Accountability: Rekam setiap request ke file logs/user_activity.log
function recordTraffic(req, res, next) {
    logFileActivity(req);
    next();
}

// 2. Authorization: Blokir akses langsung ke file & direktori sistem sensitif (403 Forbidden)
async function protectSystemDirectories(req, res, next) {
    const forbiddenPaths = [
        '/.env',
        '/.git',
        '/config',
        '/middleware',
        '/routes',
        '/views',
        '/utils',
        '/logs',
        '/node_modules',
        '/package.json',
        '/package-lock.json',
        '/seed.js',
        '/server.js'
    ];
    const forbiddenExtensions = ['.env', '.js', '.ejs', '.sql', '.log', '.json'];
    const currentPath = req.path.toLowerCase();

    const isForbiddenPath = forbiddenPaths.some(
        p => currentPath === p || currentPath.startsWith(p + '/')
    );
    const isForbiddenExt = forbiddenExtensions.some(ext => currentPath.endsWith(ext));

    if (isForbiddenPath || isForbiddenExt) {
        await safeLogDb({
            user: req.session ? req.session.user : null,
            aksi: 'FORBIDDEN_DIR',
            tabelTerkait: 'authorization',
            deskripsi: `Percobaan akses langsung ke berkas/direktori sistem: ${req.originalUrl}`,
            ip: req.ip
        });

        return res.status(403).render('error', {
            code: 403,
            title: 'Akses Langsung Tidak Diizinkan',
            message: 'Dilarang mengakses direktori atau berkas internal sistem SIMGUD secara langsung.',
            redirectUrl: req.session && req.session.user ? getDashboardPath(req.session.user.role) : '/login',
            autoRedirect: false
        });
    }
    next();
}

// 3. Authentication + Revoking Access Check: Pastikan sudah login & akun masih aktif
async function requireAuth(req, res, next) {
    if (!req.session || !req.session.user) {
        return res.redirect('/login');
    }

    try {
        // Cek ke DB secara real-time untuk mendukung Revoking Access (akun dihapus/dinonaktifkan Admin)
        const [rows] = await db.execute(
            'SELECT id, username, nama, role, is_active FROM users WHERE id = ? LIMIT 1',
            [req.session.user.id]
        );

        if (rows.length === 0 || rows[0].is_active === 0) {
            await safeLogDb({
                user: req.session.user,
                aksi: 'REVOKED_BLOCK',
                tabelTerkait: 'users',
                deskripsi: 'Sesi dihentikan otomatis karena akun telah dinonaktifkan atau dihapus (Revoking Access)',
                ip: req.ip
            });
            req.session.destroy(() => {
                res.redirect('/login?error=Akun+Anda+telah+dinonaktifkan+atau+dicabut+hak+aksesnya');
            });
            return;
        }

        // Sinkronkan data session terbaru
        req.session.user = rows[0];
        next();
    } catch (err) {
        console.error('Error requireAuth:', err.message);
        res.redirect('/login');
    }
}

// 4. Access Control: Sistem Lock Manual & Otomatis saat Idle
async function checkSessionLock(req, res, next) {
    if (!req.session || !req.session.user) return next();

    const settings = await getSecuritySettings();
    const timeoutMs = (settings.idle_timeout_menit || 30) * 60 * 1000;
    const now = Date.now();

    if (req.session.isLocked) {
        return res.redirect('/lock');
    }

    if (req.session.lastActivity && (now - req.session.lastActivity > timeoutMs)) {
        req.session.isLocked = true;
        await safeLogDb({
            user: req.session.user,
            aksi: 'AUTO_LOCK',
            tabelTerkait: 'users',
            deskripsi: `Sistem terkunci otomatis karena idle lebih dari ${settings.idle_timeout_menit} menit`,
            ip: req.ip
        });
        return res.redirect('/lock');
    }

    req.session.lastActivity = now;
    next();
}

// 5. Authorization: Pembatasan Menu Berdasarkan Role (403 Forbidden)
function checkRole(...allowedRoles) {
    return async (req, res, next) => {
        if (!req.session || !req.session.user) {
            return res.redirect('/login');
        }

        const currentUser = req.session.user;
        if (!allowedRoles.includes(currentUser.role)) {
            await safeLogDb({
                user: currentUser,
                aksi: 'FORBIDDEN_ACCESS',
                tabelTerkait: 'authorization',
                deskripsi: `Akses ditolak (403 Forbidden): Role "${currentUser.role}" mencoba membuka "${req.originalUrl}" (khusus ${allowedRoles.join(' / ')})`,
                ip: req.ip
            });

            return res.status(403).render('403', {
                user: currentUser,
                requiredRoles: allowedRoles.join(' / '),
                attemptedUrl: req.originalUrl,
                dashboardUrl: getDashboardPath(currentUser.role)
            });
        }

        next();
    };
}

// 6. Access Control: Pembatasan Akses Di Luar Jam Kerja untuk Staf Gudang (403 Forbidden)
async function checkWorkHours(req, res, next) {
    const user = req.session.user;
    if (!user || user.role !== 'Staf Gudang') return next();

    const settings = await getSecuritySettings();
    const currentWibTime = new Date().toLocaleTimeString('en-GB', {
        timeZone: 'Asia/Jakarta',
        hour12: false
    }); // Format "HH:MM:SS"

    const start = String(settings.jam_mulai_kerja).slice(0, 8);
    const end = String(settings.jam_selesai_kerja).slice(0, 8);

    if (currentWibTime < start || currentWibTime >= end) {
        await safeLogDb({
            user,
            aksi: 'OUTSIDE_WORK_HOURS',
            tabelTerkait: 'security_settings',
            deskripsi: `Staf Gudang mencoba akses di luar jam kerja (${currentWibTime} WIB, aturan ${start} - ${end})`,
            ip: req.ip
        });

        return res.status(403).render('error', {
            code: 403,
            title: 'Akses Di Luar Jam Kerja Operasional',
            message: `Tidak boleh mengakses sistem di luar jam kerja. Staf Gudang hanya diizinkan mengakses pada pukul ${start.slice(0, 5)} sampai ${end.slice(0, 5)} WIB (waktu saat ini: ${currentWibTime.slice(0, 5)} WIB).`,
            redirectUrl: '/logout',
            autoRedirect: false
        });
    }
    next();
}

module.exports = {
    getSecuritySettings,
    getDashboardPath,
    recordTraffic,
    protectSystemDirectories,
    requireAuth,
    checkSessionLock,
    checkRole,
    checkWorkHours
};