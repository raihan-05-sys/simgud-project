const fs = require('fs');
const path = require('path');
const db = require('../config/db');

const logDir = path.join(__dirname, '..', 'logs');
const logFile = path.join(logDir, 'user_activity.log');

// Pastikan folder logs otomatis dibuat jika belum ada
if (!fs.existsSync(logDir)) {
    fs.mkdirSync(logDir, { recursive: true });
}

function getWibTime() {
    return new Date().toLocaleString('id-ID', {
        timeZone: 'Asia/Jakarta',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    }) + ' WIB';
}

// 1. Accountability Database (tabel activity_logs)
async function logDb({ user = null, aksi, tabelTerkait = null, deskripsi, ip = '-' }) {
    try {
        const userId = user ? user.id : null;
        const username = user ? user.username : 'Guest';
        const role = user ? user.role : 'Anonymous';

        await db.execute(
            `INSERT INTO activity_logs (user_id, username, role, aksi, tabel_terkait, deskripsi, ip_address)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
            [userId, username, role, aksi, tabelTerkait, deskripsi, ip]
        );
    } catch (err) {
        console.error('Gagal menulis log database:', err.message);
    }
}

// 2. Accountability File Lengkap (logs/user_activity.log)
function logFileActivity(req, keterangan = '') {
    try {
        const user = req.session && req.session.user
            ? `${req.session.user.username} (${req.session.user.role} | ID:${req.session.user.id})`
            : 'Guest (Belum Login)';
        const ip = req.ip || req.socket.remoteAddress || '-';
        const referrer = req.get('referer') || 'Direct Access';
        const fullUrl = `${req.protocol}://${req.get('host')}${req.originalUrl}`;
        const browser = req.get('user-agent') || '-';

        const entry = [
            `User    : ${user}`,
            `Time    : ${getWibTime()}`,
            `IP      : ${ip}`,
            `From    : ${referrer}`,
            `Url     : ${fullUrl}`,
            `Method  : ${req.method}${keterangan ? ' | Info: ' + keterangan : ''}`,
            `Browser : ${browser}`,
            '======================================================================\n'
        ].join('\n');

        fs.appendFile(logFile, entry, (err) => {
            if (err) console.error('Gagal menulis user_activity.log:', err.message);
        });
    } catch (err) {
        console.error('Error file logger:', err.message);
    }
}

module.exports = { logDb, logFileActivity, logFile };