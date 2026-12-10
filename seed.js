const bcrypt = require('bcryptjs');
const db = require('./config/db');

async function seedUsers() {
    try {
        const users = [
            { username: 'admin', nama: 'Administrator Gudang', password: 'admin123', role: 'Admin' },
            { username: 'staf', nama: 'Budi Santoso', password: 'staf123', role: 'Staf Gudang' },
            { username: 'manajer', nama: 'Rina Kartika', password: 'manajer123', role: 'Manajer' }
        ];

        for (const u of users) {
            const hashedPassword = await bcrypt.hash(u.password, 10);
            await db.execute(
                `INSERT INTO users (username, nama, password, role, is_active)
                 VALUES (?, ?, ?, ?, 1)
                 ON DUPLICATE KEY UPDATE nama = VALUES(nama), password = VALUES(password), role = VALUES(role)`,
                [u.username, u.nama, hashedPassword, u.role]
            );
        }

        console.log('Berhasil membuat 3 akun awal (admin, staf, manajer) dengan Bcrypt!');
        process.exit(0);
    } catch (err) {
        console.error('Gagal seeding:', err.message);
        process.exit(1);
    }
}

seedUsers();