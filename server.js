require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const passport = require('passport');
const SteamStrategy = require('passport-steam').Strategy;
const session = require('express-session');
const cors = require('cors');
const path = require('path');

const app = express();

const pool = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASS,
    database: process.env.DB_NAME
});

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({ secret: process.env.SESSION_SECRET, resave: true, saveUninitialized: true }));
app.use(passport.initialize());
app.use(passport.session());

const ADMINS = (process.env.ADMIN_IDS || "").split(',');
function checkAdmin(req, res, next) {
    if (req.user && ADMINS.includes(req.user.steamid)) next();
    else res.status(403).json({ error: "Access denied" });
}

// --- AUTH ---
passport.serializeUser((user, done) => done(null, user));
passport.deserializeUser((obj, done) => done(null, obj));
passport.use(new SteamStrategy({
    returnURL: `http://localhost:${process.env.PORT}/auth/steam/return`,
    realm: `http://localhost:${process.env.PORT}/`,
    apiKey: process.env.STEAM_API_KEY
}, async (identifier, profile, done) => {
    const steamid = profile._json.steamid;
    try {
        const [rows] = await pool.query('SELECT * FROM users WHERE steamid = ?', [steamid]);
        if (!rows.length) await pool.query('INSERT INTO users (steamid, username, avatar, balance) VALUES (?, ?, ?, 0)', [steamid, profile._json.personaname, profile._json.avatarfull]);
        else await pool.query('UPDATE users SET username = ?, avatar = ? WHERE steamid = ?', [profile._json.personaname, profile._json.avatarfull, steamid]);
        const [user] = await pool.query('SELECT * FROM users WHERE steamid = ?', [steamid]);
        return done(null, user[0]);
    } catch (err) { return done(err, null); }
}));

app.get('/auth/steam', passport.authenticate('steam'));
app.get('/auth/steam/return', passport.authenticate('steam', { failureRedirect: '/' }), (req, res) => res.redirect('/'));
app.get('/logout', (req, res) => { req.logout(() => res.redirect('/')); });

// --- PUBLIC DATA ---
app.get('/api/user', (req, res) => {
    if (!req.user) return res.json(null);
    res.json({ ...req.user, isAdmin: ADMINS.includes(req.user.steamid) });
});
app.get('/api/products', async (req, res) => {
    const [rows] = await pool.query('SELECT * FROM products ORDER BY id DESC');
    res.json(rows);
});
app.get('/api/cases', async (req, res) => {
    const [rows] = await pool.query('SELECT * FROM cases');
    res.json(rows);
});
app.get('/api/cases/:id', async (req, res) => {
    const [rows] = await pool.query('SELECT * FROM case_items WHERE case_id = ? ORDER BY chance ASC', [req.params.id]);
    res.json(rows);
});
app.get('/api/inventory', async (req, res) => {
    if (!req.user) return res.json([]);
    const [rows] = await pool.query('SELECT * FROM orders WHERE steamid = ? AND is_claimed = 0 ORDER BY id DESC', [req.user.steamid]);
    res.json(rows);
});

// --- SUPPORT CHAT ---
app.get('/api/support/active', async (req, res) => {
    if (!req.user) return res.json(null);
    const [rows] = await pool.query('SELECT * FROM support_tickets WHERE steamid = ? AND status = "open"', [req.user.steamid]);
    res.json(rows.length ? rows[0] : null);
});
app.post('/api/support/create', async (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'Auth required' });
    const { message } = req.body;
    const [exist] = await pool.query('SELECT * FROM support_tickets WHERE steamid = ? AND status = "open"', [req.user.steamid]);
    if (exist.length > 0) return res.status(400).json({ error: 'У вас уже есть открытый тикет' });
    const [result] = await pool.query('INSERT INTO support_tickets (steamid, username, message, status) VALUES (?, ?, ?, "open")', [req.user.steamid, req.user.username, "Чат начат"]);
    const ticketId = result.insertId;
    await pool.query('INSERT INTO support_messages (ticket_id, sender_steamid, sender_name, message, is_admin) VALUES (?, ?, ?, ?, 0)', [ticketId, req.user.steamid, req.user.username, message]);
    res.json({ success: true, ticketId });
});
app.get('/api/support/chat/:ticketId', async (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'Auth required' });
    const { ticketId } = req.params;
    const isAdmin = ADMINS.includes(req.user.steamid);
    const [ticket] = await pool.query('SELECT * FROM support_tickets WHERE id = ?', [ticketId]);
    if (!ticket.length) return res.status(404).json({ error: 'Not found' });
    if (!isAdmin && ticket[0].steamid !== req.user.steamid) return res.status(403).json({ error: 'Access denied' });
    if (ticket[0].status === 'closed') { return res.json({ closed: true }); }
    const [messages] = await pool.query('SELECT * FROM support_messages WHERE ticket_id = ? ORDER BY created_at ASC', [ticketId]);
    res.json(messages);
});
app.post('/api/support/send', async (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'Auth required' });
    const { ticketId, message } = req.body;
    const isAdmin = ADMINS.includes(req.user.steamid);
    await pool.query('INSERT INTO support_messages (ticket_id, sender_steamid, sender_name, message, is_admin) VALUES (?, ?, ?, ?, ?)', [ticketId, req.user.steamid, req.user.username, message, isAdmin ? 1 : 0]);
    await pool.query('UPDATE support_tickets SET updated_at = NOW() WHERE id = ?', [ticketId]);
    res.json({ success: true });
});
app.post('/api/support/close', async (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'Auth required' });
    const { ticketId } = req.body;
    const isAdmin = ADMINS.includes(req.user.steamid);
    if (!isAdmin) { return res.status(403).json({ error: 'Только администратор может закрыть тикет' }); }
    await pool.query('UPDATE support_tickets SET status = "closed" WHERE id = ?', [ticketId]);
    res.json({ success: true });
});

// --- ADMIN ---
app.get('/api/admin/tickets', checkAdmin, async (req, res) => {
    const [tickets] = await pool.query('SELECT * FROM support_tickets WHERE status = "open" ORDER BY updated_at DESC');
    res.json(tickets);
});

// --- ACTIONS ---
app.post('/api/buy', async (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'Auth required' });
    const { productId } = req.body;
    try {
        const [prods] = await pool.query('SELECT * FROM products WHERE id = ?', [productId]);
        if (!prods.length) return res.status(404).json({ error: 'Item not found' });
        const p = prods[0];
        const [u] = await pool.query('SELECT balance FROM users WHERE steamid = ?', [req.user.steamid]);
        if (u[0].balance < p.price) return res.status(400).json({ error: 'Недостаточно денег' });
        await pool.query('UPDATE users SET balance = balance - ? WHERE steamid = ?', [p.price, req.user.steamid]);
        await pool.query('INSERT INTO orders (steamid, product_name, image_url, price, command, is_claimed) VALUES (?, ?, ?, ?, ?, 0)', [req.user.steamid, p.name, p.image_url, p.price, p.rcon_command]);
        const [newU] = await pool.query('SELECT balance FROM users WHERE steamid = ?', [req.user.steamid]);
        res.json({ success: true, message: `Куплено: ${p.name}`, newBalance: newU[0].balance });
    } catch (e) { res.status(500).json({ error: "Ошибка сервера" }); }
});
app.post('/api/open-case', async (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'Auth required' });
    const { caseId } = req.body;
    try {
        const [cases] = await pool.query('SELECT * FROM cases WHERE id = ?', [caseId]);
        if (!cases.length) return res.status(404).json({ error: 'Кейс не найден' });
        const currentCase = cases[0];
        const [u] = await pool.query('SELECT balance FROM users WHERE steamid = ?', [req.user.steamid]);
        if (u[0].balance < currentCase.price) return res.status(400).json({ error: 'Недостаточно денег' });
        const [items] = await pool.query('SELECT * FROM case_items WHERE case_id = ?', [caseId]);
        if (!items.length) return res.status(500).json({ error: 'Кейс пустой' });
        let totalChance = items.reduce((sum, item) => sum + item.chance, 0);
        let random = Math.random() * totalChance;
        let wonItem = null;
        for (let item of items) { if (random < item.chance) { wonItem = item; break; } random -= item.chance; }
        await pool.query('UPDATE users SET balance = balance - ? WHERE steamid = ?', [currentCase.price, req.user.steamid]);
        await pool.query('INSERT INTO orders (steamid, product_name, image_url, price, command, is_claimed) VALUES (?, ?, ?, ?, ?, 0)', [req.user.steamid, `[CASE] ${wonItem.name}`, wonItem.image_url, 0, wonItem.command]);
        const [newU] = await pool.query('SELECT balance FROM users WHERE steamid = ?', [req.user.steamid]);
        res.json({ success: true, wonItem: wonItem, newBalance: newU[0].balance });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/inventory/sell', async (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'Auth required' });
    const { orderId } = req.body;
    try {
        const [orders] = await pool.query('SELECT * FROM orders WHERE id = ? AND steamid = ? AND is_claimed = 0', [orderId, req.user.steamid]);
        if (!orders.length) return res.status(404).json({ error: 'Предмет не найден' });
        const order = orders[0];
        let sellPrice = order.price > 0 ? Math.floor(order.price / 2) : 10;
        await pool.query('UPDATE orders SET is_claimed = 2 WHERE id = ?', [orderId]);
        await pool.query('UPDATE users SET balance = balance + ? WHERE steamid = ?', [sellPrice, req.user.steamid]);
        const [u] = await pool.query('SELECT balance FROM users WHERE steamid = ?', [req.user.steamid]);
        res.json({ success: true, message: `Продано за ${sellPrice} ₽`, newBalance: u[0].balance });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// --- ADMIN CRUD ---
app.post('/api/admin/products', checkAdmin, async (req, res) => {
    const { name, price, image_url, category, rcon_command, description } = req.body;
    await pool.query('INSERT INTO products (name, price, image_url, category, rcon_command, description) VALUES (?, ?, ?, ?, ?, ?)', [name, price, image_url, category, rcon_command, description]);
    res.json({ success: true });
});
app.delete('/api/admin/products/:id', checkAdmin, async (req, res) => {
    await pool.query('DELETE FROM products WHERE id = ?', [req.params.id]);
    res.json({ success: true });
});
app.post('/api/admin/cases', checkAdmin, async (req, res) => {
    const { name, price, image_url } = req.body;
    await pool.query('INSERT INTO cases (name, price, image_url) VALUES (?, ?, ?)', [name, price, image_url]);
    res.json({ success: true });
});
app.put('/api/admin/cases/:id', checkAdmin, async (req, res) => {
    const { name, price, image_url } = req.body;
    await pool.query('UPDATE cases SET name = ?, price = ?, image_url = ? WHERE id = ?', [name, price, image_url, req.params.id]);
    res.json({ success: true });
});
app.delete('/api/admin/cases/:id', checkAdmin, async (req, res) => {
    await pool.query('DELETE FROM cases WHERE id = ?', [req.params.id]);
    res.json({ success: true });
});
app.post('/api/admin/case-items', checkAdmin, async (req, res) => {
    const { case_id, name, image_url, command, chance } = req.body;
    await pool.query('INSERT INTO case_items (case_id, name, image_url, command, chance) VALUES (?, ?, ?, ?, ?)', [case_id, name, image_url, command, chance]);
    res.json({ success: true });
});
app.delete('/api/admin/case-items/:id', checkAdmin, async (req, res) => {
    await pool.query('DELETE FROM case_items WHERE id = ?', [req.params.id]);
    res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server: http://localhost:${PORT}`));