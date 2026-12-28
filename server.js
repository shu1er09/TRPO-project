// Интернет-магазин «Огнетушитель» — сервер (Node.js + Express + SQLite)
const express = require('express');
const { DatabaseSync } = require('node:sqlite'); // встроенная в Node.js SQLite — ничего компилировать не нужно
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
const db = new DatabaseSync(path.join(__dirname, 'data', 'shop.db'));
db.exec('PRAGMA foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
  name TEXT NOT NULL, surname TEXT DEFAULT '', phone TEXT DEFAULT '', address TEXT DEFAULT '', role TEXT DEFAULT 'user');
CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, category_id INTEGER REFERENCES categories(id), name TEXT NOT NULL,
  type TEXT DEFAULT '', volume TEXT DEFAULT '', price REAL NOT NULL, stock INTEGER DEFAULT 0, image TEXT DEFAULT '', description TEXT DEFAULT '',
  fire_class TEXT DEFAULT '', sales INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS payments(id INTEGER PRIMARY KEY, paid_at TEXT, amount REAL, method TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS deliveries(id INTEGER PRIMARY KEY, address TEXT, delivery_date TEXT, status TEXT, track TEXT);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, number TEXT UNIQUE, user_id INTEGER REFERENCES users(id),
  delivery_id INTEGER REFERENCES deliveries(id), payment_id INTEGER REFERENCES payments(id), created_at TEXT, comment TEXT DEFAULT '',
  total REAL, status TEXT DEFAULT 'В обработке', address TEXT, phone TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY, order_id INTEGER REFERENCES orders(id), product_id INTEGER REFERENCES products(id),
  qty INTEGER, price REAL);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), product_id INTEGER REFERENCES products(id),
  text TEXT, rating INTEGER, created_at TEXT, reply TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, kind TEXT, name TEXT, contact TEXT, message TEXT, status TEXT DEFAULT 'Новая', created_at TEXT);
CREATE TABLE IF NOT EXISTS articles(id INTEGER PRIMARY KEY, title TEXT, body TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY, page TEXT, created_at TEXT);
`);

// ---------- пароли и сессии (встроенный crypto, без лишних зависимостей) ----------
const hash = (pw, salt = crypto.randomBytes(8).toString('hex')) => salt + ':' + crypto.scryptSync(pw, salt, 32).toString('hex');
const verify = (pw, h) => hash(pw, h.split(':')[0]) === h;
const sessions = new Map(); // token -> userId
const now = () => new Date().toISOString().slice(0, 19).replace('T', ' ');

// ---------- начальные данные ----------
if (!db.prepare('SELECT COUNT(*) c FROM categories').get().c) {
  const cat = db.prepare('INSERT INTO categories(name,description) VALUES(?,?)');
  cat.run('Огнетушители', 'Порошковые, углекислотные и воздушно-пенные огнетушители');
  cat.run('Комплектующие', 'Кронштейны, знаки, рукава, манометры');
  const p = db.prepare('INSERT INTO products(category_id,name,type,volume,price,stock,description,fire_class,sales) VALUES(?,?,?,?,?,?,?,?,?)');
  p.run(1, 'Огнетушитель порошковый ОП-4', 'Порошковый', '4 кг', 53, 25, 'Для тушения твёрдых, жидких и газообразных веществ, электроустановок до 1000 В. Подходит для автомобиля, квартиры и офиса.', 'A, B, C, E', 120);
  p.run(1, 'Огнетушитель порошковый ОП-2', 'Порошковый', '2 кг', 35, 40, 'Компактная модель для автомобиля и небольших помещений.', 'A, B, C, E', 95);
  p.run(1, 'Огнетушитель углекислотный ОУ-3', 'Углекислотный', '3 кг', 70, 12, 'Не оставляет следов, подходит для офисной техники и электрооборудования.', 'B, C, E', 60);
  p.run(1, 'Огнетушитель воздушно-пенный ОВП-10', 'Воздушно-пенный', '10 кг', 87, 0, 'Для тушения твёрдых и жидких горючих веществ на складах и производстве.', 'A, B', 33);
  p.run(2, 'Кронштейн настенный', '', '', 10, 80, 'Крепление для огнетушителя массой до 10 кг.', '', 70);
  p.run(2, 'Знак «Огнетушитель»', '', '', 5, 200, 'Фотолюминесцентный знак пожарной безопасности 200×200 мм.', '', 45);
  const a = db.prepare('INSERT INTO articles(title,body,created_at) VALUES(?,?,?)');
  a.run('Как выбрать огнетушитель', 'Порошковые (ОП) универсальны и подходят для авто и дома. Углекислотные (ОУ) безопасны для электроники. Воздушно-пенные (ОВП) применяются на складах и производстве. Обращайте внимание на класс пожара (A, B, C, E) и массу заряда.', now());
  a.run('Правила использования огнетушителя', '1. Сорвать пломбу и выдернуть чеку. 2. Направить раструб на очаг. 3. Нажать рычаг. 4. Тушить с расстояния 2–3 м, направляя струю на основание пламени.', now());
  a.run('Сроки проверки и перезарядки', 'Порошковые огнетушители перезаряжаются не реже одного раза в 5 лет, проверка давления — ежегодно. Проверка и перезарядка доступны в разделе «Услуги».', now());
  db.prepare('INSERT INTO users(email,password,name,surname,role) VALUES(?,?,?,?,?)').run('Admin@gmail.com', hash('admin123'), 'Администратор', '', 'admin');
}

// ---------- приложение ----------
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const auth = (req, res, next) => {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const uid = sessions.get(token);
  req.user = uid ? db.prepare('SELECT id,email,name,surname,phone,address,role FROM users WHERE id=?').get(uid) : null;
  next();
};
const need = (role) => (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: 'Требуется вход' });
  if (role && req.user.role !== role) return res.status(403).json({ error: 'Недостаточно прав' });
  next();
};
app.use('/api', auth);
const fail = (res, msg, code = 400) => res.status(code).json({ error: msg });

// --- Каталог ---
app.get('/api/categories', (req, res) => res.json(db.prepare('SELECT * FROM categories').all()));
app.get('/api/products', (req, res) => {
  const { category, type, q, min, max, sort } = req.query;
  let sql = 'SELECT * FROM products WHERE 1=1'; const args = [];
  if (category) { sql += ' AND category_id=?'; args.push(category); }
  if (type) { sql += ' AND type=?'; args.push(type); }
  if (q) { sql += ' AND (name LIKE ? OR type LIKE ?)'; args.push(`%${q}%`, `%${q}%`); }
  if (min) { sql += ' AND price>=?'; args.push(min); }
  if (max) { sql += ' AND price<=?'; args.push(max); }
  sql += { price_asc: ' ORDER BY price ASC', price_desc: ' ORDER BY price DESC', name: ' ORDER BY name' }[sort] || ' ORDER BY sales DESC';
  res.json(db.prepare(sql).all(...args));
});
app.get('/api/products/:id', (req, res) => {
  const p = db.prepare('SELECT * FROM products WHERE id=?').get(req.params.id);
  if (!p) return fail(res, 'Товар не найден', 404);
  p.reviews = db.prepare('SELECT r.*, u.name author FROM reviews r JOIN users u ON u.id=r.user_id WHERE product_id=? ORDER BY r.id DESC').all(p.id);
  res.json(p);
});

// --- Пользователи ---
app.post('/api/register', (req, res) => {
  const { email, password, name, surname, phone } = req.body;
  if (!email || !/^\S+@\S+\.\S+$/.test(email)) return fail(res, 'Некорректный email');
  if (!password || password.length < 6) return fail(res, 'Пароль — минимум 6 символов');
  if (!name) return fail(res, 'Укажите имя');
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) return fail(res, 'Этот email уже зарегистрирован');
  const id = db.prepare('INSERT INTO users(email,password,name,surname,phone) VALUES(?,?,?,?,?)').run(email, hash(password), name, surname || '', phone || '').lastInsertRowid;
  const token = crypto.randomBytes(24).toString('hex'); sessions.set(token, id);
  res.json({ token, user: db.prepare('SELECT id,email,name,surname,phone,address,role FROM users WHERE id=?').get(id) });
});
app.post('/api/login', (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(req.body.email || '');
  if (!u || !verify(req.body.password || '', u.password)) return fail(res, 'Неверный email или пароль', 401);
  const token = crypto.randomBytes(24).toString('hex'); sessions.set(token, u.id);
  delete u.password; res.json({ token, user: u });
});
app.post('/api/logout', (req, res) => { sessions.delete((req.headers.authorization || '').replace('Bearer ', '')); res.json({ ok: true }); });
app.get('/api/me', need(), (req, res) => res.json(req.user));
app.put('/api/me', need(), (req, res) => {
  const { name, surname, phone, address } = req.body;
  db.prepare('UPDATE users SET name=?,surname=?,phone=?,address=? WHERE id=?').run(name || req.user.name, surname || '', phone || '', address || '', req.user.id);
  res.json(db.prepare('SELECT id,email,name,surname,phone,address,role FROM users WHERE id=?').get(req.user.id));
});

// --- Заказы ---
app.post('/api/orders', need(), (req, res) => {
  const { items, name, phone, address, delivery, payment, comment } = req.body;
  if (!Array.isArray(items) || !items.length) return fail(res, 'Корзина пуста');
  if (!name || !phone) return fail(res, 'Укажите имя и телефон');
  if (delivery === 'Курьером' && !address) return fail(res, 'Укажите адрес доставки');
  const make = () => { db.exec('BEGIN'); try { const r = (() => {
    let total = 0; const rows = [];
    for (const it of items) {
      const p = db.prepare('SELECT * FROM products WHERE id=?').get(it.id);
      const qty = parseInt(it.qty, 10);
      if (!p || !(qty > 0)) throw new Error('Некорректная позиция заказа');
      if (p.stock < qty) throw new Error(`Недостаточно товара «${p.name}» на складе (осталось ${p.stock})`);
      total += p.price * qty; rows.push({ p, qty });
    }
    const fee = delivery === 'Курьером' ? 9 : 0; total += fee;
    const pay = db.prepare('INSERT INTO payments(paid_at,amount,method,status) VALUES(?,?,?,?)')
      .run(now(), total, payment || 'Картой онлайн', payment === 'Наличными курьеру' ? 'Ожидает оплаты' : 'Оплачен').lastInsertRowid;
    const del = db.prepare('INSERT INTO deliveries(address,delivery_date,status) VALUES(?,?,?)').run(delivery === 'Самовывоз' ? 'Самовывоз' : address, '', 'Готовится').lastInsertRowid;
    const number = 'ОГ-' + String(Date.now()).slice(-7);
    const oid = db.prepare('INSERT INTO orders(number,user_id,delivery_id,payment_id,created_at,comment,total,address,phone,name) VALUES(?,?,?,?,?,?,?,?,?,?)')
      .run(number, req.user.id, del, pay, now(), comment || '', total, address || 'Самовывоз', phone, name).lastInsertRowid;
    for (const { p, qty } of rows) {
      db.prepare('INSERT INTO order_items(order_id,product_id,qty,price) VALUES(?,?,?,?)').run(oid, p.id, qty, p.price);
      db.prepare('UPDATE products SET stock=stock-?, sales=sales+? WHERE id=?').run(qty, qty, p.id);
    }
    return { number, total };
  })(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; } };
  try { res.json(make()); } catch (e) { fail(res, e.message); }
});
const itemsOf = (oid) => db.prepare('SELECT oi.qty, oi.price, p.name FROM order_items oi JOIN products p ON p.id=oi.product_id WHERE order_id=?').all(oid);
app.get('/api/orders', need(), (req, res) => {
  const list = db.prepare('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC').all(req.user.id);
  res.json(list.map(o => ({ ...o, items: itemsOf(o.id) })));
});

// --- Отзывы, обращения, статьи ---
app.post('/api/reviews', need(), (req, res) => {
  const { product_id, text, rating } = req.body;
  if (!text || !(rating >= 1 && rating <= 5)) return fail(res, 'Введите текст и оценку 1–5');
  db.prepare('INSERT INTO reviews(user_id,product_id,text,rating,created_at) VALUES(?,?,?,?,?)').run(req.user.id, product_id, text, rating, now().slice(0, 10));
  res.json({ ok: true });
});
app.post('/api/requests', (req, res) => {
  const { kind, name, contact, message } = req.body;
  if (!name || !contact) return fail(res, 'Укажите имя и контакт для связи');
  db.prepare('INSERT INTO requests(kind,name,contact,message,created_at) VALUES(?,?,?,?,?)').run(kind || 'Обратная связь', name, contact, message || '', now());
  res.json({ ok: true, message: 'Ваша заявка принята' });
});
app.get('/api/articles', (req, res) => res.json(db.prepare('SELECT * FROM articles ORDER BY id DESC').all()));
app.post('/api/visit', (req, res) => { db.prepare('INSERT INTO visits(page,created_at) VALUES(?,?)').run(String(req.body.page || '/').slice(0, 60), now()); res.json({ ok: true }); });

// --- Администратор ---
const admin = [need('admin')];
const productBody = (b) => [b.category_id, b.name, b.type || '', b.volume || '', +b.price, parseInt(b.stock, 10) || 0, b.image || '', b.description || '', b.fire_class || ''];
app.post('/api/admin/products', admin, (req, res) => {
  if (!req.body.name || !(+req.body.price >= 0)) return fail(res, 'Название и цена обязательны');
  const r = db.prepare('INSERT INTO products(category_id,name,type,volume,price,stock,image,description,fire_class) VALUES(?,?,?,?,?,?,?,?,?)').run(...productBody(req.body));
  res.json({ id: r.lastInsertRowid });
});
app.put('/api/admin/products/:id', admin, (req, res) => {
  db.prepare('UPDATE products SET category_id=?,name=?,type=?,volume=?,price=?,stock=?,image=?,description=?,fire_class=? WHERE id=?').run(...productBody(req.body), req.params.id);
  res.json({ ok: true });
});
app.delete('/api/admin/products/:id', admin, (req, res) => {
  try { db.prepare('DELETE FROM products WHERE id=?').run(req.params.id); res.json({ ok: true }); }
  catch { fail(res, 'Товар есть в заказах — установите остаток 0 вместо удаления'); }
});
app.get('/api/admin/orders', admin, (req, res) => {
  const list = db.prepare('SELECT o.*, u.email FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC').all();
  res.json(list.map(o => ({ ...o, items: itemsOf(o.id) })));
});
app.put('/api/admin/orders/:id/status', admin, (req, res) => {
  const st = req.body.status;
  if (!['В обработке', 'Отправлен', 'Доставлен', 'Отменён'].includes(st)) return fail(res, 'Неверный статус');
  const o = db.prepare('SELECT * FROM orders WHERE id=?').get(req.params.id);
  db.prepare('UPDATE orders SET status=? WHERE id=?').run(st, o.id);
  db.prepare('UPDATE deliveries SET status=? WHERE id=?').run(st === 'Доставлен' ? 'Доставлена' : st === 'Отправлен' ? 'В пути' : 'Готовится', o.delivery_id);
  res.json({ ok: true });
});
app.get('/api/admin/requests', admin, (req, res) => res.json(db.prepare('SELECT * FROM requests ORDER BY id DESC').all()));
app.put('/api/admin/requests/:id', admin, (req, res) => { db.prepare('UPDATE requests SET status=? WHERE id=?').run(req.body.status || 'Обработана', req.params.id); res.json({ ok: true }); });
app.post('/api/admin/articles', admin, (req, res) => {
  if (!req.body.title || !req.body.body) return fail(res, 'Заполните заголовок и текст');
  db.prepare('INSERT INTO articles(title,body,created_at) VALUES(?,?,?)').run(req.body.title, req.body.body, now()); res.json({ ok: true });
});
app.put('/api/admin/reviews/:id', admin, (req, res) => { db.prepare('UPDATE reviews SET reply=? WHERE id=?').run(req.body.reply || '', req.params.id); res.json({ ok: true }); });
app.get('/api/admin/stats', admin, (req, res) => res.json({
  orders: db.prepare('SELECT COUNT(*) c FROM orders').get().c,
  revenue: db.prepare("SELECT COALESCE(SUM(total),0) s FROM orders WHERE status!='Отменён'").get().s,
  users: db.prepare("SELECT COUNT(*) c FROM users WHERE role='user'").get().c,
  visits: db.prepare('SELECT COUNT(*) c FROM visits').get().c,
  top: db.prepare('SELECT name, sales FROM products ORDER BY sales DESC LIMIT 5').all(),
  pages: db.prepare('SELECT page, COUNT(*) c FROM visits GROUP BY page ORDER BY c DESC LIMIT 5').all(),
}));
app.get('/api/admin/export.csv', (req, res) => { // выгрузка базы товаров (нефункциональное требование)
  const uid = sessions.get(req.query.token); const u = uid && db.prepare('SELECT role FROM users WHERE id=?').get(uid);
  if (!u || u.role !== 'admin') return res.status(403).send('Нет доступа');
  const rows = db.prepare('SELECT id,name,type,volume,price,stock,fire_class FROM products').all();
  const esc = (v) => `"${String(v).replace(/"/g, '""')}"`;
  res.type('text/csv').send('\uFEFF' + 'id;название;тип;масса;цена;остаток;класс пожара\n' + rows.map(r => Object.values(r).map(esc).join(';')).join('\n'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Магазин «Огнетушитель»: http://localhost:${PORT}`));
