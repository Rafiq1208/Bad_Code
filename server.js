// server.js
require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const { v4: uuidv4 } = require('uuid'); // small uid for demo

const app = express();
const PORT = process.env.PORT || 4000;  
const JWT_SECRET = process.env.JWT_SECRET || '9c13f5e4b9234f4f9c15a2392d6a2a9f3f2b7a4e6a842eab5bca23e6cd8ffb7f';
const SESSION_SECRET = process.env.SESSION_SECRET || 'a3f7d89f49b239e8b29a4d39c8d12b9a9b2a5f8d49d8a4b23a9fbc1e2a4c8f9e';
const pool = require('./db_config');


// ----- CORS -----
app.use(cors({
  origin: [process.env.CLIENT_ORIGIN || 'http://192.168.1.5:3000' , 'http://192.168.1.5:5173'],
  credentials: true, // allow session cookie to be sent
}));

app.use(express.json());
app.use(cookieParser());

// ----- Session (server side session cookie) -----
// NOTE: In production, use a persistent store like Redis, not the default MemoryStore.
app.use(session({
  genid: () => uuidv4(),
  secret: SESSION_SECRET,
  resave: false,      
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production', // set true on HTTPS
    maxAge: 1000 * 60 * 60 * 24, // 1 day
  }
}));

// ----- Demo user storage (replace with real DB) -----
const users = []; // Each user: { id, email, passwordHash, name }

async function findUserByEmail(email) {
  const [rows] = await pool.execute('SELECT * FROM users WHERE email = ?', [email]);
  return rows[0];
}

async function findUserById(id) {
  const [rows] = await pool.execute('SELECT * FROM users WHERE id = ?', [id]);
  return rows[0];
}















// ----- Middleware: allow JWT OR session cookie -----
async function authEitherJWTorSession(req, res, next) {
  const authHeader = req.headers['authorization'];

  if (authHeader?.startsWith('Bearer ')) {
    const token = authHeader.slice(7);
    try {
      const payload = jwt.verify(token, JWT_SECRET);  
      const user = await findUserById(payload.id);
      if (!user) return res.status(401).json({ message: 'Invalid token user' });
      req.user = { id: user.id, email: user.email, name: user.name };
      return next();
    } catch (err) {
      // try session next
    }
  }

  if (req.session?.userId) {
    const user = await findUserById(req.session.userId);
    if (!user) return res.status(401).json({ message: 'Invalid session user' });
    req.user = { id: user.id, email: user.email, name: user.name };
    return next();
  }

  res.status(401).json({ message: 'Not authenticated' });
}







// ----- Routes -----

// Register
app.post('/api/register', async (req, res) => {
  const { email, password, name } = req.body;
  if (!email || !password)
    return res.status(400).json({ message: 'Email and password required' });

  const existingUser = await findUserByEmail(email);
  if (existingUser)
    return res.status(400).json({ message: 'User exists' });

  const passwordHash = await bcrypt.hash(password, 10);
  const id = uuidv4();
  
  await pool.execute(
    'INSERT INTO users (id, name, email, password) VALUES (?, ?, ?, ?)',
    [id, name || '', email, passwordHash]
  );

  res.status(201).json({ message: 'User registered', user: { id, email, name } });
});













// Login: returns JWT and creates server-side session cookie
app.post('/api/login', async (req, res) => {
  const { email, password, remember } = req.body;
  if (!email || !password)
    return res.status(400).json({ message: 'Email and password required' });

  const user = await findUserByEmail(email);
  if (!user)
    return res.status(401).json({ message: 'Invalid credentials' });

  const ok = await bcrypt.compare(password, user.password);
  if (!ok)
    return res.status(401).json({ message: 'Invalid credentials' });

  const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '1h' });

  req.session.userId = user.id;
  if (remember)
    req.session.cookie.maxAge = 1000 * 60 * 60 * 24 * 30; // 30 days

  res.json({ message: 'Logged in', token, user: { id: user.id, email: user.email, name: user.name } });
});











// Logout: destroy session (cookie will be removed)
app.post('/api/logout', (req, res) => {
  req.session.destroy(err => {
    res.clearCookie('connect.sid', { path: '/' });
    if (err) return res.status(500).json({ message: 'Logout failed' });
    return res.json({ message: 'Logged out' });
  });
});

// Protected: returns profile. Works with JWT or session cookie
app.get('/api/profile', authEitherJWTorSession, (req, res) => {
  // req.user populated by middleware
  return res.json({ user: req.user });
});

// Simple public route
app.get('/api/ping', (req, res) => {
  res.json({ ok: true, time: new Date().toISOString() });
});

// Start server
app.listen(PORT, () => {
  console.log(`Server running on http://192.168.1.5:${PORT}`);
});
