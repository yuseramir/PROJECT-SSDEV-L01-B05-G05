require('dotenv').config();
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const express = require('express');
const helmet = require('helmet');
const { rateLimit, ipKeyGenerator } = require('express-rate-limit');
const session = require('express-session');
const PgStore = require('connect-pg-simple')(session);
const argon2 = require('argon2');
const { z } = require('zod');
const { PrismaClient } = require('@prisma/client');
const { PrismaPg } = require('@prisma/adapter-pg');

const { DATABASE_URL, SESSION_SECRET, PORT = 3001 } = process.env;
if (!DATABASE_URL || !SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error('Set DATABASE_URL and a SESSION_SECRET of 32+ characters in .env');
  process.exit(1);
}

const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString: DATABASE_URL }) });
const app = express();
const IDLE_MS = 15 * 60 * 1000;         // logout after 15 min of inactivity
const MAX_MS = 8 * 60 * 60 * 1000;      // and after 8 hours in any case
const secure = process.env.COOKIE_SECURE !== 'false';
const cookie = { httpOnly: true, secure, sameSite: 'strict', path: '/' };

app.use(helmet());
app.use(express.json({ limit: '10kb' }));
app.use(session({
  name: 'sid',
  secret: SESSION_SECRET,
  store: new PgStore({ conString: DATABASE_URL, tableName: 'session' }),
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: { ...cookie, maxAge: IDLE_MS },
}));

const email = z.string().trim().toLowerCase().email().max(254);
const registerSchema = z.object({
  email,
  password: z.string().min(12).max(128)
    .regex(/[a-z]/, 'needs a lowercase letter')
    .regex(/[A-Z]/, 'needs an uppercase letter')
    .regex(/[0-9]/, 'needs a number')
    .regex(/[^A-Za-z0-9]/, 'needs a symbol'),
}).strict();                             // rejects extra fields such as "role"
const forgotSchema = z.object({ email }).strict();
const resetSchema = z.object({
  token: z.string().regex(/^[a-f0-9]{64}$/),
  password: registerSchema.shape.password,
}).strict();
const loginSchema = z.object({ email, password: z.string().min(1).max(128) }).strict();

// Express 4 does not catch errors from async handlers by itself
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);

// Used to spend similar time when the email does not exist
const dummyHash = argon2.hash('not-a-real-password');

app.post('/auth/register', wrap(async (req, res) => {
  const input = registerSchema.safeParse(req.body);
  if (!input.success) {
    return res.status(400).json({
      error: 'Invalid input',
      details: input.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`),
    });
  }
  const { email, password } = input.data;
  try {
    await prisma.user.create({
      data: { email, passwordHash: await argon2.hash(password) },
    });
  } catch (err) {
    if (err.code !== 'P2002') throw err; // P2002 = email already exists
  }
  // Same reply either way, so attackers cannot discover registered emails
  res.status(202).json({ message: 'Registration received. Try logging in.' });
}));

// Brute-force protection: only failed requests count, for 15 minutes
const limiter = (limit, keyGenerator) => rateLimit({
  windowMs: 15 * 60 * 1000,
  limit,
  keyGenerator,
  skipSuccessfulRequests: true,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: (req, res) => {
    console.warn(new Date().toISOString(), 'LOGIN_BLOCKED', req.ip);
    res.status(429).json({ error: 'Too many attempts. Try again later.' });
  },
});
// 50 failures per IP (many accounts), 5 per IP and email (one account)
const ipLimit = limiter(50, (req) => ipKeyGenerator(req.ip));
const accountLimit = limiter(5, (req) =>
  `${ipKeyGenerator(req.ip)}|${String(req.body?.email).trim().toLowerCase()}`);

app.post('/auth/login', ipLimit, accountLimit, wrap(async (req, res, next) => {
  const input = loginSchema.safeParse(req.body);
  if (!input.success) return res.status(400).json({ error: 'Invalid input' });

  const user = await prisma.user.findUnique({ where: { email: input.data.email } });
  const ok = await argon2.verify(user ? user.passwordHash : await dummyHash, input.data.password);
  if (!user || !ok) {
    console.warn(new Date().toISOString(), 'LOGIN_FAILED', req.ip);
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  // New session ID on login prevents session fixation
  req.session.regenerate((err) => {
    if (err) return next(err);
    req.session.userId = user.id;
    req.session.createdAt = Date.now();
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
    res.json({ message: 'Logged in', csrfToken: req.session.csrfToken });
  });
}));

const requireAuth = wrap(async (req, res, next) => {
  const { userId, createdAt } = req.session;
  if (!userId || Date.now() - createdAt > MAX_MS) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  // Read the role fresh, so role changes apply immediately
  req.user = await prisma.user.findUnique({
    where: { id: userId },
    select: { id: true, email: true, role: true },
  });
  if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
  next();
});

// CSRF protection: state-changing requests must send the session's token in a header
const requireCsrf = (req, res, next) => {
  const sent = Buffer.from(req.get('X-CSRF-Token') || '');
  const expected = Buffer.from(req.session.csrfToken || '');
  if (!expected.length || sent.length !== expected.length || !crypto.timingSafeEqual(sent, expected)) {
    console.warn(new Date().toISOString(), 'CSRF_BLOCKED', req.ip);
    return res.status(403).json({ error: 'Invalid CSRF token' });
  }
  next();
};

app.get('/auth/me', requireAuth, (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ ...req.user, csrfToken: req.session.csrfToken });
});

const requireRole = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) {
    console.warn(new Date().toISOString(), 'ACCESS_DENIED', req.user.id, req.path);
    return res.status(403).json({ error: 'Forbidden' });
  }
  next();
};

// Only an admin can create doctor accounts
app.post('/auth/doctors', requireAuth, requireRole('ADMIN'), requireCsrf, wrap(async (req, res) => {
  const input = registerSchema.safeParse(req.body);
  if (!input.success) return res.status(400).json({ error: 'Invalid input' });
  try {
    const doctor = await prisma.user.create({
      data: { email: input.data.email, passwordHash: await argon2.hash(input.data.password), role: 'DOCTOR' },
      select: { id: true, email: true, role: true },
    });
    console.warn(new Date().toISOString(), 'DOCTOR_CREATED', doctor.id, 'by', req.user.id);
    res.status(201).json(doctor);
  } catch (err) {
    if (err.code !== 'P2002') throw err;
    res.status(409).json({ error: 'Email already exists' });
  }
}));

// Only a hash of the reset token is stored, so a database leak does not expose usable tokens
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const resetRequestLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 });
const resetAttemptLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, skipSuccessfulRequests: true });

app.post('/auth/forgot-password', resetRequestLimit, wrap(async (req, res) => {
  const input = forgotSchema.safeParse(req.body);
  if (!input.success) return res.status(400).json({ error: 'Invalid input' });
  const token = crypto.randomBytes(32).toString('hex');
  const { count } = await prisma.user.updateMany({
    where: { email: input.data.email },
    data: { resetTokenHash: sha256(token), resetExpiresAt: new Date(Date.now() + 15 * 60 * 1000) },
  });
  // No email server in this project: show the token in the server window during development only
  if (count && process.env.NODE_ENV !== 'production') console.log('DEV ONLY reset token:', token);
  // Same reply whether or not the account exists
  res.status(202).json({ message: 'If the account exists, a reset token has been issued.' });
}));

app.post('/auth/reset-password', resetAttemptLimit, wrap(async (req, res) => {
  const input = resetSchema.safeParse(req.body);
  if (!input.success) return res.status(400).json({ error: 'Invalid token or weak password' });
  const where = { resetTokenHash: sha256(input.data.token), resetExpiresAt: { gt: new Date() } };
  const user = await prisma.user.findFirst({ where, select: { id: true } });
  if (!user) return res.status(400).json({ error: 'Invalid or expired token' });
  // Matching on the token again makes it single-use, even with simultaneous requests
  const { count } = await prisma.user.updateMany({
    where: { id: user.id, ...where },
    data: { passwordHash: await argon2.hash(input.data.password), resetTokenHash: null, resetExpiresAt: null },
  });
  if (!count) return res.status(400).json({ error: 'Invalid or expired token' });
  // Log out every existing session of this user
  await prisma.$executeRaw`DELETE FROM session WHERE sess->>'userId' = ${user.id}`;
  console.warn(new Date().toISOString(), 'PASSWORD_RESET', user.id);
  res.json({ message: 'Password changed. Please log in.' });
}));

app.post('/auth/logout', requireAuth, requireCsrf, (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie('sid', cookie);
    res.json({ message: 'Logged out' });
  });
});

app.use((req, res) => res.status(404).json({ error: 'Not found' }));

// Never send stack traces to the client
app.use((err, req, res, next) => {
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  if (status === 500) console.error(err.name, err.code || '');
  res.status(status).json({ error: status === 500 ? 'Server error' : 'Bad request' });
});

// HTTPS when a certificate is configured; plain HTTP only for local development
const { TLS_KEY_FILE, TLS_CERT_FILE } = process.env;
const useTls = Boolean(TLS_KEY_FILE && TLS_CERT_FILE);
const server = useTls
  ? https.createServer({ key: fs.readFileSync(TLS_KEY_FILE), cert: fs.readFileSync(TLS_CERT_FILE), minVersion: 'TLSv1.2' }, app)
  : app;
server.listen(PORT, () => console.log(`Auth service on ${useTls ? 'https' : 'http'} port ${PORT}`));
