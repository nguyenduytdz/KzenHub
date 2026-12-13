"use strict";

const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const path = require("path");

const required = ["DATABASE_URL", "SESSION_SECRET", "ADMIN_USERNAME", "ADMIN_PASSWORD"];
for (const name of required) {
  if (!process.env[name]) {
    console.error(`Missing environment variable: ${name}`);
    process.exit(1);
  }
}

const app = express();
const isProduction = process.env.NODE_ENV === "production";
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false }
});

app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: isProduction ? [] : null
    }
  }
}));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));

app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  name: "kzenhub.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "strict",
    maxAge: 1000 * 60 * 60 * 8
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Quá nhiều lần đăng nhập. Hãy thử lại sau 15 phút." }
});

const activationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Bạn thao tác quá nhanh. Hãy thử lại sau." }
});

function hashKey(value) {
  return crypto.createHash("sha256").update(String(value).trim()).digest("hex");
}

function makeKey() {
  return "KZEN-" + crypto.randomBytes(18).toString("hex").toUpperCase();
}

function requireAdmin(req, res, next) {
  if (!req.session || !req.session.adminId) {
    return res.status(401).json({ error: "Vui lòng đăng nhập Admin." });
  }
  next();
}

async function bootstrap() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id BIGSERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS license_keys (
      id BIGSERIAL PRIMARY KEY,
      key_hash TEXT UNIQUE NOT NULL,
      key_preview TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
      expires_at TIMESTAMPTZ,
      max_devices INTEGER NOT NULL DEFAULT 1 CHECK (max_devices BETWEEN 1 AND 100),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS activations (
      id BIGSERIAL PRIMARY KEY,
      key_id BIGINT NOT NULL REFERENCES license_keys(id) ON DELETE CASCADE,
      device_id TEXT NOT NULL,
      device_name TEXT NOT NULL DEFAULT 'Unknown device',
      user_agent TEXT NOT NULL DEFAULT '',
      activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (key_id, device_id)
    );
    CREATE INDEX IF NOT EXISTS idx_license_keys_created ON license_keys(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_activations_key ON activations(key_id);
  `);

  const username = process.env.ADMIN_USERNAME;
  const passwordHash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
  await pool.query(
    `INSERT INTO admins (username, password_hash)
     VALUES ($1, $2)
     ON CONFLICT (username) DO NOTHING`,
    [username, passwordHash]
  );
}

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, service: "KzenHub API" });
  } catch {
    res.status(503).json({ ok: false });
  }
});

/* Admin authentication */
app.post("/api/admin/login", loginLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string" ||
      username.length > 100 || password.length > 200) {
    return res.status(400).json({ error: "Thông tin đăng nhập không hợp lệ." });
  }

  const result = await pool.query(
    "SELECT id, username, password_hash FROM admins WHERE username = $1",
    [username]
  );
  const admin = result.rows[0];

  if (!admin || !(await bcrypt.compare(password, admin.password_hash))) {
    return res.status(401).json({ error: "Sai tài khoản hoặc mật khẩu." });
  }

  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Không thể tạo phiên đăng nhập." });
    req.session.adminId = admin.id;
    req.session.adminName = admin.username;
    req.session.save(saveErr => {
      if (saveErr) return res.status(500).json({ error: "Không thể lưu phiên đăng nhập." });
      res.json({ ok: true, username: admin.username });
    });
  });
});

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("kzenhub.sid");
    res.json({ ok: true });
  });
});

app.get("/api/admin/me", requireAdmin, (req, res) => {
  res.json({ ok: true, username: req.session.adminName });
});

/* Public key activation */
app.post("/api/activate", activationLimiter, async (req, res) => {
  const { key, deviceId, deviceName } = req.body || {};

  if (typeof key !== "string" || key.length < 10 || key.length > 150 ||
      typeof deviceId !== "string" || deviceId.length < 10 || deviceId.length > 150) {
    return res.status(400).json({ error: "Key hoặc mã thiết bị không hợp lệ." });
  }

  const found = await pool.query(
    "SELECT * FROM license_keys WHERE key_hash = $1",
    [hashKey(key)]
  );
  const license = found.rows[0];

  if (!license) return res.status(404).json({ error: "Key không tồn tại." });
  if (license.status !== "active") return res.status(403).json({ error: "Key đã bị khóa." });
  if (license.expires_at && new Date(license.expires_at) <= new Date()) {
    return res.status(403).json({ error: "Key đã hết hạn." });
  }

  const existing = await pool.query(
    "SELECT id FROM activations WHERE key_id = $1 AND device_id = $2",
    [license.id, deviceId]
  );

  if (!existing.rowCount) {
    const count = await pool.query(
      "SELECT COUNT(*)::int AS total FROM activations WHERE key_id = $1",
      [license.id]
    );

    if (count.rows[0].total >= license.max_devices) {
      return res.status(403).json({ error: "Key đã đạt giới hạn thiết bị." });
    }

    await pool.query(
      `INSERT INTO activations (key_id, device_id, device_name, user_agent)
       VALUES ($1, $2, $3, $4)`,
      [
        license.id,
        deviceId,
        String(deviceName || "Unknown device").slice(0, 100),
        String(req.get("user-agent") || "").slice(0, 500)
      ]
    );
  } else {
    await pool.query(
      "UPDATE activations SET last_seen = NOW() WHERE key_id = $1 AND device_id = $2",
      [license.id, deviceId]
    );
  }

  res.json({
    ok: true,
    message: "Kích hoạt thành công.",
    expiresAt: license.expires_at
  });
});

/* Admin statistics */
app.get("/api/admin/stats", requireAdmin, async (req, res) => {
  const result = await pool.query(`
    SELECT
      COUNT(*)::int AS total,
      COUNT(*) FILTER (WHERE status = 'active'
        AND (expires_at IS NULL OR expires_at > NOW()))::int AS active,
      COUNT(*) FILTER (WHERE status = 'revoked')::int AS revoked,
      COUNT(*) FILTER (WHERE expires_at IS NOT NULL AND expires_at <= NOW())::int AS expired
    FROM license_keys
  `);
  const devices = await pool.query("SELECT COUNT(*)::int AS total FROM activations");
  res.json({ ...result.rows[0], devices: devices.rows[0].total });
});

/* Admin list keys */
app.get("/api/admin/keys", requireAdmin, async (req, res) => {
  const result = await pool.query(`
    SELECT k.id, k.key_preview, k.status, k.expires_at, k.max_devices,
           k.created_at, COUNT(a.id)::int AS device_count
    FROM license_keys k
    LEFT JOIN activations a ON a.key_id = k.id
    GROUP BY k.id
    ORDER BY k.created_at DESC
    LIMIT 500
  `);
  res.json(result.rows);
});

/* Create key: plaintext is returned once only */
app.post("/api/admin/keys", requireAdmin, async (req, res) => {
  const { days, maxDevices } = req.body || {};
  const validDays = Number(days);
  const validDevices = Number(maxDevices);

  if (![1, 7, 30, 90, 365, 0].includes(validDays) ||
      !Number.isInteger(validDevices) || validDevices < 1 || validDevices > 100) {
    return res.status(400).json({ error: "Thời hạn hoặc số thiết bị không hợp lệ." });
  }

  const key = makeKey();
  const expiresAt = validDays === 0
    ? null
    : new Date(Date.now() + validDays * 24 * 60 * 60 * 1000);

  const result = await pool.query(
    `INSERT INTO license_keys (key_hash, key_preview, expires_at, max_devices)
     VALUES ($1, $2, $3, $4)
     RETURNING id, key_preview, expires_at, max_devices, status, created_at`,
    [hashKey(key), key.slice(0, 10) + "••••••", expiresAt, validDevices]
  );

  res.status(201).json({ ...result.rows[0], key });
});

/* Activate/revoke key */
app.patch("/api/admin/keys/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const { status } = req.body || {};

  if (!Number.isInteger(id) || !["active", "revoked"].includes(status)) {
    return res.status(400).json({ error: "Dữ liệu không hợp lệ." });
  }

  const result = await pool.query(
    "UPDATE license_keys SET status = $1 WHERE id = $2 RETURNING id, status",
    [status, id]
  );

  if (!result.rowCount) return res.status(404).json({ error: "Không tìm thấy Key." });
  res.json(result.rows[0]);
});

/* Delete key */
app.delete("/api/admin/keys/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: "ID không hợp lệ." });

  const result = await pool.query(
    "DELETE FROM license_keys WHERE id = $1 RETURNING id",
    [id]
  );

  if (!result.rowCount) return res.status(404).json({ error: "Không tìm thấy Key." });
  res.json({ ok: true });
});

/* Devices for one key */
app.get("/api/admin/keys/:id/devices", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: "ID không hợp lệ." });

  const result = await pool.query(
    `SELECT device_name, device_id, user_agent, activated_at, last_seen
     FROM activations WHERE key_id = $1 ORDER BY activated_at DESC`,
    [id]
  );
  res.json(result.rows);
});

app.use(express.static(path.join(__dirname, "public")));

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Lỗi máy chủ. Vui lòng thử lại." });
});

const port = process.env.PORT || 3000;

bootstrap()
  .then(() => {
    app.listen(port, () => console.log(`KzenHub running on port ${port}`));
  })
  .catch(err => {
    console.error("Startup failed:", err);
    process.exit(1);
  });
