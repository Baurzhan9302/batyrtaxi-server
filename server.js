const express = require("express");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");

const app = express();
app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

function adminAuth(req, res, next) {
  const expected = process.env.ADMIN_API_KEY;
  const supplied = req.get("x-admin-key") || "";

  if (!expected) {
    return res.status(503).json({ error: "Admin key not configured" });
  }

  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  next();
}


const SESSION_COOKIE = "batyrtaxi_admin";
const SESSION_HOURS = 12;
const loginAttempts = new Map();

function getCookie(req, name) {
  const header = req.headers.cookie || "";
  for (const part of header.split(";")) {
    const item = part.trim();
    const index = item.indexOf("=");
    if (index > 0 && item.slice(0, index) === name) {
      return decodeURIComponent(item.slice(index + 1));
    }
  }
  return "";
}

function hashSession(token) {
  return crypto.createHmac("sha256", process.env.SESSION_SECRET)
    .update(token).digest("hex");
}

function sameOrigin(req) {
  const origin = req.get("origin");
  if (!origin) return true;
  try {
    return new URL(origin).host === req.get("host");
  } catch {
    return false;
  }
}

function adminSessionAuth(req, res, next) {
  const token = getCookie(req, SESSION_COOKIE);
  if (!token || !process.env.SESSION_SECRET) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  const tokenHash = hashSession(token);
  pool.query(
    `SELECT id FROM admin_sessions
     WHERE token_hash = $1 AND expires_at > NOW()`,
    [tokenHash]
  ).then(result => {
    if (!result.rowCount) {
      return res.status(401).json({ error: "Session expired" });
    }
    req.adminSessionTokenHash = tokenHash;
    next();
  }).catch(error => {
    console.error("Session error:", error.message);
    res.status(500).json({ error: "Session check failed" });
  });
}

app.post("/admin/login", async (req, res) => {
  if (!sameOrigin(req)) {
    return res.status(403).json({ error: "Invalid origin" });
  }

  const passwordHash = process.env.ADMIN_PASSWORD_HASH;
  const secret = process.env.SESSION_SECRET;

  if (!passwordHash || !secret || secret.length < 32) {
    return res.status(503).json({ error: "Admin login not configured" });
  }

  const ip = req.ip || "unknown";
  const now = Date.now();
  let attempts = loginAttempts.get(ip);

  if (attempts && now < attempts.until && attempts.count >= 5) {
    return res.status(429).json({ error: "Too many attempts" });
  }

  const password = req.body && req.body.password;
  if (typeof password !== "string" || password.length > 200) {
    return res.status(400).json({ error: "Invalid password" });
  }

  try {
    const valid = await bcrypt.compare(password, passwordHash);

    if (!valid) {
      if (!attempts || now >= attempts.until) {
        attempts = { count: 0, until: now + 15 * 60 * 1000 };
      }
      attempts.count++;
      loginAttempts.set(ip, attempts);
      return res.status(401).json({ error: "Wrong password" });
    }

    loginAttempts.delete(ip);

    const token = crypto.randomBytes(32).toString("base64url");
    await pool.query(
      `INSERT INTO admin_sessions (token_hash, expires_at)
       VALUES ($1, NOW() + INTERVAL '12 hours')`,
      [hashSession(token)]
    );

    res.setHeader("Set-Cookie",
      `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_HOURS * 3600}`
    );
    res.json({ status: "ok", expiresInHours: SESSION_HOURS });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/admin/me", adminSessionAuth, (req, res) => {
  res.json({ authenticated: true });
});

app.post("/admin/logout", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) {
    return res.status(403).json({ error: "Invalid origin" });
  }

  try {
    await pool.query(
      "DELETE FROM admin_sessions WHERE token_hash = $1",
      [req.adminSessionTokenHash]
    );
    res.setHeader("Set-Cookie",
      `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
    );
    res.json({ status: "logged out" });
  } catch (error) {
    console.error("Logout error:", error.message);
    res.status(500).json({ error: "Logout failed" });
  }
});


// Admin web panel: cookie-session protected API
app.get("/panel/drivers", adminSessionAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT d.id, d.driver_id, d.active, d.blocked, d.created_at,
        s.plan, s.starts_at, s.expires_at,
        (s.expires_at > NOW()) AS subscription_valid,
        (dv.id IS NOT NULL) AS device_bound
      FROM drivers d
      LEFT JOIN LATERAL (
        SELECT plan, starts_at, expires_at
        FROM subscriptions
        WHERE driver_id = d.id
        ORDER BY expires_at DESC
        LIMIT 1
      ) s ON TRUE
      LEFT JOIN devices dv ON dv.driver_id = d.id
      ORDER BY d.created_at DESC
    `);
    res.json({ drivers: result.rows });
  } catch (error) {
    console.error("Panel drivers error:", error.message);
    res.status(500).json({ error: "Could not load drivers" });
  }
});

app.post("/panel/drivers", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) {
    return res.status(403).json({ error: "Invalid origin" });
  }

  const { driverId, plan } = req.body || {};
  if (typeof driverId !== "string" ||
      !/^[A-Za-z0-9_-]{3,50}$/.test(driverId)) {
    return res.status(400).json({ error: "Invalid driver ID" });
  }

  const plans = {
    regular: { days: 15, price: 2000 },
    premium: { days: 30, price: 4000 }
  };
  if (!Object.prototype.hasOwnProperty.call(plans, plan)) {
    return res.status(400).json({ error: "Invalid plan" });
  }

  const password = crypto.randomBytes(9).toString("base64url");
  const passwordHash = await bcrypt.hash(password, 12);
  const client = await pool.connect();

  try {
    await client.query("BEGIN");
    const d = await client.query(
      `INSERT INTO drivers (driver_id, password_hash)
       VALUES ($1, $2) RETURNING id, driver_id, created_at`,
      [driverId, passwordHash]
    );
    const sub = await client.query(
      `INSERT INTO subscriptions (driver_id, plan, expires_at)
       VALUES ($1, $2, NOW() + ($3 * INTERVAL '1 day'))
       RETURNING starts_at, expires_at`,
      [d.rows[0].id, plan, plans[plan].days]
    );
    await client.query("COMMIT");
    res.status(201).json({
      status: "created",
      driverId: d.rows[0].driver_id,
      temporaryPassword: password,
      plan,
      days: plans[plan].days,
      priceKZT: plans[plan].price,
      startsAt: sub.rows[0].starts_at,
      expiresAt: sub.rows[0].expires_at
    });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      return res.status(409).json({ error: "Driver ID already exists" });
    }
    console.error("Panel create error:", error.message);
    res.status(500).json({ error: "Could not create driver" });
  } finally {
    client.release();
  }
});


// Admin: block or unblock a driver
app.post("/panel/drivers/:id/block", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) {
    return res.status(403).json({ error: "Invalid origin" });
  }

  const id = Number(req.params.id);
  const { blocked } = req.body || {};

  if (!Number.isSafeInteger(id) || id <= 0 ||
      typeof blocked !== "boolean") {
    return res.status(400).json({ error: "Invalid driver ID or blocked value" });
  }

  try {
    const result = await pool.query(
      `UPDATE drivers SET blocked = $1
       WHERE id = $2
       RETURNING id, driver_id, blocked`,
      [blocked, id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "Driver not found" });
    }

    res.json({ status: "updated", driver: result.rows[0] });
  } catch (error) {
    console.error("Driver block error:", error.message);
    res.status(500).json({ error: "Could not update driver status" });
  }
});

app.get("/", (req, res) => {
  res.json({
    service: "BatyrTaxi API",
    status: "online"
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.get("/db-check", async (req, res) => {
  try {
    const result = await pool.query("SELECT NOW() AS server_time");
    res.json({
      status: "database connected",
      time: result.rows[0].server_time
    });
  } catch (error) {
    console.error("Database error:", error.message);
    res.status(500).json({ status: "database error" });
  }
});

app.get("/db-tables", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        to_regclass('public.drivers') IS NOT NULL AS drivers,
        to_regclass('public.devices') IS NOT NULL AS devices,
        to_regclass('public.subscriptions') IS NOT NULL AS subscriptions
    `);
    res.json({ status: "ok", tables: result.rows[0] });
  } catch (error) {
    console.error("Table check error:", error.message);
    res.status(500).json({ status: "database error" });
  }
});

// Әкімші: жаңа жүргізуші аккаунтын ашу
app.post("/admin/drivers", adminAuth, async (req, res) => {
  const { driverId, plan } = req.body || {};

  if (
    typeof driverId !== "string" ||
    !/^[A-Za-z0-9_-]{3,50}$/.test(driverId)
  ) {
    return res.status(400).json({
      error: "driverId must be 3-50 characters: letters, numbers, _ or -"
    });
  }

  const plans = {
    regular: { days: 15, price: 2000 },
    premium: { days: 30, price: 4000 }
  };

  if (!Object.prototype.hasOwnProperty.call(plans, plan)) {
    return res.status(400).json({
      error: "plan must be regular or premium"
    });
  }

  const password = crypto.randomBytes(9).toString("base64url");
  const passwordHash = await bcrypt.hash(password, 12);
  const selectedPlan = plans[plan];

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const driverResult = await client.query(
      `INSERT INTO drivers (driver_id, password_hash)
       VALUES ($1, $2)
       RETURNING id, driver_id, created_at`,
      [driverId, passwordHash]
    );

    const driver = driverResult.rows[0];

    const subscriptionResult = await client.query(
      `INSERT INTO subscriptions (driver_id, plan, expires_at)
       VALUES ($1, $2, NOW() + ($3 * INTERVAL '1 day'))
       RETURNING starts_at, expires_at`,
      [driver.id, plan, selectedPlan.days]
    );

    await client.query("COMMIT");

    res.status(201).json({
      status: "created",
      driverId: driver.driver_id,
      temporaryPassword: password,
      plan,
      days: selectedPlan.days,
      priceKZT: selectedPlan.price,
      startsAt: subscriptionResult.rows[0].starts_at,
      expiresAt: subscriptionResult.rows[0].expires_at
    });
  } catch (error) {
    await client.query("ROLLBACK");

    if (error.code === "23505") {
      return res.status(409).json({ error: "Driver ID already exists" });
    }

    console.error("Create driver error:", error.message);
    res.status(500).json({ error: "Could not create driver" });
  } finally {
    client.release();
  }
});

async function start() {
  try {
    const schema = fs.readFileSync(
      path.join(__dirname, "schema.sql"),
      "utf8"
    );

    await pool.query(schema);
    console.log("BatyrTaxi database tables are ready.");

    const PORT = process.env.PORT || 3000;
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`BatyrTaxi API running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Startup/database error:", error.message);
    process.exit(1);
  }
}

start();
