const Jimp = require("jimp");
const Tesseract = require("tesseract.js");
const { pdfToPng } = require("pdf-to-png-converter");
const pdfParse = require("pdf-parse");
const express = require("express");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");

const app = express();
app.get("/ping", (req, res) => res.status(200).send("OK"));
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
const driverLoginAttempts = new Map();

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


// Driver app authentication: Android ID is the driver's login ID and device fingerprint.
const DRIVER_SESSION_DAYS = 30;

function getBearerToken(req) {
  const value = req.get("authorization") || "";
  const match = /^Bearer ([A-Za-z0-9_-]{40,100})$/.exec(value);
  return match ? match[1] : "";
}

async function driverSessionAuth(req, res, next) {
  const token = getBearerToken(req);
  if (!token) return res.status(401).json({ error: "Unauthorized" });
  try {
    const result = await pool.query(
      `SELECT ds.driver_id, ds.device_fingerprint, d.driver_id AS login_id,
              d.active, d.blocked
       FROM driver_sessions ds
       JOIN drivers d ON d.id = ds.driver_id
       WHERE ds.token_hash = $1 AND ds.expires_at > NOW()`,
      [crypto.createHash("sha256").update(token).digest("hex")]
    );
    if (!result.rowCount) return res.status(401).json({ error: "Session expired" });
    const row = result.rows[0];
    if (!row.active || row.blocked) return res.status(403).json({ error: "Account unavailable" });
    const device = await pool.query(
      "SELECT device_fingerprint FROM devices WHERE driver_id = $1",
      [row.driver_id]
    );
    if (!device.rowCount || device.rows[0].device_fingerprint !== row.device_fingerprint) {
      return res.status(403).json({ error: "Device binding mismatch" });
    }
    req.driverSession = row;
    next();
  } catch (error) {
    console.error("Driver session error:", error.message);
    res.status(500).json({ error: "Session check failed" });
  }
}

function calcSubDays(row) {
  if (!row || !row.expires_at || row.plan === "vip") return { days_left: -1, total_days: -1 };
  const exp = new Date(row.expires_at).getTime();
  const left = Math.max(0, Math.ceil((exp - Date.now()) / 86400000));
  const st = row.starts_at ? new Date(row.starts_at).getTime() : (exp - left * 86400000);
  const tot = Math.max(left, Math.round((exp - st) / 86400000));
  return { days_left: left, total_days: tot };
}
let lastBroadcast = { id: 0, title: "", text: "", ts: 0 };
app.get("/api/broadcast", (req, res) => res.json(lastBroadcast));
app.post("/api/broadcast", (req, res) => {
  const b = req.body || {};
  lastBroadcast = { id: Date.now(), title: String(b.title || "📢 TaxiPro Хабарлама"), text: String(b.text || ""), ts: Date.now() };
  res.json({ ok: true, id: lastBroadcast.id });
});
app.get("/order", (req, res) => res.sendFile(require("path").join(__dirname, "public", "order.html")));
const webRate = new Map();
app.post("/api/web-order", (req, res) => {
  try {
    const fs = require("fs"), b = req.body || {};
    if (!b.tgId) return res.status(403).json({ ok: false, error: "Тек Telegram арқылы кіріңіз" });
    const digits = String(b.phone || "").replace(/\D/g, "");
    if (digits.length !== 11 || /^(\d)\1+$/.test(digits.slice(2))) return res.status(400).json({ ok: false, error: "Қате телефон нөмірі" });
    let bl = {}; try { bl = JSON.parse(fs.readFileSync("./blacklist.json", "utf8")); } catch (_) {}
    const norm = "+7" + digits.slice(1);
    if (bl[norm] || bl[String(b.tgId)]) return res.status(403).json({ ok: false, error: "Сіз қара тізімдесіз!" });
    const now = Date.now(), key = String(b.tgId) + "_" + norm;
    if (webRate.has(key) && now - webRate.get(key) < 600000) return res.status(429).json({ ok: false, error: "10 минут күтіңіз" });
    webRate.set(key, now);
    let q = []; try { q = JSON.parse(fs.readFileSync("./web_queue.json", "utf8")); } catch (_) {}
    q.push(b);
    fs.writeFileSync("./web_queue.json", JSON.stringify(q));
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ ok: false, error: e.message }); }
});
app.post("/driver/login", async (req, res) => {
  const body = req.body || {};
  const androidId = body.androidId;
  const password = body.password;
  if (typeof androidId !== "string" || !/^[A-Fa-f0-9]{6,32}$/.test(androidId) ||
      typeof password !== "string" || password.length < 1 || password.length > 200) {
    return res.status(400).json({ error: "Invalid Android ID or password" });
  }

  const ip = req.ip || "unknown";
  const now = Date.now();
  let attempts = driverLoginAttempts.get(ip);
  if (attempts && now < attempts.until && attempts.count >= 8) {
    return res.status(429).json({ error: "Too many attempts. Try again later." });
  }
  if (!attempts || now >= attempts.until) attempts = { count: 0, until: now + 15 * 60 * 1000 };

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const found = await client.query(
      "SELECT id, driver_id, password_hash, active, blocked, ban_mode FROM drivers WHERE LOWER(driver_id) = LOWER($1) FOR UPDATE",
      [androidId]
    );
    if (!found.rowCount) {
      await client.query("ROLLBACK");
      attempts.count++; driverLoginAttempts.set(ip, attempts);
      return res.status(401).json({ error: "Invalid Android ID or password" });
    }
    const driver = found.rows[0];
    const passwordOk = await bcrypt.compare(password, driver.password_hash);
    if (!passwordOk) {
      await client.query("ROLLBACK");
      attempts.count++; driverLoginAttempts.set(ip, attempts);
      return res.status(401).json({ error: "Invalid Android ID or password" });
    }
    if (!driver.active || driver.blocked) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "Account is inactive or blocked" });
    }

    const sub = await client.query(
      `SELECT plan, starts_at, expires_at,
         (expires_at IS NULL OR expires_at > NOW()) AS subscription_active
       FROM subscriptions
       WHERE LOWER(driver_id) = LOWER($1) AND starts_at <= NOW()
       ORDER BY starts_at DESC, id DESC LIMIT 1`,
      [driver.id]
    );
    const bound = await client.query(
      "SELECT device_fingerprint FROM devices WHERE driver_id = $1 FOR UPDATE",
      [driver.id]
    );
    if (bound.rowCount && bound.rows[0].device_fingerprint !== androidId) {
      await client.query("ROLLBACK");
      return res.status(403).json({ error: "This account is bound to another device" });
    }
    if (!bound.rowCount) {
      await client.query(
        "INSERT INTO devices (driver_id, device_fingerprint) VALUES ($1, $2)",
        [driver.id, androidId]
      );
    }

    const token = crypto.randomBytes(32).toString("base64url");
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    await client.query(
      `INSERT INTO driver_sessions (driver_id, device_fingerprint, token_hash, expires_at)
       VALUES ($1, $2, $3, NOW() + ($4 * INTERVAL '1 day'))`,
      [driver.id, androidId, tokenHash, DRIVER_SESSION_DAYS]
    );
    await client.query("COMMIT");
    driverLoginAttempts.delete(ip);
    res.json({
      status: "ok",
      active: sub.rowCount ? sub.rows[0].subscription_active : false,
      ...calcSubDays(sub.rowCount ? sub.rows[0] : null),
      token,
      driverId: driver.driver_id,
      plan: sub.rowCount ? sub.rows[0].plan : null,
      unlimited: sub.rowCount && sub.rows[0].plan === "vip",
      expiresAt: sub.rowCount ? sub.rows[0].expires_at : null,
      sessionExpiresInDays: DRIVER_SESSION_DAYS
    });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      return res.status(403).json({ error: "This device is already linked to another account" });
    }
    console.error("Driver login error:", error.message);
    res.status(500).json({ error: "Login failed" });
  } finally {
    client.release();
  }
});

app.get("/driver/status", driverSessionAuth, async (req, res) => {
  try {
    const sub = await pool.query(
      `SELECT plan, starts_at, expires_at,
         (expires_at IS NULL OR expires_at > NOW()) AS subscription_active
       FROM subscriptions
       WHERE LOWER(driver_id) = LOWER($1) AND starts_at <= NOW()
       ORDER BY starts_at DESC, id DESC LIMIT 1`,
      [req.driverSession.driver_id]
    );
    if (!sub.rowCount || !sub.rows[0].subscription_active) {
      return res.json({
        status: "subscription_expired",
        active: false,
        driverId: req.driverSession.login_id,
        plan: null,
        unlimited: false,
        expiresAt: null
      });
    }
    res.json({
      status: "ok",
      active: true,
      driverId: req.driverSession.login_id,
      plan: sub.rows[0].plan,
      ...calcSubDays(sub.rows[0]),
      unlimited: sub.rows[0].plan === "vip",
      expiresAt: sub.rows[0].expires_at
    });
  } catch (error) {
    console.error("Driver status error:", error.message);
    res.status(500).json({ error: "Could not check driver status" });
  }
});



// Admin: unbind driver device and revoke all driver sessions
app.post("/panel/drivers/:id/unbind", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) return res.status(403).json({error:"Invalid origin"});
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id <= 0)
    return res.status(400).json({error:"Invalid driver ID"});
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const d = await client.query("SELECT id FROM drivers WHERE id=$1 FOR UPDATE",[id]);
    if (!d.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({error:"Driver not found"});
    }
    await client.query("DELETE FROM driver_sessions WHERE driver_id=$1",[id]);
    await client.query("DELETE FROM devices WHERE driver_id=$1",[id]);
    await client.query("COMMIT");
    res.json({status:"unbound"});
  } catch(e) {
    await client.query("ROLLBACK");
    console.error("Unbind error:",e.message);
    res.status(500).json({error:"Could not unbind device"});
  } finally { client.release(); }
});

// Admin web panel: cookie-session protected API

app.get("/panel/stats", adminSessionAuth, async (req, res) => {
  try {
    const q = await pool.query("SELECT COALESCE(SUM(CASE WHEN starts_at >= CURRENT_DATE AND plan = 'regular' THEN 2000 WHEN starts_at >= CURRENT_DATE AND plan = 'premium' THEN 3000 ELSE 0 END), 0)::int AS today_kzt, COALESCE(SUM(CASE WHEN starts_at >= date_trunc('month', CURRENT_DATE) AND plan = 'regular' THEN 2000 WHEN starts_at >= date_trunc('month', CURRENT_DATE) AND plan = 'premium' THEN 3000 ELSE 0 END), 0)::int AS month_kzt FROM subscriptions WHERE plan IN ('regular', 'premium')");
    res.json(q.rows[0]);
  } catch { res.status(500).json({ error: "Stats error" }); }
});
app.get("/panel/drivers", adminSessionAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT d.id, d.driver_id, d.note, d.active, d.blocked, d.created_at,
        s.plan, s.starts_at, s.expires_at,
        (s.id IS NOT NULL AND (s.expires_at IS NULL OR s.expires_at > NOW())) AS subscription_valid,
        (dv.id IS NOT NULL) AS device_bound
      FROM drivers d
      LEFT JOIN LATERAL (
        SELECT id, plan, starts_at, expires_at
        FROM subscriptions
        WHERE driver_id = d.id
        ORDER BY starts_at DESC, id DESC
        LIMIT 1
      ) s ON TRUE
      LEFT JOIN devices dv ON dv.driver_id = d.id
      ORDER BY d.created_at DESC
    `);
    const driversWithPass = result.rows.map(r => {
      const pCode = r.plan === "premium" ? "30D" : (r.plan === "vip" ? "VIP" : "15D");
      const genPass = crypto.createHash("sha256").update(`${String(r.driver_id).trim().toLowerCase()}:${pCode}:BAUKAX_PRO_2026`).digest("hex").slice(0, 6).toUpperCase();
      return { ...r, generated_password: genPass };
    });
    res.json({ drivers: driversWithPass });
  } catch (error) {
    console.error("Panel drivers error:", error.message);
    res.status(500).json({ error: "Could not load drivers" });
  }
});

app.post("/panel/drivers", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) {
    return res.status(403).json({ error: "Invalid origin" });
  }

  const { driverId, plan, note } = req.body || {};
  if (typeof driverId !== "string" ||
      !/^[A-Fa-f0-9]{6,32}$/.test(driverId)) {
    return res.status(400).json({ error: "Invalid driver ID" });
  }

  const plans = {
    premium: { days: 30, price: 3000 },
    vip: { days: null, price: 0 }
  };
  if (!Object.prototype.hasOwnProperty.call(plans, plan)) {
    return res.status(400).json({ error: "Invalid plan" });
  }

  const planCode = plan === "premium" ? "30D" : (plan === "vip" ? "VIP" : "15D");
  const password = crypto.createHash("sha256").update(`${driverId.trim().toLowerCase()}:${planCode}:BAUKAX_PRO_2026`).digest("hex").slice(0, 6).toUpperCase();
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



// Admin: extend subscription by 15 or 30 days
app.post("/panel/drivers/:id/extend", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) return res.status(403).json({error:"Invalid origin"});
  const id = Number(req.params.id);
  const {days} = req.body || {};
  if (!Number.isSafeInteger(id) || id <= 0 || ![15, 30].includes(days))
    return res.status(400).json({error:"days must be 15 or 30"});

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const d = await client.query(
      "SELECT id FROM drivers WHERE id=$1 FOR UPDATE", [id]);
    if (!d.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({error:"Driver not found"});
    }

    const old = await client.query(
      `SELECT plan, expires_at FROM subscriptions
       WHERE driver_id=$1 AND starts_at <= NOW()
       ORDER BY starts_at DESC, id DESC LIMIT 1 FOR UPDATE`, [id]);

    if (old.rowCount && old.rows[0].plan === "vip" &&
        old.rows[0].expires_at === null) {
      await client.query("ROLLBACK");
      return res.status(409).json({error:"Driver already has VIP"});
    }

    const result = await client.query(
      `INSERT INTO subscriptions (driver_id, plan, starts_at, expires_at)
       VALUES ($1, $2, NOW(),
       GREATEST(NOW(), COALESCE($3::timestamptz, NOW()))
         + ($4 * INTERVAL '1 day'))
       RETURNING plan, starts_at, expires_at`,
      [id, days === 15 ? "regular" : "premium",
       old.rowCount ? old.rows[0].expires_at : null, days]);

    const dExtRow = await client.query("SELECT driver_id FROM drivers WHERE id=$1", [id]);
    if (dExtRow.rowCount) {
      const pCode = days === 30 ? "30D" : "15D";
      const newPass = crypto.createHash("sha256").update(`${dExtRow.rows[0].driver_id.trim().toLowerCase()}:${pCode}:BAUKAX_PRO_2026`).digest("hex").slice(0, 6).toUpperCase();
      const newHash = await bcrypt.hash(newPass, 10);
      await client.query("UPDATE drivers SET password_hash=$1 WHERE id=$2", [newHash, id]);
    }
    await client.query("COMMIT");
    return res.json({
      status:"extended", driverId:id, days,
      plan:result.rows[0].plan,
      startsAt:result.rows[0].starts_at,
      expiresAt:result.rows[0].expires_at
    });
  } catch (e) {
    await client.query("ROLLBACK");
    console.error("Extend error:", e.message);
    return res.status(500).json({error:"Could not extend subscription"});
  } finally {
    client.release();
  }
});

// Admin: grant unlimited VIP
app.post("/panel/drivers/:id/vip", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) return res.status(403).json({error:"Invalid origin"});
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id <= 0)
    return res.status(400).json({error:"Invalid driver ID"});

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const d = await client.query(
      "SELECT id FROM drivers WHERE id=$1 FOR UPDATE", [id]);
    if (!d.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({error:"Driver not found"});
    }

    const result = await client.query(
      `INSERT INTO subscriptions (driver_id, plan, starts_at, expires_at)
       VALUES ($1, 'vip', NOW(), NULL)
       RETURNING starts_at`, [id]);

    const dVip = await client.query("SELECT driver_id FROM drivers WHERE id=$1", [id]);
    if (dVip.rowCount) {
      const vipPass = crypto.createHash("sha256").update(`${dVip.rows[0].driver_id.trim().toLowerCase()}:VIP:BAUKAX_PRO_2026`).digest("hex").slice(0, 6).toUpperCase();
      const vipHash = await bcrypt.hash(vipPass, 10);
      await client.query("UPDATE drivers SET password_hash=$1 WHERE id=$2", [vipHash, id]);
    }
    return res.json({
      status:"vip_granted", driverId:id, plan:"vip",
      unlimited:true, startsAt:result.rows[0].starts_at,
      expiresAt:null
    });
  } catch (e) {
    await client.query("ROLLBACK");
    console.error("VIP error:", e.message);
    return res.status(500).json({error:"Could not grant VIP"});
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
      `UPDATE drivers SET blocked = $1, ban_mode = CASE WHEN $1 THEN 'maintenance' ELSE '' END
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

app.post("/panel/drivers/:id/delete", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) return res.status(403).json({ error: "Invalid origin" });
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id <= 0) return res.status(400).json({ error: "Invalid driver ID" });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const fks = await client.query(`
      SELECT tc.table_name, kcu.column_name
      FROM information_schema.table_constraints tc
      JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name
      JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name = tc.constraint_name
      WHERE tc.constraint_type = 'FOREIGN KEY' AND ccu.table_name = 'drivers'
    `);
    for (const fk of fks.rows) {
      await client.query(`DELETE FROM "${fk.table_name}" WHERE "${fk.column_name}" = $1`, [id]);
    }
    const r = await client.query("DELETE FROM drivers WHERE id = $1 RETURNING id", [id]);
    await client.query("COMMIT");
    if (!r.rowCount) return res.status(404).json({ error: "Driver not found" });
    res.json({ status: "deleted" });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: "Өшіру қатесі" });
  } finally {
    client.release();
  }
});

app.post("/panel/drivers/:id/delete", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) return res.status(403).json({ error: "Invalid origin" });
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id <= 0) return res.status(400).json({ error: "Invalid driver ID" });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("DELETE FROM devices WHERE driver_id = $1", [id]);
    await client.query("UPDATE drivers SET blocked = TRUE, ban_mode = 'ban' WHERE id = $1", [id]);
    await client.query("DELETE FROM subscriptions WHERE driver_id = $1", [id]);
    await client.query("DELETE FROM driver_sessions WHERE LOWER(driver_id) = LOWER($1)", [id]).catch(() => {});
    const r = await client.query("DELETE FROM drivers WHERE id = $1 RETURNING id", [id]);
    await client.query("COMMIT");
    if (!r.rowCount) return res.status(404).json({ error: "Driver not found" });
    res.json({ status: "deleted" });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: "Өшіру қатесі" });
  } finally { client.release(); }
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
    !/^[A-Fa-f0-9]{6,32}$/.test(driverId)
  ) {
    return res.status(400).json({
      error: "driverId must be a 16-character Android ID"
    });
  }

  const plans = {
    premium: { days: 30, price: 3000 },
    vip: { days: null, price: 0 }
  };

  if (!Object.prototype.hasOwnProperty.call(plans, plan)) {
    return res.status(400).json({
      error: "plan must be regular or premium"
    });
  }

  const planCode = plan === "premium" ? "30D" : (plan === "vip" ? "VIP" : "15D");
  const password = crypto.createHash("sha256").update(`${driverId.trim().toLowerCase()}:${planCode}:BAUKAX_PRO_2026`).digest("hex").slice(0, 6).toUpperCase();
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


// ==========================================
// BAURZHAN APP: API & DRIVER LOGIN
// ==========================================

app.get("/api/app/version", (req, res) => {
  res.json({
    version: 2,
    title: "🚀 Жаңа нұсқа қолжетімді!",
    text: "Қосымшаның жаңартылған нұсқасы шықты. Жаңартуды басыңыз.",
    url: "https://github.com/baurzhan9302/batyrtaxi-server/releases/latest/download/Telegram_Taxi_PRO_FINAL.apk"
  });
});

app.get("/api/app/info", (req, res) => {
  res.json({
    appName: "BaurzHAN",
    kaspiNumber: "+7 777 123 45 67",
    kaspiOwner: "Бауыржан",
    whatsapp: "https://wa.me",
    telegram: "https://t.me",
    plans: [
      { id: "premium", name: "Стандарт (30 күн)", days: 30, price: 3000 }
    ]
  });
});

app.post("/api/driver/login", async (req, res) => {
  const { driverId, password, deviceFingerprint } = req.body || {};
  if (!driverId || !password || !deviceFingerprint) {
    return res.status(400).json({ error: "Барлық өрістерді толтырыңыз" });
  }

  const client = await pool.connect();
  try {
    const driverRes = await client.query(
      "SELECT id, driver_id, password_hash, active, blocked FROM drivers WHERE LOWER(driver_id) = LOWER($1)",
      [driverId.trim()]
    );
    if (driverRes.rowCount === 0) {
      return res.status(401).json({ error: "Логин немесе пароль қате" });
    }

    const driver = driverRes.rows[0];
    if (driver.blocked || !driver.active) {
      const msg = driver.ban_mode === "ban"
        ? "🚫 Сіз Банға жіберілдіңіз! Жүйеге тәртіп орнату қосылды. Әкімшіге хабарласыңыз."
        : "🛠 Техникалық жұмыстар жүргізілуде. Жүйеде тексеріс жүріп жатыр!";
      return res.status(403).json({ error: msg, mode: driver.ban_mode || "maintenance" });
    }

    const isMatch = await bcrypt.compare(password, driver.password_hash);
    if (!isMatch) {
      return res.status(401).json({ error: "Логин немесе пароль қате" });
    }

    const devRes = await client.query(
      "SELECT device_fingerprint FROM devices WHERE driver_id = $1",
      [driver.id]
    );

    if (devRes.rowCount === 0) {
      await client.query(
        "INSERT INTO devices (driver_id, device_fingerprint) VALUES ($1, $2)",
        [driver.id, deviceFingerprint]
      );
    } else if (devRes.rows[0].device_fingerprint !== deviceFingerprint) {
      return res.status(403).json({
        error: "Бұл аккаунт басқа құрылғыға байланған!"
      });
    }

    const subRes = await client.query(
      "SELECT plan, expires_at, (expires_at IS NULL OR expires_at > NOW()) AS is_valid FROM subscriptions WHERE driver_id = $1 ORDER BY expires_at DESC LIMIT 1",
      [driver.id]
    );

    if (subRes.rowCount === 0 || !subRes.rows[0].is_valid) {
      return res.status(402).json({ error: "Жазылым мерзімі аяқталған", expired: true });
    }

    res.json({
      status: "ok",
      driverId: driver.driver_id,
      plan: subRes.rows[0].plan,
      expiresAt: subRes.rows[0].expires_at
    });
  } catch (err) {
    console.error("Driver login error:", err.message);
    res.status(500).json({ error: "Сервер қатесі" });
  } finally {
    client.release();
  }
});


// === OFFLINE MANUAL REGISTER & HYBRID SYNC ===
app.post("/panel/drivers/manual", adminSessionAuth, async (req, res) => {
  if (!sameOrigin(req)) return res.status(403).json({ error: "Invalid origin" });
  const { driverId, customPassword, plan, note } = req.body || {};
  if (typeof driverId !== "string" || !/^[A-Fa-f0-9]{6,32}$/.test(driverId.trim())) {
    return res.status(400).json({ error: "Invalid driver ID" });
  }
  if (typeof customPassword !== "string" || customPassword.trim().length < 4) {
    return res.status(400).json({ error: "Invalid password" });
  }
  const plans = { regular: { days: 15 }, premium: { days: 30 }, vip: { days: null } };
  const selectedPlan = plans[plan] ? plan : "regular";
  const cleanId = driverId.trim();
  const cleanPass = customPassword.trim().toUpperCase();
  const passwordHash = await bcrypt.hash(cleanPass, 12);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query("SELECT id FROM drivers WHERE LOWER(driver_id) = LOWER($1) FOR UPDATE", [cleanId]);
    let dbDriverId;
    if (existing.rowCount > 0) {
      dbDriverId = existing.rows[0].id;
      await client.query("UPDATE drivers SET password_hash = $1, blocked = FALSE, active = TRUE, ban_mode = '', note = COALESCE($2, note) WHERE id = $3", [passwordHash, note || null, dbDriverId]);
    } else {
      const ins = await client.query("INSERT INTO drivers (driver_id, password_hash, note) VALUES ($1, $2, $3) RETURNING id", [cleanId, passwordHash, note || ""]);
      dbDriverId = ins.rows[0].id;
    }
    await client.query("INSERT INTO subscriptions (driver_id, plan, expires_at) VALUES ($1, $2, NOW() + ($3 * INTERVAL '1 day'))", [dbDriverId, selectedPlan, plans[selectedPlan].days]);
    await client.query("COMMIT");
    return res.status(201).json({ status: "registered_manual", driverId: cleanId, password: cleanPass, plan: selectedPlan });
  } catch (e) {
    await client.query("ROLLBACK");
    return res.status(500).json({ error: "Register error" });
  } finally { client.release(); }
});

app.post("/api/driver/sync", async (req, res) => {
  const { driverId } = req.body || {};
  if (!driverId || typeof driverId !== "string") return res.json({ status: "not_found" });
  try {
    const driverRes = await pool.query("SELECT id, driver_id, active, blocked, ban_mode FROM drivers WHERE LOWER(driver_id) = LOWER($1) LIMIT 1", [driverId.trim()]);
    if (driverRes.rowCount === 0) return res.json({ status: "not_found" });
    const driver = driverRes.rows[0];
    if (driver.blocked || !driver.active) return res.json({ status: "blocked", blocked: true, banMode: driver.ban_mode || "ban" });
    const subRes = await pool.query("SELECT plan, expires_at, (expires_at IS NULL OR expires_at > NOW()) AS is_valid FROM subscriptions WHERE driver_id = $1 ORDER BY expires_at DESC NULLS FIRST, id DESC LIMIT 1", [driver.id]);
    if (subRes.rowCount === 0 || !subRes.rows[0].is_valid) return res.json({ status: "expired", blocked: false });
    const sub = subRes.rows[0];
    const expMs = sub.expires_at ? new Date(sub.expires_at).getTime() : (Date.now() + 3153600000000);
    return res.json({ status: "ok", blocked: false, plan: sub.plan, expiresAtMs: expMs });
  } catch (e) { return res.status(500).json({ status: "error" }); }
});


// === SMART KASPI PDF CHECK BOT (TELEGRAM WEBHOOK) ===
const botState = new Map();
let adminChatId = process.env.ADMIN_TG_ID || "";
const TG_API = "https://api.telegram.org";

async function tgApi(method, body) {
  const tok = process.env.BOT_TOKEN;
  if (!tok) return null;
  const r = await fetch(`${TG_API}/bot${tok}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  return r.json().catch(() => null);
}

app.post("/tg-webhook", async (req, res) => {
  try {
  const msg = req.body && req.body.message;
  if (!msg || !msg.chat) return res.sendStatus(200);
  const chatId = String(msg.chat.id);
  const text = (msg.text || "").trim();

  if (text === "/admin") {
    adminChatId = chatId;
    await pool.query("INSERT INTO app_kv (k, v) VALUES ('admin_tg_id', $1) ON CONFLICT (k) DO UPDATE SET v = $1", [chatId]).catch(() => {});
    return tgApi("sendMessage", { chat_id: chatId, text: "✅ Сіз әкімші ретінде тіркелдіңіз! Барлық Kaspi төлем есептері осында келеді." });
  }

  if (text === "/start") {
    botState.delete(chatId);
    return tgApi("sendMessage", {
      chat_id: chatId,
      text: "👋 Сәлеметсіз бе! **Baukax Taxi Pro** төлем қабылдау боты.\n\n📌 **Тариф:**\n• 30 күн — **3 000 ₸**\n\n💳 **Kaspi Gold:** `+7 705 774 9825` (Бауыржан У.)\n\n👇 **1-қадам:** Қосымшадағы **ID кодыңызды** жазып жіберіңіз:",
      parse_mode: "Markdown"
    });
  }

  if (text && /^[A-Fa-f0-9]{6,32}$/.test(text)) {
    const cleanId = text.toLowerCase();
    botState.set(chatId, cleanId);
    await pool.query("INSERT INTO app_kv (k, v) VALUES ($1, $2) ON CONFLICT (k) DO UPDATE SET v = $2", [`tg_id_${chatId}`, cleanId]).catch(() => {});
    await tgApi("sendMessage", {
      chat_id: chatId,
      text: `✅ ID қабылданды: \`${text.toLowerCase()}\`\n\n📄 **2-қадам:** Енді Kaspi-ден төлем жасап, **түпнұсқа PDF чекті** осында жіберіңіз (сурет/скриншот қабылданбайды).`,
      parse_mode: "Markdown"
    });
    return;
  }

  if (msg.photo) {
    return tgApi("sendMessage", { chat_id: chatId, text: "⚠️ Сурет/скриншот қабылданбайды! Kaspi қосымшасынан «Квитанцияны жіберу» арқылы **PDF файл** жіберіңіз." });
  }

  if (msg.document) {
    if (msg.forward_date || msg.forward_origin || msg.forward_from || msg.forward_from_chat) {
      return tgApi("sendMessage", { chat_id: chatId, text: "🚫 **Пересланный чек қабылданбайды!**\n\nKaspi қосымшасынан «Квитанцияны жіберу» батырмасын басып, тікелей осы ботқа жіберіңіз.", parse_mode: "Markdown" });
    }
    let driverId = botState.get(chatId);
    if (!driverId) {
      const kv = await pool.query("SELECT v FROM app_kv WHERE k = $1", [`tg_id_${chatId}`]).catch(() => ({ rowCount: 0 }));
      if (kv.rowCount > 0) driverId = kv.rows[0].v;
    }
    if (!driverId) {
      return tgApi("sendMessage", { chat_id: chatId, text: "⚠️ Алдымен қосымшадағы **ID кодыңызды** жазып жіберіңіз!" });
    }
    const mime = String(msg.document.mime_type || "").toLowerCase();
    const fname = String(msg.document.file_name || "").toLowerCase();
    if (!mime.includes("pdf") || !fname.endsWith(".pdf")) {
      return tgApi("sendMessage", { chat_id: chatId, text: "⚠️ Тек Kaspi **PDF** түбіртегі қабылданады (сурет/скриншот жарамсыз)!" });
    }
    try {
      const tok = process.env.BOT_TOKEN;
      const fInfo = await tgApi("getFile", { file_id: msg.document.file_id });
      const fileUrl = `${TG_API}/file/bot${tok}/${fInfo.result.file_path}`;
      const pdfBuf = Buffer.from(await (await fetch(fileUrl)).arrayBuffer());

      // PDF ішкі қолтаңбасын тексеру (суреттен жасалған фейк PDF емес екенін растау)
      if (!pdfBuf.slice(0, 16).toString("latin1").startsWith("%PDF-")) {
        return tgApi("sendMessage", { chat_id: chatId, text: "🚫 Жарамсыз PDF файл! Тек Kaspi.kz түбіртегін жіберіңіз." });
      }

      const parsed = await pdfParse(pdfBuf).catch(() => ({ text: "" }));
      let raw = (parsed.text || "").trim();

      if (raw.length < 25) {
        let combined = "";
        const pngPages = await pdfToPng(pdfBuf, {
          disableFontFace: false,
          useSystemFonts: false,
          viewportScale: 2.0,
          pagesToProcess: [1]
        }).catch(() => []);

        if (pngPages && pngPages[0] && pngPages[0].content) {
          const imgBuf = pngPages[0].content;
          // 1. Негізгі мәтінді оқу (Алушы, Уақыт, Түбіртек №)
          const resMain = await Tesseract.recognize(imgBuf, "rus+kaz").catch(() => null);
          if (resMain && resMain.data && resMain.data.text) {
            combined += " " + resMain.data.text.trim();
          }
          // 2. Тек цифрлар режимі (Үлкен жасыл жолақтағы 2 000 / 4 000 сомасын 100% тану үшін)
          const resDigits = await Tesseract.recognize(imgBuf, "eng", {
            tessedit_char_whitelist: "0123456789",
            tessedit_pageseg_mode: "11"
          }).catch(() => null);
          if (resDigits && resDigits.data && resDigits.data.text) {
            combined += " DIGITS: " + resDigits.data.text.replace(/\s+/g, " ").trim();
          }
          // 3. Резервтік OCR API (нақты endpoint)
          if (!/(?<!\d)[24]\s?000(?!\d)/.test(combined)) {
            const fd = new FormData();
            fd.append("apikey", "helloworld");
            fd.append("language", "rus");
            fd.append("OCREngine", "2");
            fd.append("file", new Blob([imgBuf], { type: "image/png" }), "chk.png");
            const apiUrl = ["https://ocr.space", "/parse/image"].join("");
            const oRes = await fetch(apiUrl, { method: "POST", body: fd }).catch(() => null);
            const oJson = oRes ? await oRes.json().catch(() => null) : null;
            const oTxt = oJson && oJson.ParsedResults && oJson.ParsedResults[0] ? (oJson.ParsedResults[0].ParsedText || "") : "";
            if (oTxt) combined += " " + oTxt;
          }
        }
        raw = combined.trim();
      }

            try {
        const pList = await pdfToPng(pdfBuf, { viewportScale: 3.0, pagesToProcess: [1] }).catch(() => []);
        if (pList && pList[0] && pList[0].content) {
          const img = await Jimp.read(pList[0].content);
          const w = img.bitmap.width;
          const h = img.bitmap.height;
          const data = img.bitmap.data;

          // Жасыл жолақтың жоғарғы (yMin) және төменгі (yMax) шекарасын автоматты түрде табу
          let yMin = h, yMax = 0;
          for (let y = 0; y < h; y++) {
            let greenCount = 0;
            for (let x = 0; x < w; x += 4) {
              const idx = (y * w + x) * 4;
              const r = data[idx], g = data[idx + 1], b = data[idx + 2];
              if (g > r + 25 && g > b + 20) greenCount++;
            }
            if (greenCount > w / 16) {
              if (y < yMin) yMin = y;
              if (y > yMax) yMax = y;
            }
          }

          if (yMax > yMin) {
            for (let y = 0; y < h; y++) {
              for (let x = 0; x < w; x++) {
                const idx = (y * w + x) * 4;
                if (y >= yMin && y <= yMax) {
                  const r = data[idx], g = data[idx + 1], b = data[idx + 2];
                  // Жасыл жолақ ішіндегі ақ әріптер (2 000 ₸ / 4 000 ₸) -> қара (0), жасыл фон -> ақ (255)
                  const isWhiteText = (r > 170 && g > 170 && b > 170);
                  const v = isWhiteText ? 0 : 255;
                  data[idx] = v; data[idx + 1] = v; data[idx + 2] = v;
                } else {
                  data[idx] = 255; data[idx + 1] = 255; data[idx + 2] = 255;
                }
              }
            }
            const cleanBuf = await img.getBufferAsync(Jimp.MIME_PNG);
            const resBanner = await Tesseract.recognize(cleanBuf, "eng", {
              tessedit_char_whitelist: "0123456789 ",
              tessedit_pageseg_mode: "7"
            }).catch(() => null);
            if (resBanner && resBanner.data && resBanner.data.text) {
              raw += " GBOX:" + resBanner.data.text.replace(/\s+/g, " ").trim();
            }
          }
        }
      } catch (e) { raw += " BERR:" + e.message; }
            const norm = raw.replace(/\s+/g, " ").trim();
      if (norm.length < 25) {
        return tgApi("sendMessage", { chat_id: chatId, text: "🚫 **PDF чек оқылмады!** Тек Kaspi.kz қосымшасынан жүктелген түпнұсқа PDF түбіртекті жіберіңіз.", parse_mode: "Markdown" });
      }

      // 1. Алушыны тексеру: Бауыржан У.
      const hasRecipient = /Бауыржан\s+У\.?/i.test(norm) || /705\s*774\s*98\s*25/.test(norm);
      if (!hasRecipient) {
        return tgApi("sendMessage", { chat_id: chatId, text: "🚫 **Қате алушы!**\nТөлем тек **Бауыржан У.** (+7 705 774 9825) атына жасалуы тиіс.", parse_mode: "Markdown" });
      }

      // 2. Kaspi түбіртек екенін растау
      const hasKaspi = /(kaspi|каспи|түбіртек|квитанция|аударым|перевод)/i.test(norm);
      if (!hasKaspi) {
        return tgApi("sendMessage", { chat_id: chatId, text: "🚫 **Kaspi түбіртегі расталмады!** Тек нағыз Kaspi төлем чегін жіберіңіз." });
      }

      // 3. Чек күні мен уақытын оқу (сандық 22.12.2026 06:15 немесе сөздік 22 желтоқсан/декабря 2026 06:15)
      let receiptUtcMs = null;
      let dateLabel = "";
      const numDt = norm.match(/(\d{2})\.(\d{2})\.(\d{4})[,\s]+(\d{2}):(\d{2})/);
      if (numDt) {
        const [, dd, mm, yyyy, hh, min] = numDt;
        receiptUtcMs = Date.UTC(Number(yyyy), Number(mm) - 1, Number(dd), Number(hh) - 5, Number(min), 0);
        dateLabel = `${dd}.${mm}.${yyyy} ${hh}:${min}`;
      } else {
        const months = {
          "қаңтар":0,"января":0,"ақпан":1,"февраля":1,"наурыз":2,"марта":2,
          "сәуір":3,"апреля":3,"мамыр":4,"мая":4,"маусым":5,"июня":5,
          "шілде":6,"июля":6,"тамыз":7,"августа":7,"қыркүйек":8,"сентября":8,
          "қазан":9,"октября":9,"қараша":10,"ноября":10,"желтоқсан":11,"декабря":11
        };
        const wordDt = norm.toLowerCase().match(/(\d{1,2})\s+([а-яәіңғүұқөһ]+)\s+(\d{4})[,\s]+(\d{2}):(\d{2})/);
        if (wordDt && months[wordDt[2]] !== undefined) {
          const [, dd, mName, yyyy, hh, min] = wordDt;
          receiptUtcMs = Date.UTC(Number(yyyy), months[mName], Number(dd), Number(hh) - 5, Number(min), 0);
          dateLabel = `${dd} ${mName} ${yyyy} ${hh}:${min}`;
        }
      }

      if (!receiptUtcMs) {
        return tgApi("sendMessage", { chat_id: chatId, text: "🚫 **Чек уақыты табылмады!** Түпнұсқа Kaspi PDF түбіртегін жіберіңіз." });
      }

      const diffMinutes = (Date.now() - receiptUtcMs) / 60000;
      if (diffMinutes > 180 || diffMinutes < -10) {
        return tgApi("sendMessage", {
          chat_id: chatId,
          text: `🚫 **Бұл чектің уақыты өтіп кеткен!** (${dateLabel})\n\n⏳ Тек соңғы **30 минут** ішінде жасалған жаңа төлем чегі қабылданады.`,
          parse_mode: "Markdown"
        });
      }

      // 4. Түбіртек нөмірін тексеру (қайта қолдануға тыйым)
      const recMatch = norm.match(/(?:Түбіртек\s*№?|№\s*квитанции|Квитанция\s*№?)\s*([0-9]{12,22})/i) || norm.match(/\b(9\d{15,20})\b/);
      const receiptNo = recMatch ? recMatch[1].replace(/\s+/g, "") : "";
      if (!receiptNo || receiptNo.length < 10) {
        return tgApi("sendMessage", { chat_id: chatId, text: "🚫 **Түбіртек нөмірі табылмады!** Түпнұсқа Kaspi PDF жіберіңіз." });
      }
      const used = await pool.query("SELECT receipt_no FROM used_receipts WHERE receipt_no = $1", [receiptNo]);
      if (used.rowCount > 0) {
        return tgApi("sendMessage", { chat_id: chatId, text: "🚫 **Бұл чек бұрын қолданылған!** Жаңа төлем чегін жіберіңіз." });
      }

      // 5. Соманы тексеру (OCR үлкен қаріптегі соманы қалай оқығанын қоса тексеру)
      let days = 0, plan = "", sumKzt = 0;
      if (/(?<!\d)3\s*0\s*0\s*0(?!\d)/.test(norm)) { days = 30; plan = "premium"; sumKzt = 3000; }
      else {
        return tgApi("sendMessage", { chat_id: chatId, text: `⚠️ **Сома сәйкес емес!** Тек **3 000 ₸** (30 күн) төлемі қабылданады.\n\n🔍 OCR: ${norm.slice(-140)}` });
      }

      const planCode = days === 30 ? "30D" : "15D";
      const password = crypto.createHash("sha256").update(`${driverId}:${planCode}:BAUKAX_PRO_2026`).digest("hex").slice(0, 6).toUpperCase();
      const passwordHash = await bcrypt.hash(password, 12);

      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("INSERT INTO used_receipts (receipt_no, driver_id, amount_kzt) VALUES ($1, $2, $3)", [receiptNo, driverId, sumKzt]);
        const ex = await client.query("SELECT id FROM drivers WHERE LOWER(driver_id) = $1 FOR UPDATE", [driverId]);
        let dbId;
        if (ex.rowCount > 0) {
          dbId = ex.rows[0].id;
          await client.query("UPDATE drivers SET password_hash = $1, blocked = FALSE, active = TRUE, ban_mode = '' WHERE id = $2", [passwordHash, dbId]);
        } else {
          const ins = await client.query("INSERT INTO drivers (driver_id, password_hash, note) VALUES ($1, $2, 'Kaspi Bot') RETURNING id", [driverId, passwordHash]);
          dbId = ins.rows[0].id;
        }
        const oldSub = await client.query("SELECT expires_at FROM subscriptions WHERE driver_id = $1 AND starts_at <= NOW() ORDER BY starts_at DESC, id DESC LIMIT 1", [dbId]);
        await client.query(
          "INSERT INTO subscriptions (driver_id, plan, starts_at, expires_at) VALUES ($1, $2, NOW(), GREATEST(NOW(), COALESCE($3::timestamptz, NOW())) + ($4 * INTERVAL '1 day'))",
          [dbId, plan, oldSub.rowCount ? oldSub.rows[0].expires_at : null, days]
        );
        await client.query("COMMIT");
      } catch (e) {
        await client.query("ROLLBACK");
        throw e;
      } finally { client.release(); }

      botState.delete(chatId);
      await tgApi("sendMessage", {
        chat_id: chatId,
        text: `✅ **Төлем қабылданды (${sumKzt} ₸ — ${days} күн)!**\n\n🔑 Сіздің пароліңіз: \`${password}\`\n*(Егер бұрын кірген болсаңыз, мерзіміңіз автоматты түрде ұзартылды)*`,
        parse_mode: "Markdown"
      });

      const admRow = await pool.query("SELECT v FROM app_kv WHERE k = 'admin_tg_id'").catch(() => ({ rowCount: 0 }));
      const targetAdm = adminChatId || (admRow.rowCount ? admRow.rows[0].v : "");
      if (targetAdm) {
        await tgApi("sendMessage", {
          chat_id: targetAdm,
          text: `💰 **Жаңа төлем (Kaspi Bot)!**\n• Сома: **${sumKzt} ₸** (${days} күн)\n• ID: \`${driverId}\`\n• Пароль: \`${password}\`\n• Түбіртек №: \`${receiptNo}\``,
          parse_mode: "Markdown"
        });
      }
    } catch (err) {
      await tgApi("sendMessage", { chat_id: chatId, text: "⚠️ Чекті оқу кезінде қате шықты. Қайта жіберіп көріңіз." });
    }
    return;
  }

  return tgApi("sendMessage", { chat_id: chatId, text: "Төлем жасау үшін алдымен қосымшадағы **ID кодыңызды** жіберіңіз (немесе /start басыңыз)." });
  } catch (err) { console.error("TG_ERR:", err); } finally { if (!res.headersSent) res.sendStatus(200); }
});

async function start() {
  try {
    const schema = fs.readFileSync(
      path.join(__dirname, "schema.sql"),
      "utf8"
    );

    await pool.query(schema);
    await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS ban_mode TEXT DEFAULT ''");
    await pool.query("ALTER TABLE drivers ADD COLUMN IF NOT EXISTS note TEXT DEFAULT ''");
    await pool.query("CREATE TABLE IF NOT EXISTS used_receipts (receipt_no TEXT PRIMARY KEY, driver_id TEXT, amount_kzt INT, created_at TIMESTAMPTZ DEFAULT NOW())");
    await pool.query("CREATE TABLE IF NOT EXISTS app_kv (k TEXT PRIMARY KEY, v TEXT)");
    if (process.env.BOT_TOKEN) {
      fetch(`${TG_API}/bot${process.env.BOT_TOKEN}/setWebhook`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://batyrtaxi-server.onrender.com/tg-webhook" })
      }).catch(() => {});
    }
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
