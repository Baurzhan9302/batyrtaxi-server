const express = require("express");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");

const app = express();
app.use(express.json({ limit: "10kb" }));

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
