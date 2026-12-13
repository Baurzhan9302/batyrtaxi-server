const express = require("express");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");

const app = express();
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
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
    res.json({
      status: "ok",
      tables: result.rows[0]
    });
  } catch (error) {
    console.error("Table check error:", error.message);
    res.status(500).json({ status: "database error" });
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
