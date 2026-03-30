require("dotenv").config();
const mysql = require("mysql2");

const db = mysql.createPool({
  host: process.env.DB_HOST || "192.168.1.11",
  port: Number(process.env.DB_PORT || 8083),
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "raspberry12355",
  database: process.env.DB_NAME || "acpres_db",
  waitForConnections: true,
  connectionLimit: Number(process.env.DB_POOL_LIMIT || 30),
  maxIdle: Number(process.env.DB_POOL_MAX_IDLE || 30),
  idleTimeout: Number(process.env.DB_POOL_IDLE_TIMEOUT_MS || 60000),
  queueLimit: 0
});

db.getConnection((err, conn) => {
  if (err) {
    console.error("DB Error:", err);
  } else {
    console.log("MySQL Connected");
    conn.release();
  }
});

module.exports = db;
