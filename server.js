const express = require("express");
const multer = require("multer");
const cors = require("cors");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const db = require("./db");
const dbPromise = db.promise();

const app = express();
app.use(cors());
app.use(express.json());

const SESSION_IDLE_MS = 10 * 60 * 1000;
const SESSION_COOKIE_NAME = "session_token";
const LOGIN_MAX_FAILED_ATTEMPTS = 3;
const LOGIN_BLOCK_MS = 15 * 60 * 1000;
const sessionsByToken = new Map();
const latestTokenByUser = new Map();
const loginAttemptsByIdentifier = new Map();

function parseCookies(req) {
  const raw = String((req && req.headers && req.headers.cookie) || "");
  const out = {};
  raw.split(";").forEach((part) => {
    const s = part.trim();
    if (!s) return;
    const eq = s.indexOf("=");
    if (eq < 0) return;
    const k = s.slice(0, eq).trim();
    const v = s.slice(eq + 1).trim();
    if (!k) return;
    out[k] = decodeURIComponent(v);
  });
  return out;
}

function setSessionCookie(res, token) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax`);
}

function clearSessionCookie(res) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

function clearSessionByToken(token) {
  if (!token) return;
  const session = sessionsByToken.get(token);
  sessionsByToken.delete(token);
  if (!session) return;
  const current = latestTokenByUser.get(session.userId);
  if (current === token) {
    latestTokenByUser.delete(session.userId);
  }
}

function createSession(userId) {
  const previous = latestTokenByUser.get(userId);
  if (previous) clearSessionByToken(previous);

  const token = crypto.randomBytes(24).toString("hex");
  const now = Date.now();
  sessionsByToken.set(token, { token, userId, createdAt: now, lastActivityAt: now });
  latestTokenByUser.set(userId, token);
  return token;
}

function validateSessionFromRequest(req, options = {}) {
  const touch = options.touch !== false;
  const cookies = parseCookies(req);
  const token = String(cookies[SESSION_COOKIE_NAME] || "");
  if (!token) return { ok: false, status: 401, message: "Session tidak ditemukan" };

  const session = sessionsByToken.get(token);
  if (!session) return { ok: false, status: 401, message: "Session tidak valid" };

  const now = Date.now();
  if ((now - session.lastActivityAt) > SESSION_IDLE_MS) {
    clearSessionByToken(token);
    return { ok: false, status: 401, message: "Session expired (idle 10 menit)" };
  }

  const latestToken = latestTokenByUser.get(session.userId);
  if (latestToken !== token) {
    clearSessionByToken(token);
    return { ok: false, status: 401, message: "Session digantikan oleh login di device lain" };
  }

  if (touch) {
    session.lastActivityAt = now;
    sessionsByToken.set(token, session);
  }

  return { ok: true, session };
}

function getLoginAttempt(identifierKey) {
  const key = String(identifierKey || "").trim().toLowerCase();
  if (!key) return { key: "", state: null };

  const now = Date.now();
  const current = loginAttemptsByIdentifier.get(key);
  if (!current) {
    const fresh = { failedCount: 0, blockedUntil: 0 };
    loginAttemptsByIdentifier.set(key, fresh);
    return { key, state: fresh };
  }

  // Auto reset state when block duration has passed.
  if (current.blockedUntil && current.blockedUntil <= now) {
    current.failedCount = 0;
    current.blockedUntil = 0;
    loginAttemptsByIdentifier.set(key, current);
  }

  return { key, state: current };
}

function clearLoginAttempt(identifierKey) {
  const key = String(identifierKey || "").trim().toLowerCase();
  if (!key) return;
  loginAttemptsByIdentifier.delete(key);
}

function markLoginFailed(identifierKey) {
  const { key, state } = getLoginAttempt(identifierKey);
  if (!key || !state) {
    return { blocked: false, remainingAttempts: LOGIN_MAX_FAILED_ATTEMPTS - 1 };
  }

  const now = Date.now();
  state.failedCount = Number(state.failedCount || 0) + 1;

  if (state.failedCount >= LOGIN_MAX_FAILED_ATTEMPTS) {
    state.failedCount = 0;
    state.blockedUntil = now + LOGIN_BLOCK_MS;
    loginAttemptsByIdentifier.set(key, state);
    return { blocked: true, blockedUntil: state.blockedUntil, remainingAttempts: 0 };
  }

  loginAttemptsByIdentifier.set(key, state);
  return {
    blocked: false,
    remainingAttempts: Math.max(0, LOGIN_MAX_FAILED_ATTEMPTS - state.failedCount)
  };
}

function getWaitMinutes(blockedUntil) {
  const msLeft = Math.max(0, Number(blockedUntil || 0) - Date.now());
  return Math.max(1, Math.ceil(msLeft / 60000));
}

function authApiMiddleware(req, res, next) {
  const protectedPrefixes = [
    "/users",
    "/teams",
    "/areas",
    "/presence",
    "/absen",
    "/checkout",
    "/shift",
    "/permissions",
    "/overtimes",
    "/approvals",
    "/team",
    "/profile",
    "/payroll",
    "/export",
    "/budgetting",
    "/debug",
    "/session"
  ];

  const isProtected = protectedPrefixes.some((p) => req.path === p || req.path.startsWith(`${p}/`));
  if (!isProtected) return next();

  const touch = req.path !== "/session/ping";
  const result = validateSessionFromRequest(req, { touch });
  if (!result.ok) {
    clearSessionCookie(res);
    return res.status(result.status || 401).json({ message: result.message || "Unauthorized" });
  }

  req.session = result.session;
  return next();
}

const APP_TIMEZONE = "Asia/Jakarta";

function getJakartaDate() {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: APP_TIMEZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());

  const map = Object.fromEntries(
    parts.filter((p) => p.type !== "literal").map((p) => [p.type, p.value])
  );

  return `${map.year}-${map.month}-${map.day}`;
}

function getJakartaTime() {
  return new Intl.DateTimeFormat("en-GB", {
    timeZone: APP_TIMEZONE,
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  }).format(new Date());
}

function getJakartaDateTime() {
  return `${getJakartaDate()} ${getJakartaTime()}`;
}

function makeId(prefix) {
  const stamp = Date.now().toString(36);
  const rand = crypto.randomBytes(3).toString("hex");
  return `${prefix}_${stamp}_${rand}`.toUpperCase();
}

function hashPassword(plainText) {
  const salt = crypto.randomBytes(16).toString("hex");
  const digest = crypto.scryptSync(plainText, salt, 64).toString("hex");
  return `scrypt$${salt}$${digest}`;
}

function verifyPassword(plainText, storedPassword) {
  if (typeof storedPassword !== "string" || !storedPassword.length) return false;

  if (storedPassword.startsWith("scrypt$")) {
    const parts = storedPassword.split("$");
    if (parts.length !== 3) return false;

    const salt = parts[1];
    const expectedHex = parts[2];
    const expected = Buffer.from(expectedHex, "hex");
    const actual = crypto.scryptSync(plainText, salt, expected.length);

    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  }

  // Backward compatibility for old plaintext rows.
  return plainText === storedPassword;
}

function getDayName(dateValue) {
  return new Intl.DateTimeFormat("en-US", {
    timeZone: APP_TIMEZONE,
    weekday: "long"
  }).format(dateValue);
}

function findUserByIdentifier(identifier, callback) {
  db.query(
    `SELECT *
     FROM users
     WHERE NIP=? OR id_user=?
     LIMIT 1`,
    [identifier, identifier],
    (err, rows) => {
      if (err) return callback(err);
      callback(null, rows && rows[0] ? rows[0] : null);
    }
  );
}

function parseMonthYear(monthValue, yearValue) {
  const now = new Date();
  const month = Math.max(1, Math.min(12, parseInt(monthValue, 10) || (now.getMonth() + 1)));
  const year = parseInt(yearValue, 10) || now.getFullYear();
  const daysInMonth = new Date(year, month, 0).getDate();
  const startDate = `${year}-${String(month).padStart(2, "0")}-01`;
  const endDate = `${year}-${String(month).padStart(2, "0")}-${String(daysInMonth).padStart(2, "0")}`;
  return { month, year, startDate, endDate };
}

function toIsoDateLocal(dateObj) {
  const y = dateObj.getFullYear();
  const m = String(dateObj.getMonth() + 1).padStart(2, "0");
  const d = String(dateObj.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function parsePayrollCutoffPeriod(monthValue, yearValue) {
  const now = new Date();
  const month = Math.max(1, Math.min(12, parseInt(monthValue, 10) || (now.getMonth() + 1)));
  const year = parseInt(yearValue, 10) || now.getFullYear();

  const cutoffStartDate = new Date(year, month - 2, 16);
  const cutoffEndDate = new Date(year, month - 1, 15);

  const cutoffStart = toIsoDateLocal(cutoffStartDate);
  const cutoffEnd = toIsoDateLocal(cutoffEndDate);
  const today = getJakartaDate();
  const effectiveEnd = cutoffEnd < today ? cutoffEnd : today;
  const hasCalculableDays = effectiveEnd >= cutoffStart;

  return {
    month,
    year,
    cutoffStart,
    cutoffEnd,
    effectiveEnd,
    hasCalculableDays
  };
}

function getPeriodLabel(month, year) {
  const labels = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"];
  const idx = Math.max(1, Math.min(12, Number(month || 1))) - 1;
  return `${labels[idx]} ${year}`;
}

function csvCell(value) {
  const raw = String(value == null ? "" : value);
  if (/[;"\r\n]/.test(raw)) {
    return `"${raw.replace(/"/g, "\"\"")}"`;
  }
  return raw;
}

function toExcelText(value) {
  const raw = String(value == null ? "" : value);
  if (!raw) return "";
  return `="${raw.replace(/"/g, "\"\"")}"`;
}

let cachedPtIndukColumn = null;
function getUsersPtIndukColumn(callback) {
  if (cachedPtIndukColumn) return callback(null, cachedPtIndukColumn);

  db.query("SHOW COLUMNS FROM users", (err, rows) => {
    if (err) return callback(err);
    const fields = (rows || []).map((r) => String(r.Field || ""));
    const lowerMap = new Map(fields.map((f) => [f.toLowerCase(), f]));
    const picked = lowerMap.get("pt_induk") || lowerMap.get("ptinduk") || "";
    cachedPtIndukColumn = picked;
    callback(null, cachedPtIndukColumn);
  });
}

function ensureAdminAccess(req, res, callback) {
  const sessionUserId = String((req.session && req.session.userId) || "").trim();
  if (!sessionUserId) return res.status(401).json({ message: "Unauthorized" });

  findUserByIdUser(sessionUserId, (err, actor) => {
    if (err) return res.status(500).json(err);
    if (!actor) return res.status(404).json({ message: "User session tidak ditemukan" });
    if (String(actor.role_access || "").toLowerCase() !== "admin") {
      return res.status(403).json({ message: "Akses ditolak. Hanya admin yang diizinkan." });
    }
    return callback(actor);
  });
}

let payrollTablesEnsured = false;
async function ensurePayrollTables() {
  if (payrollTablesEnsured) return;

  await dbPromise.query(`
    CREATE TABLE IF NOT EXISTS payroll_cutoffs (
      id_payroll VARCHAR(80) NOT NULL,
      id_user VARCHAR(50) NOT NULL,
      period_year SMALLINT NOT NULL,
      period_month TINYINT NOT NULL,
      period_start DATE NOT NULL,
      period_end DATE NOT NULL,
      total_days_month INT NOT NULL DEFAULT 0,
      hari_kerja INT NOT NULL DEFAULT 0,
      cuti_days INT NOT NULL DEFAULT 0,
      sakit_days INT NOT NULL DEFAULT 0,
      izin_days INT NOT NULL DEFAULT 0,
      libur_days INT NOT NULL DEFAULT 0,
      alpha_days INT NOT NULL DEFAULT 0,
      base_salary_snapshot DECIMAL(14,2) NOT NULL DEFAULT 0,
      salary_adjustment DECIMAL(14,2) NOT NULL DEFAULT 0,
      base_salary_used DECIMAL(14,2) NOT NULL DEFAULT 0,
      salary_75_component DECIMAL(14,2) NOT NULL DEFAULT 0,
      allowance_25_component DECIMAL(14,2) NOT NULL DEFAULT 0,
      gross_salary DECIMAL(14,2) NOT NULL DEFAULT 0,
      formula_version VARCHAR(20) NOT NULL DEFAULT 'v1',
      status ENUM('draft','finalized','paid') NOT NULL DEFAULT 'draft',
      generated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      PRIMARY KEY (id_payroll),
      UNIQUE KEY uq_user_period (id_user, period_year, period_month),
      KEY idx_period (period_year, period_month),
      CONSTRAINT fk_payroll_user FOREIGN KEY (id_user) REFERENCES users(id_user)
        ON UPDATE CASCADE ON DELETE RESTRICT
    )
  `);

  await dbPromise.query(`
    CREATE TABLE IF NOT EXISTS salary_adjustments (
      id_adjustment VARCHAR(80) NOT NULL,
      id_user VARCHAR(50) NOT NULL,
      period_year SMALLINT NOT NULL,
      period_month TINYINT NOT NULL,
      adjustment_amount DECIMAL(14,2) NOT NULL DEFAULT 0,
      note VARCHAR(255) NULL,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
      PRIMARY KEY (id_adjustment),
      UNIQUE KEY uq_salary_adj_user_period (id_user, period_year, period_month),
      KEY idx_salary_adj_period (period_year, period_month),
      CONSTRAINT fk_salary_adj_user FOREIGN KEY (id_user) REFERENCES users(id_user)
        ON UPDATE CASCADE ON DELETE RESTRICT
    )
  `);

  payrollTablesEnsured = true;
}

function findUserByIdentifierAsync(identifier) {
  return new Promise((resolve, reject) => {
    findUserByIdentifier(identifier, (err, user) => {
      if (err) return reject(err);
      resolve(user || null);
    });
  });
}

function buildPresenceSummaryForUser(user, startDate, queryEndDate, month, year, periodEndDate, calculatedUntil, callback) {
  db.query(
    `SELECT *
     FROM presence
     WHERE id_user=? AND presence_date BETWEEN ? AND ?
     ORDER BY presence_date ASC`,
    [user.id_user, startDate, queryEndDate],
    (presenceErr, presenceRows) => {
      if (presenceErr) return callback(presenceErr);

      db.query(
        `SELECT id_permission, permission_date, permission_type, current_status
         FROM permissions
         WHERE id_user=? AND permission_date BETWEEN ? AND ?
         ORDER BY permission_date ASC, created_at DESC`,
        [user.id_user, startDate, queryEndDate],
        (permissionErr, permissionRows) => {
          if (permissionErr) return callback(permissionErr);

          db.query(
            `SELECT id_overtime, overtime_date, overtime_duration, current_status
             FROM overtimes
             WHERE id_user=? AND overtime_date BETWEEN ? AND ?
             ORDER BY overtime_date ASC, created_at ASC`,
            [user.id_user, startDate, queryEndDate],
            (overtimeErr, overtimeRows) => {
              if (overtimeErr) return callback(overtimeErr);

              const presenceByDate = {};
              (presenceRows || []).forEach((row) => {
                const dateKey = toYmdDate(row.presence_date);
                if (!dateKey) return;
                presenceByDate[dateKey] = row;
              });

              const permissionByDate = {};
              (permissionRows || []).forEach((row) => {
                if (!isApprovedStatus(row.current_status)) return;
                const dateKey = toYmdDate(row.permission_date);
                if (!dateKey) return;
                if (!permissionByDate[dateKey]) {
                  permissionByDate[dateKey] = normalizePermissionType(row.permission_type);
                }
              });

              const overtimeByDate = {};
              (overtimeRows || []).forEach((row) => {
                if (!isApprovedStatus(row.current_status)) return;
                const dateKey = toYmdDate(row.overtime_date);
                if (!dateKey) return;
                if (!overtimeByDate[dateKey]) {
                  overtimeByDate[dateKey] = { hours: 0, count: 0 };
                }
                overtimeByDate[dateKey].hours += Number(row.overtime_duration || 0);
                overtimeByDate[dateKey].count += 1;
              });

              const summary = {
                kehadiran: 0,
                cuti: 0,
                izin: 0,
                sakit: 0,
                libur: 0,
                alpha: 0,
                lembur_hari: 0,
                lembur_jam: 0
              };

              const detail = [];

              if (calculatedUntil) {
                const startObj = new Date(`${startDate}T00:00:00`);
                const endObj = new Date(`${calculatedUntil}T00:00:00`);

                for (let cursor = new Date(startObj); cursor <= endObj; cursor.setDate(cursor.getDate() + 1)) {
                  const dateObj = new Date(cursor);
                  const dateLabel = toYmdDate(dateObj);
                  if (!dateLabel) continue;

                  const dayName = getDayName(dateObj);
                  const isWeekend = dayName === "Saturday" || dayName === "Sunday";
                  const presenceRow = presenceByDate[dateLabel];
                  const permissionStatus = permissionByDate[dateLabel] || "";
                  const overtimeInfo = overtimeByDate[dateLabel] || { hours: 0, count: 0 };

                  let statusText = "Alpha";
                  if (isWeekend && !presenceRow && !permissionStatus) {
                    statusText = "Libur";
                  } else if (permissionStatus) {
                    statusText = permissionStatus;
                  } else if (presenceRow) {
                    statusText = "Masuk";
                  }

                  if (statusText === "Masuk") summary.kehadiran += 1;
                  if (statusText === "Cuti") summary.cuti += 1;
                  if (statusText === "Izin") summary.izin += 1;
                  if (statusText === "Sakit") summary.sakit += 1;
                  if (statusText === "Libur") summary.libur += 1;
                  if (statusText === "Alpha") summary.alpha += 1;

                  if (overtimeInfo.hours > 0) {
                    summary.lembur_hari += 1;
                    summary.lembur_jam += overtimeInfo.hours;
                  }

                  const overtimeHours = Math.round(overtimeInfo.hours * 100) / 100;
                  const displayStatus = overtimeHours > 0
                    ? `${statusText} + Lembur ${overtimeHours} jam`
                    : statusText;

                  detail.push({
                    date: dateLabel,
                    day: dayName,
                    status: displayStatus,
                    base_status: statusText,
                    check_in_time: presenceRow ? (presenceRow.check_in_time || null) : null,
                    check_out_time: presenceRow ? (presenceRow.check_out_time || null) : null,
                    overtime_hours: overtimeHours,
                    overtime_count: overtimeInfo.count
                  });
                }
              }

              summary.lembur_jam = Math.round(summary.lembur_jam * 100) / 100;

              return callback(null, {
                period: {
                  month,
                  year,
                  start_date: startDate,
                  end_date: periodEndDate,
                  calculated_until: calculatedUntil
                },
                summary,
                detail
              });
            }
          );
        }
      );
    }
  );
}

async function generatePayrollCutoffForPeriod(monthValue, yearValue, targetUserId = "") {
  await ensurePayrollTables();

  const {
    month,
    year,
    cutoffStart,
    cutoffEnd,
    effectiveEnd,
    hasCalculableDays
  } = parsePayrollCutoffPeriod(monthValue, yearValue);

  if (!hasCalculableDays) {
    return {
      month,
      year,
      startDate: cutoffStart,
      endDate: cutoffEnd,
      calculatedUntil: null
    };
  }

  const userFilterSql = targetUserId ? "AND u.id_user=?" : "";
  const params = targetUserId
    ? [targetUserId, cutoffStart, effectiveEnd, cutoffStart, effectiveEnd]
    : [cutoffStart, effectiveEnd, cutoffStart, effectiveEnd];

  const sql = `
    WITH RECURSIVE dates AS (
      SELECT DATE('${cutoffStart}') AS dt
      UNION ALL
      SELECT DATE_ADD(dt, INTERVAL 1 DAY) FROM dates WHERE dt < DATE('${effectiveEnd}')
    ),
    users_scope AS (
      SELECT u.id_user, COALESCE(u.base_salary, 0) AS base_salary
      FROM users u
      WHERE u.is_active=1 ${userFilterSql}
    ),
    permission_expanded AS (
      SELECT
        p.id_user,
        d.dt,
        LOWER(p.permission_type) AS permission_type
      FROM permissions p
      JOIN dates d
        ON d.dt BETWEEN COALESCE(p.permission_start, p.permission_date)
                    AND COALESCE(p.permission_end, COALESCE(p.permission_start, p.permission_date))
      WHERE p.current_status='disetujui'
        AND COALESCE(p.permission_end, COALESCE(p.permission_start, p.permission_date)) >= ?
        AND COALESCE(p.permission_start, p.permission_date) <= ?
    ),
    permission_daily AS (
      SELECT id_user, dt, MIN(permission_type) AS permission_type
      FROM permission_expanded
      GROUP BY id_user, dt
    ),
    presence_days AS (
      SELECT id_user, presence_date AS dt
      FROM presence
      WHERE presence_date BETWEEN ? AND ?
      GROUP BY id_user, presence_date
    ),
    daily_status AS (
      SELECT
        u.id_user,
        d.dt,
        CASE
          WHEN pd.permission_type IS NOT NULL THEN pd.permission_type
          WHEN pr.dt IS NOT NULL THEN 'hari_kerja'
          WHEN DAYOFWEEK(d.dt) IN (1,7) THEN 'libur'
          ELSE 'alpha'
        END AS day_status
      FROM users_scope u
      CROSS JOIN dates d
      LEFT JOIN permission_daily pd ON pd.id_user=u.id_user AND pd.dt=d.dt
      LEFT JOIN presence_days pr ON pr.id_user=u.id_user AND pr.dt=d.dt
    ),
    agg AS (
      SELECT
        id_user,
        COUNT(*) AS total_days_month,
        SUM(day_status='hari_kerja') AS hari_kerja,
        SUM(day_status='cuti') AS cuti_days,
        SUM(day_status='sakit') AS sakit_days,
        SUM(day_status='izin') AS izin_days,
        SUM(day_status='libur') AS libur_days,
        SUM(day_status='alpha') AS alpha_days
      FROM daily_status
      GROUP BY id_user
    )
    SELECT
      CONCAT('PAY_', ${year}, LPAD(${month}, 2, '0'), '_', u.id_user) AS id_payroll,
      u.id_user,
      ${year} AS period_year,
      ${month} AS period_month,
      DATE('${cutoffStart}') AS period_start,
      DATE('${cutoffEnd}') AS period_end,
      a.total_days_month,
      a.hari_kerja,
      a.cuti_days,
      a.sakit_days,
      a.izin_days,
      a.libur_days,
      a.alpha_days,
      u.base_salary AS base_salary_snapshot,
      COALESCE(sa.adjustment_amount, 0) AS salary_adjustment,
      (u.base_salary + COALESCE(sa.adjustment_amount, 0)) AS base_salary_used,
      ROUND(
        0.75 * (u.base_salary + COALESCE(sa.adjustment_amount, 0))
        * ((a.hari_kerja + a.cuti_days + a.sakit_days + a.izin_days + a.libur_days) / NULLIF(a.total_days_month, 0)),
        2
      ) AS salary_75_component,
      ROUND(
        0.25 * (u.base_salary + COALESCE(sa.adjustment_amount, 0))
        * ((a.hari_kerja + a.libur_days + a.cuti_days) / NULLIF(a.total_days_month, 0)),
        2
      ) AS allowance_25_component,
      ROUND(
        (
          0.75 * (u.base_salary + COALESCE(sa.adjustment_amount, 0))
          * ((a.hari_kerja + a.cuti_days + a.sakit_days + a.izin_days + a.libur_days) / NULLIF(a.total_days_month, 0))
        ) +
        (
          0.25 * (u.base_salary + COALESCE(sa.adjustment_amount, 0))
          * ((a.hari_kerja + a.libur_days + a.cuti_days) / NULLIF(a.total_days_month, 0))
        ),
        2
      ) AS gross_salary,
      'v1' AS formula_version,
      'draft' AS status
    FROM users_scope u
    JOIN agg a ON a.id_user = u.id_user
    LEFT JOIN salary_adjustments sa
      ON sa.id_user=u.id_user AND sa.period_year=${year} AND sa.period_month=${month}
  `;

  const [calculatedRows] = await dbPromise.query(sql, params);
  if (!calculatedRows || !calculatedRows.length) {
    return {
      month,
      year,
      startDate: cutoffStart,
      endDate: cutoffEnd,
      calculatedUntil: effectiveEnd
    };
  }

  const upsertSql = `
    INSERT INTO payroll_cutoffs (
      id_payroll, id_user, period_year, period_month, period_start, period_end,
      total_days_month, hari_kerja, cuti_days, sakit_days, izin_days, libur_days, alpha_days,
      base_salary_snapshot, salary_adjustment, base_salary_used,
      salary_75_component, allowance_25_component, gross_salary,
      formula_version, status
    )
    VALUES (
      ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?,
      ?, ?, ?,
      ?, ?
    )
    ON DUPLICATE KEY UPDATE
      period_start=VALUES(period_start),
      period_end=VALUES(period_end),
      total_days_month=VALUES(total_days_month),
      hari_kerja=VALUES(hari_kerja),
      cuti_days=VALUES(cuti_days),
      sakit_days=VALUES(sakit_days),
      izin_days=VALUES(izin_days),
      libur_days=VALUES(libur_days),
      alpha_days=VALUES(alpha_days),
      base_salary_snapshot=VALUES(base_salary_snapshot),
      salary_adjustment=VALUES(salary_adjustment),
      base_salary_used=VALUES(base_salary_used),
      salary_75_component=VALUES(salary_75_component),
      allowance_25_component=VALUES(allowance_25_component),
      gross_salary=VALUES(gross_salary),
      formula_version=VALUES(formula_version),
      status=VALUES(status)
  `;

  const conn = await dbPromise.getConnection();
  try {
    await conn.beginTransaction();
    for (const r of calculatedRows) {
      await conn.query(upsertSql, [
        r.id_payroll, r.id_user, r.period_year, r.period_month, r.period_start, r.period_end,
        r.total_days_month, r.hari_kerja, r.cuti_days, r.sakit_days, r.izin_days, r.libur_days, r.alpha_days,
        r.base_salary_snapshot, r.salary_adjustment, r.base_salary_used,
        r.salary_75_component, r.allowance_25_component, r.gross_salary,
        r.formula_version, r.status
      ]);
    }
    await conn.commit();
  } catch (e) {
    await conn.rollback();
    throw e;
  } finally {
    conn.release();
  }

  return {
    month,
    year,
    startDate: cutoffStart,
    endDate: cutoffEnd,
    calculatedUntil: effectiveEnd
  };
}

function toYmdDate(value) {
  if (!value) return "";

  if (value instanceof Date && !Number.isNaN(value.getTime())) {
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone: APP_TIMEZONE,
      year: "numeric",
      month: "2-digit",
      day: "2-digit"
    }).formatToParts(value);
    const map = Object.fromEntries(
      parts.filter((p) => p.type !== "literal").map((p) => [p.type, p.value])
    );
    return `${map.year}-${map.month}-${map.day}`;
  }

  const raw = String(value).trim();
  if (!raw) return "";

  const isoMatch = raw.match(/^(\d{4})-(\d{1,2})-(\d{1,2})/);
  if (isoMatch) {
    const y = isoMatch[1];
    const m = String(isoMatch[2]).padStart(2, "0");
    const d = String(isoMatch[3]).padStart(2, "0");
    return `${y}-${m}-${d}`;
  }

  const legacyMatch = raw.match(/^(\d{1,2})[\/-](\d{1,2})[\/-](\d{4})$/);
  if (legacyMatch) {
    const d = String(legacyMatch[1]).padStart(2, "0");
    const m = String(legacyMatch[2]).padStart(2, "0");
    const y = legacyMatch[3];
    return `${y}-${m}-${d}`;
  }

  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return "";
  return toYmdDate(parsed);
}

function toHmTime(value) {
  const raw = String(value || "").trim();
  if (!raw) return "";

  const hhmm = raw.match(/^(\d{1,2}):(\d{2})/);
  if (hhmm) {
    return `${String(hhmm[1]).padStart(2, "0")}:${hhmm[2]}`;
  }

  return raw.slice(0, 5);
}

function toUiApproval(statusValue) {
  const v = String(statusValue || "").toLowerCase();
  if (v === "disetujui") return "Disetujui";
  if (v === "ditolak") return "Ditolak";
  return "Belum Disetujui";
}

function toDbApproval(statusValue) {
  const v = String(statusValue || "").toLowerCase();
  if (v === "disetujui") return "disetujui";
  if (v === "ditolak") return "ditolak";
  return "menunggu";
}

function isApprovedStatus(statusValue) {
  const v = String(statusValue || "").trim().toLowerCase();
  return v === "disetujui" || v === "approved";
}

function normalizePermissionType(permissionType) {
  const v = String(permissionType || "").trim().toLowerCase();
  if (v === "cuti") return "Cuti";
  if (v === "izin") return "Izin";
  if (v === "sakit") return "Sakit";
  return "Izin";
}

function getAnnualLeaveBalance(idUser, year, callback) {
  const annualQuota = 12;
  const y = Number(year);
  if (!idUser || !Number.isFinite(y) || y < 2000) {
    return callback(null, { annual_quota: annualQuota, used_days: 0, remaining_days: annualQuota });
  }

  const yearStart = `${y}-01-01`;
  const yearEnd = `${y}-12-31`;

  db.query(
    `SELECT
       COALESCE(SUM(
         CASE
           WHEN permission_duration IS NOT NULL AND permission_duration > 0 THEN permission_duration
           WHEN permission_start IS NOT NULL AND permission_end IS NOT NULL THEN (DATEDIFF(permission_end, permission_start) + 1)
           ELSE 1
         END
       ), 0) AS used_days
     FROM permissions
     WHERE id_user=?
       AND LOWER(permission_type)='cuti'
       AND permission_date BETWEEN ? AND ?`,
    [idUser, yearStart, yearEnd],
    (err, rows) => {
      if (err) return callback(err);
      const usedDays = Math.max(0, Number((rows && rows[0] && rows[0].used_days) || 0));
      const remainingDays = Math.max(0, annualQuota - usedDays);
      return callback(null, {
        annual_quota: annualQuota,
        used_days: usedDays,
        remaining_days: remainingDays
      });
    }
  );
}

function logApiError(scope, err, extra = {}) {
  console.error(`[${scope}] FAILED`);
  if (Object.keys(extra).length) {
    console.error(`[${scope}] CONTEXT:`, extra);
  }
  console.error(`[${scope}] ERROR:`, {
    code: err && err.code,
    errno: err && err.errno,
    sqlState: err && err.sqlState,
    sqlMessage: err && err.sqlMessage,
    message: err && err.message
  });
}

function findUserByIdUser(idUser, callback) {
  db.query(
    `SELECT id_user, role_access, id_team
     FROM users
     WHERE id_user=?
     LIMIT 1`,
    [idUser],
    (err, rows) => {
      if (err) return callback(err);
      callback(null, rows && rows[0] ? rows[0] : null);
    }
  );
}

function isApproverRole(roleAccess) {
  const role = String(roleAccess || "").toLowerCase();
  return role === "leader" || role === "admin";
}

function haversineDistanceMeters(lat1, lon1, lat2, lon2) {
  const toRad = (deg) => (deg * Math.PI) / 180;
  const R = 6371000;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2
    + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

let cachedAreaGeoConfig = null;
function getAreaGeoConfig(callback) {
  if (cachedAreaGeoConfig) return callback(null, cachedAreaGeoConfig);

  db.query("SHOW COLUMNS FROM areas", (err, rows) => {
    if (err) return callback(err);

    const names = new Set((rows || []).map((r) => String(r.Field || "").toLowerCase()));

    const pick = (candidates) => {
      for (const c of candidates) {
        if (names.has(c)) return c;
      }
      return null;
    };

    const latCol = pick([
      "center_lat",
      "area_lat",
      "area_latitude",
      "latitude",
      "lat"
    ]);
    const lngCol = pick([
      "center_lng",
      "center_long",
      "area_lng",
      "area_longitude",
      "longitude",
      "lng",
      "long"
    ]);
    const radiusCol = pick([
      "radius_m",
      "radius_meter",
      "radius_meters",
      "area_radius",
      "geofence_radius",
      "radius",
      "max_radius_m"
    ]);

    if (!latCol || !lngCol || !radiusCol) {
      return callback(null, null);
    }

    cachedAreaGeoConfig = { latCol, lngCol, radiusCol };
    return callback(null, cachedAreaGeoConfig);
  });
}

let cachedTeamParentColumn = null;
function getTeamParentColumn(callback) {
  if (cachedTeamParentColumn) return callback(null, cachedTeamParentColumn);

  db.query(
    "SHOW COLUMNS FROM teams LIKE 'id_parent'",
    (err, rows) => {
      if (err) return callback(err);
      db.query(
        "SHOW COLUMNS FROM teams LIKE 'parent_id'",
        (err2, rows2) => {
          if (err2) return callback(err2);
          const hasIdParent = Boolean(rows && rows.length);
          const hasParentId = Boolean(rows2 && rows2.length);

          if (hasIdParent && !hasParentId) {
            cachedTeamParentColumn = "id_parent";
            return callback(null, cachedTeamParentColumn);
          }

          if (!hasIdParent && hasParentId) {
            cachedTeamParentColumn = "parent_id";
            return callback(null, cachedTeamParentColumn);
          }

          if (!hasIdParent && !hasParentId) {
            cachedTeamParentColumn = "id_parent";
            return callback(null, cachedTeamParentColumn);
          }

          db.query(
            `SELECT
               SUM(CASE WHEN id_parent IS NOT NULL AND id_parent <> '' THEN 1 ELSE 0 END) AS id_parent_filled,
               SUM(CASE WHEN parent_id IS NOT NULL AND parent_id <> '' THEN 1 ELSE 0 END) AS parent_id_filled
             FROM teams`,
            (err3, statsRows) => {
              if (err3) return callback(err3);

              const stats = (statsRows && statsRows[0]) || {};
              const idParentFilled = Number(stats.id_parent_filled || 0);
              const parentIdFilled = Number(stats.parent_id_filled || 0);

              cachedTeamParentColumn = parentIdFilled > idParentFilled ? "parent_id" : "id_parent";
              return callback(null, cachedTeamParentColumn);
            }
          );
        }
      );
    }
  );
}

// no cache
app.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});

app.use(authApiMiddleware);

// ======================
// UPLOAD SETUP
// ======================
const uploadDir = path.join(__dirname, "uploads");
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);

const storage = multer.diskStorage({
  destination: uploadDir,
  filename: (req, file, cb) => cb(null, Date.now() + ".jpg")
});
const upload = multer({ storage });

function moveUploadedFileIfNeeded(file, destinationPath, callback) {
  if (!file || !destinationPath) return callback(null);
  fs.rename(file.path, destinationPath, callback);
}

// ======================
// LOGIN
// ======================
app.post("/login", (req, res) => {
  const { id_number, password } = req.body;
  const loginId = String(id_number || "").trim();
  const passText = String(password || "");
  const attempt = getLoginAttempt(loginId);

  if (attempt.state && attempt.state.blockedUntil && attempt.state.blockedUntil > Date.now()) {
    const waitMinutes = getWaitMinutes(attempt.state.blockedUntil);
    return res.status(429).json({
      message: `Login ditahan 15 menit karena 3x gagal. Coba lagi dalam ${waitMinutes} menit.`
    });
  }

  db.query(
    "SELECT * FROM users WHERE BINARY NIP=? LIMIT 1",
    [loginId],
    (err, results) => {
      if (err) return res.status(500).json(err);
      if (!results.length) {
        const fail = markLoginFailed(loginId);
        if (fail.blocked) {
          return res.status(429).json({ message: "Login ditahan 15 menit karena 3x gagal." });
        }
        return res.status(401).json({
          message: `Login gagal. Sisa percobaan: ${fail.remainingAttempts}`
        });
      }

      const user = results[0];
      const storedPassword = String(user.password || "");
      const isValidPassword = verifyPassword(passText, storedPassword);
      if (!isValidPassword) {
        const fail = markLoginFailed(loginId);
        if (fail.blocked) {
          return res.status(429).json({ message: "Login ditahan 15 menit karena 3x gagal." });
        }
        return res.status(401).json({
          message: `Login gagal. Sisa percobaan: ${fail.remainingAttempts}`
        });
      }

      const sessionToken = createSession(user.id_user);
      setSessionCookie(res, sessionToken);
      clearLoginAttempt(loginId);

      res.json({
        user: {
          id: user.id_user,
          id_number: user.NIP,
          name: user.name,
          role: user.role_access
        }
      });
    }
  );
});

app.post("/logout", (req, res) => {
  const cookies = parseCookies(req);
  const token = String(cookies[SESSION_COOKIE_NAME] || "");
  if (token) clearSessionByToken(token);
  clearSessionCookie(res);
  return res.json({ message: "Logout berhasil" });
});

app.get("/session/ping", (req, res) => {
  return res.json({
    ok: true,
    user_id: req.session ? req.session.userId : null,
    now: new Date().toISOString()
  });
});

// ======================
// USERS (untuk dropdown teamwork)
// ======================
app.get("/users", (req, res) => {
  db.query(
    `SELECT
       u.id_user AS id,
       u.NIP AS id_number,
       u.name,
       u.role_access,
       u.position,
       u.id_team,
       u.id_area,
       t.team_name,
       a.area_name
     FROM users u
     LEFT JOIN teams t ON u.id_team = t.id_team
     LEFT JOIN areas a ON u.id_area = a.id_area`,
    (err, result) => {
      if (err) {
        console.error("ERROR USERS:", err);
        return res.status(500).json(err);
      }
      console.log("USERS:", result);
      res.json(result);
    }
  );
});

// ======================
// MASTER TEAMS
// ======================
app.get("/teams", (req, res) => {
  db.query(
    `SELECT id_team, team_name, id_area
     FROM teams
     ORDER BY team_name ASC`,
    (err, rows) => {
      if (err) return res.status(500).json(err);
      res.json(rows || []);
    }
  );
});

// ======================
// MASTER AREAS
// ======================
app.get("/areas", (req, res) => {
  db.query(
    `SELECT id_area, area_name
     FROM areas
     ORDER BY area_name ASC`,
    (err, rows) => {
      if (err) return res.status(500).json(err);
      res.json(rows || []);
    }
  );
});

// ======================
// STATUS ABSENSI
// ======================
app.get("/presence/status/:id_number", (req, res) => {

  const idNumber = String(req.params.id_number || "").trim();
  const today = getJakartaDate();

  findUserByIdentifier(idNumber, (err, user) => {
    if (err) return res.status(500).json(err);
    if (!user) return res.json({ status: "none" });

    db.query(
      `SELECT check_in_time, check_out_time 
       FROM presence 
       WHERE id_user=? AND presence_date=? LIMIT 1`,
      [user.id_user, today],
      (err2, pres) => {
        if (err2) return res.status(500).json(err2);
        if (!pres.length) return res.json({ status: "none" });
        if (!pres[0].check_out_time) return res.json({ status: "checkin" });
        return res.json({ status: "done" });
      }
    );
  });
});

// ======================
// CHECK IN + VALIDASI SHIFT
// ======================
app.post("/absen", upload.single("photo"), (req, res) => {

  const { user_id, latitude, longitude } = req.body;
  const today = getJakartaDate();
  const checkInTime = getJakartaTime();
  const checkInDateTime = getJakartaDateTime();

  findUserByIdentifier(String(user_id || "").trim(), (err, user) => {
      if (err) return res.status(500).json(err);
      if (!user) return res.status(400).json({ message: "User tidak ditemukan" });
      if (!req.file) return res.status(400).json({ message: "Foto wajib diupload" });

      const userLat = Number(latitude);
      const userLng = Number(longitude);
      if (!Number.isFinite(userLat) || !Number.isFinite(userLng)) {
        return res.status(400).json({ message: "Lokasi GPS tidak valid" });
      }

      if (!user.id_area) {
        return res.status(403).json({ message: "Akun belum di-assign ke area kerja" });
      }

      getAreaGeoConfig((geoCfgErr, geoCfg) => {
        if (geoCfgErr) return res.status(500).json(geoCfgErr);
        if (!geoCfg) {
          return res.status(500).json({
            message: "Konfigurasi geofence area belum lengkap (kolom latitude/longitude/radius)"
          });
        }

        db.query(
          `SELECT area_name, ${geoCfg.latCol} AS area_lat, ${geoCfg.lngCol} AS area_lng, ${geoCfg.radiusCol} AS area_radius
           FROM areas
           WHERE id_area=?
           LIMIT 1`,
          [user.id_area],
          (areaErr, areaRows) => {
            if (areaErr) return res.status(500).json(areaErr);
            if (!areaRows || !areaRows.length) {
              return res.status(403).json({ message: "Area kerja user tidak ditemukan" });
            }

            const area = areaRows[0];
            const areaLat = Number(area.area_lat);
            const areaLng = Number(area.area_lng);
            const areaRadius = Number(area.area_radius);

            if (!Number.isFinite(areaLat) || !Number.isFinite(areaLng) || !Number.isFinite(areaRadius) || areaRadius <= 0) {
              return res.status(500).json({
                message: "Koordinat/radius area belum valid. Hubungi admin untuk set geofence area."
              });
            }

            const distanceM = haversineDistanceMeters(userLat, userLng, areaLat, areaLng);
            if (distanceM > areaRadius) {
              return res.status(403).json({
                message: `Di luar area check-in (${Math.round(distanceM)}m dari ${area.area_name || "area"}, batas ${Math.round(areaRadius)}m)`
              });
            }

            console.log("[CHECKIN GEO]", {
              user_id: user.id_user,
              id_area: user.id_area,
              area_name: area.area_name,
              lat_col: geoCfg.latCol,
              lng_col: geoCfg.lngCol,
              radius_col: geoCfg.radiusCol,
              user_lat: userLat,
              user_lng: userLng,
              area_lat: areaLat,
              area_lng: areaLng,
              area_radius: areaRadius,
              distance_m: Math.round(distanceM)
            });

            // ======================
            // VALIDASI SHIFT
            // ======================
            db.query(
              "SELECT shift_start FROM shifts WHERE id_user=? AND shift_date=?",
              [user.id_user, today],
              (errShift, shiftRes) => {

                if (errShift) return res.status(500).json(errShift);

                if (shiftRes.length > 0) {

                  const shiftStart = String(shiftRes[0].shift_start || "");

                  const [h, m] = shiftStart.split(":");
                  const shiftMinutes = parseInt(h) * 60 + parseInt(m);

                  const [nowHour, nowMinute] = checkInTime.split(":");
                  const nowMinutes = parseInt(nowHour) * 60 + parseInt(nowMinute);

                  if (nowMinutes < (shiftMinutes - 120)) {
                    return res.status(400).json({
                      message: "Terlalu awal untuk check-in"
                    });
                  }
                }

                // ======================
                // CEK DUPLIKAT
                // ======================
                db.query(
                  "SELECT id_presence FROM presence WHERE id_user=? AND presence_date=?",
                  [user.id_user, today],
                  (err2, pres) => {

                    if (err2) return res.status(500).json(err2);

                    if (pres.length > 0) {
                      return res.status(400).json({ message: "Sudah check-in" });
                    }

                    const fileName = `${user_id}_${today}_${checkInTime.replace(/:/g, "-")}.jpg`;
                    moveUploadedFileIfNeeded(req.file, path.join(uploadDir, fileName), (renameErr) => {
                      if (renameErr) return res.status(500).json(renameErr);

                      db.query(
                        `INSERT INTO presence 
                        (id_presence, id_user, presence_date, check_in_time, latitude, longitude, photo_in_path, status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
                        [
                          makeId("PRS"),
                          user.id_user,
                          today,
                          checkInDateTime,
                          userLat,
                          userLng,
                          fileName,
                          "present"
                        ],
                        (insertErr) => {
                          if (insertErr) return res.status(500).json(insertErr);
                          return res.json({
                            message: "Check-in berhasil",
                            geofence: {
                              distance_m: Math.round(distanceM),
                              radius_m: Math.round(areaRadius),
                              area_name: area.area_name || null
                            }
                          });
                        }
                      );
                    });
                  }
                );
              }
            );
          }
        );
      });
    });
});

// ======================
// CHECK OUT
// ======================
app.post("/checkout", upload.single("photo"), (req, res) => {

  const { user_id } = req.body;
  const today = getJakartaDate();
  const checkOutClock = getJakartaTime();
  const checkOutTime = getJakartaDateTime();

  findUserByIdentifier(String(user_id || "").trim(), (err, user) => {
      if (err) return res.status(500).json(err);
      if (!user) return res.status(400).json({ message: "User tidak ditemukan" });
      if (!req.file) return res.status(400).json({ message: "Foto wajib diupload untuk check-out" });

      db.query(
        `SELECT id_presence, check_out_time
         FROM presence
         WHERE id_user=? AND presence_date=?
         LIMIT 1`,
        [user.id_user, today],
        (presErr, presRows) => {
          if (presErr) return res.status(500).json(presErr);
          if (!presRows || !presRows.length) {
            return res.status(400).json({ message: "Belum check-in hari ini" });
          }
          if (presRows[0].check_out_time) {
            return res.status(400).json({ message: "Sudah check-out hari ini" });
          }

          const fileName = `${user_id}_${today}_out_${checkOutClock.replace(/:/g, "-")}.jpg`;
          moveUploadedFileIfNeeded(req.file, path.join(uploadDir, fileName), (renameErr) => {
            if (renameErr) return res.status(500).json(renameErr);

            db.query(
              `UPDATE presence 
               SET check_out_time=?, photo_out_path=?
               WHERE id_presence=?`,
              [checkOutTime, fileName, presRows[0].id_presence],
              (updateErr) => {
                if (updateErr) return res.status(500).json(updateErr);
                return res.json({ message: "Check-out berhasil" });
              }
            );
          });
        }
      );
    });
});

// ======================
// SHIFT CREATE
// ======================
app.post("/shift", (req, res) => {

  const { user_id, shift_date, shift_start, shift_end, leader_id } = req.body;

  db.query(
    `INSERT INTO shifts 
    (id_shift, id_user, shift_date, shift_start, shift_end, created_by)
    VALUES (?, ?, ?, ?, ?, ?)`,
    [makeId("SFT"), user_id, shift_date, shift_start, shift_end, leader_id || null],
    (err) => {

      if (err) return res.status(500).json(err);

      res.json({ message: "Shift berhasil disimpan" });
    }
  );
});

// ======================
// SHIFT LIST
// ======================
app.get("/shift/:date", (req, res) => {

  db.query(
    `SELECT 
       s.id_shift AS id,
       s.id_user AS user_id,
       s.shift_date,
       s.shift_start,
       s.shift_end,
       s.created_by,
       u.name
     FROM shifts s
     JOIN users u ON s.id_user = u.id_user
     WHERE shift_date=?`,
    [req.params.date],
    (err, result) => {

      if (err) return res.status(500).json(err);

      res.json(result);
    }
  );
});

// ======================
// SHIFT UPDATE
// ======================
app.put("/shift/:id", (req, res) => {

  const { user_id, shift_date, shift_start, shift_end, leader_id } = req.body;

  db.query(
    `UPDATE shifts
     SET id_user=?, shift_date=?, shift_start=?, shift_end=?, created_by=?
     WHERE id_shift=?`,
    [user_id, shift_date, shift_start, shift_end, leader_id, req.params.id],
    (err, result) => {

      if (err) return res.status(500).json(err);
      if (!result.affectedRows) {
        return res.status(404).json({ message: "Shift tidak ditemukan" });
      }

      res.json({ message: "Shift berhasil diupdate" });
    }
  );
});

// ======================
// SHIFT DELETE
// ======================
app.delete("/shift/:id", (req, res) => {

  db.query(
    "DELETE FROM shifts WHERE id_shift=?",
    [req.params.id],
    (err, result) => {

      if (err) return res.status(500).json(err);
      if (!result.affectedRows) {
        return res.status(404).json({ message: "Shift tidak ditemukan" });
      }

      res.json({ message: "Shift berhasil dihapus" });
    }
  );
});

// ======================
// PERMISSION LEAVE (CRUD)
// ======================
app.get("/permissions/:id_number", (req, res) => {
  const { month, year, startDate, endDate } = parseMonthYear(req.query.month, req.query.year);

  findUserByIdentifier(String(req.params.id_number || "").trim(), (userErr, user) => {
    if (userErr) return res.status(500).json(userErr);
    if (!user) return res.status(404).json({ message: "User tidak ditemukan" });

    db.query(
      `SELECT *
       FROM permissions
       WHERE id_user=? AND permission_date BETWEEN ? AND ?
       ORDER BY permission_date ASC, created_at ASC`,
      [user.id_user, startDate, endDate],
      (err, rows) => {
        if (err) return res.status(500).json(err);

        const mapped = (rows || []).map((row) => ({
          id: row.id_permission,
          type: row.permission_type ? `${row.permission_type}`.charAt(0).toUpperCase() + `${row.permission_type}`.slice(1) : "Izin",
          description: row.permission_desc || "",
          request_date: toYmdDate(row.permission_date),
          start: toYmdDate(row.permission_start),
          end: toYmdDate(row.permission_end),
          duration: Number(row.permission_duration || 0),
          approval: toUiApproval(row.current_status),
          attachment_path: row.attachment_path || ""
        }));

        res.json({ month, year, rows: mapped });
      }
    );
  });
});

app.post("/permissions", upload.single("attachment"), (req, res) => {
  const { user_id, permission_type, permission_desc, permission_date, permission_start, permission_end, permission_duration } = req.body;
  findUserByIdentifier(String(user_id || "").trim(), (userErr, user) => {
    if (userErr) {
      logApiError("POST /permissions findUser", userErr, { user_id });
      return res.status(500).json(userErr);
    }
    if (!user) return res.status(400).json({ message: "User tidak ditemukan" });

    const idPermission = makeId("PRM");
    const type = String(permission_type || "").toLowerCase() || "izin";
    const fileName = req.file ? `${idPermission}_${Date.now()}.jpg` : null;
    moveUploadedFileIfNeeded(req.file, fileName ? path.join(uploadDir, fileName) : null, (renameErr) => {
      if (renameErr) return res.status(500).json(renameErr);

      db.query(
        `SELECT id_permission
         FROM permissions
         WHERE id_user=? AND permission_date=?
         LIMIT 1`,
        [user.id_user, permission_date],
        (dupErr, dupRows) => {
          if (dupErr) {
            logApiError("POST /permissions duplicate-check", dupErr, {
              id_user: user.id_user,
              permission_date
            });
            return res.status(500).json(dupErr);
          }

          if (dupRows && dupRows.length) {
            return res.status(400).json({
              message: "Pengajuan permission di tanggal yang sama sudah ada"
            });
          }

          db.query(
            `INSERT INTO permissions
             (id_permission, id_user, permission_type, permission_desc, permission_date, permission_start, permission_end, permission_duration, current_status, attachment_path)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              idPermission,
              user.id_user,
              type,
              permission_desc || "",
              permission_date,
              permission_start || null,
              permission_end || null,
              permission_duration || 0,
              "menunggu",
              fileName
            ],
            (err) => {
              if (err) {
                logApiError("POST /permissions insert", err, {
                  idPermission,
                  id_user: user.id_user,
                  permission_type: type,
                  permission_date
                });
                return res.status(500).json(err);
              }
              return res.json({ message: "Permission berhasil disimpan", id: idPermission });
            }
          );
        }
      );
    });
  });
});

app.put("/permissions/:id", upload.single("attachment"), (req, res) => {
  const { permission_type, permission_desc, permission_date, permission_start, permission_end, permission_duration } = req.body;
  const type = String(permission_type || "").toLowerCase() || "izin";
  const nextAttachment = req.file ? `${req.params.id}_${Date.now()}.jpg` : null;

  const baseSql = `
    UPDATE permissions
    SET permission_type=?, permission_desc=?, permission_date=?, permission_start=?, permission_end=?, permission_duration=?`;
  const extraSql = req.file ? ", attachment_path=?" : "";
  const whereSql = " WHERE id_permission=?";
  const params = [
    type,
    permission_desc || "",
    permission_date,
    permission_start || null,
    permission_end || null,
    permission_duration || 0
  ];

  if (req.file) params.push(nextAttachment);
  params.push(req.params.id);

  moveUploadedFileIfNeeded(req.file, nextAttachment ? path.join(uploadDir, nextAttachment) : null, (renameErr) => {
    if (renameErr) return res.status(500).json(renameErr);

    db.query(
      `SELECT id_user
       FROM permissions
       WHERE id_permission=?
       LIMIT 1`,
      [req.params.id],
      (findErr, found) => {
        if (findErr) return res.status(500).json(findErr);
        if (!found || !found.length) return res.status(404).json({ message: "Permission tidak ditemukan" });

        const currentUserId = found[0].id_user;

        db.query(
          `SELECT id_permission
           FROM permissions
           WHERE id_user=? AND permission_date=? AND id_permission<>?
           LIMIT 1`,
          [currentUserId, permission_date, req.params.id],
          (dupErr, dupRows) => {
            if (dupErr) return res.status(500).json(dupErr);
            if (dupRows && dupRows.length) {
              return res.status(400).json({
                message: "Pengajuan permission di tanggal yang sama sudah ada"
              });
            }

            db.query(baseSql + extraSql + whereSql, params, (err, result) => {
              if (err) return res.status(500).json(err);
              if (!result.affectedRows) return res.status(404).json({ message: "Permission tidak ditemukan" });
              return res.json({ message: "Permission berhasil diupdate" });
            });
          }
        );
      }
    );
  });
});

app.delete("/permissions/:id", (req, res) => {
  db.query(
    "DELETE FROM permissions WHERE id_permission=?",
    [req.params.id],
    (err, result) => {
      if (err) return res.status(500).json(err);
      if (!result.affectedRows) return res.status(404).json({ message: "Permission tidak ditemukan" });
      return res.json({ message: "Permission berhasil dihapus" });
    }
  );
});

// ======================
// OVERTIME (CRUD)
// ======================
app.get("/overtimes/:id_number", (req, res) => {
  const { month, year, startDate, endDate } = parseMonthYear(req.query.month, req.query.year);

  findUserByIdentifier(String(req.params.id_number || "").trim(), (userErr, user) => {
    if (userErr) {
      logApiError("GET /overtimes/:id_number findUser", userErr, {
        id_number: req.params.id_number
      });
      return res.status(500).json(userErr);
    }
    if (!user) return res.status(404).json({ message: "User tidak ditemukan" });

    db.query(
      `SELECT *
       FROM overtimes
       WHERE id_user=? AND overtime_date BETWEEN ? AND ?
       ORDER BY overtime_date ASC, created_at ASC`,
      [user.id_user, startDate, endDate],
      (err, rows) => {
        if (err) {
          logApiError("GET /overtimes/:id_number list", err, {
            id_user: user.id_user,
            startDate,
            endDate
          });
          return res.status(500).json(err);
        }

        const mapped = (rows || []).map((row) => ({
          id: row.id_overtime,
          date: toYmdDate(row.overtime_date),
          description: row.overtime_desc || "",
          start: toHmTime(row.overtime_start),
          end: toHmTime(row.overtime_end),
          duration: Number(row.overtime_duration || 0),
          approval: toUiApproval(row.current_status)
        }));

        res.json({ month, year, rows: mapped });
      }
    );
  });
});

app.post("/overtimes", (req, res) => {
  const { user_id, overtime_date, overtime_desc, overtime_start, overtime_end, overtime_duration } = req.body;
  findUserByIdentifier(String(user_id || "").trim(), (userErr, user) => {
    if (userErr) {
      logApiError("POST /overtimes findUser", userErr, { user_id });
      return res.status(500).json(userErr);
    }
    if (!user) return res.status(400).json({ message: "User tidak ditemukan" });

    const idOvertime = makeId("OVT");

    db.query(
      `SELECT id_overtime
       FROM overtimes
       WHERE id_user=? AND overtime_date=?
       LIMIT 1`,
      [user.id_user, overtime_date],
      (dupErr, dupRows) => {
        if (dupErr) {
          logApiError("POST /overtimes duplicate-check", dupErr, {
            id_user: user.id_user,
            overtime_date
          });
          return res.status(500).json(dupErr);
        }

        if (dupRows && dupRows.length) {
          return res.status(400).json({
            message: "Pengajuan overtime di tanggal yang sama sudah ada"
          });
        }

        db.query(
          `INSERT INTO overtimes
           (id_overtime, id_user, overtime_date, overtime_desc, overtime_start, overtime_end, overtime_duration, current_status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            idOvertime,
            user.id_user,
            overtime_date,
            overtime_desc || "",
            overtime_start,
            overtime_end,
            overtime_duration || 0,
            "menunggu"
          ],
          (err) => {
            if (err) {
              logApiError("POST /overtimes insert", err, {
                idOvertime,
                id_user: user.id_user,
                overtime_date,
                overtime_start,
                overtime_end,
                overtime_duration
              });
              return res.status(500).json(err);
            }
            return res.json({ message: "Overtime berhasil disimpan", id: idOvertime });
          }
        );
      }
    );
  });
});

app.put("/overtimes/:id", (req, res) => {
  const { overtime_date, overtime_desc, overtime_start, overtime_end, overtime_duration } = req.body;

  db.query(
    `SELECT id_user
     FROM overtimes
     WHERE id_overtime=?
     LIMIT 1`,
    [req.params.id],
    (findErr, found) => {
      if (findErr) return res.status(500).json(findErr);
      if (!found || !found.length) return res.status(404).json({ message: "Overtime tidak ditemukan" });

      const currentUserId = found[0].id_user;
      db.query(
        `SELECT id_overtime
         FROM overtimes
         WHERE id_user=? AND overtime_date=? AND id_overtime<>?
         LIMIT 1`,
        [currentUserId, overtime_date, req.params.id],
        (dupErr, dupRows) => {
          if (dupErr) return res.status(500).json(dupErr);
          if (dupRows && dupRows.length) {
            return res.status(400).json({
              message: "Pengajuan overtime di tanggal yang sama sudah ada"
            });
          }

          db.query(
            `UPDATE overtimes
             SET overtime_date=?, overtime_desc=?, overtime_start=?, overtime_end=?, overtime_duration=?
             WHERE id_overtime=?`,
            [overtime_date, overtime_desc || "", overtime_start, overtime_end, overtime_duration || 0, req.params.id],
            (err, result) => {
              if (err) {
                logApiError("PUT /overtimes/:id update", err, {
                  id_overtime: req.params.id,
                  overtime_date,
                  overtime_start,
                  overtime_end,
                  overtime_duration
                });
                return res.status(500).json(err);
              }
              if (!result.affectedRows) return res.status(404).json({ message: "Overtime tidak ditemukan" });
              return res.json({ message: "Overtime berhasil diupdate" });
            }
          );
        }
      );
    }
  );
});

app.delete("/overtimes/:id", (req, res) => {
  db.query(
    "DELETE FROM overtimes WHERE id_overtime=?",
    [req.params.id],
    (err, result) => {
      if (err) return res.status(500).json(err);
      if (!result.affectedRows) return res.status(404).json({ message: "Overtime tidak ditemukan" });
      return res.json({ message: "Overtime berhasil dihapus" });
    }
  );
});

// ======================
// APPROVALS (LEADER/ADMIN VIEW)
// ======================
app.get("/debug/approval-scope", (req, res) => {
  const actorId = String(req.query.actor_id || "").trim();
  const areaId = String(req.query.area_id || "all").trim();
  const { month, year, startDate, endDate } = parseMonthYear(req.query.month, req.query.year);

  if (!actorId) {
    return res.status(400).json({ message: "actor_id wajib diisi" });
  }

  getTeamParentColumn((colErr, parentCol) => {
    if (colErr) return res.status(500).json(colErr);

    findUserByIdUser(actorId, (actorErr, actor) => {
      if (actorErr) return res.status(500).json(actorErr);
      if (!actor) return res.status(404).json({ message: "Actor tidak ditemukan" });

      const actorTeamId = String(actor.id_team || "");
      const canApprove = isApproverRole(actor.role_access);

      db.query(
        `SELECT id_team, team_name
         FROM teams
         WHERE ${parentCol}=?`,
        [actorTeamId],
        (teamErr, childTeams) => {
          if (teamErr) return res.status(500).json(teamErr);

          db.query(
            `SELECT u.id_user, u.NIP, u.name, u.role_access, u.id_team, a.area_name
             FROM users u
             LEFT JOIN areas a ON u.id_area=a.id_area
             JOIN teams t ON u.id_team=t.id_team
             WHERE u.role_access IN ('staff','leader')
               AND t.${parentCol}=?
               AND (?='all' OR u.id_area=?)`,
            [actorTeamId, areaId, areaId],
            (staffErr, scopedStaff) => {
              if (staffErr) return res.status(500).json(staffErr);

              db.query(
                `SELECT COUNT(*) AS total
                 FROM permissions p
                 JOIN users u ON p.id_user=u.id_user
                 JOIN teams t ON u.id_team=t.id_team
                 WHERE p.permission_date BETWEEN ? AND ?
                   AND u.role_access='staff'
                   AND t.${parentCol}=?
                   AND (?='all' OR u.id_area=?)`,
                [startDate, endDate, actorTeamId, areaId, areaId],
                (permErr, permCountRows) => {
                  if (permErr) return res.status(500).json(permErr);

                  db.query(
                    `SELECT COUNT(*) AS total
                     FROM overtimes o
                     JOIN users u ON o.id_user=u.id_user
                     JOIN teams t ON u.id_team=t.id_team
                     WHERE o.overtime_date BETWEEN ? AND ?
                       AND u.role_access='staff'
                       AND t.${parentCol}=?
                       AND (?='all' OR u.id_area=?)`,
                    [startDate, endDate, actorTeamId, areaId, areaId],
                    (otErr, overtimeCountRows) => {
                      if (otErr) return res.status(500).json(otErr);

                      const permissionTotal = Number((permCountRows && permCountRows[0] && permCountRows[0].total) || 0);
                      const overtimeTotal = Number((overtimeCountRows && overtimeCountRows[0] && overtimeCountRows[0].total) || 0);

                      res.json({
                        actor: {
                          id_user: actor.id_user,
                          role_access: actor.role_access,
                          id_team: actor.id_team,
                          can_approve: canApprove
                        },
                        debug_scope: {
                          team_parent_column: parentCol,
                          area_id: areaId,
                          month,
                          year,
                          start_date: startDate,
                          end_date: endDate
                        },
                        child_teams: childTeams || [],
                        scoped_staff_count: (scopedStaff || []).length,
                        scoped_staff_preview: (scopedStaff || []).slice(0, 20),
                        approvals_count: {
                          permissions: permissionTotal,
                          overtimes: overtimeTotal
                        },
                        notes: canApprove
                          ? "Actor role valid. Jika data tetap kosong, cek relasi users.id_team -> teams.parent dan filter area/periode."
                          : "Actor bukan leader/admin, sehingga endpoint approvals normal akan return 403."
                      });
                    }
                  );
                }
              );
            }
          );
        }
      );
    });
  });
});

app.get("/approvals/permissions", (req, res) => {
  const { month, year, startDate, endDate } = parseMonthYear(req.query.month, req.query.year);
  const areaId = String(req.query.area_id || "all").trim();
  const actorId = String(req.query.actor_id || "").trim();

  if (!actorId) {
    return res.status(400).json({ message: "actor_id wajib diisi" });
  }

  getTeamParentColumn((colErr, parentCol) => {
    if (colErr) return res.status(500).json(colErr);

    findUserByIdUser(actorId, (actorErr, actor) => {
      if (actorErr) return res.status(500).json(actorErr);
      if (!actor) return res.status(404).json({ message: "Actor tidak ditemukan" });
      if (!isApproverRole(actor.role_access)) {
        return res.status(403).json({ message: "Akses ditolak. Hanya leader/admin yang bisa approval." });
      }

      const sql = `
      SELECT
        p.id_permission,
        p.permission_type,
        p.permission_desc,
        p.permission_date,
        p.permission_start,
        p.permission_end,
        p.current_status,
        p.attachment_path,
        u.id_user,
        u.NIP,
        u.name,
        u.role_access,
        u.position,
        u.id_area,
        a.area_name
      FROM permissions p
      JOIN users u ON p.id_user = u.id_user
      JOIN teams t ON u.id_team = t.id_team
      LEFT JOIN areas a ON u.id_area = a.id_area
      WHERE p.permission_date BETWEEN ? AND ?
        AND u.role_access IN ('staff','leader')
        AND t.${parentCol}=?
        AND (? = 'all' OR u.id_area = ?)
      ORDER BY p.permission_date DESC, p.created_at DESC`;

      db.query(sql, [startDate, endDate, actor.id_team, areaId, areaId], (err, rows) => {
        if (err) return res.status(500).json(err);

        const mapped = (rows || []).map((row) => ({
          id: row.id_permission,
          jenis: row.permission_type ? `${row.permission_type}`.charAt(0).toUpperCase() + `${row.permission_type}`.slice(1) : "Izin",
          date: toYmdDate(row.permission_date),
          start: toYmdDate(row.permission_start),
          end: toYmdDate(row.permission_end),
          ket: row.permission_desc || "",
          approval: toUiApproval(row.current_status),
          attachment_path: row.attachment_path || "",
          user: {
            id: row.id_user,
            name: row.name,
            id_number: row.NIP,
            role_access: row.role_access,
            position: row.position,
            id_area: row.id_area,
            area_name: row.area_name
          }
        }));

        res.json({ month, year, rows: mapped });
      });
    });
  });
});

app.get("/approvals/overtimes", (req, res) => {
  const { month, year, startDate, endDate } = parseMonthYear(req.query.month, req.query.year);
  const areaId = String(req.query.area_id || "all").trim();
  const actorId = String(req.query.actor_id || "").trim();

  if (!actorId) {
    return res.status(400).json({ message: "actor_id wajib diisi" });
  }

  getTeamParentColumn((colErr, parentCol) => {
    if (colErr) return res.status(500).json(colErr);

    findUserByIdUser(actorId, (actorErr, actor) => {
      if (actorErr) return res.status(500).json(actorErr);
      if (!actor) return res.status(404).json({ message: "Actor tidak ditemukan" });
      if (!isApproverRole(actor.role_access)) {
        return res.status(403).json({ message: "Akses ditolak. Hanya leader/admin yang bisa approval." });
      }

      const sql = `
      SELECT
        o.id_overtime,
        o.overtime_date,
        o.overtime_desc,
        o.overtime_start,
        o.overtime_end,
        o.overtime_duration,
        o.current_status,
        o.attachment_path,
        u.id_user,
        u.NIP,
        u.name,
        u.role_access,
        u.position,
        u.id_area,
        a.area_name
      FROM overtimes o
      JOIN users u ON o.id_user = u.id_user
      JOIN teams t ON u.id_team = t.id_team
      LEFT JOIN areas a ON u.id_area = a.id_area
      WHERE o.overtime_date BETWEEN ? AND ?
        AND u.role_access IN ('staff','leader')
        AND t.${parentCol}=?
        AND (? = 'all' OR u.id_area = ?)
      ORDER BY o.overtime_date DESC, o.created_at DESC`;

      db.query(sql, [startDate, endDate, actor.id_team, areaId, areaId], (err, rows) => {
        if (err) return res.status(500).json(err);

        const mapped = (rows || []).map((row) => ({
          id: row.id_overtime,
          date: toYmdDate(row.overtime_date),
          desc: row.overtime_desc || "",
          start: toHmTime(row.overtime_start),
          end: toHmTime(row.overtime_end),
          durasi: Number(row.overtime_duration || 0),
          approval: toUiApproval(row.current_status),
          attachment_path: row.attachment_path || "",
          user: {
            id: row.id_user,
            name: row.name,
            id_number: row.NIP,
            role_access: row.role_access,
            position: row.position,
            id_area: row.id_area,
            area_name: row.area_name
          }
        }));

        res.json({ month, year, rows: mapped });
      });
    });
  });
});

app.put("/approvals/permissions/:id/status", (req, res) => {
  const nextStatus = toDbApproval(req.body.status);
  const actorId = String(req.body.action_by || "").trim();
  if (!actorId) return res.status(400).json({ message: "action_by wajib diisi" });

  getTeamParentColumn((colErr, parentCol) => {
    if (colErr) return res.status(500).json(colErr);

    findUserByIdUser(actorId, (actorErr, actor) => {
    if (actorErr) return res.status(500).json(actorErr);
    if (!actor) return res.status(404).json({ message: "Actor tidak ditemukan" });
    if (!isApproverRole(actor.role_access)) {
      return res.status(403).json({ message: "Akses ditolak. Hanya leader/admin yang bisa approval." });
    }

    db.query(
      `SELECT u.id_user, u.id_team, u.role_access, t.${parentCol} AS team_parent_id
       FROM permissions p
       JOIN users u ON p.id_user=u.id_user
       JOIN teams t ON u.id_team=t.id_team
       WHERE p.id_permission=?
       LIMIT 1`,
      [req.params.id],
      (targetErr, targetRows) => {
        if (targetErr) return res.status(500).json(targetErr);
        if (!targetRows || !targetRows.length) {
          return res.status(404).json({ message: "Data permission tidak ditemukan" });
        }

        const target = targetRows[0];
        const targetRole = String(target.role_access || "").toLowerCase();
        if (targetRole === "admin" || !targetRole) {
          return res.status(403).json({ message: "Pengajuan dengan role ini tidak bisa di-approve melalui endpoint ini" });
        }
        if (String(target.team_parent_id || "") !== String(actor.id_team || "")) {
          return res.status(403).json({ message: "Hanya atasan pada team parent yang bisa approve pengajuan ini" });
        }

        db.query(
          "UPDATE permissions SET current_status=? WHERE id_permission=?",
          [nextStatus, req.params.id],
          (err, result) => {
            if (err) return res.status(500).json(err);
            if (!result.affectedRows) return res.status(404).json({ message: "Data permission tidak ditemukan" });

            db.query(
              `INSERT INTO approval_logs
               (id_approval_log, request_type, request_id, action, action_by, action_at, to_status)
               VALUES (?, ?, ?, ?, ?, NOW(), ?)`,
              [makeId("APL"), "permission", req.params.id, nextStatus === "disetujui" ? "approve" : (nextStatus === "ditolak" ? "reject" : "revise"), actorId, nextStatus],
              () => res.json({ message: "Status permission berhasil diupdate" })
            );
          }
        );
      }
    );
  });
  });
});

app.put("/approvals/overtimes/:id/status", (req, res) => {
  const nextStatus = toDbApproval(req.body.status);
  const actorId = String(req.body.action_by || "").trim();
  if (!actorId) return res.status(400).json({ message: "action_by wajib diisi" });

  getTeamParentColumn((colErr, parentCol) => {
    if (colErr) return res.status(500).json(colErr);

    findUserByIdUser(actorId, (actorErr, actor) => {
    if (actorErr) return res.status(500).json(actorErr);
    if (!actor) return res.status(404).json({ message: "Actor tidak ditemukan" });
    if (!isApproverRole(actor.role_access)) {
      return res.status(403).json({ message: "Akses ditolak. Hanya leader/admin yang bisa approval." });
    }

    db.query(
      `SELECT u.id_user, u.id_team, u.role_access, t.${parentCol} AS team_parent_id
       FROM overtimes o
       JOIN users u ON o.id_user=u.id_user
       JOIN teams t ON u.id_team=t.id_team
       WHERE o.id_overtime=?
       LIMIT 1`,
      [req.params.id],
      (targetErr, targetRows) => {
        if (targetErr) return res.status(500).json(targetErr);
        if (!targetRows || !targetRows.length) {
          return res.status(404).json({ message: "Data overtime tidak ditemukan" });
        }

        const target = targetRows[0];
        const targetRole = String(target.role_access || "").toLowerCase();
        if (targetRole === "admin" || !targetRole) {
          return res.status(403).json({ message: "Pengajuan dengan role ini tidak bisa di-approve melalui endpoint ini" });
        }
        if (String(target.team_parent_id || "") !== String(actor.id_team || "")) {
          return res.status(403).json({ message: "Hanya atasan pada team parent yang bisa approve pengajuan ini" });
        }

        db.query(
          "UPDATE overtimes SET current_status=? WHERE id_overtime=?",
          [nextStatus, req.params.id],
          (err, result) => {
            if (err) return res.status(500).json(err);
            if (!result.affectedRows) return res.status(404).json({ message: "Data overtime tidak ditemukan" });

            db.query(
              `INSERT INTO approval_logs
               (id_approval_log, request_type, request_id, action, action_by, action_at, to_status)
               VALUES (?, ?, ?, ?, ?, NOW(), ?)`,
              [makeId("APL"), "overtime", req.params.id, nextStatus === "disetujui" ? "approve" : (nextStatus === "ditolak" ? "reject" : "revise"), actorId, nextStatus],
              () => res.json({ message: "Status overtime berhasil diupdate" })
            );
          }
        );
      }
    );
  });
  });
});

// ======================
app.use("/uploads", express.static(uploadDir));
app.use(express.static("public"));

const PORT = Number(process.env.PORT || 3000);
app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});

// ======================
// MY PROFILE + MONTHLY SUMMARY
// ======================
app.get("/profile/:id_number", (req, res) => {
  const idNumber = req.params.id_number;
  const cutoff = parsePayrollCutoffPeriod(req.query.month, req.query.year);
  const month = cutoff.month;
  const year = cutoff.year;
  const startDate = cutoff.cutoffStart;
  const endDate = cutoff.cutoffEnd;
  const calculatedUntil = cutoff.hasCalculableDays ? cutoff.effectiveEnd : null;
  const queryEndDate = calculatedUntil || startDate;

  db.query(
    "SELECT * FROM users WHERE NIP=? OR id_user=? LIMIT 1",
    [idNumber, idNumber],
    (userErr, userRows) => {
      if (userErr) return res.status(500).json(userErr);
      if (!userRows.length) return res.status(404).json({ message: "User tidak ditemukan" });

      const user = userRows[0];
      const jabatan = user.position || user.job_title || user.jabatan || "-";
      buildPresenceSummaryForUser(
        user,
        startDate,
        queryEndDate,
        month,
        year,
        endDate,
        calculatedUntil,
        (summaryErr, payload) => {
          if (summaryErr) return res.status(500).json(summaryErr);
          getAnnualLeaveBalance(user.id_user, year, (leaveErr, leave) => {
            if (leaveErr) return res.status(500).json(leaveErr);

            res.json({
              user: {
                id: user.id_user,
                id_number: user.NIP,
                name: user.name,
                role_access: user.role_access,
                jabatan,
                base_salary: Number(user.base_salary || 0)
              },
              period: payload.period,
              summary: payload.summary,
              detail: payload.detail,
              leave: leave || { annual_quota: 12, used_days: 0, remaining_days: 12 }
            });
          });
        }
      );
    }
  );
});

app.get("/team/presence/users", (req, res) => {
  const actorId = String(req.query.actor_id || "").trim();
  const areaId = String(req.query.area_id || "all").trim();
  if (!actorId) return res.status(400).json({ message: "actor_id wajib diisi" });

  getTeamParentColumn((colErr, parentCol) => {
    if (colErr) return res.status(500).json(colErr);

    findUserByIdUser(actorId, (actorErr, actor) => {
      if (actorErr) return res.status(500).json(actorErr);
      if (!actor) return res.status(404).json({ message: "Actor tidak ditemukan" });
      if (!isApproverRole(actor.role_access)) {
        return res.status(403).json({ message: "Akses ditolak. Hanya leader/admin yang bisa akses team presence." });
      }

      const sql = `
        SELECT
          u.id_user,
          u.NIP,
          u.name,
          u.role_access,
          u.position,
          u.id_team,
          u.id_area,
          a.area_name
        FROM users u
        JOIN teams t ON u.id_team=t.id_team
        LEFT JOIN areas a ON u.id_area=a.id_area
        WHERE u.role_access IN ('staff','leader')
          AND t.${parentCol}=?
          AND (?='all' OR u.id_area=?)
        ORDER BY u.name ASC
      `;

      db.query(sql, [actor.id_team, areaId, areaId], (err, rows) => {
        if (err) return res.status(500).json(err);
        res.json(rows || []);
      });
    });
  });
});

app.get("/team/presence/:id_user", (req, res) => {
  const actorId = String(req.query.actor_id || "").trim();
  const areaId = String(req.query.area_id || "all").trim();
  const targetIdentifier = String(req.params.id_user || "").trim();
  if (!actorId) return res.status(400).json({ message: "actor_id wajib diisi" });
  if (!targetIdentifier) return res.status(400).json({ message: "id_user wajib diisi" });

  const cutoff = parsePayrollCutoffPeriod(req.query.month, req.query.year);
  const month = cutoff.month;
  const year = cutoff.year;
  const startDate = cutoff.cutoffStart;
  const endDate = cutoff.cutoffEnd;
  const calculatedUntil = cutoff.hasCalculableDays ? cutoff.effectiveEnd : null;
  const queryEndDate = calculatedUntil || startDate;

  getTeamParentColumn((colErr, parentCol) => {
    if (colErr) return res.status(500).json(colErr);

    findUserByIdUser(actorId, (actorErr, actor) => {
      if (actorErr) return res.status(500).json(actorErr);
      if (!actor) return res.status(404).json({ message: "Actor tidak ditemukan" });
      if (!isApproverRole(actor.role_access)) {
        return res.status(403).json({ message: "Akses ditolak. Hanya leader/admin yang bisa akses team presence." });
      }

      findUserByIdentifier(targetIdentifier, (targetErr, targetUser) => {
        if (targetErr) return res.status(500).json(targetErr);
        if (!targetUser) return res.status(404).json({ message: "User target tidak ditemukan" });
        if (areaId !== "all" && String(targetUser.id_area || "") !== areaId) {
          return res.status(403).json({ message: "User target berada di luar area yang dipilih." });
        }

        const scopeSql = `
          SELECT u.id_user
          FROM users u
          JOIN teams t ON u.id_team=t.id_team
          WHERE u.id_user=?
            AND u.role_access IN ('staff','leader')
            AND t.${parentCol}=?
          LIMIT 1
        `;

        db.query(scopeSql, [targetUser.id_user, actor.id_team], (scopeErr, scopeRows) => {
          if (scopeErr) return res.status(500).json(scopeErr);
          if (!scopeRows || !scopeRows.length) {
            return res.status(403).json({ message: "User target berada di luar scope team Anda." });
          }

          const jabatan = targetUser.position || targetUser.job_title || targetUser.jabatan || "-";
          buildPresenceSummaryForUser(
            targetUser,
            startDate,
            queryEndDate,
            month,
            year,
            endDate,
            calculatedUntil,
            (summaryErr, payload) => {
              if (summaryErr) return res.status(500).json(summaryErr);
              getAnnualLeaveBalance(targetUser.id_user, year, (leaveErr, leave) => {
                if (leaveErr) return res.status(500).json(leaveErr);
                res.json({
                  user: {
                    id: targetUser.id_user,
                    id_number: targetUser.NIP,
                    name: targetUser.name,
                    role_access: targetUser.role_access,
                    jabatan,
                    base_salary: Number(targetUser.base_salary || 0)
                  },
                  period: payload.period,
                  summary: payload.summary,
                  detail: payload.detail,
                  leave: leave || { annual_quota: 12, used_days: 0, remaining_days: 12 }
                });
              });
            }
          );
        });
      });
    });
  });
});

app.post("/payroll/generate", async (req, res) => {
  try {
    const monthValue = req.body.month ?? req.query.month;
    const yearValue = req.body.year ?? req.query.year;
    const targetIdentifier = String(req.body.user_id || req.body.id_number || req.query.user_id || req.query.id_number || "").trim();

    let targetUserId = "";
    if (targetIdentifier) {
      const targetUser = await findUserByIdentifierAsync(targetIdentifier);
      if (!targetUser) return res.status(404).json({ message: "User target tidak ditemukan" });
      targetUserId = String(targetUser.id_user || "");
    }

    const generated = await generatePayrollCutoffForPeriod(monthValue, yearValue, targetUserId);
    const { month, year } = generated;

    const sql = `
      SELECT
        p.*,
        u.NIP AS id_number,
        u.name,
        u.role_access
      FROM payroll_cutoffs p
      JOIN users u ON p.id_user=u.id_user
      WHERE p.period_month=? AND p.period_year=? ${targetUserId ? "AND p.id_user=?" : ""}
      ORDER BY u.name ASC
    `;
    const params = targetUserId ? [month, year, targetUserId] : [month, year];
    const [rows] = await dbPromise.query(sql, params);

    return res.json({
      message: "Payroll generated",
      period: {
        month,
        year,
        start_date: generated.startDate,
        end_date: generated.endDate,
        calculated_until: generated.calculatedUntil
      },
      total_rows: (rows || []).length,
      rows: rows || []
    });
  } catch (err) {
    logApiError("POST /payroll/generate", err);
    return res.status(500).json({ message: "Gagal generate payroll", error: err.message });
  }
});

app.get("/payroll/:id_number", async (req, res) => {
  try {
    const idNumber = String(req.params.id_number || "").trim();
    if (!idNumber) return res.status(400).json({ message: "id_number wajib diisi" });

    const user = await findUserByIdentifierAsync(idNumber);
    if (!user) return res.status(404).json({ message: "User tidak ditemukan" });

    const generated = await generatePayrollCutoffForPeriod(req.query.month, req.query.year, user.id_user);
    const { month, year } = generated;

    const [rows] = await dbPromise.query(
      `SELECT
         p.*,
         u.NIP AS id_number,
         u.name,
         u.role_access,
         u.position
       FROM payroll_cutoffs p
       JOIN users u ON p.id_user=u.id_user
       WHERE p.id_user=? AND p.period_month=? AND p.period_year=?
       LIMIT 1`,
      [user.id_user, month, year]
    );

    if (!rows || !rows.length) {
      return res.status(404).json({ message: "Data payroll tidak ditemukan" });
    }

    return res.json({
      period: {
        month,
        year,
        start_date: generated.startDate,
        end_date: generated.endDate,
        calculated_until: generated.calculatedUntil
      },
      payroll: rows[0]
    });
  } catch (err) {
    logApiError("GET /payroll/:id_number", err);
    return res.status(500).json({ message: "Gagal mengambil payroll", error: err.message });
  }
});

app.get("/export/bca/options", (req, res) => {
  ensureAdminAccess(req, res, () => {
    getUsersPtIndukColumn((ptErr, ptCol) => {
      if (ptErr) {
        logApiError("GET /export/bca/options (pt column)", ptErr);
        return res.status(500).json({ message: "Gagal membaca kolom PT Induk" });
      }

      const loadPt = (done) => {
        if (!ptCol) return done(null, []);
        const sql = `
          SELECT DISTINCT TRIM(COALESCE(\`${ptCol}\`, '')) AS pt_induk
          FROM users
          WHERE TRIM(COALESCE(\`${ptCol}\`, '')) <> ''
          ORDER BY pt_induk ASC
        `;
        db.query(sql, (err, rows) => {
          if (err) return done(err);
          done(null, (rows || []).map((r) => String(r.pt_induk || "")).filter(Boolean));
        });
      };

      db.query(
        `SELECT id_area, area_name
         FROM areas
         ORDER BY area_name ASC`,
        (areaErr, areaRows) => {
          if (areaErr) {
            logApiError("GET /export/bca/options (areas)", areaErr);
            return res.status(500).json({ message: "Gagal memuat area" });
          }

          loadPt((listErr, ptList) => {
            if (listErr) {
              logApiError("GET /export/bca/options (pt values)", listErr);
              return res.status(500).json({ message: "Gagal memuat daftar PT Induk" });
            }

            return res.json({
              pt_induk: ptList || [],
              areas: areaRows || []
            });
          });
        }
      );
    });
  });
});

app.get("/export/bca", async (req, res) => {
  ensureAdminAccess(req, res, async () => {
    try {
      const startTxn = parseInt(req.query.transaction_start, 10);
      if (!Number.isFinite(startTxn) || startTxn < 0) {
        return res.status(400).json({ message: "transaction_start wajib angka >= 0" });
      }

      const month = parseInt(req.query.month, 10);
      const year = parseInt(req.query.year, 10);
      if (!Number.isFinite(month) || month < 1 || month > 12 || !Number.isFinite(year) || year < 2000) {
        return res.status(400).json({ message: "Filter periode tidak valid" });
      }

      const areaId = String(req.query.area_id || "all");
      const ptInduk = String(req.query.pt_induk || "").trim();

      await generatePayrollCutoffForPeriod(month, year, "");

      const ptCol = await new Promise((resolve, reject) => {
        getUsersPtIndukColumn((err, col) => {
          if (err) return reject(err);
          resolve(col || "");
        });
      });

      const params = [month, year];
      let whereSql = "";

      if (areaId !== "all") {
        whereSql += " AND u.id_area=?";
        params.push(areaId);
      }

      if (ptCol && ptInduk) {
        whereSql += ` AND TRIM(COALESCE(u.\`${ptCol}\`, ''))=?`;
        params.push(ptInduk);
      }

      const sql = `
        SELECT
          u.id_user,
          u.NIP,
          u.name,
          u.no_rekening,
          u.email,
          p.gross_salary
        FROM payroll_cutoffs p
        JOIN users u ON p.id_user=u.id_user
        WHERE p.period_month=? AND p.period_year=? ${whereSql}
        ORDER BY u.name ASC
      `;

      const [rows] = await dbPromise.query(sql, params);
      const periodLabel = getPeriodLabel(month, year);
      const headers = [
        "No",
        "Transaction ID",
        "Transfer Type",
        "Beneficiary ID",
        "Credited Account",
        "Receiver Name",
        "Amount",
        "NIP",
        "Remark",
        "beneficiary email address",
        "Receiver Swift Code",
        "Receiver Cust Type",
        "Receiver Cust Residence"
      ];

      const lines = [headers.map(csvCell).join(";")];
      (rows || []).forEach((row, idx) => {
        const account = String(row.no_rekening || "").trim();
        const creditedAccount = toExcelText(account);
        const amount = Number(row.gross_salary || 0).toFixed(2);
        const data = [
          idx + 1,
          startTxn + idx,
          "BCA",
          "",
          creditedAccount,
          row.name || "",
          amount,
          row.NIP || "",
          `Gaji ${periodLabel}`,
          row.email || "",
          "",
          "",
          ""
        ];
        lines.push(data.map(csvCell).join(";"));
      });

      const fileName = `BCA_PAYROLL_${year}_${String(month).padStart(2, "0")}.csv`;
      const csv = `\uFEFF${lines.join("\r\n")}`;
      res.setHeader("Content-Type", "text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename=\"${fileName}\"`);
      return res.send(csv);
    } catch (err) {
      logApiError("GET /export/bca", err);
      return res.status(500).json({ message: "Gagal export BCA", error: err.message });
    }
  });
});

app.get("/budgetting/summary", async (req, res) => {
  ensureAdminAccess(req, res, async () => {
    try {
      const month = parseInt(req.query.month, 10);
      const year = parseInt(req.query.year, 10);
      if (!Number.isFinite(month) || month < 1 || month > 12 || !Number.isFinite(year) || year < 2000) {
        return res.status(400).json({ message: "Filter periode tidak valid" });
      }

      await generatePayrollCutoffForPeriod(month, year, "");

      const ptCol = await new Promise((resolve, reject) => {
        getUsersPtIndukColumn((err, col) => {
          if (err) return reject(err);
          return resolve(col || "");
        });
      });

      const divisionExpr = `COALESCE(NULLIF(TRIM(a.area_name), ''), 'Tanpa Divisi')`;
      const ptExpr = ptCol
        ? `COALESCE(NULLIF(TRIM(COALESCE(u.\`${ptCol}\`, '')), ''), 'Tanpa PT')`
        : `'Tanpa PT'`;

      const baseFrom = `
        FROM payroll_cutoffs p
        JOIN users u ON p.id_user=u.id_user
        LEFT JOIN areas a ON u.id_area=a.id_area
        WHERE p.period_month=? AND p.period_year=?
      `;
      const baseParams = [month, year];

      const [[totalRow]] = await dbPromise.query(
        `
          SELECT
            COUNT(*) AS total_employee,
            COALESCE(SUM(COALESCE(p.gross_salary, 0)), 0) AS total_salary
          ${baseFrom}
        `,
        baseParams
      );

      const [byDivisionRows] = await dbPromise.query(
        `
          SELECT
            ${divisionExpr} AS division,
            COUNT(*) AS total_employee,
            COALESCE(SUM(COALESCE(p.gross_salary, 0)), 0) AS total_salary
          ${baseFrom}
          GROUP BY ${divisionExpr}
          ORDER BY division ASC
        `,
        baseParams
      );

      const [byPtRows] = await dbPromise.query(
        `
          SELECT
            ${ptExpr} AS pt_induk,
            COUNT(*) AS total_employee,
            COALESCE(SUM(COALESCE(p.gross_salary, 0)), 0) AS total_salary
          ${baseFrom}
          GROUP BY ${ptExpr}
          ORDER BY pt_induk ASC
        `,
        baseParams
      );

      const [byDivisionPtRows] = await dbPromise.query(
        `
          SELECT
            ${divisionExpr} AS division,
            ${ptExpr} AS pt_induk,
            COUNT(*) AS total_employee,
            COALESCE(SUM(COALESCE(p.gross_salary, 0)), 0) AS total_salary
          ${baseFrom}
          GROUP BY ${divisionExpr}, ${ptExpr}
          ORDER BY division ASC, pt_induk ASC
        `,
        baseParams
      );

      return res.json({
        period: {
          month,
          year,
          label: getPeriodLabel(month, year)
        },
        total: {
          total_employee: Number((totalRow && totalRow.total_employee) || 0),
          total_salary: Number((totalRow && totalRow.total_salary) || 0)
        },
        by_division: (byDivisionRows || []).map((r) => ({
          division: r.division,
          total_employee: Number(r.total_employee || 0),
          total_salary: Number(r.total_salary || 0)
        })),
        by_pt: (byPtRows || []).map((r) => ({
          pt_induk: r.pt_induk,
          total_employee: Number(r.total_employee || 0),
          total_salary: Number(r.total_salary || 0)
        })),
        by_division_pt: (byDivisionPtRows || []).map((r) => ({
          division: r.division,
          pt_induk: r.pt_induk,
          total_employee: Number(r.total_employee || 0),
          total_salary: Number(r.total_salary || 0)
        }))
      });
    } catch (err) {
      logApiError("GET /budgetting/summary", err);
      return res.status(500).json({ message: "Gagal memuat budgetting", error: err.message });
    }
  });
});

