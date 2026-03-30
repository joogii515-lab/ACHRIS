import http from "k6/http";
import exec from "k6/execution";
import { check, fail, sleep } from "k6";
import { Counter } from "k6/metrics";

const BASE_URL = __ENV.BASE_URL || "http://localhost:3000";
const WRITE_MODE = String(__ENV.WRITE_MODE || "overtime").toLowerCase(); // overtime | permission
const PAUSE = Number(__ENV.SLEEP || 0);

const status2xx = new Counter("status_2xx");
const status4xx = new Counter("status_4xx");
const status5xx = new Counter("status_5xx");
const status200 = new Counter("status_200");
const status400 = new Counter("status_400");
const status401 = new Counter("status_401");
const status500 = new Counter("status_500");
const statusOther = new Counter("status_other");
const loginFail = new Counter("login_fail");
const writeFail = new Counter("write_fail");
const jsonParseFail = new Counter("json_parse_fail");

export const options = {
  scenarios: {
    write_load: {
      executor: "ramping-arrival-rate",
      startRate: Number(__ENV.START_RATE || 20),
      timeUnit: "1s",
      preAllocatedVUs: Number(__ENV.PRE_VUS || 80),
      maxVUs: Number(__ENV.MAX_VUS || 400),
      stages: [
        { target: Number(__ENV.RATE_1 || 200), duration: __ENV.DUR_1 || "30s" },
        { target: Number(__ENV.RATE_2 || 1000), duration: __ENV.DUR_2 || "60s" },
        { target: 200, duration: __ENV.DUR_3 || "20s" }
      ]
    }
  },
  thresholds: {
    http_req_failed: ["rate<0.05"],
    http_req_duration: ["p(95)<2000", "p(99)<3500"]
  }
};

function getUsers() {
  // Preferred: JSON array with many users to avoid single-session collision.
  // Example:
  // K6_USERS_JSON=[{"id_number":"1001","password":"123"},{"id_number":"1002","password":"123"}]
  if (__ENV.K6_USERS_JSON) {
    try {
      const parsed = JSON.parse(__ENV.K6_USERS_JSON);
      if (Array.isArray(parsed) && parsed.length) {
        const cleaned = parsed
          .map((u) => ({
            id_number: String((u && u.id_number) || "").trim(),
            password: String((u && u.password) || "")
          }))
          .filter((u) => u.id_number && u.password);
        if (cleaned.length) return cleaned;
      }
    } catch (_) {
      // fallback to single user env
    }
  }

  const oneUser = {
    id_number: String(__ENV.K6_USER || "").trim(),
    password: String(__ENV.K6_PASS || "")
  };
  if (oneUser.id_number && oneUser.password) return [oneUser];
  return [];
}

const USERS = getUsers();
if (!USERS.length) {
  fail("Set K6_USER/K6_PASS atau K6_USERS_JSON terlebih dulu.");
}

if (WRITE_MODE !== "overtime" && WRITE_MODE !== "permission") {
  fail("WRITE_MODE hanya boleh: overtime atau permission");
}

function pickUser() {
  const vuId = exec.vu.idInTest || 1;
  return USERS[(vuId - 1) % USERS.length];
}

function loginAndGetCookies(user) {
  const payload = JSON.stringify({
    id_number: user.id_number,
    password: user.password
  });

  const res = http.post(`${BASE_URL}/login`, payload, {
    headers: { "Content-Type": "application/json" },
    tags: { endpoint: "login" }
  });

  if (res.status !== 200) {
    loginFail.add(1);
    return null;
  }
  return res.cookies || {};
}

function ymdFromOffsetDays(offsetDays) {
  const d = new Date(Date.UTC(2020, 0, 1));
  d.setUTCDate(d.getUTCDate() + offsetDays);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${dd}`;
}

function buildOvertimeBody(user, iter) {
  const overtimeDate = ymdFromOffsetDays(iter);
  return JSON.stringify({
    user_id: user.id_number,
    overtime_date: overtimeDate,
    overtime_desc: `k6 write test ${iter}`,
    overtime_start: "18:00",
    overtime_end: "19:00",
    overtime_duration: 60
  });
}

function buildPermissionBody(user, iter) {
  const startDate = ymdFromOffsetDays(iter);
  const endDate = ymdFromOffsetDays(iter + 1);
  return JSON.stringify({
    user_id: user.id_number,
    permission_type: "izin",
    permission_desc: `k6 write test ${iter}`,
    permission_date: startDate,
    permission_start: startDate,
    permission_end: endDate,
    permission_duration: 1
  });
}

function writeRequest(user, cookies, iter) {
  const isPermission = WRITE_MODE === "permission";
  const url = isPermission ? `${BASE_URL}/permissions` : `${BASE_URL}/overtimes`;
  const body = isPermission ? buildPermissionBody(user, iter) : buildOvertimeBody(user, iter);

  return http.post(url, body, {
    headers: { "Content-Type": "application/json" },
    cookies,
    tags: { endpoint: WRITE_MODE }
  });
}

function recordStatus(status) {
  const s = Number(status || 0);
  if (s >= 200 && s < 300) status2xx.add(1);
  else if (s >= 400 && s < 500) status4xx.add(1);
  else if (s >= 500) status5xx.add(1);

  if (s === 200) status200.add(1);
  else if (s === 400) status400.add(1);
  else if (s === 401) status401.add(1);
  else if (s === 500) status500.add(1);
  else statusOther.add(1);
}

export default function () {
  const user = pickUser();
  const iter = Number(exec.scenario.iterationInTest || 0) + 1;

  const cookies = loginAndGetCookies(user);
  if (!cookies) {
    sleep(PAUSE);
    return;
  }

  const writeRes = writeRequest(user, cookies, iter);
  recordStatus(writeRes.status);

  const ok = check(writeRes, {
    "write status 200": (r) => r.status === 200
  });
  if (!ok) writeFail.add(1);

  try {
    writeRes.json();
  } catch (_) {
    jsonParseFail.add(1);
  }

  sleep(PAUSE);
}

function metricCount(data, name) {
  const m = data && data.metrics && data.metrics[name];
  if (!m || !m.values || typeof m.values.count !== "number") return 0;
  return m.values.count;
}

function pct(part, total) {
  if (!total) return "0.00";
  return ((part / total) * 100).toFixed(2);
}

export function handleSummary(data) {
  const totalReq = metricCount(data, "http_reqs");
  const c200 = metricCount(data, "status_200");
  const c400 = metricCount(data, "status_400");
  const c401 = metricCount(data, "status_401");
  const c500 = metricCount(data, "status_500");
  const c2xx = metricCount(data, "status_2xx");
  const c4xx = metricCount(data, "status_4xx");
  const c5xx = metricCount(data, "status_5xx");
  const cOther = metricCount(data, "status_other");
  const cLoginFail = metricCount(data, "login_fail");
  const cWriteFail = metricCount(data, "write_fail");
  const cParseFail = metricCount(data, "json_parse_fail");

  const lines = [
    "",
    `=== Status Breakdown (/login + /${WRITE_MODE}) ===`,
    `Total HTTP req  : ${totalReq}`,
    `2xx             : ${c2xx} (${pct(c2xx, totalReq)}%)`,
    `4xx             : ${c4xx} (${pct(c4xx, totalReq)}%)`,
    `5xx             : ${c5xx} (${pct(c5xx, totalReq)}%)`,
    `200             : ${c200} (${pct(c200, totalReq)}%)`,
    `400             : ${c400} (${pct(c400, totalReq)}%)`,
    `401             : ${c401} (${pct(c401, totalReq)}%)`,
    `500             : ${c500} (${pct(c500, totalReq)}%)`,
    `Other status    : ${cOther} (${pct(cOther, totalReq)}%)`,
    `Login failed    : ${cLoginFail}`,
    `Write failed    : ${cWriteFail}`,
    `JSON parse fail : ${cParseFail}`,
    "========================================",
    ""
  ];

  return { stdout: `${lines.join("\n")}\n` };
}
