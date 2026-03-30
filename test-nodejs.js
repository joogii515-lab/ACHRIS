import http from "k6/http";
import { check, fail, sleep } from "k6";
import { Counter } from "k6/metrics";

const BASE_URL = __ENV.BASE_URL || "http://localhost:3000";
const K6_USER = __ENV.K6_USER || "";
const K6_PASS = __ENV.K6_PASS || "";

const status2xx = new Counter("status_2xx");
const status4xx = new Counter("status_4xx");
const status5xx = new Counter("status_5xx");
const status200 = new Counter("status_200");
const status401 = new Counter("status_401");
const status500 = new Counter("status_500");
const statusOther = new Counter("status_other");
const parseFail = new Counter("response_parse_fail");

export const options = {
  scenarios: {
    login_load: {
      executor: "ramping-arrival-rate",
      startRate: Number(__ENV.START_RATE || 20),
      timeUnit: "1s",
      preAllocatedVUs: Number(__ENV.PRE_VUS || 60),
      maxVUs: Number(__ENV.MAX_VUS || 220),
      stages: [
        { target: Number(__ENV.RATE_1 || 1500), duration: __ENV.DUR_1 || "15s" },
        { target: Number(__ENV.RATE_2 || 2000), duration: __ENV.DUR_2 || "120s" },
        { target: 500, duration: __ENV.DUR_3 || "15s" }
      ]
    }
  },
  thresholds: {
    http_req_failed: ["rate<0.05"],
    http_req_duration: ["p(95)<1200", "p(99)<2000"]
  }
};

if (!K6_USER || !K6_PASS) {
  fail("Set env K6_USER dan K6_PASS dulu. Contoh: k6 run -e K6_USER=1001 -e K6_PASS=123 test-nodejs.js");
}

export default function () {
  const payload = JSON.stringify({
    id_number: K6_USER,
    password: K6_PASS
  });

  const res = http.post(`${BASE_URL}/login`, payload, {
    headers: { "Content-Type": "application/json" },
    tags: { endpoint: "login" }
  });

  const s = Number(res.status || 0);
  if (s >= 200 && s < 300) status2xx.add(1);
  else if (s >= 400 && s < 500) status4xx.add(1);
  else if (s >= 500) status5xx.add(1);

  if (s === 200) status200.add(1);
  else if (s === 401) status401.add(1);
  else if (s === 500) status500.add(1);
  else statusOther.add(1);

  check(res, {
    "login status 200": (r) => r.status === 200,
    "login has user payload": (r) => {
      try {
        const body = r.json();
        return !!(body && body.user && body.user.id);
      } catch (_) {
        parseFail.add(1);
        return false;
      }
    }
  });

  sleep(Number(__ENV.SLEEP || 0.1));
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
  const c401 = metricCount(data, "status_401");
  const c500 = metricCount(data, "status_500");
  const c2xx = metricCount(data, "status_2xx");
  const c4xx = metricCount(data, "status_4xx");
  const c5xx = metricCount(data, "status_5xx");
  const cOther = metricCount(data, "status_other");
  const cParse = metricCount(data, "response_parse_fail");

  const lines = [
    "",
    "=== Status Breakdown (/login) ===",
    `Total request   : ${totalReq}`,
    `2xx             : ${c2xx} (${pct(c2xx, totalReq)}%)`,
    `4xx             : ${c4xx} (${pct(c4xx, totalReq)}%)`,
    `5xx             : ${c5xx} (${pct(c5xx, totalReq)}%)`,
    `200             : ${c200} (${pct(c200, totalReq)}%)`,
    `401             : ${c401} (${pct(c401, totalReq)}%)`,
    `500             : ${c500} (${pct(c500, totalReq)}%)`,
    `Other status    : ${cOther} (${pct(cOther, totalReq)}%)`,
    `JSON parse fail : ${cParse}`,
    "==================================",
    ""
  ];

  return {
    stdout: `${lines.join("\n")}\n`
  };
}
