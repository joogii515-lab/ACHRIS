(() => {
  const IDLE_MS = 10 * 60 * 1000;
  const PING_MS = 60 * 1000;
  const LOGIN_PAGE = "index.html";

  const path = String(location.pathname || "").toLowerCase();
  if (path.endsWith("/index.html") || path === "/" || path.endsWith("/index")) {
    return;
  }

  const userRaw = localStorage.getItem("user");
  if (!userRaw) {
    location.replace(LOGIN_PAGE);
    return;
  }

  let logoutInProgress = false;
  let idleTimer = null;
  let lastActivityAt = Date.now();

  function doLogout(message) {
    if (logoutInProgress) return;
    logoutInProgress = true;

    fetch("/logout", { method: "POST" }).catch(() => {});
    localStorage.removeItem("user");

    if (message) {
      alert(message);
    }

    location.replace(LOGIN_PAGE);
  }

  function resetIdleTimer() {
    lastActivityAt = Date.now();
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      doLogout("Session berakhir karena tidak ada aktivitas selama 10 menit.");
    }, IDLE_MS);
  }

  ["click", "keydown", "mousemove", "touchstart", "scroll"].forEach((evt) => {
    window.addEventListener(evt, resetIdleTimer, { passive: true });
  });

  const originalFetch = window.fetch.bind(window);
  window.fetch = async (...args) => {
    const response = await originalFetch(...args);
    if (response.status === 401) {
      doLogout("Session Anda sudah tidak aktif atau login dari device lain.");
      throw new Error("SESSION_EXPIRED");
    }
    return response;
  };

  setInterval(async () => {
    if (logoutInProgress) return;
    if ((Date.now() - lastActivityAt) >= IDLE_MS) return;

    try {
      const response = await originalFetch("/session/ping", { method: "GET" });
      if (response.status === 401) {
        doLogout("Session Anda sudah tidak aktif atau login dari device lain.");
      }
    } catch (_) {
      // ignore transient network issues
    }
  }, PING_MS);

  window.appLogout = () => doLogout("");
  resetIdleTimer();
})();
