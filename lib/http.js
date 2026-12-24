export function send(res, status, body, headers = {}) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  for (const [k, v] of Object.entries(headers)) {
    if (Array.isArray(v)) {
      v.forEach((item) => res.appendHeader(k, item));
    } else {
      res.setHeader(k, v);
    }
  }
  res.end(JSON.stringify(body));
}

export function method(req, res, expected = "POST") {
  if (req.method !== expected) {
    send(res, 405, { success: false, error: "METHOD_NOT_ALLOWED" }, { Allow: expected });
    return false;
  }
  return true;
}

export function body(req) {
  if (req.body && typeof req.body === "object") return req.body;
  try {
    return JSON.parse(req.body || "{}");
  } catch {
    return {};
  }
}

export function cookie(req, name) {
  const raw = req.headers.cookie || "";
  const item = raw
    .split(";")
    .map((v) => v.trim())
    .find((v) => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : "";
}

export function cookieHeader(value, maxAge) {
  return `__Host-ledev_session=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

export function clearCookie() {
  return "__Host-ledev_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

export function requireOrigin(req) {
  const expected = process.env.APP_ORIGIN;
  const origin = req.headers.origin;
  return !origin || !expected || origin === expected;
}
