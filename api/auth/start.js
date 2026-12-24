import crypto from "node:crypto";
import { db, ready, hash, seconds } from "../../lib/server.js";
import { send, method, body, requireOrigin } from "../../lib/http.js";

const alphabet =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!$%&()*+,-./:;=?@[]^_{|}~";

function makeLoginCode() {
  const required = [
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "!$%&()*+,-./:;=?@[]^_{|}~"
  ];
  const chars = required.map((set) => set[crypto.randomInt(set.length)]);
  while (chars.length < 100) {
    chars.push(alphabet[crypto.randomInt(alphabet.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export default async function handler(req, res) {
  if (!method(req, res) || !requireOrigin(req)) {
    return send(res, 403, { success: false, error: "ORIGIN_DENIED" });
  }
  if (!ready()) {
    return send(res, 503, { success: false, error: "SERVER_NOT_CONFIGURED" });
  }

  const { username } = body(req);
  if (
    typeof username !== "string" ||
    username.trim().length < 3 ||
    username.trim().length > 64
  ) {
    return send(res, 400, { success: false, error: "INVALID_USERNAME" });
  }

  const { data: admin, error: adminError } = await db
    .from("admins")
    .select("admin_id,username,status")
    .eq("username", username.trim())
    .maybeSingle();

  if (adminError || !admin || admin.status !== "ACTIVE") {
    return send(res, 401, {
      success: false,
      error: "ADMIN_IDENTIFICATION_FAILED"
    });
  }

  const code = makeLoginCode();
  const binding = crypto.randomBytes(32).toString("base64url");
  const ttl = Math.min(seconds("LOGIN_CODE_TTL_SECONDS", 300), 300);
  const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();

  await db
    .from("login_code_sessions")
    .update({ status: "EXPIRED" })
    .eq("status", "PENDING")
    .lte("expires_at", new Date().toISOString());

  const { error } = await db.from("login_code_sessions").insert({
    admin_id: admin.admin_id,
    code_hash: hash(code, process.env.LOGIN_CODE_SECRET),
    browser_binding_hash: hash(binding, process.env.LOGIN_CODE_SECRET),
    status: "PENDING",
    expires_at: expiresAt
  });

  if (error) {
    console.error("LOGIN_START_FAILED", error);
    return send(res, 500, { success: false, error: "LOGIN_START_FAILED" });
  }

  const bindingCookie = `__Host-ledev_login_bind=${encodeURIComponent(
    binding
  )}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${ttl}`;

  return send(
    res,
    200,
    {
      success: true,
      admin_id: admin.admin_id,
      login_code: code,
      expires_in: ttl
    },
    { "Set-Cookie": bindingCookie }
  );
}
