import { db, ready, hash } from "../../lib/server.js";
import { send, method, body, cookie, requireOrigin } from "../../lib/http.js";

export default async function handler(req, res) {
  if (!method(req, res) || !requireOrigin(req)) {
    return send(res, 403, { success: false, error: "ORIGIN_DENIED" });
  }
  if (!ready()) {
    return send(res, 503, { success: false, error: "SERVER_NOT_CONFIGURED" });
  }

  const { admin_id, login_code } = body(req);

  if (
    typeof admin_id !== "string" ||
    typeof login_code !== "string" ||
    login_code.length !== 100
  ) {
    return send(res, 400, { success: false, error: "INVALID_REQUEST" });
  }

  const codeHash = hash(login_code, process.env.LOGIN_CODE_SECRET);

  await db
    .from("login_code_sessions")
    .update({
      status: "DENIED",
      denied_at: new Date().toISOString()
    })
    .eq("admin_id", admin_id)
    .eq("code_hash", codeHash)
    .eq("status", "PENDING");

  const clearBinding =
    "__Host-ledev_login_bind=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";

  return send(
    res,
    200,
    { success: true, denied: true },
    { "Set-Cookie": clearBinding }
  );
}
