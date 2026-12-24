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
  const binding = cookie(req, "__Host-ledev_login_bind");

  if (
    typeof admin_id !== "string" ||
    typeof login_code !== "string" ||
    login_code.length !== 100 ||
    !binding
  ) {
    return send(res, 401, {
      success: false,
      error: "AUTHORIZATION_LOGINCODE_IDENTIFY_DENIED"
    });
  }

  const codeHash = hash(login_code, process.env.LOGIN_CODE_SECRET);
  const bindingHash = hash(binding, process.env.LOGIN_CODE_SECRET);

  const { data: codeRow, error } = await db
    .from("login_code_sessions")
    .select("status,expires_at,browser_binding_hash")
    .eq("admin_id", admin_id)
    .eq("code_hash", codeHash)
    .maybeSingle();

  if (
    error ||
    !codeRow ||
    codeRow.status !== "PENDING" ||
    new Date(codeRow.expires_at).getTime() <= Date.now() ||
    codeRow.browser_binding_hash !== bindingHash
  ) {
    return send(res, 401, {
      success: false,
      error: "AUTHORIZATION_LOGINCODE_IDENTIFY_DENIED"
    });
  }

  return send(res, 200, { success: true, valid: true });
}
