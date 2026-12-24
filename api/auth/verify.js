import bcrypt from "bcryptjs";
import { db, ready, hash, randomToken, seconds } from "../../lib/server.js";
import {
  send,
  method,
  body,
  cookie,
  cookieHeader,
  requireOrigin
} from "../../lib/http.js";

export default async function handler(req, res) {
  if (!method(req, res) || !requireOrigin(req)) {
    return send(res, 403, { success: false, error: "ORIGIN_DENIED" });
  }
  if (!ready()) {
    return send(res, 503, { success: false, error: "SERVER_NOT_CONFIGURED" });
  }

  const { admin_id, login_code, password } = body(req);
  const binding = cookie(req, "__Host-ledev_login_bind");

  if (
    typeof admin_id !== "string" ||
    typeof login_code !== "string" ||
    login_code.length !== 100 ||
    typeof password !== "string" ||
    password.length < 1 ||
    password.length > 128 ||
    !binding
  ) {
    return send(res, 401, {
      success: false,
      error: "AUTHORIZATION_LOGINCODE_IDENTIFY_DENIED"
    });
  }

  const codeHash = hash(login_code, process.env.LOGIN_CODE_SECRET);
  const bindingHash = hash(binding, process.env.LOGIN_CODE_SECRET);

  const { data: codeRow, error: codeError } = await db
    .from("login_code_sessions")
    .select("id,expires_at,status,browser_binding_hash")
    .eq("admin_id", admin_id)
    .eq("code_hash", codeHash)
    .maybeSingle();

  if (
    codeError ||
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

  const { data: admin, error: adminError } = await db
    .from("admins")
    .select("admin_id,username,password_hash,role,status")
    .eq("admin_id", admin_id)
    .maybeSingle();

  if (
    adminError ||
    !admin ||
    admin.status !== "ACTIVE" ||
    !(await bcrypt.compare(password, admin.password_hash))
  ) {
    return send(res, 401, { success: false, error: "INVALID_CREDENTIALS" });
  }

  const { data, error } = await db.rpc("consume_admin_login_code_session", {
    p_admin_id: admin_id,
    p_code_hash: codeHash,
    p_browser_binding_hash: bindingHash
  });

  if (error || !data || data.length !== 1) {
    return send(res, 401, {
      success: false,
      error: "AUTHORIZATION_LOGINCODE_IDENTIFY_DENIED"
    });
  }

  const token = randomToken(48);
  const ttl = seconds("SESSION_TTL_SECONDS", 28800);

  const { error: sessionError } = await db.from("admin_sessions").insert({
    admin_id,
    session_token_hash: hash(token, process.env.SESSION_SECRET),
    expires_at: new Date(Date.now() + ttl * 1000).toISOString()
  });

  if (sessionError) {
    return send(res, 500, { success: false, error: "SESSION_CREATE_FAILED" });
  }

  await db.from("authorization_logs").insert({
    admin_id,
    event_type: "LOGIN",
    status: "SUCCESS"
  });

  const clearBinding =
    "__Host-ledev_login_bind=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";

  return send(
    res,
    200,
    {
      success: true,
      admin: {
        admin_id,
        username: admin.username,
        role: admin.role
      }
    },
    {
      "Set-Cookie": [cookieHeader(token, ttl), clearBinding]
    }
  );
}
