import { currentSession, db, ready } from "../../lib/server.js";
import { send, method, body, requireOrigin } from "../../lib/http.js";

export default async function handler(req, res) {
  if (!method(req, res) || !requireOrigin(req)) {
    return send(res, 403, { success: false, error: "ORIGIN_DENIED" });
  }
  if (!ready()) {
    return send(res, 503, { success: false, error: "SERVER_NOT_CONFIGURED" });
  }

  const session = await currentSession(req);
  if (!session) {
    return send(res, 401, { success: false, error: "NO_SESSION" });
  }

  const { admin_id } = body(req);
  if (typeof admin_id !== "string" || !/^ADM-[A-F0-9]{10,20}$/i.test(admin_id)) {
    return send(res, 400, { success: false, error: "INVALID_ADMIN_ID" });
  }

  // Prevent self-revoke for safety
  if (admin_id === session.admin_id) {
    return send(res, 400, { success: false, error: "CANNOT_REVOKE_SELF" });
  }

  const { data, error } = await db.rpc("revoke_admin_and_sessions", {
    p_admin_id: admin_id
  });

  if (error) {
    return send(res, 500, { success: false, error: "REVOCATION_FAILED" });
  }

  if (!data) {
    return send(res, 404, {
      success: false,
      error: "ADMIN_NOT_FOUND_OR_ALREADY_REVOKED"
    });
  }

  await db.from("authorization_logs").insert({
    admin_id,
    event_type: "ADMIN_REVOKED",
    status: "SUCCESS"
  });

  return send(res, 200, {
    success: true,
    admin_id,
    message: "ADMIN_REVOKED_AND_SESSIONS_INVALIDATED"
  });
}
