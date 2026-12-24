import { currentSession, db, ready } from "../../lib/server.js";
import { send, method, requireOrigin } from "../../lib/http.js";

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

  const { data, error } = await db
    .from("admins")
    .select("admin_id,username,role,status,created_at,revoked_at")
    .order("created_at", { ascending: true });

  if (error) {
    return send(res, 500, { success: false, error: "LIST_FAILED" });
  }

  return send(res, 200, {
    success: true,
    total: data.length,
    admins: data
  });
}
