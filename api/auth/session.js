import { currentSession, ready } from "../../lib/server.js";
import { send, method, requireOrigin } from "../../lib/http.js";

export default async function handler(req, res) {
  if (!method(req, res, "GET") && !method(req, res, "POST")) return;
  if (!requireOrigin(req)) {
    return send(res, 403, { success: false, error: "ORIGIN_DENIED" });
  }
  if (!ready()) {
    return send(res, 503, { success: false, error: "SERVER_NOT_CONFIGURED" });
  }

  const admin = await currentSession(req);
  if (!admin) {
    return send(res, 401, { success: false, error: "NO_SESSION" });
  }

  return send(res, 200, {
    success: true,
    admin: {
      admin_id: admin.admin_id,
      username: admin.username,
      role: admin.role
    }
  });
}
