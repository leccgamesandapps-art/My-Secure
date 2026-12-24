import { send, method, clearCookie, requireOrigin } from "../../lib/http.js";
import { ready } from "../../lib/server.js";

export default async function handler(req, res) {
  if (!method(req, res) || !requireOrigin(req)) {
    return send(res, 403, { success: false, error: "ORIGIN_DENIED" });
  }
  if (!ready()) {
    return send(res, 503, { success: false, error: "SERVER_NOT_CONFIGURED" });
  }

  return send(
    res,
    200,
    { success: true, logged_out: true },
    { "Set-Cookie": clearCookie() }
  );
}
