import { db, ready, hash } from "../../lib/server.js";
import { send, method, cookie, clearCookie } from "../../lib/http.js";
export default async function handler(req,res) {
  if (!method(req,res,"POST")) return;
  if (ready()) {
    const raw = cookie(req,"__Host-ledev_session");
    if (raw) await db.from("admin_sessions").update({revoked_at:new Date().toISOString()})
      .eq("session_token_hash",hash(raw,process.env.SESSION_SECRET)).is("revoked_at",null);
  }
  return send(res,200,{success:true},{"Set-Cookie":clearCookie()});
}