import { db, ready, currentSession } from "../../lib/server.js";
import { send, method, body } from "../../lib/http.js";
export default async function handler(req,res) {
  if (!method(req,res)) return;
  if (!ready()) return send(res,503,{success:false,error:"SERVER_NOT_CONFIGURED"});
  const me = await currentSession(req);
  if (!me || me.role !== "SUPER_ADMIN") return send(res,403,{success:false,error:"FORBIDDEN"});
  const { admin_id } = body(req);
  if (typeof admin_id !== "string") return send(res,400,{success:false,error:"INVALID_ADMIN_ID"});
  const { data,error } = await db.rpc("revoke_admin_and_sessions",{p_admin_id:admin_id});
  if (error) return send(res,500,{success:false,error:"REVOCATION_FAILED"});
  return send(res,data?200:404,{success:!!data});
}