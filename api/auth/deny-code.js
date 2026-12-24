import { db, ready, hash } from "../../lib/server.js";
import { send, method, body } from "../../lib/http.js";
export default async function handler(req,res) {
  if (!method(req,res)) return;
  if (!ready()) return send(res,503,{success:false,error:"SERVER_NOT_CONFIGURED"});
  const { admin_id, login_code } = body(req);
  if (typeof admin_id !== "string" || typeof login_code !== "string") return send(res,400,{success:false});
  await db.from("login_codes").update({invalidated_at:new Date().toISOString()})
    .eq("admin_id",admin_id).eq("code_hash",hash(login_code,process.env.LOGIN_CODE_SECRET))
    .is("consumed_at",null).is("invalidated_at",null);
  return send(res,200,{success:true});
}