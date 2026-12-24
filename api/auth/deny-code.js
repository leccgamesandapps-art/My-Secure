import { db, ready, hash } from "../../lib/server.js";
import { send, method, body, cookie, requireOrigin } from "../../lib/http.js";

export default async function handler(req,res) {
  if (!method(req,res) || !requireOrigin(req)) return send(res,403,{success:false,error:"ORIGIN_DENIED"});
  if (!ready()) return send(res,503,{success:false,error:"SERVER_NOT_CONFIGURED"});

  const { admin_id, login_code } = body(req);
  const binding = cookie(req,"__Host-ledev_login_bind");
  if (typeof admin_id !== "string" || typeof login_code !== "string" ||
      login_code.length !== 100 || !binding)
    return send(res,401,{success:false,error:"AUTHORIZATION_LOGINCODE_IDENTIFY_DENIED"});

  const { error } = await db.from("login_code_sessions").update({status:"DENIED"})
    .eq("admin_id",admin_id)
    .eq("code_hash",hash(login_code,process.env.LOGIN_CODE_SECRET))
    .eq("browser_binding_hash",hash(binding,process.env.LOGIN_CODE_SECRET))
    .eq("status","PENDING");

  if (error) return send(res,500,{success:false,error:"LOGIN_CODE_DENY_FAILED"});
  const clearBinding = "__Host-ledev_login_bind=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
  return send(res,200,{success:true},{"Set-Cookie":clearBinding});
}
