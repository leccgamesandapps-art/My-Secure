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

  const { data, error } = await db.from("login_code_sessions")
    .select("id,expires_at,status,browser_binding_hash")
    .eq("admin_id",admin_id)
    .eq("code_hash",hash(login_code,process.env.LOGIN_CODE_SECRET))
    .maybeSingle();

  const valid = !error && data && data.status === "PENDING" &&
    new Date(data.expires_at).getTime() > Date.now() &&
    data.browser_binding_hash === hash(binding,process.env.LOGIN_CODE_SECRET);

  if (!valid) return send(res,401,{success:false,error:"AUTHORIZATION_LOGINCODE_IDENTIFY_DENIED"});
  return send(res,200,{success:true});
}
