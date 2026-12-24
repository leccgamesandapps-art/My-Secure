import bcrypt from "bcryptjs";
import { db, ready, hash, randomToken, seconds } from "../../lib/server.js";
import { send, method, body, requireOrigin } from "../../lib/http.js";

export default async function handler(req, res) {
  if (!method(req,res) || !requireOrigin(req)) return send(res,403,{success:false,error:"ORIGIN_DENIED"});
  if (!ready()) return send(res,503,{success:false,error:"SERVER_NOT_CONFIGURED"});
  const { username, password } = body(req);
  if (typeof username !== "string" || username.trim().length < 3 || username.length > 64 ||
      typeof password !== "string" || password.length < 1 || password.length > 128)
    return send(res,400,{success:false,error:"INVALID_CREDENTIALS"});
  const name = username.trim();
  const { data: admin } = await db.from("admins").select("admin_id,username,password_hash,status")
    .eq("username",name).maybeSingle();
  // Use a generic response for unknown usernames to avoid account enumeration.
  if (!admin || admin.status !== "ACTIVE" || !(await bcrypt.compare(password, admin.password_hash)))
    return send(res,401,{success:false,error:"INVALID_CREDENTIALS"});
  const code = randomToken(32);
  const ttl = seconds("LOGIN_CODE_TTL_SECONDS",300);
  const { error } = await db.from("login_codes").insert({
    admin_id:admin.admin_id, code_hash:hash(code,process.env.LOGIN_CODE_SECRET),
    expires_at:new Date(Date.now()+ttl*1000).toISOString()
  });
  if (error) return send(res,500,{success:false,error:"LOGIN_START_FAILED"});
  return send(res,200,{success:true,admin_id:admin.admin_id,login_code:code,expires_in:ttl});
}