import { db, ready, hash, randomToken, seconds } from "../../lib/server.js";
import { send, method, body, requireOrigin } from "../../lib/http.js";

// Step 1: identify the administrator by username only and issue a short-lived,
// single-use challenge. The password is deliberately NOT accepted on this step.
export default async function handler(req, res) {
  if (!method(req,res) || !requireOrigin(req)) return send(res,403,{success:false,error:"ORIGIN_DENIED"});
  if (!ready()) return send(res,503,{success:false,error:"SERVER_NOT_CONFIGURED"});

  const { username } = body(req);
  if (typeof username !== "string" || username.trim().length < 3 || username.length > 64)
    return send(res,400,{success:false,error:"INVALID_USERNAME"});

  const name = username.trim();
  const { data: admin, error: lookupError } = await db.from("admins")
    .select("admin_id,username,status")
    .eq("username",name).maybeSingle();

  // Do not expose whether an account exists through different error messages.
  if (lookupError || !admin || admin.status !== "ACTIVE")
    return send(res,401,{success:false,error:"ADMIN_IDENTIFICATION_FAILED"});

  // Invalidate older unconsumed challenges for this administrator. This keeps
  // the newest username-identification attempt as the active pending attempt.
  await db.from("login_codes").update({invalidated_at:new Date().toISOString()})
    .eq("admin_id",admin.admin_id).is("consumed_at",null).is("invalidated_at",null);

  const code = randomToken(32);
  const ttl = Math.min(seconds("LOGIN_CODE_TTL_SECONDS",300),600);
  const { error: insertError } = await db.from("login_codes").insert({
    admin_id:admin.admin_id,
    code_hash:hash(code,process.env.LOGIN_CODE_SECRET),
    expires_at:new Date(Date.now()+ttl*1000).toISOString()
  });
  if (insertError) return send(res,500,{success:false,error:"LOGIN_START_FAILED"});

  return send(res,200,{success:true,admin_id:admin.admin_id,login_code:code,expires_in:ttl});
}
