import bcrypt from "bcryptjs";
import { db, ready, adminId, timingSafeString } from "../../../lib/server.js";
import { send, method, body } from "../../../lib/http.js";

export default async function handler(req,res) {
  if (!method(req,res)) return;
  if (!ready()) return send(res,503,{success:false,error:"SERVER_NOT_CONFIGURED"});
  const supplied = (req.headers.authorization || "").replace(/^Bearer\s+/i,"");
  if (!timingSafeString(supplied,process.env.ADMIN_REGISTRATION_SECRET))
    return send(res,401,{success:false,error:"TERMINAL_AUTHORIZATION_DENIED"});
  const input = body(req);
  if (input.action === "menu") return send(res,200,{success:true,menu:["register","list","revoke"]});
  if (input.action === "register") {
    const username = typeof input.username === "string" ? input.username.trim() : "";
    const password = typeof input.password === "string" ? input.password : "";
    if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username))
      return send(res,400,{success:false,error:"USERNAME_MUST_BE_3_TO_32_SAFE_CHARACTERS"});
    if (password.length < 12 || password.length > 128)
      return send(res,400,{success:false,error:"PASSWORD_MUST_BE_12_TO_128_CHARACTERS"});
    const password_hash = await bcrypt.hash(password,12);
    const id = adminId();
    const { data,error } = await db.from("admins").insert({
      admin_id:id,username,password_hash,role:"ADMIN",status:"ACTIVE"
    }).select("admin_id,username,role,status").single();
    if (error) return send(res,error.code === "23505" ? 409 : 500,
      {success:false,error:error.code === "23505" ? "USERNAME_ALREADY_EXISTS" : "REGISTRATION_FAILED"});
    return send(res,201,{success:true,message:"ADMIN_REGISTERED",admin:data});
  }
  if (input.action === "list") {
    const { data,error } = await db.from("admins").select("username,admin_id,role,status,created_at").order("created_at");
    if (error) return send(res,500,{success:false,error:"LIST_FAILED"});
    return send(res,200,{success:true,admins:data});
  }
  if (input.action === "revoke") {
    if (typeof input.admin_id !== "string" || !input.admin_id.startsWith("ADM-"))
      return send(res,400,{success:false,error:"INVALID_ADMIN_ID"});
    const { data,error } = await db.rpc("revoke_admin_and_sessions",{p_admin_id:input.admin_id});
    if (error) return send(res,500,{success:false,error:"REVOCATION_FAILED"});
    if (!data) return send(res,404,{success:false,error:"ADMIN_NOT_FOUND_OR_ALREADY_REVOKED"});
    await db.from("authorization_logs").insert({admin_id:input.admin_id,event_type:"ADMIN_REVOKED",status:"SUCCESS"});
    return send(res,200,{success:true,message:"ADMIN_REVOKED_AND_SESSIONS_INVALIDATED",admin_id:input.admin_id});
  }
  return send(res,400,{success:false,error:"UNKNOWN_ACTION"});
}