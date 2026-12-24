import { db, ready, currentSession } from "../../lib/server.js";
import { send, method } from "../../lib/http.js";
export default async function handler(req,res) {
  if (!method(req,res,"GET")) return;
  if (!ready()) return send(res,503,{success:false,error:"SERVER_NOT_CONFIGURED"});
  const me = await currentSession(req);
  if (!me || me.role !== "SUPER_ADMIN") return send(res,403,{success:false,error:"FORBIDDEN"});
  const { data,error } = await db.from("admins").select("admin_id,username,role,status,created_at").order("created_at");
  if (error) return send(res,500,{success:false,error:"LIST_FAILED"});
  return send(res,200,{success:true,admins:data});
}