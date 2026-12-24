import { db, ready, currentSession } from "../../lib/server.js";
import { send, method } from "../../lib/http.js";
export default async function handler(req,res) {
  if (!method(req,res,"GET")) return;
  if (!ready()) return send(res,503,{success:false,error:"SERVER_NOT_CONFIGURED"});
  const admin = await currentSession(req);
  if (!admin) return send(res,401,{success:false,error:"UNAUTHORIZED"});
  return send(res,200,{success:true,admin});
}