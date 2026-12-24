import { createClient } from "@supabase/supabase-js";
import crypto from "node:crypto";

export const db = createClient(process.env.SUPABASE_URL || "", process.env.SUPABASE_SERVICE_ROLE_KEY || "", {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false }
});
export function ready() {
  return !!(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY &&
    process.env.ADMIN_REGISTRATION_SECRET && process.env.SESSION_SECRET && process.env.LOGIN_CODE_SECRET);
}
export function hash(value, secret) {
  return crypto.createHmac("sha256", secret).update(value).digest("hex");
}
export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}
export function adminId() {
  return "ADM-" + crypto.randomBytes(7).toString("hex").toUpperCase();
}
export function seconds(name, fallback) {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 86400 * 30) : fallback;
}
export async function currentSession(req) {
  const raw = getCookie(req, "__Host-ledev_session");
  if (!raw) return null;
  const tokenHash = hash(raw, process.env.SESSION_SECRET);
  const { data: session } = await db.from("admin_sessions")
    .select("admin_id,expires_at,revoked_at")
    .eq("session_token_hash", tokenHash).maybeSingle();
  if (!session || session.revoked_at || new Date(session.expires_at).getTime() <= Date.now()) return null;
  const { data: admin } = await db.from("admins")
    .select("admin_id,username,role,status").eq("admin_id", session.admin_id).maybeSingle();
  if (!admin || admin.status !== "ACTIVE") return null;
  return { ...admin };
}
function getCookie(req, name) {
  const raw = req.headers.cookie || "";
  const item = raw.split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  if (!item) return "";
  try { return decodeURIComponent(item.slice(name.length + 1)); } catch { return ""; }
}
export function timingSafeString(a, b) {
  const x = Buffer.from(String(a || ""));
  const y = Buffer.from(String(b || ""));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
