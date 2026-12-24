import bcrypt from "bcryptjs";
import {
  db,
  ready,
  adminId,
  timingSafeString
} from "../../lib/server.js";
import { send, method, body } from "../../lib/http.js";

export default async function handler(req, res) {
  if (!method(req, res, "POST")) return;

  if (!ready()) {
    return send(res, 503, {
      success: false,
      error: "SERVER_NOT_CONFIGURED"
    });
  }

  const supplied = (req.headers.authorization || "")
    .replace(/^Bearer\s+/i, "");

  if (!timingSafeString(
    supplied,
    process.env.ADMIN_REGISTRATION_SECRET
  )) {
    return send(res, 401, {
      success: false,
      error: "AUTHCORE_AUTHORIZATION_DENIED"
    });
  }

  const input = body(req);
  const type = input.type;

  // REGISTER
  if (type === "register") {
    const username =
      typeof input.username === "string"
        ? input.username.trim()
        : "";

    const password =
      typeof input.password === "string"
        ? input.password
        : "";

    if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username)) {
      return send(res, 400, {
        success: false,
        error: "INVALID_USERNAME"
      });
    }

    if (password.length < 12 || password.length > 128) {
      return send(res, 400, {
        success: false,
        error: "PASSWORD_MUST_BE_12_TO_128_CHARACTERS"
      });
    }

    const password_hash = await bcrypt.hash(password, 12);
    const id = adminId();

    const { data, error } = await db
      .from("admins")
      .insert({
        admin_id: id,
        username,
        password_hash,
        role: "ADMIN",
        status: "ACTIVE"
      })
      .select("admin_id,username,role,status,created_at")
      .single();

    if (error) {
      return send(
        res,
        error.code === "23505" ? 409 : 500,
        {
          success: false,
          error: error.code === "23505"
            ? "USERNAME_ALREADY_EXISTS"
            : "REGISTRATION_FAILED"
        }
      );
    }

    await db.from("authorization_logs").insert({
      admin_id: id,
      event_type: "ADMIN_REGISTERED",
      status: "SUCCESS"
    });

    return send(res, 201, {
      success: true,
      type: "register",
      admin: data
    });
  }

  // LIST ALL ADMINS, PAGINATED
  if (type === "list") {
    const admins = [];
    const pageSize = 500;
    let offset = 0;

    while (true) {
      const { data, error } = await db
        .from("admins")
        .select("username,admin_id")
        .order("username", { ascending: true })
        .range(offset, offset + pageSize - 1);

      if (error) {
        return send(res, 500, {
          success: false,
          error: "LIST_FAILED"
        });
      }

      admins.push(...data);

      if (data.length < pageSize) break;
      offset += pageSize;
    }

    return send(res, 200, {
      success: true,
      type: "list",
      total: admins.length,
      admins
    });
  }

  // REVOKE (retain old "revoked" alias)
  if (type === "revoke" || type === "revoked") {
    const admin_id = input.admin_id;

    if (
      typeof admin_id !== "string" ||
      !/^ADM-[A-F0-9]{14}$/i.test(admin_id)
    ) {
      return send(res, 400, {
        success: false,
        error: "INVALID_ADMIN_ID"
      });
    }

    const { data, error } = await db.rpc(
      "revoke_admin_and_sessions",
      { p_admin_id: admin_id }
    );

    if (error) {
      return send(res, 500, {
        success: false,
        error: "REVOCATION_FAILED"
      });
    }

    if (!data) {
      return send(res, 404, {
        success: false,
        error: "ADMIN_NOT_FOUND_OR_ALREADY_REVOKED"
      });
    }

    await db.from("authorization_logs").insert({
      admin_id,
      event_type: "ADMIN_REVOKED",
      status: "SUCCESS"
    });

    return send(res, 200, {
      success: true,
      type: "revoke",
      admin_id,
      message: "ADMIN_REVOKED_AND_SESSIONS_INVALIDATED"
    });
  }

  return send(res, 400, {
    success: false,
    error: "UNKNOWN_AUTHCORE_COMMAND",
    supported_types: ["register", "list", "revoke"]
  });
}
