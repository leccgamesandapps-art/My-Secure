# LEDEV Admin v2.0

Secure two-stage administrator authentication for LEDEV.

**Website:** https://ledev-admin.vercel.app  
**Repository:** https://github.com/leccgamesandapps-art/My-Secure

## Stack
- Vercel Serverless Functions (Node.js)
- Supabase PostgreSQL + service role
- bcrypt password hashing
- HttpOnly + `__Host-` cookies
- One-time 100-character LoginCode bound to the browser

## Required Environment Variables (Vercel)

| Variable | How to get / generate |
|----------|-----------------------|
| `SUPABASE_URL` | Supabase → Project Settings → API → Project URL |
| `SUPABASE_SERVICE_ROLE_KEY` | Supabase → Project Settings → API → `service_role` key (secret) |
| `ADMIN_REGISTRATION_SECRET` | Generate a long random string (e.g. `openssl rand -hex 32`) |
| `SESSION_SECRET` | Generate a long random string |
| `LOGIN_CODE_SECRET` | Generate a long random string |
| `APP_ORIGIN` | `https://ledev-admin.vercel.app` |
| `LOGIN_CODE_TTL_SECONDS` | `300` (5 minutes) |
| `SESSION_TTL_SECONDS` | `28800` (8 hours) |

Never put the service role key or any secret in frontend code.

## Database Setup (do this once)

1. Open Supabase → SQL Editor
2. Paste and run the entire file: `supabase/RESET_AND_INSTALL.sql`
3. Paste and run: `supabase/VERIFY_RESET.sql`
4. Confirm 4 tables + 2 functions + RLS enabled

## Register the first admin (AuthCore terminal)

```bash
curl -X POST https://ledev-admin.vercel.app/api/terminal/authcore \
  -H "Authorization: Bearer YOUR_ADMIN_REGISTRATION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"type":"register","username":"youradmin","password":"YourLongSecurePassword123!"}'
```

List admins:
```bash
curl -X POST https://ledev-admin.vercel.app/api/terminal/authcore \
  -H "Authorization: Bearer YOUR_ADMIN_REGISTRATION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"type":"list"}'
```

Revoke:
```bash
curl -X POST https://ledev-admin.vercel.app/api/terminal/authcore \
  -H "Authorization: Bearer YOUR_ADMIN_REGISTRATION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"type":"revoke","admin_id":"ADM-XXXXXXXXXXXX"}'
```

## Login flow
1. Go to `/login.html#login`
2. Enter username → server creates a 100-char LoginCode + browser binding cookie
3. Page moves to `#login?=LoginCode&admin_id=...&code=...`
4. Enter password → server verifies code + binding + bcrypt, then creates session cookie
5. Redirect to `/dashboard.html`

Security guarantees:
- Copied LoginCode URL cannot be used on another browser
- Page refresh on pending code invalidates it
- Wrong password does not consume the code
- Expired / already-used codes fail

## Termux / local replace + push (optional)

```bash
cd ~/My-Secure   # or your clone path
git pull origin main
# edit files if needed
git add .
git commit -m "update"
git push origin main
```

Vercel will auto-deploy from the main branch.
