# LEDEV Admin

Vercel-hosted admin authentication with one-time login codes, server-side sessions, and a registration/revocation terminal.

## Stack
- Vercel Node.js Serverless Functions
- Supabase PostgreSQL
- bcrypt password hashing
- HttpOnly session cookies

## Setup
1. Create a Supabase project.
2. Run `supabase/migrations/001_admin_auth.sql` in the Supabase SQL editor.
3. Add the environment variables from `.env.example` to Vercel. Use the Supabase **service role** key only as a server-side Vercel environment variable. Never expose it in browser code.
4. Import this repository into Vercel and deploy.
5. Set `APP_ORIGIN` to the production URL.
6. Use the registration terminal with `ADMIN_REGISTRATION_SECRET` to create the first admin.

## Registration terminal
```bash
curl -X POST https://YOUR-DOMAIN/api/terminal/authorization/register \
  -H "Authorization: Bearer YOUR_ADMIN_REGISTRATION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"action":"menu"}'
```

Register:
```bash
curl -X POST https://YOUR-DOMAIN/api/terminal/authorization/register \
  -H "Authorization: Bearer YOUR_ADMIN_REGISTRATION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"action":"register","username":"admin1","password":"Use-A-Long-Unique-Password"}'
```

List:
```bash
curl -X POST https://YOUR-DOMAIN/api/terminal/authorization/register \
  -H "Authorization: Bearer YOUR_ADMIN_REGISTRATION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"action":"list"}'
```

Revoke:
```bash
curl -X POST https://YOUR-DOMAIN/api/terminal/authorization/register \
  -H "Authorization: Bearer YOUR_ADMIN_REGISTRATION_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"action":"revoke","admin_id":"ADM-..."}'
```

## Login behavior
Enter a username on `/login.html#admin`. The server issues a short-lived one-time code and the page navigates to `#admin?=ADMIN_ID_CODE`. The browser submits that code to the server. The server atomically consumes it and creates an HttpOnly session cookie.

A page refresh while the code URL is pending is denied by the browser navigation check and the code is invalidated. A code used on another device first is rejected on subsequent use. A failed network request never creates a session.

## Important
The URL code is a bearer credential while pending. Do not share it. HTTPS is required in production. The registration secret is effectively a root provisioning credential: keep it private, rotate it if exposed, and do not paste it into public issues or frontend code.

For high assurance, place the registration endpoint behind Vercel deployment protection or an IP allowlist in addition to its bearer secret. The endpoint intentionally returns admin IDs and usernames only to a caller possessing the registration secret.
# My-Secure
