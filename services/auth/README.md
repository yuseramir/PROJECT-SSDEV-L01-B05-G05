# Authentication Service (Healthcare System, port 3001)

## Run
Needs Node.js 20+ and PostgreSQL.

1. `npm install`
2. Copy `.env.example` to `.env`, then set your database password and a random `SESSION_SECRET`
3. `npm run db:setup`
4. `npm start`
5. In a second terminal: `npm test`

Create the first admin: `npm run create-admin -- admin@example.com`

## HTTPS (local, self-signed certificate)
Create `certs/key.pem` and `certs/cert.pem` with OpenSSL, set `TLS_KEY_FILE`, `TLS_CERT_FILE` and `COOKIE_SECURE=true` in `.env`, then restart. Never commit `certs/`. To run tests, set `BASE=https://localhost:3001` and `NODE_EXTRA_CA_CERTS=certs/cert.pem`.

## API
| Method | Path | Body | Success |
|---|---|---|---|
| POST | /auth/register | email, password | 202 |
| POST | /auth/login | email, password | 200 + `sid` cookie |
| POST | /auth/doctors | email, password (admin only + `X-CSRF-Token`) | 201 |
| POST | /auth/forgot-password | email | 202 |
| POST | /auth/reset-password | token, password | 200 |
| GET | /auth/me | (cookie) | 200: id, email, role |
| POST | /auth/logout | (cookie + `X-CSRF-Token`) | 200 |

Password: 12-128 characters with upper case, lower case, number and symbol.

Other services: forward the user's `sid` cookie to `GET /auth/me`; treat anything but 200 as not logged in.

CSRF: login and `/auth/me` return `csrfToken`. For POST, PUT, PATCH and DELETE, send it in the `X-CSRF-Token` header. Other services must compare that header with the `csrfToken` from `/auth/me` and reply 403 if they differ.

## Password reset
The token lasts 15 minutes and works once. There is no email server, so it is printed in the server window unless `NODE_ENV=production`. A real deployment must email it.

## Not done yet
Account lockout, password reset, security event logging.
