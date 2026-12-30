# Secure Healthcare Management System

**Course:** Secure Software Development

**Project Title:** Secure Healthcare Management System

**Team Members:**

1. YUSRA AMIRAH BINTI MOHD ARIFIN
2. SITI AISAH BINTI MOHD LUTFI
3. TENGKU ARASH DANIEL BIN TENGKU MOHD ABAS
4. SITI ZAHIRAH AMIRAH BINTI ZAHROLEZAM@MOHAMAD

**Date Submitted:**

**GitHub Repository Link:** https://github.com/yuseramir/PROJECT-SSDEV-L01-B05-G05.git

**GitHub Username(s):**

1. yuseramir
2. Zahirah1766
3. UltraZoner
4. askmlutfi

---

## Authentication Service

Part of the **Secure Healthcare Appointment and Patient Management System** (IKB21503 Secure Software Development).

## 1. Project description

This service handles registration, login, logout, password reset and sessions for three roles: patient, doctor and admin. Other services check the signed-in user through `GET /auth/me`. It runs on port 3001.

## 2. Installation

Requirements: Node.js 20 or later, PostgreSQL, and OpenSSL (included with Git for Windows).

```
cd services/auth
npm install
copy .env.example .env
```

(On macOS or Linux use `cp` instead of `copy`.)

In `.env`, set your PostgreSQL password in `DATABASE_URL`, and set `SESSION_SECRET` to a random string of at least 32 characters. Never commit `.env`.

Create the database tables:

```
npm run db:setup
```

### HTTPS certificate (local use)

```
mkdir certs
"C:\Program Files\Git\usr\bin\openssl.exe" req -x509 -newkey rsa:2048 -nodes -days 365 -keyout certs\key.pem -out certs\cert.pem -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

Then set these in `.env`:

```
COOKIE_SECURE=true
TLS_KEY_FILE=certs/key.pem
TLS_CERT_FILE=certs/cert.pem
```

## 3. How to run

```
npm start
```

Create the first admin (the password is shown once):

```
npm run create-admin -- admin@example.com
```

Run the tests while the service is running, in a second Command Prompt:

```
set BASE=https://localhost:3001
set NODE_EXTRA_CA_CERTS=certs\cert.pem
npm test
```

## 4. API

| Endpoint | Request | Success | Access |
|---|---|---|---|
| POST /auth/register | email, password | 202 | Public |
| POST /auth/login | email, password | 200, cookie, csrfToken | Public |
| GET /auth/me | cookie | 200: id, email, role, csrfToken | Signed in |
| POST /auth/logout | cookie, `X-CSRF-Token` | 200 | Signed in |
| POST /auth/doctors | email, password, cookie, `X-CSRF-Token` | 201 | Admin |
| POST /auth/forgot-password | email | 202 | Public |
| POST /auth/reset-password | token, password | 200 | Holder of token |

Passwords need 12 to 128 characters with upper case, lower case, a number and a symbol.

**For other services:** forward the user's `sid` cookie to `GET /auth/me` and treat anything other than 200 as not signed in. For POST, PUT, PATCH and DELETE, compare the `X-CSRF-Token` header with `csrfToken` and reply 403 if they differ.

## 5. Security features

- Passwords hashed with Argon2
- Server-side sessions with a new ID at login, 15-minute idle timeout and 8-hour maximum
- `HttpOnly`, `Secure` and `SameSite=Strict` cookie
- CSRF token on logout and doctor creation
- Login limit of 5 failures per account and IP address in 15 minutes
- Role-based access control
- Server-side input validation and parameterised queries through Prisma
- HTTPS (TLS 1.2 or later) and security headers from Helmet
- Generic error messages and security event logging

### Known limitations

- In development, the password reset token is printed in the server window, as there is no email service
- The certificate is self-signed
- Registration has no rate limit
- `npm audit` reports 4 high-severity findings in Prisma tooling dependencies

## 6. Dependencies

Express, express-session, connect-pg-simple, express-rate-limit, Helmet, Argon2, Zod, dotenv, Prisma with `@prisma/adapter-pg`. Exact versions are in `package.json` and `package-lock.json`.

## 7. Screenshots

### Automated tests
![17 tests passing](screenshots/tests.png)

### Login rate limiting
![Attempts 6 to 10 return 429](screenshots/rate-after.png)

### CSRF protection
![Logout without a token returns 403](screenshots/csrf-after.png)

### HTTPS and secure cookie
![Cookie with Secure flag](screenshots/https-after.png)

### Idle timeout
![Session rejected after inactivity](screenshots/timeout.png)
