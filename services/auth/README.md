# Authentication Service (Healthcare System, port 3001)

## Run
Needs Node.js 20+ and PostgreSQL.

1. `npm install`
2. Copy `.env.example` to `.env`, then set your database password and a random `SESSION_SECRET`
3. `npm run db:setup`
4. `npm start`
5. In a second terminal: `npm test`

## API
| Method | Path | Body | Success |
|---|---|---|---|
| POST | /auth/register | email, password | 202 |
| POST | /auth/login | email, password | 200 + `sid` cookie |
| GET | /auth/me | (cookie) | 200: id, email, role |
| POST | /auth/logout | (cookie) | 200 |

Password: 12-128 characters with upper case, lower case, number and symbol.

Other services: forward the user's `sid` cookie to `GET /auth/me`; treat anything but 200 as not logged in.

## Not done yet
CSRF token, login rate limit and lockout, password reset, HTTPS, security event logging.
