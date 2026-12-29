// Run while the service is running: npm test
const BASE = process.env.BASE || 'http://localhost:3001';
const user = { email: `test${Date.now()}@example.com`, password: 'Str0ng!Passw0rd' };
let failed = 0;

async function check(name, expected, path, { body, cookie, method, token } = {}) {
  const res = await fetch(BASE + path, {
    method: method || (body ? 'POST' : 'GET'),
    headers: { 'Content-Type': 'application/json', ...(cookie && { Cookie: cookie }), ...(token && { 'X-CSRF-Token': token }) },
    body: typeof body === 'string' ? body : body && JSON.stringify(body),
  });
  const pass = res.status === expected;
  if (!pass) failed++;
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${name} (${res.status})`);
  return res.headers.get('set-cookie')?.split(';')[0];
}

(async () => {
  await check('register', 202, '/auth/register', { body: user });
  await check('duplicate email gives same reply', 202, '/auth/register', { body: user });
  await check('weak password rejected', 400, '/auth/register', { body: { email: 'a@b.com', password: '123' } });
  await check('self-chosen role rejected', 400, '/auth/register', { body: { ...user, role: 'ADMIN' } });
  await check('wrong password rejected', 401, '/auth/login', { body: { ...user, password: 'wrong' } });
  await check('SQL injection input rejected', 400, '/auth/login', { body: { email: "' OR 1=1--", password: 'x' } });
  await check('broken JSON handled', 400, '/auth/login', { body: '{bad' });
  await check('no session rejected', 401, '/auth/me');
  const cookie = await check('login', 200, '/auth/login', { body: user });
  await check('me with session', 200, '/auth/me', { cookie });
  const me = await (await fetch(`${BASE}/auth/me`, { headers: { Cookie: cookie } })).json();
  await check('patient cannot create doctor', 403, '/auth/doctors', { cookie, token: me.csrfToken, body: { ...user, email: `d${user.email}` } });
  await check('reset request for unknown email gives same reply', 202, '/auth/forgot-password', { body: { email: 'nobody@example.com' } });
  await check('fake reset token rejected', 400, '/auth/reset-password', { body: { token: 'a'.repeat(64), password: user.password } });
  await check('logout without CSRF token blocked', 403, '/auth/logout', { cookie, method: 'POST' });
  await check('logout with wrong CSRF token blocked', 403, '/auth/logout', { cookie, method: 'POST', token: 'wrong' });
  await check('logout with CSRF token', 200, '/auth/logout', { cookie, method: 'POST', token: me.csrfToken });
  await check('old cookie rejected after logout', 401, '/auth/me', { cookie });
  process.exit(failed ? 1 : 0);
})();
