// Usage: npm run create-admin -- admin@example.com
require('dotenv').config();
const crypto = require('crypto');
const argon2 = require('argon2');
const { PrismaClient } = require('@prisma/client');
const { PrismaPg } = require('@prisma/adapter-pg');

const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL }) });

(async () => {
  const email = String(process.argv[2] || '').trim().toLowerCase();
  if (!/^\S+@\S+\.\S+$/.test(email)) throw new Error('Give an email: npm run create-admin -- admin@example.com');
  // Random password, so none is stored in the code or typed into the command line
  const password = `Aa1!${crypto.randomBytes(12).toString('hex')}`;
  await prisma.user.create({ data: { email, role: 'ADMIN', passwordHash: await argon2.hash(password) } });
  console.log(`Admin created: ${email}\nPassword (shown once): ${password}`);
})()
  .catch((err) => {
    console.error(err.code === 'P2002' ? 'That email already exists' : err.message);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
