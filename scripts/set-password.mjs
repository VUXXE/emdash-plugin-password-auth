#!/usr/bin/env node
/**
 * Set or revoke a password in Cloudflare D1 using two-stage PBKDF2
 * (100k email-bound stretching + 5k salted server hash) without logging plaintext.
 *
 * Usage:
 *   npx emdash-password-set --email admin@example.com --db-name your-db --remote
 */
import { spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { deriveClientSecret, hashPassword, validatePassword } from '../src/hash.js';

const PLUGIN_STORAGE_ID = 'auth:password';
const COLLECTION = 'passwords';
const DEFAULT_DB_NAME = 'DB';

const { values } = parseArgs({
  options: {
    email: { type: 'string' },
    password: { type: 'string' },
    remote: { type: 'boolean', default: true },
    'db-name': { type: 'string', default: DEFAULT_DB_NAME },
    remove: { type: 'boolean', default: false },
    help: { type: 'boolean', default: false },
  },
});

if (values.help || !values.email) {
  console.log(
    [
      'Usage: npx emdash-password-set --email <address> [options]',
      '',
      '  --email <address>   User email in D1 users table',
      '  --password <value>  Password (or set $PASSWORD, otherwise prompted)',
      `  --db-name <name>    D1 database or binding name (default: ${DEFAULT_DB_NAME})`,
      '  --remove            Revoke password login for this user',
    ].join('\n'),
  );
  process.exit(values.help ? 0 : 1);
}

const email = values.email.trim().toLowerCase();
const quote = (v) => `'${String(v).replace(/'/g, "''")}'`;

function runD1(sql) {
  const args = [
    'wrangler',
    'd1',
    'execute',
    values['db-name'],
    values.remote ? '--remote' : '--local',
    '--command',
    sql,
    '--json',
    '--yes',
  ];
  const res = spawnSync('npx', args, { encoding: 'utf8' });
  if (res.status !== 0) {
    console.error(res.stderr || res.stdout);
    process.exit(res.status ?? 1);
  }
  const start = res.stdout.indexOf('[');
  if (start === -1) return [];
  try {
    return JSON.parse(res.stdout.slice(start))?.[0]?.results ?? [];
  } catch {
    return [];
  }
}

function promptHidden(question) {
  if (!process.stdin.isTTY) {
    return new Promise((resolve) => {
      let data = '';
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (chunk) => (data += chunk));
      process.stdin.on('end', () => resolve(data.trim()));
    });
  }
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    const write = rl._writeToOutput.bind(rl);
    let muted = false;
    rl._writeToOutput = (chunk) => {
      if (!muted) write(chunk);
    };
    rl.question(question, (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
    muted = true;
  });
}

const [user] = runD1(`SELECT id, email, disabled FROM users WHERE email = ${quote(email)} LIMIT 1;`);
if (!user) {
  console.error(`No user found in D1 with email: ${email}`);
  process.exit(1);
}
if (user.disabled === 1) {
  console.error(`User ${email} is disabled.`);
  process.exit(1);
}

if (values.remove) {
  runD1(
    `DELETE FROM _plugin_storage WHERE plugin_id = ${quote(PLUGIN_STORAGE_ID)} AND collection = ${quote(COLLECTION)} AND id = ${quote(user.id)};`,
  );
  console.log(`Password removed for ${email}.`);
  process.exit(0);
}

let password = values.password ?? process.env.PASSWORD;
if (!password) {
  password = await promptHidden(`Password for ${email} (min 12 chars): `);
  if (process.stdin.isTTY) {
    const again = await promptHidden('Confirm password: ');
    if (password !== again) {
      console.error('Passwords do not match.');
      process.exit(1);
    }
  }
}

const err = validatePassword(password);
if (err) {
  console.error(err);
  process.exit(1);
}

const clientSecret = await deriveClientSecret(email, password);
const hash = await hashPassword(clientSecret);
const now = new Date().toISOString();
const dataJson = JSON.stringify({ hash, updatedAt: now, updatedBy: 'cli' });

runD1(
  `INSERT INTO _plugin_storage (plugin_id, collection, id, data, updated_at)
   VALUES (${quote(PLUGIN_STORAGE_ID)}, ${quote(COLLECTION)}, ${quote(user.id)}, ${quote(dataJson)}, ${quote(now)})
   ON CONFLICT(plugin_id, collection, id)
   DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at;`,
);

console.log(`Password updated in D1 (${values['db-name']}) for ${email}.`);
