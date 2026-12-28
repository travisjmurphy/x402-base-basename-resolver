// Secret, wallet-fragment, PII and hygiene scanner for this package.
// Forbidden wallet fragments are assembled at runtime so this file does not contain them.
import { readdirSync, readFileSync, statSync, lstatSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

const ROOT = resolve(process.argv[2] ?? new URL('..', import.meta.url).pathname);
const SKIP = new Set(['node_modules', '.git', '.wrangler']);
const frag1 = ['a', '8', 'a', 'd'].join('');
const frag2 = ['0x', '2f', '01'].join('');
const frag3 = ['0x', '88', '3a'].join('');

const PATTERNS = [
  { name: 'retired_wallet_fragment', re: new RegExp(frag1, 'i') },
  { name: 'unconfirmed_wallet_fragment', re: new RegExp(frag2, 'i') },
  { name: 'wallet_fragment_883a', re: new RegExp(frag3, 'i') },
  { name: 'private_key_pem', re: /-----BEGIN (EC |RSA |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'aws_key', re: /AKIA[0-9A-Z]{16}/ },
  { name: 'github_pat', re: /gh[pousr]_[A-Za-z0-9_]{30,}/ },
  { name: 'npm_token', re: /npm_[A-Za-z0-9]{30,}/ },
  { name: 'email_address', re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/ },
];

const findings = [];
let filesScanned = 0;
function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const full = join(dir, name);
    if (lstatSync(full).isSymbolicLink()) continue;
    if (statSync(full).isDirectory()) { walk(full); continue; }
    filesScanned++;
    const rel = relative(ROOT, full);
    const txt = readFileSync(full, 'utf8');
    for (const p of PATTERNS) if (p.re.test(txt)) findings.push({ file: rel, rule: p.name });
    if (rel.startsWith('src/') && /['"]node:/.test(txt)) findings.push({ file: rel, rule: 'node_import_in_src' });
  }
}
walk(ROOT);

// Environment secret values (compared, never printed).
const ENV_NAMES = ['APIFY_TOKEN', 'CDP_API_KEY_ID', 'CDP_API_KEY_SECRET', 'CLOUDFLARE_API_TOKEN', 'NPM_TOKEN', 'OVH_DEBIAN_PW', 'ROUTINE_WEBHOOK_SECRET_B5C2BFBA3F7A'];
let envChecked = 0;
function walkEnv(dir) {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const full = join(dir, name);
    if (lstatSync(full).isSymbolicLink()) continue;
    if (statSync(full).isDirectory()) { walkEnv(full); continue; }
    const txt = readFileSync(full);
    for (const n of ENV_NAMES) {
      const v = process.env[n];
      if (v && v.length >= 6 && txt.includes(Buffer.from(v))) findings.push({ file: relative(ROOT, full), rule: 'env_secret_value:' + n });
    }
  }
}
for (const n of ENV_NAMES) if (process.env[n]) envChecked++;
walkEnv(ROOT);

const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
if (pkg.dependencies && Object.keys(pkg.dependencies).length) findings.push({ file: 'package.json', rule: 'runtime_dependencies_present' });
const toml = readFileSync(join(ROOT, 'wrangler.toml'), 'utf8');
if (/^\s*X402_PAY_TO\s*=/m.test(toml)) findings.push({ file: 'wrangler.toml', rule: 'pay_to_assigned_in_toml' });

console.log('Scanned ' + filesScanned + ' files. Env secrets checked: ' + envChecked + '/' + ENV_NAMES.length + '. Findings: ' + findings.length);
for (const f of findings) console.error('FINDING:', f.rule, 'in', f.file);
if (findings.length) process.exit(1);
