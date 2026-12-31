// Step 0 premise smoke (browser, D65): serves bindings/js on loopback, opens
// test/index.html in headless Chromium through playwright-core, and prints one result line.
// Chromium only, headless, no screenshots; the profile is a mkdtemp directory removed in
// `finally`. Never Google Chrome, Firefox or WebKit, never a `channel`.
import { createServer } from 'node:http';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { chromium } from 'playwright-core';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const BOUND_MS = 60_000;

// The vector file lives outside the package; the page fetches it from this fixed route.
const vectorFile = resolve(root, '../../crates/lunecrypto-testkit/goldens/cross_language_v1.txt');
const vectorRoute = '/vectors/cross_language_v1.txt';
// The ops the browser runs (D65): AEAD, sealed, signatures and KEMs, plus their round trips.
// The page applies the same prefixes; the count is derived here, independently of the page.
const browserOps = ['aead', 'sealed', 'sign', 'kem', 'rt_aead', 'rt_sealed', 'rt_sign', 'rt_kem'];
const selected = (op) => browserOps.some((prefix) => op.startsWith(prefix));
const expectedCases = (await readFile(vectorFile, 'utf8'))
  .split('\n')
  .filter((line) => line !== '' && !line.startsWith('#') && selected(line.split(' ', 1)[0])).length;

// The pairing vector file, on its own fixed route: the page runs every line of it, with no
// prefix filter, and its case lines are counted here, independently of the page.
const pairingFile = resolve(root, '../../crates/lunecrypto-testkit/goldens/pairing_cross_language_v1.txt');
const pairingRoute = '/vectors/pairing_cross_language_v1.txt';
const expectedPairingCases = (await readFile(pairingFile, 'utf8'))
  .split('\n')
  .filter((line) => line !== '' && !line.startsWith('#')).length;

// The signature and MAC vector file, the same way.
const signMacFile = resolve(root, '../../crates/lunecrypto-testkit/goldens/sign_mac_cross_language_v1.txt');
const signMacRoute = '/vectors/sign_mac_cross_language_v1.txt';
const expectedSignMacCases = (await readFile(signMacFile, 'utf8'))
  .split('\n')
  .filter((line) => line !== '' && !line.startsWith('#')).length;

const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
};

function chromiumPath() {
  if (process.env.CHROMIUM_PATH) return process.env.CHROMIUM_PATH;
  if (process.platform === 'darwin') {
    const mac = join(homedir(), 'chromium/Chromium.app/Contents/MacOS/Chromium');
    if (!existsSync(mac)) throw new Error(`Chromium not found at ${mac}; set CHROMIUM_PATH (never Google Chrome)`);
    return mac;
  }
  return undefined; // CI and Linux hosts: Playwright's own downloaded Chromium
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (url.pathname === vectorRoute) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }).end(await readFile(vectorFile));
      return;
    }
    if (url.pathname === pairingRoute) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }).end(await readFile(pairingFile));
      return;
    }
    if (url.pathname === signMacRoute) {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }).end(await readFile(signMacFile));
      return;
    }
    const file = resolve(root, normalize(decodeURIComponent(url.pathname)).replace(/^[/\\]+/, ''));
    if (file !== root && !file.startsWith(root + sep)) {
      res.writeHead(403).end();
      return;
    }
    const body = await readFile(file);
    res.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream' }).end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
const { port } = server.address();

const profile = await mkdtemp(join(tmpdir(), 'lunecrypto-chromium-'));
let context;
let failure = null;
try {
  context = await chromium.launchPersistentContext(profile, {
    headless: true,
    executablePath: chromiumPath(),
    args: ['--use-mock-keychain', '--password-store=basic'],
    timeout: BOUND_MS,
  });
  const page = context.pages()[0] ?? (await context.newPage());
  page.setDefaultTimeout(BOUND_MS);
  await page.goto(`http://127.0.0.1:${port}/test/index.html`);
  await page.waitForFunction(() => globalThis.__result?.done === true, undefined, { timeout: BOUND_MS });
  const result = await page.evaluate(() => globalThis.__result);
  const failed = result.checks.filter((c) => !c.ok).map((c) => c.name);
  if (result.error) failure = `page error: ${result.error}`;
  else if (result.checks.length !== 12) failure = `expected 12 checks, ran ${result.checks.length}`;
  else if (failed.length) failure = `failed: ${failed.join(', ')}`;
  else if (!result.vectors || result.vectors.total !== expectedCases || result.vectors.ran !== expectedCases || expectedCases === 0) {
    failure = `vector cases: the page ran ${result.vectors?.ran} of ${result.vectors?.total}, the file has ${expectedCases} for ${browserOps.join(', ')}`;
  } else if (result.vectors.failures.length) failure = `vector failures: ${result.vectors.failures.slice(0, 3).join(' | ')}`;
  else if (!result.pairing || result.pairing.total !== expectedPairingCases || result.pairing.ran !== expectedPairingCases || expectedPairingCases === 0) {
    failure = `pairing cases: the page ran ${result.pairing?.ran} of ${result.pairing?.total}, the file has ${expectedPairingCases}`;
  } else if (result.pairing.failures.length) failure = `pairing failures: ${result.pairing.failures.slice(0, 3).join(' | ')}`;
  else if (!result.signMac || result.signMac.total !== expectedSignMacCases || result.signMac.ran !== expectedSignMacCases || expectedSignMacCases === 0) {
    failure = `signature and MAC cases: the page ran ${result.signMac?.ran} of ${result.signMac?.total}, the file has ${expectedSignMacCases}`;
  } else if (result.signMac.failures.length) failure = `signature and MAC failures: ${result.signMac.failures.slice(0, 3).join(' | ')}`;
  else console.log(`browser: ok (${result.checks.length} checks, ${result.vectors.ran} vector cases, ${result.pairing.ran} pairing cases, ${result.signMac.ran} signature and MAC cases: ${result.checks.map((c) => c.name).join('; ')})`);
} catch (error) {
  failure = String(error?.stack ?? error);
} finally {
  await context?.close().catch(() => {});
  await new Promise((done) => server.close(done));
  await rm(profile, { recursive: true, force: true });
}
if (failure) {
  console.error(`browser: FAILED ${failure}`);
  process.exit(1);
}
