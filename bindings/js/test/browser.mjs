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
  else if (result.checks.length !== 4) failure = `expected 4 checks, ran ${result.checks.length}`;
  else if (failed.length) failure = `failed: ${failed.join(', ')}`;
  else console.log(`browser: ok (${result.checks.length} checks: ${result.checks.map((c) => c.name).join('; ')})`);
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
