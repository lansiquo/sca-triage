import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeAdvisories, registryUrl, severityRank, fetchJson, retryDelay, fetchAdvisories, fetchVersions } from '../src/advisories.js';

test('rejects advisory responses that are not the documented shape', () => {
  // Severity decides the priority and the gate, so a missing or unknown one is an error too.
  const badSeverity = [undefined, null, {}, 3, 'urgent', 'HIGH'].map((severity) => ({ lodash: [{ vulnerable_versions: '*', severity }] }));
  for (const raw of [null, [], 'ok', { lodash: 'nope' }, { lodash: [{ severity: 'high' }] }, { lodash: [null] }, ...badSeverity]) {
    assert.throws(() => normalizeAdvisories(raw), /advisory response/, JSON.stringify(raw));
  }
  // Every other field it reads must have its documented type too: a deeply nested value used
  // to overflow the stack when stringified, here or when the findings were printed.
  for (const [field, depth, raw] of nestedAdvisoryFields()) {
    assert.throws(() => normalizeAdvisories(JSON.parse(raw)), /advisory response for "lodash" has an invalid /, `${field} at depth ${depth}`);
  }
  for (const field of [{ id: true }, { url: 1 }, { title: ['t'] }, { cwe: 'CWE-1' }, { cwe: [1] }, { cvss: 'high' }, { cvss: { score: '7.5' } }]) {
    const raw = { lodash: [{ vulnerable_versions: '*', severity: 'high', ...field }] };
    assert.throws(() => normalizeAdvisories(raw), /advisory response for "lodash" has an invalid /, JSON.stringify(field));
  }
  const out = normalizeAdvisories({ lodash: [{ url: 'https://github.com/advisories/GHSA-1', vulnerable_versions: '<4.17.21', severity: 'high' }] });
  assert.equal(out.lodash[0].ghsa, 'GHSA-1');
  assert.equal(Object.getPrototypeOf(out), null);
});

// Advisory responses, as registry JSON text, where one field is an array or object nested
// 100,000, 1,000 or 10 levels deep. `id` is read only when there is no `url`.
function* nestedAdvisoryFields() {
  const nest = (open, close, depth) => `${open.repeat(depth)}"x"${close.repeat(depth)}`;
  for (const field of ['id', 'url', 'title', 'cwe', 'cvss.score']) {
    for (const [open, close] of [['[', ']'], ['{"a":', '}']]) {
      for (const depth of [100_000, 1_000, 10]) {
        const value = nest(open, close, depth);
        const fields = field === 'cvss.score' ? `"cvss":{"score":${value}}` : `"${field}":${value}`;
        yield [field, depth, `{"lodash":[{"vulnerable_versions":"<4.17.21","severity":"high",${fields}}]}`];
      }
    }
  }
}

test('fetchAdvisories refuses a deeply nested registry response with the ordinary error', async (t) => {
  const saved = process.env.SCA_TRIAGE_REGISTRY;
  t.after(() => { if (saved === undefined) delete process.env.SCA_TRIAGE_REGISTRY; else process.env.SCA_TRIAGE_REGISTRY = saved; });
  const [, , body] = [...nestedAdvisoryFields()].find(([field, depth, raw]) => field === 'url' && depth === 100_000 && raw.includes('"url":['));
  await withServer([{ status: 200, body }], async (url) => {
    process.env.SCA_TRIAGE_REGISTRY = url;
    await assert.rejects(fetchAdvisories([{ name: 'lodash', version: '4.17.20' }]), /^Error: advisory response for "lodash" has an invalid url$/);
  });
});

test('requires https for the registry, except on localhost', () => {
  assert.equal(registryUrl(undefined), 'https://registry.npmjs.org');
  assert.equal(registryUrl('https://npm.example.com/'), 'https://npm.example.com');
  assert.equal(registryUrl('http://localhost:4873'), 'http://localhost:4873');
  assert.equal(registryUrl('http://127.0.0.1:4873'), 'http://127.0.0.1:4873');
  assert.throws(() => registryUrl('http://npm.example.com'), /must use https/);
  assert.throws(() => registryUrl('file:///etc/passwd'), /must use https/);
  assert.throws(() => registryUrl('not a url'), /not a valid URL/);
  assert.throws(() => registryUrl('https://user:pw@npm.example.com'), /credentials/);
});

// CI logs keep these messages, so they show the registry as scheme, host and port only.
const canary = /SYNTHETIC(-|%2D)CANARY/i;
const https = 'SCA_TRIAGE_REGISTRY must use https:// (plain http is allowed only for localhost): ';

test('registry address errors never show credentials or anything after the host', () => {
  for (const [value, message] of [
    ['http://ci-user:SYNTHETIC-CANARY@mirror.invalid/npm', 'SCA_TRIAGE_REGISTRY must not contain credentials'],
    ['http://ci%2Duser:SYNTHETIC%2DCANARY@mirror.invalid', 'SCA_TRIAGE_REGISTRY must not contain credentials'],
    ['http://SYNTHETIC-CANARY@mirror.invalid', 'SCA_TRIAGE_REGISTRY must not contain credentials'],
    ['http://:SYNTHETIC-CANARY@127.0.0.1:4873', 'SCA_TRIAGE_REGISTRY must not contain credentials'],
    ['https://u:SYNTHETIC-CANARY@mirror.invalid:99999/npm', 'SCA_TRIAGE_REGISTRY is not a valid URL'],
    ['http://mirror.invalid/npm/SYNTHETIC-CANARY', `${https}http://mirror.invalid/***`],
    ['http://mirror.invalid/npm?token=SYNTHETIC-CANARY', `${https}http://mirror.invalid/***`],
    ['http://mirror.invalid#SYNTHETIC-CANARY', `${https}http://mirror.invalid/***`],
    ['http://[2001:db8::1]:8080/SYNTHETIC%2DCANARY', `${https}http://[2001:db8::1]:8080/***`],
    ['file:///SYNTHETIC-CANARY', `${https}file:///***`],
    ['http://Mirror.Invalid:80/npm/SYNTHETIC-CANARY', `${https}http://mirror.invalid/***`],
    ['http://mirror.invalid/SYNTHETIC-CANARY/..', `${https}http://mirror.invalid`],
    // An address that is only a scheme, host and port shows exactly as configured.
    ['http://npm.example.com', `${https}http://npm.example.com`],
    ['http://Npm.Example.com', `${https}http://Npm.Example.com`],
    ['http://Npm.Example.com:80', `${https}http://Npm.Example.com:80`],
    ['HTTP://npm.example.com:443', `${https}HTTP://npm.example.com:443`],
  ]) {
    assert.throws(() => registryUrl(value), (err) => err.message === message && !canary.test(err.message), value);
  }
});

test('registry request errors never show anything after the host of SCA_TRIAGE_REGISTRY', async (t) => {
  const saved = process.env.SCA_TRIAGE_REGISTRY;
  t.after(() => { if (saved === undefined) delete process.env.SCA_TRIAGE_REGISTRY; else process.env.SCA_TRIAGE_REGISTRY = saved; });
  const lookups = { POST: () => fetchAdvisories([{ name: 'x', version: '1.0.0' }]), GET: () => fetchVersions('x') };
  const endpoints = { POST: '/-/npm/v1/security/advisories/bulk', GET: '/x' };
  for (const [response, method, error] of [
    [{ status: 404 }, 'POST', 'HTTP 404'], [{ status: 404 }, 'GET', 'HTTP 404'],
    [{ status: 200, body: 'nope' }, 'POST', 'response is not JSON'], ['drop', 'GET', 'fetch failed (after 3 attempts)'],
  ]) {
    await withServer([response], async (url) => {
      const origin = new URL(url).origin;
      const values = [`${origin}/npm/SYNTHETIC-CANARY`, `${origin}/npm?token=SYNTHETIC-CANARY`, `${origin}/npm#SYNTHETIC-CANARY`, `${origin}/SYNTHETIC%2DCANARY/`, origin, origin.replace('http:', 'HTTP:')];
      for (const value of response === 'drop' ? [values[0], origin] : values) { // drops wait for real retries
        process.env.SCA_TRIAGE_REGISTRY = value;
        const shown = canary.test(value) ? `${origin}/***` : value;
        await assert.rejects(lookups[method](), (err) => err.message === `${method} ${shown}${endpoints[method]} -> ${error}` && !canary.test(err.message), value);
      }
    });
  }
  // An ordinary address shows exactly as configured, explicit default port and host case
  // included. Ports 80 and 443 can't be served here, so fetch answers 404 itself.
  const realFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = realFetch; });
  const requested = [];
  globalThis.fetch = async (url) => { requested.push(url); return new Response(null, { status: 404 }); };
  const ordinary = ['http://127.0.0.1:80', 'http://[::1]:80', 'https://Npm.Example.com:443', 'HTTPS://Registry.Example.com'];
  for (const value of ordinary) {
    process.env.SCA_TRIAGE_REGISTRY = value;
    for (const method of ['POST', 'GET']) {
      await assert.rejects(lookups[method](), (err) => err.message === `${method} ${value}${endpoints[method]} -> HTTP 404`, value);
    }
  }
  assert.deepEqual(requested, ordinary.flatMap((value) => [`${value}${endpoints.POST}`, `${value}${endpoints.GET}`]));
});

test('severity lookup ignores Object.prototype names', () => {
  assert.equal(severityRank('critical'), 4);
  assert.equal(severityRank('constructor'), 0);
  assert.equal(severityRank('__proto__'), 0);
});

// A local server that answers each request with the next scripted response, or with what
// `responses(req)` returns when it is a function.
async function withServer(responses, fn) {
  let hits = 0;
  const server = createServer((req, res) => {
    const r = typeof responses === 'function' ? responses(req) : responses[Math.min(hits, responses.length - 1)];
    hits += 1;
    if (r === 'drop') return req.socket.destroy();
    res.writeHead(r.status, { 'content-type': 'application/json', ...r.headers });
    res.end(r.body ?? '{}');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`, () => hits);
  } finally {
    server.close();
  }
}

const ok = { status: 200, body: '{"ok":true}' };

test('retries 429, 5xx and dropped connections, honouring Retry-After', async () => {
  const waits = [];
  const wait = async (ms) => { waits.push(ms); };
  await withServer([{ status: 503 }, { status: 429, headers: { 'retry-after': '2' } }, ok], async (url, hits) => {
    assert.deepEqual(await fetchJson(url, '/x', undefined, { wait }), { ok: true });
    assert.equal(hits(), 3);
  });
  assert.deepEqual(waits, [500, 2000]);
  waits.length = 0;
  await withServer(['drop', ok], async (url, hits) => {
    assert.deepEqual(await fetchJson(url, '/x', undefined, { wait }), { ok: true });
    assert.equal(hits(), 2);
  });
  assert.deepEqual(waits, [500]);
});

test('gives up after 3 attempts and does not retry other 4xx errors', async () => {
  const wait = async () => {};
  await withServer([{ status: 502 }], async (url, hits) => {
    await assert.rejects(fetchJson(url, '/x', { method: 'POST' }, { wait }), /POST .* -> HTTP 502 \(after 3 attempts\)/);
    assert.equal(hits(), 3);
  });
  for (const status of [400, 404, 401]) {
    await withServer([{ status }], async (url, hits) => {
      await assert.rejects(fetchJson(url, '/x', undefined, { wait }), new RegExp(`HTTP ${status}$`));
      assert.equal(hits(), 1);
    });
  }
  await withServer([{ status: 200, body: 'nope' }], async (url, hits) => {
    await assert.rejects(fetchJson(url, '/x', undefined, { wait }), /not JSON/);
    assert.equal(hits(), 1);
  });
});

test('retry delays back off and are capped', () => {
  assert.equal(retryDelay(0), 500);
  assert.equal(retryDelay(1), 1500);
  assert.equal(retryDelay(0, '3'), 3000);
  assert.equal(retryDelay(0, '0'), 0);
  assert.equal(retryDelay(0, '120'), 10_000);
  assert.equal(retryDelay(1, 'Wed, 21 Oct 2015 07:28:00 GMT'), 1500); // dates fall back to backoff
});

// sca-triage-Q4: JSON.parse keeps the last of two equal keys, so a registry answer could list a blocking
// advisory and then an empty list for the same package, or "high" then "low", and the scan would pass.
// A duplicate key at any depth of a registry response makes it malformed: the scan stops with exit code 2.
const ADVISORY = '{"x":[{"id":1,"url":"https://example.invalid/advisory/G-test","title":"synthetic","severity":"high","vulnerable_versions":"*"}]}';
const DUPLICATE_PACKAGE = '{"x":[{"id":1,"url":"https://example.invalid/advisory/G-test","title":"synthetic","severity":"high","vulnerable_versions":"*"}],"x":[]}';
const DUPLICATE_SEVERITY = '{"x":[{"id":1,"url":"https://example.invalid/advisory/G-test","title":"synthetic","severity":"high","vulnerable_versions":"*","severity":"low"}]}';

test('Q4: a registry response with a duplicate key stops the scan with exit code 2; a normal one ranks as before', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-triage-q4-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pkg = { name: 'app', version: '1.0.0', dependencies: { x: '1.0.0' } };
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg));
  writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': pkg, 'node_modules/x': { version: '1.0.0' } } }));
  writeFileSync(join(dir, 'index.js'), "require('x');\n");
  const cli = fileURLToPath(new URL('../bin/sca-triage.js', import.meta.url));
  for (const [bulk, versions, code, out] of [
    [ADVISORY, '{"versions":{"1.0.0":{}}}', 1, /^\[P1\] x@1\.0\.0 {2}HIGH/m],
    [DUPLICATE_PACKAGE, '{"versions":{"1.0.0":{}}}', 2, /^sca-triage: POST \S+\/-\/npm\/v1\/security\/advisories\/bulk -> response is malformed: duplicate key "x"$/m],
    [DUPLICATE_SEVERITY, '{"versions":{"1.0.0":{}}}', 2, /^sca-triage: POST \S+ -> response is malformed: duplicate key "severity"$/m],
    [ADVISORY, '{"versions":{"1.0.0":{},"1.0.1":{}},"versions":{"1.0.0":{}}}', 2, /^sca-triage: GET \S+\/x -> response is malformed: duplicate key "versions"$/m],
  ]) {
    // The server answers from this process while the scan runs in a child; spawn never blocks it.
    await withServer((req) => ({ status: 200, body: req.method === 'POST' ? bulk : versions }), async (url) => {
      const r = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [cli, 'scan', dir], { env: { ...process.env, SCA_TRIAGE_REGISTRY: url } });
        let text = '';
        child.stdout.on('data', (d) => { text += d; }); child.stderr.on('data', (d) => { text += d; });
        child.on('error', reject); child.on('close', (status) => resolve({ status, text }));
      });
      assert.equal(r.status, code, r.text); assert.match(r.text, out);
    });
  }
});

test('Q4: every registry response is checked for duplicate keys at any depth, in work bounded by its length', async (t) => {
  const saved = process.env.SCA_TRIAGE_REGISTRY;
  t.after(() => { if (saved === undefined) delete process.env.SCA_TRIAGE_REGISTRY; else process.env.SCA_TRIAGE_REGISTRY = saved; });
  const answer = (body) => (fn) => withServer([{ status: 200, body }], async (url) => { process.env.SCA_TRIAGE_REGISTRY = url; return fn(); });
  const advisories = (body) => answer(body)(() => fetchAdvisories([{ name: 'x', version: '1.0.0' }]));
  const versions = (body) => answer(body)(() => fetchVersions('x'));
  const one = (fields) => `{"x":[{"id":1,"url":"https://example.invalid/advisory/G-test","title":"synthetic","severity":"high","vulnerable_versions":"*",${fields}}]}`;
  // Every field normalization reads, and a field it ignores: a duplicate is rejected wherever it is, since
  // another reader of the same response could take the other value (rejecting is the safe default).
  for (const [body, key] of [
    [DUPLICATE_PACKAGE, 'x'], [DUPLICATE_SEVERITY, 'severity'],
    ...['id', 'url', 'title', 'vulnerable_versions'].map((field) => [one(`"${field}":"other"`), field]),
    [one('"cwe":[],"cwe":["CWE-79"]'), 'cwe'], [one('"cvss":{"score":9.8,"score":0}'), 'score'], [one('"cvss":{},"cvss":{"score":0}'), 'cvss'],
    [one('"overview":"a","overview":"b"'), 'overview'], ['{"x":[],"\\u0078":[]}', 'x'],
  ]) {
    await assert.rejects(advisories(body), (err) => err.message.endsWith(`-> response is malformed: duplicate key "${key}"`), body);
  }
  for (const body of ['{"versions":{"1.0.0":{},"1.0.0":{"deprecated":"x"}}}', '{"versions":{"1.0.0":{}},"versions":{}}', '{"name":"x","name":"y","versions":{}}']) {
    await assert.rejects(versions(body), /-> response is malformed: duplicate key "(1\.0\.0|versions|name)"$/, body);
  }
  // Equal keys in different objects, or a key equal to a value, are not duplicates.
  const two = '{"x":[{"severity":"high","vulnerable_versions":"*","title":"severity"},{"severity":"low","vulnerable_versions":"<0"}],"y":[]}';
  assert.deepEqual((await advisories(two)).x.map((a) => a.severity), ['high', 'low']);
  assert.deepEqual(await versions('{"versions":{"1.0.0":{"dist":{"x":1}},"1.0.1":{"dist":{"x":1}}}}'), ['1.0.0', '1.0.1']);
  // A 5 MB response is read in one pass; a duplicate at its very end is still found. Nesting stops at 64
  // levels, so a deeply nested or unterminated response fails quickly instead of exhausting the stack.
  const big = `{"x":[${Array.from({ length: 30000 }, (_, i) => `{"id":${i},"url":"https://example.invalid/advisory/G-${i}","title":"${'t'.repeat(100)}","severity":"low","vulnerable_versions":"<0"}`).join(',')}]`;
  assert.ok(big.length > 5_000_000, String(big.length));
  let start = performance.now();
  assert.equal((await advisories(`${big}}`)).x.length, 30000);
  await assert.rejects(advisories(`${big},"x":[]}`), /duplicate key "x"$/);
  for (const body of [`{"x":${'['.repeat(200_000)}${']'.repeat(200_000)}}`, `{"x":${'['.repeat(200_000)}`, `{"x":[{"severity":"high`, `{"x":"${'\\'.repeat(5_000_001)}`]) {
    await assert.rejects(advisories(body), /-> response is (malformed: nested more than 64 levels deep|not JSON)$/, body.slice(0, 20));
  }
  assert.ok(performance.now() - start < 10_000, `${Math.round(performance.now() - start)} ms`);
});
