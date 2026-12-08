import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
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

// A local server that answers each request with the next scripted response.
async function withServer(responses, fn) {
  let hits = 0;
  const server = createServer((req, res) => {
    const r = responses[Math.min(hits, responses.length - 1)];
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
