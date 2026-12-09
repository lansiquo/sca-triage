// Generated-input tests (F-1.6) for what the registry sends: the response status and body, the
// advisory and version documents, and the Retry-After header.
// SCA_TRIAGE_FUZZ_SEED changes the seed; every failure names the seed and the case number.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { fetchAdvisories, fetchJson, fetchVersions, normalizeAdvisories, retryDelay } from '../src/advisories.js';
import {
  PROJECT_ARG, READERS, assertCovered, childVerdict, runCli, damage, lookalike, mutateJson, quietRegistry, repeatTo, runCases, runChildCases, startServer, tempDir, WRONG_TYPES, MAX_OVERSIZE,
} from './fuzz-helper.js';

const work = tempDir('sca-fuzz-', { project: true });
const registry = await startServer(quietRegistry);
const originalFetch = globalThis.fetch;
const originalRegistry = process.env.SCA_TRIAGE_REGISTRY;
process.env.SCA_TRIAGE_REGISTRY = registry.url; // the in-process cases never send a request: fetch is replaced
after(async () => {
  globalThis.fetch = originalFetch;
  if (originalRegistry === undefined) delete process.env.SCA_TRIAGE_REGISTRY;
  else process.env.SCA_TRIAGE_REGISTRY = originalRegistry;
  await registry.close();
  work.remove();
});

const RETRY_STATUS = [429, 500, 502, 503, 504];
const ADVISORIES = {
  'web-lib': [{ id: 1, url: 'https://github.com/advisories/GHSA-test-0001', title: 'test', severity: 'high', vulnerable_versions: '<2.0.1', cwe: ['CWE-79'], cvss: { score: 7.5 } }],
  'other-lib': [{ id: 2, url: 'https://github.com/advisories/GHSA-test-0002', title: 'test two', severity: 'low', vulnerable_versions: '>=1.0.0 <1.2.6' }],
};
const VERSIONS = { name: 'web-lib', 'dist-tags': { latest: '2.0.1' }, versions: { '2.0.0': {}, '2.0.1': { dist: {} }, '3.0.0-beta.1': {} } };

// ---- status and body --------------------------------------------------------------------------

const STATUSES = [200, 200, 200, 200, 200, 201, 203, 206, 204, 301, 400, 404, 429, 500, 502, 503, 504];

// A response the registry might send: a status and a body, a mutated advisory or versions document.
function responseCase(rng, klass, kind = rng.pick(['advisories', 'versions'])) {
  const base = kind === 'advisories' ? ADVISORIES : VERSIONS;
  const status = rng.chance(0.6) ? 200 : rng.pick(STATUSES);
  const body = rng.chance(0.1) ? rng.pick(['', ' ', 'null', 'not json', '<html>502</html>', '﻿{}', '[]', '{}']) : mutateJson(rng, base, klass);
  return { kind, status, body: [204, 205, 304].includes(status) ? null : body };
}

// Replaces fetch with one that answers every request with the case's response.
const respond = ({ status, body }) => () => Promise.resolve(new Response(body, { status, headers: { 'content-type': 'application/json' } }));

async function readResponse(c) {
  globalThis.fetch = respond(c);
  try {
    const value = await fetchJson(registry.url, '/x', {}, { wait: () => {} });
    return c.kind === 'advisories' ? normalizeAdvisories(value) : value;
  } finally {
    globalThis.fetch = originalFetch;
  }
}

// The same response read the way triage reads it, when no retry would sleep.
async function readAsTriage(c) {
  globalThis.fetch = respond(c);
  try {
    return c.kind === 'advisories' ? await fetchAdvisories([{ name: 'web-lib', version: '2.0.0' }]) : await fetchVersions(rngName(c));
  } finally {
    globalThis.fetch = originalFetch;
  }
}
const rngName = (c) => (c.status % 2 ? '@scope/web-lib' : 'web-lib');

for (const klass of READERS.registryResponse) {
  test(`registry response: ${klass} bodies return a value or throw an Error, and \`scan\` exits 0, 1 or 2`, async () => {
    await runCases({
      reader: 'registryResponse',
      klass,
      gen: (rng) => responseCase(rng, klass),
      run: (c) => (RETRY_STATUS.includes(c.status) ? readResponse(c) : readAsTriage(c)),
      check: (value) => assert.ok(value !== undefined, 'returned nothing'),
    });
    await runChildCases({
      reader: 'registryResponse',
      klass,
      prepare: async (rng) => {
        // The advisory request gets one generated response; the version requests get another.
        const plain = { status: 200, body: JSON.stringify(ADVISORIES) };
        const advisories = rng.chance(0.4) ? plain : responseCase(rng, klass, 'advisories');
        const versions = responseCase(rng, klass, 'versions');
        const server = await startServer((req, res) => {
          const sent = req.method === 'POST' ? advisories : versions;
          res.statusCode = sent.status;
          res.setHeader('retry-after', '0');
          res.end(sent.body ?? undefined);
        });
        return { args: ['scan', PROJECT_ARG, '--json'], cwd: work.dir, env: { SCA_TRIAGE_REGISTRY: server.url }, cleanup: server.close };
      },
    });
  });
}

// A response nested deeper than 64 levels is refused by fetchJson before normalizeAdvisories reads it
// (seed 1, case 140 of the nested class is one): `scan` exits 2 and names the limit.
test('registry response: a deeply nested advisory "url" or "id" is refused cleanly, and `scan` exits 2', async () => {
  await runCases({
    reader: 'registryResponse', klass: 'nested', seed: 1, n: 141, record: false,
    gen: (rng) => responseCase(rng, 'nested'),
    run: (c) => (RETRY_STATUS.includes(c.status) ? readResponse(c) : readAsTriage(c)),
  });
  const deep = (depth) => `${'['.repeat(depth)}${']'.repeat(depth)}`;
  const server = await startServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(req.method === 'POST' ? `{"web-lib":[{"id":${deep(100_000)},"url":${deep(100_000)},"title":"t","severity":"high","vulnerable_versions":"<9.9.9"}]}` : '{"versions":{"1.0.0":{}}}');
  });
  try {
    const r = await runCli(['scan', PROJECT_ARG, '--json'], { cwd: work.dir, env: { SCA_TRIAGE_REGISTRY: server.url } });
    assert.equal(childVerdict(r), null);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /nested more than 64 levels deep/);
  } finally {
    await server.close();
  }
});

test('registry response: every class that applies has its cases', () => assertCovered(['registryResponse']));

// ---- Retry-After ------------------------------------------------------------------------------

const HEADERS = ['5', '0', '120', '1.5', 'Wed, 21 Oct 2015 07:28:00 GMT'];
const RETRY_CLASSES = {
  malformed: (rng) => rng.pick([damage(rng, rng.pick(HEADERS)), '', ' ', '-1', '1e3', '0x10', '5s', '+5', '--5', '5,5', '5 5']),
  'wrong-type': (rng) => rng.pick([...WRONG_TYPES, NaN, Infinity, -Infinity, 10n, 'abc', -0]),
  oversize: (rng) => rng.pick([repeatTo('9', rng.size(MAX_OVERSIZE, 20_000)), `1e${repeatTo('9', rng.size(5000))}`, `${repeatTo(' ', rng.size(MAX_OVERSIZE, 20_000))}5`, repeatTo('0', rng.size(MAX_OVERSIZE, 20_000)) + '1']),
  lookalike: (rng) => rng.pick(['５', '٥', '5​', ' 5', '5.0e0', '0x5', 'Infinity', '٠', lookalike(rng, rng.pick(HEADERS))]),
};

// Reads a 429 whose Retry-After the generator made, then a success; returns every delay asked for.
async function delaysFor(value) {
  let calls = 0;
  const reply = () => (calls++ === 0
    ? { ok: false, status: 429, headers: { get: () => value }, body: null }
    : { ok: true, status: 200, json: async () => ({}) });
  globalThis.fetch = async () => reply();
  const delays = [];
  try {
    await fetchJson(registry.url, '/x', {}, { wait: (ms) => { delays.push(ms); } });
  } finally {
    globalThis.fetch = originalFetch;
  }
  return delays;
}

// The header text a server can send: Latin-1 without control characters.
const sendable = (value) => (typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value)).replace(/[^\x20-\x7e\xa1-\xff]/g, '').slice(0, 60_000);

for (const [klass, gen] of Object.entries(RETRY_CLASSES)) {
  test(`Retry-After: ${klass} values ask for a finite delay from 0 to the cap, and \`scan\` exits 0, 1 or 2`, async () => {
    await runCases({
      reader: 'retryAfter',
      klass,
      gen,
      run: delaysFor,
      check: (delays) => {
        assert.ok(delays.length >= 1, 'no delay asked for');
        for (const d of delays) assert.ok(Number.isFinite(d) && d >= 0 && d <= 10_000, `asked for a delay of ${String(d)} ms`);
      },
    });
    await runChildCases({
      reader: 'retryAfter',
      klass,
      prepare: async (rng, i) => {
        // A delay over 600 ms is replaced by a zero-padded 1, so a case still ends well inside the bound.
        let value = sendable(gen(rng, i));
        if (!(retryDelay(0, value) <= 600)) value = `${'0'.repeat(value.length)}1`.slice(-Math.max(1, value.length));
        const seen = new Set();
        const server = await startServer((req, res) => {
          const key = `${req.method} ${req.url}`;
          if (seen.has(key)) return quietRegistry(req, res);
          seen.add(key);
          res.statusCode = 429;
          try { res.setHeader('retry-after', value); } catch { /* not sendable: no header */ }
          res.end();
        });
        return { args: ['scan', PROJECT_ARG, '--json'], cwd: work.dir, env: { SCA_TRIAGE_REGISTRY: server.url }, cleanup: server.close };
      },
    });
  });
}

test('Retry-After: every class that applies has its cases', () => {
  assert.deepEqual(Object.keys(RETRY_CLASSES), READERS.retryAfter);
  assertCovered(['retryAfter']);
});
