// Checks of the generated-input tests themselves (F-1.6): the same seed gives the same cases, a
// failure names its seed and case number, and each property check (never crash, never hang)
// reports a failure against a deliberately broken stand-in reader.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import {
  CASE_BOUND_MS, DEFAULT_SEED, FIXTURE_PROJECT, MIN_CASES, MIN_CHILD_CASES, READERS, SEED_ENV, assertCovered, childVerdict, fuzzSeed, lookalike, makeRng, mutateJson, runCases, runCli, verdict,
} from './fuzz-helper.js';

const BASE = { name: 'x', version: '1.0.0', dependencies: { a: '1.0.0', b: '^2' }, list: [1, 'two', { three: 3 }] };
const CLASSES = ['malformed', 'wrong-type', 'oversize', 'nested', 'lookalike'];
const cases = (seed, klass) => Array.from({ length: 40 }, (_, i) => {
  const rng = makeRng(seed, `self/${klass}/${i}`);
  return [rng.int(1e9), mutateJson(rng, BASE, klass).slice(0, 2000), lookalike(rng, 'package-lock.json')];
});

test('the default seed is a constant, and SCA_TRIAGE_FUZZ_SEED overrides it', () => {
  assert.equal(fuzzSeed({}), DEFAULT_SEED);
  assert.equal(fuzzSeed({ [SEED_ENV]: '' }), DEFAULT_SEED);
  assert.equal(fuzzSeed({ [SEED_ENV]: '12345' }), 12345);
  for (const bad of ['-1', '1.5', 'abc', '4294967296', '0x10', ' 5']) assert.throws(() => fuzzSeed({ [SEED_ENV]: bad }), new RegExp(`${SEED_ENV} must be an integer`), bad);
});

test('the same seed generates the same cases, and another seed generates other cases', () => {
  for (const klass of CLASSES) {
    assert.deepEqual(cases(DEFAULT_SEED, klass), cases(DEFAULT_SEED, klass), klass);
    assert.notDeepEqual(cases(DEFAULT_SEED, klass), cases(DEFAULT_SEED + 1, klass), klass);
  }
});

// Stand-in readers that are broken on purpose, and the number of the first case each breaks on.
const gen = (rng) => ({ n: rng.int(100) });
const firstCase = (seed, label, broken) => {
  for (let i = 0; i < 200; i++) if (broken(gen(makeRng(seed, `${label}/${i}`)))) return i;
  throw new Error('the stand-in is never broken');
};
const failing = async (options, seed) => {
  const error = await runCases({ gen, record: false, seed, ...options }).then(() => null, (e) => e);
  assert.ok(error, 'the property check reported no failure');
  return error.message;
};

test('never crash: a stand-in that throws a value that is not an Error fails with its seed and case number', async () => {
  const broken = ({ n }) => n % 7 === 3;
  for (const seed of [DEFAULT_SEED, 99]) {
    const message = await failing({ reader: 'standin', klass: 'malformed', run: ({ n }) => { if (broken({ n })) throw 'a string, not an Error'; return n; } }, seed);
    assert.match(message, new RegExp(`^standin/malformed seed=${seed} case=${firstCase(seed, 'standin/malformed', broken)}: threw a value that is not an Error \\(string\\)`));
  }
});

test('never crash: an Error without a message, and a stack overflow, fail the check', () => {
  assert.match(verdict({ threw: true, error: new Error(''), ms: 1, bound: 10 }), /no message/);
  assert.match(verdict({ threw: true, error: (() => { try { (function f() { f(); })(); } catch (e) { return e; } })(), ms: 1, bound: 10 }), /overflowed the stack/);
  assert.equal(verdict({ threw: true, error: new Error('refused'), ms: 1, bound: 10 }), null);
  assert.equal(verdict({ threw: false, ms: 1, bound: 10 }), null);
});

test('never hang: stand-ins that never return, or return too late, fail with their seed and case number', async () => {
  const broken = ({ n }) => n % 5 === 0;
  const never = await failing({ reader: 'standin', klass: 'oversize', bound: 50, run: ({ n }) => (broken({ n }) ? new Promise(() => {}) : n) }, DEFAULT_SEED);
  assert.match(never, new RegExp(`^standin/oversize seed=${DEFAULT_SEED} case=${firstCase(DEFAULT_SEED, 'standin/oversize', broken)}: did not finish within 50 ms`));
  const slow = await failing({ reader: 'standin', klass: 'nested', bound: 10, run: ({ n }) => { if (broken({ n })) for (const end = Date.now() + 40; Date.now() < end;); return n; } }, 7);
  assert.match(slow, new RegExp(`^standin/nested seed=7 case=${firstCase(7, 'standin/nested', broken)}: did not finish within 10 ms`));
});

test('a failure is reproduced by running again with the same seed', async () => {
  const run = ({ n }) => { if (n % 11 === 4) throw 42; return n; };
  const first = await failing({ reader: 'standin', klass: 'lookalike', run }, 20260101);
  const again = await failing({ reader: 'standin', klass: 'lookalike', run }, 20260101);
  assert.equal(again, first);
  assert.match(first, /seed=20260101 case=\d+/);
});

test('a child process that is killed, ends by a signal, exits with another status or prints a stack trace fails', () => {
  const fine = { status: 2, signal: null, stdout: '', stderr: 'sca-triage: refused\n' };
  assert.equal(childVerdict(fine), null);
  for (const status of [0, 1]) assert.equal(childVerdict({ ...fine, status }), null);
  assert.match(childVerdict({ ...fine, timedOut: true, signal: 'SIGKILL', status: null }), /did not finish within 10000 ms/);
  assert.match(childVerdict({ ...fine, signal: 'SIGSEGV', status: null }), /ended by signal SIGSEGV/);
  assert.match(childVerdict({ ...fine, status: 3 }), /exit status 3/);
  assert.match(childVerdict({ ...fine, stderr: 'Error: x\n    at f (file:///a/b.js:1:2)\n' }), /stack trace/);
  assert.match(childVerdict({ ...fine, stdout: 'node:internal/process' }), /stack trace/);
  assert.match(childVerdict({ error: new Error('E2BIG') }), /could not start/);
});

test('a reader with no cases, or too few, or none in a class that applies, fails the coverage check', async () => {
  assert.throws(() => assertCovered(['retryAfter']), /reader retryAfter has no malformed cases/);
  assert.throws(() => assertCovered(['nobody']), /unknown reader/);
  await runCases({ reader: 'retryAfter', klass: 'malformed', n: 5, gen, run: (x) => x });
  assert.throws(() => assertCovered(['retryAfter']), /has 5 malformed cases, needs 200/);
});

test('every reader the roadmap lists is covered by a test file, and nesting applies only to JSON and source readers', () => {
  const files = readdirSync(new URL('.', import.meta.url)).filter((f) => /^fuzz-(?!selfcheck).*\.test\.js$/.test(f));
  const covered = new Set(files.flatMap((f) => [...readFileSync(new URL(f, import.meta.url), 'utf8').matchAll(/assertCovered\(\[([^\]]*)\]\)/g)]
    .flatMap((m) => m[1].split(',').map((x) => x.trim().replaceAll("'", '')))));
  assert.deepEqual([...covered].sort(), Object.keys(READERS).sort());
  const nested = Object.keys(READERS).filter((name) => READERS[name].includes('nested'));
  assert.deepEqual(nested.sort(), ['findImports', 'loadProject', 'malicious', 'registryResponse']);
  for (const name of Object.keys(READERS)) assert.deepEqual(READERS[name].filter((c) => c !== 'nested'), ['malformed', 'wrong-type', 'oversize', 'lookalike'], name);
});

test('package.json has no dependencies and no devDependencies field', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) assert.equal(Object.hasOwn(pkg, field), false, field);
});

test('CONTRIBUTING.md states the seed, the variable, the failure format and the numbers the tests use', () => {
  const doc = readFileSync(new URL('../CONTRIBUTING.md', import.meta.url), 'utf8').replace(/\s+/g, ' ');
  assert.ok(doc.includes(`default seed is the constant ${DEFAULT_SEED}`));
  assert.ok(doc.includes(`\`${SEED_ENV}\` to an integer from 0 to 4294967295`));
  assert.ok(doc.includes('A failure message starts `<reader>/<class> seed=<n> case=<i>:`'));
  assert.ok(doc.includes(`at least ${MIN_CASES} seeded generated cases`));
  assert.ok(doc.includes(`at least ${MIN_CHILD_CASES} of them run as \`scan\``));
  assert.ok(doc.includes(`within ${CASE_BOUND_MS / 1000} seconds`));
  assert.ok(doc.includes(`killed at ${CASE_BOUND_MS / 1000} seconds`));
  assert.ok(readFileSync(new URL('../CHANGELOG.md', import.meta.url), 'utf8').includes('takes over 10 seconds; `SCA_TRIAGE_FUZZ_SEED`'));
});

test('a child process still running at the bound is killed and reported', async () => {
  const result = await runCli(['scan', FIXTURE_PROJECT], { bound: 1, env: { SCA_TRIAGE_REGISTRY: 'http://127.0.0.1:1' } });
  assert.equal(result.timedOut, true);
  assert.equal(result.signal, 'SIGKILL');
  assert.match(childVerdict(result, 1), /did not finish within 1 ms/);
});
