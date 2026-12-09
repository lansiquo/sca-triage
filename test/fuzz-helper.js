// Seeded generated-input tests (F-1.6): the random generator, the two property checks (never
// crash, never hang) and the generators shared by the test/fuzz-*.test.js files. Not a test file:
// scripts/test.mjs runs only *.test.js. No dependency: Node.js built-ins only.
//
// Every case is generated from (seed, reader, class, case number), so a failure message that
// names those four reproduces the case: SCA_TRIAGE_FUZZ_SEED=<seed> npm test.

import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { rmSync, mkdtempSync, cpSync } from 'node:fs';
import { tmpdir, availableParallelism } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const SEED_ENV = 'SCA_TRIAGE_FUZZ_SEED';
export const DEFAULT_SEED = 20261203;
export const MIN_CASES = 200; // generated cases per reader and class
export const MIN_CHILD_CASES = 20; // of them, run as `scan` in a child process
export const CASE_BOUND_MS = 10_000; // every case finishes within this
export const MAX_OVERSIZE = 4_000_000;
export const CLI = fileURLToPath(new URL('../bin/sca-triage.js', import.meta.url));
export const FIXTURE_PROJECT = fileURLToPath(new URL('./fixtures/project', import.meta.url));

// The readers of untrusted input that `scan` and `plan` use, with the classes that apply to each.
// Nesting applies only to readers of JSON text and of source files.
const CLASSES = ['malformed', 'wrong-type', 'oversize', 'nested', 'lookalike'];
const NESTING_READERS = ['loadProject', 'findImports', 'registryResponse', 'malicious'];
export const READERS = Object.fromEntries(
  ['cli', 'registryUrl', 'loadProject', 'findImports', 'registryResponse', 'retryAfter', 'malicious', 'semver']
    .map((name) => [name, CLASSES.filter((c) => c !== 'nested' || NESTING_READERS.includes(name))]),
);

// ---- seed and generator -------------------------------------------------------------------

export function fuzzSeed(env = process.env) {
  const raw = env[SEED_ENV];
  if (raw === undefined || raw === '') return DEFAULT_SEED;
  if (!/^\d{1,10}$/.test(raw) || Number(raw) > 0xffffffff) throw new Error(`${SEED_ENV} must be an integer from 0 to 4294967295, got "${raw}"`);
  return Number(raw);
}

function hash(text, seed) {
  let h = (seed ^ 0x811c9dc5) >>> 0;
  for (const ch of text) h = Math.imul(h ^ ch.codePointAt(0), 16777619) >>> 0;
  return h;
}

// mulberry32, started from the seed mixed with a label, so each case has its own stream.
export function makeRng(seed, label = '') {
  let a = hash(label, seed);
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const rng = {
    next,
    int: (n) => Math.floor(next() * n),
    range: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)),
    chance: (p) => next() < p,
    pick: (list) => list[Math.floor(next() * list.length)],
    // Mostly small, sometimes large: sizes up to `max`.
    size: (max, small = 5000) => (rng.chance(0.9) ? rng.range(1, Math.min(small, max)) : rng.range(1, max)),
  };
  return rng;
}

// ---- the two properties -------------------------------------------------------------------

const tally = {};
const count = (reader, klass, kind, n = 1) => {
  tally[reader] ??= {};
  tally[reader][klass] ??= { cases: 0, child: 0 };
  tally[reader][klass][kind] += n;
};

const preview = (input) => {
  let text;
  try {
    text = typeof input === 'string' ? JSON.stringify(input) : JSON.stringify(input) ?? String(input);
  } catch {
    text = String(input);
  }
  return text.length > 300 ? `${text.slice(0, 300)}... (${text.length} characters)` : text;
};

// The text of the failure: names the seed and the case number.
const failure = (reader, klass, seed, i, why, input) =>
  new Error(`${reader}/${klass} seed=${seed} case=${i}: ${why}\n  input: ${preview(input)}`);

// Why a thrown value or a duration breaks "never crash, never hang"; null when it does not.
export function verdict({ threw, error, ms, bound }) {
  if (ms > bound) return `did not finish within ${bound} ms (took ${Math.round(ms)} ms)`;
  if (!threw) return null;
  if (!(error instanceof Error)) return `threw a value that is not an Error (${typeof error})`;
  if (typeof error.message !== 'string' || error.message === '') return 'threw an Error with no message';
  if (error instanceof RangeError && /call stack/i.test(error.message)) return 'overflowed the stack';
  return null;
}

async function attempt(run, input, bound) {
  const start = performance.now();
  let timer;
  const limit = new Promise((resolve) => { timer = setTimeout(resolve, bound, 'hang'); });
  try {
    const done = await Promise.race([Promise.resolve().then(() => run(input)).then((value) => ({ value })), limit]);
    if (done === 'hang') return { ms: bound + 1 };
    return { ms: performance.now() - start, value: done.value };
  } catch (error) {
    return { threw: true, error, ms: performance.now() - start };
  } finally {
    clearTimeout(timer);
  }
}

// Runs `count` cases of one class through `run(input)`; `gen(rng, i)` makes the input. `check`
// (optional) inspects what `run` returned. A synchronous reader cannot be interrupted, so its
// duration is checked after it returns; a child process (runChildCases) is killed at the bound.
export async function runCases({ reader, klass, gen, run, check, n = MIN_CASES, seed = fuzzSeed(), bound = CASE_BOUND_MS, record = true }) {
  for (let i = 0; i < n; i++) {
    const input = gen(makeRng(seed, `${reader}/${klass}/${i}`), i);
    const out = await attempt(run, input, bound);
    const why = verdict({ ...out, bound });
    if (why) throw failure(reader, klass, seed, i, why, input);
    if (check && !out.threw) {
      try {
        check(out.value, input);
      } catch (err) {
        throw failure(reader, klass, seed, i, err.message, input);
      }
    }
  }
  if (record) count(reader, klass, 'cases', n);
}

// ---- child processes ----------------------------------------------------------------------

// Output a trace line ("    at fn (file:1:2)") or a Node.js internal frame.
const STACK_TRACE = /\n\s+at [^\n]+:\d+:\d+\)?|node:internal/;

export function runCli(args, { env = {}, cwd, bound = CASE_BOUND_MS } = {}) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(process.execPath, [CLI, ...args], { env: { ...process.env, ...env }, cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (error) {
      resolve({ error });
      return;
    }
    const out = { stdout: '', stderr: '' };
    for (const name of ['stdout', 'stderr']) child[name].on('data', (d) => { if (out[name].length < 262_144) out[name] += d; });
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, bound);
    child.on('error', (error) => { clearTimeout(timer); resolve({ error }); });
    child.on('close', (status, signal) => { clearTimeout(timer); resolve({ ...out, status, signal, timedOut }); });
  });
}

// Why a finished `scan` or `plan` breaks "never crash, never hang"; null when it does not.
export function childVerdict(r, bound = CASE_BOUND_MS) {
  if (r.error) return `could not start: ${r.error.message}`;
  if (r.timedOut) return `did not finish within ${bound} ms`;
  if (r.signal) return `ended by signal ${r.signal}`;
  if (![0, 1, 2].includes(r.status)) return `exit status ${r.status}`;
  if (STACK_TRACE.test(r.stderr) || STACK_TRACE.test(r.stdout)) return 'printed a stack trace';
  return null;
}

async function pool(items, limit, fn) {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) await fn(items[next++]);
  }));
}

// Options that name a file or folder the command writes or reads, and the positional project path
// (every argument after the command that does not start with "-"). Every such value must resolve
// inside the case's own temporary folder (its working directory).
export const PATH_OPTIONS = ['--markdown', '--sbom', '--vex', '--malicious-advisories'];
export function pathsOutside(args, cwd) {
  const root = resolve(cwd);
  const outside = [];
  args.forEach((a, i) => {
    if (i > 0 && !a.startsWith('-')) {
      const full = resolve(root, a);
      if (full !== root && !full.startsWith(root + sep)) outside.push(a);
      return;
    }
    // `--opt=value`; a value after a separate `--opt` is an argument of its own, checked above.
    const eq = PATH_OPTIONS.find((o) => a.startsWith(`${o}=`));
    if (!eq) return;
    const value = a.slice(eq.length + 1);
    const full = resolve(root, value);
    if (full !== root && !full.startsWith(root + sep)) outside.push(value);
  });
  return outside;
}

// Runs `n` cases of one class as child processes. `prepare(rng, i)` returns { args, env, cwd,
// cleanup, expect } for one case (it may create files); `expect(result)` may return an extra
// failure text. The first failing case by number is reported.
export async function runChildCases({ reader, klass, prepare, n = MIN_CHILD_CASES, seed = fuzzSeed(), bound = CASE_BOUND_MS }) {
  const failures = [];
  await pool(Array.from({ length: n }, (_, i) => i), Math.max(2, availableParallelism()), async (i) => {
    const c = await prepare(makeRng(seed, `${reader}/${klass}/child/${i}`), i);
    try {
      const outside = pathsOutside(c.args, c.cwd);
      if (outside.length) {
        failures.push([i, `was given a path outside its temporary folder: ${outside[0].slice(0, 60)}`, c.args.slice(0, 12)]);
        return;
      }
      // A NUL cannot be passed to a process, so the case carries a zero-width space instead.
      const r = await runCli(c.args.map((a) => a.replaceAll('\0', '\u200b')), { env: c.env, cwd: c.cwd, bound });
      const why = childVerdict(r, bound) ?? c.expect?.(r) ?? null;
      if (why) failures.push([i, why, c.args.length > 12 ? [...c.args.slice(0, 12), '...'] : c.args]);
    } finally {
      await c.cleanup?.();
    }
  });
  count(reader, klass, 'child', n);
  if (failures.length) {
    const [i, why, input] = failures.sort((a, b) => a[0] - b[0])[0];
    throw failure(reader, klass, seed, i, `child process ${why}`, input);
  }
}

// Every reader a file names has at least MIN_CASES cases, and MIN_CHILD_CASES child processes,
// in every class that applies to it.
export function assertCovered(names) {
  for (const name of names) {
    if (!READERS[name]) throw new Error(`unknown reader ${name}`);
    for (const klass of READERS[name]) {
      const t = tally[name]?.[klass];
      if (!t) throw new Error(`reader ${name} has no ${klass} cases`);
      if (t.cases + t.child < MIN_CASES) throw new Error(`reader ${name} has ${t.cases + t.child} ${klass} cases, needs ${MIN_CASES}`);
      if (t.child < MIN_CHILD_CASES) throw new Error(`reader ${name} has ${t.child} ${klass} child-process cases, needs ${MIN_CHILD_CASES}`);
    }
  }
}

// ---- servers and temporary folders --------------------------------------------------------

export async function startServer(handler) {
  const server = createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections(); }) };
}

// A registry with no advisories and one published version of every package.
export const quietRegistry = (req, res) => {
  res.setHeader('content-type', 'application/json');
  res.end(req.method === 'POST' ? '{}' : '{"versions":{"1.0.0":{}}}');
};

// With `project`, the folder also holds a copy of the fixture project, named PROJECT_ARG, so a
// child process run in it can scan the project by a relative path that stays inside the folder.
export const PROJECT_ARG = 'project';
export function tempDir(prefix = 'sca-fuzz-', { project = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  if (project) cpSync(FIXTURE_PROJECT, join(dir, PROJECT_ARG), { recursive: true });
  return { dir, remove: () => rmSync(dir, { recursive: true, force: true }) };
}

// ---- value generators ---------------------------------------------------------------------

const INVISIBLE = ['​', '‍', '­', '﻿', '‮', '⁠', '\u0000'];
const HOMOGLYPH = { a: 'а', e: 'е', o: 'о', p: 'р', c: 'с', i: 'і', l: 'ⅼ', x: 'х', y: 'у', '-': '‐', '.': '․', '/': '∕', 0: '０', 1: '１', 2: '２', 3: '３', 9: '９', ':': '꞉', '@': '＠' };
export const JUNK = ['', ' ', '\0', '​', '﻿', '\ud800', '\\', '"', "'", '`', '${', '/*', '//', '\n', '\r\n', '\t', '-0', '1e999', 'NaN', '__proto__', 'constructor', 'toString', '0'.repeat(400), '<!--', ' ', '%', '%zz', '*', '||', ' - ', '^', '~', 'x'];
export const WRONG_TYPES = [null, true, false, 0, -1, 1.5, 1e308, 2 ** 53, '', 'x', '1.0.0', [], [1, 'a', null], {}, { a: 1 }, [[]], [{}], { __proto__: null, x: 1 }];

// One change that makes a string differ from itself only by case, an invisible character or a
// look-alike character (or trailing whitespace).
export function lookalike(rng, text) {
  const s = String(text);
  const at = s.length ? rng.int(s.length) : 0;
  switch (rng.int(5)) {
    case 0: return s.slice(0, at) + (s[at] === s[at]?.toUpperCase() ? s[at]?.toLowerCase() : s[at]?.toUpperCase() ?? '') + s.slice(at + 1);
    case 1: return s.slice(0, at) + rng.pick(INVISIBLE) + s.slice(at);
    case 2: return s.slice(0, at) + (HOMOGLYPH[s[at]] ?? rng.pick(Object.values(HOMOGLYPH))) + s.slice(at + 1);
    case 3: return s + rng.pick([' ', '\t', '\n', ' ', '　']);
    default: return rng.pick([' ', '​']) + s;
  }
}

// One damage to text: truncated, a span removed, junk inserted, a character replaced or repeated.
export function damage(rng, text) {
  const s = String(text);
  const a = rng.int(s.length + 1);
  const b = Math.min(s.length, a + rng.range(1, 20));
  switch (rng.int(6)) {
    case 0: return s.slice(0, a);
    case 1: return s.slice(0, a) + s.slice(b);
    case 2: return s.slice(0, a) + rng.pick(JUNK) + s.slice(a);
    case 3: return s.slice(0, a) + rng.pick(JUNK) + s.slice(b);
    case 4: return s.slice(0, a) + s.slice(a, b).repeat(rng.range(2, 50)) + s.slice(b);
    default: return s.slice(a);
  }
}

export const repeatTo = (unit, length) => unit.repeat(Math.ceil(length / unit.length)).slice(0, length);

// Brackets `depth` levels deep. As source text they are mostly unclosed; as JSON they are
// mostly closed, so the reader gets past the parser and meets the depth.
export function nestedText(rng, json = false) {
  const depth = rng.pick([10, 100, 1000, 10_000, 100_000, 200_000]);
  if (json) {
    const [open, close] = rng.pick([['[', ']'], ['{"a":', '}'], ['[{"a":', '}]']]);
    return open.repeat(depth) + '0' + (rng.chance(0.85) ? close.repeat(depth) : '');
  }
  return rng.pick(['[', '{"a":', '(', '${', '`${', '{', 'f(']).repeat(depth) + (rng.chance(0.3) ? '0' : '');
}

// ---- JSON documents -----------------------------------------------------------------------

function paths(value, prefix = [], out = []) {
  out.push(prefix);
  if (value !== null && typeof value === 'object' && out.length < 400) {
    for (const key of Object.keys(value)) paths(value[key], [...prefix, key], out);
  }
  return out;
}
const at = (root, path) => path.reduce((v, k) => v[k], root);
const clone = (v) => JSON.parse(JSON.stringify(v));

// Text of a JSON document derived from `base` (an object): one change of the given class.
// Keys and strings in `base` are what the lookalike class changes.
export function mutateJson(rng, base, klass) {
  const doc = clone(base);
  const all = paths(doc);
  const path = rng.pick(all);
  const parent = path.length ? at(doc, path.slice(0, -1)) : null;
  const key = path.at(-1);
  const text = (value) => JSON.stringify(value) ?? 'null';
  switch (klass) {
    case 'malformed': {
      if (!path.length || rng.chance(0.5)) return damage(rng, text(doc));
      if (rng.chance(0.5)) { delete parent[key]; return text(doc); }
      parent[key] = undefined; // dropped by stringify, with a stray comma risk avoided
      return damage(rng, text(doc));
    }
    case 'wrong-type': {
      const replacement = rng.pick(WRONG_TYPES);
      if (!path.length) return text(replacement);
      parent[key] = replacement;
      return text(doc);
    }
    case 'oversize': {
      const n = rng.size(MAX_OVERSIZE);
      const target = path.length && typeof at(doc, path) === 'object' && at(doc, path) !== null ? at(doc, path) : doc;
      const fill = rng.int(4);
      if (fill === 0) target[`k${rng.int(1000)}`] = 'a'.repeat(n);
      else if (fill === 1) target[`k${rng.int(1000)}`] = new Array(Math.ceil(n / 2)).fill(0);
      else if (fill === 2) return text(doc).replace(/^(.)/, `$1${' '.repeat(n)}`);
      else for (let k = 0; k < Math.min(n, 20_000); k++) target[`key${k}`] = k;
      return text(doc);
    }
    case 'nested': {
      if (!path.length) return nestedText(rng, true);
      parent[key] = '__NEST__';
      return text(doc).replace('"__NEST__"', () => nestedText(rng, true));
    }
    default: { // lookalike: rename a key or change a string
      const owner = [...all].reverse().find((p) => p.length && typeof at(doc, p.slice(0, -1)) === 'object') ?? [];
      const p = rng.chance(0.7) ? rng.pick(all.filter((q) => q.length)) ?? owner : owner;
      if (!p.length) return text(doc);
      const holder = at(doc, p.slice(0, -1));
      const name = p.at(-1);
      if (typeof holder[name] === 'string' && rng.chance(0.4)) {
        holder[name] = lookalike(rng, holder[name]);
      } else if (!Array.isArray(holder)) {
        const entries = Object.entries(holder).map(([k, v]) => [k === name ? lookalike(rng, k) : k, v]);
        for (const k of Object.keys(holder)) delete holder[k];
        for (const [k, v] of entries) holder[k] = v;
      }
      return text(doc);
    }
  }
}
