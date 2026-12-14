// Generated-input tests (F-1.6) for the command line and the registry address.
// SCA_TRIAGE_FUZZ_SEED changes the seed; every failure names the seed and the case number.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { registryUrl } from '../src/advisories.js';
import {
  READERS, PROJECT_ARG, MAX_OVERSIZE, assertCovered, fuzzSeed, makeRng, PATH_OPTIONS, pathsOutside, damage, lookalike, quietRegistry, repeatTo, runCases, runChildCases, startServer, tempDir, WRONG_TYPES,
} from './fuzz-helper.js';

const work = tempDir('sca-fuzz-', { project: true });
// Every file of the project copy in the temporary folder, which the cases only read.
const COPY = join(work.dir, PROJECT_ARG);
const fixtureFiles = () => JSON.stringify(readdirSync(COPY, { withFileTypes: true, recursive: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath ?? e.path, e.name)).sort().map((f) => [f, readFileSync(f, 'utf8')]));
const fixtureBefore = fixtureFiles();
const registry = await startServer(quietRegistry);
after(async () => {
  await registry.close();
  work.remove();
});

// ---- command line ----------------------------------------------------------------------

const FLAGS = ['--json', '--allow-major', '--dry-run'];
const VALUES = {
  '--fail-on': ['P1', 'P2', 'P3', 'none'],
  '--min-priority': ['P1', 'P2', 'P3'],
  '--markdown': ['out.md'],
  '--sbom': ['out.sbom.json'],
  '--vex': ['out.vex.json'],
  '--malicious-advisories': ['advisories'],
};
const SCAN_OPTIONS = ['--json', '--fail-on', '--markdown', '--sbom', '--vex', '--malicious-advisories'];
const PLAN_OPTIONS = ['--min-priority', '--allow-major', '--dry-run'];
// A single argument is limited by the operating system (about 128 KB on Linux, and 32 KB for the
// whole command line on Windows), so a command-line case cannot reach 4 MB.
// The limits are in bytes, and a character may take three (UTF-8), so a long argument stays under 30,000 characters.
const MAX_ARG = process.platform === 'win32' ? 8000 : 30_000;
const MAX_TOTAL = process.platform === 'win32' ? 24_000 : 600_000;

// A valid `scan` or `plan` argument list. Output files and folders are relative names: the
// child runs in the test's temporary folder, so every one is inside it.
function validArgs(rng) {
  const command = rng.pick(['scan', 'plan']);
  const args = [command, rng.chance(0.8) ? PROJECT_ARG : '.'];
  for (const option of rng.chance(0.3) ? [] : (command === 'scan' ? SCAN_OPTIONS : PLAN_OPTIONS)) {
    if (!rng.chance(0.4)) continue;
    if (FLAGS.includes(option)) args.push(option);
    else args.push(option, rng.pick(VALUES[option]));
  }
  return args;
}

const text = (v) => (typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v));

const CLI_CLASSES = {
  malformed(rng) {
    const args = validArgs(rng);
    for (let n = rng.range(1, 3); n > 0; n--) {
      if (!args.length) break;
      const i = rng.int(args.length);
      switch (rng.int(8)) {
        case 0: args.splice(i, 1); break;
        case 1: args[i] = damage(rng, args[i]); break;
        case 2: args.splice(i, 0, rng.pick(['--', '-', '--=', '---', '--fail-on=P1', '--fail-o', '-h=', '', ' '])); break;
        case 3: args.push(rng.pick(Object.keys(VALUES))); break; // option without its value
        case 4: args.push(...args.slice(1, 1 + rng.range(1, 4))); break; // repeated
        case 5: args.splice(i, 0, rng.pick(Object.keys(VALUES)), rng.pick(['--json', '-', ''])); break;
        case 6: args.length = i; break;
        default: args[i] = args[i].slice(0, rng.int(args[i].length + 1)); break;
      }
    }
    return args;
  },
  'wrong-type'(rng) {
    const args = validArgs(rng);
    const value = () => text(rng.pick([...WRONG_TYPES, '5', '[]', '{}', 'null', 'true', '1e3', '-1', '.', 'package.json', PROJECT_ARG, join(PROJECT_ARG, 'package.json')]));
    switch (rng.int(5)) {
      case 0: args.push(rng.pick(['--fail-on', '--min-priority']), value()); break;
      case 1: args.push(rng.pick(['--markdown', '--sbom', '--vex']), rng.pick(['.', 'missing/dir/out.json', 'advisories/'])); break; // a folder, or a folder that is not there
      case 2: args.push('--malicious-advisories', rng.pick(['package.json', '.', 'missing'])); break;
      case 3: args[1] = rng.pick([join(PROJECT_ARG, 'package.json'), 'package.json', value()]); break;
      default: args.push(rng.pick(FLAGS), value()); break; // a flag given a value
    }
    return args;
  },
  oversize(rng) {
    const args = validArgs(rng);
    const long = () => repeatTo(rng.pick(['a', '/', '-', '​', 'P1']), rng.size(MAX_ARG, 3000));
    switch (rng.int(5)) {
      case 0: args[0] = long(); break;
      case 1: args[1] = long(); break;
      case 2: args.push(rng.pick(['--markdown', '--sbom', '--vex']), `./${long()}`); break; // relative: inside the temporary folder
      case 3: args.push(`--${long()}`); break;
      default: for (let n = rng.range(100, 5000); n > 0; n--) args.push(rng.pick(['x', '--json', 'scan'])); break;
    }
    while (Buffer.byteLength(args.join(' ')) > MAX_TOTAL) args.pop();
    return args;
  },
  lookalike(rng) {
    const args = validArgs(rng);
    const i = rng.int(args.length);
    args[i] = rng.pick([
      lookalike(rng, args[i]),
      args[i].toUpperCase(),
      args[i].replace(/^--/, '–'),
      args[i].replace('-', '‐'),
    ]);
    if (rng.chance(0.4)) args.push(rng.pick(['--fail-on', '--min-priority']), lookalike(rng, rng.pick(['P1', 'P2', 'none'])));
    return args;
  },
};

// The generated list is never `fix` (no argument is exactly "fix"), and every path in it, an
// output option's value or the project path, stays inside the temporary folder: one that would
// leave it (a mutation can move an absolute path into its place) is made relative to the folder.
function confine(args) {
  const out = args.map((a) => (a === 'fix' ? 'fixx' : a));
  return out.map((a, i) => {
    if (i === 0 || !pathsOutside([out[0], a], work.dir).length) return a;
    const eq = PATH_OPTIONS.find((o) => a.startsWith(`${o}=`));
    if (eq) return `${eq}=moved.out`;
    const inside = `./${a.replace(/^[/\\]+/, '').replaceAll('..', '__')}`;
    return pathsOutside([out[0], inside], work.dir).length ? 'moved.out' : inside;
  });
}

for (const [klass, gen] of Object.entries(CLI_CLASSES)) {
  test(`command line: ${klass} argument lists end in exit code 0, 1 or 2 and print no stack trace`, async () => {
    await runChildCases({
      reader: 'cli',
      klass,
      n: 200,
      prepare: (rng) => ({ args: confine(gen(rng)), cwd: work.dir, env: { SCA_TRIAGE_REGISTRY: registry.url } }),
    });
  });
}

test('command line: no generated path, the project path included, resolves outside the temporary folder (default seed and two others)', () => {
  for (const seed of [fuzzSeed(), 1, 424242]) {
    for (const [klass, gen] of Object.entries(CLI_CLASSES)) {
      for (let i = 0; i < 200; i++) {
        const args = confine(gen(makeRng(seed, `cli/${klass}/child/${i}`)));
        assert.deepEqual(pathsOutside(args, work.dir), [], `seed=${seed} cli/${klass} case=${i}`);
      }
    }
  }
});

test('command line: the path check reports a path outside the folder', () => {
  const cwd = work.dir;
  assert.deepEqual(pathsOutside(['scan', '.', '--markdown', '//'], cwd), ['//']);
  assert.deepEqual(pathsOutside(['scan', '.', '--vex=/etc/x'], cwd), ['/etc/x']);
  assert.deepEqual(pathsOutside(['scan', '.', '--malicious-advisories', '../a'], cwd), ['../a']);
  assert.deepEqual(pathsOutside(['scan', '.', '--sbom', './///', '--markdown', 'out.md'], cwd), []);
  // The positional project path counts too.
  assert.deepEqual(pathsOutside(['scan', '/'], cwd), ['/']);
  assert.deepEqual(pathsOutside(['plan', '../elsewhere', '--json'], cwd), ['../elsewhere']);
  assert.deepEqual(pathsOutside(['scan', PROJECT_ARG, '--json'], cwd), []);
});

test('command line: no case wrote to the project copy, the folder every case reads', () => {
  assert.equal(fixtureFiles(), fixtureBefore);
});

test('command line: every class that applies has its cases', () => {
  assert.deepEqual(Object.keys(CLI_CLASSES), READERS.cli);
  assertCovered(['cli']);
});

// ---- registry address ------------------------------------------------------------------

const ADDRESSES = ['https://registry.npmjs.org', 'http://127.0.0.1:4873', 'https://mirror.example.com/npm/', 'http://localhost:8080', 'http://[::1]:4873'];
const SCHEMES = ['file:///etc/passwd', 'ftp://example.com', 'javascript:alert(1)', 'data:text/plain,x', 'ws://localhost', 'https://user:pw@example.com', 'http://localhost@example.com', 'http://example.com', '123', 'localhost:4873', '//example.com'];
const LOOKALIKE_ADDRESSES = ['HTTPS://registry.npmjs.org', 'http://127.0.0.1.', 'http://localhost.', 'http://ⅼocalhost', 'http://localhost​', 'http://LOCALHOST:80', 'http://[0:0:0:0:0:0:0:1]', 'http://127.1', 'http://0x7f.1', 'http://2130706433', 'http://localhost%00', 'https://registry.npmjs.org。', 'http://127.0.0.1．1'];

const ADDRESS_CLASSES = {
  malformed: (rng) => rng.pick([damage(rng, rng.pick(ADDRESSES)), damage(rng, rng.pick(ADDRESSES)), '', 'https://', 'http://', '://x', 'https//x', 'https:// spaced.example', 'http://[::1', 'http://:80']),
  'wrong-type': (rng) => (rng.chance(0.5) ? rng.pick(SCHEMES) : rng.pick(WRONG_TYPES)),
  oversize: (rng) => {
    const n = rng.size(MAX_OVERSIZE, 20_000);
    return rng.pick([`https://${repeatTo('a', n)}.com`, `https://${repeatTo('a', n)}@example.com`, `https://example.com/${repeatTo('a/', n)}`, `https://example.com${repeatTo('/', n)}`, repeatTo('h', n), `http://localhost:${repeatTo('9', n)}`]);
  },
  lookalike: (rng) => (rng.chance(0.5) ? rng.pick(LOOKALIKE_ADDRESSES) : lookalike(rng, rng.pick(ADDRESSES))),
};

// An address that is accepted is https, or http on this machine, and holds no credentials.
function acceptedSafely(value) {
  assert.equal(typeof value, 'string');
  const url = new URL(value);
  assert.ok(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)), `accepted ${url.protocol}//${url.hostname}`);
  assert.ok(!url.username && !url.password, 'accepted credentials');
}

for (const [klass, gen] of Object.entries(ADDRESS_CLASSES)) {
  test(`registry address: ${klass} values return an address or throw an Error, and send no request`, async () => {
    await runCases({ reader: 'registryUrl', klass, gen, run: (value) => registryUrl(value), check: acceptedSafely });
    await runChildCases({
      reader: 'registryUrl',
      klass,
      prepare: (rng, i) => {
        const generated = gen(rng, i);
        const value = typeof generated === 'string' ? generated : 'x';
        const clean = value.replaceAll('\0', '').slice(0, MAX_ARG);
        let usable = clean;
        try {
          registryUrl(clean); // accepted: it would be asked for advisories, so ask the local server
          usable = `${registry.url}${repeatTo('/', i % 3)}`;
        } catch { /* refused: the child must exit with 2 */ }
        return { args: ['scan', PROJECT_ARG, '--json'], cwd: work.dir, env: { SCA_TRIAGE_REGISTRY: usable } };
      },
    });
  });
}

test('registry address: every class that applies has its cases', () => {
  assert.deepEqual(Object.keys(ADDRESS_CLASSES), READERS.registryUrl);
  assertCovered(['registryUrl']);
});
