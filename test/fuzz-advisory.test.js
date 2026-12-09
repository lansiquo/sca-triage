// Generated-input tests (F-1.6) for the malicious-package advisory files and for version and
// range strings.
// SCA_TRIAGE_FUZZ_SEED changes the seed; every failure names the seed and the case number.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadMaliciousAdvisories, matchMalicious, MAX_ADVISORY_BYTES } from '../src/malicious.js';
import { compare, parse, satisfies } from '../src/semver.js';
import {
  FIXTURE_PROJECT, PROJECT_ARG, MAX_OVERSIZE, READERS, WRONG_TYPES, assertCovered, damage, lookalike, mutateJson, quietRegistry, repeatTo, runCases, runChildCases, startServer, tempDir,
} from './fuzz-helper.js';

const work = tempDir();
const registry = await startServer(quietRegistry);
after(async () => {
  await registry.close();
  work.remove();
});

// ---- malicious-package advisory files ---------------------------------------------------------

const RECORD = JSON.parse(readFileSync(new URL('./fixtures/malicious/advisories/MAL-2099-0001.json', import.meta.url), 'utf8'));
const INVENTORY = ['0.0.1', '1.0.0', '1.2.3', '2.0.0-beta.1', 'x', ''].map((version) => ({ path: 'node_modules/evil-pkg', name: 'evil-pkg', realName: 'evil-pkg', version }));
const OBJECT_KEYS = ['id', 'modified', 'affected', 'package', 'ecosystem', 'name', 'versions', 'ranges', 'type', 'events', 'introduced', 'fixed'];

// A folder of advisory files: ordinary records and one generated file ({ name: text or bytes }).
function advisoryCase(rng, i, klass) {
  const files = { 'ok.json': JSON.stringify(RECORD) };
  const name = rng.pick(['a.json', 'MAL-1.json', 'Z.JSON', 'sub/b.json']);
  switch (klass) {
    case 'malformed':
      files[name] = rng.pick([
        () => mutateJson(rng, RECORD, 'malformed'),
        () => Buffer.from([0xff, 0xfe, 0x7b, 0x7d, 0xc3, 0x28]),
        () => '',
        () => `﻿${JSON.stringify(RECORD)}`,
        () => JSON.stringify(RECORD).replace('"id"', '"id":"MAL-9","id"'),
        () => damage(rng, JSON.stringify(RECORD)),
      ])();
      break;
    case 'wrong-type':
      files[name] = mutateJson(rng, RECORD, 'wrong-type');
      if (rng.chance(0.2)) { delete files[name]; files[`${name}/`] = ''; } // a folder named like a file
      break;
    case 'oversize': {
      // The first three cases sit on each side of the limit: 2 MiB is read, one byte more is refused.
      const size = i < 3 ? MAX_ADVISORY_BYTES - 1 + i : rng.size(MAX_OVERSIZE, 100_000);
      files[name] = rng.chance(0.5) || i < 3
        ? `${JSON.stringify(RECORD).slice(0, -1)}${repeatTo(' ', Math.max(0, size - JSON.stringify(RECORD).length))}}`
        : mutateJson(rng, RECORD, 'oversize');
      break;
    }
    case 'nested':
      files[name] = mutateJson(rng, RECORD, 'nested');
      break;
    default: { // lookalike: a key or a string that differs only by case, an invisible or a similar character
      const doc = JSON.parse(JSON.stringify(RECORD));
      const key = rng.pick(OBJECT_KEYS);
      files[name] = JSON.stringify(doc).replace(`"${key}"`, () => `"${lookalike(rng, key)}"`).replace('"MAL-', () => `"${lookalike(rng, 'MAL-')}`);
      break;
    }
  }
  return files;
}

function writeAdvisories(dir, files) {
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  for (const [path, content] of Object.entries(files)) {
    if (path.endsWith('/')) {
      mkdirSync(join(dir, path), { recursive: true });
    } else {
      mkdirSync(join(dir, path, '..'), { recursive: true });
      writeFileSync(join(dir, path), content);
    }
  }
}

for (const klass of READERS.malicious) {
  test(`malicious-package advisory files: ${klass} files load or throw an Error, and \`scan\` exits 0, 1 or 2`, async () => {
    const dir = join(work.dir, 'advisories');
    await runCases({
      reader: 'malicious',
      klass,
      gen: (rng, i) => advisoryCase(rng, i, klass),
      run: (files) => {
        writeAdvisories(dir, files);
        const loaded = loadMaliciousAdvisories(dir);
        return { loaded, matches: matchMalicious(INVENTORY, loaded, []) };
      },
      check: ({ loaded, matches }) => assert.ok(loaded.byName instanceof Map && Array.isArray(matches), 'wrong result shape'),
    });
    await runChildCases({
      reader: 'malicious',
      klass,
      prepare: (rng, i) => {
        const own = tempDir('sca-fuzz-mal-', { project: true });
        writeAdvisories(join(own.dir, 'advisories'), advisoryCase(rng, i, klass));
        return { args: ['scan', PROJECT_ARG, '--json', '--malicious-advisories', 'advisories'], cwd: own.dir, env: { SCA_TRIAGE_REGISTRY: registry.url }, cleanup: own.remove };
      },
    });
  });
}

test('malicious-package advisory files: every class that applies has its cases', () => assertCovered(['malicious']));

// ---- version and range strings ----------------------------------------------------------------

const VERSIONS = ['1.2.3', 'v0.0.1', '1.0.0-beta.1+build5', '10.20.30', '0.0.0'];
const RANGES = ['>=1.0.0 <1.2.6', '<=7.5.2', '<2.0.0 || >=3.0.0 <3.1.0', '*', '^1.2.3', '~1.2', '1.x', '>=13.0 <14.2.30', '1.0.0 - 1.2.0', '>0 <=5.10.9', '>= 1.0.0', '=1.0.0'];

// One version string and one range, each generated in the class.
const SEMVER_CLASSES = {
  malformed: (rng) => ({ version: damage(rng, rng.pick(VERSIONS)), range: damage(rng, rng.pick(RANGES)) }),
  'wrong-type': (rng) => ({ version: rng.pick([...WRONG_TYPES, '1', '1.2', 'latest', 'git+https://x/y.git', 'npm:x@1.0.0', '1.2.3.4']), range: rng.pick([...WRONG_TYPES, 'latest', '1', 'npm:x@1.0.0', '>=a.b.c']) }),
  oversize: (rng) => {
    const n = rng.size(MAX_OVERSIZE, 50_000);
    return rng.pick([
      { version: `1.2.3-${repeatTo('a', n)}`, range: '>=1.0.0' },
      { version: '1.2.3', range: repeatTo('>=1.0.0 ', n) },
      { version: '1.2.3', range: repeatTo('<1.0.0 || ', n) + '*' },
      { version: repeatTo('9', n) + '.0.0', range: `1.0.0 -${repeatTo(' ', n)}2.0.0` },
      { version: ' '.repeat(n) + '1.0.0', range: repeatTo('^', n) + '1.0.0' },
      { version: '1.2.3', range: `${repeatTo('1.', n)}0 - 2.0.0` },
    ]);
  },
  lookalike: (rng) => ({ version: lookalike(rng, rng.pick(VERSIONS)), range: lookalike(rng, rng.pick(RANGES)) }),
};

for (const [klass, gen] of Object.entries(SEMVER_CLASSES)) {
  test(`version and range strings: ${klass} strings return a result or throw an Error, and \`scan\` exits 0, 1 or 2`, async () => {
    await runCases({
      reader: 'semver',
      klass,
      gen,
      run: ({ version, range }) => {
        const parsed = parse(version);
        const inRange = satisfies(version, range);
        if (parsed) compare(version, version);
        return { parsed, inRange };
      },
      check: ({ parsed, inRange }) => assert.ok(parsed === null || typeof parsed.major === 'number', 'bad parse') || assert.equal(typeof inRange, 'boolean'),
    });
    await runChildCases({
      reader: 'semver',
      klass,
      prepare: async (rng, i) => {
        const { version, range } = gen(rng, i);
        const own = tempDir('sca-fuzz-ver-');
        const lock = JSON.parse(readFileSync(join(FIXTURE_PROJECT, 'package-lock.json'), 'utf8'));
        if (typeof version === 'string') lock.packages['node_modules/parser'].version = version;
        for (const f of ['package.json']) writeFileSync(join(own.dir, f), readFileSync(join(FIXTURE_PROJECT, f)));
        writeFileSync(join(own.dir, 'package-lock.json'), JSON.stringify(lock));
        const server = await startServer((req, res) => {
          res.setHeader('content-type', 'application/json');
          if (req.method !== 'POST') return res.end(JSON.stringify({ versions: { '1.0.0': {}, '1.0.1': {}, [typeof version === 'string' ? version : 'x']: {} } }));
          res.end(JSON.stringify({ parser: [{ id: 1, url: 'https://github.com/advisories/GHSA-test', title: 't', severity: 'high', vulnerable_versions: typeof range === 'string' ? range : '*' }] }));
        });
        return { args: ['scan', '.', '--json'], cwd: own.dir, env: { SCA_TRIAGE_REGISTRY: server.url }, cleanup: async () => { await server.close(); own.remove(); } };
      },
    });
  });
}

test('version and range strings: every class that applies has its cases', () => {
  assert.deepEqual(Object.keys(SEMVER_CLASSES), READERS.semver);
  assertCovered(['semver']);
});
