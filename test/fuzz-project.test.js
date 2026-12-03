// Generated-input tests (F-1.6) for what a scanned project supplies: package.json,
// package-lock.json, the manifests of workspaces and local packages, and source files.
// SCA_TRIAGE_FUZZ_SEED changes the seed; every failure names the seed and the case number.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { loadProject } from '../src/lockfile.js';
import { findImports, MAX_FILE_BYTES } from '../src/reachability.js';
import {
  MAX_OVERSIZE, READERS, assertCovered, damage, lookalike, mutateJson, nestedText, quietRegistry, repeatTo, runCases, runChildCases, startServer, tempDir,
} from './fuzz-helper.js';

const work = tempDir();
const registry = await startServer(quietRegistry);
after(async () => {
  await registry.close();
  work.remove();
});

const fixtureFile = (project, name) => readFileSync(new URL(`./fixtures/${project}/${name}`, import.meta.url), 'utf8');
const SIMPLE = { 'package.json': fixtureFile('project', 'package.json'), 'package-lock.json': fixtureFile('project', 'package-lock.json') };
const MONOREPO = {
  'package.json': fixtureFile('workspaces', 'package.json'),
  'package-lock.json': fixtureFile('workspaces', 'package-lock.json'),
  'packages/app/package.json': fixtureFile('workspaces', 'packages/app/package.json'),
  'packages/tools/package.json': fixtureFile('workspaces', 'packages/tools/package.json'),
};

// Replaces the folder's contents with `files` (path -> text or bytes; a path ending in "/" is a folder).
function writeProject(dir, files) {
  for (const entry of ['package.json', 'package-lock.json', 'packages', 'src', 'bin', 'lib']) rmSync(join(dir, entry), { recursive: true, force: true });
  for (const [path, content] of Object.entries(files)) {
    if (path.endsWith('/')) {
      mkdirSync(join(dir, path), { recursive: true });
    } else {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), content);
    }
  }
}

// ---- package.json, package-lock.json and workspace manifests ---------------------------------

// One of the project's JSON files, changed by one generated change of the class.
function projectCase(rng, klass) {
  const files = { ...(rng.chance(0.5) ? SIMPLE : MONOREPO) };
  const name = rng.pick(Object.keys(files));
  files[name] = mutateJson(rng, JSON.parse(files[name]), klass);
  return files;
}

for (const klass of READERS.loadProject) {
  test(`manifests and lockfile: ${klass} documents return a project or throw an Error, and \`scan\` exits 0, 1 or 2`, async () => {
    const dir = join(work.dir, 'load');
    mkdirSync(dir, { recursive: true });
    await runCases({
      reader: 'loadProject',
      klass,
      gen: (rng) => projectCase(rng, klass),
      run: (files) => {
        writeProject(dir, files);
        return loadProject(dir);
      },
      check: (project) => assert.ok(Array.isArray(project.installs), 'no installs list'),
    });
    await runChildCases({
      reader: 'loadProject',
      klass,
      prepare: (rng) => {
        const own = tempDir('sca-fuzz-load-');
        writeProject(own.dir, projectCase(rng, klass));
        return { args: ['scan', own.dir, '--json'], cwd: work.dir, env: { SCA_TRIAGE_REGISTRY: registry.url }, cleanup: own.remove };
      },
    });
  });
}

test('manifests and lockfile: every class that applies has its cases', () => assertCovered(['loadProject']));

// ---- source files and the package.json files the source walk reads -----------------------------

const SOURCES = [
  "const a = require('lodash');\nimport b from 'express';\nexport * from '@scope/pkg/sub';\nconst c = await import(`left-pad/${x}`);\n",
  "import { createRequire } from 'node:module';\nconst r = createRequire(import.meta.url);\nr('moment');\n",
  "const x = /re'quire\\('no'\\)/; // require('commented')\n/* import 'block' */ require(\"web-lib\");\n",
  "if (a) { require('./local'); } else { require('../up/index'); }\nmodule.exports = require('parser');\n",
];
const PACKAGE_ENTRIES = { name: 'x', main: 'src/index.js', bin: { x: 'bin/x.js' } };
const EXTENSIONS = ['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'vue', 'svelte'];

// Bytes that are not text, some of them not valid UTF-8.
const binary = (rng, n) => Buffer.from(Array.from({ length: n }, () => rng.int(256)));

// What the source walk finds in a project: one source file in a chosen class, sometimes with a
// package.json that names it as main or bin.
function sourceCase(rng, i, klass) {
  const base = rng.pick(SOURCES);
  const ext = rng.pick(EXTENSIONS);
  const files = { [`src/index.${ext}`]: base };
  let source = base;
  switch (klass) {
    case 'malformed':
      for (let n = rng.range(1, 3); n > 0; n--) source = damage(rng, source);
      files[`src/index.${ext}`] = source;
      break;
    case 'wrong-type':
      switch (rng.int(5)) {
        case 0: files[`src/index.${ext}`] = binary(rng, rng.size(5000)); break;
        case 1: delete files[`src/index.${ext}`]; files[`src/index.${ext}/`] = ''; break; // a folder with a source name
        case 2: files[`src/index.${ext}`] = rng.pick(['require(123);', 'require({});', 'require();', 'import();', 'require([`a`]);', 'require(null, "x");']); break;
        case 3: files['package.json'] = mutateJson(rng, PACKAGE_ENTRIES, 'wrong-type'); break;
        default: files['bin/x.js'] = binary(rng, 50); files['package.json'] = JSON.stringify({ main: ['src/index.js'], bin: [1, 2, null] }); break;
      }
      break;
    case 'oversize': {
      // The first three cases sit on each side of the limit: files of 2,000,000 bytes or more are not read.
      const size = i < 3 ? MAX_FILE_BYTES - 1 + i : rng.size(MAX_OVERSIZE, 100_000);
      const unit = rng.pick(["require('a');\n", '/* ', "'x'", '(', 'import x from "y";']);
      files[`src/index.${ext}`] = repeatTo(unit, size);
      if (rng.chance(0.3)) files['package.json'] = JSON.stringify({ ...PACKAGE_ENTRIES, main: `src/${repeatTo('a', rng.size(5000))}.js` });
      break;
    }
    case 'nested':
      files[`src/index.${ext}`] = rng.pick([nestedText(rng), `require(${nestedText(rng)}`, `${nestedText(rng)};require('lodash');`]);
      if (rng.chance(0.3)) files['package.json'] = mutateJson(rng, PACKAGE_ENTRIES, 'nested');
      break;
    default: { // lookalike
      const word = rng.pick(['require', 'import', 'from', 'lodash', 'src/index.js', 'main', 'bin', 'package.json']);
      files[`src/index.${ext}`] = base.replace(word.length > 5 && word.includes('/') ? 'express' : word, () => lookalike(rng, word));
      files['package.json'] = mutateJson(rng, PACKAGE_ENTRIES, 'lookalike');
      break;
    }
  }
  if (rng.chance(0.5) && !files['package.json']) files['package.json'] = JSON.stringify(PACKAGE_ENTRIES);
  files['bin/x.js'] ??= "require('lodash');\n";
  // A folder that source code loads by path: its package.json names the file to read next.
  if (files['package.json'] && typeof files[`src/index.${ext}`] === 'string') {
    files['lib/package.json'] = files['package.json'];
    files[`src/index.${ext}`] += "\nrequire('../lib');\n";
  }
  return files;
}

for (const klass of READERS.findImports) {
  test(`source files: ${klass} files return the imports found or throw an Error, and \`scan\` exits 0, 1 or 2`, async () => {
    const dir = join(work.dir, 'src');
    mkdirSync(dir, { recursive: true });
    await runCases({
      reader: 'findImports',
      klass,
      gen: (rng, i) => sourceCase(rng, i, klass),
      run: (files) => {
        writeProject(dir, files);
        return findImports(dir, { names: new Set(['lodash']) });
      },
      check: (found) => assert.ok(found instanceof Map, 'not a Map'),
    });
    await runChildCases({
      reader: 'findImports',
      klass,
      prepare: (rng, i) => {
        const own = tempDir('sca-fuzz-src-');
        writeProject(own.dir, { ...SIMPLE, ...sourceCase(rng, i, klass), 'package.json': SIMPLE['package.json'] });
        return { args: ['scan', own.dir, '--json'], cwd: work.dir, env: { SCA_TRIAGE_REGISTRY: registry.url }, cleanup: own.remove };
      },
    });
  });
}

test('source files: every class that applies has its cases', () => assertCovered(['findImports']));
