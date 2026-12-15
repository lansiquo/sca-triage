import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/sca-triage.js', import.meta.url));
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });

test('--help prints help and exits 0; no command prints it and exits 2', () => {
  for (const args of [['--help'], ['-h'], ['scan', '--help']]) {
    const r = run(...args);
    assert.equal(r.status, 0, args.join(' '));
    assert.match(r.stdout, /sca-triage/);
  }
  const none = run();
  assert.equal(none.status, 2);
  assert.match(none.stdout, /sca-triage/);
});

test('--version prints the package version', () => {
  const r = run('--version');
  assert.equal(r.status, 0);
  assert.equal(r.stdout.trim(), JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
});

// plan / fix --dry-run against a local fake registry: they must print the plan and change nothing.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { chmodSync, cpSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';

import { escapeMarkdown } from '../src/report.js';

const fixture = fileURLToPath(new URL('./fixtures/project', import.meta.url));

function runAsync(args, env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, ...env } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

const WEB_LIB_ADVISORY = {
  'web-lib': [{ id: 1, url: 'https://github.com/advisories/GHSA-test-0001', title: 'test', severity: 'high', vulnerable_versions: '<2.0.1' }],
};

// fn gets the registry URL and a function that returns how many requests it has answered.
async function withRegistry(fn, advisories = WEB_LIB_ADVISORY) {
  let requests = 0;
  const server = createServer((req, res) => {
    requests++;
    res.setHeader('content-type', 'application/json');
    if (req.method === 'POST') {
      res.end(JSON.stringify(advisories));
    } else {
      res.end(JSON.stringify({ versions: { '2.0.0': {}, '2.0.1': {}, '3.0.0': {} } }));
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`, () => requests);
  } finally {
    server.close();
  }
}

for (const args of [['plan'], ['fix', '--dry-run']]) {
  test(`${args.join(' ')} shows the upgrade and changes nothing`, async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sca-plan-'));
    try {
      cpSync(fixture, dir, { recursive: true });
      const before = readFileSync(join(dir, 'package.json'), 'utf8') + readFileSync(join(dir, 'package-lock.json'), 'utf8');
      const r = await withRegistry((url) => runAsync([args[0], dir, ...args.slice(1)], { SCA_TRIAGE_REGISTRY: url }));
      assert.equal(r.status, 0, r.stderr);
      assert.match(r.stdout, /web-lib: 2\.0\.0 -> 2\.0\.1/);
      assert.match(r.stdout, /Dry run: nothing was changed/);
      const after = readFileSync(join(dir, 'package.json'), 'utf8') + readFileSync(join(dir, 'package-lock.json'), 'utf8');
      assert.equal(after, before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('fix refuses a default evidence folder that is a symbolic link', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-evlink-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture, join(dir, 'app'), { recursive: true });
  rmSync(join(dir, 'app', 'evidence'), { recursive: true, force: true });
  mkdirSync(join(dir, 'elsewhere'));
  symlinkSync(join(dir, 'elsewhere'), join(dir, 'app', 'evidence'), 'dir');
  const r = run('fix', join(dir, 'app'), '--no-tests');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /is a symbolic link; pass --evidence/);
});

// The exit code is the CI gate (the GitHub Action fails the build on 1).
test('scan exits 1 when a finding meets --fail-on and 0 when none does, with --json and --markdown output', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-scan-'));
  try {
    cpSync(fixture, dir, { recursive: true });
    await withRegistry(async (url) => {
      const env = { SCA_TRIAGE_REGISTRY: url };
      const gate = await runAsync(['scan', dir, '--markdown', join(dir, 'findings.md')], env);
      assert.equal(gate.status, 1, gate.stderr);
      assert.match(gate.stdout, /\[P1\] web-lib@2\.0\.0/);
      assert.match(gate.stdout, /Gate \(--fail-on P1\): FAIL/);
      assert.match(readFileSync(join(dir, 'findings.md'), 'utf8'), /\| P1 \| `web-lib@2\.0\.0` \|/);
      const none = await runAsync(['scan', dir, '--fail-on', 'none'], env);
      assert.equal(none.status, 0, none.stderr);
      assert.match(none.stdout, /Gate \(--fail-on none\): pass/);
      const json = await runAsync(['scan', dir, '--json'], env);
      assert.equal(json.status, 1);
      assert.deepEqual(JSON.parse(json.stdout).findings.map((f) => `${f.package}@${f.version} ${f.priority}`), ['web-lib@2.0.0 P1']);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The fixture's package.json and package-lock.json, with changes.
const manifest = (fields) => JSON.stringify({ ...JSON.parse(readFileSync(join(fixture, 'package.json'), 'utf8')), ...fields });
function lockfile(edit) {
  const lock = JSON.parse(readFileSync(join(fixture, 'package-lock.json'), 'utf8'));
  edit(lock.packages);
  return JSON.stringify(lock);
}
// A file of exactly `bytes` bytes that requires web-lib.
const padded = (bytes) => `require('web-lib');\n/*${'x'.repeat(bytes - 25)}*/\n`;

// A copy of the fixture with `files` written over it ({ link: target } makes a symbolic link). With
// `installed`, every lockfile copy also gets its folder under node_modules, as npm ci makes it, and
// the files in `installedFiles` are written: installing must not change any ranking.
function projectWith(t, files, installed, installedFiles = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'sca-load-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture, dir, { recursive: true });
  const write = (entries) => {
    for (const [file, text] of Object.entries(entries)) {
      const path = join(dir, ...file.split('/'));
      mkdirSync(join(dir, ...file.split('/').slice(0, -1)), { recursive: true });
      if (typeof text === 'object') symlinkSync(text.link, path);
      else writeFileSync(path, text);
    }
  };
  write(Object.fromEntries(Object.entries(files).filter(([, v]) => typeof v === 'string')));
  if (installed) {
    const lock = JSON.parse(readFileSync(join(dir, 'package-lock.json'), 'utf8'));
    for (const [path, entry] of Object.entries(lock.packages)) {
      if (!path.includes('node_modules/') || entry.link) continue;
      const name = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
      write({ [`${path}/package.json`]: JSON.stringify({ name, version: entry.version }), [`${path}/index.js`]: 'module.exports = 1;\n' });
    }
    write(installedFiles);
  }
  write(Object.fromEntries(Object.entries(files).filter(([, v]) => typeof v !== 'string')));
  return dir;
}

// Every way npm, pnpm, yarn and node start a package.json script (A-531): the started script runs
// app.test.js, which requires web-lib, in the workspace folder `sub` (package name "sub") or at the root.
// `warns`: the scan cannot prove the form, so the script counts as runtime with a warning. Each form is
// a gate case when a script that is not a test script starts it, and a look-alike under scripts.test.
const IN_SUB = { 'sub/package.json': JSON.stringify({ name: 'sub', version: '1.0.0', scripts: { 'test:unit': 'node app.test.js' } }), 'sub/app.test.js': "require('web-lib');\n" };
const AT_ROOT = { 'app.test.js': "require('web-lib');\n" };
const STARTS = {
  'npm run <s> -w <dir>': { line: 'npm run test:unit -w sub', files: IN_SUB },
  'npm run <s> --workspace <dir>': { line: 'npm run test:unit --workspace sub', files: IN_SUB },
  'npm run <s> --workspace=<dir>': { line: 'npm run test:unit --workspace=sub', files: IN_SUB },
  'npm run <s> --workspaces': { line: 'npm run test:unit --workspaces', files: IN_SUB, warns: '--workspaces' },
  'npm --prefix <dir> run <s>': { line: 'npm --prefix sub run test:unit', files: IN_SUB },
  'npm -C <dir> run <s>': { line: 'npm -C sub run test:unit', files: IN_SUB },
  'pnpm --filter <name> run <s>': { line: 'pnpm --filter sub run test:unit', files: IN_SUB },
  'pnpm -F <name> <s>': { line: 'pnpm -F sub test:unit', files: IN_SUB },
  'pnpm -C <dir> run <s>': { line: 'pnpm -C sub run test:unit', files: IN_SUB },
  'pnpm -r run <s>': { line: 'pnpm -r run test:unit', files: IN_SUB, warns: '-r' },
  'yarn workspace <name> run <s>': { line: 'yarn workspace sub run test:unit', files: IN_SUB },
  'yarn workspace <name> <s>': { line: 'yarn workspace sub test:unit', files: IN_SUB },
  'yarn --cwd <dir> <s>': { line: 'yarn --cwd sub test:unit', files: IN_SUB },
  'yarn workspaces foreach run <s>': { line: 'yarn workspaces foreach run test:unit', files: IN_SUB, warns: 'workspaces' },
  'cd <dir> && npm run <s>': { line: 'cd sub && npm run test:unit', files: IN_SUB },
  'npm run -- <s>': { line: 'npm run -- test:unit', files: AT_ROOT, root: true },
  'npm run --silent -- <s>': { line: 'npm run --silent -- test:unit', files: AT_ROOT, root: true },
  'pnpm run -- <s>': { line: 'pnpm run -- test:unit', files: AT_ROOT, root: true },
  'node --run <s>': { line: 'node --run test:unit', files: AT_ROOT, root: true },
  'node --run=<s>': { line: 'node --run=test:unit', files: AT_ROOT, root: true },
  'npm exec -- npm run <s>': { line: 'npm exec -- npm run test:unit', files: AT_ROOT, root: true },
  'npx -p <pkg> npm run <s>': { line: 'npx -p npm npm run test:unit', files: AT_ROOT, root: true },
  // An option npm does not have: the default, a warning naming the script and the word.
  'npm run <s> with an invented option': { line: 'npm run test:unit --zzz-not-an-option sub', files: IN_SUB, warns: '--zzz-not-an-option' },
};
const startFiles = (script, { line, files, root }) => ({
  'src/index.js': '', 'package.json': manifest({ workspaces: ['sub'], scripts: { [script]: line, ...(root ? { 'test:unit': 'node app.test.js' } : {}) } }), ...files,
});

// The default gate (--fail-on P1) must fail whenever Node loads the vulnerable package, however
// the load is written, and whatever the scan could not read; each control is the same load written
// the ordinary way.
test('scan fails the default gate for every way the project loads a vulnerable package', async (t) => {
  const cases = {
    'a keyword property divided by require()': { 'src/index.js': "const foo = { return: 1 };\nmodule.exports = foo.return / require('web-lib') / 1;\n" },
    'a variable named of divided by require() of a template literal': { 'src/index.js': 'const of = 2;\nmodule.exports = of / require(`web-lib`) / 1;\n' },
    'a variable named of divided by require() of an escaped string': { 'src/index.js': "const of = 2;\nmodule.exports = of / require('\\u0077eb-lib') / 1;\n" },
    'a variable named of divided by require() with a comment': { 'src/index.js': "const of = 2;\nmodule.exports = of / require(/*c*/ 'web-lib') / 1;\n" },
    'n++ divided by require() of a template literal': { 'src/index.js': 'let n = 1;\nmodule.exports = n++ / require(`web-lib`) / 1;\n' },
    'an ordinary property divided by require() (control)': { 'src/index.js': "const foo = { xx: 1 };\nmodule.exports = foo.xx / require('web-lib') / 1;\n" },
    'a variable named of divided by require() of a plain string (control)': { 'src/index.js': "const of = 2;\nmodule.exports = of / require('web-lib') / 1;\n" },
    'a string that starts inside a regex span and ends after it': { 'src/index.js': "const of = 2;\nmodule.exports = of / '/ + '; require('web-lib'); //';\n" },
    'a regex after }': { 'src/index.js': "{} /'/; require('web-lib') //'\n" },
    'an HTML-like comment between ( and the string': { 'src/index.js': "require(<!-- c\n'web-lib');\n" },
    'an escaped require': { 'src/index.js': "\\u0072equire('web-lib');\n" },
    'an extensionless file required by path': { 'src/index.js': "require('./payload');\n", 'src/payload': "require('web-lib');\n" },
    'the same file named payload.js (control)': { 'src/index.js': "require('./payload.js');\n", 'src/payload.js': "require('web-lib');\n" },
    'a file in the root dist/ folder required by path': { 'src/index.js': "require('../dist/entry.cjs');\n", 'dist/entry.cjs': "require('web-lib');\n" },
    'a .txt file required by path': { 'src/index.js': "require('../entry.txt');\n", 'entry.txt': "require('web-lib');\n" },
    'an extensionless package.json main': { 'src/index.js': '', 'package.json': manifest({ main: 'app' }), 'app': "require('web-lib');\n" },
    // A file named like a test is runtime code when Node loads it at run time.
    'a test-named file as package.json main': { 'src/index.js': '', 'package.json': manifest({ main: 'app.test.js' }), 'app.test.js': "require('web-lib');\n" },
    'a test-named file a runtime file requires': { 'src/index.js': '', 'package.json': manifest({ main: 'index.js' }), 'index.js': "require('./app.test.js');\n", 'app.test.js': "require('web-lib');\n" },
    'a test-named file a runtime file requires (control: app.js)': { 'src/index.js': '', 'package.json': manifest({ main: 'index.js' }), 'index.js': "require('./app.js');\n", 'app.js': "require('web-lib');\n" },
    // A production dependency a test file loads counts, whatever starts the file (the production rule).
    'a test-named file only a test loads': { 'src/index.js': '', 'test/a.test.js': "require('./helper.test.js');\n", 'test/helper.test.js': "require('web-lib');\n" },
    'a test-named file in a test folder, required by a runtime file': { 'src/index.js': "require('../test/helpers.test.js');\n", 'test/helpers.test.js': "require('web-lib');\n" },
    'package.json main under the root dist/ folder': { 'src/index.js': '', 'package.json': manifest({ main: 'dist/entry.js' }), 'dist/entry.js': "require('web-lib');\n" },
    // A file whose #! line starts node with a preload: the preload loads first, wherever the file runs.
    'a #! line preloading the package, in a bin file': { 'src/index.js': '', 'package.json': manifest({ bin: { app: 'tools/cli' } }), 'tools/cli': '#!/usr/bin/env -S node --require web-lib\n' },
    'a #! line preloading the package with -r=, in a file the walk reads': { 'src/index.js': '', 'server': '#!/usr/bin/env -S node -r=web-lib\n' },
    'a #! line preloading a file that loads the package': { 'src/index.js': '', 'server': '#!/usr/bin/env -S node --import ./vendor/setup.txt\n', 'vendor/setup.txt': "require('web-lib');\n" },
    // node's file after its own options, after --, with --test, and as nested "{a,b}" groups.
    ...Object.fromEntries(Object.entries({
      'after node\'s own options': 'node --max-old-space-size=64 vendor/{a,{b,app}}.txt',
      'after --': 'node --inspect -- vendor/{a,{b,app}}.txt',
      'after --test': 'node --test vendor/{a,{b,app}}.txt',
    }).map(([how, start]) => [
      `nested brace groups ${how}`, { 'src/index.js': '', 'package.json': manifest({ scripts: { start } }), 'vendor/app.txt': "require('web-lib');\n" },
    ])),
    // The scan needed to read something and did not: the finding ranks as loaded ("incomplete").
    'a 1,999,999-byte file (control)': { 'src/index.js': padded(1_999_999) },
    'a 2,000,000-byte file, too large to read': { 'src/index.js': padded(2_000_000) },
    'a 2,000,001-byte file, too large to read': { 'src/index.js': padded(2_000_001) },
    'a package.json too large to read, naming its main file': { 'src/index.js': '', 'package.json': manifest({ main: 'app.txt' }).padEnd(2_000_114), 'app.txt': "require('web-lib');\n" },
    'a package.json main with an extension the scan does not list': { 'src/index.js': '', 'package.json': manifest({ main: 'app.txt' }), 'app.txt': "require('web-lib');\n" },
    'a file under a folder named node_modules, required by path': { 'src/index.js': "require('./node_modules/hidden.js');\n", 'src/node_modules/hidden.js': "require('web-lib');\n" },
    'a file under a folder named .git, required by path': { 'src/index.js': "require('./.git/hidden.js');\n", 'src/.git/hidden.js': "require('web-lib');\n" },
    // A "#name" specifier, which package.json "imports" maps to the package or to a file that loads it.
    'a #name import mapped to the package': { 'src/index.js': "require('#w');\n", 'package.json': manifest({ imports: { '#w': 'web-lib' } }) },
    'a #name import with conditions': { 'src/index.js': "require('#w');\n", 'package.json': manifest({ imports: { '#w': { node: 'web-lib', default: './src/none.js' } } }) },
    'a #name import mapped to a file that loads it': { 'src/index.js': "require('#h');\n", 'package.json': manifest({ imports: { '#h': './lib/h.txt' } }), 'lib/h.txt': "require('web-lib');\n" },
    // What package.json names as running: scripts, exports, imports, browser and module, whatever the
    // file's extension. A path into node_modules/web-lib loads web-lib, and is never read; a path into
    // a folder the lockfile does not list (hidden) is there and not read; a script the scan can't split
    // is unread.
    ...Object.fromEntries(['start', 'test', 'prestart', 'postinstall'].map((name) => [
      `scripts.${name} running a file under node_modules`, { 'src/index.js': '', 'package.json': manifest({ scripts: { [name]: 'node node_modules/web-lib/entry.js' } }) },
    ])),
    ...Object.fromEntries(Object.entries({
      'npx and node flags before the path': 'npx --yes node --max-old-space-size=64 --inspect node_modules/web-lib/entry.js',
      'the path in a node flag value': 'node --require=./node_modules/web-lib/entry.js src/index.js',
      'the path after -r': 'node -r ./node_modules/web-lib/entry.js src/index.js',
      'NODE_OPTIONS': 'NODE_OPTIONS="--require ./node_modules/web-lib/entry.js" node src/index.js',
      'a shell chain': 'npm run build && cd . ; true || node node_modules/web-lib/entry.js | cat',
      'a quoted command': 'bash -c "node \'node_modules/web-lib/entry.js\'"',
      'a glob into node_modules, which is never expanded': 'node node_modules/web*/ent?y.js',
      'stdin from the file': 'node < node_modules/web-lib/entry.js',
      'a variable': 'node node_modules/$NAME/entry.js',
      'a folder the lockfile does not list': 'node node_modules/hidden/entry.js',
    }).map(([how, script]) => [
      `scripts.start with ${how}`, { 'src/index.js': '', 'package.json': manifest({ scripts: { start: script } }), 'node_modules/hidden/entry.js': "require('web-lib');\n" },
    ])),
    'scripts.start changing folder first': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: 'cd node_modules/web-lib && node entry.js' } }) },
    'scripts.start with inline code': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: 'node -e "require(\'web-lib\')"' } }) },
    'scripts.start with a variable after a node option value': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: 'node -r ./src/index.js $ENTRY' } }) },
    'scripts.start with NODE_OPTIONS from an env file': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: 'node --env-file=.env.local src/index.js' } }), '.env.local': 'NODE_OPTIONS=--require ./node_modules/web-lib/entry.js\n' },
    '.npmrc node-options': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: 'node src/index.js' } }), '.npmrc': 'node-options=--require ./node_modules/web-lib/entry.js\n' },
    'scripts.start running another folder\'s script': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: 'npm --prefix tools/app run go' } }), 'tools/app/package.json': JSON.stringify({ scripts: { go: 'node entry.txt' } }), 'tools/app/entry.txt': "require('web-lib');\n" },
    'scripts.start running a shell file that runs the file': {
      'src/index.js': '', 'package.json': manifest({ scripts: { start: 'sh tools/run' } }),
      'tools/run': '# start\nexec node node_modules/web-lib/entry.js\n',
    },
    'an imports pattern whose target file has a non-JavaScript extension': { 'src/index.js': "require('#lib/app.txt');\n", 'package.json': manifest({ imports: { '#lib/*': './vendor/*' } }), 'vendor/app.txt': "require('web-lib');\n" },
    'an imports pattern with nested folders': { 'src/index.js': "require('#lib/a/b/app.txt');\n", 'package.json': manifest({ imports: { '#lib/*': './vendor/*' } }), 'vendor/a/b/app.txt': "require('web-lib');\n" },
    'an imports pattern with a suffix and a dot-folder': { 'src/index.js': "require('#lib/a.dat');\n", 'package.json': manifest({ imports: { '#lib/*.dat': './.cache/*.dat' } }), '.cache/a.dat': "require('web-lib');\n" },
    'an imports pattern in a conditional object': { 'src/index.js': '', 'package.json': manifest({ imports: { '#lib/*': { node: { require: './vendor/*' }, default: null } } }), 'vendor/x/app.txt': "require('web-lib');\n" },
    'an exports pattern': { 'src/index.js': '', 'package.json': manifest({ exports: { '.': './src/index.js', './*': './vendor/*.data' } }), 'vendor/deep/x.data': "require('web-lib');\n" },
    'conditional exports': { 'src/index.js': '', 'package.json': manifest({ exports: { '.': { node: { require: './vendor/x.data' }, default: './src/index.js' } } }), 'vendor/x.data': "require('web-lib');\n" },
    'package.json module and browser fields': { 'src/index.js': '', 'package.json': manifest({ module: 'vendor/m.data', browser: { './src/index.js': './vendor/b.data' } }), 'vendor/b.data': "require('web-lib');\n" },
    'a package subpath that leaves its folder': { 'src/index.js': "require('nothing/../web-lib/entry.js');\n" },
    // A preload or loader that is a package name loads that package; the control preloads a file that loads it.
    ...Object.fromEntries(Object.entries({
      'a file (control)': { start: 'node -r ./setup.txt src/index.js' },
      'the package after --require': { start: 'node --require web-lib src/index.js' },
      'the package after -r': { start: 'node -r web-lib src/index.js' },
      'the package in --require=': { start: 'node --require=web-lib src/index.js' },
      'a package subpath after --import': { start: 'node --import web-lib/register src/index.js' },
      'the package after --loader': { start: 'node --loader web-lib src/index.js' },
      'the package in --loader=': { start: 'node --loader=web-lib src/index.js' },
      'the package in --import=': { start: 'node --import=web-lib src/index.js' },
      'the package after --import': { start: 'node --import web-lib src/index.js' },
      'the package in NODE_OPTIONS with =': { start: 'NODE_OPTIONS=--import=web-lib node src/index.js' },
      'the package in NODE_OPTIONS': { start: 'NODE_OPTIONS="-r web-lib" node src/index.js' },
      'the package in .npmrc node-options': { start: 'node src/index.js', '.npmrc': 'node-options=--import=web-lib\n' },
    }).map(([how, { start, ...files }]) => [
      `scripts.start preloading ${how}`, { 'src/index.js': '', 'setup.txt': "require('web-lib');\n", 'package.json': manifest({ scripts: { start } }), ...files },
    ])),
    // An import specifier is a URL: Node drops a query and a fragment and decodes escapes. The control is the plain path.
    ...Object.fromEntries(['', '?build=1', '#fragment', '?a#b'].map((suffix) => [
      `import() of a relative path${suffix ? ` with ${suffix}` : ' (control)'}`, { 'src/index.mjs': `import('../vendor/entry.cjs${suffix}');\n`, 'src/index.js': '', 'vendor/entry.cjs': "require('web-lib');\n" },
    ])),
    'a static import with a query': { 'src/index.mjs': "import '../vendor/entry.cjs?v=2';\n", 'src/index.js': '', 'vendor/entry.cjs': "require('web-lib');\n" },
    'an import with a percent-escape': { 'src/index.mjs': "import('../vendor/entr%79.cjs');\n", 'src/index.js': '', 'vendor/entry.cjs': "require('web-lib');\n" },
    'a relative file: URL': { 'src/index.mjs': "import('file:../vendor/entry.cjs');\n", 'src/index.js': '', 'vendor/entry.cjs': "require('web-lib');\n" },
    'a relative path into node_modules/web-lib': { 'src/index.js': "require('../node_modules/web-lib/lib/x.js');\n" },
    'a path through node_modules/.bin': {
      'src/index.js': '', 'package.json': manifest({ scripts: { start: 'node node_modules/.bin/web' } }),
      'package-lock.json': lockfile((p) => { p['node_modules/web-lib'].bin = { web: 'cli.js' }; }),
    },
    'a createRequire alias from require(\'module\')': { 'src/index.js': "const load = require('module').createRequire(__filename);\nload('web-lib');\n" },
    'a createRequire alias': { 'src/index.mjs': "import { createRequire } from 'node:module';\nconst load = createRequire(import.meta.url);\nload('web-lib');\n", 'src/index.js': '' },
    'a .js file loaded by path naming the package in a string (control for a JSON file)': { 'src/index.js': "require('./engine.js');\n", 'src/engine.js': "module.exports = { engine: 'web-lib' };\n" },
    // NODE_OPTIONS set on the command line without quotes, through env or cross-env, with "=".
    ...Object.fromEntries(Object.entries({
        'set before the command': 'NODE_OPTIONS=--require=./node_modules/web-lib/entry.js node src/index.js',
      'set through env': 'env NODE_OPTIONS=--require=./node_modules/web-lib/entry.js node src/index.js',
      'set through env, with --import': 'env NODE_OPTIONS=--import=./node_modules/web-lib/entry.js node src/index.js',
      'set through cross-env': 'cross-env NODE_OPTIONS=--require=./node_modules/web-lib/entry.js node src/index.js',
      'exported first': 'export NODE_OPTIONS=-r=./node_modules/web-lib/entry.js && node src/index.js',
    }).map(([how, start]) => [
      `NODE_OPTIONS ${how}`, { 'src/index.js': '', 'package.json': manifest({ scripts: { start } }) },
    ])),
    // A file a script or bin runs directly: sh reads one without a #! line as shell commands.
    'scripts.start running a file without a #! line': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: './tools/run' } }), 'tools/run': 'node node_modules/web-lib/entry.js\n' },
    'a bin entry that is a shell script': { 'src/index.js': '', 'package.json': manifest({ bin: { app: './tools/run' } }), 'tools/run': '#!/bin/sh\nnode vendor/app.txt\n', 'vendor/app.txt': "require('web-lib');\n" },
    // A package named anywhere in package.json other than its dependency lists.
    'the package named in another package.json field': { 'src/index.js': '', 'package.json': manifest({ config: { engine: 'web-lib' } }) },
    // A development-only package that node itself preloads is loaded (the look-alike table has the same
    // package named in a script, and its own file run by node).
    'a development-only package node preloads': {
      'src/index.js': '', 'package.json': manifest({ dependencies: { 'unused-lib': '1.0.0' }, devDependencies: { 'test-lib': '3.0.0', 'web-lib': '2.0.0' }, scripts: { start: 'node --require web-lib src/index.js' } }),
      'package-lock.json': lockfile((p) => {
        p[''].dependencies = { 'unused-lib': '1.0.0' };
        p[''].devDependencies['web-lib'] = '2.0.0';
        p['node_modules/web-lib'].dev = true;
        p['node_modules/parser'].dev = true;
      }),
    },
    // A config file loading a package the lockfile marks dev, though package.json lists it in dependencies.
    'a config file loading a dependency the lockfile marks dev': {
      'src/index.js': "require('./app.config.js');\n", 'src/app.config.js': "module.exports = require('web-lib');\n",
      'package-lock.json': lockfile((p) => { p['node_modules/web-lib'].dev = true; }),
    },
    // A file a script runs or preloads is runtime code whatever its name or folder, except under the
    // test scripts (test, pretest, posttest, test:*); a script that is not a test script carries that
    // context into the scripts it starts with npm, yarn or pnpm.
    ...Object.fromEntries(Object.entries({
      'running a test-named file': { start: 'node app.test.js' },
      'running a test-named file with --test': { start: 'node --test app.test.js' },
      'running a file in the test folder': { start: 'node test/app.js' },
      'running a file in the spec folder': { start: 'node spec/app.js' },
      'preloading a test-named file with --require': { start: 'node --require ./hook.test.js server.js' },
      'preloading a test-named file with -r=': { start: 'node -r=./hook.test.js server.js' },
      'preloading a test-named file with --import': { start: 'node --import ./hook.test.js server.js' },
      'preloading a test-named file in NODE_OPTIONS': { start: 'NODE_OPTIONS="--require ./hook.test.js" node server.js' },
      'starting npm test': { start: 'npm test', test: 'node --test app.test.js' },
      'starting npm test, whose pretest runs the file': { start: 'npm test', pretest: 'node app.test.js', test: 'true' },
      'starting npm run test:unit': { start: 'npm run test:unit', 'test:unit': 'node --test app.test.js' },
      'starting npm run-script test:unit with options': { start: 'npm --silent run-script test:unit -- --watch', 'test:unit': 'node --test app.test.js' },
      'starting yarn test:unit': { start: 'yarn test:unit', 'test:unit': 'node --test app.test.js' },
      'starting pnpm test:unit': { start: 'pnpm test:unit', 'test:unit': 'node --test app.test.js' },
      'starting pnpm run test:unit': { start: 'pnpm run test:unit', 'test:unit': 'node --test app.test.js' },
      'starting a test script through a chain of test scripts': { dev: 'npm run test:a', 'test:a': 'npm run test:b', 'test:b': 'node --test app.test.js' },
      'starting npm start, which starts npm test': { serve: 'npm start', start: 'npm test', test: 'node --test app.test.js' },
      'starting a script whose name is known only at run time': { start: 'npm run $TASK', 'test:unit': 'node --test app.test.js' },
      // Past 8 scripts deep, every script in that package.json counts as runtime, with a warning.
      'starting a chain of test scripts deeper than the scan follows': {
        start: 'npm run test:1', ...Object.fromEntries([1, 2, 3, 4, 5, 6, 7, 8, 9].map((n) => [`test:${n}`, `npm run test:${n + 1}`])), 'test:10': 'node --test app.test.js',
      },
      // A cycle npm would never finish, reached from a script that is not a test script: runtime, with a warning.
      'starting a two-script cycle of test scripts': { start: 'npm test', test: 'npm run test:loop && node --test app.test.js', 'test:loop': 'npm test' },
      // node options the scan does not know: a warning, and the value they may take counts as loaded.
      'giving node an option the scan does not know, before a file': { start: 'node --zzz-not-an-option ./hook.test.js server.js' },
      'giving node an option the scan does not know, with =': { start: 'node --zzz-not-an-option=./hook.test.js server.js' },
      // node options that load code, from node --help.
      'loading a test reporter module': { start: 'node --test --test-reporter=./hook.test.js server.js' },
      'loading a test global setup module': { start: 'node --test --test-global-setup ./hook.test.js server.js' },
      'giving node a config file that preloads': { start: 'node --experimental-config-file=node.config.json server.js' },
      'preloading through npm --node-options': { start: 'npm run serve --node-options="--require ./hook.test.js"', serve: 'node server.js' },
      'preloading through npm_config_node_options': { start: 'npm_config_node_options="-r ./hook.test.js" npm run serve', serve: 'node server.js' },
    }).map(([how, scripts]) => [`a script ${how}`, {
      files: {
        'src/index.js': '', 'package.json': manifest({ scripts }), 'app.test.js': "require('web-lib');\n", 'test/app.js': "require('web-lib');\n", 'spec/app.js': "require('web-lib');\n", 'hook.test.js': "require('web-lib');\n", 'server.js': '',
        'node.config.json': JSON.stringify({ nodeOptions: { require: ['./hook.test.js'] } }),
      },
      ...(how.includes('known only') ? { warning: /^package\.json scripts\.start runs a script whose name is known only when it runs/ } : {}),
      ...(how.includes('deeper') ? { warning: /^package\.json scripts\.test:8 starts scripts more than 8 deep/ } : {}),
      ...(how.includes('cycle') ? { warning: /^package\.json scripts\.(test|test:loop) starts scripts\.(test|test:loop) again/ } : {}),
      ...(how.includes('does not know') ? { warning: /^package\.json scripts\.start gives node --zzz-not-an-option, an option the scan does not know/ } : {}),
    }])),
    // A script that is not a test script starting a test script, every way the tools have (STARTS).
    ...Object.fromEntries(Object.entries(STARTS).map(([how, start]) => [`scripts.start: ${how}`, {
      files: startFiles('start', start),
      ...(start.warns ? { warning: new RegExp(`^package\\.json scripts\\.start starts scripts\\.test:unit with ${start.warns}, which the scan cannot prove`) } : {}),
    }])),
    // First lines (#!) as Linux and GNU env read them: env -S in every spelling, env's own options and
    // assignments, a direct interpreter's one word, and a byte order mark (no #! line: read as JavaScript).
    ...Object.fromEntries(Object.entries({
      'env -S node -r (control)': '#!/usr/bin/env -S node -r ./hook.test.js',
      'env -Snode --require=': '#!/usr/bin/env -Snode --require=./hook.test.js',
      'env -Snode -r': '#!/usr/bin/env -Snode -r ./hook.test.js',
      'env --split-string=': '#!/usr/bin/env --split-string=node -r ./hook.test.js',
      'env -vS': '#!/usr/bin/env -vS node -r ./hook.test.js',
      'env -S with -i, -u and an assignment': '#!/usr/bin/env -S -i -u HOME A=1 node -r ./hook.test.js',
      'env -S with an option the scan does not know': '#!/usr/bin/env -S -Z node -r ./hook.test.js',
      'env -S node --run': '#!/usr/bin/env -S node --run test:unit',
      'a direct node path with --require=': '#!/usr/local/bin/node --require=./hook.test.js',
    }).map(([how, line]) => [`a bin whose #! line is ${how}`, {
      files: { 'src/index.js': '', 'package.json': manifest({ bin: { app: './cli' }, scripts: { 'test:unit': 'node app.test.js' } }), cli: `${line}\n`, 'hook.test.js': "require('web-lib');\n", 'app.test.js': "require('web-lib');\n" },
      ...(how.includes('does not know') ? { warning: /^cli #! line: env -Z, which the scan cannot prove/ } : {}),
    }])),
    'a byte order mark before #! in a file the walk reads': { 'src/index.js': '\ufeff#!/usr/bin/env node\nrequire(\'web-lib\');\n' },
    'a byte order mark before #! in an extensionless file': { 'src/index.js': '', server: '\ufeff#!/usr/bin/env node\nrequire(\'web-lib\');\n' },
    // A bare name whose subpath leaves node_modules: Node resolves it against each node_modules folder
    // it would search, to a file inside the project, whether or not the package exists.
    'a bare name with .. that Node resolves to a project file': { 'src/index.js': "require('x/../../dist/payload.txt');\n", 'dist/payload.txt': "require('web-lib');\n" },
    'the same, preloaded by a script': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: 'node -r x/../../dist/payload.txt src/index.js' } }), 'dist/payload.txt': "require('web-lib');\n" },
    'a preload of a package subpath that leaves its folder': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: 'node -r nothing/../web-lib src/index.js' } }) },
    // A JavaScript file a bin entry or a script runs, with no #! line.
    'a bin entry with no #! line': { 'src/index.js': '', 'package.json': manifest({ bin: { app: './cli.js' } }), 'cli.js': "require('web-lib');\n" },
    'a script running a JavaScript file with no #! line': { 'src/index.js': '', 'package.json': manifest({ scripts: { start: './tools/cli.js' } }), 'tools/cli.js': "require('web-lib');\n" },
    // A production dependency in a config file: a require, and (as on main) a string that is its name.
    'a config file requiring a production dependency': { 'src/index.js': '', 'vite.config.js': "module.exports = { plugins: [require('web-lib')] };\n" },
    'a config file naming a production dependency in a string': { 'src/index.js': '', 'vite.config.js': "export default { plugins: ['web-lib'] };\n" },
    // A "file:" dependency: npm links the folder, and Node loads the code in it.
    'a file: dependency on a folder with a name and version': {
      'package.json': manifest({ dependencies: { 'web-lib': 'file:./vendor/web-lib', 'unused-lib': '1.0.0' } }),
      'vendor/web-lib/package.json': '{"name":"web-lib","version":"2.0.0"}', 'vendor/web-lib/index.js': '',
      'package-lock.json': lockfile((p) => {
        p[''].dependencies['web-lib'] = 'file:./vendor/web-lib';
        p['node_modules/web-lib'] = { resolved: 'vendor/web-lib', link: true };
        p['vendor/web-lib'] = { name: 'web-lib', version: '2.0.0', dependencies: { parser: '^1.0.0' } };
      }),
    },
  };
  // With web-lib development-only the production rule does not apply: the script and #! readers decide.
  for (const [label, value] of Object.entries(cases)) {
    if (/^(?:a script |scripts\.start: |a bin whose #! line )/.test(label)) cases[`${label}, development-only`] = value.files ? { ...value, files: devOnly(value.files) } : devOnly(value);
  }
  await withRegistry(async (url) => {
    for (const [label, value] of Object.entries(cases)) {
      const { files, warning } = value.files ? value : { files: value };
      for (const installed of [false, true]) {
        const dir = projectWith(t, files, installed);
        for (const [file, text] of Object.entries(files)) assert.equal(readFileSync(join(dir, ...file.split('/'))).length, Buffer.byteLength(text), file);
        const r = await runAsync(['scan', dir], { SCA_TRIAGE_REGISTRY: url });
        const name = `${label}${installed ? ', installed' : ''}`;
        assert.equal(r.status, 1, `${name}: ${r.stdout}${r.stderr}`);
        assert.match(r.stdout, /\[P1\] web-lib@2\.0\.0/, name);
        assert.match(r.stdout, /Gate \(--fail-on P1\): FAIL/, name);
        if (warning) assert.ok(r.stdout.split('\n').some((l) => warning.test(l.replace(/^warning: /, ''))), `${name}: ${r.stdout}`);
      }
    }
  });
});

// Each look-alike of a load is not one: the scan ranks web-lib as it ranks the fixture with an empty
// src/index.js (P2, not imported, exit 0, or `expect`), with dependencies installed and not, and prints
// `warning` where there is one. `installed` lists files only an install puts there.
test('a look-alike of a load changes no ranking, installed or not', async (t) => {
  const tool = lockfile((p) => {
    p[''].dependencies.tool = '1.0.0';
    p['node_modules/tool'] = { version: '1.0.0', dependencies: { 'web-lib': '2.0.0' } };
  });
  const cases = {
    'nothing (control)': { files: {} },
    // An alias inside the project to an installed package or to Git's folder is not application code.
    'an unreferenced alias into node_modules/tool': {
      files: { 'package.json': manifest({ dependencies: { 'web-lib': '2.0.0', 'unused-lib': '1.0.0', tool: '1.0.0' } }), 'package-lock.json': tool, vendor: { link: 'node_modules/tool' } },
      installed: { 'node_modules/tool/index.js': "require('web-lib');\n" },
    },
    'an unreferenced alias into .git': { files: { '.git/payload.js': "require('web-lib');\n", vendor: { link: '.git' } } },
    // Files nothing loads: an extensionless file without a node #! line, build output at the root.
    'an extensionless file without a #! line that nothing loads': { files: { server: "require('web-lib');\n" } },
    ...Object.fromEntries(['dist', 'build', 'coverage', 'evidence', '.next'].map((folder) => [
      `the root ${folder}/ folder, which nothing loads`, { files: { [`${folder}/stale.js`]: "require('web-lib');\n" } },
    ])),
    // Named and not in the tree: a warning, no ranking (build output, a generated file, a stale name).
    'a relative require of a file that is not there': { files: { 'src/index.js': "require('./generated/web');\n" }, warning: /^src\/index\.js loads \.\/generated\/web, which resolves to no file/ },
    'scripts.start running a file that is not there': { files: { 'package.json': manifest({ scripts: { start: 'node dist/server.js' } }) }, warning: /^package\.json scripts\.start runs dist\/server\.js, which resolves to no file/ },
    'a package.json main that is not there': { files: { 'package.json': manifest({ main: 'dist/index.js' }) }, warning: /^package\.json main dist\/index\.js, which resolves to no file/ },
    // A package folder package-lock.json does not list is never read: what it loads is not followed.
    'a package the lockfile does not list, in a node_modules folder': {
      files: { 'src/index.js': "require('hidden');\n", 'src/node_modules/hidden/index.js': "require('web-lib');\n" },
      warning: /^src\/index\.js:1 loads hidden from src\/node_modules\/hidden, which package-lock\.json does not list/,
    },
    'the same, loaded by a subpath': { files: { 'src/index.js': "require('hidden/entry.txt');\n", 'node_modules/hidden/entry.txt': "require('web-lib');\n" } },
    // A test-named file that only test code loads stays test code for a development-only package (for a
    // production dependency it counts: see the gate cases); a #name nothing maps loads nothing.
    'a test-named file only a test loads': { files: devOnly({ 'test/a.test.js': "require('./helper.test.js');\n", 'test/helper.test.js': "require('web-lib');\n" }), expect: ['test-only', 'P2'] },
    'a #name import package.json does not map': { files: { 'src/index.js': "require('#web');\n" }, warning: /^src\/index\.js loads #web, which resolves to no file/ },
    // Text that looks like a load and is not one.
    'a JSON file loaded by path whose key is the package\'s name': { files: { 'src/index.js': "require('./engine.json');\n", 'src/engine.json': '{ "web-lib": true }\n' } },
    'a package.json key that is the package\'s name': { files: { 'package.json': manifest({ repository: { 'web-lib': 'https://example.com' } }) } },
    'a string naming a path into node_modules/web-lib': { files: { 'src/index.js': "const path = './node_modules/web-lib/x.js';\n" } },
    'a #! line of another program with a preload option': { files: { 'src/tool.js': '#!/usr/bin/env -S python3 -r web-lib\n' } },
    'nested brace groups another program takes': { files: { 'package.json': manifest({ scripts: { start: 'echo vendor/{a,{b,app}}.txt' } }), 'vendor/app.txt': "require('web-lib');\n" } },
    'a glob a test runner takes': { files: { 'package.json': manifest({ scripts: { test: "mocha 'vendor/**/app.txt'" } }), 'vendor/app.txt': "require('web-lib');\n" }, warning: /^package\.json scripts\.test runs mocha, whose loads the scan does not follow/ },
    'a createRequire alias called with a name built at run time': { files: { 'src/index.js': "const load = require('module').createRequire(__filename);\nload(process.env.LIB);\n" }, warning: /^src\/index\.js:2 loads a name built at run time/ },
    // Under the test scripts a script's files stay test code, also through npm run and a name known
    // only at run time.
    ...Object.fromEntries(Object.entries({
      'test running a test-named file with --test': { test: 'node --test app.test.js' },
      'test running a test-named file': { test: 'node app.test.js' },
      'posttest preloading a test-named file': { posttest: 'node -r ./hook.test.js server.js' },
      'test starting npm run test:unit': { test: 'npm run test:unit', 'test:unit': 'node --test app.test.js' },
      'test starting a script whose name is known only at run time': { test: 'npm run $TASK', 'test:unit': 'node --test app.test.js' },
      // A loop or chain reached only from test scripts stays test code (the loop warning may print).
      'test in a two-script cycle of test scripts': { test: 'npm run test:loop && node --test app.test.js', 'test:loop': 'npm test' },
      'test giving node an option the scan does not know': { test: 'node --zzz-not-an-option ./hook.test.js server.js' },
    }).map(([how, scripts]) => [`scripts.${how}`, {
      files: devOnly({ 'package.json': manifest({ scripts }), 'app.test.js': "require('web-lib');\n", 'hook.test.js': "require('web-lib');\n", 'server.js': '' }),
      expect: ['test-only', 'P2'],
      quiet: /cannot prove|known only when it runs|does not know/,
      ...(how.includes('cycle') ? { warning: /^package\.json scripts\.(test|test:loop) starts scripts\.(test|test:loop) again/ } : {}),
    }])),
    // The same script-start lines under scripts.test: test code, and nothing printed (STARTS).
    ...Object.fromEntries(Object.entries(STARTS).map(([how, start]) => [`scripts.test: ${how}`, {
      files: devOnly(startFiles('test', start)), expect: ['test-only', 'P2'], quiet: /cannot prove/,
    }])),
    // node options that load no code: no warning, no ranking.
    'scripts.start giving node options that load nothing': { files: { 'package.json': manifest({ scripts: { start: 'node --max-old-space-size=64 --no-warnings --inspect=9229 --trace_warnings --stack-size 2000 src/index.js' } }) }, quiet: /does not know/ },
    // First lines that start no node with a preload: a direct node path gets ONE word ("-r ./hook.test.js",
    // which node refuses), env without -S gets one program name, and after a byte order mark there is
    // no #! line at all (Node reads the line as a comment).
    ...Object.fromEntries(Object.entries({
      'a direct node path with -r and a space': '#!/usr/local/bin/node -r ./hook.test.js',
      'env node -r without -S': '#!/usr/bin/env node -r ./hook.test.js',
      'env node --run without -S': '#!/usr/bin/env node --run test:unit',
      'a byte order mark before env -S node -r': '\ufeff#!/usr/bin/env -S node -r ./hook.test.js',
    }).map(([how, line]) => [`a bin whose #! line is ${how}`, {
      files: devOnly({ 'package.json': manifest({ bin: { app: './cli.js' }, scripts: { 'test:unit': 'node app.test.js' } }), 'cli.js': `${line}\n`, 'hook.test.js': "require('web-lib');\n", 'app.test.js': "require('web-lib');\n" }),
      expect: ['test-only', 'P2'],
    }])),
    // A #! line with env and no -S: env takes "node -r web-lib" as one program name, so no preload.
    'a #! line with env, node and a preload, without -S': { files: { 'src/tool.js': '#!/usr/bin/env node -r web-lib\n' } },
    'a #! line with env, node and --require=, without -S': { files: { server: '#!/usr/bin/env node --require=web-lib\n' } },
    // A bare name with .. naming a file that is not there: a warning, and no load of the package it names.
    'a bare name with .. that resolves to no file': { files: { 'src/index.js': "require('web-lib/../../dist/none.txt');\n" }, warning: /^src\/index\.js loads web-lib\/\.\.\/\.\.\/dist\/none\.txt, which resolves to no file/ },
    // (A production dependency named in a script counts as named, so this one is development-only.)
    'a preload of a bare name with .. that resolves to no file': {
      files: {
        'package.json': manifest({ dependencies: { 'unused-lib': '1.0.0' }, devDependencies: { 'test-lib': '3.0.0', 'web-lib': '2.0.0' }, scripts: { start: 'node -r web-lib/../../dist/none.txt src/index.js' } }),
        'package-lock.json': lockfile((p) => {
          p[''].dependencies = { 'unused-lib': '1.0.0' };
          p[''].devDependencies['web-lib'] = '2.0.0';
          p['node_modules/web-lib'].dev = true;
          p['node_modules/parser'].dev = true;
        }),
      },
      warning: /^package\.json scripts\.start preloads web-lib\/\.\.\/\.\.\/dist\/none\.txt, which resolves to no file/,
    },
    // A development-only package keeps its development ranking when a script names it or node runs its
    // own file; only a preload or code that loads it counts.
    ...Object.fromEntries(Object.entries({
      'named in a script': 'web-lib --fix',
      'whose own file node runs': 'node node_modules/web-lib/cli.js',
      'in a preload option another program takes': 'echo --require web-lib',
    }).map(([how, lint]) => [`a development-only package ${how}`, {
      files: {
        'package.json': manifest({ dependencies: { 'unused-lib': '1.0.0' }, devDependencies: { 'test-lib': '3.0.0', 'web-lib': '2.0.0' }, scripts: { lint } }),
        'package-lock.json': lockfile((p) => {
          p[''].dependencies = { 'unused-lib': '1.0.0' };
          p[''].devDependencies['web-lib'] = '2.0.0';
          p['node_modules/web-lib'].dev = true;
          p['node_modules/parser'].dev = true;
        }),
      },
      ...(lint.startsWith('node') ? { warning: /^package\.json scripts\.lint runs node_modules\/web-lib\/cli\.js, a file of the development tool web-lib, whose loads the scan does not follow/ } : {}),
    }])),
  };
  await withRegistry(async (url) => {
    for (const [label, { files, installed: extra = {}, warning, quiet, expect = ['not-imported', 'P2'] }] of Object.entries(cases)) {
      for (const installed of [false, true]) {
        if (process.platform === 'win32' && Object.values(files).some((v) => typeof v === 'object')) continue;
        const dir = projectWith(t, { 'src/index.js': '', ...files }, installed, extra);
        const r = await runAsync(['scan', dir, '--json'], { SCA_TRIAGE_REGISTRY: url });
        const name = `${label}${installed ? ', installed' : ''}`;
        assert.equal(r.status, 0, `${name}: ${r.stdout}${r.stderr}`);
        const result = JSON.parse(r.stdout);
        assert.deepEqual(result.findings.map((f) => [f.path, f.reachability, f.priority]), [['node_modules/web-lib', ...expect]], name);
        if (warning) assert.ok(result.warnings.some((w) => warning.test(w)), `${name}: ${result.warnings.join('\n')}`);
        if (quiet) assert.ok(!result.warnings.some((w) => quiet.test(w)), `${name}: ${result.warnings.join('\n')}`);
      }
    }
  });
});

// The same project with web-lib a development-only package: listed only under devDependencies (in the
// root package.json, and in sub/package.json when the project has one), and marked dev in the lockfile.
function devOnly(files) {
  const pkg = JSON.parse(files['package.json'] ?? manifest({}));
  const { 'web-lib': _, ...dependencies } = pkg.dependencies ?? {};
  const out = {
    ...files,
    'package.json': JSON.stringify({ ...pkg, dependencies, devDependencies: { ...pkg.devDependencies, 'web-lib': '2.0.0' } }),
    'package-lock.json': lockfile((p) => {
      delete p[''].dependencies['web-lib'];
      p[''].devDependencies['web-lib'] = '2.0.0';
      p['node_modules/web-lib'].dev = true;
      p['node_modules/parser'].dev = true;
    }),
  };
  if (files['sub/package.json']) {
    const sub = JSON.parse(files['sub/package.json']);
    out['sub/package.json'] = JSON.stringify({ ...sub, devDependencies: { ...sub.devDependencies, 'web-lib': '2.0.0' } });
  }
  return out;
}

// Scan `files` (over the fixture), not installed and installed: [exit status, reachability, priority] of
// `path`, the same in both states, and the warnings.
async function rank(t, url, files, path = 'node_modules/web-lib') {
  const seen = [];
  for (const installed of [false, true]) {
    const r = await runAsync(['scan', projectWith(t, { 'src/index.js': '', ...files }, installed), '--json'], { SCA_TRIAGE_REGISTRY: url });
    assert.ok(r.status === 0 || r.status === 1, r.stderr);
    const result = JSON.parse(r.stdout);
    const finding = result.findings.find((f) => f.path === path);
    seen.push({ got: [r.status, finding?.reachability, finding?.priority], warnings: result.warnings });
  }
  assert.deepEqual(seen[1].got, seen[0].got, 'installed and not installed rank the same');
  return seen[0];
}

// A production dependency that code loads by name, import or require fails the gate whatever else the
// file holds: a load of a path that leaves the package (web-lib/../parser is parser to Node) in code, a
// comment or a string does not stand in for it, also when text before the load is misread (JSX text
// with "/*" or a backtick, a regular expression after ")"); and a name in a template literal counts.
test('a load of a production dependency fails the gate beside a path that leaves the package, or spelled with character references', async (t) => {
  const JSX = 'export const H = () => <p>Put files in <code>src/*.js</code></p>;';
  const NAMED = "app.set('view engine', 'web-lib');";
  const after = (first, load = NAMED, jsx = JSX) => ({ 'src/App.jsx': `${first}\n${jsx}\n${load}\n/** helpers */\nconst t = \`later\`;\n` });
  const cases = {
    'a leaving path in a comment': [after("// see require('web-lib/../parser')"), 'named'],
    'a require of a leaving path': [after("const R = require('web-lib/../parser');"), 'named'],
    'an import of a leaving path': [after("import 'web-lib/../other/x.js';"), 'named'],
    'require.resolve of a leaving path': [after("const p = require.resolve('web-lib/../parser');"), 'named'],
    'a require of a leaving path built at run time': [after("require('web-lib/..' + sub);"), 'named'],
    'a require of a leaving path, then a require the JSX hides': [after("const R = require('web-lib/../parser');", "const v = require('web-lib');"), 'imported'],
    'a leaving path, then a backtick in JSX text': [after("// see require('web-lib/../parser')", NAMED, 'export const H = () => <p>Press the ` key</p>;'), 'named'],
    'a leaving path, then a regular expression with a quote': [{ 'src/app.js': "// see require('web-lib/../parser')\nconst s = 'x', ok = true;\nif (ok) /'/.test(s) && app.set('view engine', 'web-lib');\n" }, 'named'],
    'a name in a template literal': [{ 'src/app.js': "app.set('view engine', `web-lib`);\n" }, 'named'],
    // The 2026-12-10 round-3 reviews: JSX decodes character references in an attribute string.
    'a JSX attribute with a decimal character reference': [{ 'src/App.jsx': 'export const V = () => <Engine name="web&#45;lib" />;\n' }, 'named'],
    'a JSX attribute with a hexadecimal character reference': [{ 'src/App.jsx': "export const V = () => <Engine name='web&#x2d;lib' />;\n" }, 'named'],
    'a .tsx attribute with a character reference': [{ 'src/App.tsx': 'export const V = () => <Engine name="&#119;eb-lib" />;\n' }, 'named'],
    'a character reference in a JSX attribute after JSX': [after('', 'export const V = () => <Engine name="web&#45;lib" />;'), 'named'],
    // The 2026-12-14 round-4 reviews: every string in a decoded attribute value, one that spans lines,
    // and the "fj" named reference.
    'a second string in a .vue expression with its quotes as character references': [{ 'src/App.vue': '<template><Engine :engines="[&quot;unused-lib&quot;, &quot;web-lib&quot;]" /></template>\n' }, 'named'],
    'a .vue expression with character references across lines': [{ 'src/App.vue': '<template>\n  <Engine\n    :name="\n      &quot;web-lib&quot;\n    "\n  />\n</template>\n' }, 'named'],
    'a second string in a .vue ternary, "&apos;"': [{ 'src/App.vue': "<template><Engine :name='ok ? &apos;unused-lib&apos; : &apos;web-lib&apos;' /></template>\n" }, 'named'],
    'a second string in a .vue v-bind object': [{ 'src/App.vue': '<template><Engine v-bind="{ a: &quot;unused-lib&quot;, name: &quot;web-lib&quot; }" /></template>\n' }, 'named'],
    // The 2026-12-14 round-5 reviews: HTML's legacy "&quot" and "&QUOT" without ";".
    'a .vue expression closing its string with "&quot" without ";"': [{ 'src/App.vue': '<template><Engine :name="&#34;web-lib&quot" /></template>\n' }, 'named'],
    'a second string in a .vue array with "&quot" without ";"': [{ 'src/App.vue': '<template><Engine :e="[&quot;unused-lib&quot;, &quot;web-lib&quot]" /></template>\n' }, 'named'],
    'a second string in a .vue ternary with "&quot" without ";"': [{ 'src/App.vue': '<template><Engine :name="ok ? &quot;unused-lib&quot : &quot;web-lib&quot " /></template>\n' }, 'named'],
    'a .vue expression with "&QUOT" without ";" across lines': [{ 'src/App.vue': '<template>\n  <Engine\n    :name="\n      &QUOT;web-lib&QUOT\n    "\n  />\n</template>\n' }, 'named'],
  };
  await withRegistry(async (url) => {
    for (const [label, [files, level]] of Object.entries(cases)) assert.deepEqual((await rank(t, url, files)).got, [1, level, 'P1'], label);
  });
});

// The production rule (A-537, A-538): an import or a recognised package name in a test file (a
// test-named file, or a file in a test folder) counts as a runtime load unless the package is
// development-only for the project: the nearest package.json to that file lists it only under
// devDependencies, no package.json from there up to the project root lists it under dependencies,
// optionalDependencies or peerDependencies, every one of them could be read, and the lockfile copy it
// resolves to is development-only. A package that package.json does not declare at all (a transitive or
// hoisted package, or one only the root or a sibling declares) counts.
test('a test file\'s load counts unless the package is development-only for the project', async (t) => {
  const TEST_FILE = { 'test/app.test.js': "require('web-lib');\n" };
  const both = {
    ...TEST_FILE, 'package.json': manifest({ devDependencies: { 'test-lib': '3.0.0', 'web-lib': '2.0.0' } }),
    'package-lock.json': lockfile((p) => { p[''].devDependencies['web-lib'] = '2.0.0'; }),
  };
  // A workspace member (in the lockfile, as npm writes it) whose test file loads web-lib; the root lists it
  // only under devDependencies.
  const workspace = (sub) => {
    const files = { ...devOnly({}), 'sub/package.json': JSON.stringify({ name: 'sub', version: '1.0.0', ...sub }), 'sub/app.test.js': "require('web-lib');\n" };
    files['package.json'] = JSON.stringify({ ...JSON.parse(files['package.json']), workspaces: ['sub'] });
    const lock = JSON.parse(files['package-lock.json']);
    lock.packages[''].workspaces = ['sub'];
    lock.packages.sub = { name: 'sub', version: '1.0.0', ...sub };
    lock.packages['node_modules/sub'] = { resolved: 'sub', link: true };
    files['package-lock.json'] = JSON.stringify(lock);
    return files;
  };
  // A project whose package.json files declare web-lib as `root`, `sub` and (when given) `other` say (each
  // a package.json fragment), with sub and other as lockfile workspaces; `dev` is the lockfile flag on
  // node_modules/web-lib and parser; `nested` adds sub's own copy, sub/node_modules/web-lib@1.0.0, dev.
  const members = ({ root = {}, sub = {}, other, dev, nested }) => {
    const pkg = JSON.parse(manifest({}));
    const top = { ...pkg, dependencies: { 'unused-lib': '1.0.0', ...root.dependencies }, devDependencies: { 'test-lib': '3.0.0', ...root.devDependencies }, workspaces: other ? ['sub', 'other'] : ['sub'] };
    return {
      'package.json': JSON.stringify(top),
      'sub/package.json': JSON.stringify({ name: 'sub', version: '1.0.0', ...sub }), 'sub/app.test.js': "require('web-lib');\n",
      ...(other ? { 'other/package.json': JSON.stringify({ name: 'other', version: '1.0.0', ...other }) } : {}),
      'package-lock.json': lockfile((p) => {
        Object.assign(p[''], { dependencies: top.dependencies, devDependencies: top.devDependencies, workspaces: top.workspaces });
        for (const [name, declared] of [['sub', sub], ...(other ? [['other', other]] : [])]) {
          p[name] = { name, version: '1.0.0', ...declared };
          p[`node_modules/${name}`] = { resolved: name, link: true };
        }
        if (dev) p['node_modules/web-lib'].dev = p['node_modules/parser'].dev = true;
        if (nested) p['sub/node_modules/web-lib'] = { version: '1.0.0', dev: true };
      }),
    };
  };
  const DEV = { devDependencies: { 'web-lib': '2.0.0' } };
  const PROD = { dependencies: { 'web-lib': '2.0.0' } };
  const GATE = { 'test/gate.test.js': "require('web-lib');\n" };
  const TWO = (outer, inner) => ({ 'lib/package.json': typeof outer === 'string' ? outer : JSON.stringify(outer), 'lib/sub/package.json': JSON.stringify(inner), 'lib/sub/check.test.js': "require('web-lib');\n" });
  const lockSaysProduction = (files) => {
    const lock = JSON.parse(files['package-lock.json']);
    delete lock.packages['node_modules/web-lib'].dev;
    return { ...files, 'package-lock.json': JSON.stringify(lock) };
  };
  const cases = {
    'a test-named file, web-lib under dependencies, no scripts': [TEST_FILE, [1, 'imported', 'P1']],
    'the same, web-lib only under devDependencies': [devOnly(TEST_FILE), [0, 'test-only', 'P2']],
    'the same, web-lib under dependencies and devDependencies': [both, [1, 'imported', 'P1']],
    'a file in the test folder, web-lib under dependencies': [{ 'test/helpers.js': "require('web-lib');\n" }, [1, 'imported', 'P1']],
    'the same file in the test folder, web-lib only under devDependencies': [devOnly({ 'test/helpers.js': "require('web-lib');\n" }), [0, 'test-only', 'P2']],
    'a file in a __tests__ folder, web-lib under dependencies': [{ 'src/__tests__/a.js': "require('web-lib');\n" }, [1, 'imported', 'P1']],
    'a test file naming a production dependency (named)': [{ 'test/app.test.js': "app.set('view engine', 'web-lib');\n" }, [1, 'named', 'P1']],
    'a workspace member\'s test file, the member not declaring web-lib, the root only under devDependencies': [workspace({}), [1, 'imported', 'P1']],
    'a workspace member listing web-lib only under devDependencies': [workspace({ devDependencies: { 'web-lib': '2.0.0' } }), [0, 'test-only', 'P2']],
    // A nearer package.json cannot make a production dependency development-only (security H10, A-538).
    'a folder with its own package.json (not a workspace) listing web-lib only under devDependencies': [
      { 'tools/package.json': JSON.stringify(DEV), 'tools/check.test.js': "require('web-lib');\n" }, [1, 'imported', 'P1'],
    ],
    'the same, the root also only under devDependencies (control)': [
      devOnly({ 'tools/package.json': JSON.stringify(DEV), 'tools/check.test.js': "require('web-lib');\n" }), [0, 'test-only', 'P2'],
    ],
    'test/package.json listing web-lib only under devDependencies, the root under dependencies': [{ 'test/package.json': JSON.stringify(DEV), ...GATE }, [1, 'imported', 'P1']],
    'the same, the root only under devDependencies (control)': [devOnly({ 'test/package.json': JSON.stringify(DEV), ...GATE }), [0, 'test-only', 'P2']],
    'two planted package.json files listing it only under devDependencies, the root under dependencies': [TWO(DEV, DEV), [1, 'imported', 'P1']],
    'a package.json between the nearest one and the root listing it under dependencies': [devOnly(TWO(PROD, DEV)), [1, 'imported', 'P1']],
    'the same with both only under devDependencies (control)': [devOnly(TWO(DEV, DEV)), [0, 'test-only', 'P2']],
    'an invalid package.json between the nearest one and the root': [devOnly(TWO('{ nope', DEV)), [1, 'imported', 'P1']],
    'a lockfile member listing it only under devDependencies, the root under dependencies': [members({ root: PROD, sub: DEV }), [1, 'imported', 'P1']],
    'a lockfile member listing it only under devDependencies, a sibling under dependencies, the root not at all': [members({ sub: DEV, other: PROD }), [1, 'imported', 'P1']],
    'a lockfile member listing it only under devDependencies, nothing else, lockfile copy dev (control)': [members({ sub: DEV, dev: true }), [0, 'test-only', 'P2']],
    'the same with the lockfile copy not dev': [members({ sub: DEV }), [1, 'imported', 'P1']],
    'every package.json only under devDependencies, the lockfile copy not dev': [lockSaysProduction(devOnly(TEST_FILE)), [1, 'imported', 'P1']],
    // Odd shapes: a version that is a number is not understood (as in a lockfile-listed package.json),
    // so that file declares nothing; with duplicate keys JSON.parse keeps the last "dependencies" ({}),
    // so the nearest file lists web-lib only under devDependencies, and the root's entry makes it count.
    'test/package.json whose devDependencies version is a number, the root under dependencies': [{ 'test/package.json': '{"devDependencies":{"web-lib":2}}', ...GATE }, [1, 'imported', 'P1']],
    'the same with the root only under devDependencies': [devOnly({ 'test/package.json': '{"devDependencies":{"web-lib":2}}', ...GATE }), [1, 'imported', 'P1']],
    'test/package.json with duplicate keys whose last dependencies drops web-lib, the root under dependencies': [
      { 'test/package.json': '{"dependencies":{"web-lib":"2.0.0"},"devDependencies":{"web-lib":"2.0.0"},"dependencies":{}}', ...GATE }, [1, 'imported', 'P1'],
    ],
    'the same folder with no declaration, the root only under devDependencies': [
      devOnly({ 'tools/package.json': JSON.stringify({ name: 'tools' }), 'tools/check.test.js': "require('web-lib');\n" }), [1, 'imported', 'P1'],
    ],
  };
  await withRegistry(async (url) => {
    for (const [label, [files, expected]] of Object.entries(cases)) {
      assert.deepEqual((await rank(t, url, files)).got, expected, label);
    }
    // A nearest package.json that is not valid JSON declares nothing: the load counts, with one warning.
    const unread = await rank(t, url, devOnly({ 'tools/package.json': '{ not json', 'tools/check.test.js': "require('web-lib');\nrequire('web-lib/x');\n" }));
    assert.deepEqual(unread.got, [1, 'imported', 'P1']);
    assert.equal(unread.warnings.filter((w) => /^tools\/package\.json not read \(not valid JSON\)/.test(w)).length, 1, unread.warnings.join('\n'));
    const between = await rank(t, url, devOnly(TWO('{ nope', DEV)));
    assert.equal(between.warnings.filter((w) => /^lib\/package\.json not read \(not valid JSON\): the test files below it count/.test(w)).length, 1, between.warnings.join('\n'));
    // A member's own copy (sub/node_modules/web-lib, dev) counts too while the root lists web-lib under
    // dependencies: a production declaration on the way up is enough.
    assert.deepEqual((await rank(t, url, members({ root: PROD, sub: { devDependencies: { 'web-lib': '1.0.0' } }, nested: true }), 'sub/node_modules/web-lib')).got, [1, 'imported', 'P1'], 'own nested copy');
    // A package.json on the way up that cannot be read: the load counts (file modes: not on Windows or as root).
    if (process.platform !== 'win32' && process.getuid?.() !== 0) {
      for (const installed of [false, true]) {
        const dir = projectWith(t, { 'src/index.js': '', ...devOnly(TWO(DEV, DEV)) }, installed);
        chmodSync(join(dir, 'lib', 'package.json'), 0);
        const r = await runAsync(['scan', dir, '--json'], { SCA_TRIAGE_REGISTRY: url });
        const f = JSON.parse(r.stdout).findings.find((x) => x.path === 'node_modules/web-lib');
        assert.deepEqual([r.status, f.reachability, f.priority], [1, 'imported', 'P1'], `unreadable package.json on the way up${installed ? ', installed' : ''}`);
        assert.ok(JSON.parse(r.stdout).warnings.some((w) => /^lib\/package\.json not read \(EACCES\)/.test(w)), r.stdout);
      }
    }
  });
  // A package nothing declares (parser, which web-lib depends on): counts from a test file, even when the
  // lockfile marks it dev because the only package that depends on it is development-only.
  const PARSER = { parser: [{ ...WEB_LIB_ADVISORY['web-lib'][0], vulnerable_versions: '<1.0.3' }] };
  await withRegistry(async (url) => {
    assert.deepEqual((await rank(t, url, devOnly({ 'test/app.test.js': "require('parser');\n" }), 'node_modules/parser')).got, [1, 'imported', 'P1'], 'undeclared, from a test file');
    // Through a package: a test file loading a production package counts what it depends on as a runtime
    // load does; a development-only one keeps its whole tree test-only.
    assert.deepEqual((await rank(t, url, { 'test/app.test.js': "require('web-lib');\n" }, 'node_modules/parser')).got, [1, 'via-imported', 'P1'], 'through a production package');
    assert.deepEqual((await rank(t, url, devOnly({ 'test/app.test.js': "require('web-lib');\n" }), 'node_modules/parser')).got, [0, 'test-only', 'P2'], 'through a development-only package');
    // The mixed case: parser is also in the tree of a production dependency (app-lib). The test file's
    // development-only path keeps it test-only; a runtime load of app-lib makes it via-imported; neither
    // lowers the other.
    const mixed = (index) => {
      const files = devOnly({ 'test/app.test.js': "require('web-lib');\n", 'src/index.js': index });
      const pkg = JSON.parse(files['package.json']);
      files['package.json'] = JSON.stringify({ ...pkg, dependencies: { ...pkg.dependencies, 'app-lib': '1.0.0' } });
      const lock = JSON.parse(files['package-lock.json']);
      lock.packages[''].dependencies['app-lib'] = '1.0.0';
      lock.packages['node_modules/app-lib'] = { version: '1.0.0', dependencies: { parser: '^1.0.0' } };
      delete lock.packages['node_modules/parser'].dev;
      files['package-lock.json'] = JSON.stringify(lock);
      return files;
    };
    assert.deepEqual((await rank(t, url, mixed(''), 'node_modules/parser')).got, [0, 'test-only', 'P2'], 'mixed, app-lib not loaded');
    assert.deepEqual((await rank(t, url, mixed("require('app-lib');\n"), 'node_modules/parser')).got, [1, 'via-imported', 'P1'], 'mixed, app-lib loaded');
  }, PARSER);
});

// The binding warning (A-537): what a script or a #! line starts that the scan follows and cannot prove
// is one record, which both prints the warning and counts the test files it may start as runtime code.
// web-lib is development-only here, so only that rule can raise it. The controls are warnings that must
// not rank: a file that is not in the tree, and another program's loads (the approved limits).
test('a command or #! line the scan cannot prove ranks what it may start, with its warning', async (t) => {
  const SUB = { 'sub/package.json': JSON.stringify({ name: 'sub', version: '1.0.0', scripts: { 'test:unit': 'node app.test.js' } }), 'sub/app.test.js': "require('web-lib');\n" };
  // The test file is only where the started command runs it (sub/), so nothing else starts it.
  const start = (line, files = SUB) => devOnly({ 'package.json': manifest({ workspaces: ['sub'], scripts: { start: line } }), ...files });
  const ROOT_TEST = { 'app.test.js': "require('web-lib');\n" };
  const cases = {
    'a workspace option before a program start through npx': [start('npx --yes -w sub node app.test.js'), [1, 'imported', 'P1'], /^package\.json scripts\.start starts node after -w, which the scan cannot prove/],
    'npm exec with a workspace option': [start('npm exec -w sub -- node app.test.js'), [1, 'imported', 'P1'], /^package\.json scripts\.start starts .* after -w, which the scan cannot prove/],
    'a quoted preload in a #! line': [
      devOnly({ 'package.json': manifest({ bin: { app: './cli' } }), cli: '#!/usr/bin/env -S node -r "./hook.test.js"\n', 'hook.test.js': "require('web-lib');\n" }),
      [1, 'imported', 'P1'], /^cli #! line: env .*, which the scan cannot prove/,
    ],
    'an unquoted eval': [start('eval node app.test.js', ROOT_TEST), [1, 'imported', 'P1'], /^package\.json scripts\.start runs eval, whose command the scan cannot prove/],
    // Controls: warnings that change no ranking.
    'a file that is not in the tree (control)': [start('node dist/server.js', ROOT_TEST), [0, 'test-only', 'P2'], /^package\.json scripts\.start runs dist\/server\.js, which resolves to no file/],
    'another program (control)': [start('python3 tools/run.py', ROOT_TEST), [0, 'test-only', 'P2'], /^package\.json scripts\.start runs python3, whose loads the scan does not follow/],
  };
  await withRegistry(async (url) => {
    for (const [label, [files, expected, warning]] of Object.entries(cases)) {
      const { got, warnings } = await rank(t, url, files);
      assert.deepEqual(got, expected, label);
      const said = warnings.filter((w) => warning.test(w));
      assert.equal(said.length, 1, `${label}: ${warnings.join('\n')}`);
      // The warning says what it does to the ranking, and only the uncertainty warnings stop saying it changes none.
      assert.equal(/changes no priority/.test(said[0]), expected[0] === 0, `${label}: ${said[0]}`);
    }
    // The same lines under scripts.test: test code, nothing printed.
    for (const line of ['npx --yes -w sub node app.test.js', 'npm exec -w sub -- node app.test.js', 'eval node app.test.js']) {
      const files = devOnly({ 'package.json': manifest({ workspaces: ['sub'], scripts: { test: line } }), ...ROOT_TEST, ...SUB });
      const { got, warnings } = await rank(t, url, files);
      assert.deepEqual(got, [0, 'test-only', 'P2'], `scripts.test: ${line}`);
      assert.ok(!warnings.some((w) => /cannot prove/.test(w)), `scripts.test: ${line}: ${warnings.join('\n')}`);
    }
  });
});

// H11 (A-541): a node option or environment variable that changes how or where node finds or loads code
// (class (c) in the option table, src/syntax.js: symbolic links, resolution conditions, NODE_PATH), or an
// option the table does not list, cannot be proved: its script gets a warning naming the option, every
// script and every test file counts as runtime code, and a package any of them loads by name counts for
// every installed copy of it. The reviewer's project: the root package.json does not declare web-lib;
// opt/package.json lists it under dependencies and its only copy is opt/node_modules/web-lib; opt/link is
// a symbolic link to devplace, whose gate.test.js requires web-lib. Node finds that copy from
// devplace/gate.test.js only through such an option (without one, node opt/link/gate.test.js throws
// "Cannot find module 'web-lib'"). -C and --conditions: the reader already reads every condition's
// target, and here node would not load web-lib through the condition (it keeps no link); they rank
// because the rule counts every class (c) option, the safe direction.
test('a node option that changes how node finds code ranks what the project may load, with its warning', async (t) => {
  const OPT = 'opt/node_modules/web-lib';
  const project = (scripts, files = {}, fields = {}) => ({
    'package.json': manifest({ dependencies: { 'unused-lib': '1.0.0' }, ...fields, scripts }),
    'package-lock.json': lockfile((p) => {
      delete p[''].dependencies['web-lib'];
      p[OPT] = p['node_modules/web-lib'];
      delete p['node_modules/web-lib'];
    }),
    'opt/package.json': JSON.stringify({ name: 'opt', version: '1.0.0', dependencies: { 'web-lib': '2.0.0' } }),
    'devplace/gate.test.js': "require('web-lib');\n",
    'opt/link': { link: '../devplace' },
    ...files,
  });
  const both = (line, files) => project({ test: line, start: line }, files);
  // The root package.json's own name, through an exports condition that picks the linked test file.
  const exported = (start) => project({ start }, { 'server.js': "require('fixture-project');\n" }, { exports: { '.': { gate: './opt/link/gate.test.js', default: './server.js' } } });
  const MAIN = { 'main.js': "require('./opt/link/gate.test.js');\n" };
  const ranks = [1, 'imported', 'P1'];
  const control = [0, 'not-imported', 'P2'];
  // [files, expected, the warning (null: none that says "cannot prove"), the copy]
  const cases = {
    'the reviewer\'s project: --preserve-symlinks-main': [both('node --preserve-symlinks-main opt/link/gate.test.js'), ranks, /^package\.json scripts\.start gives node --preserve-symlinks-main, which changes how node finds or loads code and the scan cannot prove/],
    'the same project without the option (control)': [both('node opt/link/gate.test.js'), control, null],
    // The other spelling keeps links for what the main file requires (main.js requires ./opt/link/gate.test.js).
    'the other spelling: --preserve-symlinks': [both('node --preserve-symlinks main.js', MAIN), ranks, /^package\.json scripts\.start gives node --preserve-symlinks, which/],
    'node main.js without it (control)': [both('node main.js', MAIN), control, null],
    'NODE_PRESERVE_SYMLINKS=1 before node': [both('NODE_PRESERVE_SYMLINKS=1 node main.js', MAIN), ranks, /^package\.json scripts\.start sets NODE_PRESERVE_SYMLINKS, which/],
    '--preserve-symlinks in NODE_OPTIONS': [both('NODE_OPTIONS=--preserve-symlinks node main.js', MAIN), ranks, /^package\.json scripts\.start NODE_OPTIONS gives node --preserve-symlinks, which/],
    '--preserve-symlinks in .npmrc node-options': [both('node main.js', { ...MAIN, '.npmrc': 'node-options=--preserve-symlinks\n' }), ranks, /^\.npmrc NODE_OPTIONS gives node --preserve-symlinks, which/],
    'NODE_PATH before node': [both('NODE_PATH=opt/node_modules node devplace/gate.test.js'), ranks, /^package\.json scripts\.start sets NODE_PATH, which/],
    'NODE_PATH through cross-env': [both('cross-env NODE_PATH=opt/node_modules node devplace/gate.test.js'), ranks, /^package\.json scripts\.start sets NODE_PATH, which/],
    'NODE_PATH from the env file the script names': [both('node --env-file=.env devplace/gate.test.js', { '.env': 'NODE_PATH=opt/node_modules\n' }), ranks, /^\.env sets NODE_PATH \(for package\.json scripts\.start\), which/],
    'node devplace/gate.test.js without NODE_PATH (control)': [both('node devplace/gate.test.js'), control, null],
    '-C with an exports condition': [exported('node -C gate server.js'), ranks, /^package\.json scripts\.start gives node -C, which/],
    '--conditions= with an exports condition': [exported('node --conditions=gate server.js'), ranks, /^package\.json scripts\.start gives node --conditions, which/],
    'the same exports condition without -C (control)': [exported('node server.js'), control, null],
  };
  // A development-only package and an imports condition: the reader reads every condition's target, so
  // -C changes no ranking it already gives, and adds its warning.
  const IMPORTS = (start) => devOnly({ 'package.json': manifest({ imports: { '#impl': { gate: './impl.test.js', default: './impl.js' } }, scripts: { start } }), 'server.js': "require('#impl');\n", 'impl.js': '', 'impl.test.js': "require('web-lib');\n" });
  const DEV = 'node_modules/web-lib';
  cases['-C with an imports condition, development-only'] = [IMPORTS('node -C gate server.js'), ranks, /^package\.json scripts\.start gives node -C, which/, DEV];
  cases['the same without -C (control)'] = [IMPORTS('node server.js'), ranks, null, DEV];
  // An option no node version lists is treated as class (c); an ordinary option (class (a)) is not.
  const ROOT_TEST = devOnly({ 'app.test.js': "require('web-lib');\n", 'server.js': '' });
  const scripts = (start) => ({ ...ROOT_TEST, 'package.json': JSON.stringify({ ...JSON.parse(ROOT_TEST['package.json']), scripts: { start } }) });
  cases['an invented option'] = [scripts('node --zzz-invented-option server.js'), ranks, /^package\.json scripts\.start gives node --zzz-invented-option, an option the scan does not know/, DEV];
  cases['NODE_OPTIONS=--max-old-space-size (class (a), control)'] = [scripts('NODE_OPTIONS=--max-old-space-size=4096 node server.js'), [0, 'test-only', 'P2'], null, DEV];
  cases['node --max-old-space-size and --enable-source-maps (class (a), control)'] = [scripts('node --max-old-space-size=4096 --enable-source-maps server.js'), [0, 'test-only', 'P2'], null, DEV];
  await withRegistry(async (url) => {
    // The reviewer's control: a test file in the root's test folder, web-lib under the root's dependencies.
    assert.deepEqual((await rank(t, url, { 'test/gate.test.js': "require('web-lib');\n" })).got, ranks, 'test/gate.test.js, web-lib under dependencies');
    for (const [label, [files, expected, warning, path = OPT]] of Object.entries(cases)) {
      const { got, warnings } = await rank(t, url, files, path);
      assert.deepEqual(got, expected, `${label}: ${warnings.join('\n')}`);
      if (!warning) { assert.ok(!warnings.some((w) => /cannot prove|does not know/.test(w)), `${label}: ${warnings.join('\n')}`); continue; }
      const said = warnings.filter((w) => warning.test(w));
      assert.equal(said.length, 1, `${label}: ${warnings.join('\n')}`);
      assert.match(said[0], /every script and every test file in the project count as runtime code, and a package they load by name counts for every installed copy of it$/, label);
    }
    // Under scripts.test alone: test code, nothing printed, nothing ranked.
    const { got, warnings } = await rank(t, url, project({ test: 'node --preserve-symlinks-main opt/link/gate.test.js' }), OPT);
    assert.deepEqual(got, control, 'scripts.test alone');
    assert.ok(!warnings.some((w) => /cannot prove/.test(w)), warnings.join('\n'));
  });
});

// sca-triage-pr6-L4 (A-543): a custom loader is followed as a preload (the package it names counts as
// loaded, a file it names is read) with no whole-project consequence, and --experimental-vm-modules is
// harmless: neither makes a development-only package that only a test file requires count, wherever it
// is given (a script, NODE_OPTIONS, .npmrc node-options). The H11 test above holds the class (c) rows.
test('a custom loader is a followed preload and --experimental-vm-modules changes nothing', async (t) => {
  const quiet = /cannot prove|does not know/;
  const start = (files, line, extra = {}) => ({ ...files, ...extra, 'server.js': '', 'package.json': JSON.stringify({ ...JSON.parse(files['package.json'] ?? manifest({})), scripts: line === null ? { test: 'node app.test.js' } : { start: line } }) });
  // web-lib a production dependency, loaded only as the loader.
  const PROD = {};
  // web-lib development-only, required only from app.test.js.
  const DEV = devOnly({ 'app.test.js': "require('web-lib');\n" });
  const cases = {
    'node --loader <production package> server.js': [start(PROD, 'node --loader web-lib server.js'), [1, 'imported', 'P1']],
    'node --experimental-loader <production package> server.js': [start(PROD, 'node --experimental-loader web-lib server.js'), [1, 'imported', 'P1']],
    'node --loader ts-node/esm server.js, development-only package in a test file': [start(DEV, 'node --loader ts-node/esm server.js'), [0, 'test-only', 'P2']],
    'NODE_OPTIONS=--loader=ts-node/esm, development-only package in a test file': [start(DEV, 'NODE_OPTIONS=--loader=ts-node/esm node server.js'), [0, 'test-only', 'P2']],
    'node --experimental-vm-modules server.js': [start(DEV, 'node --experimental-vm-modules server.js'), [0, 'test-only', 'P2']],
    'NODE_OPTIONS=--experimental-vm-modules': [start(DEV, 'NODE_OPTIONS=--experimental-vm-modules node server.js'), [0, 'test-only', 'P2']],
    '.npmrc node-options=--experimental-vm-modules, only a test script': [start(DEV, null, { '.npmrc': 'node-options=--experimental-vm-modules\n' }), [0, 'test-only', 'P2']],
  };
  await withRegistry(async (url) => {
    for (const [label, [files, expected]] of Object.entries(cases)) {
      const { got, warnings } = await rank(t, url, files);
      assert.deepEqual(got, expected, `${label}: ${warnings.join('\n')}`);
      assert.ok(!warnings.some((w) => quiet.test(w)), `${label}: ${warnings.join('\n')}`);
    }
  });
});

// Every reproduction the three rounds of checks reported (QA and security review, at e7d1062, e60d633 and
// b4fb052), as a project whose runtime script, bin or file loads web-lib through a test file. With web-lib
// under dependencies every one fails the default gate (the production rule alone is enough). With web-lib
// only under devDependencies, `dev` is what each does now: 1; 0 where nothing starts the file (the rule); or 'open' for a stated limit (a form the
// scan does not follow and does not detect; see docs/usage.md), which this test records and does not fix.
const ROUNDS = (() => {
  const SUB = { 'sub/package.json': JSON.stringify({ name: 'sub', version: '1.0.0', scripts: { 'test:unit': 'node app.test.js' } }), 'sub/app.test.js': "require('web-lib');\n" };
  const ROOT = { 'app.test.js': "require('web-lib');\n", 'hook.test.js': "require('web-lib');\n", 'server.js': '' };
  const scripts = (s, files = {}) => ({ 'package.json': manifest({ workspaces: ['sub'], scripts: s }), ...ROOT, ...SUB, ...files });
  const start = (line, dev = 1) => [scripts({ start: line, 'test:unit': 'node app.test.js' }), dev];
  // A form that runs the file in sub/: the only test files are there, so nothing at the root can count.
  const inSub = (line, dev = 1) => [{ 'package.json': manifest({ workspaces: ['sub'], scripts: { start: line } }), ...SUB }, dev];
  const bin = (line, dev = 1) => [{ 'package.json': manifest({ bin: { app: './cli' }, scripts: { 'test:unit': 'node app.test.js' } }), cli: `${line}\n`, ...ROOT }, dev];
  return {
    // e7d1062 (QA M3, M4, Q1; security H1, H2, M1)
    'start: node app.test.js': start('node app.test.js'),
    'start: node --test app.test.js': start('node --test app.test.js'),
    'start: node test/app.js': [scripts({ start: 'node test/app.js' }, { 'test/app.js': "require('web-lib');\n" }), 1],
    'start: node spec/app.js': [scripts({ start: 'node spec/app.js' }, { 'spec/app.js': "require('web-lib');\n" }), 1],
    'start: node --require ./hook.test.js server.js': start('node --require ./hook.test.js server.js'),
    'start: node -r ./hook.test.js server.js': start('node -r ./hook.test.js server.js'),
    'start: node --import ./hook.test.js server.js': start('node --import ./hook.test.js server.js'),
    'main is a test-named file': [{ 'package.json': manifest({ main: 'app.test.js' }), ...ROOT }, 1],
    'a runtime file requires a test-named file': [{ 'package.json': manifest({ main: 'index.js' }), 'index.js': "require('./app.test.js');\n", ...ROOT }, 1],
    "require('x/../../dist/payload.txt')": [{ 'src/index.js': "require('x/../../dist/payload.txt');\n", 'dist/payload.txt': "require('web-lib');\n" }, 1],
    'start: node -r x/../../dist/payload.txt': [scripts({ start: 'node -r x/../../dist/payload.txt server.js' }, { 'dist/payload.txt': "require('web-lib');\n" }), 1],
    'a bin with no #! line': [{ 'package.json': manifest({ bin: { app: './cli.js' } }), 'cli.js': "require('web-lib');\n" }, 1],
    // e60d633 (QA N5, BOM; security H3, H4, H5)
    'start: npm run test:unit -w sub': inSub('npm run test:unit -w sub'),
    'start: npm --workspace sub run test:unit': inSub('npm --workspace sub run test:unit'),
    'start: npm --workspace=sub run test:unit': inSub('npm --workspace=sub run test:unit'),
    'start: pnpm --filter sub run test:unit': inSub('pnpm --filter sub run test:unit'),
    'start: yarn workspace sub run test:unit': inSub('yarn workspace sub run test:unit'),
    'a byte order mark before #! in an extensionless file': [{ server: '﻿#!/usr/bin/env node\nrequire(\'web-lib\');\n' }, 1],
    'start: node --run test:unit': start('node --run test:unit'),
    'start: node --run=test:unit': start('node --run=test:unit'),
    'bin: #!/usr/bin/env -S node --run test:unit': bin('#!/usr/bin/env -S node --run test:unit'),
    'start: npm run -- test:unit': start('npm run -- test:unit'),
    'start: npm run --silent -- test:unit': start('npm run --silent -- test:unit'),
    'start: pnpm run -- test:unit': start('pnpm run -- test:unit'),
    'bin: #!/usr/bin/env -Snode --require=./hook.test.js': bin('#!/usr/bin/env -Snode --require=./hook.test.js'),
    'bin: #!/usr/bin/env -Snode -r ./hook.test.js': bin('#!/usr/bin/env -Snode -r ./hook.test.js'),
    'start: npm test, a loop of test scripts': [scripts({ start: 'npm test', test: 'npm run test:loop && node --test app.test.js', 'test:loop': 'npm test' }), 1],
    // b4fb052 (QA P2; security H6, H7, H8, H9; measurement 5)
    'start: yarn workspace sub node app.test.js': inSub('yarn workspace sub node app.test.js', 'open'),
    'start: npm exec -w sub -- node app.test.js': inSub('npm exec -w sub -- node app.test.js'),
    'start: npm exec --workspace=sub -- node app.test.js': inSub('npm exec --workspace=sub -- node app.test.js'),
    'start: npm exec -w sub -- npm run test:unit': inSub('npm exec -w sub -- npm run test:unit'),
    'start: pnpm --filter sub exec node app.test.js': inSub('pnpm --filter sub exec node app.test.js'),
    'start: pnpm exec --filter sub node app.test.js': inSub('pnpm exec --filter sub node app.test.js'),
    'start: pnpm --filter sub node app.test.js': inSub('pnpm --filter sub node app.test.js'),
    'start: pnpm --filter=sub exec node app.test.js': inSub('pnpm --filter=sub exec node app.test.js'),
    'start: pnpm --filter sub exec npm run test:unit': inSub('pnpm --filter sub exec npm run test:unit'),
    'start: npx --yes -w sub node app.test.js': inSub('npx --yes -w sub node app.test.js'),
    'start: cd sub && sh -c "node app.test.js"': inSub('cd sub && sh -c "node app.test.js"', 'open'),
    'start: cd sub && bash -lc "node app.test.js"': inSub('cd sub && bash -lc "node app.test.js"', 'open'),
    'start: cd sub && sh -c "npm run test:unit"': inSub('cd sub && sh -c "npm run test:unit"', 'open'),
    'start: pnpm --dir sub exec node app.test.js': inSub('pnpm --dir sub exec node app.test.js'),
    'bin: #!/usr/bin/env -S node -r "./hook.test.js"': bin('#!/usr/bin/env -S node -r "./hook.test.js"'),
    'start: eval node app.test.js': start('eval node app.test.js'),
    // Nothing starts the test file: the production rule decides; a development-only package stays test-only.
    'no scripts: a test file loads it': [{ ...ROOT }, 0],
  };
})();
test('every reported form fails the gate for a production dependency; development-only rows are recorded', async (t) => {
  const devResults = {};
  await withRegistry(async (url) => {
    for (const [label, [files, dev]] of Object.entries(ROUNDS)) {
      assert.equal((await rank(t, url, files)).got[0], 1, `dependencies: ${label}`);
      const { got } = await rank(t, url, devOnly(files));
      devResults[label] = got[0];
      if (dev === 1) assert.deepEqual(got, [1, 'imported', 'P1'], `devDependencies only: ${label}`);
      if (dev === 0) assert.deepEqual(got, [0, 'test-only', 'P2'], `devDependencies only: ${label}`);
    }
  });
  t.diagnostic(`devDependencies only, exit 0 (stated limits): ${Object.entries(devResults).filter(([, s]) => s === 0).map(([l]) => l).join('; ')}`);
});

// A finding ranked loaded because the scan could not read something says what was not read, in the
// console, the JSON and the Markdown the GitHub Action adds to the job summary; the gate follows it.
test('a finding ranked loaded because something was not read says why in every output', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-unread-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture, dir, { recursive: true });
  writeFileSync(join(dir, 'src', 'index.js'), padded(2_000_000));
  const md = join(dir, 'findings.md');
  await withRegistry(async (url) => {
    const env = { SCA_TRIAGE_REGISTRY: url };
    const text = await runAsync(['scan', dir, '--markdown', md], env);
    assert.equal(text.status, 1, text.stderr);
    assert.match(text.stdout, /^warning: src\/index\.js not read \(2 MB or larger\): every vulnerable package the scan did not find loaded ranks as loaded/m);
    assert.match(text.stdout, /\[P1\] web-lib@2\.0\.0 .*\n {5}reachability: not ruled out: the scan could not read everything \(see warnings\) \(src\/index\.js not read \(2 MB or larger\)\)/);
    assert.match(text.stdout, /Gate \(--fail-on P1\): FAIL/);
    const markdown = readFileSync(md, 'utf8');
    assert.match(markdown, /\| P1 \| `web-lib@2\.0\.0` \| high \| 1 \| not ruled out: the scan could not read everything \(see warnings\) \|/);
    assert.match(markdown, /## Warnings\n\n- src\/index\.js not read \(2 MB or larger\): every vulnerable package/);
    const json = await runAsync(['scan', dir, '--json'], env);
    assert.equal(json.status, 1);
    const finding = JSON.parse(json.stdout).findings.find((f) => f.package === 'web-lib');
    assert.deepEqual([finding.priority, finding.reachability, finding.evidence], ['P1', 'incomplete', ['src/index.js not read (2 MB or larger)']]);
  });
});

// Each stated limit the scan can see (a name built at run time, what another program loads or generates,
// a development tool's own file run with node) is named in a warning, by file and line or by script, in
// the console, the JSON and the Markdown the GitHub Action adds to the job summary.
// The warning changes no priority: the scan ranks web-lib as the same project without them does.
test('a load the scan does not follow is named in a warning in every output, and changes no priority', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-warn-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture, dir, { recursive: true });
  writeFileSync(join(dir, 'src', 'index.js'), '');
  const md = join(dir, 'findings.md');
  await withRegistry(async (url) => {
    const env = { SCA_TRIAGE_REGISTRY: url };
    const control = JSON.parse((await runAsync(['scan', dir, '--json'], env)).stdout);
    writeFileSync(join(dir, 'src', 'index.js'), "const name = process.env.LIB;\nrequire(name);\nimport(`./plugins/${name}.js`);\n");
    mkdirSync(join(dir, 'tools'));
    writeFileSync(join(dir, 'tools', 'run.py'), '#!/usr/bin/env python3\nimport subprocess\nsubprocess.run(["node", "src/index.js"])\n');
    writeFileSync(join(dir, 'package.json'), manifest({
      scripts: { start: 'python3 tools/run.py', test: 'mocha --exit', lint: 'node node_modules/test-lib/cli.js', build: 'node dist/server.js' }, bin: { tool: 'tools/run.py' },
    }));
    const expected = [
      'src/index.js:2 loads a name built at run time',
      'src/index.js:3 loads a name built at run time',
      'package.json scripts.start runs python3, whose loads the scan does not follow',
      'package.json scripts.test runs mocha, whose loads the scan does not follow',
      'package.json bin tool runs tools/run.py with python3, whose loads the scan does not follow',
      // What other programs generate (dist/server.js) and a development tool's own file run with node.
      'package.json scripts.build runs dist/server.js, which resolves to no file',
      'package.json scripts.lint runs node_modules/test-lib/cli.js, a file of the development tool test-lib, whose loads the scan does not follow',
    ];
    const text = await runAsync(['scan', dir, '--markdown', md], env);
    assert.equal(text.status, 0, text.stdout + text.stderr);
    for (const w of expected) assert.ok(text.stdout.includes(`warning: ${w}`), w);
    const markdown = readFileSync(md, 'utf8');
    for (const w of expected) assert.ok(markdown.includes(`- ${escapeMarkdown(w)}`), w);
    const json = await runAsync(['scan', dir, '--json'], env);
    const result = JSON.parse(json.stdout);
    for (const w of expected) assert.ok(result.warnings.some((x) => x.startsWith(w)), w);
    const ranks = (r) => r.findings.map((f) => [f.path, f.reachability, f.priority]);
    assert.deepEqual(ranks(result), ranks(control));
    assert.deepEqual(ranks(result), [['node_modules/web-lib', 'not-imported', 'P2']]);
  });
});

// Bad input must stop before any project is read or changed: /missing doesn't exist, and
// each error is about the option, never about a missing package.json.
test('usage errors exit 2 before anything is read or changed', () => {
  const missing = '/missing';
  for (const [args, message] of [
    [['audit', missing], /unknown command "audit"/],
    [['scan', missing, '--fail-on', 'P9'], /--fail-on must be one of/],
    [['scan', missing, '--fail-on', '--json'], /--fail-on requires a value/],
    [['scan', missing, '--markdown', '--json'], /--markdown requires a value/],
    [['scan', missing, '--apply'], /scan does not support option/],
    [['scan', missing, '--allow-major'], /scan does not support option/],
    [['scan', missing, '--sbom'], /--sbom requires a value/],
    [['scan', missing, '--sbom', '--json'], /--sbom requires a value/],
    [['scan', missing, '--malicious-advisories'], /--malicious-advisories requires a value/],
    [['scan', missing, '--vex'], /--vex requires a value/],
    [['scan', missing, '--vex', '--sbom', 'x'], /--vex requires a value/],
    // One file can't hold two outputs: the second would silently replace the first.
    [['scan', missing, '--vex', 'out.json', '--sbom', 'out.json'], /--vex and --sbom must name different files/],
    [['scan', missing, '--vex', 'out.json', '--markdown', './out.json'], /--vex and --markdown must name different files/],
    ...['plan', 'fix'].flatMap((cmd) => [
      [[cmd, missing, '--sbom', 'x'], new RegExp(`${cmd} does not support option sbom`)],
      [[cmd, missing, '--vex', 'x'], new RegExp(`${cmd} does not support option vex`)],
      [[cmd, missing, '--malicious-advisories', 'x'], new RegExp(`${cmd} does not support option malicious-advisories`)],
    ]),
    [['plan', missing, '--min-priority'], /--min-priority requires a value/],
    ...[['--apply'], ['--evidence', '/tmp/x'], ['--no-tests']].map((extra) => [['plan', missing, ...extra], /plan does not support option/]),
    // "--min-priority --dry-run" used to take --dry-run as the priority and apply the upgrades.
    [['fix', missing, '--min-priority', '--dry-run', '--no-tests'], /--min-priority requires a value/],
    [['fix', missing, '--min-priority', 'garbage'], /--min-priority must be one of P1, P2, P3/],
    [['fix', missing, '--evidence', '--no-tests'], /--evidence requires a value/],
    [['fix', missing, '--dry-run', '--apply'], /--dry-run and --apply cannot be combined/],
    ...['scan', 'plan', 'fix'].map((cmd) => [[cmd, missing, '/tmp/another-dir'], /takes one directory, got 2/]),
  ]) {
    const r = run(...args);
    assert.equal(r.status, 2, args.join(' '));
    assert.match(r.stderr, message, args.join(' '));
  }
});

test('fix with nothing to upgrade changes no files, exits 0 and still writes the evidence', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-fix-clean-'));
  try {
    cpSync(fixture, dir, { recursive: true });
    const before = readFileSync(join(dir, 'package.json'), 'utf8') + readFileSync(join(dir, 'package-lock.json'), 'utf8');
    const evidence = join(dir, 'ev');
    const r = await withRegistry((url) => runAsync(['fix', dir, '--no-tests', '--evidence', evidence], { SCA_TRIAGE_REGISTRY: url }), {});
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /Verified 0 of 0 upgrade target\(s\)/);
    assert.match(r.stdout, /After: 0 vulnerable packages/);
    assert.equal(readFileSync(join(dir, 'package.json'), 'utf8') + readFileSync(join(dir, 'package-lock.json'), 'utf8'), before);
    assert.ok(existsSync(join(evidence, 'REPORT.md')));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('--help lists --sbom, --vex and --malicious-advisories', () => {
  const r = run('--help');
  assert.match(r.stdout, /scan \[dir\][^\n]*\n\s+\[--sbom <file>\] \[--vex <file>\] \[--malicious-advisories <dir>\]/);
  assert.match(r.stdout, /--vex writes a CycloneDX 1\.5 VEX/);
});

// scannedAt is the only field that differs between two runs of the same scan.
const sameRun = (json) => JSON.stringify({ ...JSON.parse(json), scannedAt: 'x' });

// --sbom and --vex, alone and combined (F-1.1, F-1.2).
test('scan --sbom and --vex write CycloneDX files and change neither the exit status nor the other output', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-sbom-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture, join(dir, 'app'), { recursive: true });
  const app = join(dir, 'app');
  const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
  await withRegistry(async (url) => {
    const env = { SCA_TRIAGE_REGISTRY: url };
    const statuses = [];
    for (const outputs of [['--sbom'], ['--vex'], ['--sbom', '--vex']]) {
      for (const extra of [[], ['--json'], ['--fail-on', 'none']]) {
        const files = outputs.map((o) => [o, join(dir, `${o.slice(2)}${outputs.length}${extra.join('')}.json`)]);
        const plain = await runAsync(['scan', app, ...extra], env);
        const withFiles = await runAsync(['scan', app, ...extra, ...files.flat()], env);
        assert.equal(withFiles.status, plain.status, withFiles.stderr);
        statuses.push(withFiles.status);
        assert.equal(withFiles.stderr, plain.stderr);
        if (extra[0] === '--json') assert.equal(sameRun(withFiles.stdout), sameRun(plain.stdout));
        else assert.equal(withFiles.stdout, plain.stdout);
        const docs = Object.fromEntries(files.map(([o, file]) => [o, JSON.parse(readFileSync(file, 'utf8'))]));
        for (const bom of Object.values(docs)) {
          assert.equal(bom.bomFormat, 'CycloneDX');
          assert.equal(bom.specVersion, '1.5');
          assert.equal(bom.metadata.tools.components[0].version, version);
        }
        if (docs['--sbom']) assert.equal(docs['--sbom'].components.length, 5);
        if (docs['--vex']) {
          // The fixture's one finding: web-lib, imported, under the registry's one advisory.
          const summary = extra[0] === '--json' ? JSON.parse(plain.stdout).summary : null;
          if (summary) assert.equal(docs['--vex'].vulnerabilities.length, summary.advisories);
          assert.deepEqual(docs['--vex'].components.map((c) => [c['bom-ref'], c.purl]), [['node_modules/web-lib', 'pkg:npm/web-lib@2.0.0']]);
          assert.deepEqual(docs['--vex'].vulnerabilities.map((v) => [v.id, v.source.url, v.analysis.state, v.affects]), [
            ['GHSA-test-0001', 'https://github.com/advisories/GHSA-test-0001', 'in_triage', [{ ref: 'node_modules/web-lib' }]],
          ]);
        }
      }
    }
    // The gate fails at P1 and passes with none, with or without the files.
    assert.deepEqual(statuses, [1, 1, 0, 1, 1, 0, 1, 1, 0]);
  });
});

for (const kind of ['equal', 'normalized', 'directory link', 'directory link existing', 'file link', 'hard link', 'dangling file link', 'distinct', 'distinct existing', 'distinct linked directory']) {
  test(`scan output destinations: ${kind}`, { skip: process.platform === 'win32' && kind.includes('link') && kind !== 'hard link' }, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'sca-outputs-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    await withRegistry(async (url, requests) => {
      for (const [first, second] of [['vex', 'sbom'], ['vex', 'markdown'], ['sbom', 'markdown']]) {
        const folder = join(dir, `${first}-${second}`);
        mkdirSync(folder);
        const real = join(folder, 'real');
        mkdirSync(real);
        const target = join(real, 'out.json');
        const existing = ['directory link existing', 'file link', 'hard link', 'distinct existing'].includes(kind);
        if (existing) writeFileSync(target, 'keep this output\n');
        let alias = target;
        if (kind === 'normalized') alias = `${real}${sep}.${sep}out.json`;
        if (kind.includes('directory')) {
          symlinkSync(real, join(folder, 'link'), 'dir');
          alias = join(folder, 'link', kind === 'distinct linked directory' ? 'other.json' : 'out.json');
        } else if (['file link', 'dangling file link', 'hard link'].includes(kind)) {
          alias = join(folder, 'alias.json');
          if (kind === 'hard link') linkSync(target, alias);
          else symlinkSync(target, alias, 'file');
        } else if (kind.startsWith('distinct')) alias = join(real, 'other.json');
        if (kind === 'distinct existing') writeFileSync(alias, 'keep this output\n');
        const spare = join(folder, 'spare.json');
        const third = ['vex', 'sbom', 'markdown'].find((name) => name !== first && name !== second);
        const before = requests();
        const r = await runAsync(['scan', fixture, '--fail-on', 'none', `--${third}`, spare,
          `--${first}`, target, `--${second}`, alias], { SCA_TRIAGE_REGISTRY: url });
        const distinct = kind.startsWith('distinct');
        assert.equal(r.status, distinct ? 0 : 2, `${first}/${second}: ${r.stderr}`);
        if (distinct) {
          assert.ok(existsSync(target) && existsSync(alias) && existsSync(spare));
          assert.match(r.stdout, /Gate \(--fail-on none\): pass/);
          const vex = first === 'vex' ? target : spare;
          const statement = JSON.parse(readFileSync(vex, 'utf8')).vulnerabilities[0];
          assert.equal(statement.id, 'not_affected');
          assert.equal(statement.source.url, 'https://example.test/not_affected');
          assert.equal(statement.analysis.state, 'in_triage');
        } else {
          assert.match(r.stderr, /must name different files/);
          assert.equal(r.stdout, '');
          assert.equal(requests(), before, 'collision stops before the scan');
          assert.equal(existsSync(spare), false, 'no other output is written');
          if (existing) assert.equal(readFileSync(target, 'utf8'), 'keep this output\n');
          else assert.equal(existsSync(target), false);
        }
      }
    }, { 'web-lib': [{ ...WEB_LIB_ADVISORY['web-lib'][0], url: 'https://example.test/not_affected' }] });
  });
}

// A scan that fails writes no SBOM or VEX: a missing file can't be mistaken for a clean one.
test('scan exits 2 and writes no SBOM or VEX when the scan fails', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-sbom-fail-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture, join(dir, 'app'), { recursive: true });
  const bad = join(dir, 'bad-lock');
  cpSync(fixture, bad, { recursive: true });
  const lock = JSON.parse(readFileSync(join(bad, 'package-lock.json'), 'utf8'));
  lock.packages['node_modules/../../etc'] = { version: '1.0.0' };
  writeFileSync(join(bad, 'package-lock.json'), JSON.stringify(lock));
  const sbom = join(dir, 'sbom.json');
  const vex = join(dir, 'vex.json');
  // A malformed registry response, an unsupported lockfile path, a bad advisory folder.
  const malformed = await withRegistry((url) => runAsync(['scan', join(dir, 'app'), '--sbom', sbom, '--vex', vex], { SCA_TRIAGE_REGISTRY: url }), []);
  assert.equal(malformed.status, 2);
  assert.match(malformed.stderr, /advisory response/);
  const badPath = run('scan', bad, '--sbom', sbom, '--vex', vex);
  assert.equal(badPath.status, 2);
  assert.match(badPath.stderr, /unsupported lockfile path/);
  // A lockfile flag that is not true or false: "false" would read as true.
  writeFileSync(join(bad, 'package-lock.json'), lockfile((p) => { p['node_modules/web-lib'].dev = 'false'; }));
  const badFlag = run('scan', bad, '--sbom', sbom, '--vex', vex);
  assert.equal(badFlag.status, 2);
  assert.match(badFlag.stderr, /lockfile entry node_modules\/web-lib: dev must be true or false/);
  const badAdvisories = run('scan', join(dir, 'app'), '--sbom', sbom, '--vex', vex, '--malicious-advisories', join(dir, 'missing'));
  assert.equal(badAdvisories.status, 2);
  assert.match(badAdvisories.stderr, /does not exist/);
  const hostile = [];
  for (const [name, content, message] of [
    ['notjson', 'nope', /notjson\.json: not valid JSON/],
    ['dupkey', '{"id":"MAL-1","modified":"x","id":"GHSA-1"}', /duplicate key "id"/],
    // A file name with an escape sequence and a workflow command after a line break (Windows
    // doesn't allow control characters or ":" in file names, so it can't have this file).
    ...(process.platform === 'win32' ? [] : [['escape\u001b[2J\n::error::x', 'nope', /escape \[2J\n {2}::error::x\.json: not valid JSON/]]), // continuation lines are indented
  ]) {
    const folder = join(dir, `case-${hostile.length}`);
    mkdirSync(folder);
    writeFileSync(join(folder, `${name}.json`), content);
    const r = run('scan', join(dir, 'app'), '--sbom', sbom, '--vex', vex, '--malicious-advisories', folder);
    assert.equal(r.status, 2, name);
    assert.match(r.stderr, message);
    hostile.push(r);
  }
  // A --vex path that is a folder, or inside one that doesn't exist, is an error, not a traceback.
  const unwritable = [];
  for (const target of [dir, join(dir, 'missing', 'vex.json')]) {
    const r = await withRegistry((url) => runAsync(['scan', join(dir, 'app'), '--vex', target], { SCA_TRIAGE_REGISTRY: url }));
    assert.equal(r.status, 2, target);
    assert.match(r.stderr, /^sca-triage: E(ISDIR|NOENT)/);
    assert.equal(r.stdout, '');
    unwritable.push(r);
  }
  for (const r of [malformed, badPath, badFlag, badAdvisories, ...hostile, ...unwritable]) {
    assert.doesNotMatch(r.stderr, /\n\s+at |[\u0000-\u0009\u000b-\u001f]/); // no stack trace, no raw control characters
  }
  assert.equal(existsSync(sbom), false);
  assert.equal(existsSync(vex), false);
});

const MALICIOUS = fileURLToPath(new URL('./fixtures/malicious', import.meta.url));

test('scan --malicious-advisories lists matching copies in every output; the gate still follows --fail-on', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-mal-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const advisories = join(MALICIOUS, 'advisories');
  const project = join(MALICIOUS, 'project');
  // No registry advisories: the gate passes, so any exit 1 would come from the matches.
  await withRegistry(async (url, requests) => {
    const env = { SCA_TRIAGE_REGISTRY: url };
    const without = await runAsync(['scan', project, '--json'], env);
    const afterWithout = requests();
    const json = await runAsync(['scan', project, '--json', '--malicious-advisories', advisories], env);
    assert.equal(requests() - afterWithout, afterWithout, 'the option adds no network request');
    assert.equal(without.status, 0, without.stderr);
    assert.equal(json.status, 0, json.stderr);
    assert.equal(Object.hasOwn(JSON.parse(without.stdout), 'malicious'), false);
    const result = JSON.parse(json.stdout);
    assert.deepEqual(result.malicious.map(({ name, version, path, id }) => [name, version, path, id]), [
      ['evil-pkg', '1.0.0', 'node_modules/evil-pkg', 'MAL-2099-0001'],
      ['typo-lib', '3.1.0', 'node_modules/nice', 'MAL-2099-0002'],
      ['odd-lib', '1.0.0', 'node_modules/odd-lib', 'MAL-2099-0003'],
    ]);
    assert.ok(result.warnings.some((w) => /MAL-2099-0003 \(odd-lib@1\.0\.0\): .*treating it as a match/.test(w)));
    const md = join(dir, 'report.md');
    for (const failOn of ['P1', 'P3', 'none']) {
      const r = await runAsync(['scan', project, '--fail-on', failOn, '--markdown', md, '--malicious-advisories', advisories], env);
      assert.equal(r.status, 0, r.stderr);
      assert.match(r.stdout, /^Malicious packages \(3 matches; remove or replace them, the gate does not check them\):$/m);
      assert.match(r.stdout, /^ {2}MAL-2099-0002 nice \(npm:typo-lib\)@3\.1\.0 at node_modules\/nice: Malicious code in typo-lib \(npm\)$/m);
      assert.match(r.stdout, new RegExp(`Gate \\(--fail-on ${failOn}\\): pass`));
      assert.match(readFileSync(md, 'utf8'), /^## Malicious packages\n\n\| Advisory \| Package \| Path \| Summary \|/m);
    }
  }, {});
  // With a P1 finding the gate fails exactly as it does without the option.
  await withRegistry(async (url) => {
    const env = { SCA_TRIAGE_REGISTRY: url };
    const plain = await runAsync(['scan', fixture], env);
    const flagged = await runAsync(['scan', fixture, '--malicious-advisories', advisories], env);
    assert.equal(plain.status, 1);
    assert.equal(flagged.status, 1);
    assert.match(flagged.stdout, /Malicious packages: no installed copy matches the advisories\./);
  });
});
