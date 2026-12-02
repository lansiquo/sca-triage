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
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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

// The default gate (--fail-on P1) must fail whenever Node loads the vulnerable package, however
// the load is written; each control is the same load written the ordinary way.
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
    'an extensionless package.json main': { 'src/index.js': '', 'package.json': JSON.stringify({ name: 'fixture-project', version: '1.0.0', private: true, main: 'app', dependencies: { 'web-lib': '2.0.0', 'unused-lib': '1.0.0' }, devDependencies: { 'test-lib': '3.0.0' } }), 'app': "require('web-lib');\n" },
  };
  await withRegistry(async (url) => {
    for (const [label, files] of Object.entries(cases)) {
      const dir = mkdtempSync(join(tmpdir(), 'sca-load-'));
      t.after(() => rmSync(dir, { recursive: true, force: true }));
      cpSync(fixture, dir, { recursive: true });
      for (const [file, text] of Object.entries(files)) {
        mkdirSync(join(dir, ...file.split('/').slice(0, -1)), { recursive: true });
        writeFileSync(join(dir, ...file.split('/')), text);
      }
      const r = await runAsync(['scan', dir], { SCA_TRIAGE_REGISTRY: url });
      assert.equal(r.status, 1, `${label}: ${r.stdout}${r.stderr}`);
      assert.match(r.stdout, /\[P1\] web-lib@2\.0\.0/, label);
      assert.match(r.stdout, /Gate \(--fail-on P1\): FAIL/, label);
    }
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
    ...['plan', 'fix'].flatMap((cmd) => [
      [[cmd, missing, '--sbom', 'x'], new RegExp(`${cmd} does not support option sbom`)],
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

test('--help lists --sbom and --malicious-advisories', () => {
  const r = run('--help');
  assert.match(r.stdout, /scan \[dir\][^\n]*\n\s+\[--sbom <file>\] \[--malicious-advisories <dir>\]/);
});

// scannedAt is the only field that differs between two runs of the same scan.
const sameRun = (json) => JSON.stringify({ ...JSON.parse(json), scannedAt: 'x' });

test('scan --sbom writes a CycloneDX SBOM and changes neither the exit status nor the other output', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-sbom-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture, join(dir, 'app'), { recursive: true });
  const app = join(dir, 'app');
  await withRegistry(async (url) => {
    const env = { SCA_TRIAGE_REGISTRY: url };
    const statuses = [];
    for (const extra of [[], ['--json'], ['--fail-on', 'none']]) {
      const sbom = join(dir, `sbom${extra.join('')}.json`);
      const plain = await runAsync(['scan', app, ...extra], env);
      const withSbom = await runAsync(['scan', app, ...extra, '--sbom', sbom], env);
      assert.equal(withSbom.status, plain.status, withSbom.stderr);
      statuses.push(withSbom.status);
      assert.equal(withSbom.stderr, plain.stderr);
      if (extra[0] === '--json') assert.equal(sameRun(withSbom.stdout), sameRun(plain.stdout));
      else assert.equal(withSbom.stdout, plain.stdout);
      const bom = JSON.parse(readFileSync(sbom, 'utf8'));
      assert.equal(bom.bomFormat, 'CycloneDX');
      assert.equal(bom.specVersion, '1.5');
      assert.equal(bom.components.length, 5);
      assert.equal(bom.metadata.tools.components[0].version, JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
    }
    assert.deepEqual(statuses, [1, 1, 0]); // the gate fails at P1 and passes with none, with or without --sbom
  });
});

// A scan that fails writes no SBOM: a missing file can't be mistaken for a clean one.
test('scan exits 2 and writes no SBOM when the scan fails', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-sbom-fail-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture, join(dir, 'app'), { recursive: true });
  const bad = join(dir, 'bad-lock');
  cpSync(fixture, bad, { recursive: true });
  const lock = JSON.parse(readFileSync(join(bad, 'package-lock.json'), 'utf8'));
  lock.packages['node_modules/../../etc'] = { version: '1.0.0' };
  writeFileSync(join(bad, 'package-lock.json'), JSON.stringify(lock));
  const sbom = join(dir, 'sbom.json');
  // A malformed registry response, an unsupported lockfile path, a bad advisory folder.
  const malformed = await withRegistry((url) => runAsync(['scan', join(dir, 'app'), '--sbom', sbom], { SCA_TRIAGE_REGISTRY: url }), []);
  assert.equal(malformed.status, 2);
  assert.match(malformed.stderr, /advisory response/);
  const badPath = run('scan', bad, '--sbom', sbom);
  assert.equal(badPath.status, 2);
  assert.match(badPath.stderr, /unsupported lockfile path/);
  const badAdvisories = run('scan', join(dir, 'app'), '--sbom', sbom, '--malicious-advisories', join(dir, 'missing'));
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
    const r = run('scan', join(dir, 'app'), '--sbom', sbom, '--malicious-advisories', folder);
    assert.equal(r.status, 2, name);
    assert.match(r.stderr, message);
    hostile.push(r);
  }
  for (const r of [malformed, badPath, badAdvisories, ...hostile]) {
    assert.doesNotMatch(r.stderr, /\n\s+at |[\u0000-\u0009\u000b-\u001f]/); // no stack trace, no raw control characters
  }
  assert.equal(existsSync(sbom), false);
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
