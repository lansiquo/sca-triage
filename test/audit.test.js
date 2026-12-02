import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { loadProject } from '../src/lockfile.js';
import { findImports } from '../src/reachability.js';
import { triage } from '../src/triage.js';
import { planFixes, applyOverrides, applyFixes } from '../src/fix.js';

const cli = fileURLToPath(new URL('../bin/sca-triage.js', import.meta.url));
const json = (file, value) => { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, JSON.stringify(value)); };
function project(t, pkg = { dependencies: { x: '1.0.0' } }, entries = { 'node_modules/x': { version: '1.0.0' } }) {
  const dir = mkdtempSync(join(tmpdir(), 'sca-audit-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  json(join(dir, 'package.json'), { name: 'audit-fixture', version: '1.0.0', ...pkg });
  json(join(dir, 'package-lock.json'), { lockfileVersion: 3, packages: { '': pkg, ...entries } });
  return dir;
}
const advisory = { ghsa: 'G-test', severity: 'high', vulnerableVersions: '<1.0.1' };
const lookups = { advisoryLookup: async () => ({ x: [advisory] }), versionLookup: async () => ['1.0.1'] };
const finding = (values = {}) => ({ package: 'x', installedAs: 'x', version: '1.0.0', path: 'node_modules/x',
  direct: false, declaredBy: [], requiredBy: [], copiesInstalled: 2, priority: 'P1', fix: { target: '1.0.1' }, ...values });

async function registry(t, response) {
  const server = createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(response(req))); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => server.close(r)));
  return `http://127.0.0.1:${server.address().port}`;
}
function run(args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { env: { ...process.env, ...env } });
    let stdout = '', stderr = '';
    child.stdout.on('data', (d) => { stdout += d; }); child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', reject); child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('F03: two versions of one parent that need different targets are left for a manual upgrade', () => {
  // npm 10 does not reliably apply "parent@version" keys, and one "parent" key can hold one version.
  const result = { findings: [
    finding({ path: 'node_modules/a/node_modules/x', requiredEdges: [{ by: 'parent', version: '1.0.0', path: 'node_modules/a', spec: '1.0.0' }] }),
    finding({ version: '2.0.0', path: 'node_modules/b/node_modules/x', requiredEdges: [{ by: 'parent', version: '2.0.0', path: 'node_modules/b', spec: '2.0.0' }], fix: { target: '2.0.1' } }),
  ] };
  const plan = planFixes(result);
  assert.deepEqual(plan.actions, []);
  assert.deepEqual(plan.manual.map((m) => m.reason), Array(2).fill('the override "parent" > "x" would need several versions (1.0.1, 2.0.1)'));
  // Entries that can't be told apart are refused, never last-one-wins.
  assert.throws(() => applyOverrides({}, [{ overrides: [{ scope: 'p', name: 'x', spec: '1.0.1' }] }, { overrides: [{ scope: 'p', name: 'x', spec: '2.0.1' }] }]), /conflicting/);
});

test('F04: identical workspace aliases retain distinct registry identities', () => {
  const plan = planFixes({ findings: ['alpha', 'beta'].map((packageName, i) => finding({
    package: packageName, installedAs: 'foo', path: `packages/${i}/node_modules/foo`, direct: true,
    declaredBy: [{ owner: `packages/${i}`, kind: 'prod' }],
  })) });
  assert.deepEqual(plan.actions.map((a) => [a.spec, a.pins[0].owner, a.overrides]), [
    ['npm:alpha@1.0.1', 'packages/0', []], ['npm:beta@1.0.1', 'packages/1', []],
  ]);
});

test('F06: malformed and incomplete inventories fail, absent optional dependencies remain valid', (t) => {
  const dir = project(t);
  for (const lock of [
    { lockfileVersion: 3, packages: [] }, { lockfileVersion: 3, packages: { '': {} } },
    { lockfileVersion: 1, packages: { '': {} } }, { lockfileVersion: 3, packages: { '': {}, 'node_modules/x': {} } },
    { lockfileVersion: 3, packages: { '': {}, 'node_modules/x': { version: 123 } } },
    { lockfileVersion: 3, packages: { '': {}, 'node_modules/x': { version: '1.0.0', dependencies: { missing: '*' } } } },
  ]) { json(join(dir, 'package-lock.json'), lock); assert.throws(() => loadProject(dir), /lockfile|lockfile entry/); }
  const optional = project(t, { optionalDependencies: { absent: '*' }, peerDependencies: { peer: '*' }, peerDependenciesMeta: { peer: { optional: true } } }, {});
  assert.equal(loadProject(optional).installs.length, 0);
});

test('lockfiles npm really writes still load: skipped peers, outside file: folders, empty specs, build metadata, a git dependency with no version', (t) => {
  // npm leaves peers out with legacy-peer-deps, and a file: folder outside the project gets no installs.
  const peers = project(t, { dependencies: { a: '1.0.0' } }, { 'node_modules/a': { version: '1.0.0', peerDependencies: { p: '^1.0.0' } } });
  assert.equal(loadProject(peers).installs.length, 1);
  const linked = project(t, { dependencies: { shared: 'file:../shared' } }, {
    '../shared': { version: '1.0.0', dependencies: { c: '1.0.0' } }, 'node_modules/shared': { resolved: '../shared', link: true },
  });
  assert.equal(loadProject(linked).installs.length, 0);
  const tgz = (file) => `https://registry.npmjs.org/x/-/${file}.tgz`;
  const any = project(t, { dependencies: { x: '' } }, { 'node_modules/x': { version: '1.0.0', resolved: tgz('x-1.0.0'), dependencies: { y: '' } }, 'node_modules/y': { version: '1.0.0' } });
  assert.equal(loadProject(any).installs.length, 2);
  const build = project(t, { dependencies: { x: '1.0.0' } }, { 'node_modules/x': { version: '1.0.0+build.5', resolved: tgz('x-1.0.0') } });
  assert.equal(loadProject(build).installs[0].version, '1.0.0+build.5');
  // Not from the registry and no version: it can't be matched to advisories, so it is skipped with a warning.
  const git = project(t, { dependencies: { a: '1.0.0' } }, { 'node_modules/a': { version: '1.0.0', dependencies: { g: 'github:o/r' } },
    'node_modules/g': { resolved: 'git+ssh://git@github.com/o/r.git#0123456789abcdef0123456789abcdef01234567' } });
  const loaded = loadProject(git);
  assert.deepEqual(loaded.installs.map((i) => i.name), ['a']);
  assert.match(loaded.warnings[0], /node_modules\/g has no version/);
  // The same for the other forms npm writes: git, file: and URL sources, and a version npm copied
  // unchanged from a git dependency's package.json.
  for (const entry of [{ resolved: 'git+file:///repo/g#0123456789abcdef0123456789abcdef01234567' },
    { resolved: 'git://example.com/g.git#0123456789abcdef0123456789abcdef01234567' }, { resolved: 'file:../g.tgz' },
    { resolved: 'https://example.com/g.tgz' }, { version: '1.0', resolved: 'git+https://example.com/g.git#0123456789abcdef0123456789abcdef01234567' }]) {
    assert.match(loadProject(project(t, { dependencies: { g: '*' } }, { 'node_modules/g': entry })).warnings[0], /node_modules\/g has no version/);
  }
  // From the registry and no version stays an error: npm would install it unscanned. So does a
  // "resolved" that is a registry spec instead of a git, file: or URL source.
  for (const entry of [{ resolved: tgz('x-1.0.0') }, { version: '=1.0.0', resolved: 'npm:x@1.0.0' }, { resolved: 'npm:x@1.0.0' },
    { version: 'latest', resolved: 'npm:x@latest' }, { resolved: 'x@1.0.0' }, { resolved: '' }]) {
    assert.throws(() => loadProject(project(t, { dependencies: { x: '1.0.0' } }, { 'node_modules/x': entry })), /invalid or missing version/);
  }
});

test('a local file: package that is not a workspace gets a manual upgrade, not `npm install --workspace`', async (t) => {
  // "lib" declares x; "packages/ws" is a real workspace and declares it too.
  const dir = project(t, { workspaces: ['packages/*'], dependencies: { lib: 'file:./lib' } }, {
    lib: { version: '1.0.0', dependencies: { x: '1.0.0' } }, 'node_modules/lib': { resolved: 'lib', link: true },
    'packages/ws': { version: '1.0.0', dependencies: { x: '1.0.0' } }, 'node_modules/ws': { resolved: 'packages/ws', link: true },
    'node_modules/x': { version: '1.0.0' },
  });
  json(join(dir, 'lib/package.json'), { name: 'lib', version: '1.0.0', dependencies: { x: '1.0.0' } });
  json(join(dir, 'packages/ws/package.json'), { name: 'ws', version: '1.0.0', dependencies: { x: '1.0.0' } });
  const x = loadProject(dir).installs.find((i) => i.name === 'x');
  assert.deepEqual(x.declaredBy, [{ owner: 'lib', kind: 'prod', local: true }, { owner: 'packages/ws', kind: 'prod' }]);
  const plan = planFixes(await triage(dir, lookups));
  assert.deepEqual(plan.actions, []);
  assert.match(plan.manual[0].reason, /declared in lib\/package\.json, a local package that is not a workspace/);
});

test('imports through a dependency with no version still reach what it depends on', async (t) => {
  const dir = project(t, { dependencies: { g: 'github:o/r' } }, {
    'node_modules/g': { resolved: 'git+ssh://git@github.com/o/r.git#0123456789abcdef0123456789abcdef01234567', dependencies: { x: '1.0.0' } },
    'node_modules/x': { version: '1.0.0' },
  });
  writeFileSync(join(dir, 'index.js'), "require('g');\n");
  const result = await triage(dir, lookups);
  assert.deepEqual(result.findings.map((f) => [f.package, f.reachability, f.priority]), [['x', 'via-imported', 'P1']]);
  assert.match(result.warnings[0], /node_modules\/g has no version/);
});

test('an entry whose name or version is not what its registry tarball contains is rejected', (t) => {
  const tgz = 'https://registry.npmjs.org/x/-/x-1.0.0.tgz';
  for (const entry of [{ version: '1.0.1', resolved: tgz }, { name: 'not-x', version: '1.0.0', resolved: tgz }]) {
    assert.throws(() => loadProject(project(t, { dependencies: { x: '1.0.0' } }, { 'node_modules/x': entry })), /but npm installs/);
  }
  const scoped = { name: '@s/real', version: '2.0.0', resolved: 'https://registry.npmjs.org/@s/real/-/real-2.0.0.tgz' };
  assert.equal(loadProject(project(t, { dependencies: { x: 'npm:@s/real@2.0.0' } }, { 'node_modules/x': scoped })).installs[0].realName, '@s/real');
});

test('F08 and F15: long declarations and dense imports retain evidence within bounded processing time', (t) => {
  const dir = project(t);
  const names = Array.from({ length: 1200 }, (_, i) => `identifier${i}`).join(', ');
  writeFileSync(join(dir, 'long.js'), `import { ${names} } from 'x';\nexport { ${names} } from 'y';`);
  const count = 32_000;
  writeFileSync(join(dir, 'dense.js'), "require('dense');\n".repeat(count));
  const start = performance.now(); const imports = findImports(dir);
  assert.ok(performance.now() - start < 5000, 'dense scanning must not repeatedly scan prior text/evidence');
  assert.deepEqual(imports.get('x').runtime, ['long.js:1']); assert.deepEqual(imports.get('y').runtime, ['long.js:2']);
  assert.equal(imports.get('dense').runtime.length, count);
  assert.equal(imports.get('dense').runtime.at(-1), `dense.js:${count}`);
});

test('F09: a large JSON scan drains completely through a pipe', async (t) => {
  const count = 1200, entries = {};
  for (let i = 0; i < count; i++) entries[`node_modules/holder${i}/node_modules/x`] = { version: '1.0.0' };
  const dir = project(t, {}, entries);
  const url = await registry(t, (req) => req.method === 'POST' ? { x: [{ severity: 'high', vulnerable_versions: '<1.0.1', title: 'x'.repeat(300) }] } : { versions: { '1.0.1': {} } });
  const r = await run(['scan', dir, '--json', '--fail-on', 'none'], { SCA_TRIAGE_REGISTRY: url });
  assert.equal(r.code, 0, r.stderr); assert.ok(r.stdout.length > 500_000);
  assert.equal(JSON.parse(r.stdout).findings.length, count);
});

test('F10: post-install rescan failure preserves changes and complete recovery evidence', async (t) => {
  const dir = project(t), evidence = join(dir, 'evidence');
  let queries = 0;
  const failing = { ...lookups, advisoryLookup: async () => { if (++queries > 2) throw new Error('registry unavailable'); return { x: [advisory] }; } };
  const exec = (_cmd, args) => {
    if (args[0] === 'install') {
      for (const file of ['package.json', 'package-lock.json']) writeFileSync(join(dir, file), readFileSync(join(dir, file), 'utf8').replaceAll('1.0.0', '1.0.1'));
    }
    return { code: 0, output: 'installed' };
  };
  await assert.rejects(applyFixes(dir, { lookups: failing, exec, evidenceDir: evidence, runTests: false }), /Applied changes were preserved/);
  assert.equal(JSON.parse(readFileSync(join(dir, 'package.json'))).dependencies.x, '1.0.1');
  assert.equal(JSON.parse(readFileSync(join(evidence, 'before/package.json'))).dependencies.x, '1.0.0');
  assert.equal(JSON.parse(readFileSync(join(evidence, 'after/package.json'))).dependencies.x, '1.0.1');
  assert.match(readFileSync(join(evidence, 'REPORT.md'), 'utf8'), /Verification FAILED: applied changes preserved/);
  assert.match(readFileSync(join(evidence, 'commands.txt'), 'utf8'), /installed/);
  assert.equal(existsSync(join(evidence, 'after.json')), false);
});

test('F11: successful tests producing more than 1 MiB are not terminated by output capture', async (t) => {
  const dir = project(t, { scripts: { test: 'node noisy.cjs' } }, {}), evidence = join(dir, 'evidence');
  writeFileSync(join(dir, 'noisy.cjs'), "process.stdout.write('A'.repeat(2 * 1024 * 1024)); process.stderr.write('diagnostic');");
  const r = await applyFixes(dir, { evidenceDir: evidence, lookups: { advisoryLookup: async () => ({}) } });
  assert.equal(r.tests.passed, true); assert.equal(r.testsBefore.passed, true);
  assert.ok(readFileSync(join(evidence, 'tests.after.txt')).length > 2 * 1024 * 1024);
});

test('F12: SBOM JSON excludes stderr; invalid JSON is reported instead of saved', async (t) => {
  for (const valid of [true, false]) {
    const dir = project(t, {}, {}), evidence = join(dir, 'evidence');
    const stdout = valid ? '{"bomFormat":"CycloneDX"}' : '{broken';
    const r = await applyFixes(dir, { runTests: false, evidenceDir: evidence, lookups: { advisoryLookup: async () => ({}) },
      exec: () => ({ code: 0, stdout, stderr: 'npm WARN diagnostic', output: stdout + 'npm WARN diagnostic' }) });
    const file = join(evidence, 'sbom.cdx.json');
    assert.equal(existsSync(file), valid);
    assert.equal(readFileSync(join(evidence, 'sbom.stderr.txt'), 'utf8'), 'npm WARN diagnostic');
    if (valid) assert.equal(JSON.parse(readFileSync(file)).bomFormat, 'CycloneDX');
    else assert.match(r.verificationWarnings.join(), /SBOM unavailable/);
  }
});

test('F13: importing a hoisted transitive package reaches its descendants', async (t) => {
  const dir = project(t, { dependencies: { outer: '1.0.0' } }, {
    'node_modules/outer': { version: '1.0.0', dependencies: { inner: '1.0.0' } },
    'node_modules/inner': { version: '1.0.0', dependencies: { x: '1.0.0' } }, 'node_modules/x': { version: '1.0.0' },
  });
  writeFileSync(join(dir, 'index.js'), "require('inner');");
  const r = await triage(dir, lookups);
  assert.equal(r.findings[0].priority, 'P1'); assert.equal(r.findings[0].reachability, 'via-imported');
  assert.match(r.findings[0].evidence[0], /via inner/);
});

test('a production dependency named in a string counts as loaded; a dev-only package loaded only by a config file does not', async (t) => {
  const dir = project(t, { dependencies: { ejs: '1.0.0', pug: '1.0.0' }, devDependencies: { vite: '1.0.0', devstr: '1.0.0' } }, {
    'node_modules/ejs': { version: '1.0.0' }, 'node_modules/pug': { version: '1.0.0' },
    'node_modules/vite': { version: '1.0.0', dev: true }, 'node_modules/devstr': { version: '1.0.0', dev: true },
  });
  writeFileSync(join(dir, 'server.js'), "app.set('view engine', 'ejs');\nconst label = 'devstr';\n");
  writeFileSync(join(dir, 'vite.config.js'), "import { defineConfig } from 'vite';\n");
  writeFileSync(join(dir, 'app.config.js'), "module.exports = require('pug');\n"); // a production package: runtime code
  const high = { ghsa: 'G-test', severity: 'high', vulnerableVersions: '<1.0.1' };
  const r = await triage(dir, { advisoryLookup: async () => ({ ejs: [high], pug: [high], vite: [high], devstr: [high] }), versionLookup: async () => ['1.0.1'] });
  assert.deepEqual(r.findings.map((f) => [f.package, f.reachability, f.priority, f.evidence.join()]).sort(), [
    ['devstr', 'not-imported', 'P2', ''], ['ejs', 'named', 'P1', 'server.js:1'],
    ['pug', 'imported', 'P1', 'app.config.js:1'], ['vite', 'config-only', 'P2', 'vite.config.js:1'],
  ]);
});

test('F14: one workspace cannot lend import evidence to another installed copy', async (t) => {
  const dir = project(t, { workspaces: ['packages/*'] }, {
    'packages/a': { name: 'a', dependencies: { x: '1.0.1' } }, 'packages/b': { name: 'b', dependencies: { x: '1.0.0' } },
    'node_modules/a': { link: true, resolved: 'packages/a' }, 'node_modules/b': { link: true, resolved: 'packages/b' },
    'packages/a/node_modules/x': { version: '1.0.1' }, 'packages/b/node_modules/x': { version: '1.0.0' },
  });
  for (const name of ['a', 'b']) json(join(dir, `packages/${name}/package.json`), { name, dependencies: { x: name === 'a' ? '1.0.1' : '1.0.0' } });
  mkdirSync(join(dir, 'packages/a/src'), { recursive: true }); writeFileSync(join(dir, 'packages/a/src/index.js'), "require('x');");
  const r = await triage(dir, lookups);
  assert.equal(r.findings[0].priority, 'P2'); assert.equal(r.findings[0].reachability, 'not-imported');
  assert.deepEqual(r.findings[0].evidence, []);
});

test('F16: registry error text cannot inject terminal controls', async (t) => {
  const dir = project(t);
  const url = await registry(t, () => ({ '\u001b[2Jpoison': {} }));
  const r = await run(['scan', dir], { SCA_TRIAGE_REGISTRY: url });
  assert.equal(r.code, 2); assert.doesNotMatch(r.stderr, /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/);
  assert.match(r.stderr, /advisory response/);
});

test('override coverage rejects an unrelated safe copy on a different release line', () => {
  const selected = finding({ copiesInstalled: 2, requiredEdges: [{ by: 'parent', version: '1.0.0', path: 'node_modules/parent', spec: '1.0.0' }] });
  const inventory = [
    { name: 'parent', realName: 'parent', version: '1.0.0', path: 'node_modules/parent', dependencyPaths: ['node_modules/x', 'node_modules/helper'] },
    { name: 'helper', realName: 'helper', version: '1.0.0', path: 'node_modules/helper', dependencyPaths: ['node_modules/helper/node_modules/x'] },
    { name: 'x', realName: 'x', version: '1.0.0', path: 'node_modules/x', dependencyPaths: [] },
    { name: 'x', realName: 'x', version: '2.0.1', path: 'node_modules/helper/node_modules/x', dependencyPaths: [] },
  ];
  const plan = planFixes({ findings: [selected], inventory });
  assert.deepEqual(plan.actions, []);
  assert.match(plan.manual[0].reason, /"parent" > "x" would also change x@2\.0\.1 at node_modules\/helper\/node_modules\/x/);
});
