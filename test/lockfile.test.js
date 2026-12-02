import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { loadProject } from '../src/lockfile.js';
import { triage } from '../src/triage.js';
import { normalizeAdvisories } from '../src/advisories.js';

const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
const advisory = (severity, vulnerableVersions) => ({ ghsa: `GHSA-${vulnerableVersions}`, title: 't', severity, vulnerableVersions, url: 'x', cwe: [], cvss: null });
const lookups = (advisories, versions = {}) => ({
  advisoryLookup: async () => advisories,
  versionLookup: async (name) => versions[name] || [],
});
const summarize = (r) => r.findings.map((f) => `${f.priority} ${f.installedAs}=${f.package}@${f.version} ${f.reachability}`);

test('an aliased package keeps its installed name for reachability and its real name for advisories', async () => {
  const p = loadProject(fixture('alias'));
  const foo = p.installs.find((i) => i.path === 'node_modules/foo');
  assert.equal(foo.name, 'foo');
  assert.equal(foo.realName, 'lodash');
  assert.equal(foo.direct, true);
  assert.deepEqual(p.installs.find((i) => i.name === 'helper').via, ['foo']);

  let asked;
  const r = await triage(fixture('alias'), {
    advisoryLookup: async (installs) => {
      asked = installs.map((i) => i.name).sort();
      return { lodash: [advisory('critical', '<4.17.21')], helper: [advisory('high', '<1.0.1')] };
    },
    versionLookup: async (name) => ({ lodash: ['4.17.21'], helper: ['1.0.1'] })[name] || [],
  });
  assert.deepEqual(asked, ['helper', 'lodash']); // advisories are looked up by registry name
  assert.deepEqual(summarize(r), ['P1 foo=lodash@4.17.20 imported', 'P1 helper=helper@1.0.0 via-imported']);
});

test('dependencies of workspace packages are traced like root dependencies', async () => {
  const p = loadProject(fixture('workspaces'));
  assert.deepEqual(p.workspaces.sort(), ['packages/app', 'packages/tools']);
  const qs = p.installs.find((i) => i.path === 'node_modules/qs');
  assert.deepEqual(qs.via, ['express']);
  assert.deepEqual(qs.requiredBy, ['express']);
  const nested = p.installs.find((i) => i.path === 'packages/tools/node_modules/qs');
  assert.equal(nested.direct, true);
  assert.deepEqual(nested.declaredBy, [{ owner: 'packages/tools', kind: 'prod' }]);

  const r = await triage(fixture('workspaces'), lookups({ qs: [advisory('high', '<5.0.1 || >=6.0.0 <6.1.0')], 'test-lib': [advisory('critical', '<3.1.0')] }, { qs: ['5.0.1', '6.1.0'] }));
  assert.deepEqual(summarize(r), [
    'P1 qs=qs@6.0.0 via-imported', // express is imported by packages/app
    'P2 test-lib=test-lib@3.0.0 test-only', // only packages/app/test loads it
    'P2 qs=qs@5.0.0 not-imported',
  ]);
});

// Loads a project whose `folders` each declare x, and returns which of them count as
// workspaces (the rest are local packages that `npm install --workspace` can't reach).
function workspacesOf(patterns, folders) {
  const dir = mkdtempSync(join(tmpdir(), 'sca-triage-ws-'));
  try {
    const entries = { 'node_modules/x': { version: '1.0.0' } };
    for (const folder of folders) {
      const manifest = { name: 'w', version: '1.0.0', dependencies: { x: '1.0.0' } };
      mkdirSync(join(dir, ...folder.split('/')), { recursive: true });
      writeFileSync(join(dir, ...folder.split('/'), 'package.json'), JSON.stringify(manifest));
      entries[folder] = manifest;
    }
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', workspaces: patterns }));
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app', workspaces: patterns }, ...entries } }));
    const start = performance.now();
    const x = loadProject(dir).installs.find((i) => i.name === 'x');
    return { workspaces: x.declaredBy.filter((d) => !d.local).map((d) => d.owner).sort(), ms: performance.now() - start };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('workspace patterns keep their meaning, and hostile ones cannot make the scan hang', (t) => {
  // Compiled to a regular expression, "a*a*...a*b" backtracked: 16 copies of "a*" took 8 s,
  // and each one more multiplied the time by about 15.
  for (const [pattern, folder, expected] of [
    ['a*'.repeat(16) + 'b', 'a'.repeat(32), []],
    ['a*'.repeat(30) + 'b', 'a'.repeat(60), []],
    ['a*'.repeat(30) + 'a', 'a'.repeat(60), ['a'.repeat(60)]],
    ['a**'.repeat(30) + 'b', 'a'.repeat(60), []],
    ['*a?*[a]**'.repeat(10) + 'b', 'a'.repeat(60), []],
    ['**' + 'a*/'.repeat(10) + 'a*'.repeat(20) + 'b', 'a/'.repeat(10) + 'a'.repeat(40), []],
    ['**a*' + 'a'.repeat(2000) + 'c', 'a'.repeat(100), []],
    ['x' + '/'.repeat(8190) + 'x', 'x', []],
  ]) {
    const { workspaces, ms } = workspacesOf([pattern], [folder]);
    assert.deepEqual(workspaces, expected, pattern.slice(0, 40));
    assert.ok(ms < 1000, `${pattern.slice(0, 40)}... took ${Math.round(ms)} ms`);
  }

  // Matching takes up to about pattern length x folder length steps, so both are capped at 8192
  // characters. Longer stops the scan with exit code 2 instead of stalling it.
  const locked = (patterns, keys) => {
    const dir = mkdtempSync(join(tmpdir(), 'sca-triage-ws-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', workspaces: patterns }));
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, ...Object.fromEntries(keys.map((key) => [key, { version: '1.0.0' }])) } }));
    return dir;
  };
  const pattern = /workspace pattern ".*"\.\.\. is \d+ characters long; the limit is 8192/;
  const folder = /lockfile folder ".*"\.\.\. is \d+ characters long; the limit for folders matched against workspace patterns is 8192/;
  const missing = /missing local package manifest/; // the folder was matched; it just isn't on disk
  assert.deepEqual(workspacesOf(['packages/' + '*'.repeat(8183), '!' + 'x'.repeat(8191)], ['packages/a', 'lib']).workspaces, ['packages/a']);
  const qa = (k) => '**' + 'a/*/'.repeat(k) + 'b'; // whole-folder wildcards: quadratic in the lengths
  const qaKey = (k) => 'a/a/'.repeat(2 * k).slice(0, -1);
  for (const [patterns, keys, expected] of [
    [['packages/' + '*'.repeat(8184)], ['packages/a'], pattern],
    [['packages/*', '!' + 'x'.repeat(8192)], ['packages/a'], pattern],
    [['packages/*'], ['a'.repeat(8192)], missing],
    [['packages/*'], ['a'.repeat(8193)], folder],
    [[qa(16000)], [qaKey(16000)], pattern],
    [[qa(2047)], [qaKey(16000)], folder],
    [[qa(1024)], [qaKey(1024)], missing], // the slowest allowed input of this shape, about 60 ms
  ]) {
    const start = performance.now();
    assert.throws(() => loadProject(locked(patterns, keys)), expected);
    const ms = performance.now() - start;
    assert.ok(ms < 1000, `${patterns[0].slice(0, 40)}... took ${Math.round(ms)} ms`);
  }
  const cli = fileURLToPath(new URL('../bin/sca-triage.js', import.meta.url));
  for (const [dir, expected] of [[locked([qa(16000)], [qaKey(16000)]), pattern], [locked(['packages/*'], ['a'.repeat(8193)]), folder]]) {
    const r = spawnSync(process.execPath, [cli, 'scan', dir], { encoding: 'utf8', env: { ...process.env, SCA_TRIAGE_REGISTRY: 'http://127.0.0.1:9' } });
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, expected);
  }

  // "*" stays inside one folder name, "**" spans folders, "!" excludes, and every other
  // character (".", "+", "?", "[") matches only itself.
  for (const [patterns, folders, expected] of [
    [['packages/*'], ['packages/a', 'packages/b/c', 'lib'], ['packages/a']],
    [['packages/**', '!packages/b'], ['packages/a', 'packages/b', 'packages/c/d', 'lib'], ['packages/a', 'packages/c/d']],
    [['./tools/*/', 'libs/a*'], ['tools/t1', 'tools/t1/deep', 'libs/alpha', 'libs/beta'], ['libs/alpha', 'tools/t1']],
    [['p*k*g*s/*'], ['pkgs/a', 'packages/b', 'pkg/d'], ['packages/b', 'pkgs/a']],
    [['a**b', 'x***'], ['ab', 'a/x/b', 'a/b/c', 'x', 'x/y/z'], ['a/x/b', 'ab', 'x', 'x/y/z']],
    [['l[ab]', 'v1.0', 'c+', 'pkg?'], ['la', 'l[ab]', 'v1x0', 'v1.0', 'c+', 'cc', 'pkgs'], ['c+', 'l[ab]', 'v1.0']],
    // npm counts this folder too; the old regular expression's "**" stopped at a line break.
    ...(process.platform === 'win32' ? [] : [[['packages/**'], ['packages/a\nb'], ['packages/a\nb']]]),
  ]) {
    assert.deepEqual(workspacesOf(patterns, folders).workspaces, expected, JSON.stringify(patterns));
  }
});

test('peer dependencies are part of the dependency graph', async () => {
  const p = loadProject(fixture('peers'));
  assert.deepEqual(p.installs.find((i) => i.name === 'plugin').dependsOn, ['core']);
  const r = await triage(fixture('peers'), lookups({ core: [advisory('critical', '<1.0.1')] }, { core: ['1.0.1'] }));
  assert.deepEqual(summarize(r), ['P1 core=core@1.0.0 via-imported']);
});

test('package names that are Object.prototype properties do not break the scan', async () => {
  // The fixture has node_modules/constructor; advisories come back as a null-prototype object.
  const r = await triage(fixture('peers'), lookups(normalizeAdvisories({})));
  assert.equal(r.findings.length, 0);
  assert.equal(r.packagesScanned, 3);
  const withHit = await triage(fixture('peers'), lookups(normalizeAdvisories({ constructor: [{ vulnerable_versions: '<2.0.0', severity: 'low', title: 't', url: 'u/GHSA-c' }] }), { constructor: ['2.0.0'] }));
  assert.deepEqual(summarize(withHit), ['P3 constructor=constructor@1.0.0 not-imported']);
});

test('each copy records the spec every package that requires it asks for', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-triage-specs-'));
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', dependencies: { a: '1.0.0', b: '^1.0.0' } }));
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: {
      '': { name: 'app', dependencies: { a: '1.0.0', b: '^1.0.0' } },
      'node_modules/a': { version: '1.0.0', dependencies: { b: '1.0.0' }, peerDependencies: { c: '^2.0.0' } },
      'node_modules/b': { version: '1.0.0' },
      'node_modules/c': { version: '2.1.0' },
    } }));
    const b = loadProject(dir).installs.find((i) => i.path === 'node_modules/b');
    assert.deepEqual(b.requiredSpecs, [{ by: 'a', spec: '1.0.0' }]);
    const c = loadProject(dir).installs.find((i) => i.path === 'node_modules/c');
    assert.deepEqual(c.requiredSpecs, [{ by: 'a', spec: '^2.0.0' }]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a bundled copy records the package whose tarball ships it', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-triage-bundled-'));
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', dependencies: { tool: '1.0.0', own: '1.0.0' }, bundleDependencies: ['own'] }));
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: {
      '': { name: 'app', dependencies: { tool: '1.0.0', own: '1.0.0' } },
      'node_modules/tool': { version: '1.0.0', bundleDependencies: ['a'], dependencies: { a: '1.0.0' } },
      'node_modules/tool/node_modules/a': { version: '1.0.0', inBundle: true, dependencies: { b: '1.0.0' } },
      'node_modules/tool/node_modules/a/node_modules/b': { version: '1.0.0', inBundle: true },
      'node_modules/own': { version: '1.0.0', inBundle: true },
    } }));
    const at = (path) => loadProject(dir).installs.find((i) => i.path === path).bundledIn;
    assert.deepEqual(at('node_modules/tool/node_modules/a'), { name: 'tool', version: '1.0.0', path: 'node_modules/tool' });
    assert.deepEqual(at('node_modules/tool/node_modules/a/node_modules/b'), { name: 'tool', version: '1.0.0', path: 'node_modules/tool' });
    assert.equal(at('node_modules/own'), null);   // bundled by the project itself: npm install can change it
    assert.equal(at('node_modules/tool'), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a project with an npm-shrinkwrap.json is refused, since npm installs from it instead of package-lock.json', () => {
  const lock = (x) => JSON.stringify({ lockfileVersion: 3, packages: {
    '': { name: 'app', dependencies: { x: '^1.0.0' } },
    'node_modules/x': { version: x, resolved: `https://registry.npmjs.org/x/-/x-${x}.tgz` },
  } });
  const refused = /npm-shrinkwrap\.json, which npm installs from instead of package-lock\.json/;
  for (const [label, files, expected] of [
    ['package-lock.json only', { 'package-lock.json': lock('1.0.1') }, '1.0.1'],
    ['a clean package-lock.json and a vulnerable npm-shrinkwrap.json', { 'package-lock.json': lock('1.0.1'), 'npm-shrinkwrap.json': lock('1.0.0') }, refused],
    ['identical files', { 'package-lock.json': lock('1.0.1'), 'npm-shrinkwrap.json': lock('1.0.1') }, refused],
    ['npm-shrinkwrap.json only', { 'npm-shrinkwrap.json': lock('1.0.0') }, refused],
  ]) {
    const dir = mkdtempSync(join(tmpdir(), 'sca-triage-shrinkwrap-'));
    try {
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'app', dependencies: { x: '^1.0.0' } }));
      for (const [file, text] of Object.entries(files)) writeFileSync(join(dir, file), text);
      if (expected instanceof RegExp) assert.throws(() => loadProject(dir), expected, label);
      else assert.equal(loadProject(dir).installs.find((i) => i.name === 'x').version, expected, label);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // npm installs every workspace from the root npm-shrinkwrap.json too.
  const dir = mkdtempSync(join(tmpdir(), 'sca-triage-shrinkwrap-'));
  try {
    cpSync(fixture('workspaces'), dir, { recursive: true });
    assert.equal(loadProject(dir).workspaces.length, 2);
    copyFileSync(join(dir, 'package-lock.json'), join(dir, 'npm-shrinkwrap.json'));
    assert.throws(() => loadProject(dir), refused, 'workspace project');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
