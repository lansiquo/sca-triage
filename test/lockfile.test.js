import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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
  ]) {
    assert.deepEqual(workspacesOf(patterns, folders).workspaces, expected, JSON.stringify(patterns));
  }
  // A folder with a line break (npm counts it) was matched here; a control character in a folder now stops
  // the scan before any pattern is matched (sca-triage-pr6-H1).
  if (process.platform !== 'win32') assert.throws(() => workspacesOf(['packages/**'], ['packages/a\nb']), /folder must be plain text/);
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

// npm writes these flags as true or false and these fields as strings. Read as a truth value, "false"
// is true, and a dependency the code loads could rank as development-only. Any other type stops the
// scan (exit code 2), and no generated entry crashes it.
test('lockfile flags must be true or false, and names, versions and resolved values strings', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-triage-flags-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture('project'), dir, { recursive: true });
  const base = readFileSync(join(dir, 'package-lock.json'), 'utf8');
  const withEntry = (edit) => {
    const lock = JSON.parse(base);
    edit(lock.packages['node_modules/web-lib']);
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify(lock));
  };
  const wrong = ['false', 'true', '', 0, 1, null, [], {}];
  for (const flag of ['dev', 'optional', 'peer', 'devOptional', 'inBundle', 'link', 'extraneous']) {
    for (const value of flag === 'link' ? [false] : [true, false]) {
      withEntry((e) => { e[flag] = value; });
      assert.equal(loadProject(dir).installs.find((i) => i.name === 'web-lib').version, '2.0.0', `${flag}: ${value}`);
    }
    for (const value of wrong) {
      withEntry((e) => { e[flag] = value; });
      assert.throws(() => loadProject(dir), new RegExp(`^Error: lockfile entry node_modules/web-lib: ${flag} must be true or false$`), `${flag}: ${JSON.stringify(value)}`);
    }
  }
  for (const field of ['name', 'version', 'resolved']) {
    for (const value of [0, 1, true, false, null, [], {}]) {
      withEntry((e) => { e[field] = value; });
      assert.throws(() => loadProject(dir), new RegExp(`^Error: lockfile entry node_modules/web-lib: ${field} must be a string$`), `${field}: ${JSON.stringify(value)}`);
    }
  }
  // sca-triage-Q3 and sca-triage-pr6-H1: an installed copy's name, a dependency map key and the package names
  // in a lockfile key have npm's own shape (printable ASCII); its version is printable ASCII. A folder, a
  // `resolved` value and a local folder's own name and version may be any text but control or format
  // characters, unpaired surrogates and text Unicode NFC changes. A bin must map command names to files.
  const NAME = 'name must be a package name (printable ASCII, as npm names packages)';
  const PLAIN = 'must be plain text (no control or format characters or unpaired surrogates)';
  // Messages show each invisible character as a visible \uXXXX escape, never raw.
  const shown = (text) => text.replace(/[\p{Cc}\p{Cf}]|\p{Cs}/gu, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  const stops = (message, what, path = 'node_modules/web-lib') => assert.throws(() => loadProject(dir), (err) => err.message === `lockfile entry ${shown(path)}: ${message}`
    && !/[\p{Cc}\p{Cf}]/u.test(err.message) && err.message.isWellFormed(), what);
  for (const [field, values, message] of [
    ['name', ['', ' ', '\t', '\u200b', '\u0000', 'web lib', 'w\u00e9b-lib', '_web', '.web', '@s/.web', '@s/x/y', '@web', 'node_modules', 'Favicon.ico'], NAME],
    ['version', ['', ' ', '2.0.0\u200b', '2.0.0 ', '\u0000', '\uff12.0.0'], 'version must be printable ASCII with no spaces'],
    ['resolved', ['https://registry.npmjs.org/web-lib/-/web-lib-2.0.0.tgz\u200b', 'file:../cafe\u0301\u200d', 'git+https://example.invalid/\u202ex.git'], `resolved ${PLAIN}`],
    ['bin', ['cli.js', ['cli.js'], null, 1, { tool: 1 }, { tool: null }, { '': 'cli.js' }, { 'a/b': 'cli.js' }, { 'to\u200bol': 'cli.js' }], 'bin must map command names to files'],
  ]) {
    for (const value of values) {
      withEntry((e) => { e[field] = value; });
      stops(message, `${field}: ${JSON.stringify(value)}`);
    }
  }
  for (const name of ['Web.Lib-x_y~z', '@scope/web-lib', 'x'.repeat(215), 'web-lib']) {
    withEntry((e) => { e.name = name; });
    assert.equal(loadProject(dir).installs.find((i) => i.name === 'web-lib').realName, name);
  }
  withEntry((e) => { e.bin = { tool: 'cli.js', other: 'bin/other.js' }; });
  assert.deepEqual(loadProject(dir).installs.find((i) => i.name === 'web-lib').bins, ['tool', 'other']);
  const withLock = (edit) => {
    const lock = JSON.parse(base);
    edit(lock.packages, lock);
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify(lock));
  };
  // Keys: each package name after node_modules/ has npm's shape; the folder before it is plain text.
  const COPY = 'path must be a folder, then node_modules/<package name> for each installed copy';
  for (const [key, message] of [['node_modules/web-lib\u200b', COPY], ['node_modules/\u200b', COPY], ['node_modules/@s\u200b/x', COPY],
    ['node_modules/web-lib/node_modules/\u202ex', COPY], ['node_modules/@s', COPY], ['node_modules/a/b', COPY], ['x_node_modules/web-lib', COPY],
    ['packages/caf\u200b', `folder ${PLAIN}`], ['packages/a\u0000b', `folder ${PLAIN}`], ['packages/\u202eapp', `folder ${PLAIN}`],
    ['packages/cafe\u0301\u200d', `folder ${PLAIN}`], ['packages/\ud800/node_modules/x', `folder ${PLAIN}`]]) {
    withLock((packages) => { packages[key] = { version: '1.0.0' }; });
    stops(message, key, key);
  }
  withLock((packages) => { packages['packages/\u202eapp'] = { version: '1.0.0' }; });
  assert.throws(() => loadProject(dir), (err) => err.message.startsWith('lockfile entry packages/\\u202eapp: folder') && !err.message.includes('\u202e'));
  withLock((packages) => { packages['node_modules/web-lib\u200b'] = { version: '1.0.0' }; });
  assert.throws(() => loadProject(dir), (err) => err.message.startsWith('lockfile entry node_modules/web-lib\\u200b: path') && !err.message.includes('\u200b'));
  // Dependency map keys are package names, in package-lock.json and package.json alike.
  withLock((packages) => { packages['node_modules/web-lib'].dependencies['parser\u200b'] = '^1.0.0'; });
  assert.throws(() => loadProject(dir), (err) => err.message === 'lockfile entry node_modules/web-lib.dependencies: "parser\\u200b" is not a package name (printable ASCII, as npm names packages)');
  // A linked folder outside the project that is not a workspace is checked by its own name and version, so
  // both are advisory lookup keys: printable ASCII, and the name may hold spaces between other characters
  // ("My Lib", as npm copies it). A printable version that is not semver is skipped with a warning, as before.
  // Invisible text or a blank name is refused first, as for any folder; each message shows the text escaped.
  const LOOKUP_NAME = 'must be printable ASCII (spaces allowed only between other characters)';
  const outside = (fields) => withLock((packages) => {
    packages['node_modules/shared'] = { resolved: '../shared', link: true };
    packages['../shared'] = { version: '1.0.0', ...fields };
  });
  for (const fields of [{ name: 'My Lib' }, { name: 'shared' }, { version: 'not-semver' }]) {
    outside(fields);
    assert.ok(loadProject(dir), JSON.stringify(fields));
  }
  for (const [fields, message] of [[{ name: 'caf\u00e9' }, `name "caf\\u00e9" ${LOOKUP_NAME}`], [{ name: 'cafe\u0301' }, `name "cafe\\u0301" ${LOOKUP_NAME}`],
    [{ name: ' My Lib' }, `name " My Lib" ${LOOKUP_NAME}`], [{ name: 'x\u00a0' }, `name "x\\u00a0" ${LOOKUP_NAME}`],
    [{ version: 'not a version' }, 'version "not a version" must be printable ASCII with no spaces'],
    [{ version: '1.0.0\u2028' }, 'version "1.0.0\\u2028" must be printable ASCII with no spaces'],
    [{ name: 'shared\u200b' }, `name "shared\\u200b" ${PLAIN}`], [{ name: ' ' }, 'name " " must not be blank'],
    [{ version: '1.0.0\u0000' }, `version "1.0.0\\u0000" ${PLAIN}`], [{ name: 'cafe\u0301\u200d' }, `name "cafe\\u0301\\u200d" ${PLAIN}`]]) {
    outside(fields);
    stops(message, JSON.stringify(fields), '../shared');
  }
  // The root's name and version decide nothing (no advisory lookup, comparison or skip reads them).
  for (const root of [{ name: 'My App' }, { name: 'app\u200b' }, { version: 'not a version' }, { name: '' }]) {
    withLock((packages) => { Object.assign(packages[''], root); });
    assert.ok(loadProject(dir), JSON.stringify(root));
  }
  const withRoot = (workspaces) => withLock((packages) => { packages[''].workspaces = workspaces; });
  for (const value of ['packages/*', [1], ['packages/*', null], {}, { packages: 'packages/*' }, null, 1]) {
    withRoot(value);
    assert.throws(() => loadProject(dir), /^Error: lockfile entry \(root\): workspaces must be a list of folder patterns$/, JSON.stringify(value));
  }
  for (const value of [[], ['packages/*', '!packages/x'], { packages: ['packages/*'], nohoist: ['**/x'] }]) {
    withRoot(value);
    assert.equal(loadProject(dir).installs.find((i) => i.name === 'web-lib').version, '2.0.0', JSON.stringify(value));
  }
  // Generated entries: every combination of flag values, fields and links loads or stops with a
  // message, never a TypeError.
  let seed = 1;
  const pick = (list) => list[(seed = (seed * 48271) % 2147483647) % list.length];
  const values = [true, false, undefined, 'false', 0, null, {}, [], 'node_modules/web-lib', '', ' ', '\u200b', '\ud800', '..', 'src', 'node_modules/parser', { tool: 'cli.js' }];
  for (let i = 0; i < 500; i++) {
    withEntry((e) => {
      for (const field of ['dev', 'optional', 'peer', 'devOptional', 'inBundle', 'link', 'extraneous', 'name', 'version', 'resolved', 'bin']) {
        const value = pick(values);
        if (value === undefined) delete e[field];
        else e[field] = value;
      }
    });
    try {
      loadProject(dir);
    } catch (err) {
      assert.ok(!(err instanceof TypeError || err instanceof RangeError), `${err.stack}\n${readFileSync(join(dir, 'package-lock.json'), 'utf8')}`);
    }
  }
});

// A "file:" dependency installs its folder under the dependency's name, so its name and version
// stand in for a registry package and are checked like one. Workspaces are the project's own packages.
test('a linked file: folder is checked by its name and version; a workspace is not', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-triage-link-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const files = {
    'package.json': { name: 'app', workspaces: ['packages/*'], dependencies: { a: 'file:./vendor/a', b: 'file:./vendor/b', ws: '*' } },
    'vendor/a/package.json': { name: 'real-a', version: '1.2.3' },
    'vendor/b/package.json': { name: 'b' },
    'packages/ws/package.json': { name: 'ws', version: '4.5.6' },
    'package-lock.json': { lockfileVersion: 3, packages: {
      '': { name: 'app', dependencies: { a: 'file:./vendor/a', b: 'file:./vendor/b', ws: '*' } },
      'node_modules/a': { resolved: 'vendor/a', link: true }, 'vendor/a': { name: 'real-a', version: '1.2.3' },
      'node_modules/b': { resolved: 'vendor/b', link: true }, 'vendor/b': { name: 'b' },
      'node_modules/ws': { resolved: 'packages/ws', link: true }, 'packages/ws': { name: 'ws', version: '4.5.6' },
    } },
  };
  for (const [file, value] of Object.entries(files)) {
    mkdirSync(join(dir, ...file.split('/').slice(0, -1)), { recursive: true });
    writeFileSync(join(dir, ...file.split('/')), JSON.stringify(value));
  }
  const project = loadProject(dir);
  assert.deepEqual(project.installs.map((i) => `${i.name}=${i.realName}@${i.version} ${i.path} direct=${i.direct}`), ['a=real-a@1.2.3 vendor/a direct=true']);
  assert.equal(project.resolveDependency('src', 'a'), project.installs[0]);
  assert.deepEqual(project.warnings, ['node_modules/b links to vendor/b, which has no version, so it was not checked for advisories']);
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

test('a project without package-lock.json, or with a link entry that has no usable target, is refused rather than scanned as empty', (t) => {
  const root = { name: 'app', version: '1.0.0', dependencies: { x: '^1.0.0' } };
  const lock = (packages) => JSON.stringify({ lockfileVersion: 3, packages: { '': root, ...packages } });
  const target = { version: '1.0.0' };
  for (const [label, packages, expected] of [
    ['no lockfile', null, /no package-lock\.json in .* \(run "npm install --package-lock-only" first\)/],
    ['link with no resolved', { 'node_modules/x': { link: true } }, /lockfile link node_modules\/x has an unsupported or missing target/],
    ['link to an entry that does not exist', { 'node_modules/x': { link: true, resolved: 'libs/x' } }, /unsupported or missing target/],
    ['link to another link', { 'node_modules/x': { link: true, resolved: 'node_modules/y' }, 'node_modules/y': { link: true, resolved: 'libs/y' }, 'libs/y': target }, /unsupported or missing target/],
    ['link whose resolved value is not a string', { 'node_modules/x': { link: true, resolved: 7 }, '7': target }, /lockfile entry node_modules\/x|must be a string/],
  ]) {
    const dir = mkdtempSync(join(tmpdir(), 'sca-triage-link-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    writeFileSync(join(dir, 'package.json'), JSON.stringify(root));
    if (packages) writeFileSync(join(dir, 'package-lock.json'), lock(packages));
    assert.throws(() => loadProject(dir), expected, label);
  }
});
