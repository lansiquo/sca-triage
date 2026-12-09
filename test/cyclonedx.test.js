import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { triage } from '../src/triage.js';
import { toCycloneDx, toVex, purl } from '../src/cyclonedx.js';
import { REACHABILITY_RANK } from '../src/reachability.js';

const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
const offline = { advisoryLookup: async () => ({}), versionLookup: async () => [] };
const sbomOf = async (dir) => {
  const result = await triage(dir, offline);
  return { result, bom: toCycloneDx(result, '0.0.0-test') };
};

// Every document a test builds goes through this: a bom-ref names exactly one installed copy.
function assertUniqueRefs(bom) {
  const refs = bom.components.map((c) => c['bom-ref']);
  assert.equal(new Set(refs).size, refs.length, `duplicate bom-ref in ${JSON.stringify(refs)}`);
}

test('the SBOM is CycloneDX 1.5 with one component per installed copy in the inventory', async () => {
  const { result, bom } = await sbomOf(fixture('project'));
  assertUniqueRefs(bom);
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.5');
  assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
  assert.equal(bom.metadata.tools.components[0].name, 'sca-triage');
  const copies = result.inventory.filter((i) => i.path.includes('node_modules/'));
  assert.equal(copies.length, 5);
  assert.deepEqual(
    bom.components.map((c) => [c['bom-ref'], c.name, c.version, c.purl]),
    copies.map((i) => [i.path, i.realName, i.version, `pkg:npm/${i.realName}@${i.version}`]),
  );
  // No licence, hash or supplier fields.
  assert.ok(bom.components.every((c) => Object.keys(c).join() === 'type,bom-ref,name,version,purl'));
  // Two copies of parser (1.0.0 and the nested 0.9.1) are two components.
  assert.deepEqual(bom.components.filter((c) => c.name === 'parser').map((c) => c['bom-ref']),
    ['node_modules/parser', 'node_modules/unused-lib/node_modules/parser']);
});

test('an aliased copy is listed under its real package name', async () => {
  const { bom } = await sbomOf(fixture('alias'));
  assertUniqueRefs(bom);
  const foo = bom.components.find((c) => c['bom-ref'] === 'node_modules/foo');
  assert.equal(foo.name, 'lodash');
  assert.equal(foo.purl, 'pkg:npm/lodash@4.17.20');
});

test('two aliases of the same package and version are two components with one purl', async () => {
  const { bom } = await sbomOf(fixture('alias-twice'));
  assertUniqueRefs(bom);
  assert.deepEqual(bom.components.map((c) => [c['bom-ref'], c.purl]), [
    ['node_modules/a', 'pkg:npm/lodash@4.17.20'],
    ['node_modules/b', 'pkg:npm/lodash@4.17.20'],
  ]);
});

test('workspace folders are not components; their installed copies are', async () => {
  const { result, bom } = await sbomOf(fixture('workspaces'));
  assertUniqueRefs(bom);
  assert.ok(result.inventory.some((i) => !i.path.includes('node_modules/')), 'fixture has workspace folders');
  assert.ok(bom.components.length > 0);
  assert.ok(bom.components.every((c) => c['bom-ref'].includes('node_modules/')));
});

// A "file:" dependency on a local folder is checked like an installed copy, so it is a component too:
// the SBOM lists exactly what the scan sends to the advisory lookup.
test('the SBOM lists every package the scan checks, linked local packages included', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-sbom-local-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(fixture('project'), dir, { recursive: true });
  const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  pkg.dependencies['corp-kit'] = 'file:vendor/kit';
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg));
  const lock = JSON.parse(readFileSync(join(dir, 'package-lock.json'), 'utf8'));
  lock.packages[''].dependencies['corp-kit'] = 'file:vendor/kit';
  lock.packages['node_modules/corp-kit'] = { resolved: 'vendor/kit', link: true };
  lock.packages['vendor/kit'] = { name: 'corp-kit', version: '1.2.3' };
  writeFileSync(join(dir, 'package-lock.json'), JSON.stringify(lock));
  mkdirSync(join(dir, 'vendor', 'kit'), { recursive: true });
  writeFileSync(join(dir, 'vendor', 'kit', 'package.json'), '{"name":"corp-kit","version":"1.2.3"}');
  let checked;
  const result = await triage(dir, { ...offline, advisoryLookup: async (list) => { checked ??= list; return {}; } });
  const bom = toCycloneDx(result, '0.0.0-test');
  assertUniqueRefs(bom);
  assert.deepEqual(bom.components.map((c) => `${c.name}@${c.version}`).sort(), checked.map((c) => `${c.name}@${c.version}`).sort());
  assert.deepEqual(bom.components.find((c) => c.name === 'corp-kit'), { type: 'library', 'bom-ref': 'vendor/kit', name: 'corp-kit', version: '1.2.3', purl: 'pkg:npm/corp-kit@1.2.3' });
  assert.deepEqual(result.inventory.filter((i) => i.local).map((i) => i.path), ['vendor/kit']);
});

// Names and versions come from the lockfile: nothing in them may change a purl's structure.
test('purl percent-encodes the scope and every untrusted part', () => {
  for (const [name, version, expected] of [
    ['@scope/pkg', '1.0.0', 'pkg:npm/%40scope/pkg@1.0.0'],
    ['pkg', '1.0.0+build.1', 'pkg:npm/pkg@1.0.0%2Bbuild.1'],
    ['a/../b', '1.0.0', 'pkg:npm/a%2F..%2Fb@1.0.0'],
    ['@s/x/y', '1.0.0', 'pkg:npm/%40s/x%2Fy@1.0.0'],
    ['x?y#z@1', '1.0.0', 'pkg:npm/x%3Fy%23z%401@1.0.0'],
    ['esc\u001b[31m', '1.0.0', 'pkg:npm/esc%1B%5B31m@1.0.0'],
    ['git-dep', undefined, 'pkg:npm/git-dep'],
  ]) {
    assert.equal(purl(name, version), expected, name);
  }
});

// Hostile lockfile names reach the SBOM only as JSON strings: control characters are escaped
// in the file, and a git dependency with no version gets a version-less purl.
test('hostile lockfile names stay inert in the SBOM, and unversioned copies are listed', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-sbom-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // A name with control characters stops the scan (sca-triage-pr6-H1); the hostile name that can still
  // arrive is printable ASCII.
  const evil = 'lodash"]0;pwned<>&\'%0A::error::x';
  const write = (name) => {
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'p', dependencies: { foo: 'npm:lodash@1.0.0', g: 'github:u/g' } }));
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'p', dependencies: { foo: 'npm:lodash@1.0.0', g: 'github:u/g' } },
        'node_modules/foo': { name, version: '1.0.0' },
        'node_modules/g': { resolved: 'git+ssh://git@github.com/u/g.git#abc' },
      },
    }));
  };
  write('lodash\u001b]0;pwned\u0007\n::error::x');
  await assert.rejects(sbomOf(dir), /lockfile entry node_modules\/foo: name must be a package name/);
  write(evil);
  const { bom } = await sbomOf(dir);
  assertUniqueRefs(bom);
  const text = JSON.stringify(bom, null, 2);
  assert.doesNotMatch(text, /[\u0000-\u0009\u000b-\u001f]/); // only the file's own line breaks are raw
  assert.equal(JSON.parse(text).components[0].name, evil);
  assert.equal(bom.components[0].purl, `pkg:npm/${encodeURIComponent(evil)}@1.0.0`);
  assert.deepEqual(bom.components[1], { type: 'library', 'bom-ref': 'node_modules/g', name: 'g', purl: 'pkg:npm/g' });
});

// H1: hostile lockfiles. Each either stops the scan (exit 2 in the CLI, and no SBOM is
// written) or gives a valid SBOM that lists only the lockfile's installed copies.
test('hostile lockfiles fail closed or give a valid SBOM', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-sbom-hostile-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const deep = (n) => `${'['.repeat(n)}${']'.repeat(n)}`;
  const lockWith = (entry) => `{"lockfileVersion":3,"packages":{"":{"name":"p","dependencies":{"x":"1.0.0"}},"node_modules/x":${entry}}}`;
  const cases = [
    // [lockfile text, error or null, expected components]
    [lockWith(`{"version":"1.0.0","dependencies":${deep(100000)}}`), /must contain dependency specifications/],
    [lockWith(`{"version":"1.0.0","extra":${deep(100000)}}`), null, [['node_modules/x', 'x', '1.0.0']]],
    [lockWith(`{"version":"1.0.0","extra":[${'0,'.repeat(1000000)}0]}`), null, [['node_modules/x', 'x', '1.0.0']]],
    [lockWith('{"version":"1.0.0","version":"9.9.9"}'), null, [['node_modules/x', 'x', '9.9.9']]], // npm reads it the same way: last key wins
    [lockWith('{"version":"1.0.0"}').replace('"packages"', '"packages":{},"packages"'), null, [['node_modules/x', 'x', '1.0.0']]],
    [lockWith('{"version":"1.0.0","name":"xÿ"}'), /name must be a package name/, null, 'latin1'], // read as "x\ufffd": not printable ASCII
    [lockWith('{"version":"1.0.0"}').replace('node_modules/x"', 'node_modules/../../x"'), /unsupported lockfile path/],
    [lockWith('{"version":"1.0.0"}').replace('node_modules/x"', 'node_modules/x\\\\..\\\\y"'), /unsupported lockfile path/],
    [lockWith('{"version":"1.0.0"}').replace('node_modules/x"', '/etc/node_modules/x"'), /unsupported lockfile path/],
    [lockWith('{"version":"1.0.0"}').replace('node_modules/x"', 'node_modules//x"'), /unsupported lockfile path/],
    [lockWith('{"version":"1.0.0\\n::error::x"}'), /version must be printable ASCII/], // was "invalid or missing version"
    ['{"lockfileVersion":3,"packages":', /JSON/],
  ];
  for (const [i, [text, error, components, encoding = 'utf8']] of cases.entries()) {
    const project = join(dir, String(i));
    mkdirSync(project);
    writeFileSync(join(project, 'package.json'), '{"name":"p","dependencies":{"x":"1.0.0"}}');
    writeFileSync(join(project, 'package-lock.json'), Buffer.from(text, encoding));
    if (error) {
      await assert.rejects(sbomOf(project), error, `case ${i}`);
      continue;
    }
    const { bom } = await sbomOf(project);
    assertUniqueRefs(bom);
    assert.deepEqual(bom.components.map((c) => [c['bom-ref'], c.name, c.version]), components, `case ${i}`);
  }
});

test('the assertion helper fails on a shared bom-ref', () => {
  assert.throws(() => assertUniqueRefs({ components: [{ 'bom-ref': 'node_modules/a' }, { 'bom-ref': 'node_modules/a' }] }), /duplicate bom-ref/);
});

// VEX (F-1.2). Offline advisories: every installed package gets one advisory, and lodash and
// web-lib get a second, so a finding with two advisories is covered.
const advisory = (id, extra = {}) => ({
  ghsa: id, title: 't', severity: 'high', vulnerableVersions: '>=0.0.0', url: `https://github.com/advisories/${id}`, cwe: [], cvss: null, ...extra,
});
const withAdvisories = (extra = () => []) => ({
  advisoryLookup: async (installs) => Object.fromEntries(installs.map((i) => [i.name, [advisory(`GHSA-1-${i.name}`), ...extra(i.name)]])),
  versionLookup: async () => [],
});
const twoForSome = withAdvisories((name) => (['lodash', 'web-lib'].includes(name) ? [advisory(`GHSA-2-${name}`)] : []));
const vexOf = async (dir, lookups = twoForSome) => {
  const result = await triage(dir, lookups);
  return { result, vex: toVex(result, '0.0.0-test') };
};

// Every VEX document a test builds goes through this: each affects[].ref names exactly one
// component of the same document.
function assertRefsResolve(vex) {
  assertUniqueRefs(vex);
  const refs = new Set(vex.components.map((c) => c['bom-ref']));
  for (const v of vex.vulnerabilities) {
    assert.ok(v.affects.length > 0, `${v.id} affects nothing`);
    for (const a of v.affects) assert.ok(refs.has(a.ref), `affects[].ref ${JSON.stringify(a.ref)} matches no component`);
  }
}

test('VEX: one CycloneDX 1.5 vulnerability per advisory of every finding, with its ID and source URL', async () => {
  const { result, vex } = await vexOf(fixture('project'));
  assertRefsResolve(vex);
  assert.equal(vex.bomFormat, 'CycloneDX');
  assert.equal(vex.specVersion, '1.5');
  assert.match(vex.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
  assert.equal(vex.metadata.tools.components[0].name, 'sca-triage');
  const expected = result.findings.flatMap((f) => f.advisories.map((a) => [a.ghsa, a.url, f.path]));
  assert.ok(result.findings.some((f) => f.advisories.length === 2), 'fixture has a finding with two advisories');
  assert.deepEqual(vex.vulnerabilities.map((v) => [v.id, v.source.url, v.affects[0].ref]), expected);
  assert.ok(vex.vulnerabilities.every((v) => v.source.name === 'GitHub Advisory Database' && v.affects.length === 1));
});

test('VEX: no finding is omitted: finding-and-advisory pairs equal summary.advisories', async () => {
  for (const [name, lookups] of [['project', twoForSome], ['project', withAdvisories()], ['alias-twice', twoForSome], ['workspaces', twoForSome], ['project', offline]]) {
    const { result, vex } = await vexOf(fixture(name), lookups);
    assertRefsResolve(vex);
    const pairs = new Set(vex.vulnerabilities.flatMap((v) => v.affects.map((a) => `${v.id}\u0000${a.ref}`)));
    assert.equal(pairs.size, result.summary.advisories, name);
    assert.equal(vex.vulnerabilities.length, result.summary.advisories, name);
  }
});

test('VEX: every affected copy is a component with the bom-ref and purl the SBOM gives it', async () => {
  const { result, vex } = await vexOf(fixture('project'));
  const sbom = toCycloneDx(result, '0.0.0-test');
  const affected = new Set(result.findings.map((f) => f.path));
  assert.equal(affected.size, 5);
  const byRef = (list) => [...list].sort((x, y) => x['bom-ref'].localeCompare(y['bom-ref']));
  assert.deepEqual(byRef(vex.components), byRef(sbom.components.filter((c) => affected.has(c['bom-ref']))));
});

test('VEX: two aliases of one package and version are two components, each affects[].ref names one', async () => {
  const { vex } = await vexOf(fixture('alias-twice'));
  assertRefsResolve(vex);
  assert.deepEqual(vex.components.map((c) => [c['bom-ref'], c.purl]), [
    ['node_modules/a', 'pkg:npm/lodash@4.17.20'],
    ['node_modules/b', 'pkg:npm/lodash@4.17.20'],
  ]);
  assert.deepEqual(vex.vulnerabilities.map((v) => [v.id, v.affects.map((a) => a.ref)]), [
    ['GHSA-1-lodash', ['node_modules/a']],
    ['GHSA-2-lodash', ['node_modules/a']],
    ['GHSA-1-lodash', ['node_modules/b']],
    ['GHSA-2-lodash', ['node_modules/b']],
  ]);
});

// A level is evidence for triage, never a claim that the vulnerability can't be exploited.
test('VEX: every reachability level is in_triage with no justification, and the detail says import-level', async () => {
  const { result } = await vexOf(fixture('project'));
  const base = result.findings[0];
  const levels = Object.keys(REACHABILITY_RANK);
  assert.deepEqual([...levels].sort(), ['config-only', 'imported', 'incomplete', 'named', 'not-imported', 'test-only', 'via-imported']);
  const vex = toVex({ ...result, findings: levels.map((level, i) => ({ ...base, path: `node_modules/l${i}`, reachability: level })) }, '0.0.0-test');
  assertRefsResolve(vex);
  assert.equal(vex.vulnerabilities.length, levels.length);
  for (const [i, v] of vex.vulnerabilities.entries()) {
    assert.deepEqual(Object.keys(v.analysis), ['state', 'detail'], levels[i]);
    assert.equal(v.analysis.state, 'in_triage', levels[i]);
    assert.ok(v.analysis.detail.includes(`Reachability: ${levels[i]}.`), v.analysis.detail);
    assert.match(v.analysis.detail, /import-level, not a call graph/);
  }
  assert.doesNotMatch(JSON.stringify(vex), /not_affected|justification|exploitable|resolved/);
});

test('the VEX assertion helper fails on a reference that matches no component', () => {
  const vex = { components: [{ 'bom-ref': 'node_modules/a' }], vulnerabilities: [{ id: 'GHSA-x', affects: [{ ref: 'node_modules/b' }] }] };
  assert.throws(() => assertRefsResolve(vex), /matches no component/);
});

// H1: lockfile names, versions and paths and advisory text are untrusted. They reach the VEX file
// only as JSON strings, and a URL that is not a string is left out rather than written as-is.
test('VEX: hostile lockfile and advisory text stays inert JSON', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sca-vex-hostile-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // A name with control or format characters stops the scan (sca-triage-pr6-H1); these are printable ASCII.
  const evil = 'lodash"]0;pwned<>&\'%0A::error::x';
  const long = 'x'.repeat(100000);
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'p\u001b[2J', dependencies: { foo: 'npm:lodash@1.0.0', "x~'!()*": '1.0.0' } }));
  writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'p\u001b[2J', dependencies: { foo: 'npm:lodash@1.0.0', "x~'!()*": '1.0.0' } },
      'node_modules/foo': { name: evil, version: '1.0.0' },
      "node_modules/x~'!()*": { version: '1.0.0' },
    },
  }));
  const hostile = {
    advisoryLookup: async (installs) => Object.fromEntries(installs.map((i) => [i.name, [
      advisory('GHSA-\u001b[31m\n::warning::y', { url: `https://example.test/${long}\u0000"},{"id":"injected`, title: '\u001b]8;;x\u0007' }),
      advisory('GHSA-nourl', { url: { toString: 'x' } }),
    ]])),
    versionLookup: async () => [],
  };
  const { result, vex } = await vexOf(dir, hostile);
  assertRefsResolve(vex);
  assert.equal(vex.vulnerabilities.length, result.summary.advisories);
  assert.equal(result.summary.advisories, 4);
  const text = JSON.stringify(vex, null, 2);
  assert.doesNotMatch(text, /[\u0000-\u0009\u000b-\u001f]/); // only the file's own line breaks are raw
  const back = JSON.parse(text);
  assert.deepEqual(back, vex);
  assert.deepEqual(back.components.map((c) => [c['bom-ref'], c.name]).sort(), [['node_modules/foo', evil], ["node_modules/x~'!()*", "x~'!()*"]]);
  assert.ok(back.vulnerabilities.some((v) => v.source.url?.length > 100000));
  assert.ok(!back.vulnerabilities.some((v) => v.id === 'injected'));
  assert.deepEqual(back.vulnerabilities.filter((v) => v.id === 'GHSA-nourl').map((v) => v.source), [
    { name: 'GitHub Advisory Database' }, { name: 'GitHub Advisory Database' },
  ]);
});
