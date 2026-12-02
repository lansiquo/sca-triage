import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { triage } from '../src/triage.js';
import { toCycloneDx, purl } from '../src/cyclonedx.js';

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
  const evil = 'lodash\u001b]0;pwned\u0007\n::error::x';
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'p', dependencies: { foo: 'npm:lodash@1.0.0', g: 'github:u/g' } }));
  writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'p', dependencies: { foo: 'npm:lodash@1.0.0', g: 'github:u/g' } },
      'node_modules/foo': { name: evil, version: '1.0.0' },
      'node_modules/g': { resolved: 'git+ssh://git@github.com/u/g.git#abc' },
    },
  }));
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
    [lockWith('{"version":"1.0.0","name":"xÿ"}'), null, [['node_modules/x', 'x�', '1.0.0']], 'latin1'],
    [lockWith('{"version":"1.0.0"}').replace('node_modules/x"', 'node_modules/../../x"'), /unsupported lockfile path/],
    [lockWith('{"version":"1.0.0"}').replace('node_modules/x"', 'node_modules/x\\\\..\\\\y"'), /unsupported lockfile path/],
    [lockWith('{"version":"1.0.0"}').replace('node_modules/x"', '/etc/node_modules/x"'), /unsupported lockfile path/],
    [lockWith('{"version":"1.0.0"}').replace('node_modules/x"', 'node_modules//x"'), /unsupported lockfile path/],
    [lockWith('{"version":"1.0.0\\n::error::x"}'), /invalid or missing version/],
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
