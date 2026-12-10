import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { triage } from '../src/triage.js';
import { checkStructure, loadMaliciousAdvisories, matchMalicious, MAX_ADVISORY_BYTES, MAX_ADVISORY_DEPTH } from '../src/malicious.js';
import { formatTable, formatMarkdown } from '../src/report.js';

const ADVISORIES = fileURLToPath(new URL('./fixtures/malicious/advisories', import.meta.url));
const PROJECT = fileURLToPath(new URL('./fixtures/malicious/project', import.meta.url));
const offline = { advisoryLookup: async () => ({}), versionLookup: async () => [] };

const record = (id, affected, extra = {}) => ({ id, modified: '2099-01-01T00:00:00Z', affected, ...extra });
const npm = (name, more) => ({ package: { ecosystem: 'npm', name }, ...more });
const copy = (realName, version, path = `node_modules/${realName}`) => ({ name: realName, realName, version, path });

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'sca-mal-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
// Match `copies` against advisory files written to a fresh folder.
function matchFiles(t, files, copies) {
  const dir = tempDir(t);
  for (const [name, content] of Object.entries(files)) writeFileSync(join(dir, name), typeof content === 'string' || Buffer.isBuffer(content) ? content : JSON.stringify(content));
  const warnings = [];
  const advisories = loadMaliciousAdvisories(dir);
  return { matches: matchMalicious(copies, advisories, warnings), warnings: [...advisories.warnings, ...warnings] };
}

test('the fixture matches by real name, explicit version and SEMVER range, whatever the reachability', async () => {
  // Registry advisories give the two copies findings, so their reachability levels show.
  const ghsa = (id) => [{ ghsa: id, title: 't', severity: 'low', vulnerableVersions: '*', url: 'x', cwe: [], cvss: 1 }];
  const result = await triage(PROJECT, { ...offline, advisoryLookup: async () => ({ 'evil-pkg': ghsa('GHSA-a'), 'typo-lib': ghsa('GHSA-b') }) });
  const level = (path) => result.findings.find((f) => f.path === path).reachability;
  assert.equal(level('node_modules/evil-pkg'), 'not-imported');
  assert.equal(level('node_modules/nice'), 'imported');
  const advisories = loadMaliciousAdvisories(ADVISORIES);
  const warnings = [];
  const matches = matchMalicious(result.inventory, advisories, warnings);
  assert.deepEqual(matches.map(({ name, installedAs, version, path, id }) => ({ name, installedAs, version, path, id })), [
    { name: 'evil-pkg', installedAs: 'evil-pkg', version: '1.0.0', path: 'node_modules/evil-pkg', id: 'MAL-2099-0001' },
    { name: 'typo-lib', installedAs: 'nice', version: '3.1.0', path: 'node_modules/nice', id: 'MAL-2099-0002' },
    { name: 'odd-lib', installedAs: 'odd-lib', version: '1.0.0', path: 'node_modules/odd-lib', id: 'MAL-2099-0003' },
  ]);
  // The nested evil-pkg@2.0.0 and typo-lib@3.2.0 (the "fixed" version) are other versions of
  // matched packages; the GHSA- record and the PyPI record never count.
  assert.ok(!matches.some((m) => m.path.startsWith('node_modules/wrapper/')));
  assert.ok(matches.every((m) => m.id.startsWith('MAL-')));
  assert.deepEqual(warnings, ['MAL-2099-0003 (odd-lib@1.0.0): unsupported version "not-a-version" in a range; treating it as a match']);
});

test('SEMVER events: introduced, fixed, last_affected and limit', (t) => {
  const range = (...events) => ({ ranges: [{ type: 'SEMVER', events }] });
  for (const [events, version, expected] of [
    [[{ introduced: '0' }], '0.0.1', true],
    [[{ introduced: '1.0.0' }, { fixed: '1.2.0' }], '0.9.9', false],
    [[{ introduced: '1.0.0' }, { fixed: '1.2.0' }], '1.0.0', true],
    [[{ introduced: '1.0.0' }, { fixed: '1.2.0' }], '1.2.0', false],
    [[{ introduced: '1.0.0' }, { last_affected: '1.2.0' }], '1.2.0', true],
    [[{ introduced: '1.0.0' }, { last_affected: '1.2.0' }], '1.2.1', false],
    [[{ introduced: '0' }, { limit: '2.0.0' }], '2.0.0', false],
    [[{ fixed: '2.0.0' }, { introduced: '1.0.0' }, { fixed: '1.5.0' }, { introduced: '1.8.0' }], '1.6.0', false],
    [[{ fixed: '2.0.0' }, { introduced: '1.0.0' }, { fixed: '1.5.0' }, { introduced: '1.8.0' }], '1.9.0', true],
  ]) {
    const { matches, warnings } = matchFiles(t, { 'a.json': record('MAL-1', [npm('x', range(...events))]) }, [copy('x', version)]);
    assert.equal(matches.length === 1, expected, `${JSON.stringify(events)} ${version}`);
    assert.deepEqual(warnings, []);
  }
});

// A range the tool can't read must not turn into "not malicious".
test('a range or record the tool cannot evaluate counts as a match, with a warning', (t) => {
  for (const [affected, warning] of [
    [{ ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0', fixed: '2.0.0' }] }] }, /unsupported event/],
    [{ ranges: [{ type: 'SEMVER', events: [{ fixed: '2.0.0' }] }] }, /no "introduced" event/],
    [{ ranges: [{ type: 'SEMVER', events: [{ introduced: 'v1' }] }] }, /unsupported version/],
    [{ ranges: [{ type: 'SEMVER', events: [{ introduced: 7 }] }] }, /unsupported event/],
    [{ ranges: [{ type: 'GIT', events: [{ introduced: 'abc' }] }] }, /unsupported range type "GIT"/],
    [{ ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }, /unsupported range type "ECOSYSTEM"/],
    [{}, /lists no versions or ranges/],
  ]) {
    const { matches, warnings } = matchFiles(t, { 'a.json': record('MAL-1', [npm('x', affected)]) }, [copy('x', '5.0.0')]);
    assert.equal(matches.length, 1, JSON.stringify(affected));
    assert.match(warnings.join('\n'), warning);
  }
});

test('only MAL- records for npm count; names match exactly', (t) => {
  const { matches, warnings } = matchFiles(t, {
    'ghsa.json': record('GHSA-1', [npm('x', {})]),
    'pypi.json': record('MAL-2', [{ package: { ecosystem: 'PyPI', name: 'x' } }]),
    'case.json': record('MAL-3', [npm('X', { versions: ['1.0.0'] })]),
    'proto.json': record('MAL-4', [npm('__proto__', { versions: ['1.0.0'] })]),
  }, [copy('x', '1.0.0'), copy('constructor', '1.0.0')]);
  assert.deepEqual(matches, []);
  assert.deepEqual(warnings, []);
  const none = matchFiles(t, { 'ghsa.json': record('GHSA-1', [npm('x', {})]) }, [copy('x', '1.0.0')]);
  assert.match(none.warnings.join('\n'), /no npm MAL- advisories/);
});

// H1: advisory files are untrusted. Each of these stops the scan (exit 2 in the CLI) and the
// error names the file; none becomes "no matches".
test('hostile or malformed advisory folders fail closed', (t) => {
  const deep = `{"id":"MAL-1","modified":"x","affected":[],"x":${'['.repeat(MAX_ADVISORY_DEPTH)}${']'.repeat(MAX_ADVISORY_DEPTH)}}`;
  for (const [files, message] of [
    [{ 'a.json': 'not json' }, /a\.json: not valid JSON/],
    [{ 'a.json': '' }, /a\.json: not valid JSON/],
    [{ 'a.json': '[]' }, /not an OSV record/],
    [{ 'a.json': 'null' }, /not an OSV record/],
    [{ 'a.json': { id: 'MAL-1' } }, /not an OSV record/],
    [{ 'a.json': { id: 'MAL-1', modified: 'x', affected: {} } }, /not an OSV record/],
    [{ 'a.json': { id: 1, modified: 'x' } }, /not an OSV record/],
    [{ 'a.json': record('MAL-1', [null]) }, /no package ecosystem and name/],
    [{ 'a.json': record('MAL-1', [{ package: { name: 'x' } }]) }, /no package ecosystem and name/],
    [{ 'a.json': record('MAL-1', [npm('x', { versions: '1.0.0' })]) }, /malformed "versions" or "ranges" for x/],
    [{ 'a.json': record('MAL-1', [npm('x', { versions: [1] })]) }, /malformed "versions" or "ranges"/],
    [{ 'a.json': record('MAL-1', [npm('x', { ranges: [{ type: 'SEMVER' }] })]) }, /malformed "versions" or "ranges"/],
    [{ 'a.json': record('MAL-1', [npm('x', { ranges: [{ type: 'SEMVER', events: [null] }] })]) }, /malformed "versions" or "ranges"/],
    // Two readers could disagree on a record with a repeated key, so it is refused.
    [{ 'a.json': '{"id":"GHSA-1","modified":"x","id":"MAL-1","affected":[]}' }, /duplicate key "id"/],
    [{ 'a.json': '{"id":"MAL-1","modified":"x","affected":[{"package":{"ecosystem":"npm","ecosystem":"PyPI","name":"x"}}]}' }, /duplicate key "ecosystem"/],
    [{ 'a.json': '{"id":"MAL-1","modified":"x","affected":[],"s":"\\"id\\":","\\u0069d":"y"}' }, /duplicate key "id"/],
    [{ 'a.json': deep }, /nested more than 64 levels deep/],
    [{ 'a.json': Buffer.from([0x7b, 0x22, 0x69, 0x64, 0x22, 0x3a, 0x22, 0xff, 0xfe, 0x22, 0x7d]) }, /not valid UTF-8/],
    [{ 'a.json': Buffer.from('{"id":"MAL-1"}', 'utf16le') }, /not valid JSON/],
    [{ 'a.json': `{"id":"MAL-1","modified":"x","affected":[],"pad":"${'x'.repeat(MAX_ADVISORY_BYTES)}"}` }, /larger than 2 MB/],
    [{ 'notes.txt': 'ignored' }, /no \.json advisory files/],
  ]) {
    assert.throws(() => matchFiles(t, files, []), message, JSON.stringify(Object.keys(files)) + String(message));
  }
});

test('a big but valid advisory folder is read in linear time', (t) => {
  const versions = Array.from({ length: 50_000 }, (_, i) => `1.0.${i}`);
  const start = process.hrtime.bigint();
  const { matches } = matchFiles(t, { 'a.json': record('MAL-1', [npm('x', { versions })]) }, [copy('x', '1.0.49999'), copy('x', '2.0.0', 'node_modules/y/node_modules/x')]);
  assert.deepEqual(matches.map((m) => m.path), ['node_modules/x']);
  assert.ok(Number(process.hrtime.bigint() - start) / 1e6 < 2000, 'took over 2 s');
});

test('symlinks, missing folders and files in place of folders fail closed', (t) => {
  const outside = tempDir(t);
  writeFileSync(join(outside, 'MAL-9.json'), JSON.stringify(record('MAL-9', [npm('x', { versions: ['1.0.0'] })])));
  const dir = tempDir(t);
  writeFileSync(join(dir, 'ok.json'), JSON.stringify(record('MAL-1', [])));
  symlinkSync(join(outside, 'MAL-9.json'), join(dir, 'link.json'));
  assert.throws(() => loadMaliciousAdvisories(dir), /link\.json is a symbolic link/);
  const nested = tempDir(t);
  mkdirSync(join(nested, 'npm'));
  symlinkSync(outside, join(nested, 'npm', 'elsewhere'), 'dir');
  assert.throws(() => loadMaliciousAdvisories(nested), /npm[\\/]elsewhere is a symbolic link/);
  assert.throws(() => loadMaliciousAdvisories(join(dir, 'missing')), /does not exist/);
  assert.throws(() => loadMaliciousAdvisories(join(dir, 'ok.json')), /is not a directory/);
  const tooDeep = tempDir(t);
  mkdirSync(join(tooDeep, ...Array(17).fill('d')), { recursive: true });
  assert.throws(() => loadMaliciousAdvisories(tooDeep), /nested more than 16 levels deep/);
});

// H1: advisory text and lockfile names are untrusted. The console replaces control
// characters and never starts a line with a workflow command; Markdown is escaped.
test('the Malicious packages section escapes untrusted text', () => {
  const evil = '\u001b[31m|<img src=x>\n::error::pwned';
  const result = {
    project: 'p', packagesScanned: 1, summary: { P1: 0, P2: 0, P3: 0 }, findings: [], warnings: [],
    malicious: [{ name: `x${evil}`, installedAs: `x${evil}`, version: '1.0.0', path: `node_modules/x${evil}`, id: `MAL-${evil}`, summary: evil }],
  };
  const table = formatTable(result);
  assert.match(table, /^Malicious packages \(1 match; remove or replace them, the gate does not check them\):$/m);
  assert.doesNotMatch(table, /[\u0000-\u0009\u000b-\u001f]/);
  assert.ok(table.split('\n').every((line) => !line.startsWith('::')));
  const md = formatMarkdown(result, null);
  assert.match(md, /^## Malicious packages$/m);
  assert.doesNotMatch(md, /<img|[\u0000-\u0009\u000b-\u001f]/);
  assert.ok(md.split('\n').every((line) => !line.startsWith('::')));
  const row = md.split('\n').find((line) => line.startsWith('| MAL-'));
  assert.equal(row.split(/(?<!\\)\|/).length, 6, row); // four cells: no injected column
});

test('the section is absent without the option and says so when nothing matches', () => {
  const base = { project: 'p', packagesScanned: 1, summary: { P1: 0, P2: 0, P3: 0 }, findings: [], warnings: [] };
  assert.doesNotMatch(formatTable(base) + formatMarkdown(base, null), /Malicious/);
  assert.match(formatTable({ ...base, malicious: [] }), /^Malicious packages: no installed copy matches the advisories\.$/m);
  assert.match(formatMarkdown({ ...base, malicious: [] }, null), /_No installed copy matches the malicious-package advisories\._/);
});

test('duplicate-key checking reads an escaped quote inside a key as part of the key', () => {
  assert.doesNotThrow(() => checkStructure('{"a\\"b":1,"a\\"c":2}'));
  assert.throws(() => checkStructure('{"a\\"b":1,"a\\"b":2}'), /^Error: duplicate key "a"b"$/);
  assert.throws(() => checkStructure('{"a\\\\":1,"a\\\\":2}'), { message: 'duplicate key "a\\"' });
});
