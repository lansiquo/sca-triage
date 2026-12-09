// Flag installed copies that match local OSV malicious-package advisories (IDs starting
// "MAL-", ecosystem npm), such as the records published by the OpenSSF
// malicious-packages project. The user supplies the files; nothing is downloaded.
//
// Advisory files are untrusted input. A file that can't be read exactly as written
// (oversize, not UTF-8, not JSON, duplicate keys, nested too deep, not an OSV record) or a
// symlink in the directory stops the scan; it never becomes "no matches".

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { compare, parse } from './semver.js';

export const MAX_ADVISORY_BYTES = 2 * 1024 * 1024;
export const MAX_ADVISORY_FILES = 500_000;
export const MAX_ADVISORY_DEPTH = 64; // JSON nesting; OSV records need about 5
const MAX_DIR_DEPTH = 16;

const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = (value) => typeof value === 'string' && value !== '';

// JSON.parse keeps the last of two equal keys, so a record could say one thing to this tool
// and another to a different reader. One pass over the text; on text that is not JSON it stops at
// the end, and JSON.parse rejects it after. Registry responses are checked with it too (advisories.js).
export function checkStructure(source) {
  const stack = [];
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === '{' || c === '[') {
      stack.push(c === '{' ? { keys: new Set(), key: true } : null);
      if (stack.length > MAX_ADVISORY_DEPTH) throw new Error(`nested more than ${MAX_ADVISORY_DEPTH} levels deep`);
    } else if (c === '}' || c === ']') stack.pop();
    else if (c === ',' && stack.at(-1)) stack.at(-1).key = true;
    else if (c === '"') {
      let end = i + 1;
      while (end < source.length && source[end] !== '"') end += source[end] === '\\' ? 2 : 1;
      const top = stack.at(-1);
      if (top?.key) {
        const key = JSON.parse(source.slice(i, end + 1));
        if (top.keys.has(key)) throw new Error(`duplicate key "${key}"`);
        top.keys.add(key);
        top.key = false;
      }
      i = end;
    }
  }
}

function readRecord(file) {
  const tooBig = `larger than ${MAX_ADVISORY_BYTES / 1024 / 1024} MB`;
  if (statSync(file).size > MAX_ADVISORY_BYTES) throw new Error(tooBig);
  const bytes = readFileSync(file);
  if (bytes.length > MAX_ADVISORY_BYTES) throw new Error(tooBig); // grew after the size check
  let source;
  try {
    source = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error('not valid UTF-8');
  }
  let record;
  try {
    record = JSON.parse(source);
  } catch {
    throw new Error('not valid JSON');
  }
  checkStructure(source);
  if (!object(record) || !text(record.id) || !text(record.modified) || (record.affected !== undefined && !Array.isArray(record.affected))) {
    throw new Error('not an OSV record (needs "id", "modified" and an "affected" list)');
  }
  return record;
}

// The npm entries of a MAL- record, shape-checked: a package name, and optional `versions`
// strings and `ranges` with `type` and `events`.
function npmEntries(record) {
  if (!record.id.startsWith('MAL-')) return [];
  const entries = [];
  for (const a of record.affected || []) {
    if (!object(a) || !object(a.package) || !text(a.package.ecosystem) || !text(a.package.name)) {
      throw new Error('an "affected" entry has no package ecosystem and name');
    }
    if (a.package.ecosystem !== 'npm') continue;
    const versionsOk = a.versions === undefined || (Array.isArray(a.versions) && a.versions.every((v) => typeof v === 'string'));
    const rangesOk = a.ranges === undefined || (Array.isArray(a.ranges) && a.ranges.every((r) =>
      object(r) && text(r.type) && Array.isArray(r.events) && r.events.every(object)));
    if (!versionsOk || !rangesOk) throw new Error(`malformed "versions" or "ranges" for ${a.package.name}`);
    entries.push({ name: a.package.name, versions: a.versions || [], ranges: a.ranges || [] });
  }
  return entries;
}

// Every *.json file under dir, depth-first in name order. Symlinks are refused rather than
// followed, so the directory can't point the scan at files elsewhere.
function listJsonFiles(dir) {
  const top = statSync(dir, { throwIfNoEntry: false });
  if (!top) throw new Error(`malicious-package advisory directory ${dir} does not exist`);
  if (!top.isDirectory()) throw new Error(`malicious-package advisory directory ${dir} is not a directory`);
  const files = [];
  const walk = (folder, depth) => {
    for (const entry of readdirSync(folder, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      const path = join(folder, entry.name);
      if (entry.isSymbolicLink()) throw new Error(`malicious-package advisory ${relative(dir, path)} is a symbolic link`);
      if (entry.isDirectory()) {
        if (depth >= MAX_DIR_DEPTH) throw new Error(`malicious-package advisory folder ${relative(dir, path)} is nested more than ${MAX_DIR_DEPTH} levels deep`);
        walk(path, depth + 1);
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.json')) {
        files.push(path);
        if (files.length > MAX_ADVISORY_FILES) throw new Error(`more than ${MAX_ADVISORY_FILES} files in malicious-package advisory directory ${dir}`);
      }
    }
  };
  walk(dir, 0);
  if (!files.length) throw new Error(`no .json advisory files in ${dir}`);
  return files;
}

// Read every advisory file. Returns Map(package name -> [{ id, summary, versions, ranges }])
// and warnings. Any unreadable or malformed file throws, naming the file.
export function loadMaliciousAdvisories(dir) {
  const byName = new Map();
  const warnings = [];
  let records = 0;
  for (const file of listJsonFiles(dir)) {
    try {
      const record = readRecord(file);
      const entries = npmEntries(record);
      if (entries.length) records++;
      for (const e of entries) {
        if (!byName.has(e.name)) byName.set(e.name, []);
        byName.get(e.name).push({ id: record.id, ...(typeof record.summary === 'string' ? { summary: record.summary } : {}), versions: e.versions, ranges: e.ranges });
      }
    } catch (err) {
      throw new Error(`malicious-package advisory ${relative(dir, file)}: ${err.message}`);
    }
  }
  if (!records) warnings.push(`no npm MAL- advisories in ${dir}, so no installed copy can match`);
  return { byName, warnings };
}

// OSV SEMVER events, applied in version order: "introduced" starts an affected span,
// "fixed" or "limit" ends it before that version, "last_affected" ends it after.
// Throws on anything else, so the caller can treat the range as a match.
function inSemverRange(version, events) {
  const parsed = events.map((e) => {
    const keys = Object.keys(e);
    if (keys.length !== 1 || !['introduced', 'fixed', 'last_affected', 'limit'].includes(keys[0]) || typeof e[keys[0]] !== 'string') {
      throw new Error('unsupported event');
    }
    const at = e[keys[0]] === '0' && keys[0] === 'introduced' ? null : parse(e[keys[0]]);
    if (at === null && !(keys[0] === 'introduced' && e.introduced === '0')) throw new Error(`unsupported version "${e[keys[0]]}"`);
    return { kind: keys[0], at };
  });
  if (!parsed.some((e) => e.kind === 'introduced')) throw new Error('no "introduced" event');
  parsed.sort((a, b) => (a.at === null ? -1 : b.at === null ? 1 : compare(a.at, b.at)));
  let affected = false;
  for (const e of parsed) {
    const c = e.at === null ? 1 : compare(version, e.at);
    if (e.kind === 'introduced' && c >= 0) affected = true;
    else if ((e.kind === 'fixed' || e.kind === 'limit') && c >= 0) affected = false;
    else if (e.kind === 'last_affected' && c > 0) affected = false;
  }
  return affected;
}

function advisoryMatches(version, advisory, warn) {
  if (advisory.versions.includes(version)) return true;
  if (!advisory.versions.length && !advisory.ranges.length) {
    warn('lists no versions or ranges; treating every version as affected');
    return true;
  }
  return advisory.ranges.some((range) => {
    try {
      if (range.type !== 'SEMVER') throw new Error(`unsupported range type "${range.type}"`);
      return inSemverRange(version, range.events);
    } catch (err) {
      warn(`${err.message} in a range; treating it as a match`);
      return true;
    }
  });
}

// One entry per installed copy and matching advisory, whatever the copy's reachability.
// Copies are matched by their real package name (the alias target).
export function matchMalicious(inventory, { byName }, warnings) {
  const matches = [];
  for (const copy of inventory) {
    if (!copy.path.includes('node_modules/') || copy.version === undefined || !byName.has(copy.realName)) continue;
    for (const advisory of byName.get(copy.realName)) {
      const warn = (message) => {
        const w = `${advisory.id} (${copy.realName}@${copy.version}): ${message}`;
        if (!warnings.includes(w)) warnings.push(w);
      };
      if (advisoryMatches(copy.version, advisory, warn)) {
        matches.push({
          name: copy.realName,
          installedAs: copy.name,
          version: copy.version,
          path: copy.path,
          id: advisory.id,
          ...(advisory.summary === undefined ? {} : { summary: advisory.summary }),
        });
      }
    }
  }
  return matches;
}
