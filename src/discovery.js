// File discovery and path admission: which files of the project the scan reads, and what each of them,
// each package.json and each npm script names as loading. It produces evidence records and never
// decides a ranking (evidence.js does). The records:
//   { kind: 'source', file, context, manifests? }        a file read as JavaScript, with the context its
//                                                        path gives it: 'runtime', 'test' or 'config';
//                                                        a test file's package.json folders, nearest first
//   { kind: 'file', from, line, via, target, status }    `from` loads the project file `target` by path;
//                                                        status 'read' or 'unreadable'
//   { kind: 'package', from, line, via, name, named }    `from` loads the package `name` (named: a string
//                                                        that is only its name)
//   { kind: 'package-path', from, line, via, key, ... }  `from` loads a file under node_modules/<package>:
//                                                        `key` is that copy's lockfile path; never read
//   { kind: 'missing', where, what }                     something named that is not in the tree
//   { kind: 'unreadable', where, reason }                something that is there and could not be read
//   { kind: 'not-followed', where, reason }              a load seen and not followed (a stated limit)
//   { kind: 'uncertain', where, reason, script, names? } what a command or #! line the scan follows may
//                                                        start and the scan cannot prove (see uncertain)
//   { kind: 'manifest', dir, prod, dev | reason }        what a package.json the lockfile does not list
//                                                        declares (see declaring), or why it was not read
//   { kind: 'script', id, from, name }                   a package.json script ("package.json scripts.start")
//   { kind: 'script-run', script, target | from+dynamic }  script `script` (undefined: not a script, such
//                                                        as a bin's shell file) starts script `target`, or
//                                                        (dynamic) a script of package.json `from` it
//                                                        names only at run time
// `via` says who loads: 'code' (a read file), 'entry' (a package.json main, bin, module, browser or
// exports target: what runs the package), 'script' (a node command in an npm script), 'preload' (node's
// --require, --import or --loader in a script, NODE_OPTIONS or .npmrc), 'manifest' (a package.json value),
// 'listed' (a package.json imports target, read for what it loads, from no file in particular).
// Records a script ('script' and 'preload') makes carry `script`, the id of the package.json script
// they came from, so the reducer can tell a test script's files from runtime ones.
// Paths are relative to the project's real folder, with "/".
//
// Admission: one rule decides what may be read. A path is resolved link by link (a dangling link
// included); once it reaches a folder named node_modules it is a path into that package, and once it
// reaches .git it is excluded. Neither is ever listed or read, however the path is spelled.

import { readdirSync, readFileSync, lstatSync, statSync, realpathSync, readlinkSync, openSync, readSync, closeSync } from 'node:fs';
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep, posix } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  packageNameFromSpecifier, specifiers, globItems, globMatch, GLOB, MAX_BRACES, shellCommands, nodeOptionWords, shebang, namesIn,
  SHELL_KEYWORDS, WRAPPERS, WRAPPER_VALUES, RUNS_NOTHING, SHELLS, CHANGES_FOLDER, RUNS_SCRIPTS, NODE, nodeOption, NODE_REPORTERS, scriptsStarted,
  UNPROVEN_VARIABLE,
} from './syntax.js';

const SOURCE_EXT = /\.(?:(?:c|m)?(?:j|t)sx?|vue|svelte|astro)$/;
export const MAX_FILE_BYTES = 2_000_000;
const TOO_BIG = `not read (${MAX_FILE_BYTES / 1e6} MB or larger)`;
// Never read, wherever they are (compared without case: macOS and Windows names ignore it).
const EXCLUDED = new Set(['node_modules', '.git']);
// Build and tool output, not walked at the top of the project or a workspace: read only when something
// loads it, so a source folder that happens to be called "build" is still scanned.
const SKIP_AT_ROOT = new Set(['dist', 'build', 'coverage', 'evidence', '.next']);
// Errors that mean nothing is there for Node to run either (a dangling or looping link, a path too long
// or invalid). Any other error leaves a file or folder unreadable.
const NOTHING_THERE = new Set(['ENOENT', 'ENOTDIR', 'ELOOP', 'ENAMETOOLONG', 'EINVAL', 'ERR_INVALID_ARG_VALUE']);
// Test folders count as test code only at the top of the project or a workspace ("test/", "spec/");
// "__tests__" is a test folder anywhere. Files named *.test.js / *.spec.js are tests anywhere.
const TEST_DIRS_AT_ROOT = new Set(['test', 'tests', '__tests__', 'spec']);
const TEST_FILE = /\.(?:test|spec)\.(?:c|m)?(?:j|t)sx?$/;
// Tool configuration such as vite.config.js or jest.config.ts.
const CONFIG_FILE = /\.config\.(?:c|m)?(?:j|t)s$/;
// An extensionless file the walk reads: one Node (or a Node-compatible runtime) runs by its #! line.
const NODE_SHEBANG = /^#!.*(?:node|nodejs|bun|deno|tsx|ts-node)\b/; // after "env -S" too: -Snode
// Extensions tried for a path named without one: Node's (.js, .json, .node) and those TypeScript and
// bundlers add. Every one that exists is read, not only the first Node would pick.
const TRY_EXT = ['', '.js', '.cjs', '.mjs', '.json', '.ts', '.cts', '.mts', '.jsx', '.tsx', '.node'];
// TypeScript resolves "./x.js" to the source file "./x.ts".
const TS_SOURCE = { '.js': ['.ts', '.tsx'], '.mjs': ['.mts'], '.cjs': ['.cts'], '.jsx': ['.tsx'] };
// Folder entries one pattern or glob may visit; past that, what it names is unreadable.
const MAX_EXPAND = 50_000;
// How deeply scripts may nest: a quoted command (bash -c "node x.js"), a shell file a script runs.
const MAX_SCRIPT_DEPTH = 8;
// Script words, times the folders a `cd` may have moved to, one scan may follow, and the folders one
// script may move to; past either, the script is unreadable.
const MAX_SCRIPT_WORK = 200_000;
const MAX_FOLDERS = 64;
// Links one path may go through before it counts as a loop.
const MAX_LINKS = 40;

const excluded = (part) => EXCLUDED.has(part.toLowerCase());

function isTestPath(rel, workspaceRoots) {
  const segs = rel.split('/');
  if (TEST_FILE.test(segs[segs.length - 1])) return true;
  if (segs.slice(0, -1).includes('__tests__')) return true;
  // First folder below the project root or below a workspace root.
  for (const ws of workspaceRoots) {
    const prefix = ws ? ws.split('/') : [];
    if (prefix.every((p, i) => segs[i] === p) && segs.length > prefix.length + 1 && TEST_DIRS_AT_ROOT.has(segs[prefix.length])) {
      return true;
    }
  }
  return false;
}

// `path` as the scan shows it: relative to the project, with "/".
function place(ctx, path) {
  return relative(path === ctx.realRoot || path.startsWith(ctx.realRoot + sep) ? ctx.realRoot : ctx.root, path).split(sep).join('/') || '.';
}

// Record a note once: something missing, unreadable or not followed.
function note(ctx, record) {
  const key = JSON.stringify(record);
  if (ctx.noted.has(key)) return;
  ctx.noted.add(key);
  ctx.evidence.push(record);
}
const unreadable = (ctx, path, reason) => note(ctx, { kind: 'unreadable', where: isAbsolute(path) ? place(ctx, path) : path, reason });
const notFollowed = (ctx, where, reason) => note(ctx, { kind: 'not-followed', where: isAbsolute(where) ? place(ctx, where) : where, reason });

// What is at `path`, or null if nothing is; an error other than that leaves it unreadable.
function look(ctx, path) {
  try {
    return statSync(path, { throwIfNoEntry: false }) ?? null;
  } catch (err) {
    if (!NOTHING_THERE.has(err.code)) unreadable(ctx, path, `not read (${err.code ?? 'error'})`);
    return null;
  }
}

// Where `path` leads, resolved link by link as the system resolves it, a dangling link included, up to
// the first part named node_modules or .git: what follows that part is kept as written, so a path into
// a package is the same whether or not the package is installed. { path, stop } where stop is the part
// it stopped at, or null.
function canonical(path) {
  let rest = resolve(path).split(sep);
  let cur = rest.shift() + sep;
  for (let links = 0; rest.length;) {
    const part = rest.shift();
    if (!part) continue;
    if (excluded(part)) return { path: join(cur, part, ...rest), stop: part.toLowerCase() };
    const next = join(cur, part);
    let st;
    try {
      st = lstatSync(next);
    } catch {
      return { path: join(next, ...rest), stop: null }; // not there (or not listable): the rest as written
    }
    if (!st.isSymbolicLink()) { cur = next; continue; }
    if (++links > MAX_LINKS) return { path: join(next, ...rest), stop: null };
    const target = resolve(cur, readlinkSync(next)).split(sep);
    cur = target.shift() + sep;
    rest = [...target, ...rest];
  }
  return { path: cur, stop: null };
}

// The one admission rule. { status, path, rel, key }:
//   'inside'   a path in the project, outside node_modules and .git: it may be read
//   'package'  a path into node_modules/<package>: `key` is that copy's lockfile path ("node_modules/a",
//              "packages/x/node_modules/@s/b", "node_modules/.bin/tool"); never read
//   'excluded' in .git, or a node_modules folder itself: never read
//   'outside'  outside the project: not project content
// `real`: the path is already a real path (from realpathSync), so no link needs resolving.
function admit(ctx, path, real = false) {
  const { path: canon, stop } = real ? { path, stop: place(ctx, path).split('/').find(excluded)?.toLowerCase() ?? null } : canonical(path);
  if (canon !== ctx.realRoot && !canon.startsWith(ctx.realRoot + sep)) return { status: 'outside', path: canon };
  const rel = place(ctx, canon);
  if (!stop) return { status: 'inside', path: canon, rel };
  if (stop === '.git') return { status: 'excluded', path: canon, rel };
  const segs = rel.split('/');
  const at = segs.findIndex((s) => s.toLowerCase() === 'node_modules');
  // The package's folder: one part after node_modules, two for a scope or for a command in .bin, then
  // nested node_modules folders.
  let end = at;
  while (end < segs.length && segs[end].toLowerCase() === 'node_modules') {
    end += segs[end + 1]?.startsWith('@') || segs[end + 1] === '.bin' ? 3 : 2;
    if (end > segs.length) return { status: 'excluded', path: canon, rel };
    if (segs[end]?.toLowerCase() !== 'node_modules') break;
  }
  const key = segs.slice(0, end).map((s) => (s.toLowerCase() === 'node_modules' ? 'node_modules' : s)).join('/');
  return { status: 'package', path: canon, rel, key };
}

// Bytes that can't start JavaScript, in UTF-8: a continuation or invalid lead byte, a control
// character that isn't whitespace, or a punctuator that can't begin a statement.
const NOT_JS_START = /^[\x80-\xc1\xf5-\xff\x00-\x08\x0e-\x1f\x7f%*&|^=?:,]/;

// Up to `bytes` bytes from the start of a file, or null if it can't be read.
function head(path, bytes) {
  const buf = Buffer.alloc(bytes);
  let fd;
  try {
    fd = openSync(path, 'r');
    return buf.subarray(0, readSync(fd, buf, 0, bytes, 0)).toString('latin1');
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

// Node compiles a whole file before running any of it, so a large file whose first character (after a
// byte order mark and whitespace) can't start JavaScript, such as an image or a compiled program, runs
// nothing and isn't unreadable.
function cannotRun(path) {
  const text = head(path, 4096);
  return text !== null && NOT_JS_START.test(text.replace(/^\xef\xbb\xbf/, '').replace(/^[\t\n\v\f\r ]+/, ''));
}

// Queue an admitted file to read, unless it is too large to read.
function add(ctx, real, size) {
  if (size < MAX_FILE_BYTES) ctx.queue.push({ path: real });
  else if (!cannotRun(real)) unreadable(ctx, real, TOO_BIG);
}

// Collect source files under `dir`: JavaScript-family files, and extensionless files with a node #!
// line. A folder or link is entered only if admit() lets it be read, and each real folder once, so a
// link to "/", into node_modules or .git, or a loop can't escape or recurse forever.
function walk(dir, ctx) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch (err) {
    unreadable(ctx, dir, `folder not listed (${err.code ?? 'error'})`);
    return;
  }
  const atRoot = ctx.roots.has(dir);
  for (const entry of entries) {
    if (excluded(entry) || (atRoot && SKIP_AT_ROOT.has(entry))) continue;
    const full = join(dir, entry);
    let st, real;
    try {
      real = realpathSync(full);
      st = statSync(real);
    } catch (err) {
      if (!NOTHING_THERE.has(err.code)) unreadable(ctx, full, `not read (${err.code ?? 'error'})`);
      continue;
    }
    if (admit(ctx, real, true).status !== 'inside' || ctx.seen.has(real)) continue;
    if (st.isDirectory()) {
      ctx.seen.add(real);
      walk(full, ctx);
    } else if (st.isFile() && (SOURCE_EXT.test(entry) || (!entry.includes('.') && NODE_SHEBANG.test(head(real, 128)?.replace(/^\xef\xbb\xbf/, '').split('\n')[0] ?? '')))) {
      ctx.seen.add(real);
      add(ctx, real, st.size);
    }
  }
}

// package.json in `dir`, parsed, or null if there is none. Only an admitted file is read; one that can't
// be read is unreadable.
function readPackage(dir, ctx) {
  const path = join(dir, 'package.json');
  try {
    const file = realpathSync(path);
    if (admit(ctx, file).status !== 'inside') return null;
    const st = statSync(file);
    if (!st.isFile() || st.size >= MAX_FILE_BYTES) {
      unreadable(ctx, file, st.isFile() ? TOO_BIG : 'not read (not a regular file)');
      return null;
    }
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch (err) {
    if (!NOTHING_THERE.has(err.code)) unreadable(ctx, path, err instanceof SyntaxError ? 'not read (not valid JSON)' : `not read (${err.code ?? 'error'})`);
    return null;
  }
}

// Every string in a package.json value (targets, conditions and fallbacks included), without
// recursion, however deeply it nests.
function strings(value) {
  const out = [], stack = [value];
  while (stack.length) {
    const v = stack.pop();
    if (typeof v === 'string') out.push(v);
    else if (v && typeof v === 'object') for (const child of Object.values(v).reverse()) stack.push(child);
  }
  return out;
}

// What a path that something loads leads to, as Node resolves it: the file, the file with each of
// TRY_EXT, a folder's package.json main and index file, a TypeScript source. Cached by path:
// { found, files: [{ rel, status }], keys: [{ key, rel }] }. A path into a package is that package
// (whether or not it is installed); a file in .git is there but never read; a file outside the project
// is there but isn't project content. A .json file runs nothing.
function resolveLoad(ctx, path) {
  if (ctx.loads.has(path)) return ctx.loads.get(path);
  const out = { found: false, files: [], keys: [] };
  ctx.loads.set(path, out); // a folder whose main leads back to it
  const spot = admit(ctx, path);
  if (spot.status === 'package') {
    if (!ctx.listed || ctx.listed(spot.key) || spot.key.includes('node_modules/.bin/')) {
      out.found = true;
      out.keys.push({ key: spot.key, rel: spot.rel });
    } else if (look(ctx, spot.path)) {
      out.found = true;
      unreadable(ctx, spot.path, `not read (in node_modules, and package-lock.json lists no package ${spot.key})`);
    }
    return out;
  }
  if (spot.status !== 'inside') {
    // Whether Node finds something there: a file, or a folder with a package.json or an index file.
    const file = (p) => look(ctx, p)?.isDirectory() === false;
    out.found = TRY_EXT.some((ext) => file(spot.path + ext))
      || (look(ctx, spot.path)?.isDirectory() && (file(join(spot.path, 'package.json')) || TRY_EXT.some((ext) => file(join(spot.path, `index${ext}`))))) || false;
    if (out.found && spot.status === 'excluded') unreadable(ctx, spot.path, 'not read (inside .git)');
    return out;
  }
  for (const ext of TRY_EXT) {
    const st = look(ctx, spot.path + ext);
    if (!st || (ext && st.isDirectory())) continue;
    if (st.isDirectory()) {
      const main = readPackage(spot.path, ctx)?.main;
      for (const next of [typeof main === 'string' ? resolve(spot.path, main) : null, join(spot.path, 'index')]) {
        if (!next) continue;
        const inner = resolveLoad(ctx, next);
        out.found ||= inner.found;
        out.files.push(...inner.files);
        out.keys.push(...inner.keys);
      }
      continue;
    }
    out.found = true;
    let real;
    try {
      real = realpathSync(spot.path + ext);
    } catch (err) {
      if (!NOTHING_THERE.has(err.code)) unreadable(ctx, spot.path + ext, `not read (${err.code ?? 'error'})`);
      continue;
    }
    if (real.endsWith('.json')) continue;
    const rel = place(ctx, real);
    if (!st.isFile()) out.files.push({ rel, status: 'unreadable' }), unreadable(ctx, real, 'not read (not a regular file)');
    else if (real.endsWith('.node')) out.files.push({ rel, status: 'unreadable' }), unreadable(ctx, real, 'not read (native addon)');
    else {
      out.files.push({ rel, status: st.size < MAX_FILE_BYTES ? 'read' : 'unreadable' });
      if (!ctx.seen.has(real)) {
        ctx.seen.add(real);
        add(ctx, real, st.size);
      }
    }
  }
  const ext = extname(spot.path);
  if (!out.found) {
    for (const source of TS_SOURCE[ext] ?? []) {
      const inner = resolveLoad(ctx, spot.path.slice(0, -ext.length) + source);
      out.found ||= inner.found;
      out.files.push(...inner.files);
    }
  }
  return out;
}

// `origin` ({ from, line, via, what }) loads `path`: record what it leads to. Returns whether anything is there.
function load(ctx, path, origin) {
  const { found, files, keys } = resolveLoad(ctx, path);
  for (const { rel, status } of files) ctx.evidence.push({ kind: 'file', ...origin, target: rel, status });
  for (const { key, rel } of keys) ctx.evidence.push({ kind: 'package-path', ...origin, key, target: rel });
  return found;
}

// Load every one of `paths`; when none is there, what `origin` names is missing: a warning, no evidence.
function mustLoad(ctx, paths, origin) {
  let found = false;
  for (const path of paths) found = load(ctx, path, origin) || found;
  if (!found) note(ctx, { kind: 'missing', where: origin.from, what: origin.what.slice(0, 120) });
  return found;
}

// The files a relative path, an absolute path or a file: URL can name from folder `base`, as require()
// reads it (the text is the path) and as import reads it (a URL: query and fragment dropped, escapes
// decoded). Both are tried, so the scan needn't know which one loads it. [] for anything else.
function specPaths(base, spec) {
  const out = new Set();
  if (spec.startsWith('.') || isAbsolute(spec)) out.add(resolve(base, spec));
  if (spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('file:')) {
    try {
      const url = new URL(spec, pathToFileURL(base + sep));
      if (url.protocol === 'file:') {
        url.search = '';
        url.hash = '';
        out.add(fileURLToPath(url));
      }
    } catch {
      // not a file Node's import can name
    }
  }
  return [...out];
}

// Call onFile for every admitted file under `base`. Too many entries leaves `what` unreadable.
function listFiles(ctx, base, what, onFile) {
  const stack = [base], dirs = new Set();
  let count = 0;
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      const real = realpathSync(dir);
      if (admit(ctx, real).status !== 'inside' || dirs.has(real)) continue;
      dirs.add(real);
      entries = readdirSync(dir);
    } catch (err) {
      if (!NOTHING_THERE.has(err.code)) unreadable(ctx, dir, `folder not listed (${err.code ?? 'error'})`);
      continue;
    }
    for (const entry of entries) {
      if (++count > MAX_EXPAND) return unreadable(ctx, base, `${what} not expanded (more than ${MAX_EXPAND} entries)`);
      if (excluded(entry)) continue;
      const st = look(ctx, join(dir, entry));
      if (st?.isDirectory()) stack.push(join(dir, entry));
      else if (st) onFile(join(dir, entry));
    }
  }
}

// A package.json exports or imports target in `dir`: a file, or with "*" every file it can map to ("*"
// is any text, "/" included, the same text wherever it appears: so the text is fixed by the length of
// the path, and each file is checked in one pass). Other targets (a package name, null) are not files.
function target(ctx, dir, value, origin) {
  if (!value.startsWith('./')) return;
  if (!value.includes('*')) return mustLoad(ctx, [resolve(dir, value)], { ...origin, what: `target ${value}` });
  const parts = value.slice(2).split('*');
  if (parts.length > 17 || value.length > 4096) return unreadable(ctx, join(dir, 'package.json'), `target ${value.slice(0, 80)} not expanded (too long)`);
  const fixed = parts.join('').length, stars = parts.length - 1;
  listFiles(ctx, resolve(dir, parts[0].slice(0, parts[0].lastIndexOf('/') + 1)), `target ${value}`, (path) => {
    const rel = relative(dir, path).split(sep).join('/');
    const length = (rel.length - fixed) / stars;
    if (Number.isInteger(length) && length >= 0 && parts.join(rel.slice(parts[0].length, parts[0].length + length)) === rel) load(ctx, path, origin);
  });
}

// Every path a shell glob matches from `dir`. "**" matches any number of folders, as tools that expand
// it do (not into dot-folders), and one name, as sh reads it. A name starting with "." matches only a
// part that starts with one. A glob is never expanded inside node_modules or .git: that leaves it
// unreadable, as do too many entries or alternatives.
function matches(ctx, dir, pattern, where, what) {
  const out = [];
  const parts = pattern.split('/');
  const done = new Set(); // each folder once for each part of the pattern
  const visit = (path, i) => {
    if (done.size > MAX_EXPAND || done.has(`${i}\0${path}`)) return;
    done.add(`${i}\0${path}`);
    if (done.size > MAX_EXPAND) return unreadable(ctx, where, `${what} not expanded (more than ${MAX_EXPAND} entries)`);
    if (i === parts.length) return void out.push(path);
    const part = parts[i];
    if (!GLOB.test(part)) return visit(i === 0 && !part && parts.length > 1 ? sep : join(path, part), i + 1);
    const items = globItems(part);
    if (!items) return unreadable(ctx, where, `${what} not expanded (more than ${MAX_BRACES} alternatives)`);
    // Only "{a,b}" groups: each alternative is a path of its own, listed nowhere.
    if (items.every((alt) => alt.every((item) => item.char !== undefined))) {
      for (const alt of items) visit(join(path, alt.map((item) => item.char).join('')), i + 1);
      return;
    }
    let entries;
    try {
      const spot = admit(ctx, realpathSync(path));
      if (spot.status === 'package' || spot.status === 'excluded') return unreadable(ctx, where, `${what} not expanded (inside node_modules or .git)`);
      if (spot.status !== 'inside') return;
      entries = readdirSync(path);
    } catch (err) {
      if (!NOTHING_THERE.has(err.code)) unreadable(ctx, path, `folder not listed (${err.code ?? 'error'})`);
      return;
    }
    if (part === '**') visit(path, i + 1);
    for (const entry of entries) {
      if (excluded(entry)) continue;
      const full = join(path, entry);
      if (part === '**' && !entry.startsWith('.') && look(ctx, full)?.isDirectory()) visit(full, i);
      if ((!entry.startsWith('.') || part.startsWith('.')) && items.some((alt) => globMatch(alt, entry))) visit(full, i + 1);
    }
  };
  visit(dir, 0);
  return out;
}

// The paths one script word can name from the folders `cwds`: a glob's matches, or the path itself.
function wordPaths(ctx, cwds, value, where, what) {
  return [...cwds].flatMap((cwd) => (GLOB.test(value) ? matches(ctx, cwd, value, where, what) : [resolve(cwd, value)]));
}

// What a package.json script runs. sh splits it into commands (see shellCommands); in each:
// - NODE_OPTIONS=... (before the command, after env or cross-env, or exported) is read as node options;
// - node: its preloads, env files, inline code and the file it runs (see nodeArgs);
// - sh, bash or source: a quoted command (-c "...") is split again, and the shell file is followed as
//   shell commands;
// - a command that is a path runs that file (see runs);
// - npm, yarn or pnpm with a folder (npm --prefix x run) runs that folder's package.json scripts;
// - a word with a space in it (concurrently "node a.js") is read as a command too, without warnings;
// - any other command that runs code (a test runner, a bundler, python) gets a warning: what it loads
//   is not followed.
// A word known only at run time ($NAME) where it could name what runs (the command, what node or a shell
// runs, a cd target, NODE_OPTIONS) leaves the script unreadable. So does what shellCommands can't split,
// and more words than MAX_SCRIPT_WORK.
function scriptPaths(ctx, dir, text, where, what, depth = 0, warns = true) {
  const commands = depth > MAX_SCRIPT_DEPTH ? null : shellCommands(text);
  // In a word of another command (concurrently "node a.js") what can't be followed is that program's.
  const unknown = (why) => warns && unreadable(ctx, where, `${what} not followed (${why})`);
  if (!commands) return unknown('it uses command substitution, an unclosed quote or a here-document, or nests too deeply');
  const cwds = new Set([dir]);
  for (const words of commands) {
    if ((ctx.work += words.length * cwds.size) > MAX_SCRIPT_WORK) return unknown(`more than ${MAX_SCRIPT_WORK} words to follow`);
    // The command, after keywords, assignments and wrappers with their options (see WRAPPER_VALUES).
    // A wrapper option the table does not list may take a value: then the first node, npm, yarn or
    // pnpm word after it is the command, and what it starts can't be proven.
    let at = -1, wrapper = null, doubt = null;
    for (let i = 0; i < words.length && at === -1; i++) {
      const word = words[i].text;
      if (words[i].redirect || /^[A-Za-z_]\w*=/.test(word) || SHELL_KEYWORDS.has(word)) continue;
      if (WRAPPERS.has(basename(word))) wrapper = basename(word);
      else if (!wrapper || !word.startsWith('-')) at = i;
      else {
        const option = word.includes('=') ? word.slice(0, word.indexOf('=')) : word;
        const values = WRAPPER_VALUES[wrapper];
        if (values?.code.includes(option)) scriptPaths(ctx, dir, word.includes('=') ? word.slice(option.length + 1) : words[++i]?.text ?? '', where, what, depth + 1, warns);
        else if (values?.value.includes(option)) { if (!word.includes('=')) i++; }
        else if (!values?.flag.includes(option)) doubt ??= word;
      }
    }
    if (doubt && at !== -1 && !NODE.test(basename(words[at].text)) && !RUNS_SCRIPTS.has(basename(words[at].text))) {
      const later = words.findIndex((w, i) => i > at && (NODE.test(basename(w.text)) || RUNS_SCRIPTS.has(basename(w.text))));
      if (later !== -1) at = later;
    }
    const command = at === -1 ? '' : basename(words[at].text).replace(/\.cmd$/i, '');
    const origin = { from: where, line: 1, via: 'script', script: ctx.script, doubt };
    if (doubt && NODE.test(command)) uncertain(ctx, where, ctx.script, `${what} starts node after ${doubt.slice(0, 80)}, which the scan cannot prove`);
    const ran = NODE.test(command) && !words[at].dynamic ? nodeArgs(ctx, words, at + 1, cwds, origin, what) : words.length;
    const shellFile = SHELLS.has(command) ? words.findIndex((w, i) => i > at && !w.redirect && !w.text.startsWith('-')) : -1;
    for (const [i, word] of words.entries()) {
      const assignment = /^[A-Za-z_]\w*=/.exec(word.text)?.[0];
      const variable = UNPROVEN_VARIABLE.exec(word.text)?.[1];
      if (variable) cannotFind(ctx, { from: where, script: ctx.script }, `${what} sets ${variable}`);
      if (word.dynamic) {
        const matters = i === at || /^(?:NODE_OPTIONS|npm_config_node_options)=$/i.test(assignment ?? '') || (NODE.test(command) && i > at && i <= ran)
          || (SHELLS.has(command) && i > at && (shellFile === -1 || i <= shellFile)) || (CHANGES_FOLDER.has(command) && i > at);
        if (matters) unknown(`${word.text.slice(0, 80)} is known only when it runs`);
        continue;
      }
      if (/^(?:NODE_OPTIONS|npm_config_node_options)=$/i.test(assignment ?? '')) {
        nodeOptions(ctx, word.text.slice(assignment.length), cwds, { ...origin, via: 'preload' }, `${what} NODE_OPTIONS`);
        continue;
      }
      if (CHANGES_FOLDER.has(command) && i > at) for (const cwd of [...cwds]) cwds.add(resolve(cwd, word.text));
      if (cwds.size > MAX_FOLDERS) return unknown(`it moves to more than ${MAX_FOLDERS} folders`);
      if (RUNS_SCRIPTS.has(command) && i > at) {
        for (const path of wordPaths(ctx, cwds, word.text, where, what)) if (admit(ctx, path).status === 'inside' && look(ctx, path)?.isDirectory()) packageLoads(ctx, resolve(path));
      }
      const shellCode = SHELLS.has(command) && i > at && /^-\w*c$/.test(words[i - 1].text);
      if (i !== at && (shellCode || (/\s/.test(word.text) && !NODE.test(command) && !RUNS_NOTHING.has(command)))) scriptPaths(ctx, dir, word.text, where, what, depth + 1, warns && shellCode);
    }
    if (at === -1 || words[at].dynamic || NODE.test(command)) continue;
    if (RUNS_SCRIPTS.has(command)) scriptsRun(ctx, words, at, cwds, where, what, commands, doubt);
    if (SHELLS.has(command)) {
      const code = words.some((w, i) => i > at && (shellFile === -1 || i < shellFile) && /^-\w*c$/.test(w.text));
      if (shellFile !== -1 && !code && !words[shellFile].dynamic && !wordPaths(ctx, cwds, words[shellFile].text, where, what).map((path) => runs(ctx, dir, path, depth, 'shell', origin)).includes(true)) {
        note(ctx, { kind: 'missing', where, what: `${what} runs ${words[shellFile].text.slice(0, 80)}` });
      }
    } else if (words[at].text.includes('/')) {
      if (!wordPaths(ctx, cwds, words[at].text, where, what).map((path) => runs(ctx, dir, path, depth, 'exec', { ...origin, what })).includes(true)) {
        note(ctx, { kind: 'missing', where, what: `${what} runs ${words[at].text.slice(0, 80)}` });
      }
    } else if (warns && command === 'eval') {
      uncertain(ctx, where, ctx.script, `${what} runs eval, whose command the scan cannot prove`);
    } else if (warns && !RUNS_NOTHING.has(command) && !RUNS_SCRIPTS.has(command) && !CHANGES_FOLDER.has(command)) {
      notFollowed(ctx, where, `${what} runs ${command.slice(0, 80)}, whose loads the scan does not follow`);
    }
  }
}


// A warning about a word node refuses in every version (an "option" with a space in its name, as a #!
// line's one word "-r ./x.js") in script `origin.script` (the value it may take is counted as loaded by
// the caller): the reducer prints it only when that script runs in a runtime context.
function unproven(ctx, origin, reason) {
  note(ctx, { kind: 'not-followed', where: origin.from, reason, script: origin.script });
}

// What a command or #! line the scan follows may start and the scan cannot prove, from `script` (the id
// of the package.json script it is in; undefined for a #! line or a bin's shell file): ONE record, from
// which the reducer derives both the warning and what counts as runtime code (see uncertainty in
// evidence.js), and only when that script runs at run time. `names`: the scripts it may start, in every
// package.json (null: any script). Without `names` its scope is the whole project: every script and
// every test file, never nothing.
function uncertain(ctx, where, script, reason, names, copies = false) {
  note(ctx, { kind: 'uncertain', where: isAbsolute(where) ? place(ctx, where) : where, reason, script, ...(names !== undefined ? { names } : {}), ...(copies ? { copies } : {}) });
}

// A class (c) node option or environment variable (see NODE_OPTIONS and NODE_VARIABLES in syntax.js), or
// an option the table does not list, in script `origin.script` (none for .npmrc): where node finds or how
// it loads code can't be proved. One uncertainty record whose scope is the whole project, and a package
// loaded by name counts for every installed copy of it (copies). `said` is what sets it; a file other than
// the script's own package.json (an env file, NODE_OPTIONS in .env) names the script too.
function cannotFind(ctx, origin, said, why = 'which changes how node finds or loads code and the scan cannot prove') {
  const by = origin.script !== undefined && !origin.script.startsWith(`${origin.from} `) ? ` (for ${origin.script})` : '';
  uncertain(ctx, origin.from, origin.script, `${said}${by}, ${why}`, undefined, true);
}

// The nearest package.json at or above `dir` inside the project (npm, yarn, pnpm and node --run look
// upward for one): { dir, rel } or null.
function nearestPackage(ctx, dir) {
  for (let d = resolve(dir); ; d = dirname(d)) {
    const spot = admit(ctx, join(d, 'package.json'));
    if (spot.status !== 'inside' && spot.status !== 'outside') return null;
    if (spot.status === 'inside' && look(ctx, spot.path)?.isFile()) return { dir: dirname(spot.path), rel: spot.rel };
    if (spot.status === 'outside' || dirname(d) === d) return null;
  }
}

// Scripts `names` start, from the script being read (ctx.script), in the package.json files `pkgs`
// ({ dir, rel }), which are read too.
function started(ctx, names, pkgs) {
  for (const { dir, rel } of pkgs) {
    packageLoads(ctx, dir);
    for (const name of names) ctx.evidence.push({ kind: 'script-run', script: ctx.script, target: `${rel} scripts.${name}` });
  }
}

// The scripts a command starts and the scan cannot prove (see scriptsRun): an uncertainty whose scope is
// every script named `names` in every package.json the scan read (every script, when `names` is null).
function cannotProve(ctx, names, where, what, word) {
  const named = names?.filter((n, i) => i % 3 === 1 || names.length % 3 !== 0).map((n) => `scripts.${n}`).join(', ');
  uncertain(ctx, where, ctx.script, names === null
    ? `${what} runs a script whose name is known only when it runs (${word})`
    : `${what} starts ${named} with ${word}, which the scan cannot prove`, names);
}

// Record the package.json scripts a package manager's command starts (see scriptsStarted), as started by
// the script being read (ctx.script). PROVEN: every word is in the table and the folder is one the scan
// resolves to exactly one package.json in the project: the nearest one at or above the folder it runs
// in (each of `cwds`, or the folder an option names), or the workspace a selector names, by folder or by
// name (resolved once every package.json is read: see selected). Anything else is CANNOT PROVE (see
// cannotProve). A command that runs another command (npm exec, yarn node) adds that command to
// `commands`; npm --node-options is read as NODE_OPTIONS.
function scriptsRun(ctx, words, at, cwds, where, what, commands, doubt = null) {
  const s = scriptsStarted(words, at);
  if (s.exec !== -1) {
    // Another command (npm exec, pnpm dlx, yarn node) is read as if it ran where this one does: a folder or
    // selector before it, or a word the table does not account for, leaves what it starts unproven.
    const word = doubt ?? s.unproven ?? (s.all || null) ?? s.folder ?? s.selects[0] ?? null;
    if (word !== null) uncertain(ctx, where, ctx.script, `${what} starts a command after ${word.slice(0, 80)}, which the scan cannot prove`);
    if (commands) return void commands.push(words.slice(s.exec));
  }
  for (const value of s.node) nodeOptions(ctx, value, cwds, { from: where, line: 1, via: 'preload', script: ctx.script }, `${what} --node-options`);
  if (s.names && !s.names.length) return;
  const word = doubt ?? s.unproven ?? (s.all || null) ?? (s.folder !== null && s.selects.length ? s.folder : null);
  if (s.names === null || word) return cannotProve(ctx, s.names, where, what, word ?? 'a name');
  const dirs = s.folder === null ? [...cwds] : [...cwds].map((cwd) => resolve(cwd, s.folder));
  if (s.selects.length) {
    for (const value of s.selects) {
      for (const cwd of cwds) if (admit(ctx, resolve(cwd, value)).status === 'inside' && look(ctx, resolve(cwd, value))?.isDirectory()) packageLoads(ctx, resolve(cwd, value));
    }
    return void ctx.pending.push({ script: ctx.script, names: s.names, selects: s.selects, cwds: [...cwds], where, what });
  }
  const found = dirs.map((dir) => nearestPackage(ctx, dir));
  if (found.includes(null)) return cannotProve(ctx, s.names, where, what, s.folder ?? 'a folder with no package.json');
  started(ctx, s.names, found);
}

// The workspace selectors of pending script starts, once every package.json is read: each one must name
// exactly one package.json the scan read, by its folder or by its name; a pattern or anything else can't
// be proven.
function selected(ctx) {
  for (const p of ctx.pending.splice(0)) {
    const outer = ctx.script;
    ctx.script = p.script;
    const pkgs = new Map();
    let doubt = null;
    for (const value of p.selects) {
      const paths = /[*?{}[\]!^=]|\.\.\./.test(value) ? null : p.cwds.map((cwd) => resolve(cwd, value));
      const hits = paths && ctx.manifests.filter((m) => m.name === value || paths.some((path) => { try { return realpathSync(path) === m.dir; } catch { return false; } }));
      if (!hits || new Set(hits.map((m) => m.rel)).size !== 1) { doubt ??= value; continue; }
      pkgs.set(hits[0].rel, hits[0]);
    }
    if (doubt) cannotProve(ctx, p.names, p.where, p.what, doubt);
    else started(ctx, p.names, [...pkgs.values()]);
    ctx.script = outer;
  }
}

// node's own words, from words[start], read from node's option table (see NODE_OPTIONS): each preload
// (see preload), a script --run starts, inline code (-e, -p), an env file or config file (their node
// options), a file of code the scan cannot read (unreadable), and the file node runs (after `--` too; a
// glob or "{a,b}" group names every file it matches), which is missing if nothing is there. With --test
// the words that follow are test files, each loaded if it is there. A class (c) option, or one the table
// does not list, cannot be proved (see cannotFind), except a word with a space in its name, which no node
// accepts (see unproven); the word an unlisted option may take as its value counts as loaded. Returns the index of
// the file's word, or words.length. In NODE_OPTIONS (`options`), a word that isn't an option is skipped.
function nodeArgs(ctx, words, start, cwds, origin, what, options = false) {
  let test = false, url = false;
  const building = words.some((w, k) => k >= start && nodeOption(w.text).option === '--build-snapshot');
  // node.config.json in the folder node starts in, with --experimental-default-config-file.
  if (words.slice(start).some((w) => nodeOption(w.text).option === '--experimental-default-config-file')) {
    for (const cwd of cwds) configFile(ctx, join(cwd, 'node.config.json'), '--experimental-config-file', cwds, origin, what);
  }
  for (let i = start; i < words.length; i++) {
    const { text, dynamic, redirect } = words[i];
    if (redirect) {
      if (redirect === '<' && !options) mustLoad(ctx, wordPaths(ctx, cwds, text, origin.from, what), { ...origin, what: `${what} runs ${text}` }); // node reads its program from stdin
      continue;
    }
    const file = (k) => {
      const word = words[k];
      if (!word || word.dynamic || word.text === '-') return;
      const paths = [...wordPaths(ctx, cwds, word.text, origin.from, what), ...(url ? [...cwds].flatMap((cwd) => specPaths(cwd, word.text)) : [])];
      if (test) for (const path of paths) load(ctx, path, { ...origin, what: `${what} runs ${word.text}` });
      else mustLoad(ctx, paths, { ...origin, what: `${what} runs ${word.text}` });
    };
    if (text === '--' && !options) {
      if (test) { for (let k = i + 1; k < words.length; k++) file(k); return words.length; }
      file(i + 1);
      return i + 1;
    }
    if (!text.startsWith('-') || text === '-') {
      if (options) continue;
      if (test) { file(i); continue; }
      file(i);
      return i;
    }
    const { option, value: given, entry } = nodeOption(text);
    if (!entry) {
      if (dynamic) continue;
      const reason = 'an option the scan does not know: a value it may take counts as loaded';
      if (/\s/.test(option)) unproven(ctx, origin, `${what} gives node ${option.slice(0, 80)}, ${reason}`);
      else cannotFind(ctx, origin, `${what} gives node ${option.slice(0, 80)}`, reason);
      const next = words[i + 1];
      const value = given ?? (next && !next.dynamic && !next.redirect && !next.text.startsWith('-') ? next.text : null);
      if (value) {
        for (const path of wordPaths(ctx, cwds, value, origin.from, what)) load(ctx, path, { ...origin, via: origin.via === 'code' ? 'code' : 'preload', what: `${what} ${option}` });
        if (packageNameFromSpecifier(value)) preload(ctx, value, cwds, { ...origin, guess: true }, what);
      }
      continue;
    }
    if (entry.class === 'c') cannotFind(ctx, origin, `${what} gives node ${option}`);
    test ||= entry.loads === 'test';
    url ||= entry.loads === 'url';
    let value = given, known = !dynamic;
    if (value === null && entry.takes === 'value') {
      value = words[++i]?.text ?? '';
      known = !words[i]?.dynamic;
    }
    if (!known || value === null) continue;
    if (entry.loads === 'preload') {
      if (option !== '--test-reporter' || !NODE_REPORTERS.has(value)) preload(ctx, value, cwds, origin, what);
    } else if (entry.loads === 'env-file') {
      const paths = wordPaths(ctx, cwds, value, origin.from, what);
      if (option === '--env-file' && !paths.some((path) => look(ctx, path))) note(ctx, { kind: 'missing', where: origin.from, what: `${what} reads ${value}` });
      for (const path of paths) optionsFile(ctx, dirname(path), path, origin, true);
    } else if (entry.loads === 'eval') ctx.queue.push({ text: value, from: origin.from });
    else if (entry.loads === 'run') {
      // node --run <name>: that script of the nearest package.json (no pre or post scripts).
      const outer = ctx.script;
      ctx.script = origin.script;
      const found = [...cwds].map((cwd) => nearestPackage(ctx, cwd));
      if (found.includes(null)) cannotProve(ctx, [value], origin.from, what, 'a folder with no package.json');
      else started(ctx, [value], found);
      ctx.script = outer;
    } else if (entry.loads === 'config') {
      for (const path of wordPaths(ctx, cwds, value, origin.from, what)) configFile(ctx, path, option, cwds, origin, what);
    } else if (entry.loads === 'blob' && !(building && option === '--snapshot-blob')) {
      const paths = wordPaths(ctx, cwds, value, origin.from, what);
      if (!paths.some((path) => look(ctx, path))) note(ctx, { kind: 'missing', where: origin.from, what: `${what} ${option} ${value.slice(0, 80)}` });
      for (const path of paths) if (look(ctx, path)) unreadable(ctx, path, `not read (node ${option} decides what code runs from it)`);
    }
  }
  return words.length;
}

// A JSON file node reads for its own options: --experimental-config-file's (or --config-file's) "nodeOptions" (each preload
// in it), or --build-snapshot-config's "builder" (a script it runs). One that can't be read or parsed is
// unreadable.
function configFile(ctx, path, option, cwds, origin, what) {
  let config;
  try {
    const real = realpathSync(path);
    if (admit(ctx, real).status !== 'inside') return;
    const st = statSync(real);
    if (st.size >= MAX_FILE_BYTES) return unreadable(ctx, real, TOO_BIG);
    config = JSON.parse(readFileSync(real, 'utf8'));
  } catch (err) {
    if (NOTHING_THERE.has(err.code)) return note(ctx, { kind: 'missing', where: origin.from, what: `${what} ${option} ${place(ctx, path)}` });
    return unreadable(ctx, path, err instanceof SyntaxError ? 'not read (not valid JSON)' : `not read (${err.code ?? 'error'})`);
  }
  if (option === '--build-snapshot-config') {
    if (typeof config?.builder === 'string') mustLoad(ctx, [resolve(dirname(path), config.builder)], { ...origin, what: `${what} builds a snapshot with ${config.builder}` });
    return;
  }
  const opts = config?.nodeOptions && typeof config.nodeOptions === 'object' ? config.nodeOptions : {};
  for (const key of Object.keys(opts)) if (nodeOption(`--${key}`).class === 'c') cannotFind(ctx, origin, `${what} ${place(ctx, path)} gives node --${key.slice(0, 80)}`);
  for (const key of ['require', 'import', 'experimental-loader', 'loader']) {
    for (const value of [opts[key]].flat()) if (typeof value === 'string') preload(ctx, value, cwds, origin, `${what} ${place(ctx, path)}`);
  }
}

// A preload (--require, -r, --import, --loader): a path (as require() and import read it, see
// specPaths) is loaded and missing if nothing is there; a package name loads that package. Anything
// else is not understood, and unreadable. From a script, NODE_OPTIONS or .npmrc, `via` is 'preload'.
function preload(ctx, value, cwds, origin, what) {
  const via = origin.via === 'code' ? 'code' : 'preload';
  if (value.startsWith('.') || isAbsolute(value) || value.startsWith('file:')) {
    return mustLoad(ctx, [...cwds].flatMap((cwd) => specPaths(cwd, value)), { ...origin, via, what: `${what} preloads ${value}` });
  }
  const left = [...cwds].map((cwd) => leavesPackage(cwd, value));
  if (left[0]?.paths) return mustLoad(ctx, left.flatMap((l) => l.paths), { ...origin, via, what: `${what} preloads ${value}` });
  const name = left[0] ? left[0].name : packageNameFromSpecifier(value);
  if (name) {
    const guess = origin.guess ? { guess: true, script: origin.script, manifests: declaring(ctx, join(ctx.realRoot, posix.dirname(origin.from))) } : {};
    return ctx.evidence.push({ kind: 'package', from: origin.from, line: origin.line, via, name, spec: value, ...guess });
  }
  unreadable(ctx, origin.from, `${what} preload ${value.slice(0, 80)} not understood`);
}

// NODE_OPTIONS or .npmrc node-options, read as node's options (see nodeArgs).
function nodeOptions(ctx, text, cwds, origin, what) {
  const words = nodeOptionWords(text);
  if (!words) return unreadable(ctx, origin.from, `${what} not understood (an unclosed quote)`);
  nodeArgs(ctx, words, 0, cwds, origin, what, true);
}

// The NODE_OPTIONS an env file or .npmrc (node-options) sets, read from `path` if it is admitted, and (an
// env file, `env`) a class (c) variable it sets (see cannotFind).
function optionsFile(ctx, dir, path, origin, env = false) {
  let text, real;
  try {
    real = realpathSync(path);
    if (admit(ctx, real).status !== 'inside') return;
    const st = statSync(real);
    if (!st.isFile()) return;
    if (st.size >= MAX_FILE_BYTES) return unreadable(ctx, real, TOO_BIG);
    text = readFileSync(real, 'utf8');
  } catch (err) {
    if (!NOTHING_THERE.has(err.code)) unreadable(ctx, path, `not read (${err.code ?? 'error'})`);
    return;
  }
  if (ctx.optionFiles.has(`${real}\0${origin.script}`)) return;
  ctx.optionFiles.add(`${real}\0${origin.script}`);
  const where = place(ctx, real);
  if (/^\s*script-shell\s*=/m.test(text)) unreadable(ctx, real, 'not followed (npm runs scripts with another shell)');
  for (const [, value] of text.matchAll(/^[ \t]*(?:export[ \t]+)?(?:NODE_OPTIONS|node-options)[ \t]*=[ \t]*(.*)$/gm)) {
    nodeOptions(ctx, value.replace(/^(["'])(.*)\1\s*$/, '$2'), new Set([dir]), { from: where, line: 1, via: 'preload', script: origin.script }, 'NODE_OPTIONS');
  }
  if (env) {
    for (const line of text.split('\n')) {
      const variable = UNPROVEN_VARIABLE.exec(line.replace(/^[ \t]*(?:export[ \t]+)?/, '').replace(/[ \t]+=/, '='))?.[1];
      if (variable) cannotFind(ctx, { from: where, script: origin.script }, `sets ${variable}`);
    }
  }
}

// A file a script or a bin entry runs directly (`as` 'exec'), or a shell runs (`as` 'shell'). A shell
// reads it as shell commands when a shell runs it, when its name or #! line says it is one, or when it
// runs directly with no #! line and no JavaScript name (sh runs it; then without warnings). Run directly, it is also loaded as
// JavaScript (`origin`), and one whose #! line names another interpreter gets a warning (a JavaScript
// file with no #! line gets none). Returns whether anything is there.
function runs(ctx, dir, path, depth, as, origin) {
  const found = as === 'exec' ? load(ctx, path, origin) : Boolean(look(ctx, path));
  let real, text;
  try {
    real = realpathSync(path);
    if (admit(ctx, real).status !== 'inside') return found;
    const st = statSync(real);
    if (st.isDirectory()) return packageLoads(ctx, resolve(path)), found;
    if (!st.isFile() || st.size >= MAX_FILE_BYTES || ctx.shellFiles.has(`${real}\0${as}\0${ctx.script}`)) return found;
    text = readFileSync(real, 'utf8');
  } catch {
    return found; // nothing there, or recorded by load
  }
  ctx.shellFiles.add(`${real}\0${as}\0${ctx.script}`); // each file once for each way and script it is run by
  const bang = shebang(text);
  if (as === 'shell' || /\.(?:sh|bash)$/.test(real) || SHELLS.has(bang?.interpreter)) {
    scriptPaths(ctx, dir, text, place(ctx, real), 'shell commands', depth + 1);
  } else if (as === 'exec' && !bang && !SOURCE_EXT.test(real)) {
    // Run directly without a #! line, sh reads it as shell commands; it may as well be JavaScript (it is
    // loaded as that too), so only the loads it shows count, without warnings.
    scriptPaths(ctx, dir, text, place(ctx, real), 'shell commands', depth + 1, false);
  } else if (as === 'exec' && bang && !NODE.test(bang.interpreter) && !RUNS_SCRIPTS.has(bang.interpreter)) {
    notFollowed(ctx, origin.from, `${origin.what} runs ${place(ctx, real)} with ${bang.interpreter.slice(0, 40) || 'an empty #! line'}, whose loads the scan does not follow`);
  }
  return found;
}

// What package.json in `dir` (the project root, a workspace, a folder a script runs npm in) names: main,
// bin, module, browser and exports targets (what runs the package), imports targets, every load its
// scripts and .npmrc name, its workspaces' own package.json files, and every package it names (see
// namesIn). A field of a type Node and npm ignore is ignored.
function packageLoads(ctx, dir) {
  if (ctx.packages.has(dir)) return;
  ctx.packages.add(dir);
  // Only its own scripts' records carry a script; restore the one that runs npm in this folder, if any.
  const outer = ctx.script;
  ctx.script = undefined;
  packageFields(ctx, dir);
  ctx.script = outer;
}

function packageFields(ctx, dir) {
  const pkg = readPackage(dir, ctx);
  if (!pkg || typeof pkg !== 'object') return;
  const real = realpathSync(join(dir, 'package.json'));
  const from = place(ctx, real);
  ctx.manifests.push({ dir: dirname(real), rel: from, name: typeof pkg.name === 'string' ? pkg.name : null });
  const entry = (what) => ({ from, line: 1, via: 'entry', what });
  for (const name of namesIn(pkg)) ctx.evidence.push({ kind: 'package', from, line: 1, via: 'manifest', name, named: true });
  for (const field of ['main', 'module']) if (typeof pkg[field] === 'string') mustLoad(ctx, [resolve(dir, pkg[field])], entry(`${field} ${pkg[field]}`));
  const bins = typeof pkg.bin === 'string' ? { [pkg.name ?? '']: pkg.bin } : pkg.bin && typeof pkg.bin === 'object' && !Array.isArray(pkg.bin) ? pkg.bin : {};
  for (const [name, path] of Object.entries(bins)) {
    const what = `bin ${String(name).slice(0, 80)} ${String(path).slice(0, 80)}`;
    if (typeof path === 'string' && !runs(ctx, dir, resolve(dir, path), 0, 'exec', entry(`bin ${String(name).slice(0, 80)}`))) note(ctx, { kind: 'missing', where: from, what });
  }
  // browser is a file, or an object whose values are files ("./x.js") or packages, which namesIn covers.
  const browser = typeof pkg.browser === 'string' ? [pkg.browser]
    : Object.values(pkg.browser && typeof pkg.browser === 'object' ? pkg.browser : {}).filter((v) => typeof v === 'string' && (v.startsWith('.') || v.startsWith('/')));
  for (const path of browser) mustLoad(ctx, [resolve(dir, path)], entry(`browser ${path}`));
  for (const value of strings(pkg.exports)) target(ctx, dir, value, entry(`target ${value}`));
  for (const value of strings(pkg.imports)) target(ctx, dir, value, { from, line: 1, via: 'listed', what: `target ${value}` });
  if (pkg.scripts !== undefined && (!pkg.scripts || typeof pkg.scripts !== 'object')) unreadable(ctx, from, 'scripts not read (not an object)');
  optionsFile(ctx, dir, join(dir, '.npmrc'), { from, line: 1, via: 'preload' });
  for (const [name, text] of Object.entries(pkg.scripts ?? {})) {
    ctx.script = `${from} scripts.${name}`;
    ctx.evidence.push({ kind: 'script', id: ctx.script, from, name });
    if (typeof text === 'string') scriptPaths(ctx, dir, text, from, `scripts.${name}`);
    else unreadable(ctx, from, `scripts.${name} not read (not a string)`);
  }
  for (const pattern of strings(pkg.workspaces)) {
    if (!pattern.startsWith('!')) for (const path of matches(ctx, dir, pattern, from, `workspaces ${pattern}`)) if (look(ctx, path)?.isDirectory()) packageLoads(ctx, resolve(path));
  }
}

// The package.json "imports" entries a "#name" specifier in `file` maps to: Node uses the nearest
// package.json above the file. An exact key, or a pattern key with one "*" whose text replaces the "*"
// in its targets. [{ dir, target }].
function subpathTargets(ctx, file, spec) {
  for (let dir = dirname(file); dir === ctx.realRoot || dir.startsWith(ctx.realRoot + sep); dir = dirname(dir)) {
    if (!ctx.scopes.has(dir)) ctx.scopes.set(dir, look(ctx, join(dir, 'package.json')) ? { imports: readPackage(dir, ctx)?.imports } : undefined);
    const scope = ctx.scopes.get(dir);
    if (scope) {
      const map = scope.imports && typeof scope.imports === 'object' ? scope.imports : {};
      if (Object.hasOwn(map, spec)) return strings(map[spec]).map((target) => ({ dir, target }));
      for (const [key, value] of Object.entries(map)) {
        const star = key.indexOf('*');
        if (star === -1 || key.indexOf('*', star + 1) !== -1) continue;
        const [prefix, suffix] = [key.slice(0, star), key.slice(star + 1)];
        if (spec.length >= key.length - 1 && spec.startsWith(prefix) && spec.endsWith(suffix)) {
          const text = spec.slice(prefix.length, spec.length - suffix.length);
          return strings(value).map((target) => ({ dir, target: target.replaceAll('*', text) }));
        }
      }
      return [];
    }
    if (dir === ctx.realRoot) return [];
  }
  return [];
}

// The folders ('' for the project root) of every package.json from `dir` up to the project root, the
// nearest first: their declarations decide how a test file's loads count (see reduce in evidence.js).
// The root's and every lockfile-listed folder's are in the project model; for any other, a 'manifest'
// record says once what it declares, or why it was not read or understood (then it declares nothing
// the reducer can trust): not JSON, not an object, a dependency list that is not an object of version
// strings (as loadProject requires of the package.json files it reads), or a link that leads out of the
// files the scan may read.
const DECLARE = [['dependencies', 'prod'], ['optionalDependencies', 'prod'], ['peerDependencies', 'prod'], ['devDependencies', 'dev']];
function declaring(ctx, dir) {
  if (ctx.nearest.has(dir)) return ctx.nearest.get(dir);
  const chain = [];
  for (let d = dir; d === ctx.realRoot || d.startsWith(ctx.realRoot + sep); d = dirname(d)) {
    const folder = d === ctx.realRoot ? '' : place(ctx, d);
    const path = join(d, 'package.json');
    if (ctx.workspaceRoots.includes(folder)) chain.push(folder);
    else if (ctx.declares.has(folder) || look(ctx, path) || entry(path)) {
      chain.push(folder);
      if (!ctx.declares.has(folder)) ctx.evidence.push({ kind: 'manifest', dir: folder, where: place(ctx, path), ...declared(ctx, path) });
      ctx.declares.add(folder);
    }
    if (d === ctx.realRoot) break;
  }
  ctx.nearest.set(dir, chain);
  return chain;
}

// Whether anything is at `path`, a dangling link included; an error other than "nothing there" says yes.
function entry(path) {
  try {
    return Boolean(lstatSync(path, { throwIfNoEntry: false }));
  } catch (err) {
    return !NOTHING_THERE.has(err.code);
  }
}

// What the package.json at `path` declares: { prod, dev } (names), or { reason } it was not read.
function declared(ctx, path) {
  let pkg;
  try {
    const spot = admit(ctx, path);
    if (spot.status !== 'inside') return { reason: 'not read (it leads out of the files the scan reads)' };
    const st = statSync(spot.path);
    if (!st.isFile()) return { reason: 'not read (not a regular file)' };
    if (st.size >= MAX_FILE_BYTES) return { reason: TOO_BIG };
    pkg = JSON.parse(readFileSync(spot.path, 'utf8'));
  } catch (err) {
    return { reason: err instanceof SyntaxError ? 'not read (not valid JSON)' : `not read (${err.code ?? 'error'})` };
  }
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) return { reason: 'not read (not an object)' };
  const out = { prod: [], dev: [] };
  for (const [field, kind] of DECLARE) {
    const list = pkg[field];
    if (list === undefined) continue;
    if (!list || typeof list !== 'object' || Array.isArray(list) || Object.values(list).some((v) => typeof v !== 'string')) {
      return { reason: `not understood (${field} is not an object of version strings)` };
    }
    out[kind].push(...Object.keys(list));
  }
  return out;
}

// Read one queued file, or inline code a script runs (node -e), and record what it loads.
function readOne(ctx, item, workspaceRoots, names) {
  const rel = item.path ? place(ctx, item.path) : item.from;
  const raw = item.text ?? readFileSync(item.path, 'utf8');
  // Node drops a byte order mark before it compiles a file; the kernel does not, so after one, "#!" is
  // no #! line (see shebang) and the line is a comment to Node.
  const text = raw.replace(/^\ufeff/, '');
  if (item.path) {
    const context = isTestPath(rel, workspaceRoots) ? 'test' : CONFIG_FILE.test(rel) ? 'config' : 'runtime';
    ctx.evidence.push({ kind: 'source', file: rel, context, ...(context === 'test' ? { manifests: declaring(ctx, dirname(item.path)) } : {}) });
  }
  const at = (line) => ({ from: rel, line, via: 'code' });
  const base = item.path ? dirname(item.path) : ctx.realRoot;
  // A #! line that starts node with options: its preloads load first, wherever this file runs.
  // A #! line that starts npm, yarn or pnpm starts package.json scripts, as a bin's shell file does.
  const bang = item.path ? shebang(raw) : null;
  if (bang && (NODE.test(bang.interpreter) || RUNS_SCRIPTS.has(bang.interpreter))) {
    const cwds = new Set([base, ...bang.chdir.map((dir) => resolve(base, dir))]);
    const outer = ctx.script;
    ctx.script = undefined;
    if (bang.unproven) uncertain(ctx, rel, undefined, `#! line: env ${bang.unproven}, which the scan cannot prove (the options after node count)`);
    if (NODE.test(bang.interpreter)) nodeArgs(ctx, bang.args, 0, cwds, at(1), '#! line');
    else scriptsRun(ctx, [{ text: bang.program }, ...bang.args], 0, cwds, rel, '#! line', null);
    ctx.script = outer;
  }
  for (const { name, line, named, spec, dynamic, partial } of specifiers(text, rel, names)) {
    if (dynamic || (!name && spec == null)) {
      notFollowed(ctx, `${rel}:${line}`, 'loads a name built at run time');
      continue;
    }
    if (name) {
      packageLoad(ctx, item.path ?? join(ctx.realRoot, rel), rel, line, name, spec ?? name, named);
      continue;
    }
    // A path (also a file: URL, or C:\\ on Windows), or a folder whose package.json names the main
    // file. A relative path or file: URL that leads nowhere is missing; an absolute path is loaded when
    // it is there (in browser code "/x" is a URL of the site).
    const paths = specPaths(base, spec);
    const origin = { ...at(line), what: `loads ${spec}` };
    if (!partial && (spec.startsWith('.') || spec.startsWith('file:'))) mustLoad(ctx, paths, origin);
    else for (const path of paths) load(ctx, path, origin);
    if (spec.startsWith('#') && item.path) {
      const targets = subpathTargets(ctx, item.path, spec);
      if (!targets.length) note(ctx, { kind: 'missing', where: rel, what: `loads ${spec.slice(0, 80)}` });
      for (const { dir, target: value } of targets) {
        if (value.startsWith('./')) mustLoad(ctx, [resolve(dir, value)], origin);
        else if (packageNameFromSpecifier(value)) packageLoad(ctx, item.path, rel, line, packageNameFromSpecifier(value), value, false);
      }
    }
  }
}

// A bare name whose subpath has a "." or ".." part: Node joins it to each node_modules folder it
// searches from `base` (whether or not the package is there) and normalises the path. One that stays
// in node_modules (lodash/../x is node_modules/x) names the package it leads to: { name } (null if it
// names none); one that leaves it names a file from each of those folders: { paths }. Null for any
// other name.
function leavesPackage(base, spec) {
  if (!spec.split('/').some((p) => p === '.' || p === '..')) return null;
  const inside = posix.normalize(`node_modules/${spec}`);
  if (inside.startsWith('node_modules/')) return { name: packageNameFromSpecifier(inside.slice('node_modules/'.length)) };
  const paths = [];
  for (let dir = base; ; dir = dirname(dir)) {
    if (basename(dir).toLowerCase() !== 'node_modules') paths.push(join(dir, 'node_modules', spec));
    if (dirname(dir) === dir) return { paths };
  }
}

// `rel` loads the package `name` (as `spec`); a subpath that leaves the package's folder is the package
// or the files it leads to (see leavesPackage). When a node_modules folder
// in the project holds that name and package-lock.json does not list it, a warning says its loads are
// not followed (it is never read).
function packageLoad(ctx, file, rel, line, name, spec, named) {
  const left = named ? null : leavesPackage(dirname(file), spec);
  if (left?.paths) return mustLoad(ctx, left.paths, { from: rel, line, via: 'code', what: `loads ${spec}` });
  if (left && !left.name) return notFollowed(ctx, `${rel}:${line}`, `loads ${spec.slice(0, 80)}, which names no package`);
  if (left) name = left.name;
  ctx.evidence.push({ kind: 'package', from: rel, line, via: 'code', name, spec, ...(named ? { named: true } : {}) });
  if (named || !ctx.listed || name.split('/').some((s) => s === '.' || s === '..' || s.includes('\\'))) return;
  for (let dir = dirname(file); dir === ctx.realRoot || dir.startsWith(ctx.realRoot + sep); dir = dirname(dir)) {
    const key = `${dir}\0${name}`;
    if (ctx.looked.has(key)) return;
    ctx.looked.add(key);
    if (basename(dir).toLowerCase() !== 'node_modules' && look(ctx, join(dir, 'node_modules', ...name.split('/')))) {
      const folder = place(ctx, join(dir, 'node_modules', ...name.split('/')));
      if (!ctx.listed(folder)) notFollowed(ctx, `${rel}:${line}`, `loads ${name} from ${folder}, which package-lock.json does not list, so its loads are not followed`);
      return;
    }
    if (dir === ctx.realRoot) return;
  }
}

// The evidence for the project in `projectDirArg`. `workspaces` are workspace folders relative to it
// ("packages/app"); each one's top-level test and build folders are treated like the project root's. A
// string that is exactly one of `names` is recorded as `named`. `listed(path)` says whether
// package-lock.json has an entry at a project-relative path ("node_modules/x").
export function collect(projectDirArg, { workspaces = [], names = new Set(), listed } = {}) {
  const projectDir = resolve(projectDirArg);
  const workspaceRoots = ['', ...workspaces];
  const realRoot = realpathSync(projectDir);
  const ctx = {
    root: projectDir,
    realRoot,
    roots: new Set(workspaceRoots.map((w) => (w ? join(projectDir, ...w.split('/')) : projectDir))),
    listed,
    seen: new Set([realRoot]),
    queue: [], // { path } a file to read, or { text, from } code a script runs inline
    evidence: [],
    noted: new Set(),
    loads: new Map(),
    shellFiles: new Set(),
    optionFiles: new Set(),
    packages: new Set(),
    scopes: new Map(),
    looked: new Set(),
    manifests: [], // every package.json read: { dir, rel, name }
    workspaceRoots,
    nearest: new Map(), // folder -> the folders of the package.json files from it up to the root (see declaring)
    declares: new Set(), // package.json folders whose declarations are recorded (see declaring)
    pending: [], // script starts whose workspace selectors wait for every package.json (see selected)
    script: undefined, // the package.json script being read, if any
    work: 0, // script words followed (see MAX_SCRIPT_WORK)
  };
  walk(projectDir, ctx);
  for (const root of ctx.roots) packageLoads(ctx, root);
  for (let i = 0; i < ctx.queue.length || ctx.pending.length; i++) {
    if (i === ctx.queue.length) { selected(ctx); i--; continue; }
    readOne(ctx, ctx.queue[i], workspaceRoots, names);
  }
  return ctx.evidence;
}
