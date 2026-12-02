// Import-level reachability: which packages does the project's own code actually load?
// This is deliberately simple and honest about it. It finds require(), import,
// export ... from, dynamic import() and createRequire() calls with package names in
// the project's source files. It does not build a call graph, so "imported" means
// "the code loads it", not "the vulnerable function is proven to run".
//
// When in doubt it errs toward "loaded": a false "imported" costs a reviewer a look,
// a false "not imported" hides a reachable vulnerability below the CI gate.

import { readdirSync, readFileSync, lstatSync, statSync, realpathSync, openSync, readSync, closeSync } from 'node:fs';
import { dirname, join, relative, resolve, sep, posix } from 'node:path';

const SOURCE_EXT = /\.(?:(?:c|m)?(?:j|t)sx?|vue|svelte|astro)$/;
export const MAX_FILE_BYTES = 2_000_000;
// Never source code, wherever they appear.
const SKIP_ANYWHERE = new Set(['node_modules', '.git']);
// Build output and tool output, skipped only at the top of the project or a workspace,
// so a source folder that happens to be called "build" is still scanned.
const SKIP_AT_ROOT = new Set(['dist', 'build', 'coverage', 'evidence', '.next']);
// Test folders count as test code only at the top of the project or a workspace
// ("test/", "spec/"); "__tests__" is a test folder anywhere. Files named
// *.test.js / *.spec.js are tests anywhere.
const TEST_DIRS_AT_ROOT = new Set(['test', 'tests', '__tests__', 'spec']);
const TEST_FILE = /\.(?:test|spec)\.(?:c|m)?(?:j|t)sx?$/;
// Tool configuration such as vite.config.js or jest.config.ts. A development-only package
// that only these files load is build tooling, not something the app runs (see resolveImports).
const CONFIG_FILE = /\.config\.(?:c|m)?(?:j|t)s$/;

// 'lodash/merge' -> 'lodash', '@scope/pkg/sub' -> '@scope/pkg', './local' -> null
export function packageNameFromSpecifier(spec) {
  if (!spec || spec.startsWith('.') || spec.startsWith('/') || /^[a-z][a-z0-9+.-]*:/i.test(spec) || spec.startsWith('#')) return null;
  const parts = spec.split('/');
  if (spec.startsWith('@')) return parts.length >= 2 && parts[1] ? parts.slice(0, 2).join('/') : null;
  return parts[0] || null;
}

// The static prefix of a template literal names a package only if it is complete:
// `lodash/${x}` -> lodash, `@scope/pkg/${x}` -> @scope/pkg, `lod${x}` -> null.
function packageFromTemplate(text, complete) {
  if (complete) return packageNameFromSpecifier(text);
  const parts = text.split('/');
  const needed = text.startsWith('@') ? 3 : 2; // the name, then a "/"
  return parts.length >= needed ? packageNameFromSpecifier(text) : null;
}

function hasNodeShebang(file) {
  let fd;
  try {
    fd = openSync(file, 'r');
    const buf = Buffer.alloc(128);
    const n = readSync(fd, buf, 0, buf.length, 0);
    const first = buf.toString('utf8', 0, n).split('\n')[0];
    return /^#!.*\b(?:node|nodejs|bun|deno|tsx|ts-node)\b/.test(first);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

// Collect source files under `dir`. Symlinks are followed only when they point back
// inside the project, and each real directory is visited once, so a link to "/" or a
// link loop can't escape the project or recurse forever.
function walk(dir, ctx, out) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return out;
  }
  const atRoot = ctx.roots.has(dir);
  for (const entry of entries) {
    if (SKIP_ANYWHERE.has(entry) || (atRoot && SKIP_AT_ROOT.has(entry))) continue;
    const full = join(dir, entry);
    let st;
    try {
      st = lstatSync(full);
      if (st.isSymbolicLink()) {
        const real = realpathSync(full);
        if (real !== ctx.realRoot && !real.startsWith(ctx.realRoot + sep)) continue;
        st = statSync(full);
        if (st.isDirectory()) {
          if (ctx.seen.has(real)) continue;
          ctx.seen.add(real);
        }
      } else if (st.isDirectory()) {
        const real = realpathSync(full);
        if (ctx.seen.has(real)) continue;
        ctx.seen.add(real);
      }
    } catch {
      continue;
    }
    if (st.isDirectory()) walk(full, ctx, out);
    else if (st.isFile() && (SOURCE_EXT.test(entry) || !entry.includes('.'))) {
      // Each file once, by its real path: that is where Node resolves its imports from, and
      // it decides runtime vs test code (a test folder that links to src/ doesn't make src/ tests).
      let real;
      try {
        real = realpathSync(full);
      } catch {
        continue;
      }
      if (ctx.seen.has(real)) continue;
      // An extensionless file without a Node shebang is read only if something loads it (see
      // findImports): Node runs it as JavaScript when code requires it by path.
      if (!SOURCE_EXT.test(entry) && !hasNodeShebang(full)) {
        ctx.extensionless.add(real);
        continue;
      }
      ctx.seen.add(real);
      if (st.size < MAX_FILE_BYTES) out.push(real);
      else ctx.skipped.push(real);
    }
  }
  return out;
}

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

// Words and punctuation after which "/" starts a regular expression rather than a division.
// Not after ")", "]", "}" or "<": that is division, or a JSX closing tag. Nor after one of these
// words used as a property name (foo.return, foo?.in, this.#of): that is division too.
const REGEX_AFTER_WORD = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
const REGEX_AFTER_PUNCT = new Set(['(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';', '+', '-', '*', '%', '~', '^', '>']);

function regexCanStart(prev, beforePrev, next) {
  if (next === '>') return false; // "/>" closes a JSX tag
  if (!prev) return true;
  if (prev.literal || prev.regex) return false;
  if (!/^[\w$]/.test(prev.value)) return REGEX_AFTER_PUNCT.has(prev.value);
  return REGEX_AFTER_WORD.has(prev.value) && beforePrev?.value !== '.' && beforePrev?.value !== '#';
}

// The offset just past the regular expression that starts at text[i], or -1 if it doesn't
// end on its line. "/" inside a character class ([/]) doesn't end it.
function regexEnd(text, i) {
  let inClass = false;
  for (let k = i + 1; k < text.length; k++) {
    const ch = text[k];
    if (ch === '\n') return -1;
    if (ch === '\\') {
      if (text[k + 1] === '\n') return -1;
      k++;
    } else if (ch === '[') inClass = true;
    else if (ch === ']') inClass = false;
    else if (ch === '/' && !inClass) {
      k++;
      while (k < text.length && /[a-z]/i.test(text[k])) k++;
      return k;
    }
  }
  return -1;
}

// A word character. The tokenizer splits code into words and single other characters, and
// rawHits must split it the same way: a createRequire alias is known by the last such token
// of its name, so `chargé` is known as "é" and `loaders[0]` as "]".
const WORD = /[\w$]/;
// After a backslash in a string: \xHH, \uHHHH, \u{H...} or a legacy octal escape (\0 to \377).
const ESCAPE = /^(?:x([\da-f]{2})|u([\da-f]{4})|u\{([\da-f]{1,6})\}|([0-3][0-7]{0,2}|[4-7][0-7]?))/i;

// The escape after the backslash at text[i - 1], as { point, length }, or null if it is none of ESCAPE.
function escapeAt(text, i) {
  const code = ESCAPE.exec(text.slice(i, i + 9));
  const point = !code ? -1 : code[4] ? parseInt(code[4], 8) : parseInt(code[1] ?? code[2] ?? code[3], 16);
  return point !== -1 && point <= 0x10ffff ? { point, length: code[0].length } : null;
}

// A single lexical pass avoids both declaration-length limits and regex backtracking.
// This is an import inventory, not a JavaScript parser, and it says where imports are. It can
// misread a file (a division read as a regular expression, "/*" in JSX text read as a comment,
// an apostrophe in JSX text read as a quote), so rawHits reads every file again for what it
// misses. A line with a quote that has no partner on it, or a "/" that looks like the start of
// a regular expression but never ends, is given up on: its quotes and slashes stay punctuation.
// Strings are decoded as Node decodes them (\xHH, \uHHHH, \u{H...}, legacy octal, line
// continuations). `i` and `max` let rawHits read a single string: start at offset i, stop
// after max tokens.
function tokens(text, i = 0, max = Infinity) {
  const out = [];
  let line = 1, braceDepth = 0;
  let oddLine = 0; // a line given up on: its quotes and slashes stay punctuation
  const templates = [];
  for (; i < text.length && out.length < max;) {
    const c = text[i];
    if (/\s/.test(c)) { if (c === '\n') line++; i++; continue; }
    if (text.startsWith('//', i)) { const end = text.indexOf('\n', i); i = end === -1 ? text.length : end; continue; }
    if (text.startsWith('/*', i)) {
      const close = text.indexOf('*/', i + 2);
      if (close === -1) break;
      for (let k = i; k < close; k++) if (text[k] === '\n') line++;
      i = close + 2;
      continue;
    }
    if (c === '/' && oddLine !== line && regexCanStart(out.at(-1), out.at(-2), text[i + 1])) {
      const close = regexEnd(text, i);
      if (close !== -1) { out.push({ value: '/regex/', regex: true, line }); i = close; continue; }
      oddLine = line;
    }
    const startLine = line;
    const continuation = c === '}' && templates.at(-1) === braceDepth;
    if (c === '`' || continuation || ((c === '"' || c === "'") && oddLine !== line)) {
      const start = i;
      const quote = continuation ? '`' : c;
      let value = '', complete = true, closed = false;
      i++;
      while (i < text.length) {
        if (text[i] === quote) { closed = true; break; }
        if (text[i] === '\n') {
          if (quote !== '`') break; // only template literals span lines
          line++;
        }
        if (quote === '`' && text.startsWith('${', i)) { complete = false; closed = true; break; }
        if (text[i] === '\\' && i + 1 < text.length) {
          i++;
          const escape = text[i];
          const code = escapeAt(text, i);
          if (code) { value += String.fromCodePoint(code.point); i += code.length; continue; }
          if (escape === '\r' && text[i + 1] === '\n') i++; // a line continuation, as below
          if ('\n\r\u2028\u2029'.includes(escape)) { if (text[i] === '\n') line++; i++; continue; }
          value += ({ n: '\n', r: '\r', t: '\t' })[escape] ?? escape;
          i++; continue;
        }
        value += text[i++];
      }
      if (!closed) {
        if (quote === '`') break;
        // No partner on this line: not a string. Keep the quote as punctuation and read on.
        line = startLine;
        oddLine = line;
        out.push({ value: c, line });
        i = start + 1;
        continue;
      }
      if (continuation) { templates.pop(); braceDepth--; }
      else out.push({ value, literal: true, template: quote === '`', complete, line: startLine });
      if (!complete) {
        templates.push(++braceDepth);
        i += 2; // Continue lexing the expression inside ${...}.
      } else i++;
      continue;
    }
    if (WORD.test(c)) {
      const start = i++;
      while (i < text.length && WORD.test(text[i])) i++;
      out.push({ value: text.slice(start, i), line });
    } else {
      if (c === '{') braceDepth++;
      if (c === '}') braceDepth--;
      out.push({ value: c, line }); i++;
    }
  }
  return out;
}

// gap[i] is the offset after the whitespace and comments that begin at offset i: "/* */", and up
// to the next line terminator (LF, CR, U+2028 or U+2029) "//", "<!--" and "-->" (CommonJS reads
// the last two as comments; counting them everywhere can only add loads).
// Filled in one backward pass, so skipping stays linear however the comments are arranged.
function gapEnds(text) {
  const n = text.length;
  const gap = new Int32Array(n + 1);
  gap[n] = n;
  let newline = n; // the next line terminator at or after i
  let close1 = -1, close2 = -1; // the next "*/" at or after i + 1, and at or after i + 2
  const SLASH = 47, STAR = 42;
  for (let i = n - 1, next = -1; i >= 0; i--) {
    const c = text.charCodeAt(i); // character codes: this loop visits every character
    if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) newline = i;
    // Whitespace as /\s/ sees it: tab to carriage return, space, and the ones beyond ASCII.
    if (c === 32 || (c >= 9 && c <= 13) || (c > 127 && /\s/.test(text[i]))) gap[i] = gap[i + 1];
    else if ((c === SLASH && next === SLASH) || text.startsWith('<!--', i) || text.startsWith('-->', i)) gap[i] = gap[newline];
    else if (c === SLASH && next === STAR) gap[i] = close2 === -1 ? n : gap[close2 + 2];
    else gap[i] = i;
    close2 = close1;
    if (c === STAR && next === SLASH) close1 = i;
    next = c;
  }
  return gap;
}

// The word at text[p] and where it ends, as [end, word]. Like the tokenizer's words (see WORD), but
// an escape that Node reads as a word character in a name (\u0072equire is require) is decoded.
function wordAt(text, p) {
  let end = p, word = '';
  for (;;) {
    const from = end;
    while (end < text.length && WORD.test(text[end])) end++;
    word += text.slice(from, end);
    const code = text[end] === '\\' ? escapeAt(text, end + 1) : null;
    if (!code || code.point > 127 || !WORD.test(String.fromCharCode(code.point))) return [end, word];
    word += String.fromCharCode(code.point);
    end += 1 + code.length;
  }
}

// The safety net behind the tokenizer: every file is read again as raw text, without deciding
// what is code, a string, a regular expression or a comment, so no misreading by the tokenizer
// can hide a load. `require`, a createRequire alias, `import` or `from` counts wherever a string
// follows it (after "(" for a call, and `require.resolve(` too), also inside a comment, string
// or regular expression: a false "loaded" costs a reviewer a look, a missed one hides a package
// below the gate. Text is split into the tokenizer's tokens (see wordAt), the gaps between them
// skip whitespace and every kind of comment (see gapEnds), and the string is read as the
// tokenizer reads one (template literals, escapes). Aliases are tracked as specifiers() tracks
// them: the token before "=" when the right side is createRequire( or <token>.createRequire(.
// Those found here are added to `aliases`. Returns { spec, index } hits.
function rawHits(text, aliases) {
  const gap = gapEnds(text);
  const after = (i) => gap[i];
  const isQuote = (c) => c === "'" || c === '"' || c === '`';
  const hits = [];
  const calls = []; // { token, index, at }: a token, then "(" and a quote at offset `at`
  // Tokens before "=", by the offset of the token that starts the right side, and by the offset
  // of the token after "<that token>.".
  const direct = new Map(), member = new Map();
  const expect = (map, at, names) => {
    if (at >= text.length) return;
    const list = map.get(at);
    if (list) for (const name of names) list.push(name);
    else map.set(at, names);
  };
  // Several tokens can share the string at one offset (each one's gap runs through a comment to
  // it), so each string is read once and counts once, for the first: the search stays linear.
  const read = new Set();
  const string = (index, at) => {
    if (read.has(at)) return;
    read.add(at);
    const t = tokens(text, at, 1)[0];
    const spec = !t?.literal ? null : t.template && !t.complete ? packageFromTemplate(t.value, false) : t.value;
    if (spec) hits.push({ spec, index });
  };
  for (let p = 0, end = 0, word = ''; p < text.length; p = end) {
    end = p + 1;
    if (gap[p] !== p && text[p] !== '/') continue; // whitespace
    [end, word] = wordAt(text, p);
    if (end === p) { end = p + 1; word = text[p]; }
    let j = after(end);
    if (direct.size || member.size) {
      for (const map of [direct, member]) {
        const names = map.get(p);
        if (!names) continue;
        map.delete(p);
        if (word === 'createRequire' && text[j] === '(') for (const name of names) aliases.add(name);
        else if (map === direct && text[j] === '.') expect(member, after(j + 1), names);
      }
    }
    if (text[j] === '=') expect(direct, after(j + 1), [word]);
    if ((word === 'import' || word === 'from') && isQuote(text[j])) string(p, j);
    if (text[j] === '.') {
      const [k, name] = wordAt(text, after(j + 1));
      if (name === 'resolve') j = after(k);
    }
    if (text[j] === '(' && isQuote(text[after(j + 1)])) calls.push({ token: word, index: p, at: after(j + 1) });
  }
  for (const call of calls) if (call.token === 'import' || aliases.has(call.token)) string(call.index, call.at);
  return hits;
}

// In .vue, .svelte and .astro files only <script> blocks, and Astro's leading "---" block,
// are JavaScript; the rest is HTML, where an apostrophe is just text.
const SFC_EXT = /\.(?:vue|svelte|astro)$/;

function scriptRanges(text, file) {
  const ranges = [];
  let pos = 0;
  const front = file.endsWith('.astro') ? /^﻿?---\r?\n/.exec(text) : null;
  if (front) {
    const close = text.indexOf('\n---', front[0].length - 1);
    pos = close === -1 ? text.length : close;
    ranges.push([front[0].length, pos]);
  }
  const lower = text.toLowerCase();
  while (pos < text.length) {
    const open = lower.indexOf('<script', pos);
    const gt = open === -1 ? -1 : text.indexOf('>', open);
    if (gt === -1) break;
    const close = lower.indexOf('</script', gt);
    ranges.push([gt + 1, close === -1 ? text.length : close]);
    if (close === -1) break;
    pos = close + 8;
  }
  return ranges;
}

// `text` with everything outside the ranges turned into spaces. Line breaks stay, so offsets
// and line numbers still match the file.
function blank(text, ranges) {
  const spaces = (from, to) => text.slice(from, to).replace(/[^\n]/g, ' ');
  let out = '', pos = 0;
  for (const [start, end] of ranges) {
    out += spaces(pos, start) + text.slice(start, end);
    pos = end;
  }
  return out + spaces(pos, text.length);
}

// Yields { name, spec, line } for each specifier the text imports (name is null for a path such
// as './payload'; spec is null for a template literal with ${...}), and { name, line, named: true } for
// each string that is exactly one of `names` (a framework can load a package by name, as
// Express does with app.set('view engine', 'ejs')).
function* specifiers(text, file = '', names = new Set()) {
  // In .vue, .svelte and .astro files the tokenizer reads only the scripts; rawHits reads it all
  // (a Vue template can call require()).
  const ts = tokens(SFC_EXT.test(file) ? blank(text, scriptRanges(text, file)) : text);
  const aliases = new Set(['require']);
  for (let i = 0; i < ts.length; i++) {
    if (ts[i + 1]?.value !== '=') continue;
    let j = i + 2;
    if (ts[j + 1]?.value === '.') j += 2;
    if (ts[j]?.value === 'createRequire' && ts[j + 1]?.value === '(') aliases.add(ts[i].value);
  }
  const loads = new Set(); // what the tokenizer found, by package name or, for a path, by specifier
  const nameOf = (t) => t.template ? packageFromTemplate(t.value, t.complete) : packageNameFromSpecifier(t.value);
  const ref = (t, line) => {
    const r = { name: nameOf(t), spec: t.template && !t.complete ? null : t.value, line };
    loads.add(r.name ?? r.spec);
    return r;
  };
  const used = new Set(); // string tokens read as import specifiers
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i];
    if (t.literal) {
      if (!used.has(i) && !t.template && names.has(t.value)) yield { name: t.value, line: t.line, named: true };
      continue;
    }
    if (aliases.has(t.value) || t.value === 'import') {
      let j = i + 1;
      if (ts[j]?.value === '.' && ts[j + 1]?.value === 'resolve') j += 2;
      if (ts[j]?.value === '(' && ts[j + 1]?.literal) {
        used.add(j + 1);
        yield ref(ts[j + 1], t.line);
        continue;
      }
    }
    if (t.value !== 'import' && t.value !== 'export') continue;
    if (ts[i + 1]?.value === '(' || ts[i + 1]?.value === '.') continue;
    let j = i + 1;
    if (t.value === 'import' && ts[j]?.literal) {
      used.add(j);
      yield ref(ts[j], t.line);
      i = j; continue;
    }
    for (; j < ts.length; j++) {
      const v = ts[j].value;
      if (v === ';' || v === 'import' || v === 'export' || v === '(' || ts[j].literal) break;
      if (v === 'from' && ts[j + 1]?.literal) {
        used.add(j + 1);
        yield ref(ts[j + 1], t.line);
        j += 2; break;
      }
    }
    // Resume at the token that ended the declaration. If that is "(", resume one earlier:
    // TypeScript's `import x = require('y')` puts a require call inside the declaration.
    // Each token is still visited a bounded number of times, even for malformed declarations.
    i = Math.max(i, ts[j]?.value === '(' ? j - 2 : j - 1);
  }
  // What only rawHits found, with line numbers counted in one pass over the text.
  let line = 1, pos = 0;
  for (const hit of rawHits(text, aliases).sort((a, b) => a.index - b.index)) {
    for (; pos < hit.index; pos++) if (text.charCodeAt(pos) === 10) line++;
    const name = packageNameFromSpecifier(hit.spec);
    if (!loads.has(name ?? hit.spec)) yield { name, spec: hit.spec, line };
  }
}

// The files that package.json in `dir` names as main and, with `bin`, as bin entries. Read only in a
// folder walk() visited, and only a package.json that is a file inside the project.
function packageEntries(dir, bin, ctx) {
  let pkg;
  try {
    const file = realpathSync(join(dir, 'package.json'));
    const st = statSync(file);
    if (!ctx.seen.has(realpathSync(dir)) || !file.startsWith(ctx.realRoot + sep) || !st.isFile() || st.size >= MAX_FILE_BYTES) return [];
    pkg = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return [];
  }
  const bins = !bin ? [] : typeof pkg?.bin === 'string' ? [pkg.bin] : Object.values(pkg?.bin ?? {});
  return [pkg?.main, ...bins].filter((p) => typeof p === 'string').map((p) => resolve(dir, p));
}

// Returns Map(packageName -> { runtime: [file:line], test: [file:line], config: [file:line] }).
// `workspaces` are workspace folders relative to projectDir ("packages/app"); each one's
// top-level build and test folders are treated like the project root's. A string that is
// exactly one of `names` is recorded too, as `named`; resolveImports decides whether it counts.
export function findImports(projectDirArg, { workspaces = [], names = new Set() } = {}) {
  const projectDir = resolve(projectDirArg);
  const found = new Map();
  found.records = [];
  const locations = new Map();
  const workspaceRoots = ['', ...workspaces];
  const ctx = {
    realRoot: realpathSync(projectDir),
    roots: new Set(workspaceRoots.map((w) => (w ? join(projectDir, ...w.split('/')) : projectDir))),
    seen: new Set([realpathSync(projectDir)]),
    skipped: [],
    extensionless: new Set(), // real paths of extensionless files walk() leaves to be loaded
  };
  const files = walk(projectDir, ctx, []);
  // Node runs a file as JavaScript when code loads it by path, whatever its extension and wherever it
  // is in the project, even in a folder walk() skips as build output (dist/entry.cjs, entry.txt). The
  // path is tried as Node's require() tries it: as is, with ".js", then as a folder's index.js. Only a
  // regular file inside the project, outside node_modules and .git, is read. The project's or a
  // workspace's package.json main or bin (`fromCode` false) is read only if walk() left it unread for
  // having no extension.
  const load = (path, fromCode = true) => {
    for (const candidate of [path, `${path}.js`, join(path, 'index.js')]) {
      let real, st;
      try {
        real = realpathSync(candidate);
        st = statSync(real);
      } catch {
        continue;
      }
      if (!st.isFile()) continue;
      const inside = real.startsWith(ctx.realRoot + sep) && !relative(ctx.realRoot, real).split(sep).some((s) => SKIP_ANYWHERE.has(s));
      if (!inside || ctx.seen.has(real) || (!fromCode && !ctx.extensionless.has(real))) return;
      ctx.seen.add(real);
      if (st.size < MAX_FILE_BYTES) files.push(real);
      else ctx.skipped.push(real);
      return;
    }
  };
  for (const root of ctx.roots) for (const entry of packageEntries(root, true, ctx)) load(entry, false);
  for (let f = 0; f < files.length; f++) {
    const file = files[f];
    const rel = relative(ctx.realRoot, file).split(sep).join('/');
    const kind = isTestPath(rel, workspaceRoots) ? 'test' : CONFIG_FILE.test(rel) ? 'config' : 'runtime';
    const text = readFileSync(file, 'utf8');
    for (const { name, line, named, spec } of specifiers(text, rel, names)) {
      if (!name) {
        // A path, or a folder whose package.json names the main file. Files added are read in turn.
        if (spec?.startsWith('.') || spec?.startsWith('/')) {
          const target = resolve(dirname(file), spec);
          load(target);
          for (const main of packageEntries(target, false, ctx)) load(main);
        }
        continue;
      }
      if (!found.has(name)) found.set(name, { runtime: [], test: [], config: [] });
      const where = found.get(name)[kind];
      const loc = `${rel}:${line}`;
      const key = `${name}\0${kind}\0${named ? 'named' : ''}`;
      if (!locations.has(key)) locations.set(key, new Set());
      if (!locations.get(key).has(loc)) {
        locations.get(key).add(loc);
        if (!named) where.push(loc);
        found.records.push({ name, file: rel, kind, loc, ...(named ? { named: true } : {}) });
      }
    }
  }
  // Files too large to read: their imports are not counted, so the caller warns about them.
  found.skipped = ctx.skipped.map((file) => relative(ctx.realRoot, file).split(sep).join('/'));
  return found;
}

// Bind source imports to installed paths before tracing their dependencies. The same
// name in another workspace must not borrow this source file's evidence.
//   - A string that names a package counts only for a direct dependency the project declares
//     for production (not devDependencies): level "named".
//   - A config file (vite.config.js) loading a development-only package is build tooling:
//     level "config-only". Loading anything else from a config file counts as runtime code.
export function resolveImports(project, imports) {
  const reached = new Map();
  const roots = new Map();
  for (const record of imports.records) {
    const dirname = posix.dirname(record.file);
    const root = project.resolveDependency(dirname === '.' ? '' : dirname, record.name);
    if (!root) continue;
    if (record.named && !root.declaredBy?.some((d) => d.kind !== 'dev')) continue;
    let kind = record.kind;
    if (kind === 'config' && !root.dev) kind = 'runtime';
    const key = `${root.path}\0${kind}\0${record.named ? 'named' : ''}`;
    if (!roots.has(key)) roots.set(key, { root, kind, named: Boolean(record.named), evidence: new Set() });
    roots.get(key).evidence.add(record.loc);
  }
  for (const { root, kind, named, evidence } of roots.values()) {
    const rootEvidence = [...evidence];
    const stack = [root], seen = new Set();
    while (stack.length) {
      const node = stack.pop();
      if (seen.has(node.path)) continue;
      seen.add(node.path);
      const level = kind === 'test' ? 'test-only' : kind === 'config' ? 'config-only'
        : node !== root ? 'via-imported' : named ? 'named' : 'imported';
      const previous = reached.get(node.path);
      if (!previous || REACHABILITY_RANK[level] >= REACHABILITY_RANK[previous.level]) {
        const locations = node === root ? rootEvidence : [`via ${root.name} (${rootEvidence[0]})`];
        reached.set(node.path, { level, evidence: previous?.level === level ? [...new Set([...previous.evidence, ...locations])] : locations });
      }
      for (const path of node.dependencyPaths) stack.push(project.byPath.get(path));
    }
  }
  return reached;
}

export function classify(install, imports) {
  return imports.get(install.path) || { level: 'not-imported', evidence: [] };
}

// "named" ranks with "via-imported": both count as loaded, on weaker evidence than an import.
export const REACHABILITY_RANK = { 'not-imported': 0, 'config-only': 1, 'test-only': 1, 'via-imported': 2, named: 2, imported: 3 };
