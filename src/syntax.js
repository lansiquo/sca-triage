// Syntax reading: what JavaScript text, a package.json and a shell command line say, as text. Nothing
// here touches the file system or decides a ranking: discovery.js finds and reads the files, and
// evidence.js turns what they name into rankings.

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

// Words and punctuation after which "/" starts a regular expression rather than a division.
// Not after ")", "]", "}" or "<": that is division, or a JSX closing tag. Nor after one of these
// words used as a property name (foo.return, foo?.in, this.#of): that is division too.
export const REGEX_AFTER_WORD = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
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

// The safety net for loads by name, as rawHits is for imports: the tokenizer finds a string that is
// exactly a package's name (`named`) only where it reads the file correctly, and JSX text can make it
// misread the code after it. So every ', " and ` in the raw text is also read as the start of a string,
// as the tokenizer reads one (escapes, line continuations; a template literal spans lines and has no
// value when a ${ comes before its closing backtick), whatever is before it: in code, JSX, a comment
// or another string. A false hit (a name in a comment) only raises a ranking. One read per quote would
// be quadratic on a line of escaped quotes, so a quote the read of an earlier one of the same kind
// passed over is not read again: it follows a backslash, where no string starts.
// JSX and HTML markup (.vue, .svelte, .astro) decode character references in an attribute string, in
// single or double quotes, so such a string with "&" also counts by its value with them decoded, once, as
// HTML decodes an attribute value (characterReferences: JSX decodes a subset), and by every string in that
// value, as a Vue expression there is read. An attribute
// value spans lines in markup, so a quote after "=" with no same quote after it on its line (a backslash
// escapes nothing there) is also read to the next
// same quote and, when it holds "&", counts by every string in its decoded value; each such read ends at
// the next same quote, so the reads stay linear.
// Returns { name, index } hits in text order.
function rawNamed(text, names, decode = true) {
  const hits = [];
  if (!names.size) return hits;
  const next = { "'": 0, '"': 0, '`': 0 }; // per quote: where the last read ended
  const inner = (raw, index) => { for (const hit of rawNamed(characterReferences(raw), names, false)) hits.push({ name: hit.name, index }); };
  for (const quote = /['"`]/g; quote.exec(text);) {
    const start = quote.lastIndex - 1, q = text[start];
    if (start < next[q]) continue;
    let k = start + 1;
    for (; k < text.length && text[k] !== q && (q === '`' ? !text.startsWith('${', k) : text[k] !== '\n'); k++) {
      if (text[k] === '\\') k += text.startsWith('\r\n', k + 1) ? 2 : 1;
    }
    next[q] = k;
    if (text[k] !== q) { // no partner on its line: no string, unless it is a markup attribute value
      let b = start;
      while (b > 0 && /\s/.test(text[b - 1])) b--;
      const end = decode && q !== '`' && text[k] === '\n' && text[b - 1] === '=' && text.lastIndexOf(q, k) === start ? text.indexOf(q, k) : -1;
      if (end !== -1 && text.slice(start + 1, end).includes('&')) inner(text.slice(start + 1, end), start);
      continue;
    }
    const raw = text.slice(start + 1, k);
    const value = raw.includes('\\') ? tokens(text, start, 1)[0]?.value : raw;
    const decoded = decode && q !== '`' && raw.includes('&') ? characterReferences(raw) : raw;
    const name = names.has(value) ? value : decoded !== raw && names.has(decoded) ? decoded : null;
    if (name) hits.push({ name, index: start });
    else if (decoded !== raw) inner(raw, start);
  }
  return hits;
}

// Character references as JSX and HTML decode them: decimal and hexadecimal (with or without the closing
// ";", which HTML allows and JSX requires; a code point that is no character becomes U+FFFD), and the
// named ones whose value is printable ASCII, which hold every character a package name can: one character
// each, and "fj" (HTML's other named references are for other characters). HTML also decodes the legacy
// named references amp, AMP, lt, LT, gt, GT, quot and QUOT without ";" (the only ones without ";" whose
// value is printable ASCII); in an attribute value, which is all this decodes, it leaves one as it is when
// "=" or an ASCII letter or digit follows, so this does too. JSX, which needs ";", decodes neither kind
// without it, so there these only add hits, which only raise a ranking.
const NAMED_REFERENCES = new Map([['fjlig', 'fj'], ...'excl! QUOT" quot" num# dollar$ percnt% AMP& amp& apos\' lpar( rpar) ast* midast* plus+ comma, period. sol/ colon: semi; LT< lt< equals= GT> gt> quest? commat@ lbrack[ lsqb[ bsol\\ rbrack] rsqb] Hat^ UnderBar_ lowbar_ DiacriticalGrave` grave` lbrace{ lcub{ VerticalLine| verbar| vert| rbrace} rcub}'
  .split(' ').map((entry) => [entry.slice(0, -1), entry.slice(-1)])]);
function characterReferences(text) {
  return text.replace(/&(?:#(?:(\d+)|[xX]([\da-fA-F]+));?|([A-Za-z]{2,16});|(amp|AMP|lt|LT|gt|GT|quot|QUOT)(?![=A-Za-z\d]))/g, (reference, decimal, hex, name, legacy) => {
    if (name ?? legacy) return NAMED_REFERENCES.get(name ?? legacy) ?? reference;
    const code = decimal ? Number(decimal) : parseInt(hex, 16);
    return code > 0 && code <= 0x10ffff && (code < 0xd800 || code > 0xdfff) ? String.fromCodePoint(code) : '\ufffd';
  });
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
// as './payload'; spec is null for a template literal with ${...}), { dynamic: true, line } for each
// load of a name built at run time (require(name), require('./a' + b)), and { name, line, named: true } for
// each string that is exactly one of `names` (a framework can load a package by name, as
// Express does with app.set('view engine', 'ejs')).
const MAX_ALIAS_TOKENS = 16;

export function* specifiers(text, file = '', names = new Set()) {
  // In .vue, .svelte and .astro files the tokenizer reads only the scripts; rawHits reads it all
  // (a Vue template can call require()).
  const ts = tokens(SFC_EXT.test(file) ? blank(text, scriptRanges(text, file)) : text);
  const aliases = new Set(['require']);
  // x = createRequire(...), x = module.createRequire(...), x = require('module').createRequire(...): a
  // createRequire( call within the first MAX_ALIAS_TOKENS tokens of the right side, before a ";".
  for (let i = 0; i < ts.length; i++) {
    if (ts[i + 1]?.value !== '=') continue;
    for (let j = i + 2; j < ts.length && j < i + 2 + MAX_ALIAS_TOKENS && ts[j].value !== ';'; j++) {
      if (ts[j].value === 'createRequire' && ts[j + 1]?.value === '(') { aliases.add(ts[i].value); break; }
    }
  }
  // A load is known by its package name only when discovery is sure to record it as that package: a
  // specifier with a "." or ".." part can lead to another package or to files (see leavesPackage in
  // discovery.js), so it is known by its full text, and it never stands in for the name it starts with.
  const key = (name, spec) => name && !spec?.split('/').some((p) => p === '.' || p === '..') ? name : spec;
  const loads = new Set(); // what the tokenizer found, by key
  const nameOf = (t) => t.template ? packageFromTemplate(t.value, t.complete) : packageNameFromSpecifier(t.value);
  const ref = (t, line) => {
    const r = { name: nameOf(t), spec: t.template && !t.complete ? null : t.value, line };
    loads.add(key(r.name, r.spec));
    return r;
  };
  const used = new Set(); // string tokens read as import specifiers
  const found = new Set(); // package names found as strings, and the keys of what only rawHits found
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i];
    if (t.literal) {
      if (!used.has(i) && (!t.template || t.complete) && names.has(t.value)) {
        found.add(t.value);
        yield { name: t.value, line: t.line, named: true };
      }
      continue;
    }
    if (aliases.has(t.value) || t.value === 'import') {
      let j = i + 1;
      if (ts[j]?.value === '.' && ts[j + 1]?.value === 'resolve') j += 2;
      if (ts[j]?.value === '(' && ts[j + 1]?.literal) {
        used.add(j + 1);
        // require('./a' + b): the string is only the start of the name, built at run time.
        if (ts[j + 2]?.value === '+') yield { ...ref(ts[j + 1], t.line), partial: true }, yield { dynamic: true, line: t.line };
        else yield ref(ts[j + 1], t.line);
        continue;
      }
      // A name built at run time: require(name). Not a method (x.require(...)) or a declaration.
      if (ts[j]?.value === '(' && ts[j + 1]?.value !== ')' && ts[i - 1]?.value !== '.' && ts[i - 1]?.value !== 'function') {
        yield { dynamic: true, line: t.line };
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
    const name = packageNameFromSpecifier(hit.spec), known = key(name, hit.spec);
    if (!loads.has(known)) found.add(known), yield { name, spec: hit.spec, line };
  }
  // A string that names a package (see rawNamed), once per package, unless the passes above already
  // yielded what discovery is sure to record as that package: a string that is its name, or a load by
  // a key that is its name.
  line = 1, pos = 0;
  for (const hit of rawNamed(text, names)) {
    if (found.has(hit.name) || loads.has(hit.name)) continue;
    found.add(hit.name);
    for (; pos < hit.index; pos++) if (text.charCodeAt(pos) === 10) line++;
    yield { name: hit.name, line, named: true };
  }
}

// One name of a shell glob, its "{a,b}" groups expanded (tools that take a quoted glob expand them; sh
// expands the rest): each alternative as a list of items, "*" any text, "?" one character, "[...]" a
// set ("!" or "^" negates it, "a-z" a range). Null when the groups expand to too many alternatives.
// Alternatives one glob's "{a,b}" groups may expand to; past that, the caller does not expand it.
export const MAX_BRACES = 256;

export function globItems(text) {
  const alternatives = [];
  // The first group and its matching "}", with groups nested in it ({a,{b,c}}): each choice is read
  // again with what follows it. A group without a comma at its own level is text, as in bash.
  const expand = (prefix, rest) => {
    if (alternatives.length > MAX_BRACES) return;
    const open = rest.indexOf('{');
    const cuts = [];
    let close = -1;
    for (let i = open, depth = 0; open !== -1 && i < rest.length; i++) {
      if (rest[i] === '{') depth++;
      else if (rest[i] === '}' && --depth === 0) { close = i; break; }
      else if (rest[i] === ',' && depth === 1) cuts.push(i);
    }
    if (close === -1) return void alternatives.push(prefix + rest);
    if (!cuts.length) return expand(prefix + rest.slice(0, close + 1), rest.slice(close + 1));
    const bounds = [open, ...cuts, close];
    for (let k = 0; k + 1 < bounds.length; k++) expand(prefix + rest.slice(0, open), rest.slice(bounds[k] + 1, bounds[k + 1]) + rest.slice(close + 1));
  };
  expand('', text);
  if (alternatives.length > MAX_BRACES) return null;
  return alternatives.map((alt) => {
    const items = [];
    for (let i = 0; i < alt.length; i++) {
      const close = alt[i] === '[' ? alt.indexOf(']', i + 2) : -1;
      if (alt[i] === '*') items.push({ star: true });
      else if (alt[i] === '?') items.push({ any: true });
      else if (close !== -1) {
        const negate = alt[i + 1] === '!' || alt[i + 1] === '^';
        items.push({ set: alt.slice(i + (negate ? 2 : 1), close), negate });
        i = close;
      } else items.push({ char: alt[i] });
    }
    return items;
  });
}

function fits(item, c) {
  if (item.any) return true;
  if (item.char !== undefined) return item.char === c;
  let hit = false;
  for (let k = 0; k < item.set.length; k++) {
    if (item.set[k + 1] === '-' && k + 2 < item.set.length) {
      hit ||= item.set[k] <= c && c <= item.set[k + 2];
      k += 2;
    } else hit ||= item.set[k] === c;
  }
  return hit !== item.negate;
}

// Whether `name` matches the items: on a mismatch, only the last "*" takes one more character, so the
// work is at most the product of the two lengths, never exponential.
export function globMatch(items, name) {
  let p = 0, n = 0, star = -1, mark = 0;
  while (n < name.length) {
    if (p < items.length && !items[p].star && fits(items[p], name[n])) { p++; n++; }
    else if (p < items.length && items[p].star) { star = p++; mark = n; }
    else if (star !== -1) { p = star + 1; n = ++mark; }
    else return false;
  }
  while (p < items.length && items[p].star) p++;
  return p === items.length;
}
export const GLOB = /[*?[]|\{[^}]*,/;

// A shell command line as sh splits it: its commands, each a list of words { text, dynamic, redirect },
// quotes removed. `dynamic` marks a word with a parameter expansion ($NAME, ${...}, "$1"), known only
// at run time; `redirect` is "<" or ">" for the target of a redirection. Null for what the scan does
// not follow: command substitution ($(...) or a backquote), an unclosed quote, a here-document.
export function shellCommands(text) {
  const commands = [[]];
  let word = null, dynamic = false, redirect = null;
  const end = () => {
    if (word !== null) {
      commands.at(-1).push({ text: word, dynamic, redirect });
      redirect = null;
    }
    word = null;
    dynamic = false;
  };
  const substitution = (i) => text[i] === '`' || (text[i] === '$' && text[i + 1] === '(' && text[i + 2] !== '(');
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (substitution(i) || text.startsWith('<<', i)) return null;
    if (c === "'") {
      const close = text.indexOf("'", i + 1);
      if (close === -1) return null;
      word = (word ?? '') + text.slice(i + 1, close);
      i = close;
    } else if (c === '"') {
      let k = i + 1, value = '';
      for (; k < text.length && text[k] !== '"'; k++) {
        if (substitution(k)) return null;
        if (text[k] === '$') dynamic = true;
        if (text[k] === '\\' && '"\\$`\n'.includes(text[k + 1])) k++;
        if (text[k] !== '\n' || text[k - 1] !== '\\') value += text[k];
      }
      if (k >= text.length) return null;
      word = (word ?? '') + value;
      i = k;
    } else if (c === '$') {
      dynamic = true;
      word = (word ?? '') + c;
    } else if (c === '\\') {
      if (text[i + 1] !== '\n') word = (word ?? '') + (text[i + 1] ?? '');
      i++;
    } else if (c === '<' || c === '>') {
      if (word !== null && !dynamic && /^\d+$/.test(word)) word = null; // the descriptor in 2>file
      end();
      redirect = c;
      while ('>&|'.includes(text[i + 1] ?? '.')) i++;
    } else if (/[;&|()\n]/.test(c)) {
      end();
      if (commands.at(-1).length) commands.push([]);
    } else if (/\s/.test(c)) {
      end();
    } else if (c === '#' && word === null) {
      const close = text.indexOf('\n', i);
      i = close === -1 ? text.length : close - 1;
    } else word = (word ?? '') + c;
  }
  end();
  return commands.filter((words) => words.length);
}

// Words before the command itself: shell keywords, and wrappers that run the rest (with their options).
export const SHELL_KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{']);
export const WRAPPERS = new Set(['env', 'cross-env', 'npx', 'exec', 'nohup', 'time', 'nice', 'command']);
// Each wrapper's own options: flags, options that take a value, and options whose value is a command line
// (env -S, npx -c). Any other option of a wrapper may take a value: see scriptPaths.
export const WRAPPER_VALUES = {
  env: { flag: ['-i', '--ignore-environment', '-0', '--null', '-v', '--debug', '-'], value: ['-u', '--unset', '-C', '--chdir'], code: ['-S', '--split-string'] },
  'cross-env': { flag: [], value: [], code: [] },
  npx: { flag: ['-y', '--yes', '--no', '-q', '--quiet', '--no-install', '--ignore-existing'], value: ['-p', '--package'], code: ['-c', '--call'] },
  exec: { flag: ['-c', '-l'], value: ['-a'], code: [] },
  nohup: { flag: [], value: [], code: [] },
  time: { flag: ['-p', '-v', '--verbose', '--portability', '-a', '--append', '-q', '--quiet'], value: ['-f', '--format', '-o', '--output'], code: [] },
  nice: { flag: [], value: ['-n', '--adjustment'], code: [] },
  command: { flag: ['-p', '-v', '-V'], value: [], code: [] },
};
// Commands that run nothing they are given, so a word known only at run time can't make them load code.
export const RUNS_NOTHING = new Set(['echo', 'printf', 'exit', 'true', 'false', 'sleep', 'test', '[', 'mkdir', 'rm', 'touch', 'kill', 'wait', 'cp', 'mv', 'ln', 'cat', 'chmod']);
export const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'source', '.']);
export const CHANGES_FOLDER = new Set(['cd', 'pushd']);
// Package managers: they run package.json scripts, which are read too.
export const RUNS_SCRIPTS = new Set(['npm', 'yarn', 'pnpm']);
export const NODE = /^node(?:js)?(?:\.exe)?$/i;
// node's own options, from `node --help` of Node 24, 22 and 20, and the V8 options scripts commonly
// pass, in three classes (A-541). The classes are this table and nothing else: the reader and its test
// read them from here.
//   (a) harmless: changes nothing about which code node finds or loads (the reason says why, from the help)
//   (b) names code the reader follows, and how (`loads`):
//       preload   code that loads first (a file or a package): --require, --import, a custom loader, the
//                 test runner's global setup and a reporter that is not built in
//       run       a package.json script (--run)
//       eval      inline code (--eval, --print)
//       env-file  a file whose NODE_OPTIONS (and NODE_PATH, see NODE_VARIABLES) node reads
//       config    a JSON file whose node options node reads (--experimental-config-file) or whose builder
//                 script it runs (--build-snapshot-config)
//       test      what follows are test files (--test)
//       url       the file to run is a URL (--entry-url)
//   (c) changes how or where node finds or loads code, and the reader does not model it: it cannot be
//       proved (see nodeArgs). Some are also read for what they name: a file node decides what code runs
//       from ('blob': --snapshot-blob, a package map, a Node 20 policy) is unreadable.
// Each takes a value ('value': after "=" or a space; 'optional': only after "=") or none ('flag'). An
// option the table does not list (a newer node's, or a V8 option) is treated as (c).
const NODE_TABLE = [
  // (b)
  ['b', 'value', 'preload', 'a module node loads first: followed as a file or a package', '-r --require --import --test-global-setup --test-reporter'],
  ['b', 'value', 'preload', 'a custom loader: followed as a module node loads first (a file or a package)', '--loader --experimental-loader'],
  ['b', 'value', 'run', 'a package.json script node runs: followed as that script', '--run'],
  ['b', 'value', 'eval', 'inline code: read as code', '-e --eval -p --print'],
  ['b', 'value', 'env-file', 'a file of environment variables: its NODE_OPTIONS and NODE_PATH are read', '--env-file --env-file-if-exists'],
  ['b', 'value', 'config', 'a JSON file of node options, or a snapshot builder script: read for what they load', '--experimental-config-file --build-snapshot-config'],
  ['b', 'flag', 'default-config', 'node.config.json in the folder node starts in: read as --experimental-config-file', '--experimental-default-config-file'],
  ['b', 'flag', 'test', 'what follows are test files: each is followed', '--test'],
  ['b', 'flag', 'url', 'the file to run is a URL: followed as that file', '--entry-url'],
  // (c)
  ['c', 'flag', undefined, 'keeps symbolic links when resolving, so packages are found from the link\'s folder', '--preserve-symlinks --preserve-symlinks-main'],
  ['c', 'value', undefined, 'adds conditions for conditional exports and imports', '-C --conditions'],
  ['c', 'value', undefined, 'switches the module type or how specifiers resolve', '--experimental-default-type --experimental-specifier-resolution --input-type'],
  ['c', 'flag', undefined, 'switches which module type or exports condition a file loads with', '--experimental-detect-module --experimental-require-module --require-module'],
  ['c', 'flag', undefined, 'loads code the reader does not read: WebAssembly, addons, network imports', '--experimental-wasm-modules --experimental-addon-modules --experimental-network-imports --addons --force-context-aware'],
  ['c', 'flag', undefined, 'changes where node searches for packages, or what a name loads', '--global-search-paths --expose-internals --experimental-test-module-mocks'],
  ['c', 'value', 'blob', 'a file that decides what code runs: a snapshot, a package map, a policy', '--snapshot-blob --experimental-package-map --experimental-policy'],
  ['c', 'value', undefined, 'a policy or permission setting that decides what node may load', '--policy-integrity --allow-fs-read'],
  ['c', 'flag', undefined, 'a permission setting that decides what node may load', '--permission --experimental-permission --allow-addons --allow-wasi'],
  ['c', 'flag', undefined, 'builds a snapshot of the code it runs, which later runs in its place', '--build-snapshot'],
  ['c', 'value', undefined, 'builds a single executable application from a configuration the reader does not read', '--experimental-sea-config'],
  // (a)
  ['a', 'flag', undefined, 'prints information, or checks syntax without executing, and runs no code', '-h --help -v --version --v8-options --completion-bash -c --check --prof-process'],
  ['a', 'optional', undefined, 'activates the inspector (a debugger port)', '--inspect --inspect-brk --inspect-wait'],
  ['a', 'value', undefined, 'sets the inspector\'s port or where its id is published', '--inspect-port --debug-port --inspect-publish-uid'],
  ['a', 'flag', undefined, 'inspector and debugging support', `--disable-sigusr1 --experimental-network-inspection --experimental-storage-inspection --experimental-worker-inspection
    --experimental-inspector-network-resource --interpreted-frames-native-stack --enable-etw-stack-walking`],
  ['a', 'flag', undefined, 'diagnostic output: profiles, reports, traces, warnings, deprecations', `--abort-on-uncaught-exception --cpu-prof --heap-prof --prof --report-compact
    --report-exclude-env --report-exclude-network --report-on-fatalerror --report-on-signal --report-uncaught-exception --trace-deprecation --trace-env
    --trace-env-js-stack --trace-env-native-stack --trace-exit --trace-promises --trace-sigint --trace-sync-io --trace-tls --trace-uncaught --trace-warnings
    --track-heap-objects --pending-deprecation --throw-deprecation --deprecation --warnings --extra-info-on-fatal-exception --node-memory-debug
    --experimental-print-required-tla --trace-atomics-wait --experimental-report`],
  ['a', 'value', undefined, 'where or how diagnostic output is written', `--cpu-prof-dir --cpu-prof-interval --cpu-prof-name --diagnostic-dir --heap-prof-dir
    --heap-prof-interval --heap-prof-name --heapsnapshot-near-heap-limit --heapsnapshot-signal --redirect-warnings --report-dir --report-directory
    --report-filename --report-signal --trace-event-categories --trace-event-file-pattern --trace-require-module --disable-warning --unhandled-rejections`],
  ['a', 'value', undefined, 'memory, threads and V8 limits', `--max-old-space-size --max-old-space-size-percentage --max-semi-space-size --stack-size
    --stack-trace-limit --v8-pool-size --secure-heap --secure-heap-min --use-largepages`],
  ['a', 'flag', undefined, 'V8 and runtime settings for the code node already runs', `--expose-gc --jitless --frozen-intrinsics --disallow-code-generation-from-strings
    --disable-wasm-trap-handler --zero-fill-buffers --force-async-hooks-checks --force-node-api-uncaught-exceptions-policy --async-context-frame
    --experimental-async-context-frame --nolazy --lazy --harmony --allow-natives-syntax --use-strict --optimize-for-size --single-threaded
    --huge-max-old-generation-size --enable-source-maps`],
  ['a', 'value', undefined, 'a setting for the code node already runs: title, prototype, DNS order', '--title --disable-proto --dns-result-order'],
  ['a', 'flag', undefined, 'TLS, OpenSSL, certificates and HTTP settings', `--enable-fips --enable-fips-indicator-events --insecure-http-parser --openssl-legacy-provider
    --openssl-shared-config --tls-max-v1.2 --tls-max-v1.3 --tls-min-v1.0 --tls-min-v1.1 --tls-min-v1.2 --tls-min-v1.3 --use-bundled-ca --use-openssl-ca
    --use-system-ca --use-env-proxy --network-family-autoselection --enable-network-family-autoselection`],
  ['a', 'value', undefined, 'TLS, OpenSSL, ICU data and HTTP settings (OpenSSL configuration, not code node loads)', `--openssl-config --tls-cipher-list --tls-keylog
    --icu-data-dir --max-http-header-size --network-family-autoselection-attempt-timeout`],
  ['a', 'optional', undefined, 'forces FIPS crypto', '--force-fips'],
  ['a', 'flag', undefined, 'a built-in API or language feature the code may use', `--experimental-eventsource --experimental-import-meta-resolve --experimental-import-text
    --experimental-stream-iter --experimental-webstorage --experimental-global-navigator --experimental-repl-await --experimental-sqlite
    --experimental-websocket --experimental-shadow-realm --experimental-fetch --experimental-global-customevent --experimental-global-webcrypto
    --experimental-abortcontroller --experimental-wasi-unstable-preview1 --experimental-json-modules --experimental-top-level-await
    --experimental-vm-modules`],
  ['a', 'flag', undefined, 'runs TypeScript files by removing types; the reader reads .ts files as code either way', '--strip-types --experimental-strip-types --experimental-transform-types'],
  ['a', 'value', undefined, 'a file node keeps data in, not code: localStorage', '--localstorage-file'],
  ['a', 'flag', undefined, 'a permission that decides nothing about what node loads: writes, child processes, workers, the inspector, OpenSSL stores, audit only', `--allow-child-process
    --allow-inspector --allow-openssl-store --allow-worker --permission-audit`],
  ['a', 'value', undefined, 'a permission that decides nothing about what node loads: writes', '--allow-fs-write'],
  ['a', 'flag', undefined, 'test runner settings for the test files node is given', `--experimental-test-coverage --test-force-exit --test-only --test-randomize
    --test-update-snapshots`],
  ['a', 'value', undefined, 'test runner settings for the test files node is given', `--test-concurrency --test-coverage-branches --test-coverage-exclude
    --test-coverage-functions --test-coverage-include --test-coverage-lines --test-isolation --experimental-test-isolation --test-name-pattern
    --test-random-seed --test-reporter-destination --test-rerun-failures --test-shard --test-skip-pattern --test-timeout --experimental-test-tag-filter`],
  ['a', 'flag', undefined, 'reruns or keeps open the same program: watch mode, the REPL', '--watch --watch-preserve-output -i --interactive'],
  ['a', 'value', undefined, 'what watch mode watches, and how it stops the program', '--watch-path --watch-kill-signal'],
];
// option -> { class, takes: 'value' | 'optional' | 'flag', loads: kind or undefined, reason }
export const NODE_OPTIONS = new Map();
for (const [klass, takes, loads, reason, list] of NODE_TABLE) {
  for (const name of list.trim().split(/\s+/)) {
    if (NODE_OPTIONS.has(name)) throw new Error(`${name} is in the node option table twice`);
    NODE_OPTIONS.set(name, { class: klass, takes, loads, reason });
  }
}
// The environment variables `node --help` lists, and NODE_OPTIONS, in the same three classes: NODE_OPTIONS
// is read as node's options (b); a (c) variable set by a script (before the command, through env or
// cross-env, or exported) or by an env file the script gives node cannot be proved (see scriptPaths and
// optionsFile). .npmrc sets only node-options (read as NODE_OPTIONS), never another variable.
const NODE_VARIABLE_TABLE = [
  ['b', 'read as node\'s options', 'NODE_OPTIONS'],
  ['c', 'changes where node searches for packages, keeps symbolic links when resolving, or loads a module in place of the REPL', 'NODE_PATH NODE_PRESERVE_SYMLINKS NODE_REPL_EXTERNAL_MODULE'],
  ['a', 'output, colors, warnings and debug messages', 'FORCE_COLOR NO_COLOR NODE_DEBUG NODE_DEBUG_NATIVE NODE_DISABLE_COLORS NODE_NO_WARNINGS NODE_PENDING_DEPRECATION NODE_REDIRECT_WARNINGS NODE_V8_COVERAGE'],
  ['a', 'TLS, certificates, time zone, threads and platform checks', 'NODE_EXTRA_CA_CERTS NODE_TLS_REJECT_UNAUTHORIZED NODE_PENDING_PIPE_INSTANCES NODE_SKIP_PLATFORM_CHECK TZ UV_THREADPOOL_SIZE'],
  ['a', 'a file the REPL keeps its history in', 'NODE_REPL_HISTORY'],
];
export const NODE_VARIABLES = new Map();
for (const [klass, reason, list] of NODE_VARIABLE_TABLE) for (const name of list.split(' ')) NODE_VARIABLES.set(name, { class: klass, reason });
// The (c) variables, as an assignment word starts (NAME=).
export const UNPROVEN_VARIABLE = new RegExp(`^(${[...NODE_VARIABLES].filter(([, v]) => v.class === 'c').map(([name]) => name).join('|')})=`, 'i');
// The test reporters built into node: any other --test-reporter value is a module it loads.
export const NODE_REPORTERS = new Set(['spec', 'tap', 'dot', 'junit', 'lcov']);

// How node reads one option word (`--max_old_space_size=1` is --max-old-space-size, `--no-warnings` is
// --warnings turned off): { option, value, entry, class } where entry is the table's, or undefined, and
// class is its class, or 'c' for an option the table does not list.
export function nodeOption(text) {
  const eq = text.indexOf('=');
  let option = eq === -1 ? text : text.slice(0, eq);
  if (option.startsWith('--')) option = `--${option.slice(2).replaceAll('_', '-')}`;
  let entry = NODE_OPTIONS.get(option);
  if (!entry && option.startsWith('--no-')) entry = NODE_OPTIONS.get(`--${option.slice(5)}`)?.takes === 'flag' ? NODE_OPTIONS.get(`--${option.slice(5)}`) : undefined;
  return { option, value: eq === -1 ? null : text.slice(eq + 1), entry, class: entry?.class ?? 'c' };
}

// The package's own name, and the fields that declare dependencies: a name in them declares the
// package; it doesn't use it.
const DEPENDENCY_FIELDS = new Set(['name', 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'peerDependenciesMeta', 'bundleDependencies', 'bundledDependencies', 'overrides']);
const PACKAGE_NAME = /^(?:@[\w~-][\w.~-]*\/)?[\w~-][\w.~-]*$/;

// Every whole word in package.json's values, outside the fields that declare dependencies, that could
// be a package name: scripts included, and each part of a path (node_modules/x/y.js names x). A key is
// a field's name, never a package it uses ("repository": { "url": ... } names no package url).
// Without recursion, however deeply it nests.
export function namesIn(pkg) {
  const out = new Set();
  const stack = Object.entries(pkg).filter(([key]) => !DEPENDENCY_FIELDS.has(key)).map(([, value]) => value);
  while (stack.length) {
    const value = stack.pop();
    if (value && typeof value === 'object') for (const child of Object.values(value)) stack.push(child);
    if (typeof value !== 'string') continue;
    for (const word of value.split(/[^\w.~@/-]+/)) {
      const parts = word.split('/');
      for (let i = 0; i < parts.length; i++) {
        const name = (parts[i].startsWith('@') ? `${parts[i]}/${parts[i + 1]}` : parts[i]).replace(/\.+$/, '');
        if (PACKAGE_NAME.test(name)) out.add(name);
      }
    }
  }
  return out;
}

// NODE_OPTIONS, or .npmrc node-options, split into words as Node splits it: at spaces, and double
// quotes that may hold backslash escapes. Null for an unclosed quote, which Node refuses.
export function nodeOptionWords(text) {
  const words = [];
  let word = null, quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted && c === '\\' && i + 1 < text.length) word = (word ?? '') + text[++i];
    else if (c === '"') { quoted = !quoted; word ??= ''; }
    else if (!quoted && /\s/.test(c)) { if (word !== null) words.push({ text: word }); word = null; }
    else word = (word ?? '') + c;
  }
  if (quoted) return null;
  if (word !== null) words.push({ text: word });
  return words;
}

// A #! line as Linux runs it: the kernel needs "#!" as the file's first two bytes (a byte order mark
// before them makes it no #! line), and passes the interpreter everything after its path as ONE word.
// So `#!/usr/local/bin/node -r ./x.js` gives node the single word "-r ./x.js" (which node refuses), and
// `#!/usr/bin/env node -r x` gives env one word, the program name "node -r x" (no such program). env
// splits that word only with -S (--split-string), as GNU coreutils env documents. Returns null for a
// file without one, or { interpreter, program, args, chdir, unproven }: the program it runs (after env
// and env's options, NAME=value assignments and -S), its words, env -C folders, and the first env word
// the scan does not account for (then, if the line mentions node, the words after the first node are
// read as node's anyway: the safe direction).
const ENV_FLAGS = new Set(['-i', '--ignore-environment', '-0', '--null', '-v', '--debug', '-']);
const ENV_VALUES = new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string']);
const ENV_SIGNALS = new Set(['--default-signal', '--ignore-signal', '--block-signal']);
export function shebang(text) {
  if (!text.startsWith('#!')) return null;
  const end = text.indexOf('\n');
  const line = text.slice(2, end === -1 ? text.length : end).trim();
  const space = line.search(/\s/);
  const path = space === -1 ? line : line.slice(0, space);
  const word = space === -1 ? '' : line.slice(space).trim();
  const out = { interpreter: path.split(/[\\/]/).pop(), program: path, args: word ? [{ text: word }] : [], chdir: [], unproven: null };
  if (out.interpreter !== 'env') return out;
  // env's own arguments: the one word, then (after -S) the words it splits into.
  const argv = word ? [word] : [];
  out.interpreter = '';
  out.args = [];
  const doubt = (w) => { out.unproven ??= w.slice(0, 80); };
  const split = (value) => {
    if (/["'\\$#]/.test(value)) doubt(value); // quotes, escapes, ${NAME} and comments in -S: not modelled
    return value.trim().split(/\s+/).filter(Boolean);
  };
  for (let i = 0; i < argv.length; i++) {
    const w = argv[i];
    if (w === '--') { i++; } else if (w.startsWith('--')) {
      const eq = w.indexOf('=');
      const option = eq === -1 ? w : w.slice(0, eq);
      if (ENV_FLAGS.has(option) || ENV_SIGNALS.has(option)) continue;
      if (!ENV_VALUES.has(option)) { doubt(w); continue; }
      const value = eq === -1 ? argv[++i] : w.slice(eq + 1);
      if (value === undefined) return out; // env stops: a missing value
      if (option === '--split-string') argv.splice(i + 1, 0, ...split(value));
      else if (option === '--chdir') out.chdir.push(value);
      continue;
    } else if (w.startsWith('-') && w !== '-') {
      // A cluster of short options: a value option takes the rest of the word, or the next word.
      let k = 1;
      for (; k < w.length; k++) {
        const option = `-${w[k]}`;
        if (ENV_FLAGS.has(option)) continue;
        if (!ENV_VALUES.has(option)) { doubt(w); break; }
        let value = w.slice(k + 1);
        if (!value) value = argv[++i];
        if (value === undefined) return out;
        if (option === '-S') argv.splice(i + 1, 0, ...split(value));
        else if (option === '-C') out.chdir.push(value);
        break;
      }
      continue;
    } else if (w === '-') continue;
    if (/^[^=\s]+=/.test(w) && !/\s/.test(w.slice(0, w.indexOf('=')))) continue; // NAME=value
    out.program = w;
    out.interpreter = w.split(/[\\/]/).pop();
    out.args = argv.slice(i + 1).map((t) => ({ text: t }));
    break;
  }
  if (out.unproven && !NODE.test(out.interpreter)) {
    const all = argv.flatMap((w) => w.split(/\s+/)).filter(Boolean);
    const at = all.findIndex((w) => NODE.test(w.split(/[\\/]/).pop()));
    if (at !== -1) Object.assign(out, { program: all[at], interpreter: all[at].split(/[\\/]/).pop(), args: all.slice(at + 1).map((t) => ({ text: t })) });
  }
  return out;
}

// What a package manager's command line starts, read from a closed table of the forms the scan can
// prove. Each option is listed with whether it takes a value and what it does: 'folder' (run in that
// folder), 'select' (a workspace by name or folder), 'all' (every workspace), 'node' (NODE_OPTIONS for the
// script), or nothing (changes nothing about which script runs). A word the table does not account for
// is "cannot prove", never skipped.
const NPM_OPTIONS = new Map(Object.entries({
  '--prefix': ['value', 'folder'], '-C': ['value', 'folder'], '--workspace': ['value', 'select'], '-w': ['value', 'select'],
  '--workspaces': ['flag', 'all'], '--ws': ['flag', 'all'], '--include-workspace-root': ['flag', 'all'], '--iwr': ['flag', 'all'],
  '--node-options': ['value', 'node'],
  '--silent': ['flag'], '-s': ['flag'], '--quiet': ['flag'], '-q': ['flag'], '--verbose': ['flag'], '-d': ['flag'], '-dd': ['flag'], '-ddd': ['flag'],
  '--loglevel': ['value'], '--if-present': ['flag'], '--ignore-scripts': ['flag'], '--foreground-scripts': ['flag'], '--color': ['flag'],
  '--json': ['flag'], '--parseable': ['flag'], '--yes': ['flag'], '-y': ['flag'], '--offline': ['flag'], '--prefer-offline': ['flag'],
  '--prefer-online': ['flag'], '--audit': ['flag'], '--fund': ['flag'], '--update-notifier': ['flag'], '--progress': ['flag'], '--unicode': ['flag'],
  '--timing': ['flag'], '--logs-max': ['value'], '--registry': ['value'], '--cache': ['value'],
}));
const PNPM_OPTIONS = new Map(Object.entries({
  '--dir': ['value', 'folder'], '-C': ['value', 'folder'], '--filter': ['value', 'select'], '-F': ['value', 'select'],
  '--recursive': ['flag', 'all'], '-r': ['flag', 'all'], '--workspace-root': ['flag', 'all'], '-w': ['flag', 'all'],
  '--silent': ['flag'], '-s': ['flag'], '--loglevel': ['value'], '--reporter': ['value'], '--if-present': ['flag'], '--parallel': ['flag'],
  '--stream': ['flag'], '--aggregate-output': ['flag'], '--bail': ['flag'], '--sort': ['flag'], '--reverse': ['flag'],
  '--report-summary': ['flag'], '--color': ['flag'], '--use-stderr': ['flag'], '--workspace-concurrency': ['value'],
}));
const YARN_OPTIONS = new Map(Object.entries({
  '--cwd': ['value', 'folder'],
  '--silent': ['flag'], '-s': ['flag'], '--verbose': ['flag'], '--offline': ['flag'], '--prefer-offline': ['flag'], '--frozen-lockfile': ['flag'],
  '--non-interactive': ['flag'], '--progress': ['flag'], '--ignore-engines': ['flag'], '--json': ['flag'], '--emoji': ['flag'],
  '--network-timeout': ['value'], '--mutex': ['value'],
}));
// Each manager's commands that start a package.json script, by what they start: 'run' (the name that
// follows), 'test', 'start', 'stop', 'restart', 'install-test' (install, then test), 'exec' (another
// command follows: read as a command of its own). npm also takes a unique start of a command's name
// (`npm tes` is test), so its full list is here. Any other command of npm, and yarn's and pnpm's own
// commands listed here, start only lifecycle scripts (install, prepare, version...), which are never
// test scripts and so already runtime: their options need no proof. yarn and pnpm run a script for any
// other word.
const NPM_COMMANDS = {
  start: ['run', 'run-script', 'rum', 'urn', 'test', 't', 'tst', 'start', 'stop', 'restart', 'install-test', 'it', 'install-ci-test', 'cit', 'clean-install-test', 'sit', 'exec', 'x'],
  other: [
    'access', 'adduser', 'add-user', 'approve-scripts', 'audit', 'bugs', 'issues', 'cache', 'ci', 'clean-install', 'ic', 'install-clean', 'isntall-clean', 'completion',
    'config', 'c', 'get', 'set', 'dedupe', 'ddp', 'deny-scripts', 'deprecate', 'undeprecate', 'diff', 'dist-tag', 'dist-tags', 'docs', 'home', 'doctor', 'edit',
    'explain', 'why', 'explore', 'find-dupes', 'fund', 'help', 'hlep', 'help-search', 'init', 'create', 'innit', 'install', 'i', 'add', 'in', 'ins', 'inst',
    'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall', 'install-scripts', 'link', 'ln', 'll', 'la', 'login', 'logout', 'ls', 'list', 'org', 'ogr',
    'outdated', 'owner', 'author', 'pack', 'ping', 'pkg', 'prefix', 'profile', 'prune', 'publish', 'query', 'rebuild', 'rb', 'repo', 'root', 'sbom',
    'search', 's', 'se', 'find', 'shrinkwrap', 'stage', 'star', 'stars', 'team', 'token', 'trust', 'uninstall', 'un', 'unlink', 'remove', 'rm', 'r',
    'unpublish', 'unstar', 'update', 'u', 'up', 'upgrade', 'udpate', 'version', 'verison', 'view', 'v', 'info', 'show', 'whoami',
  ],
};
const PNPM_OTHER = new Set(['install', 'i', 'add', 'update', 'up', 'upgrade', 'remove', 'rm', 'un', 'uninstall', 'link', 'ln', 'unlink', 'import', 'rebuild', 'rb',
  'prune', 'fetch', 'patch', 'patch-commit', 'patch-remove', 'audit', 'list', 'ls', 'll', 'la', 'outdated', 'why', 'licenses', 'publish', 'pack', 'store', 'root',
  'bin', 'setup', 'init', 'create', 'deploy', 'env', 'config', 'c', 'get', 'set', 'server', 'doctor', 'self-update', 'approve-builds', 'ignored-builds', 'help']);
const YARN_OTHER = new Set(['add', 'install', 'remove', 'upgrade', 'up', 'why', 'info', 'init', 'link', 'unlink', 'pack', 'publish', 'cache', 'config', 'global',
  'import', 'licenses', 'list', 'outdated', 'owner', 'version', 'versions', 'bin', 'autoclean', 'check', 'audit', 'create', 'generate-lock-entry', 'login',
  'logout', 'policies', 'tag', 'team', 'upgrade-interactive', 'plugin', 'set', 'dedupe', 'patch', 'patch-commit', 'npm', 'constraints', 'explain', 'unplug',
  'rebuild', 'search', 'stage', 'help']);
const NPM_NAMES = [...NPM_COMMANDS.start, ...NPM_COMMANDS.other];
const START = {
  run: 'run', 'run-script': 'run', rum: 'run', urn: 'run', test: 'test', t: 'test', tst: 'test', start: 'start', stop: 'stop', restart: 'restart',
  'install-test': 'install-test', it: 'install-test', 'install-ci-test': 'install-test', cit: 'install-test', 'clean-install-test': 'install-test', sit: 'install-test',
  exec: 'exec', x: 'exec', dlx: 'exec', node: 'node',
};

// npm's name for a command: exact, or the one command or alias it is the start of (as npm reads it).
function npmCommand(word) {
  const text = word.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
  if (NPM_NAMES.includes(text)) return text;
  const hits = NPM_NAMES.filter((name) => name.startsWith(text));
  return hits.length === 1 ? hits[0] : null;
}

// The package.json scripts a package manager's command line starts (words[at] is npm, yarn or pnpm).
// Returns { names, folder, selects, all, node, exec, unproven }:
//   names     the script names it starts, with the pre and post scripts npm runs around them; null when a
//             name is there but known only at run time
//   folder    the folder it is told to run in, as written (--prefix, -C, --cwd, --dir), or null
//   selects   workspace selectors as written (-w, --workspace, --filter, yarn workspace <name>)
//   all       the word that makes it run in every workspace (--workspaces, -r, yarn workspaces), or false
//   node      NODE_OPTIONS it gives the script (npm --node-options)
//   exec      the index of the word where another command starts (npm exec, pnpm dlx, yarn node)
//   unproven  the first word the table does not account for (an option it does not know, a value or a
//             name known only at run time, a selector it can't read), or null: then the caller counts
//             what it may start as runtime and says so.
export function scriptsStarted(words, at) {
  const manager = words[at].text.split(/[\\/]/).pop().replace(/\.(?:cmd|exe)$/i, '').toLowerCase();
  const table = manager === 'npm' ? NPM_OPTIONS : manager === 'pnpm' ? PNPM_OPTIONS : YARN_OPTIONS;
  const out = { names: [], folder: null, selects: [], all: false, node: [], exec: -1, unproven: null };
  const doubt = (text) => { out.unproven ??= text.slice(0, 80); };
  const positional = [];
  let ended = false, kind = null, nameAt = -1;
  for (let i = at + 1; i < words.length; i++) {
    const { text, dynamic, redirect } = words[i];
    if (redirect) continue;
    // After the script's name, the words are the script's own (npm reads options until --).
    const scriptArgs = nameAt !== -1 && (manager !== 'npm' || ended);
    if (scriptArgs || kind === 'exec' || kind === 'node') { positional.push(words[i]); continue; }
    if (text === '--' && !ended && !dynamic) { ended = true; continue; }
    if (!ended && text.startsWith('-') && text !== '-') {
      if (dynamic) { doubt(text); continue; }
      const eq = text.indexOf('=');
      const option = eq === -1 ? text : text.slice(0, eq);
      const known = table.get(option) ?? (option.startsWith('--no-') && table.get(`--${option.slice(5)}`)?.[0] === 'flag' ? ['flag'] : null);
      if (!known) { doubt(text); continue; }
      let value = eq === -1 ? null : text.slice(eq + 1);
      if (known[0] === 'value' && value === null) {
        const next = words[++i];
        if (!next || next.dynamic) { doubt(next?.text ?? text); continue; }
        value = next.text;
      }
      if (known[1] === 'folder') out.folder === null ? (out.folder = value) : doubt(text);
      else if (known[1] === 'select') out.selects.push(value);
      else if (known[1] === 'all' && !option.startsWith('--no-') && value !== 'false') out.all ||= text;
      else if (known[1] === 'node') out.node.push(value);
      continue;
    }
    positional.push(words[i]);
    if (positional.length === 1) {
      // The command.
      if (dynamic) return { ...out, names: null, unproven: out.unproven ?? text.slice(0, 80) };
      const command = manager === 'npm' ? npmCommand(text) : text;
      if (manager === 'npm' && command === null) return { ...out, names: [] }; // npm stops: unknown command
      if (manager === 'yarn' && (command === 'workspace' || command === 'workspaces')) { kind = command; continue; }
      kind = START[command] ?? (manager === 'npm' || (manager === 'pnpm' ? PNPM_OTHER : YARN_OTHER).has(command) ? 'other' : 'script');
      if (kind === 'other') return { ...out, names: [], unproven: null };
      if (kind === 'node') out.exec = i;
      if (kind === 'script') nameAt = i;
      continue;
    }
    if (kind === 'workspace' && positional.length === 2) { out.selects.push(text); kind = 'workspace-command'; continue; }
    if (kind === 'workspace-command' && positional.length === 3) {
      kind = START[text] && START[text] !== 'exec' && START[text] !== 'node' ? START[text] : YARN_OTHER.has(text) ? 'other' : 'script';
      if (kind === 'other') return { ...out, names: [], unproven: null };
      if (kind === 'script') nameAt = i;
      continue;
    }
    if (kind === 'workspaces') {
      // yarn workspaces foreach [options] run <name> | <name>; yarn workspaces run <name> (yarn 1)
      out.all ||= 'workspaces';
      if (text === 'foreach') continue;
      if (text === 'run' && nameAt === -1 && positional.at(-2)?.text !== 'run') continue;
      nameAt = i;
      continue;
    }
    if (kind === 'run' && nameAt === -1) { nameAt = i; continue; }
  }
  if (kind === 'exec') {
    const command = positional.slice(1).find((w) => !w.text.startsWith('-') || w.text === '-');
    // exec's own options are not in the table: each one before the command (but `--`) is unproven.
    for (const w of positional.slice(1, command ? positional.indexOf(command) : positional.length)) if (w.text !== '--') doubt(w.text);
    out.exec = command ? words.indexOf(command) : -1;
    return { ...out, names: [] };
  }
  if (kind === 'node') return { ...out, names: [] };
  let started;
  if (kind === 'test') started = ['test'];
  else if (kind === 'install-test') started = ['test'];
  else if (kind === 'start' || kind === 'stop') started = [kind];
  else if (kind === 'restart') started = ['restart', 'stop', 'start'];
  else if (nameAt !== -1) {
    const word = words[nameAt];
    if (word.dynamic || GLOB.test(word.text)) return { ...out, names: null, unproven: out.unproven ?? word.text.slice(0, 80) };
    started = [word.text];
  } else started = [];
  return { ...out, names: started.flatMap((text) => [`pre${text}`, text, `post${text}`]) };
}
