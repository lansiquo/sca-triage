import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { findImports, packageNameFromSpecifier, MAX_FILE_BYTES } from '../src/reachability.js';

const REACH = fileURLToPath(new URL('./fixtures/reach', import.meta.url));

function tempProject(t) {
  const dir = mkdtempSync(join(tmpdir(), 'sca-triage-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('recognises require/import forms beyond the plain ones', () => {
  const imports = findImports(REACH);
  const runtime = (name) => imports.get(name)?.runtime ?? [];
  for (const name of [
    'tpl-literal', // require(`x`)
    'no-space', // import b from"x"
    'commented-import', // import(/* comment */ 'x')
    'via-create-require', // createRequire(import.meta.url)('x')
    'tpl-prefix', // require(`x/${y}`)
    'many-spaces',
    're-export', // export * from"x"
    'multi-line',
  ]) {
    assert.ok(runtime(name).length, `${name} should be found in runtime code`);
  }
  assert.deepEqual(runtime('tpl-prefix'), ['src/forms.js:8']);
  assert.equal(imports.has('local'), false);
});

test('scans .vue, .svelte, .astro and extensionless node scripts', () => {
  const imports = findImports(REACH);
  for (const name of ['in-vue', 'in-svelte', 'in-astro', 'from-bin']) {
    assert.ok(imports.get(name)?.runtime.length, `${name} should be found`);
  }
});

// Node runs a file as JavaScript when code requires it by path, wherever it is in the project and
// whatever its extension (dist/entry.cjs, entry.txt), and an extensionless file when package.json
// names it as main or bin, shebang or not. Ignored, a package that only such a file loads counted as
// not imported. Files nothing points to, and files outside the project or in node_modules, stay unread.
test('reads files that a scanned file loads by path, and extensionless files package.json names', (t) => {
  const outside = tempProject(t);
  writeFileSync(join(outside, 'secret'), "require('outside-pkg');\n");
  writeFileSync(join(outside, 'secret.txt'), "require('outside-pkg');\n");
  writeFileSync(join(outside, 'package.json'), JSON.stringify({ main: 'secret' }));
  const dir = tempProject(t);
  const files = {
    'package.json': JSON.stringify({ main: 'app', bin: { tool: './bin/tool' }, workspaces: ['packages/ws'] }),
    'app': "require('from-main');\n",
    'bin/tool': "require('from-bin');\n",
    'index.js': "require('./payload');\nimport('./lib/dir');\nrequire('./payload.js');\nrequire('../' + 'x');\n",
    'payload': "require('vuln');\nrequire('./second');\n",
    'payload.js': "require('from-js');\n", // the control: payload.js, read as before
    'second': "require('chained');\n",
    'lib/dir/package.json': JSON.stringify({ main: 'entry' }),
    'lib/dir/entry': "require('from-dir-main');\n",
    'src/up.js': "require('../up');\n",
    'up': "require('from-parent');\n",
    'packages/ws/package.json': JSON.stringify({ bin: 'cli' }),
    'packages/ws/cli': "require('from-ws-bin');\n",
    'test/run.js': "require('./helper');\nrequire('./helper.txt');\n",
    'test/helper': "require('from-test');\n",
    'Makefile': "require('unreferenced');\n",
    'src/escape.js': `require(${JSON.stringify(join(outside, 'secret'))});\nrequire(${JSON.stringify(outside)});\nrequire('../linked');\nrequire('../node_modules/dep');\nrequire('../node_modules/dep/main');\n`,
    'node_modules/dep/package.json': JSON.stringify({ main: 'main' }),
    'node_modules/dep/main': "require('in-node-modules');\n",
    // Skipped by the walk as build output or by extension, read because code loads them by path.
    'main.cjs': "require('./dist/entry.cjs');\nrequire('./entry.txt');\nrequire('./build/lib');\nrequire('./dist/dir');\n",
    'dist/entry.cjs': "require('case-a');\n",
    'entry.txt': "require('case-b');\n",
    'build/lib.js': "require('from-build-js');\n", // ./build/lib, as Node resolves it
    'dist/dir/index.js': "require('from-dist-index');\n",
    'dist/unloaded.js': "require('dist-unloaded');\n",
    'test/helper.txt': "require('from-test-txt');\n",
    // Hostile: a chain and a loop of loads, a very long path, links and paths out of the project.
    'chain.js': `require('./a.txt');\nrequire('./${'./'.repeat(100_000)}a.txt');\nrequire('./${'x'.repeat(300_000)}');\nrequire('./linked.txt');\nrequire(${JSON.stringify(relative(dir, join(outside, 'secret.txt')).split(sep).join('/'))});\n`,
    'a.txt': "require('./b.txt');\nrequire('chain-a');\n",
    'b.txt': "require('./c.txt');\n",
    'c.txt': "require('./a.txt');\nrequire('chain-c');\n",
  };
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(join(dir, ...name.split('/').slice(0, -1)), { recursive: true });
    writeFileSync(join(dir, ...name.split('/')), text);
  }
  symlinkSync(join(outside, 'secret'), join(dir, 'linked'));
  symlinkSync(join(outside, 'secret.txt'), join(dir, 'linked.txt'));
  const imports = findImports(dir, { workspaces: ['packages/ws'] });
  const runtime = (name) => imports.get(name)?.runtime;
  assert.deepEqual(runtime('vuln'), ['payload:1']);
  assert.deepEqual(runtime('chained'), ['second:1']);
  assert.deepEqual(runtime('from-js'), ['payload.js:1']);
  assert.deepEqual(runtime('from-main'), ['app:1']);
  assert.deepEqual(runtime('from-bin'), ['bin/tool:1']);
  assert.deepEqual(runtime('from-dir-main'), ['lib/dir/entry:1']);
  assert.deepEqual(runtime('from-parent'), ['up:1']);
  assert.deepEqual(runtime('from-ws-bin'), ['packages/ws/cli:1']);
  assert.deepEqual(imports.get('from-test')?.test, ['test/helper:1']);
  assert.equal(imports.has('unreferenced'), false);
  assert.equal(imports.has('outside-pkg'), false);
  assert.equal(imports.has('in-node-modules'), false);
  assert.deepEqual(runtime('case-a'), ['dist/entry.cjs:1']);
  assert.deepEqual(runtime('case-b'), ['entry.txt:1']);
  assert.deepEqual(runtime('from-build-js'), ['build/lib.js:1']);
  assert.deepEqual(runtime('from-dist-index'), ['dist/dir/index.js:1']);
  assert.deepEqual(imports.get('from-test-txt')?.test, ['test/helper.txt:1']);
  assert.equal(imports.has('dist-unloaded'), false);
  assert.deepEqual(runtime('chain-a'), ['a.txt:2']);
  assert.deepEqual(runtime('chain-c'), ['c.txt:2']);
  assert.deepEqual(imports.skipped, []);
});

// A file too large to read is reported, as for a file the walk reads.
test('reports a file too large to read when code loads it', (t) => {
  const dir = tempProject(t);
  writeFileSync(join(dir, 'index.js'), "require('./big');\nrequire('./big.txt');\nrequire('./dist/big.cjs');\n");
  mkdirSync(join(dir, 'dist'));
  for (const name of ['big', 'big.txt', 'dist/big.cjs']) writeFileSync(join(dir, name), `require('vuln');\n${' '.repeat(MAX_FILE_BYTES)}`);
  assert.deepEqual(findImports(dir).skipped, ['big', 'big.txt', 'dist/big.cjs']);
});

test('skips build output and test folders only at the top of the project', () => {
  const imports = findImports(REACH);
  assert.equal(imports.has('in-root-build'), false); // build/ at the root is output
  assert.deepEqual(imports.get('in-src-build')?.runtime, ['src/build/helper.js:1']);
  assert.deepEqual(imports.get('in-src-spec')?.runtime, ['src/spec/router.js:1']); // runtime code, not a test
  assert.deepEqual(imports.get('in-root-test')?.test, ['test/a.js:1']);
  assert.deepEqual(imports.get('in-jest-tests')?.test, ['src/__tests__/a.js:1']);
});

test('treats a workspace root like the project root for test folders', () => {
  const ws = fileURLToPath(new URL('./fixtures/workspaces', import.meta.url));
  const imports = findImports(ws, { workspaces: ['packages/app', 'packages/tools'] });
  assert.deepEqual(imports.get('test-lib'), { runtime: [], test: ['packages/app/test/app.test.js:2'], config: [] });
  assert.deepEqual(imports.get('express').runtime, ['packages/app/src/index.js:2']);
});

test('does not follow symlinks out of the project or around a loop', (t) => {
  const outside = tempProject(t);
  writeFileSync(join(outside, 'secret.js'), "require('outside-pkg')");
  const dir = tempProject(t);
  mkdirSync(join(dir, 'src'));
  writeFileSync(join(dir, 'src', 'index.js'), "require('inside-pkg')");
  symlinkSync(outside, join(dir, 'src', 'escape'), 'dir');
  symlinkSync(join(outside, 'secret.js'), join(dir, 'src', 'linked.js'));
  symlinkSync(dir, join(dir, 'src', 'loop'), 'dir');
  const imports = findImports(dir);
  assert.deepEqual([...imports.keys()], ['inside-pkg']);
});

// The scanner's work on one file, run on a string: the import finder of src/reachability.js,
// loaded from its unchanged source with one export added, so that no file read or other file
// system delay falls inside the timing below. (That module imports only Node built-ins, which a
// data: URL module can load.)
const reachabilitySource = readFileSync(new URL('../src/reachability.js', import.meta.url), 'utf8');
const { specifiers, REGEX_AFTER_WORD } = await import(
  `data:text/javascript;base64,${Buffer.from(`${reachabilitySource}\nexport { specifiers, REGEX_AFTER_WORD };\n`).toString('base64')}`
);

// Linear work on 16 times the input takes 16 times as long, a growth exponent of 1 (16 = 16^1);
// quadratic work (a ReDoS, or a rescan for every token) takes 256 times as long, an exponent of 2.
// A fixed time limit measured the runner instead: it failed on a slow CI runner. So each input is
// timed as 16 copies of 1x size against 1 copy of 16x size, exactly the same bytes, and only the
// exponent is checked, against 1.5, halfway between linear and quadratic. What is timed:
// - only the import finder, on strings already in memory, so no file I/O falls inside the timing;
// - on the clock, the same way on every platform: a slow runner slows both sides alike;
// - repeated until it lasts: the scan count, the same on both sides, doubles until the fastest run
//   of each side takes at least 250 ms (at most 4096 scans), so a clock that ticks only every 16 or
//   32 ms cannot give a zero, and one 32 ms tick is at most 13% of a counted run;
// - the fastest of up to 7 runs per side, the sides taking turns, stopping at the first run with
//   growth below 1.5 and both sides under the time ceiling below: a busy CPU or a pause only
//   lengthens the runs it falls in, so it cannot fail the test as long as at least one run per
//   side is not slowed. (Process CPU time also counts the engine's garbage collector threads; with
//   it, one input reached 1.48 on Windows with Node 20.)
// It catches strong super-linear growth (a planted quadratic rescan of the text fails it); a
// slowdown that adds only a little super-linear work can stay below 1.5. Growth also misses extra
// work capped per position, which grows linearly however slow it is: letting the comment gap of
// the fallback patterns run 40,000 characters instead of 400 made the old test, one scan of these
// inputs at size 300,000 (2.2 MB) with a limit of 1000 ms, take 3.6 s instead of under 0.3 s, at a
// growth exponent of 1.26. So each input also has an absolute time ceiling: the fastest run of
// each side must take under 4500 ms per MB (1,000,000 bytes) per scan, about 10 times the old
// limit (1000 ms for 2.2 MB, about 455 ms per MB). Unchanged, the slowest input (c.js) took about
// 150 ms per MB on a Linux machine, 30 times below the ceiling; with the 40,000-character gap it
// took about 11,800 ms per MB and failed. A slowdown below both 1.5 and the ceiling passes.
test('stays linear on hostile input (no ReDoS)', (t) => {
  const dir = tempProject(t);
  const hostile = (size) => ({
    'a.js': 'import '.repeat(size / 7),
    'b.js': 'export '.repeat(size / 7),
    'c.js': 'require( /* '.repeat(size / 12),
    // One line of regex starts that never end, and of quotes whose partner is escaped.
    'd.js': '(/['.repeat(size / 3),
    'e.js': "'" + "\\'".repeat(size / 2),
    'f.vue': '<script>'.repeat(size / 8),
    // Comments that might be JSX text, each one a reason to search the rest of the file.
    'g.jsx': '>a/*<*/'.repeat(size / 14),
    'h.jsx': '}//{\n'.repeat(size / 10),
    // After such a comment: words whose gaps all run through one far "*/" and then a long row of
    // comments, and assignments whose right side is the same far word.
    'i.jsx': '>a/*<*/' + 'a=/*'.repeat(size / 24) + '*/' + '/**/'.repeat(size / 24) + 'b.createRequire(',
    // Spans read as regular expressions, each a call whose string is read after a comment.
    'j.js': 'of/require(/**/`'.repeat(size / 16),
    // Calls whose gaps all run through comments to one long string, which every file's raw read reaches.
    'k.js': 'require /*'.repeat(size / 20) + '*/(`' + 'a'.repeat(size / 2) + '`',
  });
  const factor = 16;
  const ceiling = 4500; // ms per MB of one scan, about 10 times the old limit (see above)
  const small = hostile(37_500);
  const large = hostile(37_500 * factor);
  const names = Object.keys(small);
  for (const name of names) {
    // Spaces at the end make both sides exactly the same bytes.
    small[name] += ' '.repeat(Math.max(0, Math.ceil((large[name].length - factor * small[name].length) / factor)));
    large[name] += ' '.repeat(factor * small[name].length - large[name].length);
    assert.equal(Buffer.byteLength(large[name]), factor * Buffer.byteLength(small[name]), name);
  }
  const exponents = [];
  for (const name of names) {
    const sides = { '1x': Array(factor).fill(small[name]), [`${factor}x`]: [large[name]] };
    const scan = (texts) => {
      const found = new Set();
      for (const text of texts) for (const hit of specifiers(text, name)) if (hit.name) found.add(hit.name);
      return found;
    };
    // Untimed: the file-based scan of each side finds what the scan of the strings finds (which
    // also warms up both sides), and skips no file.
    for (const [side, texts] of Object.entries(sides)) {
      const project = join(dir, `${name}-${side}`);
      mkdirSync(project);
      texts.forEach((text, copy) => writeFileSync(join(project, `${copy}-${name}`), text));
      const found = findImports(project);
      assert.deepEqual(found.skipped, []);
      assert.deepEqual([...found.keys()].sort(), [...scan(texts)].sort());
    }
    // Each timed run scans one side `repeat` times, the same count on both sides, so that every
    // duration that counts is at least 250 ms and a coarse clock tick is a small part of it.
    // Time per byte at 16x size over time per byte at 1x size is factor ** (exponent - 1).
    const growth = (best) => Math.log((factor * best[`${factor}x`]) / best['1x']) / Math.log(factor);
    let repeat = 1;
    let best;
    let runs;
    // Milliseconds per MB of one scan, at the slower side's fastest run, for the ceiling.
    const msPerMB = (best) => Math.max(...Object.values(best)) / repeat / (Buffer.byteLength(large[name]) / 1e6);
    measure: for (;;) {
      best = { '1x': Infinity, [`${factor}x`]: Infinity };
      runs = {};
      for (let run = 0; run < 7; run++) {
        for (const side of run % 2 ? [`${factor}x`, '1x'] : ['1x', `${factor}x`]) {
          const before = performance.now();
          for (let r = 0; r < repeat; r++) scan(sides[side]);
          const took = performance.now() - before;
          assert.ok(Number.isFinite(took) && took >= 0, `${name}: the clock gave an invalid duration (${took})`);
          // Only a guard against a hang; the growth and the ceiling below are the checks.
          assert.ok(took < 30_000, `${name} at ${side} size took over 30 s`);
          best[side] = Math.min(best[side], took);
          runs[side] = (runs[side] ?? 0) + 1;
          if (best[side] < 250) {
            // Too short to time (a clock coarser than the run reads 0): double the count on both
            // sides (up to 4 times at once, as often as this run says it takes to reach 250 ms) and
            // start this input again, so this run never enters an exponent. The count never
            // exceeds 4096: a side that would need more fails here.
            const next = repeat * (best[side] > 0 ? 2 ** Math.min(4, Math.ceil(Math.log2(250 / best[side]))) : 2);
            assert.ok(next <= 4096, `${name}: ${repeat} scans at ${side} size took ${best[side]} ms by the clock; reaching 250 ms needs at least ${next} scans, over the limit of 4096`);
            repeat = next;
            continue measure;
          }
        }
        if (growth(best) < 1.5 && msPerMB(best) < ceiling) break measure;
      }
      break;
    }
    // The fastest of up to 7 runs per side, taking turns; it stops at the first run with growth
    // below 1.5 and both sides under the ceiling.
    for (const [side, ms] of Object.entries(best)) {
      assert.ok(ms > 0 && Number.isFinite(ms), `${name}: fastest ${side} run took ${ms} ms, not a valid duration`);
    }
    const exponent = growth(best);
    assert.ok(Number.isFinite(exponent) && exponent > 0, `${name}: growth exponent ${exponent} is not a valid measurement, it must be a number above 0 (fastest runs: ${JSON.stringify(best)} ms)`);
    exponents.push([name, exponent, msPerMB(best), `${repeat} scans, ${runs['1x']}+${runs[`${factor}x`]} runs`]);
  }
  t.diagnostic(`growth exponent (1 linear, 2 quadratic) and ms per MB of one scan (ceiling ${ceiling}): ${exponents.map(([name, e, ms, how]) => `${name} ${e.toFixed(2)} ${ms.toFixed(0)} (${how})`).join(', ')}`);
  for (const [name, exponent, ms] of exponents) {
    assert.ok(exponent < 1.5, `${name}: ${factor} times the input took ${(factor ** exponent).toFixed(0)} times as long, a growth exponent of ${exponent.toFixed(2)} (linear is 1, quadratic 2)`);
    assert.ok(ms < ceiling, `${name}: one scan took ${ms.toFixed(0)} ms per MB, over the time ceiling of ${ceiling} ms per MB (about 10 times the old limit of 1000 ms for 2.2 MB)`);
  }
});

// Each of these hid the require from the scanner: the quote or "/*" inside a regular
// expression, or an apostrophe in JSX or HTML text, was read as the start of a string or comment.
// Since every file is also read as raw text, a require() or import that only looks like one, in a
// comment or a string, counts as loaded too.
test('finds imports after regular expressions, JSX text and HTML text that contain quotes', (t) => {
  const dir = tempProject(t);
  const files = {
    'regex-quote.js': "const re = /'/;\nconst x = require('vuln');\n",
    'regex-class.js': "const re = /[\"'/]/g;\nconst x = require('vuln');\n",
    'regex-same-line.js': "if (/'/.test(s)) require('vuln');\n",
    'regex-comment-start.js': "const p = s.replace(/^\\/*/, '');\nconst x = require('vuln');\n/** doc */\n",
    'regex-two-slashes.js': "const ok = /\\/\\//.test(u) && require('vuln');\n",
    'jsx-text.jsx': "const a = <p>Don't</p>;\nconst x = require('vuln');\n",
    'jsx-same-line.jsx': "const a = <p>Don't {require('vuln')}</p>;\n",
    'template-text.vue': "<template>\n  <p>Don't click ` here</p>\n</template>\n<script>\nimport x from 'vuln'\n</script>\n",
    'template-call.vue': "<template><img :src=\"require('vuln')\"></template>\n",
    'front.astro': "---\nimport x from 'vuln';\n---\n<p>It's fine</p>\n",
    'import-equals.ts': "import fs = require('vuln');\n",
    'division.js': "const a = b / c; const d = e / f;\nconst x = require('vuln');\n",
    'open-template.js': "const x = require('vuln');\nconst t = `never closed\nconst y = require('later');\n",
    // A string that starts inside a span read as a regular expression and ends after it.
    'regex-string-past-span.js': "const of = 2;\nmodule.exports = of / '/ + '; require('vuln'); //';\n",
    // "/" after "}" read as a division when it starts a regular expression.
    'brace-regex.js': "{} /'/; require('vuln') //'\n",
    // HTML-like comments, which CommonJS reads as line comments.
    'html-open-comment.js': "require(<!-- c\n'vuln');\n",
    'html-close-comment.js': "require(\n--> c\n'vuln');\n",
    // A line comment ends at CR, U+2028 or U+2029 too.
    'cr-comment.js': "require(// c\r'vuln');\n",
    'ls-comment.js': "require(// c\u2028'vuln');\n",
    // An escape in a name is decoded: \u0072equire is require.
    'escaped-name.js': "\\u0072equire('vuln');\n",
    'escaped-name-braced.js': "req\\u{75}ire.\\u0072esolve(`vuln`);\n",
    // A Vue template's call is read like code: a template literal or comment counts too.
    'template-literal.vue': "<template><img :src=\"require(/*c*/ `vuln`)\"></template>\n",
  };
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  writeFileSync(join(dir, 'comment.js'), "// const y = require('commented');\n/* import z from 'commented' */\nconst s = \"require('in-string')\";\n");
  const imports = findImports(dir);
  const found = new Set(imports.get('vuln').runtime.map((loc) => loc.split(':')[0]));
  assert.deepEqual([...found].sort(), Object.keys(files).sort());
  assert.ok(imports.get('later'), 'text after an unclosed template literal is still searched');
  assert.deepEqual(imports.get('commented')?.runtime, ['comment.js:1', 'comment.js:2']);
  assert.deepEqual(imports.get('in-string')?.runtime, ['comment.js:3']);
  assert.deepEqual(imports.get('vuln').runtime.filter((loc) => loc.startsWith('template-text.vue')), ['template-text.vue:5']);
});

// After a keyword used as a name (foo.return, this.#in, or `of` as a variable), "/" is a division.
// Read as the start of a regular expression, it hid the require() or import() it divides by, so
// a package Node loads counted as not imported. Every word in REGEX_AFTER_WORD is tried, and a
// call inside a span still read as a regular expression counts as loaded too.
test('finds require() and import() after "/" that follows a keyword used as a name', (t) => {
  const cases = [];
  for (const word of REGEX_AFTER_WORD) {
    cases.push(
      `const foo = { ${word}: 1 };\nmodule.exports = foo.${word} / require('vuln') / 1;\n`,
      `module.exports = foo?.${word} / import('vuln') / 1;\n`,
      `class A { #${word} = 1; m() { return this.#${word} / require('vuln') / 1; } }\n`,
    );
  }
  cases.push(
    "const of = 2;\nmodule.exports = of / require('vuln') / 1;\n", // a word in the set, used as a variable
    "let n = 0;\nmodule.exports = n++ / require('vuln') / 1;\n", // "/" after "++" is a division too
    "const foo = { xx: 1 };\nmodule.exports = foo.xx / require('vuln') / 1;\n", // an ordinary property
    "function f(s) { return /'/.test(s); }\nrequire('vuln');\n", // a real regular expression after return
  );
  for (const text of cases) {
    const lines = [...specifiers(text, 'index.js')].filter((s) => s.name === 'vuln').map((s) => s.line);
    assert.ok(lines.length, `vuln should be found in: ${text}`);
    assert.equal(lines[0], text.split('\n').findIndex((l) => l.includes("'vuln'")) + 1, text);
  }
  // The division itself is read as one: a regular expression would hide the string 'ejs'.
  for (const word of REGEX_AFTER_WORD) {
    const text = `x = foo.${word} / 2; app.set('view engine', 'ejs'); y = 1 / 3;\n`;
    assert.ok([...specifiers(text, 'index.js', new Set(['ejs']))].some((s) => s.named && s.name === 'ejs'), text);
  }
  // Read as a regular expression, the call is still found whatever string form and comments it
  // uses: each string is decoded as the tokenizer decodes one, and a comment never ends the span.
  const calls = [
    'require(`vuln`)', // template literal
    'require("vuln")',
    "require('\\u0076uln')", // \uHHHH
    "require('\\x76uln')", // \xHH
    "require('\\u{76}uln')", // \u{H...}
    "require('\\166uln')", // legacy octal (CommonJS)
    "require('vu\\\nln')", // line continuation
    "require('vu\\\r\nln')", // line continuation, CRLF
    "require(/*c*/ 'vuln')", // block comment between "(" and the string
    "require(/*c*/ `vuln`)",
    "require(/* a\n b */ 'vuln')", // block comment over two lines
    "require( // c\n 'vuln')", // line comment
    "require /*c*/ ('vuln')", // comment between the name and "("
    'require.resolve(`vuln`)',
    'import(/*c*/ `vuln`)',
    "import('\\u{76}uln')",
  ];
  for (const call of calls) {
    for (const prefix of ['const of = 2;\nmodule.exports = of', 'let n = 0;\nmodule.exports = n++', 'const foo = { return: 1 };\nmodule.exports = foo.return']) {
      const text = `${prefix} / ${call} / 1;\n`;
      const lines = [...specifiers(text, 'index.js')].filter((s) => s.name === 'vuln').map((s) => s.line);
      assert.ok(lines.includes(2), `vuln should be found on line 2 in: ${text}`);
    }
  }
  const dir = tempProject(t);
  writeFileSync(join(dir, 'index.js'), "const foo = { return: 1 };\nmodule.exports = foo.return / require('vuln') / 1;\n");
  assert.deepEqual(findImports(dir).get('vuln')?.runtime, ['index.js:2']);
});

// "/*" or "//" in JSX text is text, not a comment. Read as a comment, it hid every import up to
// the next "*/" (or the end of the line), and the tokenizer could resume inside a string or
// template literal that it then misread.
test('finds imports after "/*" or "//" in JSX text', (t) => {
  const dir = tempProject(t);
  const files = {
    'glob.jsx': "const C = () => <code>src/*.js</code>;\nconst L = lazy(() => import('vuln'));\n/** doc */\nfunction f(){}\n",
    'glob-url.jsx': "const A = () => <a href=\"/docs\">docs/*</a>;\nexport default A;\nconst B = () => import('vuln');\n/* trailing */\n",
    'glob.js': "const C = () => <code>src/*.js</code>;\nconst x = require('vuln');\n/* end */\n",
    'glob-static.tsx': "const C = () => <p>{n}/*</p>;\nimport x from 'vuln';\n/* end */\n",
    'glob-same-line.jsx': "const C = () => <p>a/*</p>; require('vuln'); /* b */\n",
    'glob-template.jsx': "const C = () => <p>a/*</p>;\nconst t = `*/`;\nconst x = require('vuln');\nconst u = `b`;\n",
    'url.jsx': "const A = () => <p>http://example.com</p>; const x = require('vuln');\n",
    'url-template.jsx': "const A = () => <p>http://example.com</p>; const t = `\n`; const x = require('vuln'); const u = `\n`;\n",
  };
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  // Calls in real comments, in JSX and around it, count as loaded too (every file is also read as raw text).
  writeFileSync(join(dir, 'comments.jsx'), [
    "// const a = require('commented');",
    "/* const b = require('commented'); */",
    'function f() {',
    "  /* require('commented') */ return <div>{/* import('commented') */}<p>a /* b */ c</p></div>; // import('commented')",
    '}',
    '/**',
    " * require('commented')",
    ' */',
    "const ok = require('plain');",
    '',
  ].join('\n'));
  const imports = findImports(dir);
  const found = new Set((imports.get('vuln')?.runtime ?? []).map((loc) => loc.split(':')[0]));
  assert.deepEqual([...found].sort(), Object.keys(files).sort());
  assert.deepEqual(imports.get('vuln').runtime.filter((loc) => loc.startsWith('glob.jsx')), ['glob.jsx:2']);
  assert.deepEqual(imports.get('commented')?.runtime, ['comments.jsx:1', 'comments.jsx:2', 'comments.jsx:4', 'comments.jsx:7']);
  assert.deepEqual(imports.get('plain')?.runtime, ['comments.jsx:9']);
});

// Code after "/*" or "//" in JSX text: the marker with a later "*/", with none, and "//".
const JSX_MARKERS = {
  block: (code) => `const C = () => <pre>lib/*.mjs</pre>;\n${code}\n/* end */\n`,
  'block-open': (code) => `const C = () => <pre>lib/*.mjs</pre>;\n${code}\n`, // no "*/" follows
  line: (code) => `const C = () => <p>http://example.com</p>; ${code}\n`,
};

// After "/*" or "//" in JSX text the tokenizer can't be trusted, and the search that takes over
// has to know every form the tokenizer knows. It used to miss template literals, createRequire
// aliases, escaped specifiers and comments longer than the fallback patterns allow.
test('after "/*" or "//" in JSX text, every import form is still found', (t) => {
  const dir = tempProject(t);
  const forms = {
    static: "import x from 'vuln';",
    'side-effect': "import 'vuln';",
    're-export': "export * from 'vuln';",
    'import-equals': "import fs = require('vuln');",
    require: "const x = require('vuln');",
    resolve: "require.resolve('vuln');",
    dynamic: "const L = () => import('vuln');",
    'template-import': 'import(`vuln`);',
    'template-require': 'require(`vuln`);',
    'template-prefix': 'require(`vuln/${name}`);',
    alias: "const load = createRequire(import.meta.url); load('vuln');",
    'alias-module': "const load = module.createRequire(import.meta.url); load.resolve('vuln');",
    'alias-template': 'const load = createRequire(import.meta.url); load(`vuln`);',
    escaped: "require('vul\\u006e');",
    'long-comment': `require(/* ${'x'.repeat(500)} */ 'vuln');`,
    'many-comments': `import(${'/* c */ '.repeat(9)}'vuln');`,
    'comment-before-paren': "require /* c */ . /* d */ resolve /* e */ ('vuln');",
    'long-subpath': `require('vuln/${'a/'.repeat(400)}b');`,
  };
  const files = [];
  for (const ext of ['jsx', 'tsx', 'js']) {
    for (const [marker, wrap] of Object.entries(JSX_MARKERS)) {
      for (const [form, code] of Object.entries(forms)) {
        files.push(`${form}.${marker}.${ext}`);
        writeFileSync(join(dir, files.at(-1)), wrap(code));
      }
    }
  }
  // The alias is declared before the JSX text and called after it, or the other way round.
  writeFileSync(join(dir, 'template.jsx'), 'const Page = () => <pre>lib/*.mjs</pre>;\nimport(`from-template`);\n/* end */\n');
  writeFileSync(join(dir, 'alias.jsx'), "import { createRequire } from 'node:module';\nconst load = createRequire(import.meta.url);\nconst Page = () => <pre>lib/*.mjs</pre>;\nload('from-alias');\n/* end */\n");
  writeFileSync(join(dir, 'alias-later.jsx'), "function f() { return load('from-later-alias'); }\nconst Page = () => <pre>lib/*.mjs</pre>;\nconst load = createRequire(import.meta.url);\n/* end */\n");
  const imports = findImports(dir);
  const found = new Set((imports.get('vuln')?.runtime ?? []).map((loc) => loc.split(':')[0]));
  assert.deepEqual(files.filter((file) => !found.has(file)), []);
  assert.deepEqual(imports.get('vuln').runtime.filter((loc) => loc.startsWith('template-import.block.jsx')), ['template-import.block.jsx:2']);
  assert.deepEqual(imports.get('from-template')?.runtime, ['template.jsx:2']);
  assert.deepEqual(imports.get('from-alias')?.runtime, ['alias.jsx:4']);
  assert.deepEqual(imports.get('from-later-alias')?.runtime, ['alias-later.jsx:1']);
});

// A createRequire alias is known by the last token of its name as the tokenizer splits it: a
// word, or any other single character. The search after JSX text only knew words of [\w$], so
// an alias whose name ends otherwise was found everywhere except after "/*" or "//" in JSX text.
test('after "/*" or "//" in JSX text, a createRequire alias with any name is still found', (t) => {
  const dir = tempProject(t);
  const names = {
    accent: 'charg\u00e9', // chargé: ends in a character that is not ASCII
    'non-ascii': '\u0437\u0430\u0433\u0440\u0443\u0437\u0438\u0442\u044c', // загрузить: no ASCII at all
    astral: '\u{1d4b3}', // 𝒳: one character, two UTF-16 code units
    middle: 'ch\u00e4rge', // chärge: not ASCII in the middle only
    element: 'loaders[0]', // not a plain name
  };
  const declare = (name) => `${name.includes('[') ? '' : 'const '}${name} = createRequire(import.meta.url);`;
  const orders = {
    // declared before the JSX text and called after it
    before: (name, wrap) => `${declare(name)}\n${wrap(`${name}('vuln');`)}`,
    // declared and called after it
    after: (name, wrap) => wrap(`${declare(name)} ${name}.resolve('vuln');`),
    // declared after it and called before it
    'called-first': (name, wrap) => `function f() { return ${name}(\`vuln\`); }\n${wrap(declare(name))}`,
  };
  // The same files with no "/*" or "//" in the JSX text are the controls.
  const markers = { ...JSX_MARKERS, none: (code) => `const C = () => <pre>lib files</pre>;\n${code}\n/* end */\n` };
  const files = [];
  for (const ext of ['jsx', 'tsx', 'js']) {
    for (const [marker, wrap] of Object.entries(markers)) {
      for (const [label, name] of Object.entries(names)) {
        for (const [order, source] of Object.entries(orders)) {
          files.push(`${label}.${order}.${marker}.${ext}`);
          writeFileSync(join(dir, files.at(-1)), source(name, wrap));
        }
      }
    }
  }
  const imports = findImports(dir);
  const found = new Set((imports.get('vuln')?.runtime ?? []).map((loc) => loc.split(':')[0]));
  assert.deepEqual(files.filter((file) => !found.has(file)), []);
  assert.deepEqual(imports.get('vuln').runtime.filter((loc) => loc.startsWith('accent.before.block.jsx')), ['accent.before.block.jsx:3']);
});

// The price of that search: a real comment can look like JSX text. It does when the last of
// { } < > before it is ">" or "}" and it contains "<" or "{", like a JSDoc type after a function.
// From there to the end of the file, an import in a comment or a string counts as loaded. A false
// "imported" costs a reviewer a look; a false "not imported" hides a package below the gate.
test('after a comment that might be JSX text, an import in a comment or string counts as loaded', (t) => {
  const dir = tempProject(t);
  writeFileSync(join(dir, 'jsdoc-type.js'), "function example() {}\n/** @type {string} */\n// require('in-comment');\nrequire('live');\n");
  writeFileSync(join(dir, 'comparison.js'), "const comparison = 2 > 1;\n/* <doc> require('in-comment'); */\nrequire('live');\n");
  writeFileSync(join(dir, 'string.js'), "function example() {}\n/** @returns {string} */\nconst documentation = \"require('in-string')\";\nrequire('live');\n");
  writeFileSync(join(dir, 'template.js'), "function example() {}\n/** @type {string} */\n// import(`in-comment`);\n");
  // The same files with plain comments: their calls count as loaded too, since every file is also read as raw text.
  writeFileSync(join(dir, 'plain-jsdoc.js'), "function example() {}\n/** a string */\n// require('plain-comment');\n// import(`plain-comment`);\nrequire('live');\n");
  writeFileSync(join(dir, 'plain-comparison.js'), "const comparison = 2 > 1;\n/* doc require('plain-comment'); */\nrequire('live');\n");
  writeFileSync(join(dir, 'plain-string.js'), "function example() {}\n/** returns a string */\nconst documentation = \"require('plain-string')\";\nrequire('live');\n");
  writeFileSync(join(dir, 'plain-block.js'), "function example() {\n  /** @type {string} */\n  // require('plain-comment');\n}\n");
  const imports = findImports(dir);
  assert.deepEqual(imports.get('in-comment')?.runtime, ['comparison.js:2', 'jsdoc-type.js:3', 'template.js:3']);
  assert.deepEqual(imports.get('in-string')?.runtime, ['string.js:3']);
  assert.deepEqual(imports.get('live')?.runtime, ['comparison.js:3', 'jsdoc-type.js:4', 'plain-comparison.js:3', 'plain-jsdoc.js:5', 'plain-string.js:4', 'string.js:4']);
  assert.deepEqual(imports.get('plain-comment')?.runtime, ['plain-block.js:3', 'plain-comparison.js:2', 'plain-jsdoc.js:3', 'plain-jsdoc.js:4']);
  assert.deepEqual(imports.get('plain-string')?.runtime, ['plain-string.js:3']);
});

test('files count by their real location, and files too large to read are reported', (t) => {
  const dir = tempProject(t);
  mkdirSync(join(dir, 'src'));
  writeFileSync(join(dir, 'src/index.js'), "require('vuln');\n");
  mkdirSync(join(dir, '__tests__'));
  symlinkSync('../src', join(dir, '__tests__', 'src'), 'dir'); // walked first, but it is src/
  writeFileSync(join(dir, 'big.js'), `require('hidden');\n/*${'x'.repeat(2_000_000)}*/\n`);
  const imports = findImports(dir);
  assert.deepEqual(imports.get('vuln'), { runtime: ['src/index.js:1'], test: [], config: [] });
  assert.deepEqual(imports.skipped, ['big.js']);
});

test('reads the package name from an import specifier, and ignores URL-style and subpath imports', () => {
  assert.equal(packageNameFromSpecifier('lodash/merge'), 'lodash');
  assert.equal(packageNameFromSpecifier('./local'), null);
  assert.equal(packageNameFromSpecifier('node:fs'), null);
  assert.equal(packageNameFromSpecifier('https://example.com/x.js'), null);
  assert.equal(packageNameFromSpecifier('#internal'), null);
  assert.equal(packageNameFromSpecifier('@scope'), null);
  assert.equal(packageNameFromSpecifier('@scope/pkg/sub'), '@scope/pkg');
});

test('template interpolations and escaped specifiers retain nested and subsequent imports', (t) => {
  const dir = tempProject(t);
  writeFileSync(join(dir, 'index.js'), "const value = `text ${require('inside')} tail ${`nested ${require('deep')}`} end`; require('after'); require('esc\\u0061ped');\n" +
    "require('br\\u{61}ced'); require('oct\\141l'); require('cr\\\r\nlf');\n");
  const imports = findImports(dir);
  for (const name of ['inside', 'deep', 'after', 'escaped', 'braced', 'octal', 'crlf']) assert.ok(imports.has(name), name);
});
