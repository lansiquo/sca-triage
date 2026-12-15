import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, sep } from 'node:path';
import { findImports, packageNameFromSpecifier, classify, MAX_FILE_BYTES } from '../src/reachability.js';
import { NODE_OPTIONS, NODE_VARIABLES, nodeOption } from '../src/syntax.js';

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
// whatever its extension (dist/entry.cjs, entry.txt), and a file package.json names as main or bin.
// Ignored, a package that only such a file loads counted as not imported. A path into node_modules is
// a load of that package, never read. Files nothing loads in a root build folder, extensionless files
// without a node #! line nothing loads, and files outside the project stay unread.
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
    // A file: URL or an absolute path names a file too.
    'by-url.mjs': `import(${JSON.stringify(pathToFileURL(join(dir, 'url.txt')).href)});\nimport(${JSON.stringify(join(dir, 'abs.txt'))});\nimport('file:///not/%2Flocal');\n`,
    'url.txt': "require('from-file-url');\n",
    'abs.txt': "require('from-absolute-path');\n",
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
  assert.deepEqual(runtime('dep'), ['src/escape.js:4', 'src/escape.js:5']); // a path into node_modules/dep
  assert.deepEqual(runtime('case-a'), ['dist/entry.cjs:1']);
  assert.deepEqual(runtime('case-b'), ['entry.txt:1']);
  assert.deepEqual(runtime('from-build-js'), ['build/lib.js:1']);
  assert.deepEqual(runtime('from-dist-index'), ['dist/dir/index.js:1']);
  assert.deepEqual(imports.get('from-test-txt')?.test, ['test/helper.txt:1']);
  assert.equal(imports.has('dist-unloaded'), false);
  assert.deepEqual(runtime('chain-a'), ['a.txt:2']);
  assert.deepEqual(runtime('chain-c'), ['c.txt:2']);
  assert.deepEqual(runtime('from-file-url'), ['url.txt:1']);
  assert.deepEqual(runtime('from-absolute-path'), ['abs.txt:1']);
  // A relative path or file: URL that resolves to no file (too long a name, an escaped "/") is a
  // warning, and nothing is unreadable.
  assert.deepEqual(imports.notFollowed.filter((u) => u.reason.endsWith('which resolves to no file')).map((u) => `${u.where} ${u.reason.slice(0, 22)}`), ['by-url.mjs loads file:///not/%2Fl', 'chain.js loads ./xxxxxxxxxxxxxx']);
  assert.deepEqual(imports.unread, []);
});

// A file too large to read is reported, as for a file the walk reads.
test('reports a file too large to read when code loads it', (t) => {
  const dir = tempProject(t);
  writeFileSync(join(dir, 'index.js'), "require('./big');\nrequire('./big.txt');\nrequire('./dist/big.cjs');\n");
  mkdirSync(join(dir, 'dist'));
  for (const name of ['big', 'big.txt', 'dist/big.cjs']) writeFileSync(join(dir, name), `require('vuln');\n${' '.repeat(MAX_FILE_BYTES)}`);
  assert.deepEqual(findImports(dir).unread.map((u) => u.file).sort(), ['big', 'big.txt', 'dist/big.cjs']);
});

test('skips build output and test folders only at the top of the project', () => {
  const imports = findImports(REACH);
  assert.equal(imports.has('in-root-build'), false); // build/ at the root is output, read only when something loads it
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
  // An alias to an installed package or to Git's folder contributes nothing, before and after its
  // target exists: the walk admits a folder by its real path.
  symlinkSync(join(dir, 'node_modules', 'tool'), join(dir, 'vendor'), 'dir');
  symlinkSync(join(dir, '.git'), join(dir, 'git-alias'), 'dir');
  assert.deepEqual([...findImports(dir).keys()], ['inside-pkg']);
  mkdirSync(join(dir, 'node_modules', 'tool'), { recursive: true });
  writeFileSync(join(dir, 'node_modules', 'tool', 'index.js'), "require('x');\n");
  mkdirSync(join(dir, '.git'));
  writeFileSync(join(dir, '.git', 'payload.js'), "require('x');\n");
  assert.deepEqual([...findImports(dir).keys()], ['inside-pkg']);
});

// The scanner's work on one file, run on a string: the import finder of src/syntax.js, which touches
// no file system, so that no file read or other file system delay falls inside the timing below.
import { specifiers, REGEX_AFTER_WORD } from '../src/syntax.js';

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
    // JSX: elements with quotes in their text, elements nested in attribute and child code, and
    // first tags after ")" that turn out to be comparisons.
    'l.jsx': "x=<p a='\"'>it's `</p>;".repeat(size / 25),
    'm.jsx': 'x=<a b={<a b={c}>{d}</a>}>e</a>;'.repeat(size / 32),
    'n.jsx': 'f(x) <b && g(y) < c / 2;'.repeat(size / 25),
    // Every quote is also read as the start of a string that may be a package's name: a line of
    // escaped double quotes, and many short strings with escapes to decode.
    'o.js': '"' + '\\"'.repeat(size / 2),
    'p.js': "'\\x61','\\\n',".repeat(size / 12),
    // Backticks are read the same way: a template literal of escaped backticks, and many that stop at ${.
    'q.js': '`' + '\\`'.repeat(size / 2),
    'r.js': 'x(`${`a${b}\\u{70}`});'.repeat(size / 21),
  });
  const factor = 16;
  const ceiling = 4500; // ms per MB of one scan, about 10 times the old limit (see above)
  const small = hostile(37_500);
  const large = hostile(37_500 * factor);
  const names = Object.keys(small);
  const NAMES = new Set(['vuln']); // names to look for in strings: no input holds one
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
      for (const text of texts) for (const hit of specifiers(text, name, NAMES)) if (hit.name) found.add(hit.name);
      return found;
    };
    // Untimed: the file-based scan of each side finds what the scan of the strings finds (which
    // also warms up both sides), and skips no file.
    for (const [side, texts] of Object.entries(sides)) {
      const project = join(dir, `${name}-${side}`);
      mkdirSync(project);
      texts.forEach((text, copy) => writeFileSync(join(project, `${copy}-${name}`), text));
      const found = findImports(project);
      assert.deepEqual(found.unread, []);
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

// Quotes, backticks and "/*" in JSX text and attribute values could hide the code after them from the
// tokenizer, read as the start of a string, template literal or comment: the raw-text search still
// found import and require there, but not a load by name (app.set('view engine', 'x')), so a production
// dependency loaded that way ranked not-imported. Cases A to D of the 2026-12-09 report.
const JSX_HIDERS = {
  'A (an apostrophe in text, "/*" in an attribute value)': (code) => `export const H = () => <p>Isn't it <img alt="x" src="img/*.png" /></p>;\n${code}\n/* end */\n`,
  'B (an apostrophe in text, "/*" in a link)': (code) => `export const H = () => <p>Don't edit <a href="src/*.js">these files</a></p>;\n${code}\n/** helpers */\n`,
  'C (an attribute value over two lines, with "/*")': (code) => `export const H = () => <input title="Globs:\n  src/*.js" />;\n${code}\n/** helpers */\n`,
  'D ("/*" in text)': (code) => `export const H = () => <p>Put files in <code>src/*.js</code></p>;\n${code}\n/** helpers */\n`,
};
const JSX_LOADS = { 'by name': "app.set('view engine', 'vulnpkg');", import: "import _ from 'vulnpkg';", require: "const v = require('vulnpkg');" };
// The lines on which specifiers() finds vulnpkg (or `name`), with `other` also a dependency.
function vulnpkgLines(text, file, name = 'vulnpkg') {
  return [...specifiers(text, file, new Set([name, 'other']))].filter((s) => s.name === name).map((s) => s.line);
}
const lineOf = (text, what = 'vulnpkg') => text.split('\n').findIndex((l) => l.includes(what)) + 1;

for (const [label, wrap] of Object.entries(JSX_HIDERS)) {
  test(`a load after JSX text or an attribute value is found, case ${label}`, () => {
    for (const ext of ['jsx', 'tsx', 'js']) {
      for (const [form, code] of Object.entries(JSX_LOADS)) {
        const text = wrap(code);
        assert.deepEqual(vulnpkgLines(text, `App.${ext}`), [lineOf(text)], `${form}, App.${ext}:\n${text}`);
      }
    }
  });
}

// Case E of the same report, a separate weakness with the same cause: a backtick in JSX text started a
// template literal that hid the code up to a later template literal.
const BACKTICK_IN_TEXT = {
  'E (one backtick in text, a template literal later)': (code) => `export const H = () => <p>Press the \` key</p>;\n${code}\nconst t = \`later\`;\n`,
  'E, the template literal lines later': (code) => `export const H = () => <p>Use \`</p>;\n${code}\nconst a = 1;\nconst t = \`later\`;\n`,
};
for (const [label, wrap] of Object.entries(BACKTICK_IN_TEXT)) {
  test(`a load after a backtick in JSX text is found, case ${label}`, () => {
    for (const ext of ['jsx', 'tsx', 'js']) {
      for (const [form, code] of Object.entries(JSX_LOADS)) {
        const text = wrap(code);
        assert.deepEqual(vulnpkgLines(text, `App.${ext}`), [2], `${form}, App.${ext}:\n${text}`);
      }
    }
  });
}

// The rule, on generated input: every string that is exactly a package's name counts, whatever comes
// before it, because the raw text is read for it too. Each file puts JSX, or code that looks like JSX
// (comparisons, TypeScript type parameters, long whitespace after "<"), in one of many places an
// expression goes, then a load of vulnpkg (quoted, a template literal, or the name spelled with
// escapes), then code that could close what the JSX opened; and, in most files, on a line of its own
// before or after them, a load of a path that leaves vulnpkg ('vulnpkg/../react', which Node finds as
// another package), in code, a comment or a string. In some files the load is instead a JSX attribute
// string (in .vue files also a template attribute) that spells the name, or one with punctuation, with
// character references: decimal, hexadecimal, named, and in markup without the ";" (and "&fjlig;"), and in
// .vue markup also as a bound expression after another name's string or across lines. The load must be
// found on its line, in this file and in the same file with `null` in place of the JSX. Seeded, so a
// failure repeats.
test('a load after generated JSX, code that looks like JSX or a path that leaves the package is found', (t) => {
  const seed = 4646;
  let state = seed;
  const random = (n) => { // mulberry32
    state = (state + 0x6d2b79f5) | 0;
    let r = Math.imul(state ^ (state >>> 15), 1 | state);
    r = (r + Math.imul(r ^ (r >>> 7), 61 | r)) ^ r;
    return (((r ^ (r >>> 14)) >>> 0) % n);
  };
  const of = (list) => list[random(list.length)];
  const TEXT = ["'", '"', '`', '/*', '//', '*/', '\\', '&amp;', '&#39;', '&lt;', '\n', ' ', 'src/', '*.js', "{'{'}", '{"}"}', "{'<'}", '{`>`}', '{/* c */}', '{`${a}`}', 'word'];
  const VALUE = ["'", '"', '`', '/*', '//', '*/', '\\', '{', '}', '<', '>', '&quot;', '\n', ' ', 'img/*.png', '${x}'];
  const pick = (list, max) => Array.from({ length: random(max + 1) }, () => of(list)).join('');
  const space = () => of([' ', '', '\n\t', ' '.repeat(300), '\t'.repeat(260), '\n'.repeat(3)]);
  const element = () => {
    const quote = of(['"', "'"]);
    const value = pick(VALUE, 6).split(quote).join('');
    const name = of(['p', 'div', 'a', 'T', 'Chart.Item']);
    return of([
      () => `<${space()}${name} title=${quote}${value}${quote}>${pick(TEXT, 6)}<b>${pick(TEXT, 4)}</b></${name}>`,
      () => `<>${pick(TEXT, 6)}</>`,
      () => `<${name} data={[${'1,'.repeat(random(3) * 400)}]} />`,
      () => `<${name}>{ok ? <i>${pick(TEXT, 4)}</i> : <b>${pick(TEXT, 4)}</b>}</${name}>`,
    ])();
  };
  // Code that only looks like JSX: comparisons and TypeScript type parameters, closed later by a tail.
  const LOOKALIKE = ['i++ < a > b', 'i-- < a > b', 'r.c! < max > min', 'of < a > b', 'a < b && c > d', '(a + b) < n / 2', '<T,>(v: T) => v', '<T extends U>(v: T) => v', `<T extends${' '.repeat(260)}U>(v: T) => v`, '<T>(v: T) => v', 'new Map<string, number>()'];
  const PLACES = ['const v = X;', 'function f() { return X; }', 'const t = `${X}`;', 'const t = `a${b}${X}`;', 'const o = {...X};', 'const a = [...X];', 'f(X);', 'ok ? X : null;', 'x && X;', 'export default X;', 'if (x) X;', 'function* g() { yield X; }', 'async () => await X;', 'const f = () => X;', 'x ?? X;', 'tag`${X}`;', '({ a: X });', 'new Y(X);', 'type F = X;', 'for (let i = 0; X;) n++;'];
  const LOADS = [
    "import _ from 'vulnpkg';", "const v = require('vulnpkg');", "app.set('view engine', 'vulnpkg');", 'app.set("view engine", "vulnpkg");', "const L = () => import('vulnpkg');", "const r = createRequire(import.meta.url); r('vulnpkg');",
    "app.set('view engine', `vulnpkg`);", 'const v = require(`vulnpkg`);', "app.set('view engine', 'vuln\\x70kg');", 'app.set("view engine", "\\u0076ulnpkg");', "app.set('view engine', `vuln\\u{70}kg`);", "app.set('view engine', 'vuln\\\npkg');", "app.set('view engine', `vuln\\\npkg`);",
  ];
  const LEAVES = ["// see require('vulnpkg/../react')", "const R = require('vulnpkg/../react');", "import 'vulnpkg/../other/x.js';", "const p = require.resolve('vulnpkg/../react');", "require('vulnpkg/..' + sub);", 'const s = "import(\'vulnpkg/./lib\')";', "/* from 'vulnpkg/../react' */", "export * from 'vulnpkg/../react';", "const t = `${require('vulnpkg/../react')}`;"];
  // A character as itself or as a character reference; the ";" may go only in HTML markup (JSX needs it).
  const NAMED = { '.': ['&period;'], _: ['&lowbar;', '&UnderBar;'], '@': ['&commat;'], '/': ['&sol;'] };
  const reference = (c, markup) => {
    const code = c.codePointAt(0), end = markup && random(2) ? '' : ';';
    return of([c, `&#${code}${end}`, `&#00${code}${end}`, `&#x${code.toString(16)}${end}`, `&#X${code.toString(16).toUpperCase()}${end}`, ...(NAMED[c] ?? [])]);
  };
  const TAILS = ['/* end */', '/** helpers */', 'const t = `later`;', "const s = 'x';", 'const q = "x";', '// done', '// </a>', 'const r = a </T>/g;', "const s = '</b>';", ''];
  const files = 5000;
  const misses = [];
  let lookalikes = 0, leaving = 0, references = 0, multiName = 0, multiLine = 0, legacy = 0;
  for (let n = 0; n < files; n++) {
    const ext = of(['jsx', 'tsx', 'js', 'cjs', 'mjs', 'ts', 'vue']);
    const lookalike = random(3) === 0;
    if (lookalike) lookalikes++;
    const chunk = lookalike ? of(LOOKALIKE) : element();
    const place = of(PLACES), tail = of(TAILS);
    let load = of(LOADS), name = 'vulnpkg', markup = false;
    if (random(4) === 0) { // the name in an attribute string, with character references
      references++;
      name = of(['vulnpkg', 'vuln.pkg', '@v/vuln_pkg', 'vuln-pkg', 'fjvuln.pkg']);
      markup = ext === 'vue' && random(2) === 1;
      const quote = of(['"', "'"]), spell = (text) => [...text].map((c) => reference(c, markup)).join('');
      const value = markup && name.startsWith('fj') && random(2) ? `&fjlig;${spell(name.slice(2))}` : spell(name);
      // In .vue markup also a bound expression whose quotes are character references: the name after
      // another dependency's string, or in a value that spans lines.
      // The inner quotes as a pair; HTML's legacy "&quot" and "&QUOT" without ";" where no letter, digit
      // or "=" follows (the 2026-12-14 round-5 reviews).
      const legacyOpen = !/^[\dA-Za-z=]/.test(value);
      const [iq, iqEnd] = markup ? of([['&quot;', '&quot;'], ['&apos;', '&apos;'], ['&#34;', '&#34;'], ['&#x27;', '&#x27;'], ['&#34;', '&quot'], ['&quot;', '&QUOT'], legacyOpen ? ['&QUOT', '&quot'] : ['&quot;', '&quot']]) : [];
      const shape = markup ? random(3) : 0;
      const oq = iq?.endsWith(';') ? iq : '&quot;'; // the other name's quotes: a letter follows the opening one
      if (shape && !(iq + iqEnd).endsWith(';')) legacy++;
      if (shape === 1) multiName++;
      if (shape === 2) multiLine++;
      const attr = [`name=${quote}${value}${quote}`, `:name=${quote}ok ? ${oq}other${oq} : ${iq}${value}${iqEnd}${quote}`, `:engines=${quote}[\n  ${oq}other${oq},\n  ${iq}${value}${iqEnd}\n]${quote}`][shape];
      load = markup ? `<Engine ${attr} />` : `export const E = () => <Engine name=${quote}${value}${quote} />;`;
    }
    const where = random(3); // the leaving path: none, first or last
    const leave = where ? `${of(LEAVES)}\n` : '';
    if (where) leaving++;
    const file = (x) => {
      const code = `${where === 1 ? leave : ''}${place.replace('X', () => x)}\n${markup ? '' : `${load}\n`}${tail}\n${where === 2 ? leave : ''}`;
      return ext === 'vue' ? `<template><p>it's</p>${markup ? `\n${load}\n` : ''}</template>\n<script lang="jsx">\n${code}</script>\n` : code;
    };
    const loadLine = (text) => text.slice(0, text.indexOf(load)).split('\n').length;
    for (const text of [file(chunk), file('null')]) {
      if (!vulnpkgLines(text, `App.${ext}`, name).includes(loadLine(text))) misses.push(`App.${ext}:\n${text.slice(0, 600)}`);
    }
  }
  t.diagnostic(`seed ${seed}: ${files} files (${lookalikes} with code that looks like JSX, ${leaving} with a path that leaves the package, ${references} with a name spelled with character references in an attribute string, ${multiName} of them after another name and ${multiLine} across lines; ${legacy} in .vue markup closing a string with a legacy reference without ";"), ${misses.length} misses`);
  assert.deepEqual(misses.slice(0, 3), []);
});

// The rule, on shapes built to break it: whether or not the tokenizer reads the "<" as JSX, a load by
// name after it is found. The 2026-12-10 reviews of round 1: JSX in a template substitution, after a
// spread or in a Vue jsx script; long whitespace after "<" or after "extends"; and comparisons or
// TypeScript types read as JSX, which skipped the code after them as JSX text.
test('a load by name after JSX, or code that looks like JSX, is found whichever it is', (t) => {
  const load = "app.set('view engine', 'vulnpkg');";
  const shapes = {
    'JSX in a template substitution': ['App.jsx', `export const H = () => \`\${<p>Put files at src/*.js</p>}\`;\n${load}\n/** helpers */\n`],
    'JSX after a spread': ['App.jsx', `export const o = {...<a>src/*.js</a>};\n${load}\n/** helpers */\n`],
    'JSX in a Vue jsx script': ['App.vue', `<template><div/></template>\n<script lang="jsx">\nexport const P = () => <p>src/*.js</p>;\n${load}\n/** helpers */\n</script>\n`],
    'over 256 spaces after "<"': ['App.jsx', `export const H = () => <${' '.repeat(300)}p>Put files at src/*.js</p>;\n${load}\n/** helpers */\n`],
    '.tsx type parameters, over 249 spaces after extends': ['App.tsx', `const f = <T extends${' '.repeat(255)}U>(x: T) => x;\n${load}\nconst r = a </T>/g;\n`],
    'a comparison after i++': ['app.js', `let i = 0, a = 1, b = 0;\nconst ok = i++ < a > b;\n${load}\n// </a>\n`],
    'a comparison after i--, a closing tag in a string': ['App.jsx', `let i = 0, a = 1, b = 0;\nconst ok = i-- < a > b;\n${load}\nconst s = '</a>';\n`],
    '.tsx generic function type': ['App.tsx', `type Fmt = <T>(v: T) => string;\n${load}\n// </T>\n`],
    '.tsx comparison after a non-null "!"': ['App.tsx', `const ok = r.c! < max > min;\n${load}\n// </max>\n`],
    '.tsx generic constructor type': ['App.tsx', `type Make = new <T>(v: T) => T;\n${load}\n// </T>\n`],
    '.tsx generic method type': ['App.tsx', `interface Props { render: <T>(v: T) => string }\n${load}\n// </T>\n`],
    'a comparison after a variable named of': ['app.js', `let of = 1, a = 2, b = 0;\nconst ok = of < a > b;\n${load}\n// </a>\n`],
    'a comparison after a variable named await': ['app.cjs', `let await = 1, a = 2, b = 0;\nconst ok = await < a > b;\n${load}\n// </a>\n`],
    'nested JSX expressions': ['App.jsx', `const C = () => <p>it's {ok ? <b>Don't \`x</b> : <i>"q</i>}</p>;\n${load}\nconst t = \`y\`;\n`],
    fragments: ['App.jsx', `const C = () => <>it's <>\`tick</></>;\n${load}\n/* end */\n`],
    'JSX in a ternary in a template substitution': ['App.jsx', `const t = \`\${ok ? <i>it's /*</i> : null}\`;\n${load}\n/* end */\n`],
    'JSX after yield': ['App.jsx', `function* g() { yield <p>it's /*</p>; }\n${load}\n/* end */\n`],
    'JSX as the body of an if': ['App.jsx', `if (x) <p>Don't \`</p>;\n${load}\nconst t = \`y\`;\n`],
    'a comment inside a tag': ['App.jsx', `const C = () => <p /* c */ title="a'b">it's \`</p>;\n${load}\nconst t = \`y\`;\n`],
    'a Flow generic arrow in .js': ['app.js', `const f = <T>(x: T): T => x;\n${load}\nconst s = '</T>';\n`],
    'an element that never closes': ['App.jsx', `const C = () => <p>it's \`;\n${load}\nconst t = \`y\`;\n`],
    'a type assertion in .ts': ['app.ts', `const n = <any>x;\n${load}\nconst s = '</any>';\n`],
    'an escaped name': ['App.jsx', `const C = () => <p>it's /*</p>;\napp.set('view engine', 'vuln\\x70kg');\n/* end */\n`],
    'a name over a line continuation': ['App.jsx', `const C = () => <p>it's /*</p>;\napp.set('view engine', 'vuln\\\npkg');\n/* end */\n`],
    'a double-quoted name': ['App.jsx', `const C = () => <p>it's /*</p>;\napp.set("view engine", "vulnpkg");\n/* end */\n`],
    // The 2026-12-10 reviews of round 2: a path that leaves vulnpkg ('vulnpkg/../react' is react to
    // Node) stood in for vulnpkg, so the load by name the JSX hid was dropped; and a template literal.
    'a leaving path in a comment, case D': ['App.jsx', `// see require('vulnpkg/../react')\nexport const H = () => <p>Put files in <code>src/*.js</code></p>;\n${load}\n/** helpers */\n`, 3],
    'a leaving path in code, case D': ['App.jsx', `const R = require('vulnpkg/../react');\nexport const H = () => <p>Put files in <code>src/*.js</code></p>;\n${load}\n/** helpers */\n`, 3],
    'an import of a leaving path, case D': ['App.jsx', `import 'vulnpkg/../other/x.js';\nexport const H = () => <p>Put files in <code>src/*.js</code></p>;\n${load}\n/** helpers */\n`, 3],
    'a leaving path in code, then a require the JSX hides': ['App.jsx', `const R = require('vulnpkg/../react');\nexport const H = () => <p>Put files in <code>src/*.js</code></p>;\nconst v = require('vulnpkg');\n/** helpers */\n`, 3],
    'a leaving path, then case E': ['App.jsx', `// see require('vulnpkg/../react')\nexport const H = () => <p>Press the \` key</p>;\n${load}\nconst t = \`later\`;\n`, 3],
    'a leaving path, a regular expression with a quote in .js': ['app.js', `// see require('vulnpkg/../react')\nconst s = 'x', ok = true;\nif (ok) /'/.test(s) && app.set('view engine', 'vulnpkg');\n`, 3],
    'require.resolve of a leaving path': ['App.jsx', `const p = require.resolve('vulnpkg/../react');\nexport const H = () => <p>src/*.js</p>;\n${load}\n/** helpers */\n`, 3],
    'a leaving path built at run time': ['App.jsx', `require('vulnpkg/..' + sub);\nexport const H = () => <p>src/*.js</p>;\n${load}\n/** helpers */\n`, 3],
    'a name in a template literal': ['app.js', 'app.set(\'view engine\', `vulnpkg`);\n'],
    'a name in a template literal after JSX': ['App.jsx', `const C = () => <p>it's /*</p>;\napp.set('view engine', \`vulnpkg\`);\n/* end */\n`],
    // The 2026-12-10 reviews of round 3: JSX and HTML markup decode character references in an
    // attribute string, before a Vue expression there is read as JavaScript.
    'a JSX attribute with a decimal character reference': ['App.jsx', 'export const E = () => <Engine name="&#118;ulnpkg" />;\n', 1],
    'a JSX attribute with a hexadecimal character reference': ['App.jsx', "export const E = () => <Engine name='vulnp&#x6b;g' />;\n", 1],
    'a .tsx attribute with "&#X" and leading zeros': ['App.tsx', 'export const E = () => <Engine name="&#X76;uln&#0112;kg" />;\n', 1],
    'a character reference in a JSX attribute after JSX, case D': ['App.jsx', `export const H = () => <p>Put files in <code>src/*.js</code></p>;\nexport const E = () => <Engine name="&#118;ulnpkg" />;\n/** helpers */\n`, 2],
    'a .vue template attribute, no ";"': ['App.vue', '<template><Engine name="&#118ulnpkg" /></template>\n', 1],
    'a .vue expression with its quotes as character references': ['App.vue', '<template><Engine :name="&#39;vulnpkg&#39;" /></template>\n', 1],
    'a .vue expression with an escape spelled by a character reference': ['App.vue', '<template><Engine :name="\'vuln&#92;x70kg\'" /></template>\n', 1],
    'a .svelte attribute': ['App.svelte', '<Engine name="vuln&#112;kg" />\n', 1],
    'an .astro attribute': ['App.astro', '---\n---\n<Engine name="&#x76;ulnpkg" />\n', 3],
    // The 2026-12-14 reviews of round 4: every string in such a value counts, also in a value that spans lines.
    'a second string in a .vue expression with its quotes as character references': ['App.vue', '<template><Engine :name="ok ? &quot;other&quot; : &quot;vulnpkg&quot;" /></template>\n', 1],
    'a second string in a .vue array with "&apos;"': ['App.vue', '<template><Engine :engines="[&apos;other&apos;, &apos;vulnpkg&apos;]" /></template>\n', 1],
    'a second string in a .vue v-bind object': ['App.vue', '<template><Engine v-bind="{ a: &quot;other&quot;, name: &quot;vulnpkg&quot; }" /></template>\n', 1],
    'a .vue expression with character references across lines': ['App.vue', '<template>\n  <Engine\n    :name="\n      &quot;vulnpkg&quot;\n    "\n  />\n</template>\n', 3],
    'a .vue expression across lines with two strings': ['App.vue', '<template><Engine\n  :engines="[\n    &quot;other&quot;,\n    &quot;vulnpkg&quot;\n  ]"\n/></template>\n', 2],
    'a .svelte attribute across lines, spaces around "="': ['App.svelte', "<Engine name =\n  '\n  &#34;vulnpkg&#34;\n  '\n/>\n", 2],
    // The 2026-12-14 reviews of round 5: HTML's legacy references, decoded without ";" in an attribute
    // value unless "=" or a letter or digit follows.
    'a .vue expression closing its string with "&quot" without ";"': ['App.vue', '<template><Engine :name="&#34;vulnpkg&quot" /></template>\n', 1],
    'a .vue array with "&quot" without ";"': ['App.vue', '<template><Engine :engines="[&quot;other&quot;, &quot;vulnpkg&quot]" /></template>\n', 1],
    'a .vue ternary with "&quot" without ";"': ['App.vue', '<template><Engine :name="ok ? &quot;other&quot : &quot;vulnpkg&quot " /></template>\n', 1],
    'a .vue expression with "&QUOT" without ";"': ['App.vue', '<template><Engine :name="&QUOT;vulnpkg&QUOT" /></template>\n', 1],
    'a .vue expression across lines with "&quot" without ";"': ['App.vue', '<template><Engine\n  :engines="[\n    &quot;other&quot,\n    &quot;vulnpkg&quot\n  ]"\n/></template>\n', 2],
    'a .svelte attribute with "&quot" without ";"': ['App.svelte', "<Engine name='&quot;vulnpkg&quot' />\n", 1],
    'an .astro attribute with "&QUOT" without ";"': ['App.astro', '---\n---\n<Engine name=\'&QUOT;vulnpkg&QUOT\' />\n', 3],
  };
  const misses = [];
  for (const [label, [file, text, at]] of Object.entries(shapes)) {
    const line = at ?? lineOf(text, 'vuln');
    let got;
    try { got = vulnpkgLines(text, file); } catch (error) { got = [String(error)]; }
    t.diagnostic(`${label}: ${got.includes(line) ? `found on line ${line}` : `MISSED ${got}`}`);
    if (!got.includes(line)) misses.push(`${label} (${file})`);
  }
  assert.deepEqual(misses, []);
});

// Large JSX is read without running out of stack: a long inline data array and many children.
test('a load by name after large JSX is found', () => {
  const load = "app.set('view engine', 'vulnpkg');";
  assert.deepEqual(vulnpkgLines(`export const C = () => <Chart data={[${'1,'.repeat(150_000)}]} />;\n${load}\n`, 'Chart.jsx'), [2]);
  assert.deepEqual(vulnpkgLines(`export const I = () => <svg>${'<path d="M"/>'.repeat(130_000)}</svg>;\n${load}\n`, 'Icon.jsx'), [2]);
});

// The price of reading the raw text for names: a name in a comment, or inside another string, counts
// too. It only raises a ranking; quotes a backslash escapes start no string.
test('a name read from the raw text counts once, wherever it is, and an escaped quote starts no string', () => {
  const names = new Set(['vulnpkg', 'other']);
  const found = (text) => [...specifiers(text, 'app.js', names)].map((s) => `${s.name}:${s.line}${s.named ? ' named' : ''}`);
  assert.deepEqual(found("// uses 'vulnpkg'\nconst s = \"say 'other' twice: 'other'\";\n"), ['vulnpkg:1 named', 'other:2 named']);
  assert.deepEqual(found("const a = 'vulnpkg';\n// 'vulnpkg'\n"), ['vulnpkg:1 named']);
  assert.deepEqual(found("import x from 'vulnpkg';\n// 'vulnpkg'\n"), ['vulnpkg:1']);
  assert.deepEqual(found("const s = 'it\\'vulnpkg\\'';\nconst q = \"a\\\"vulnpkg\\\"\";\n"), []);
  assert.deepEqual(found("const s = '\\\\';\nconst t = 'vulnpkg';\n"), ['vulnpkg:2 named']);
  // A template literal is a string too; one with ${...} before its end has no single value.
  assert.deepEqual(found("// uses `vulnpkg`\nconst t = `vulnpkg`;\n"), ['vulnpkg:2 named']);
  assert.deepEqual(found('const t = `${a}vulnpkg`, u = `vulnpkg${b}`;\n'), []);
  // A load of a path that leaves the package is not a load of it: the name still counts.
  assert.deepEqual(found("require('vulnpkg/../other');\n// 'vulnpkg'\n"), ['vulnpkg:1', 'vulnpkg:2 named']);
  assert.deepEqual(found("require('vulnpkg/lib');\n// 'vulnpkg'\n"), ['vulnpkg:1']);
  // Character references are decoded once, as JSX and HTML do (in any string: a false hit only raises a
  // ranking); the named ones cover every printable ASCII character, so every character a name can hold.
  const scoped = (text) => [...specifiers(text, 'App.jsx', new Set(['@v/vuln_pkg.x!']))].map((s) => `${s.name}:${s.line}`);
  assert.deepEqual(scoped('const E = () => <E name="&commat;v&sol;vuln&lowbar;pkg&period;x&excl;" />;\n'), ['@v/vuln_pkg.x!:1']);
  assert.deepEqual(scoped('const E = () => <E name="&#64;v&#x2F;vuln&UnderBar;pkg&#46x&#33" />;\n'), ['@v/vuln_pkg.x!:1']);
  assert.deepEqual(found('const E = () => <E name="&amp;#118;ulnpkg" b="&vulnpkg;" c="vuln&#112kg" />;\n'), ['vulnpkg:1 named']);
  assert.deepEqual(found('const E = () => <E name="&amp;#118;ulnpkg" b="&vulnpkg;" />;\n'), []);
  // "fj" is the one named reference for more than one character (the 2026-12-14 round-4 review).
  for (const file of ['App.vue', 'App.svelte']) assert.deepEqual([...specifiers('<Engine name="&fjlig;ord.lib" />\n', file, new Set(['fjord.lib']))].map((s) => `${s.name}:${s.line}`), ['fjord.lib:1'], file);
  // A legacy reference without ";" is left as it is before "=" or a letter or digit, as in an HTML
  // attribute value; the scoped name of the 2026-12-14 round-5 review.
  assert.deepEqual(found('<E :a="&quotvulnpkg&quot" :b="&quot=vulnpkg&quot" :c="&quot;vulnpkg&quot1" />\n'), []);
  assert.deepEqual([...specifiers('<template><Engine :name="&quot@acme/vuln&quot" /></template>\n', 'App.vue', new Set(['@acme/vuln']))].map((s) => `${s.name}:${s.line}`), ['@acme/vuln:1']);
  // An attribute value ending in a backslash is not read across lines: the name counts on its own line
  // (the 2026-12-14 round-5 review).
  assert.deepEqual(found('export const A = () => <a title=\'\\\'>x</a>;\nexport const E = () => <Engine name="&#118;ulnpkg" />;\nconst s = \'y\';\n'), ['vulnpkg:2 named']);
  // An attribute value across lines is read to its closing quote only after "=" and only with "&".
  assert.deepEqual(found('<p>say "\n &quot;vulnpkg&quot; "</p>\n<p title="see\n vulnpkg">x</p>\n'), []);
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
  assert.deepEqual(imports.unread, [{ file: 'big.js', reason: 'not read (2 MB or larger)' }]);
});

// Reachability lowers priority only on what the scan read. Everything that is there and could not be
// read is listed in `unread`, and while anything is, every copy it did not show loaded ranks
// "incomplete", which counts as loaded. A folder it can't list, a package.json it can't parse and a file
// too large to read are unread; a dangling link and a path that leads nowhere are not (Node can't load
// them either): the second is a warning. A package folder package-lock.json does not list is never read.
test('what the scan could not read is listed, and ranks every copy not shown loaded as incomplete', (t) => {
  const dir = tempProject(t);
  for (const [name, text] of Object.entries({
    'index.js': "require('./lib');\nrequire('./locked/a.js');\nrequire('hidden');\nrequire('listed');\n",
    'lib/package.json': '{ not json',
    'locked/a.js': "require('read-by-path');\n",
    'node_modules/hidden/index.js': "require('from-unlisted');\n",
    'node_modules/listed/index.js': "require('from-listed');\n",
  })) {
    mkdirSync(join(dir, ...name.split('/').slice(0, -1)), { recursive: true });
    writeFileSync(join(dir, ...name.split('/')), text);
  }
  symlinkSync(join(dir, 'gone.js'), join(dir, 'dangling.js'));
  const listed = (path) => path === 'node_modules/listed';
  const unlistable = process.platform !== 'win32' && process.getuid?.() !== 0;
  if (unlistable) chmodSync(join(dir, 'locked'), 0o111); // files open by path, the folder can't be listed
  let imports;
  try {
    imports = findImports(dir, { listed });
  } finally {
    chmodSync(join(dir, 'locked'), 0o755);
  }
  assert.deepEqual(imports.unread, [
    ...(unlistable ? [{ file: 'locked', reason: 'folder not listed (EACCES)' }] : []),
    { file: 'lib/package.json', reason: 'not read (not valid JSON)' },
  ]);
  assert.deepEqual(imports.notFollowed, [
    { where: 'index.js', reason: 'loads ./lib, which resolves to no file' }, // no index file, and a main that can't be read
    { where: 'index.js:3', reason: 'loads hidden from node_modules/hidden, which package-lock.json does not list, so its loads are not followed' },
  ]);
  assert.deepEqual(imports.get('read-by-path')?.runtime, ['locked/a.js:1']);
  assert.equal(imports.has('from-unlisted'), false); // not in the lockfile: never read
  assert.equal(imports.has('from-listed'), false); // in the lockfile, which describes what it loads

  const reached = new Map([['node_modules/a', { level: 'imported', evidence: ['index.js:1'] }], ['node_modules/v', { level: 'via-imported', evidence: ['via a (index.js:1)'] }],
    ['node_modules/t', { level: 'test-only', evidence: ['test/a.js:1'] }], ['node_modules/c', { level: 'config-only', evidence: ['vite.config.js:1'] }]]);
  const level = (path) => classify({ path }, reached);
  reached.unread = [];
  assert.deepEqual(['a', 'v', 't', 'c', 'n'].map((p) => level(`node_modules/${p}`).level), ['imported', 'via-imported', 'test-only', 'config-only', 'not-imported']);
  reached.unread = imports.unread;
  assert.deepEqual(['a', 'v', 't', 'c', 'n'].map((p) => level(`node_modules/${p}`).level), ['imported', 'via-imported', 'incomplete', 'incomplete', 'incomplete']);
  assert.deepEqual(level('node_modules/n').evidence, imports.unread.map((u) => `${u.file} ${u.reason}`));
  // However much is unread, a finding lists three items and a count; the warnings list them all.
  reached.unread = Array.from({ length: 100_000 }, (_, i) => ({ file: `f${i}.js`, reason: 'not read (2 MB or larger)' }));
  assert.deepEqual(level('node_modules/n').evidence, ['f0.js not read (2 MB or larger)', 'f1.js not read (2 MB or larger)', 'f2.js not read (2 MB or larger)', '99997 more not read']);

  // A script the scan can't split, that isn't text, or with a word known only at run time where it could
  // name what runs, is unread; one it can follow is followed, quotes, folders and all.
  const scripted = tempProject(t);
  const scripts = {
    expand: 'node $ENTRY', backquote: 'node `cat entry`', quoted: 'node "$(cat entry)"', unclosed: "node 'a.js", heredoc: 'node <<EOF', notText: 7,
    afterValue: 'node -r ./a.js $SCRIPT', options: 'NODE_OPTIONS="$X" node a.js', mocha: 'mocha $FILES', cd: 'cd $DIR && node a.js',
    plain: "cross-env A=1 node --import=./a.js 'b c.js' # node ./never.txt", literal: "echo '$HOME' && node \\\n ./d.js",
    harmless: 'PORT=$PORT node --inspect a.js --port "$PORT" > $LOG 2>&1; echo $X; rm -rf $TMP',
    folder: 'cd sub && node e.js', inline: "node -e \"require('inline-dep')\"", envFile: 'node --env-file=.env.local a.js', prefix: 'npm --prefix pkg run go',
    big: 'cp assets/* out/',
  };
  writeFileSync(join(scripted, 'package.json'), JSON.stringify({ scripts }));
  for (const name of ['a.js', 'b c.js', 'd.js', 'never.txt', 'sub/e.js', 'pkg/f.js', 'npmrc.js']) {
    mkdirSync(join(scripted, dirname(name)), { recursive: true });
    writeFileSync(join(scripted, name), `require('${basename(name)}-dep');\n`);
  }
  writeFileSync(join(scripted, '.env.local'), 'NODE_OPTIONS="--require ./sub/e.js"\n');
  writeFileSync(join(scripted, 'pkg/package.json'), JSON.stringify({ scripts: { go: 'node f.js' } }));
  writeFileSync(join(scripted, '.npmrc'), 'node-options=--require ./npmrc.js\n');
  mkdirSync(join(scripted, 'assets'));
  writeFileSync(join(scripted, 'assets/logo.png'), Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47]), Buffer.alloc(MAX_FILE_BYTES)]));
  writeFileSync(join(scripted, 'assets/app.js'), `require('web-lib');\n${' '.repeat(MAX_FILE_BYTES)}`);
  const fromScripts = findImports(scripted);
  assert.deepEqual(fromScripts.unread.map((u) => `${u.file} ${u.reason.replace(/ \(.*/, '')}`), [
    'assets/app.js not read', // too large; logo.png, as large, starts with bytes JavaScript can't start with
    'package.json scripts.expand not followed', 'package.json scripts.backquote not followed', 'package.json scripts.quoted not followed',
    'package.json scripts.unclosed not followed', 'package.json scripts.heredoc not followed', 'package.json scripts.notText not read',
    'package.json scripts.afterValue not followed', 'package.json scripts.options not followed', 'package.json scripts.cd not followed',
  ]); // mocha $FILES: what mocha loads is not followed, so its words don't matter
  for (const name of ['a.js', 'b c.js', 'd.js', 'e.js', 'f.js', 'npmrc.js']) assert.ok(fromScripts.has(`${name}-dep`), name);
  assert.equal(fromScripts.has('never.txt-dep'), false); // named only in a comment
  assert.deepEqual(fromScripts.get('inline-dep')?.runtime, ['package.json:1']);
  writeFileSync(join(scripted, 'package.json'), JSON.stringify({ scripts: 'node a.js' }));
  rmSync(join(scripted, '.npmrc'));
  rmSync(join(scripted, 'assets'), { recursive: true });
  assert.deepEqual(findImports(scripted).unread, [{ file: 'package.json', reason: 'scripts not read (not an object)' }]);
  writeFileSync(join(scripted, '.npmrc'), 'script-shell=/bin/fish\n');
  assert.deepEqual(findImports(scripted).unread.map((u) => u.file), ['package.json', '.npmrc']);
});

// Generated input: package.json fields of every type and deep nesting, deep folders and many names
// that node_modules folders hold but the lockfile doesn't list (never read: each gets a warning). The
// scan finishes, without a crash.
test('generated package.json fields, folder trees and node_modules folders neither crash nor hang the scan', (t) => {
  const dir = tempProject(t);
  const deep = `${'{"c":'.repeat(100_000)}"web-lib"${'}'.repeat(100_000)}`; // too deep for JSON.stringify
  const odd = [null, 1, true, [], {}, [1, 'x'], { a: null }, '', '#', './', 'node:fs', '../../../../etc', '\\x'];
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ main: odd, bin: odd, imports: { '#deep': 0, ...Object.fromEntries(odd.map((v, i) => [`#o${i}`, v])) } }).replace('"#deep":0', `"#deep":${deep}`));
  const names = Array.from({ length: 2_000 }, (_, i) => `n${i}`);
  writeFileSync(join(dir, 'index.js'), ['#deep', ...odd.map((_, i) => `#o${i}`), '#none', ...names, '@s/..', '..', 'a/../../b']
    .map((s) => `require(${JSON.stringify(s)});`).join('\n'));
  for (const name of names.slice(0, 500)) {
    mkdirSync(join(dir, 'node_modules', name), { recursive: true });
    writeFileSync(join(dir, 'node_modules', name, 'index.js'), `require('from-${name}');\n`);
  }
  let folder = dir;
  for (let i = 0; i < 200; i++) folder = join(folder, 'd');
  mkdirSync(folder, { recursive: true });
  writeFileSync(join(folder, 'x.js'), "require('n1');\n");
  const started = Date.now();
  const imports = findImports(dir, { listed: () => false });
  assert.ok(Date.now() - started < 20_000);
  assert.deepEqual(imports.get('web-lib')?.runtime, ['index.js:1']); // #deep; #none matches no entry
  assert.equal(names.slice(0, 500).filter((n) => imports.has(`from-${n}`)).length, 0);
  assert.equal(imports.notFollowed.filter((w) => /^loads n\d+ from node_modules\/n\d+, which package-lock.json does not list/.test(w.reason)).length, 500);
  assert.deepEqual(imports.unread, []);
  assert.ok(imports.notFollowed.some((w) => w.where === 'index.js' && w.reason === 'loads .., which resolves to no file')); // the folder above, which has no index file

  // Generated scripts, patterns and globs: long, deeply quoted, many stars, globs over every folder.
  const quoted = (depth) => (depth ? `bash -c ${JSON.stringify(quoted(depth - 1))}` : 'node d/d/x.js');
  const pkg = {
    scripts: { long: 'node '.repeat(20_000), deep: quoted(12), nested: quoted(4), globs: "x '**/*' '**/**/**/*.js' */*/*/* '[' '[]' '[z-a]' '{a,b' '?' /*" },
    exports: { './*': './*', './s/*': `./${'*/'.repeat(16)}*` },
    imports: { '#many': `./${'*'.repeat(40)}` },
    workspaces: ['**', 'n*', ...odd.filter((v) => typeof v === 'string')],
  };
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg));
  const again = Date.now();
  const generated = findImports(dir, { listed: () => false });
  assert.ok(Date.now() - again < 20_000);
  assert.ok(generated.get('n1')?.runtime.includes(`${'d/'.repeat(200)}x.js:1`)); // read by the exports pattern
  assert.deepEqual(generated.unread.map((u) => u.reason.replace(/ \(.*/, '')), [
    `target ./${'*/'.repeat(16)}* not expanded`, `target ./${'*'.repeat(40)} not expanded`, 'scripts.deep not followed',
  ]);
  for (const missing of ['scripts.long runs node, which resolves to no file', 'scripts.nested runs d/d/x.js, which resolves to no file', 'loads .., which resolves to no file']) {
    assert.ok(generated.notFollowed.some((w) => w.reason === missing), missing);
  }

  // A tiny crafted glob or pattern against a near-miss name finishes at once: a child process with a
  // short deadline scans it.
  const stall = tempProject(t);
  writeFileSync(join(stall, `${'a'.repeat(48)}.txt`), '');
  writeFileSync(join(stall, 'package.json'), JSON.stringify({
    scripts: { start: `node ${'a*'.repeat(12)}b`, braces: `node ${'{a,a*}'.repeat(12)}b` },
    exports: { './x/*': `./${'*a'.repeat(16)}b` }, workspaces: [`${'a*'.repeat(12)}b`],
  }));
  const module = pathToFileURL(fileURLToPath(new URL('../src/reachability.js', import.meta.url))).href;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', `import { findImports } from ${JSON.stringify(module)}; findImports(${JSON.stringify(stall)});`], { timeout: 5_000 });
  assert.deepEqual([child.status, child.signal], [0, null], String(child.stderr));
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

// node's options come from node's own help (Node 24.22.1, 22.23.5 and 20.20.2 list these): every option
// that names code to load or a script to start is in the reader's table with what it loads, and every
// option and environment variable the running node lists is in one of the table's three classes (A-541):
// (a) harmless, (b) names code the reader follows, (c) changes how or where node finds or loads code and
// cannot be proved. The test reads the classes from the table itself. An option no node version listed
// when the table was written (a newer node's) has no entry, and the reader treats it as (c).
test('every node option that loads code or starts a script is in the reader\'s option table', () => {
  const loads = {
    '-r': 'preload', '--require': 'preload', '--import': 'preload', '--loader': 'preload', '--experimental-loader': 'preload',
    '--test-global-setup': 'preload', '--test-reporter': 'preload', '--run': 'run', '-e': 'eval', '--eval': 'eval', '-p': 'eval', '--print': 'eval',
    '--env-file': 'env-file', '--env-file-if-exists': 'env-file', '--experimental-config-file': 'config', '--build-snapshot-config': 'config',
    '--experimental-default-config-file': 'default-config', '--snapshot-blob': 'blob', '--experimental-package-map': 'blob',
    '--experimental-policy': 'blob', '--test': 'test', '--entry-url': 'url',
  };
  for (const [option, kind] of Object.entries(loads)) assert.equal(NODE_OPTIONS.get(option)?.loads, kind, option);
  for (const spelling of ['--require=./a.js', '--run=x', '--experimental_loader=x', '--test-reporter=./r.js']) assert.ok(nodeOption(spelling).entry?.loads, spelling);
  const help = spawnSync(process.execPath, ['--help'], { encoding: 'utf8' }).stdout;
  const listed = [...help.matchAll(/^ {2}(-\S.*?)(?: {2,}|$)/gm)].flatMap(([, names]) => names.split(/,\s*/))
    .map((name) => name.replace(/[=[ ].*$/, '')).filter((name) => name.startsWith('-') && name !== '-' && name !== '--');
  assert.ok(listed.length > 100, `${listed.length} options read from node --help`);
  assert.deepEqual(listed.filter((option) => !nodeOption(option).entry), []);
  const CLASSES = ['a', 'b', 'c'];
  assert.deepEqual(listed.filter((option) => !CLASSES.includes(nodeOption(option).entry?.class)), [], 'every option node --help lists is in one class');
  for (const [option, entry] of NODE_OPTIONS) {
    assert.ok(CLASSES.includes(entry.class) && entry.reason, option);
    if (entry.class === 'b') assert.ok(entry.loads, `${option}: (b) names code the reader follows`);
  }
  const variables = [...help.slice(help.indexOf('\nEnvironment variables:')).matchAll(/^([A-Z][A-Z0-9_]*)(?=\s|$)/gm)].map(([, name]) => name);
  assert.ok(variables.length > 10, `${variables.length} environment variables read from node --help`);
  assert.deepEqual(variables.filter((name) => !CLASSES.includes(NODE_VARIABLES.get(name)?.class)), [], 'every environment variable node --help lists is in one class');
  // What must be (c): symbolic links, conditions, type switches, policy and permission, snapshots and
  // single executables, and NODE_PATH. NODE_OPTIONS is read (b). A custom loader is followed as a
  // preload (b), and --experimental-vm-modules is harmless (a) (A-543).
  for (const option of ['--preserve-symlinks', '--preserve-symlinks-main', '-C', '--conditions', '--experimental-default-type',
    '--experimental-specifier-resolution', '--experimental-detect-module', '--experimental-require-module', '--require-module', '--input-type', '--experimental-policy', '--policy-integrity',
    '--experimental-package-map', '--permission', '--experimental-permission', '--allow-fs-read', '--snapshot-blob', '--build-snapshot', '--experimental-sea-config']) {
    assert.equal(nodeOption(option).entry?.class, 'c', option);
  }
  assert.equal(nodeOption('--no-preserve-symlinks').entry?.class, 'c');
  for (const option of ['--loader', '--experimental-loader']) assert.deepEqual([nodeOption(option).entry?.class, nodeOption(option).entry?.loads], ['b', 'preload'], option);
  assert.equal(nodeOption('--experimental-vm-modules').entry?.class, 'a');
  assert.equal(NODE_VARIABLES.get('NODE_PATH')?.class, 'c');
  assert.equal(NODE_VARIABLES.get('NODE_PRESERVE_SYMLINKS')?.class, 'c');
  assert.equal(NODE_VARIABLES.get('NODE_OPTIONS')?.class, 'b');
  for (const option of ['--max-old-space-size', '--enable-source-maps', '--inspect', '--no-warnings']) assert.equal(nodeOption(option).entry?.class, 'a', option);
  // An invented option, as a newer node could add: in no class, so the reader treats it as (c).
  assert.equal(nodeOption('--zzz-invented-option').entry, undefined);
  assert.equal(nodeOption('--zzz-invented-option').class, 'c');
});
