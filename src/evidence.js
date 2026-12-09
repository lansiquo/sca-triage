// Evidence reduction: the one place that decides how loaded each installed copy is, from the records
// discovery.js produces (see there for their shapes). The rule ("evidence only"):
//   1. Only positive evidence raises a ranking: a literal import or require, a package.json entry field,
//      a file a node script runs, a node preload or loader, a path into node_modules/<package> (that
//      package, found in the lockfile). A file loaded by runtime code, an entry field, or a script that
//      is not a test script (see runtimeScripts) is runtime code whatever its name; a file's own path
//      decides only for a file nothing runtime loads.
//   2. Something named that is not in the tree is a warning and changes no ranking. Something that is
//      there and could not be read ranks every copy not shown loaded as "incomplete" (loaded), with the
//      reason.
//   3. A string or a package.json value that is only a package's name counts ("named") for a direct
//      production dependency only. A development-only package keeps its development ranking unless a
//      node preload or code loads it; node running its own file from a script is a warning instead.
// The production rule: a load or a name in test code counts as a runtime load unless the package is
// development-only for the project (see developmentOnly). And what a command
// or #! line the scan follows may start and cannot prove is one uncertainty record, from which one
// operation derives both its warning and its ranking (see uncertainty).

import { posix } from 'node:path';

// "named" and "incomplete" rank with "via-imported": all count as loaded, on weaker evidence than an import.
export const REACHABILITY_RANK = { 'not-imported': 0, 'config-only': 1, 'test-only': 1, 'via-imported': 2, named: 2, incomplete: 2, imported: 3 };
// How many unreadable items a finding lists as its evidence; the scan's warnings list them all.
const UNREAD_EVIDENCE = 3;

// The test scripts: their files stay test code, unless a script that is not one starts them.
const TEST_SCRIPT = /^(?:(?:pre|post)?test$|test:)/;
// How many scripts deep one script starting another (npm run, npm test) is followed.
export const MAX_SCRIPT_CHAIN = 8;

// Which package.json scripts run in a runtime context: every script that is not a test script, and
// every script one of those starts (npm run x, npm test, yarn x, pnpm x, node --run x), up to
// MAX_SCRIPT_CHAIN deep. An uncertainty record of a runtime script (or of no script: a #! line, a bin's
// shell file) applies its scope (see uncertainty) and prints its warning; from a test script it changes
// nothing and prints nothing. Past the depth limit every script in that package.json is runtime. A loop
// of scripts starting each other is a warning; it changes no context, so a loop reached only from test
// scripts stays test code. Returns { runtime: Set(id), warnings, testFiles, copies }, where a script
// reference from no script counts as runtime too, testFiles says an uncertainty made every test file
// runtime, and copies that a package loaded by name counts for every installed copy of it.
export function runtimeScripts(evidence) {
  const scripts = new Map(), starts = new Map(), runtime = new Set(), warnings = new Map();
  let testFiles = false, copies = false;
  for (const r of evidence) {
    if (r.kind === 'script') scripts.set(r.id, r);
    else if (r.kind === 'script-run' || r.kind === 'uncertain') {
      if (!starts.has(r.script)) starts.set(r.script, []);
      starts.get(r.script).push(r);
    }
  }
  const warn = (w) => warnings.set(JSON.stringify(w), w);
  const name = (id) => scripts.get(id)?.name;
  const targets = (id) => (starts.get(id) ?? []).filter((r) => r.kind === 'script-run' && scripts.has(r.target)).map((r) => r.target);
  // Loops, by depth-first search without recursion: a warning for each.
  const state = new Map(); // 1 on the current path, 2 done
  for (const first of scripts.keys()) {
    if (state.has(first)) continue;
    const path = [[first, targets(first), 0]];
    state.set(first, 1);
    while (path.length) {
      const top = path.at(-1);
      if (top[2] === top[1].length) { state.set(top[0], 2); path.pop(); continue; }
      const next = top[1][top[2]++];
      if (state.get(next) === 1) {
        warn({ where: scripts.get(top[0]).from, reason: `scripts.${name(top[0])} starts scripts.${name(next)} again, a loop npm would not finish` });
      } else if (!state.has(next)) {
        state.set(next, 1);
        path.push([next, targets(next), 0]);
      }
    }
  }
  // Runtime context, carried from each runtime script (and from no script) along what it starts.
  const mark = (s, after) => { if (!runtime.has(s.id)) runtime.add(s.id), after.push(s.id); };
  let level = [undefined, ...[...scripts.values()].filter((s) => !TEST_SCRIPT.test(s.name)).map((s) => s.id)];
  level.forEach((id) => id && runtime.add(id));
  for (let depth = 0; level.length; depth++) {
    const after = [];
    for (const id of level) {
      for (const r of starts.get(id) ?? []) {
        if (r.kind === 'uncertain') {
          const { warning, names, files, copies: every } = uncertainty(r);
          warn(warning);
          testFiles ||= files;
          copies ||= every;
          for (const s of scripts.values()) if (!names || names.includes(s.name)) mark(s, after);
        } else if (!scripts.has(r.target) || runtime.has(r.target)) continue;
        else if (depth === MAX_SCRIPT_CHAIN) {
          for (const s of scripts.values()) if (s.from === scripts.get(r.target).from) mark(s, after);
          warn({ where: scripts.get(id).from, reason: `scripts.${name(id)} starts scripts more than ${MAX_SCRIPT_CHAIN} deep: every script in it counts as runtime code` });
        } else mark(scripts.get(r.target), after);
      }
    }
    level = after;
  }
  return { runtime, warnings: [...warnings.values()], testFiles, copies };
}

// The one operation that turns an uncertainty record (see uncertain in discovery.js) into both its
// warning and its ranking, so that "cannot prove" is never printed without counting: { warning, names,
// files, copies }. Its scope is the scripts `names` in every package.json, every script (names null),
// or, when the record has no `names`, the whole project: every script and every test file (files:
// true). A record of
// where node finds code (copies: a class (c) node option or variable, see cannotFind in discovery.js) also
// makes a package loaded by name count for every installed copy of it (copies: true).
export function uncertainty(r) {
  const scope = r.names === undefined ? 'every script and every test file in the project count'
    : r.names === null ? 'every script in the project counts' : 'the scripts it may start count';
  const copies = r.copies === true && r.names === undefined;
  return {
    warning: { where: r.where, reason: `${r.reason}: ${scope} as runtime code${r.names ? ' in every package.json' : ''}${copies ? ', and a package they load by name counts for every installed copy of it' : ''}`, ranks: true },
    names: r.names ?? null,
    files: r.names === undefined,
    copies,
  };
}

// The context each file runs in: its own ('runtime', 'test' or 'config', from its path), or 'runtime'
// when runtime code, an entry field, or a runtime script (see runtimeScripts) or what is not a script
// (.npmrc node-options) runs or preloads it, directly or through other files, or when an uncertainty
// counts every test file as runtime. Code from no read file (node -e in a script) is runtime. Returns
// context(file).
export function fileContexts(evidence) {
  const own = new Map(), next = new Map(), stack = [];
  const { runtime: scripts, testFiles, copies } = runtimeScripts(evidence);
  for (const r of evidence) if (r.kind === 'source') own.set(r.file, r.context);
  for (const r of evidence) {
    if (r.kind !== 'file') continue;
    if (r.via === 'entry' || ((r.via === 'script' || r.via === 'preload') && (r.script === undefined || scripts.has(r.script)))) stack.push(r.target);
    else if (r.via === 'code') {
      if (!next.has(r.from)) next.set(r.from, []);
      next.get(r.from).push(r.target);
      if (!own.has(r.from)) stack.push(r.from);
    }
  }
  for (const [file, context] of own) if (context === 'runtime' || (testFiles && context === 'test')) stack.push(file);
  const runtime = new Set();
  while (stack.length) {
    const file = stack.pop();
    if (runtime.has(file)) continue;
    runtime.add(file);
    for (const target of next.get(file) ?? []) stack.push(target);
  }
  return Object.assign((file) => (runtime.has(file) ? 'runtime' : own.get(file) ?? 'runtime'), { scripts, copies });
}

// The context a package load happens in: code loads in its file's context; an entry field, a script,
// a preload and a package.json value at run time. A guess (the value an unknown node option may take)
// from a script that does not run at run time is test code.
export function loadContext(record, context) {
  if (record.guess && record.script !== undefined && !context.scripts?.has(record.script)) return 'test';
  return record.via === 'code' ? context(record.from) : 'runtime';
}

// What the scan reports besides rankings: `unread` ({ file, reason }) is what was there and could not be
// read; `notFollowed` ({ where, reason, ranks }) the loads seen and not followed, what was named and is
// not in the tree, and (ranks: true) the warnings that change rankings: what the scan cannot prove (see
// uncertainty) and a package.json that could not be read for its declarations (see reduce).
export function notes(evidence) {
  const unread = [], notFollowed = [];
  const { runtime, warnings } = runtimeScripts(evidence);
  for (const r of evidence) {
    if (r.kind === 'unreadable') unread.push({ file: r.where, reason: r.reason });
    else if (r.kind === 'manifest' && r.reason) notFollowed.push({ where: r.where, reason: `${r.reason}: the test files below it count every package they load as runtime code`, ranks: true });
    else if (r.kind === 'not-followed' && (r.script === undefined || runtime.has(r.script))) notFollowed.push({ where: r.where, reason: r.reason });
    else if (r.kind === 'missing') notFollowed.push({ where: r.where, reason: `${r.what}, which resolves to no file` });
  }
  return { unread, notFollowed: [...notFollowed, ...warnings] };
}

// The installed copy a path into node_modules leads to: the lockfile entry at `key` (a link is followed
// to its target), or for node_modules/.bin/<command> the package in that folder whose bin it is.
function installedAt(project, key) {
  const bin = /^(.*node_modules)\/\.bin\/([^/]+)$/.exec(key);
  if (bin) {
    return project.installs.find((item) => item.path.startsWith(`${bin[1]}/`) && !item.path.slice(bin[1].length + 1).includes('/node_modules/') && item.bins?.includes(bin[2])) ?? null;
  }
  if (project.listed ? !project.listed(key) : !project.byPath.has(key)) return null;
  const at = key.lastIndexOf('node_modules/');
  return project.resolveDependency(at ? key.slice(0, at - 1) : '', key.slice(at + 'node_modules/'.length));
}

const devOnly = (copy) => copy.dev && !copy.prodReachable;

// Whether a load from test code (record `r`) of the installed copy `copy` is of a package that is
// development-only for the project (A-538), the only case it stays test-only: (a) the nearest
// package.json to the loading file lists it only under devDependencies; (b) no package.json from there up
// to the project root lists it under dependencies, optionalDependencies or peerDependencies; (c) the
// lockfile copy is development-only (devOnly: its `dev` flag, and no production declaration leads to it,
// `prodReachable`); (d) every one of those package.json files was read and understood. The folders come
// from discovery (see declaring); the project model (project.declaration) answers for the root and every
// lockfile-listed folder, a 'manifest' record for any other.
function developmentOnly(project, evidence) {
  const chains = new Map(), others = new Map();
  for (const r of evidence) {
    if (r.kind === 'source' && r.manifests) chains.set(r.file, r.manifests);
    else if (r.kind === 'manifest') others.set(r.dir, r);
  }
  const says = (dir, name) => {
    const model = project.declaration?.(dir, name);
    if (model !== undefined) return model;
    const m = others.get(dir);
    return !m || m.reason ? null : m.prod.includes(name) ? 'prod' : m.dev.includes(name) ? 'dev' : 'absent';
  };
  return (r, copy) => {
    const chain = r.manifests ?? chains.get(r.from);
    if (!chain?.length || !devOnly(copy)) return false;
    const said = chain.map((dir) => says(dir, copy.name));
    return said[0] === 'dev' && said.every((d) => d === 'dev' || d === 'absent');
  };
}

// Apply the rule to every record once. Returns Map(copy path -> { level, evidence }), with `unread` and
// `notFollowed` (see notes) for classify and the warnings. The same name in another workspace never
// borrows evidence: a name resolves from the folder of the file that loads it.
export function reduce(project, evidence) {
  const context = fileContexts(evidence);
  const developmentOnlyLoad = developmentOnly(project, evidence);
  const { unread, notFollowed } = notes(evidence);
  const reached = new Map();
  reached.unread = unread;
  reached.notFollowed = notFollowed;
  const roots = new Map();
  const add = (r, root, named) => {
    let kind = loadContext(r, context);
    // A config file (vite.config.js) loading a development-only package is build tooling.
    if (kind === 'config' && !devOnly(root)) kind = 'runtime';
    // The production rule: test code loading or naming a package counts as a runtime load unless the
    // package is development-only for the project (see developmentOnly). Not declared by the nearest
    // package.json counts too: a transitive or hoisted package, or one only the root or a sibling declares.
    if (kind === 'test' && !developmentOnlyLoad(r, root)) kind = 'runtime';
    const key = `${root.path}\0${kind}\0${named ? 'named' : ''}`;
    if (!roots.has(key)) roots.set(key, { root, kind, named, evidence: new Set() });
    roots.get(key).evidence.add(`${r.from}:${r.line}`);
  };
  for (const r of evidence) {
    if (r.kind === 'package') {
      const dir = posix.dirname(r.from);
      const named = Boolean(r.named);
      // Where node finds packages can't be proved (see uncertainty): every installed copy of the name.
      const found = [project.resolveDependency(dir === '.' ? '' : dir, r.name), ...(context.copies ? project.installs.filter((i) => i.name === r.name) : [])];
      for (const root of new Set(found)) if (root && !(named && !root.declaredBy?.some((d) => d.kind !== 'dev'))) add(r, root, named);
    } else if (r.kind === 'package-path') {
      const root = installedAt(project, r.key);
      if (root && r.via === 'script' && devOnly(root)) {
        notFollowed.push({ where: r.from, reason: `${r.what}, a file of the development tool ${root.name}, whose loads the scan does not follow` });
        continue;
      }
      if (root) add(r, root, false);
    }
  }
  for (const { root, kind, named, evidence: where } of roots.values()) {
    const rootEvidence = [...where];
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

// A copy's level. While anything is unreadable (reached.unread), it could load any installed copy, by
// name or by path, and which the scan can't tell without reading it: so a copy not shown loaded is
// "incomplete", which counts as loaded, with the unreadable items as its evidence.
export function classify(install, reached) {
  const found = reached.get(install.path);
  const unread = reached.unread ?? [];
  if (!unread.length || REACHABILITY_RANK[found?.level] >= REACHABILITY_RANK['via-imported']) {
    return found || { level: 'not-imported', evidence: [] };
  }
  const more = unread.length - UNREAD_EVIDENCE;
  return {
    level: 'incomplete',
    evidence: [...unread.slice(0, UNREAD_EVIDENCE).map((u) => `${u.file} ${u.reason}`), ...(more > 0 ? [`${more} more not read`] : [])],
  };
}
