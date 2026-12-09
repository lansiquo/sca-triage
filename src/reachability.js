// Import-level reachability: which packages does the project's own code actually load? It finds
// require(), import, export ... from, dynamic import() and createRequire() calls, what package.json
// names as running and what npm scripts start with node. It does not build a call graph, so "imported"
// means "the code loads it", not "the vulnerable function is proven to run".
//
// Three parts, behind this module's exports:
//   discovery.js  which files are read (one admission rule: never node_modules or .git, however the
//                 path is spelled) and what each one names as loading, as evidence records;
//   syntax.js     what JavaScript, package.json and shell text says, without the file system;
//   evidence.js   the one reducer: it resolves packages against the lockfile, carries runtime loads
//                 along file-to-file loads and applies the ranking rule once.

import { collect } from './discovery.js';
import { fileContexts, loadContext, notes, reduce } from './evidence.js';

export { packageNameFromSpecifier } from './syntax.js';
export { MAX_FILE_BYTES } from './discovery.js';
export { classify, REACHABILITY_RANK } from './evidence.js';

// Returns Map(packageName -> { runtime: [file:line], test: [file:line], config: [file:line] }): every
// load by name or by a path into node_modules/<package>, in the context it runs in. `workspaces` are
// workspace folders relative to projectDir ("packages/app"); `names` are the strings that count as
// named (see evidence.js); `listed(path)` says whether package-lock.json has an entry at a
// project-relative path ("node_modules/x"). The map also carries `evidence` (for resolveImports),
// `unread` ({ file, reason }: what was there and not read) and `notFollowed` ({ where, reason }).
export function findImports(projectDir, options = {}) {
  const evidence = collect(projectDir, options);
  const context = fileContexts(evidence);
  const found = new Map();
  const seen = new Set();
  for (const r of evidence) {
    if (r.named || (r.kind !== 'package' && r.kind !== 'package-path')) continue;
    const name = r.name ?? r.key.slice(r.key.lastIndexOf('node_modules/') + 'node_modules/'.length);
    const kind = loadContext(r, context);
    const loc = `${r.from}:${r.line}`;
    if (seen.has(`${name}\0${kind}\0${loc}`)) continue;
    seen.add(`${name}\0${kind}\0${loc}`);
    if (!found.has(name)) found.set(name, { runtime: [], test: [], config: [] });
    found.get(name)[kind].push(loc);
  }
  Object.assign(found, { evidence }, notes(evidence));
  return found;
}

// Bind the loads findImports found to installed copies and rank each one (see evidence.js). The result
// carries `unread` and `notFollowed` for classify and the warnings.
export function resolveImports(project, imports) {
  return reduce(project, imports.evidence);
}
