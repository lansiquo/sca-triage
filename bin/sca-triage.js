#!/usr/bin/env node
// sca-triage: rank npm dependency vulnerabilities by whether your code loads them,
// then apply the smallest safe upgrades and prove them with your tests.

import { resolve, join, dirname, basename } from 'node:path';
import { writeFileSync, readFileSync, existsSync, lstatSync, mkdirSync, realpathSync, statSync, readlinkSync } from 'node:fs';
import { triage, gateFails } from '../src/triage.js';
import { planFixes, applyFixes, pinCommands, targetLabel } from '../src/fix.js';
import { toCycloneDx, toVex } from '../src/cyclonedx.js';
import { loadMaliciousAdvisories, matchMalicious } from '../src/malicious.js';
import { formatTable, formatMarkdown, formatTestsLine, displayName, plain, lineStart, formatBundled, formatManual, formatMajor, formatLocal } from '../src/report.js';

const HELP = `Usage:
  sca-triage scan [dir] [--json] [--markdown <file>] [--fail-on P1|P2|P3|none]
                  [--sbom <file>] [--vex <file>] [--malicious-advisories <dir>]
  sca-triage plan [dir] [--min-priority P1|P2|P3] [--allow-major]
  sca-triage fix  [dir] [--min-priority P1|P2|P3] [--allow-major] [--evidence <dir>] [--no-tests]
  sca-triage --version

scan   Find known vulnerabilities in the dependency tree locked in
       package-lock.json (v2/v3), ranked by severity and whether your code loads
       the package. Exit code 1 when a finding meets --fail-on (default P1), so
       it works as a CI gate. --json prints the full result; --markdown writes
       the findings table to a file; --sbom writes a CycloneDX 1.5 SBOM of
       every installed copy; --vex writes a CycloneDX 1.5 VEX file with one
       in_triage statement per finding and advisory, carrying its reachability
       level as evidence. --malicious-advisories lists installed copies that
       match OSV MAL- advisory files you supply in a local folder (no download;
       matches don't change the exit code).
plan   Dry run: show the smallest safe upgrade for each finding (all
       priorities unless --min-priority is set). Changes nothing. Major
       upgrades are listed, and planned only with --allow-major.
fix    Apply those upgrades, run "npm test", rescan, and write an evidence
       folder. Direct dependencies are upgraded first; overrides are written
       only for copies still vulnerable after that. Exit code 1 when the tests
       fail after the upgrade. If an install fails, the manifests and
       package-lock.json are restored (exit code 2).
       "fix --dry-run" is the same as "plan".

Priorities:
  P1  high/critical, and your code loads the package (directly or through a dependency),
      or the scan could not read everything it needed to rule that out
  P2  high/critical but not loaded at runtime, or moderate and loaded
  P3  everything else

Exit code 2 means a usage or input error (bad option, more than one directory, missing
lockfile, registry error).
Advisories come from registry.npmjs.org; set SCA_TRIAGE_REGISTRY to use an https:// mirror.
`;

function parseArgs(argv) {
  const opts = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json' || a === '--help' || a === '-h' || a === '--version') opts[a.replace(/^-+/, '')] = true;
    else if (a === '--apply') opts.apply = true; // accepted for compatibility: fix always applies
    else if (a === '--dry-run') opts.dryRun = true;
    else if (a === '--no-tests') opts.noTests = true;
    else if (a === '--allow-major') opts.allowMajor = true;
    else if (['--fail-on', '--min-priority', '--evidence', '--markdown', '--sbom', '--vex', '--malicious-advisories'].includes(a)) {
      const value = argv[++i];
      if (!value || value.startsWith('-')) throw new Error(`${a} requires a value`);
      opts[a.slice(2)] = value;
    }
    else if (a.startsWith('-')) throw new Error(`unknown option ${a}`);
    else opts._.push(a);
  }
  return opts;
}

const VALID = new Set(['P1', 'P2', 'P3', 'none']);
const packageVersion = () => JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

function outputIdentity(file) {
  const path = resolve(file);
  const stat = statSync(path, { bigint: true, throwIfNoEntry: false });
  if (stat) return { path: realpathSync(path), stat };
  // A new output still has a real parent; a dangling file link names its future target.
  const parent = realpathSync(dirname(path));
  const entry = join(parent, basename(path));
  if (lstatSync(entry, { throwIfNoEntry: false })?.isSymbolicLink()) {
    return outputIdentity(resolve(parent, readlinkSync(entry)));
  }
  return { path: entry };
}

async function scan(dir, opts) {
  const failOn = opts['fail-on'] || 'P1';
  if (!VALID.has(failOn)) throw new Error(`--fail-on must be one of ${[...VALID].join(', ')}`);
  // One file can't hold two outputs: the second write would silently replace the first.
  const outputs = ['vex', 'sbom', 'markdown'].filter((name) => opts[name]);
  const identities = outputs.length > 1 ? outputs.map((name) => outputIdentity(opts[name])) : [];
  for (let i = 0; i < identities.length; i++) {
    for (let j = i + 1; j < identities.length; j++) {
      const a = identities[i];
      const b = identities[j];
      if (a.path === b.path || (a.stat && b.stat && a.stat.dev === b.stat.dev && a.stat.ino === b.stat.ino)) {
        throw new Error(`--${outputs[i]} and --${outputs[j]} must name different files`);
      }
    }
  }
  // Read before the registry is asked anything: a bad advisory folder stops the scan first.
  const malicious = opts['malicious-advisories'] ? loadMaliciousAdvisories(resolve(opts['malicious-advisories'])) : null;
  const result = await triage(dir);
  if (malicious) {
    result.warnings.push(...malicious.warnings);
    result.malicious = matchMalicious(result.inventory, malicious, result.warnings);
  }
  if (opts.sbom) writeFileSync(opts.sbom, JSON.stringify(toCycloneDx(result, packageVersion()), null, 2) + '\n');
  if (opts.vex) writeFileSync(opts.vex, JSON.stringify(toVex(result, packageVersion()), null, 2) + '\n');
  if (opts.markdown) writeFileSync(opts.markdown, formatMarkdown(result, null));
  process.stdout.write((opts.json ? JSON.stringify(result, null, 2) : formatTable(result)) + '\n');
  const fails = gateFails(result, failOn);
  if (!opts.json) process.stdout.write(`\nGate (--fail-on ${failOn}): ${fails ? 'FAIL' : 'pass'}\n`);
  return fails ? 1 : 0;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const [command, dirArg] = opts._;
  if (opts.version) {
    process.stdout.write(`${packageVersion()}\n`);
    return 0;
  }
  if (opts.help || opts.h || !command) {
    process.stdout.write(HELP);
    return opts.help || opts.h ? 0 : 2; // asking for help succeeds; a missing command is a usage error
  }
  if (opts._.length > 2) {
    throw new Error(`${command} takes one directory, got ${opts._.length - 1}: ${opts._.slice(1).join(' ')}`);
  }
  const dir = resolve(dirArg || '.');
  const allowed = {
    scan: new Set(['json', 'markdown', 'fail-on', 'sbom', 'vex', 'malicious-advisories']),
    plan: new Set(['min-priority', 'dryRun', 'allowMajor']),
    fix: new Set(['min-priority', 'dryRun', 'apply', 'evidence', 'noTests', 'allowMajor']),
  };
  if (!Object.hasOwn(allowed, command)) throw new Error(`unknown command "${command}" (try --help)`);
  for (const key of Object.keys(opts)) {
    if (key !== '_' && !allowed[command].has(key)) throw new Error(`${command} does not support option ${key}`);
  }
  if (opts['min-priority'] && !['P1', 'P2', 'P3'].includes(opts['min-priority'])) {
    throw new Error('--min-priority must be one of P1, P2, P3');
  }

  if (command === 'scan') return scan(dir, opts);

  if (command === 'plan' || command === 'fix') {
    const dryRun = command === 'plan' || opts.dryRun;
    if (command === 'plan' && (opts.apply || opts.evidence || opts.noTests)) {
      throw new Error('plan only shows upgrades; use "sca-triage fix" to apply them');
    }
    if (opts.dryRun && opts.apply) throw new Error('--dry-run and --apply cannot be combined');
    const minPriority = opts['min-priority'] || 'P3';
    const allowMajor = Boolean(opts.allowMajor);
    if (dryRun) {
      const result = await triage(dir);
      const plan = planFixes(result, { minPriority, allowMajor });
      if (!plan.actions.length) process.stdout.write('Nothing to upgrade.\n');
      for (const a of plan.actions) {
        const how = [
          ...pinCommands([a]).flatMap((c) => [
            ...c.edits.map((e) => `pin ${e.name} to ${e.spec} in ${e.kinds.join(', ')} declarations (${c.owner || 'root'})`),
            `npm ${c.args.join(' ')}`,
          ]),
          ...a.overrides.map((o) => (o.scope === null ? `overrides: "${o.name}": "${o.spec}"` : `overrides: "${o.scope}" > "${o.name}": "${o.spec}"`)),
        ];
        const label = displayName({ package: a.package, installedAs: a.name });
        process.stdout.write(
          `${lineStart(`${label}: ${[...new Set(a.from)].join(', ')} -> ${a.target}`)}${a.crossesMajor ? '  (major upgrade: review release notes)' : ''}\n${how.map((h) => `    ${plain(h)}\n`).join('')}`,
        );
      }
      for (const f of plan.unfixable) process.stdout.write(lineStart(`${displayName(f)}@${f.version}: ${f.fix.verified === false && f.fix.target ? 'candidate target is unverified; review manually' : 'no fixed version published yet'}`) + '\n');
      for (const line of [...formatManual(plan.manual), ...formatMajor(plan.major), ...formatBundled(plan.bundled), ...formatLocal(plan.local)]) process.stdout.write(line + '\n');
      if (plan.actions.some((a) => a.pins.length) && plan.actions.some((a) => a.overrides.length)) {
        process.stdout.write('Overrides are planned again after the direct upgrades: fix writes only those still needed.\n');
      }
      for (const w of result.warnings || []) process.stderr.write(`warning: ${plain(w)}\n`);
      process.stdout.write('\nDry run: nothing was changed. Run "sca-triage fix" to apply these upgrades.\n');
      return 0;
    }
    // The default evidence folder is inside the project, which may link it elsewhere.
    if (!opts.evidence && existsSync(join(dir, 'evidence')) && lstatSync(join(dir, 'evidence')).isSymbolicLink()) {
      throw new Error(`${join(dir, 'evidence')} is a symbolic link; pass --evidence <dir> to choose where the report goes`);
    }
    const evidenceDir = opts.evidence ? resolve(opts.evidence) : join(dir, 'evidence', new Date().toISOString().replace(/[:.]/g, '-'));
    if (!opts.evidence && !existsSync(join(dir, 'evidence', '.gitignore'))) {
      // The default folder is inside the project: keep reports and test logs out of its commits.
      mkdirSync(join(dir, 'evidence'), { recursive: true });
      writeFileSync(join(dir, 'evidence', '.gitignore'), '*\n');
    }
    const r = await applyFixes(dir, { minPriority, allowMajor, evidenceDir, runTests: !opts.noTests });
    // A pinned package can also get an override for a nested copy: one target, counted once.
    const targets = new Set(r.plan.actions.map(targetLabel));
    process.stdout.write(`Verified ${new Set(r.verification.confirmed).size} of ${targets.size} upgrade target(s):\n${r.changes.map((c) => `  ${plain(c)}`).join('\n')}\n`);
    if (r.plan.notNeeded.length) process.stdout.write(`Not needed after the direct upgrades, so no override was written: ${plain(r.plan.notNeeded.join(', '))}\n`);
    for (const line of [...formatManual(r.plan.manual), ...formatMajor(r.plan.major), ...formatBundled(r.plan.bundled), ...formatLocal(r.plan.local)]) process.stdout.write(line + '\n');
    for (const w of new Set([...(r.before.warnings || []), ...(r.after.warnings || [])])) process.stderr.write(`warning: ${plain(w)}\n`);
    process.stdout.write(`${formatTestsLine(r)}\n`);
    process.stdout.write(`After: ${r.after.findings.length} vulnerable packages (P1: ${r.after.summary.P1}, P2: ${r.after.summary.P2}, P3: ${r.after.summary.P3})\n`);
    process.stdout.write(`Evidence: ${evidenceDir}\n`);
    for (const warning of r.verificationWarnings) process.stderr.write(`warning: ${plain(warning)}\n`);
    if (r.verification.unresolved.length) return 2;
    return r.tests && !r.tests.passed ? 1 : 0;
  }

  throw new Error(`unknown command "${command}" (try --help)`);
}

main().then(
  (code) => { process.exitCode = code; },
  (err) => {
    // Continuation lines are indented, so text from the project can't start a line with
    // "::" (a GitHub Actions workflow command).
    process.stderr.write(`sca-triage: ${String(err.message).split('\n').map(plain).join('\n  ')}\n`);
    process.exitCode = 2;
  },
);
