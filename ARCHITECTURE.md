# Architecture

sca-triage is a command-line tool and GitHub Action for npm projects. `scan` reads `package.json` and `package-lock.json` (v2 or v3), asks the npm registry which locked versions have known advisories (the GitHub Advisory Database, the same data `npm audit` uses), checks whether the project's own code loads each vulnerable package, and ranks the findings P1–P3. `plan` shows the smallest safe upgrade for each finding; `fix` applies them, runs the project's tests, rescans and writes an evidence folder. It has no dependencies of its own, only Node.js 20+ built-ins. Untrusted-input handling is summarized in [SECURITY.md](SECURITY.md).

```mermaid
flowchart TD
    CLI["sca-triage scan / plan / fix<br/>or the GitHub Action (scan)"] --> LOCK["Inventory from package.json + package-lock.json<br/>every installed copy, workspaces, aliases"]
    LOCK --> ADV["npm registry: bulk advisory lookup"]
    LOCK --> SRC["Import evidence from the project's source<br/>runtime or test code"]
    ADV --> VER["Published versions of each vulnerable package<br/>8 lookups at a time"]
    VER --> PICK["Smallest safe target per copy<br/>targets re-checked, up to 5 rounds"]
    SRC --> RANK["Rank P1–P3<br/>severity × imported / named / via-imported /<br/>config-only / test-only / not imported"]
    PICK --> RANK
    RANK --> GATE{"scan: a finding at or<br/>above --fail-on?"}
    GATE -- yes --> E1["exit 1"]
    GATE -- no --> E0["exit 0"]
    RANK --> PLAN["plan: pins for direct dependencies,<br/>npm overrides for the rest,<br/>a manual list for what neither can do safely"]
    PLAN --> FIX
    subgraph FIX["fix (src/fix.js)"]
        T0["npm test: baseline"] --> PIN["npm install name@target --save-exact<br/>one per manifest and dependency type"]
        PIN --> MID["Rescan: plan overrides only for<br/>copies still vulnerable"]
        MID --> OV["Write overrides, drop stale nested<br/>lock entries, npm install"]
        OV --> CHK["Check the new lockfile:<br/>every planned copy at its target"]
        CHK --> T1["npm test again"]
        T1 --> RE["Rescan"]
        RE --> EV["Evidence: REPORT.md, before/after JSON and snapshots,<br/>npm commands, test logs, CycloneDX SBOM"]
    end
    PIN -. "install fails" .-> RB["Restore manifests and lockfile<br/>record the failure, exit 2"]
    OV -. "install fails" .-> RB
    CHK -. "anything else installed" .-> RB
```

## Components

| File | Responsibility |
|---|---|
| `bin/sca-triage.js` | CLI: parses `scan`, `plan` and `fix` and their options, rejects an unknown option, an option missing its value or a second directory (exit 2) before anything is read, prints results and maps them to exit codes. |
| `src/lockfile.js` | Reads `package.json` and `package-lock.json`. Rejects v1, a malformed lockfile, one missing a required dependency, a registry entry whose name or version doesn't match its tarball, and a project with an `npm-shrinkwrap.json` (npm installs from it instead). Workspace patterns, and the folder keys matched against them, may be at most 8192 characters: matching takes up to pattern length × folder length steps. Missing optional and peer dependencies are allowed (npm skips peers with `legacy-peer-deps`), and so are `file:` folders outside the project. Lists every installed copy with its path, version, alias, owning workspace or local package, dev and optional flags and the package that bundles it, if any; which packages require it and with what spec; and which direct dependencies lead to it. |
| `src/advisories.js` | Registry client: the bulk advisory endpoint (`/-/npm/v1/security/advisories/bulk`) and abbreviated package metadata for published versions. Each request has a 30 s timeout; network errors, timeouts and 429, 500, 502, 503 and 504 responses get up to 3 attempts, honouring `Retry-After` (capped at 10 s). Validates `SCA_TRIAGE_REGISTRY` and rejects malformed responses. |
| `src/reachability.js` | Finds which packages the project's own code loads: `require()`, `import`, `export … from`, dynamic `import()` and `createRequire()` in JavaScript, TypeScript, JSX/TSX, Vue, Svelte and Astro files, extensionless Node scripts, and any other file in the project that this code loads by a relative path. Separates runtime from test code, and ties each import to the installed copy it loads. |
| `src/semver.js` | Version parsing and comparison, advisory ranges (`satisfies`) and npm dependency specs such as `^`, `~` and x-ranges (`acceptsVersion`). |
| `src/triage.js` | Turns the inventory, advisories and import evidence into findings: reachability level, P1–P3 and the smallest safe target for each copy. |
| `src/fix.js` | `plan` and `fix`: plans pins and overrides, lists the upgrades that need a manual change, runs npm, checks the installed versions, runs the tests, rescans, writes the evidence folder and rolls back a failed install. |
| `src/cyclonedx.js` | `scan --sbom`: the CycloneDX 1.5 SBOM, one component per installed copy, with the copy's lockfile path as its `bom-ref`. `scan --vex`: the CycloneDX 1.5 VEX file, one `in_triage` statement per finding and advisory, referring to those components. |
| `src/malicious.js` | `scan --malicious-advisories`: reads local OSV `MAL-` advisory files and lists the installed copies they match. |
| `src/report.js` | Console output, the Markdown findings table and `REPORT.md`; escapes untrusted names and paths. |
| `action.yml` | Composite GitHub Action: runs `scan` with `--fail-on` (default `P1`) and adds the Markdown table to the job summary. |

## Commands

| | `scan` | `plan` | `fix` |
|---|---|---|---|
| Reads | Manifests, lockfile, source, and the `--malicious-advisories` folder | Manifests, lockfile, source | Same |
| Network | npm registry | npm registry | npm registry and npm installs |
| Writes | Only `--markdown <file>`, `--sbom <file>` and `--vex <file>` | Nothing | `package.json` files, `package-lock.json`, `node_modules`, evidence folder |
| Runs project code | No | No | `npm test` before and after, unless `--no-tests` or there is no `test` script. npm reads the project's `.npmrc`; install scripts are off and `git` is always the system one |
| Exit codes | 0 below `--fail-on`, 1 at or above, 2 error | 0, or 2 on error | 0 tests pass or unverified, 1 tests fail after the upgrade, 2 error, failed install or install check (rolled back), or failed rescan |

The GitHub Action runs `scan` only.

## Ranking

Each copy gets a reachability level: `imported` (runtime code requires the copy it resolves to), `named` (runtime code has a string that is exactly the name of a direct production dependency, as in `app.set('view engine', 'ejs')`), `via-imported` (an imported or named package leads to it), `config-only` (a development-only package that only `*.config.*` files load, such as `vite.config.js`), `test-only` or `not-imported`. A config file that loads a production package counts as runtime code. Priority combines the level with the highest advisory severity:

| | Imported, named, or via an imported dependency | Config-only, test-only or not imported |
|---|---|---|
| Critical or high | P1 | P2 |
| Moderate | P2 | P3 |
| Low | P3 | P3 |

Reachability only lowers priority; every vulnerable copy is still reported.

Imports are resolved from each source directory to an installed path before traversal. Local
workspace links participate in that graph. A source import of a hoisted transitive package is
also a traversal root; another workspace's same-named copy cannot borrow that evidence.
The JSON inventory includes the installed nodes and dependency paths used to check override scope.

## Upgrade planning

- **Target.** The smallest published, non-prerelease version above the installed one that no known advisory covers, on the same release line when one exists. A release line is what npm's `^` range allows: the same major, the same `0.minor` below 1.0.0, and a single patch below 0.1.0, so every upgrade from a `0.0.x` version is on another line. A target on another line is a major upgrade: `plan` and `fix` list it, and apply it only with `--allow-major`.
- **Re-checks.** The registry only returns advisories for the versions it is asked about, so each new candidate target is looked up too: one batched request per round, up to 5 rounds, picking again until no target changes. That is how an advisory that only affects versions newer than the installed one is found. A target still unconfirmed after 5 rounds is displayed with a warning and excluded from automatic fixes.
- **Direct dependencies** are pinned with `npm install name@target --save-exact`, grouped into one install per manifest (root or workspace) and dependency type. Optional and peer declarations keep their kinds; multiple declarations are edited in place before install, retaining peer metadata and aliases.
- **Other copies** get npm `overrides`: one global entry when every installed copy is in the plan, wants the same target and none is a direct dependency; otherwise entries scoped to the packages that require each copy, by name. A package whose range excludes a pinned target (for example `express` requiring `body-parser` 1.18.3) gets a scoped override too. Keys are plain names because npm 10 does not reliably apply version-qualified keys (`"parent@1.0.0"`). Overrides pin exact versions, the ones the tool checked; a later scan flags any new advisory, and `fix` raises the override.
- **Manual upgrades.** An override applies to every version of its parent and to that parent's whole subtree. Before anything is installed, each override is checked against every installed copy it would reach: a copy outside the plan may only be moved up to the target on the same release line. An upgrade whose override would change anything else, or that needs two versions under one key, is not applied; `plan` and `fix` list it under "Needs a manual upgrade" with the reason, and the rest are applied. A dependency declared by a local `file:` package that is not a workspace is listed the same way, since `npm install --workspace` can't reach it: the version is changed there by hand.
- **Two stages.** `fix` installs the pins first, rescans, and plans the overrides again from the new tree, for the packages the first plan overrode, left for a manual upgrade or held as majors. Overrides are written only for copies that are still vulnerable, since an upgraded dependency often brings safe copies itself and an override stays in `package.json` for good. The install check then confirms the pins in their declaring manifests and the overrides in the packages that use those copies.
- **Stale copies.** npm keeps a locked nested copy that an override rejects and lists it as invalid. Before the overrides install, `fix` removes the lock entries of every nested copy an override covers that is not at the override's version, so npm resolves them again.
- **Bundled copies** ship inside the tarball of the package above them, which npm overrides cannot change. They get no pin or override; `scan` shows "bundled in <package>: upgrade <package>", and `plan` and `fix` list them grouped by that package. A copy bundled by the project itself is fixed normally.
- **Scope.** All priorities are planned unless `--min-priority` narrows it.

## Trust boundaries

- **The scanned project is untrusted input.** Manifests, lockfile and source are parsed as data. `scan` and `plan` never install or run anything from it.
- **`fix` runs the project's own tests.** `npm test` runs project and dependency code with the user's permissions, so use `fix` only on projects whose tests you trust. Installs use `--ignore-scripts`, so dependency lifecycle scripts do not run.
- **The registry is untrusted.** `https://` only (`http://` only for `localhost`, `127.0.0.1` or `[::1]`), no credentials in `SCA_TRIAGE_REGISTRY`, and every response is shape-checked.
- **npm** is the only program `fix` starts. Every argument must match a plain package name, version, path or flag pattern, so a crafted package name cannot add a flag or, with Windows' shell, a command.

## Failure handling

- **Fail closed.** A registry error after retries, or a response that is not the documented shape, stops the command with exit code 2; it never becomes "no advisories". An advisory range the tool cannot parse counts as vulnerable, with a warning. In a malicious-package advisory, a range it cannot read counts as a match, with a warning, and a folder or file it cannot read exactly as written stops the scan with exit code 2. A failed scan writes no SBOM or VEX, and every VEX statement is `in_triage`: import-level reachability is never written as `not_affected`. Import detection leans toward "loaded" when unsure, since a missed import would hide a reachable vulnerability below the gate.
- **Install check.** After the installs, every manifest and package that used a planned copy must resolve to the target, as the same registry package. If not (npm kept an old copy, or resolved an alias to another package), the install counts as failed and is rolled back before the tests.
- **Rollback.** If an install step, the install check, or anything else before the post-upgrade tests, fails, `fix` restores `package.json`, every workspace manifest a pin targeted and `package-lock.json`, records the failed command in `REPORT.md` and exits 2. `node_modules` is not restored; run `npm ci`.
- **Failing tests** after a clean upgrade keep the changes and exit 1, with both test logs in the evidence folder. If the tests also failed before the upgrade, the output says so, since the failure may not be caused by the upgrade.
- **Unverified upgrades.** With `--no-tests` or no `test` script, changes are applied and marked unverified in the output and `REPORT.md`.

## Security controls

- No third-party dependencies; Node.js built-ins only.
- npm calls go through an argument allowlist, installs use `--ignore-scripts`, and npm's fund, audit and update-notifier messages are turned off.
- Source scanning: files under 2 MB (larger ones are named in a warning), `node_modules` and `.git` skipped everywhere and build output folders at the project root, symlinks followed only inside the project with each file read once and classified by its real path, and a linear tokenizer plus a second pass that reads each file as plain text, so a `require`, `import` or `from` followed by a string counts as loaded even inside a comment or a string. The scan also reads any file inside the project, outside `node_modules` and `.git`, that the project's code loads by a relative path, whatever its extension and even in a skipped build output folder, trying the path as Node's `require()` does (as is, with `.js`, then a folder's `index.js`), and extensionless files its `package.json` names as `main` or `bin`.
- Lockfile: each registry entry's name and version must match its tarball URL, so an edited entry can't make the scan check a different package than npm installs. A git, file or URL dependency can't be checked that way; one with no version is skipped with a warning.
- Output: untrusted names and paths are escaped in Markdown, and terminal control characters are replaced in console output.
- Evidence: `REPORT.md`, `before.json` and `after.json` (after a successful rescan), `before/` and `after/` snapshots of the manifests and lockfile, both lockfiles, `commands.txt` (every npm command and its output), both test logs and a CycloneDX SBOM from `npm sbom` when npm can generate it. SBOM stderr is saved separately; malformed JSON is never saved as an SBOM. The baseline is written before anything changes.

## Out of scope

- Package managers other than npm, `package-lock.json` v1 and `npm-shrinkwrap.json`.
- Proving exploitability: reachability is import-level, with no call graph.
- Upgrading the packages that bundle vulnerable copies; `plan` names them, and the upgrade is manual.
- Vulnerabilities missing from the GitHub Advisory Database; results reflect the database at scan time, and zero findings is not a certification.
- Source-code flaws (see [sast-triage](https://github.com/lansiquo/sast-triage)), secrets and infrastructure code.

## Evidence and output handling

Baseline evidence is persisted before mutation. npm stdout and stderr are captured to separate
temporary files, avoiding pipe-buffer termination and keeping SBOM JSON valid. Installs are checked
against the resulting lockfile before the tests and rolled back if they don't match the plan. A
failure after the tests (the rescan) keeps the tested changes and writes an explicit
incomplete-verification report, logs and recovery snapshots. The CLI lets stdout/stderr drain
naturally and sanitizes errors as well as normal terminal output; continuation lines are indented,
so project text can't start a line with a GitHub Actions workflow command, and the Action stops
workflow commands while the scan prints.
