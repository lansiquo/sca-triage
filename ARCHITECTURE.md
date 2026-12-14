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
| `src/reachability.js` | The reachability facade (`findImports`, `resolveImports`, `classify`): which packages the project's own code loads, through the three parts below (see [Ranking](#ranking)). |
| `src/discovery.js` | File discovery and path admission: walks the project, reads what `package.json`, its scripts, `.npmrc`, env files and each read file name as loading, and records it as typed evidence. It never decides a ranking. |
| `src/syntax.js` | Syntax reading without the file system: `require()`, `import`, `export … from`, dynamic `import()` and `createRequire()` in JavaScript, TypeScript, JSX/TSX, Vue, Svelte and Astro text; shell command lines, `NODE_OPTIONS`, `#!` lines and globs. |
| `src/evidence.js` | The one evidence reducer: carries runtime loads along file-to-file loads, ties each load to the installed copy in the lockfile and applies the ranking rule once. |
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

Each copy gets a reachability level: `imported` (runtime code requires the copy it resolves to), `named` (runtime code has a string that is exactly the name of a direct production dependency, as in `app.set('view engine', 'ejs')`, or a root or workspace `package.json` value names that dependency as a whole word outside its own `name` and the fields that declare dependencies), `via-imported` (an imported or named package leads to it), `incomplete` (see below), `config-only` (a development-only package that only `*.config.*` files load, such as `vite.config.js`), `test-only` or `not-imported`. Development-only means the lockfile marks it `dev` and no manifest's `dependencies`, `optionalDependencies` or `peerDependencies` lead to it; a config file that loads any other package counts as runtime code. Priority combines the level with the highest advisory severity:

| | Imported, named, via an imported dependency, or incomplete | Config-only, test-only or not imported |
|---|---|---|
| Critical or high | P1 | P2 |
| Moderate | P2 | P3 |
| Low | P3 | P3 |

Reachability only lowers priority; every vulnerable copy is still reported. Three parts decide it:

- **Discovery and admission** (`discovery.js`) find what to read and record what each thing loads. One admission rule applies before any folder is listed and before any file, `#!` line or `package.json` is read: a path is resolved link by link (a dangling link included), and once it reaches a folder named `node_modules` or `.git`, however it is spelled, nothing there is read. A path into `node_modules/<package>` is recorded as a load of that package, found later in the lockfile, so installing dependencies changes no ranking. The walk reads JavaScript-family files and extensionless files with a `node` `#!` line, everywhere except `node_modules`, `.git` and the build folders at the top of the project or a workspace. What is loaded by path is read whatever its extension: what each root and workspace `package.json` names in `main`, `bin`, `browser`, `module` and `exports` (the entry fields) and `imports` (`*` patterns matched against the files on disk), every path a read file loads (`specPaths` gives the files both `require()` and `import`, a URL with query and fragment dropped, can name), and what npm scripts start with `node`. One script reader, `scriptPaths`, splits each script as `sh` does: the file `node` runs (after its options, after `--`, with `--test`, through globs and nested `{a,b}` groups), its `--require`, `-r`, `--import` and `--loader` values (also in `NODE_OPTIONS` in the script, through `env` or `cross-env`, in `.npmrc` `node-options`, an env file, or a file's `#!` line), inline code, a shell file a script or `bin` entry runs, and `npm --prefix` folders. Each record a script makes carries the script's id. How one script starts another is read from a closed table (`scriptsStarted` in `syntax.js`): for `npm`, `pnpm` and `yarn`, every option with whether it takes a value and what it does (a folder, a workspace or filter selector, every workspace, `NODE_OPTIONS`), every command (npm's full list, since npm takes the unique start of a name), `--` and the script name; for `node`, every option and environment variable `node --help` lists (Node 20, 22 and 24), in one of three classes: harmless, names code the reader follows (with what it loads: a preload, `--run`, inline code, an env or config file), or changes how or where node finds or loads code (symbolic links, conditions, type switches, policy, permission, snapshots, `NODE_PATH`). A start is proven only when every word is in the table and the folder resolves to exactly one `package.json` in the project (the nearest one at or above the folder it runs in, or the workspace a selector names by folder or by name); then it is recorded as that script starting the other (with its `pre` and `post` scripts). Anything else is "cannot prove", never skipped: the record has no target, and the reducer counts every script of that name in every `package.json` read (every script, when no name is readable) as runtime, with a warning, when the starting script is runtime. A `node` option or variable of the third class, or an option not in the table, is one uncertainty record whose scope is the whole project, and a package loaded by name counts for every installed copy of it; the word an option not in the table may take counts as loaded. A `#!` line is read as Linux runs it: after a byte order mark there is none, a direct interpreter gets one word, and `env` splits only with `-S` (every spelling GNU `env --help` documents), after its own options and assignments; an `env` word it does not know is a warning, and `node`'s options after it count. A package name whose path leaves its folder (`x/../../lib/a.js`) is loaded as the files Node finds from each `node_modules` folder it searches. Another program's own loads are not followed: it gets a warning. A script word known only at run time (`$NAME`) where it could name what runs is unreadable. Globs and `*` patterns are matched without regular expressions built from project text, in time bounded by the lengths involved, and every phase has a work bound.
- **Syntax** (`syntax.js`) reads text only: the import finder (a linear tokenizer plus a second pass that reads each file as plain text, so a `require`, `import` or `from` followed by a string counts even inside a comment or string, and so does a string in quotes or a template literal without `${}` that is exactly a package's name (a quoted one also with its character references decoded, as JSX and HTML attributes are, along with every string in that decoded value, and an attribute value across lines too), whatever the tokenizer made of the text before it; a load stands in for that name only when discovery is sure to record it as that package, so a specifier with a `.` or `..` part, which can lead to another package, never does), the shell and `NODE_OPTIONS` splitters, `#!` lines, globs and the names in `package.json` values.
- **Evidence** (`evidence.js`). Discovery's records are typed: a file read (with the context its path gives it: runtime, test or config), a load of a file by path (from code, an entry field, a script, a preload or an `imports` target), a load of a package by name or by a path into `node_modules`, and three notes: a path named and not in the tree (`missing`), something there that could not be read (`unreadable`), a load seen and not followed. One reducer applies the rule once. Runtime context is carried along file-to-file loads: a file that runtime code, an entry field or a runtime script loads is runtime code whatever its name. The runtime scripts (`runtimeScripts`) are every script that is not a test script (`test`, `pretest`, `posttest`, `test:*`) and every script one of them starts, up to 8 deep; past 8 deep every script in that `package.json` is runtime, and a start the scan cannot prove makes every script it may start runtime, each with a warning. A loop is a warning and changes no context, so a loop reached only from test scripts stays test code. What a command or `#!` line the scan follows may start and cannot prove is one `uncertain` record (where, reason, the script it is in, and its scope: the scripts it may start, or the whole project), and one operation (`uncertainty`) derives both its warning and its ranking from it, so "cannot prove" is never printed without counting; from a test script it does neither. The production rule: a load or a `named` string in test code counts as a runtime load unless the package is development-only for the project (`developmentOnly`): the nearest `package.json` to that file lists it only under `devDependencies`, no `package.json` from there up to the project root lists it under `dependencies`, `optionalDependencies` or `peerDependencies`, every one of them was read and understood, and the lockfile copy it resolves to is development-only (`dev`, and not `prodReachable`). The project model's `declaration` answers for the root and lockfile-listed folders; discovery records any other (`declaring`), and one it cannot read or understand counts, with a warning. Each package load resolves against the lockfile from the loading file's folder (a path into `node_modules` by its lockfile path, `.bin/<command>` by the bin that installs it), and only positive evidence raises a ranking. A string or a `package.json` value that is only a package's name counts (`named`) for a direct production dependency only; a development-only package keeps its development ranking unless code or a `node` preload loads it, and a script that runs its own file with `node` gets a warning. A `missing` note is a warning and changes no ranking. While any `unreadable` note exists (a file or `package.json` of 2 MB or more, a folder it can't list, a file it can't open, a `package.json` that isn't JSON, a script it can't follow, a pattern with too many files, a file in `.git` or an unlisted `node_modules` folder loaded by path; not a file of 2 MB or more whose first character can't start JavaScript, which runs nothing), `classify` ranks every copy not shown loaded `incomplete`, which counts as loaded: an unread file can name any package, and which ones the scan can't tell without reading it. Each such finding names what was not read (three items and a count), and a warning names each item.

Lockfile values the decisions read (`dev`, `optional`, `peer`, `devOptional`, `inBundle`, `link` and `extraneous` as `true` or `false`; `name`, `version` and `resolved` as strings) are checked first: any other type exits 2.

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
- Source scanning: files under 2 MB (anything unread makes the analysis incomplete, see [Ranking](#ranking)), JavaScript-family files and extensionless files with a `node` `#!` line, everywhere except `node_modules` and `.git` folders and root build folders, symlinks followed only inside the project and outside those folders with each file read once and classified by its real path, and a linear tokenizer plus a second pass that reads each file as plain text, so a `require`, `import` or `from` followed by a string counts as loaded even inside a comment or a string. The scan also reads any admitted file that the project's code loads by path (relative, absolute or a `file:` URL), whatever its extension, trying the path as Node's `require()` does (as is, with each extension Node and TypeScript try, then a folder's `main` and `index`) and as `import` does (a URL); the files a `package.json` names as `main`, `bin`, `browser`, `module`, `exports` or `imports` and its scripts run with `node`; and what a `#name` import maps to in `package.json` `imports`. Nothing inside `node_modules` or `.git` is read (see [Ranking](#ranking)). A `file:` dependency's folder is checked against advisories by its name and version.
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
