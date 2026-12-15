# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.4.0] - 2026-12-21

### Security
- Lockfiles: an installed entry with no usable version was skipped, with a warning that called it
  a git, file or URL dependency, whenever its `resolved` value wasn't a registry tarball URL, even
  when npm installs it from the registry. Such an entry now stops the scan with exit code 2. Git,
  `file:` and URL dependencies with no version are still skipped with a warning
  (GHSA-3hpw-xmwr-v8qh)
- Lockfiles: in a project with an `npm-shrinkwrap.json`, which npm installs from instead of
  `package-lock.json`, `scan`, `plan` and `fix` still read only `package-lock.json`, so the gate
  could pass on a tree npm never installs. Such a project now stops with exit code 2
  (GHSA-3hpw-xmwr-v8qh)
- Workspaces: a crafted workspace pattern could make `scan`, `plan` and `fix` run for hours,
  because patterns were matched with a regular expression that backtracks. They are now matched
  without backtracking and match the same folders as before, except that `**` now also matches a
  folder name with a line break, as npm does. A workspace pattern, or a lockfile folder matched
  against one, longer than 8192 characters now stops with exit code 2 (GHSA-3hpw-xmwr-v8qh)
- Registry: errors no longer print credentials or tokens from `SCA_TRIAGE_REGISTRY`. They show
  only its scheme, host and port, with anything after the host as `***`, and an address that is
  not a valid URL is no longer echoed. Exit codes are unchanged (GHSA-3hpw-xmwr-v8qh)
- Reachability: a vulnerable package could rank below the default gate when its `require()` or
  `import()` followed code the scanner misread, such as a division after a word like `return` used
  as a property name. Every source file that is read is now also read as plain text, and a
  `require()`, `import()` or `import ... from` of a package name written as a string counts as
  loaded even when it sits in a comment or a string, so a reviewer may see a package marked loaded
  that is not. A file over 2 MB is not read (GHSA-3hpw-xmwr-v8qh)
- Reachability: an extensionless file without a Node shebang was never read, so a vulnerable
  package only such a file loads could rank below the default gate. It is now read when a scanned
  file requires it by a relative path, or when the project's `package.json` names it as `main` or
  `bin` (GHSA-3hpw-xmwr-v8qh)
- Reachability: a file the project's code loads by a relative path was not read when it sat in the
  root `dist/` or `build/` folder or had an extension the scan doesn't list, so with `main.cjs`
  running `require('./dist/entry.cjs')` or `require('./entry.txt')`, a vulnerable package only that
  file loads ranked `not-imported`. Such a file is now read wherever it is inside the project and
  whatever its extension; a load that leads outside the project or into `node_modules` is still
  not read (GHSA-3hpw-xmwr-v8qh)
- Reachability: one rule now decides each ranking from evidence. Only a load raises it: a literal
  `require` or `import`, a `package.json` entry field, a file or preload a `node` script runs, or a
  path into `node_modules/<package>`, which counts for that package without reading it. A file that
  runtime code or an entry field loads counts as runtime code whatever its name, and so does a file
  an npm script runs or preloads, except under the test scripts (`test`, `pretest`, `posttest`,
  `test:*`) when no other script starts them. A script start (`npm`, `pnpm`, `yarn`, `node --run`)
  the scan cannot prove, such as `npm run test:unit -w <name>` with a name it can't resolve, counts
  the script it may start as runtime, with a warning. A `node` option or environment variable that
  changes how node finds or loads code (`--preserve-symlinks`, `--preserve-symlinks-main`, `-C` or
  `--conditions`, a type switch, policy, permission and snapshot options,
  `NODE_PATH`, `NODE_PRESERVE_SYMLINKS` and `NODE_REPL_EXTERNAL_MODULE` set by a script or the env
  file it names), or an option
  the scan does not know, prints a warning and counts every script and test file as runtime code,
  and a package they load by name for every installed copy of it. Every option and variable
  `node --help` lists is in one of three classes (harmless, followed, cannot prove), and a test
  fails when node lists one in none. A custom loader (`--loader`) is followed as a preload. A `#!`
  line is read the way Linux runs it: on macOS, where the words after the interpreter are split
  without `-S`, `#!/usr/bin/env node -r <package>` or a direct `node` path followed by spaced words
  preloads that package, and the scan does not count it (a stated limit).
  A `require`, `import` or recognised package name in a test file counts as loaded unless the
  package is development-only for the project: the nearest `package.json` lists it only under
  `devDependencies` and no production declaration reaches it. Any other command or `#!`
  line the scan follows and cannot prove prints a warning and counts every script and test file in
  the project as runtime code.
  Nothing inside
  `node_modules` or `.git` is read, so installing dependencies no longer changes a ranking. A path
  named but not in the tree is a warning; something there that can't be read ranks findings not
  shown loaded as `incomplete` (loaded), with the reason. A lockfile flag that isn't `true` or
  `false` stops the scan with exit code 2 (GHSA-3hpw-xmwr-v8qh)
- SBOM, `plan` and `fix`: a `file:` or link dependency on a local folder, which the scan checks
  against advisories, was missing from the `--sbom` output, and `plan` and `fix` could propose
  replacing it with a registry version. The SBOM now lists it, and `plan` and `fix` list it as a
  local package they don't change (GHSA-3hpw-xmwr-v8qh)
- Lockfiles and registry responses: malformed lockfile flags and registry responses with duplicate
  keys now stop the scan with exit code 2. This covers a package `name` or `version` that is empty or
  has characters outside printable ASCII, a folder path with invisible characters, a `bin` that
  doesn't map command names to files, `workspaces` that aren't a list of patterns, and a key
  repeated at any depth of a registry response (GHSA-3hpw-xmwr-v8qh)
- Reachability: a package that code loads by name (a string that is exactly the package's name,
  as a view engine setting is) could rank below the default gate when the scan misread text earlier
  in the same file. Every string in a file's raw text, in quotes or a template literal without
  `${}`, is now also checked for package names (a quoted one also with HTML character references
  decoded, as JSX and markup attributes are, along with every string inside it, also in a markup
  attribute value that spans lines), so a misreading earlier in the file no longer hides
  such a load; a name in a comment now counts too, which can only raise a ranking
  (GHSA-vgjq-gfc7-fjvv)

Compatibility: the new opt-in outputs preserve exit-code definitions and the meaning of `--fail-on`. Security fixes can correctly change findings or turn invalid input into an error; scan outcomes are not guaranteed to match 1.3.0. Review gate expectations when updating.

### Added
- **CycloneDX SBOM from `scan` (`--sbom <file>`).** `sca-triage scan . --sbom sbom.json` writes
  a CycloneDX 1.5 JSON SBOM built from `package-lock.json`, without running npm: one component
  per installed copy, with `name`, `version`, a `purl` (`pkg:npm/%40scope/name@1.0.0`, under the
  real name for an aliased copy) and a `bom-ref` that is the copy's lockfile path, so two copies of
  one package and version stay apart. Successful output writes preserve the scan's exit code
  and other output. Input or analysis failures before output writing exit 2 without writing
  an SBOM. Later output-write failures can leave earlier files, as described below.
  `plan` and `fix` reject the option. [F-1.1]
- **Malicious-package flag from local OSV advisories (`--malicious-advisories <dir>`).** `scan`
  reads the OSV files in a folder you supply, with no download, and lists every installed copy
  that a `MAL-` record for npm names, by real package name and by `versions` or a `SEMVER` range,
  in a "Malicious packages" section of the console and Markdown output and a `malicious` list in
  `--json`. A range it can't read counts as a match, with a warning. Matches don't change the exit
  code; the gate still follows `--fail-on`. A missing folder, a symbolic link in it, or a file over
  2 MB, not UTF-8 JSON, with a repeated key, nested over 64 levels or not an OSV record exits 2.
  [F-1.3]
- **CycloneDX VEX from `scan` (`--vex <file>`).** `sca-triage scan . --vex vex.json` writes a
  CycloneDX 1.5 JSON VEX file with one `vulnerabilities` entry per advisory of each finding (as
  many as `summary.advisories`), each with the advisory ID, its source URL and an `affects[].ref`
  to the copy's component, which has the `bom-ref` and `purl` the SBOM gives it. Every entry has
  `analysis.state` `in_triage` and no justification, at every reachability level, and
  `analysis.detail` names the level and says the analysis is import-level, not a call graph: the
  `analysis.state` is never `not_affected`. Advisory IDs and URLs are copied as given and may
  contain that text. Successful output writes preserve the scan's exit code and other output.
  `--vex`, `--sbom` and `--markdown` must name different files: equal destinations, including
  symbolic or hard links identifying the same file, exit 2 before any output is written.
  Linked directories with distinct destinations are allowed. Input or analysis failures before
  output writing exit 2 without writing SBOM or VEX files. Outputs are written sequentially:
  SBOM, then VEX, then Markdown. A later output-write failure exits 2 but can leave earlier files;
  output writing is not atomic.
  `plan` and `fix` reject the option. [F-1.2]

### Changed
- **README: shorter and easier to follow.** It is now about half as long, at under 900 words. It
  opens with what the tool does, its status, the npm and GitHub Action quick start, the common
  commands, ranking, a short `fix` walkthrough, exit codes and the main limits. The detail moved,
  unchanged in meaning, to two new pages: `docs/usage.md` has every option, the reachability
  levels, `fix` step by step with its failure handling, the full exit-code list and the full
  limits, including registry retries and `SCA_TRIAGE_REGISTRY`; `docs/example-nodegoat.md` has the
  OWASP NodeGoat run with its commands and output. No behavior changed. [W-sca-triage-22]
- Releases: a GitHub workflow now publishes each stable release to npm when its GitHub release is
  published, with npm trusted publishing (no stored token) and provenance, so npm shows the commit
  a version was built from. Stable means a `vX.Y.Z` tag (SemVer, no leading zeros) that is not a
  draft or prerelease. A version is published only if it is higher than npm's `latest`, and it is
  refused when `latest` cannot be read. The workflow then moves the `v1` tag to the release, only
  forwards and only for 1.x versions; if GitHub refuses that push, the job fails and prints the
  command that moves `v1` by hand. [W-sca-triage-11]

### Fixed
- `scan` now rejects output options that name the same file through a symbolic or hard link,
  before writing any output. For example, `--sbom real/out.json --vex link/out.json` exits 2
  when `link` points to `real`, preserving any existing file. [W-sca-triage-F-1.2]
- README: rewritten for new users. It opens with the problem and a quick start, says each thing
  once instead of repeating this changelog, and corrects statements that were wrong: registry
  responses are retried for 429, 500, 502, 503 and 504, for example, not for every 5xx. The
  release checks and how to run from a clone moved to a new CONTRIBUTING.md, which also covers the
  tests; internal detail moved to ARCHITECTURE.md. [W-sca-triage-13]
- Tests: the hostile-input (no ReDoS) test no longer fails because a CI runner is slow. It required
  the scan to finish in under 1000 ms, and took 1150 ms on one Windows runner for a commit that
  changed only documentation. It now checks growth instead: 16 times the input must take less than
  64 times as long, a growth exponent below 1.5 (linear is 1, quadratic 2). It times only the
  import finder on strings in memory, so file reads and their delays are not timed. It repeats the
  scan, the same number of times for both sizes, until the fastest run of each size lasts at least
  250 ms, so a clock that ticks only every 16 or 32 ms cannot give a zero, and one 32 ms tick is
  at most 13% of a counted run. It takes the fastest of up to 7 runs per size, taking turns, so a busy CPU or a pause that lengthens
  some runs does not fail it, as long as at least one run per size is not slowed. A planted
  quadratic rescan of the text fails it; a slowdown that adds only a little super-linear work can
  stay below 1.5 and pass. [W-sca-triage-16]
- Tests: the hostile-input (no ReDoS) test passed a large slowdown whose extra work is capped per
  position, because such work grows linearly with the input. Letting the comment gap of the
  scanner's fallback patterns run 40,000 characters instead of 400 made the old test take 3.6 s
  instead of under 0.3 s, which its 1000 ms limit caught, but the growth check passed it at an
  exponent of 1.26. Beside the growth check, each input now has an absolute time ceiling: the
  fastest run of each size must take under 4500 ms per MB per scan, about 10 times the old limit
  (1000 ms for 2.2 MB). Unchanged, the slowest input took about 150 ms per MB on Linux; with the
  40,000-character gap it took about 11,800 ms per MB, and the test now fails. A run over the
  ceiling is retried like one over the growth limit, up to 7 runs per size, so one slowed run does
  not fail the test. A slowdown below both the growth limit and the ceiling still passes.
  [W-sca-triage-20]

### Known issues
- Known issue: a workspace or local folder whose name ends in `node_modules` and that holds a
  package in a sub-folder (a lockfile path such as `x_node_modules/sub`) stops the scan with exit
  code 2.
- Known issue: a local folder package whose own `name` or `version` has characters outside
  printable ASCII (for example an accented name) stops the scan with exit code 2; the folder's path
  may use any visible characters.
- Known issue: a package name that code builds from pieces (`'web-' + 'lib'`, a template literal
  with `${}`, `.join()`), or writes only as text in JSX or in `.vue`, `.svelte` or `.astro` markup,
  as an unquoted attribute value in that markup, or with character references in a Vue `{{ }}`
  interpolation, does not count as `named`.

### Next
- The SBOM still lacks dependency relationships, hashes and licences. F-2.5 plans relationships,
  integrity hashes and stated omissions; licence inventory is planned in F-3.4.
- The malicious-package check does not skip withdrawn advisories yet (F-1.5).

## [1.3.0] - 2026-11-12

Compatibility: gate results and `fix` command behavior can change in 1.3.0. Major upgrades
are held unless `--allow-major` is passed; name-loaded production dependencies now count as
loaded, and config-only development tools no longer rank P1. Consumers of JSON findings
should accept the `named` and `config-only` reachability levels. Review gate expectations
and planned upgrades before updating.

### Changed
- `plan` and `fix` no longer apply major upgrades by default. They list them under "Major upgrades,
  not applied without --allow-major"; pass `--allow-major` to apply them. A project's tests were
  the only guard against a breaking major upgrade, and many projects test too little for that.
- `fix` installs the direct upgrades first, rescans, and writes npm overrides only for the copies
  that are still vulnerable. An upgraded dependency often brings safe copies itself, and an
  override stays in `package.json` for good, so `fix` no longer writes ones that aren't needed. It
  lists the planned overrides it skipped.

### Fixed
- Ranking: a production dependency loaded by name, like a view engine Express loads with
  `app.set('view engine', 'ejs')`, was "not imported", so a critical advisory in it ranked P2 and
  passed the default gate. A string in runtime code that is exactly the name of a direct
  production dependency now counts as loaded (level `named`).
- Ranking: a development-only package that only tool config files load, like `vite` in
  `vite.config.js`, was "imported" and ranked P1. It is now `config-only`, which doesn't count as
  loaded. A config file that loads a production package still counts as runtime code.

### Security
- Reachability: `/*` or `//` in JSX text, like `<code>src/*.js</code>`, was read as the start of a
  comment, so imports after it could be missed and a vulnerable package could rank below the
  default gate. An import after such text is now found whenever the same import is found without
  it: `import`, `require`, `import()`, template literals and `createRequire` aliases of any name.
  After a comment that might be JSX text, anything that looks like an import or require counts as
  loaded, even inside a comment or a string (GHSA-vgjq-gfc7-fjvv) [W-sca-triage-4]

## [1.2.4] - 2026-11-10

### Fixed
- README: the "Fix your own project" steps still ran the tool from a clone
  (`node sca-triage/bin/sca-triage.js`). They now use `npx sca-triage`, like the rest of the README.
- ARCHITECTURE.md: the diagram, component table and evidence list now include the install check,
  manual upgrades, the stricter lockfile checks and the snapshot and command files.
- CHANGELOG.md: the version links at the bottom include 1.2.3 and 1.2.4.

No code changes.

### Added
- The packed-package check in CI also checks the docs: README commands use `npx`, pinned versions
  match `package.json`, the usage block matches `--help`, and the changelog has this version.

## [1.2.3] - 2026-11-10

### Fixed
- **Advisory ranges with partial versions.** Real advisories use ranges like `>=13.0 <14.2.30`
  (`next`) and `>0 <=5.10.9` (`tinymce`). They couldn't be read, so every upgrade counted as
  vulnerable and those packages showed "no fixed version published". They are now read the way npm
  reads them, and so are hyphen ranges.
- **Imports in comments counted.** A commented-out `require` counted as an import. In OWASP
  NodeGoat, `helmet` is commented out, so `debug@2.2.0` "via helmet" was a false P1 (NodeGoat now
  has 12 P1, not 13).
- **Reachability.** Imports are tied to the installed copy they load and followed through its
  dependencies, including packages imported without being declared, hoisted copies and workspaces.
  A test folder that links to source code no longer makes that code test-only. Files over 2 MB,
  which aren't read, are named in a warning. Long import lists and files with many imports no
  longer slow the scan down quadratically. In `.vue`, `.svelte` and `.astro` files only the script
  blocks are read as code, and text the scanner can't read reliably is searched for imports
  anyway, so it leans toward "loaded".
- **Lockfile and advisory checks.** A malformed lockfile, one missing a declared dependency, an
  entry whose name or version doesn't match its registry tarball, or an advisory with a missing or
  unknown severity is now an error (exit 2) instead of a quieter scan. Lockfiles written with
  `--legacy-peer-deps` and `file:` folders outside the project still load. A git, file or URL
  dependency with no version in the lockfile is skipped with a warning, and imports through it
  still count for what it depends on.
- **Pre-release versions.** Advisory ranges are matched the way `npm audit` matches them, so a
  pre-release such as `1.0.0-alpha.4` is inside `>0 <=5.10.9`.
- **Option values.** `fix --min-priority --dry-run`, with the value missing, took `--dry-run` as the
  priority and applied the upgrades. A missing value or unknown priority is now a usage error
  before anything runs.
- **Dependency types.** Pins keep each dependency's type, including optional and peer dependencies
  and names listed in two fields. With `--save-prod`, npm moved an optional dependency to
  `dependencies` and kept the old version. Aliases (`"x": "npm:y@1"`) stay aliases.
- **Overrides that reached too far.** An override could also change copies outside the plan,
  including safe ones (one test project ended up with a dependency forced down a major version),
  and two versions of a parent that needed different targets let the last one win. `fix` now
  writes an override only when it reaches nothing else, lists the other upgrades as "needs a manual
  upgrade" with the reason, and applies the rest. Existing nested overrides are kept.
- **Local packages.** A dependency declared by a local `file:` package that isn't a workspace made
  `fix` run `npm install --workspace`, which failed and rolled back every upgrade. It is now
  listed as a manual upgrade and the others are applied.
- **Install check.** After installing, `fix` checks that every package that used a planned copy now
  gets the safe version, before the tests run. If npm installed anything else, everything is
  rolled back.
- **`.npmrc`.** A project's `.npmrc` could make npm run another program as `git`, even with
  `--no-tests`. `fix` now always uses the system `git`.
- **Evidence.** The baseline scan, snapshots and npm commands are written before anything changes
  and kept when the final rescan fails. A symlinked default `evidence/` folder is refused. Large test
  logs are captured in full, and the SBOM file contains only npm's JSON. A target not confirmed
  against the registry after 5 lookups is no longer applied automatically.
- **Output.** Output piped to another program was cut off at 64 KB. Error messages are cleaned of
  terminal control characters, and the Action stops workflow commands while the scan prints, so
  names from the scanned project can't add annotations to the log.

### Added
- Published to npm: run it with `npx sca-triage` or install it with `npm install -g sca-triage`.
  The README uses `npx` in its examples.
- `sca-triage --version`. The default `evidence/` folder gets a `.gitignore`.
- MIT license, and package metadata for the npm page: author, repository, homepage and issue
  tracker. ARCHITECTURE.md, CHANGELOG.md and SECURITY.md are in the package.
- Regression tests for each fix, tests that run `fix` with real npm against a local registry, a
  packed-package check, and CI on Node 20, 22 and 24 on Linux, macOS and Windows. CI also runs the
  GitHub Action itself on a clean project and on a vulnerable one.

## [1.2.2] - 2026-11-09

### Fixed
- **Bundled dependencies.** A vulnerable copy that ships inside another package's tarball can't be
  changed by npm overrides, but `plan` and `fix` used to propose overrides for it anyway. Those
  copies now get no pin or override: `scan` shows `bundled in <package>: upgrade <package>`, and
  `plan` and `fix` list them grouped by the package to upgrade. A copy bundled by the project
  itself is still fixed normally.

### Added
- This changelog.
- README: a step-by-step guide to running `fix` on your own project.

## [1.2.1] - 2026-11-09

### Fixed
- **`fix` replaces old copies that npm left behind.** npm keeps a locked nested copy that an
  override rejects and lists it as invalid. `fix` now removes those lockfile entries before
  installing, so npm resolves them again.
- **Pinned direct dependencies reach every parent.** When a package requires an exact older
  version of a dependency that `fix` pins (for example `express` requiring `body-parser` 1.18.3),
  `fix` adds a scoped override so that copy is upgraded too.

On OWASP NodeGoat, one `fix --min-priority P1` run now leaves 1 P1 finding (swig, which has no
fixed release) instead of 3.

### Added
- `ARCHITECTURE.md`: components, ranking, upgrade planning, trust boundaries and failure handling.
- README: OWASP NodeGoat as the worked example (scan, plan, fix and rescan).

### Removed
- The intentionally vulnerable lab app, `npm run lab` and the CI job that scanned the lab on every
  push. CI runs the unit tests on Node 20 and 22.

## [1.2.0] - 2026-11-09

### Changed
- Triage looks up published versions for vulnerable packages 8 at a time instead of one by one.
- `fix` runs one `npm install` per manifest and dependency type instead of one per package.
  `REPORT.md` lists each install command as it ran, and the CLI says how many packages were
  upgraded.

### Fixed
- Registry requests retry network errors, timeouts, 429 and 5xx responses (3 attempts, honouring
  `Retry-After`) before failing.
- If an install fails before the post-upgrade tests, `package.json`, any workspace manifests it
  pinned and `package-lock.json` are restored, `REPORT.md` records the failed command, and the CLI
  exits 2. Run `npm ci` afterwards, since `node_modules` is not restored. Failing tests after a
  clean upgrade still keep the changes.

## [1.1.0] - 2026-11-09

### Added
- `plan`: a dry run that shows the upgrades and changes nothing. `fix --dry-run` is the same.
- `npm run lab`: the whole lab in one command (removed in 1.2.1).

### Changed
- **Breaking:** `fix` on its own now applies the upgrades; in 1.0.0 it was a dry run. Use `plan`
  to preview. `fix --apply` still works.

### Fixed
- Upgrade targets are checked against advisories that affect newer versions. A target could have
  its own advisory (for example `moment` 2.29.1 → 2.29.4); it now picks the smallest version
  outside every range (2.31.0).
- Reachability traces aliased packages, workspaces and peer dependencies, and detects more import
  forms (Vue, Svelte, Astro, extensionless scripts, template-literal `require`, `createRequire`).
- Fix planning gives each copy its own target on its release line, and nested vulnerable copies
  get scoped `overrides`.
- Hardening: bounded import patterns, the registry must be HTTPS (or localhost), malformed
  registry responses fail closed, report text is escaped, and a package named `constructor` no
  longer crashes the scan.
- CLI: a second directory is a usage error (exit 2) instead of being ignored, `--help` exits 0,
  and when tests already failed before the upgrade, `fix` says so.

## [1.0.0] - 2026-11-05

### Added
- `scan`: reads `package-lock.json` and checks every installed package against the GitHub
  Advisory Database, via the npm registry, then ranks each vulnerable package P1–P3 by severity
  and whether your code loads it. Fails CI on P1 by default (`--fail-on P1`).
- `fix`: shows the smallest safe upgrade for each finding; with `--apply` it applies them, runs
  your tests, rescans and saves the evidence (a report, before and after JSON, both lockfiles,
  both test logs and a CycloneDX SBOM).
- GitHub Action (`lansiquo/sca-triage@v1`).
- A lab app with known-vulnerable dependencies (`lab/`) to try it on (removed in 1.2.1).

[Unreleased]: https://github.com/lansiquo/sca-triage/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/lansiquo/sca-triage/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/lansiquo/sca-triage/compare/v1.2.4...v1.3.0
[1.2.4]: https://github.com/lansiquo/sca-triage/compare/v1.2.3...v1.2.4
[1.2.3]: https://github.com/lansiquo/sca-triage/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/lansiquo/sca-triage/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/lansiquo/sca-triage/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/lansiquo/sca-triage/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/lansiquo/sca-triage/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/lansiquo/sca-triage/releases/tag/v1.0.0
