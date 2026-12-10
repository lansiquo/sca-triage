# Using sca-triage

This guide has the detail behind the [README](../README.md): every option, how ranking works, what
`fix` changes, every exit code, and the limits. [ARCHITECTURE.md](../ARCHITECTURE.md) explains the
design, and [SECURITY.md](../SECURITY.md) explains how the tool treats untrusted input.

## Install and run

You need Node.js 20 or newer and access to `registry.npmjs.org`. Run the commands in the folder of
a project that has a `package-lock.json`.

`npx sca-triage` downloads sca-triage from [npm](https://www.npmjs.com/package/sca-triage) the
first time and asks before it does. To install it instead, run `npm install -g sca-triage` and drop
the `npx`.

`scan` and `plan` read `package.json`, `package-lock.json`, workspace manifests, `.npmrc`, source
files and the files its scripts run. They write only the report files you name (`--markdown`, `--sbom`, `--vex` and any other
output option `--help` lists), overwrite a file already at a path you name, and change nothing else.
They don't need `node_modules`. `fix` changes the project: read
[Fix your project](#fix-your-project) before you run it.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-node@v4
  with:
    node-version: 22
- uses: lansiquo/sca-triage@v1
  with:
    path: .        # directory with package.json and package-lock.json
    fail-on: P1    # P1, P2, P3 or none
```

The Action runs `scan`. Both inputs are optional (defaults shown). The step fails when the gate
fails and adds the findings table to the job summary. `@v1` is a tag that moves to each 1.x
release, so you get fixes without editing the workflow. For a fixed version, pin a release tag
such as `@v1.3.0`, or a full commit SHA for the strictest supply-chain safety.

## About

sca-triage finds known vulnerabilities in the tree locked in `package-lock.json`, using the advisory
data `npm audit` uses: the GitHub Advisory Database, via the npm registry. Its companion for source
code, [sast-triage](https://github.com/lansiquo/sast-triage), ranks Semgrep findings P1 to P3.

sca-triage is published on [npm](https://www.npmjs.com/package/sca-triage) and as a GitHub Action.
The [publish workflow](https://github.com/lansiquo/sca-triage/blob/main/.github/workflows/publish.yml)
publishes each version after 1.3.0 to npm with
[provenance](https://docs.npmjs.com/generating-provenance-statements): npm shows the commit and the
workflow run that built it. Version 1.3.0 has no provenance. [CONTRIBUTING.md](../CONTRIBUTING.md#releases)
covers the release checks and the `v1` tag.

## Commands and options

| Option | Commands | What it does |
|---|---|---|
| `[dir]` | all | The project folder. The default is the current folder. |
| `--fail-on P1\|P2\|P3\|none` | `scan` | The lowest priority that fails the scan. The default is `P1`. |
| `--json` | `scan` | Prints the full result as JSON. |
| `--markdown <file>` | `scan` | Also writes the findings table as Markdown. |
| `--sbom <file>` | `scan` | Also writes a CycloneDX 1.5 SBOM of every installed copy. See [SBOM](#sbom). |
| `--vex <file>` | `scan` | Also writes a CycloneDX 1.5 VEX file with the reachability of every finding. See [VEX](#vex). |
| `--malicious-advisories <dir>` | `scan` | Lists installed copies that match the malicious-package advisories in this folder. See [Malicious packages](#malicious-packages). |
| `--min-priority P1\|P2\|P3` | `plan`, `fix` | Covers only findings at this priority or higher. By default every priority is covered. |
| `--allow-major` | `plan`, `fix` | Also applies major upgrades. Without it, `plan` and `fix` list them for you to review first. |
| `--evidence <dir>` | `fix` | Saves the evidence folder here instead of the default. |
| `--no-tests` | `fix` | Skips the tests. The upgrades are then marked **unverified**. |
| `--dry-run` | `fix` | Does the same as `plan`. |
| `--version` | none | Prints the version. |

## How ranking works

| | Meaning | What to do |
|---|---|---|
| **P1** | High or critical, and loaded | Fix now |
| **P2** | High or critical but not loaded, or moderate and loaded | Schedule it |
| **P3** | Everything else | Batch with routine upgrades |

Each finding gets a reachability level. Four count as loaded, in every row of this table:

- `imported`: your runtime code requires or imports it. A `require(`, `import(` or
  `import ... from` of the package name, written as a string, counts even inside a comment or a
  string.
- `named`: a string in your runtime or test code is exactly the name of a direct production dependency, as
  Express needs to load a view engine (`app.set('view engine', 'ejs')`), or `package.json` names
  that dependency (see below).
- `via-imported`: an imported or named dependency pulls it in.
- `incomplete`: the scan found no load of it, but something it needed was not read or resolved
  (see below), so it can't rule a load out. The finding names what was not read. Ranking treats it
  as loaded in every row: a moderate package it covers is P2, not P3.

`config-only` (a development-only package loaded only by tool config files such as
`vite.config.js`), `test-only` and `not-imported` don't. For `config-only`, development-only means
that `package-lock.json` marks the package `dev` and that no `dependencies`, `optionalDependencies`
or `peerDependencies` lead to it. Imports and recognised package names in test files count as loaded
unless the package is development-only for the project: the nearest `package.json` lists it only
under `devDependencies` and no production declaration reaches it (no `package.json` from there up to
the project root lists it under `dependencies`, `optionalDependencies` or `peerDependencies`, and
`package-lock.json` marks the copy `dev`). Only then is the finding `test-only`. A package that
`package.json` does not declare (a transitive or hoisted package) counts, another folder's
`devDependencies` entry is never borrowed, and a `package.json` on the way up that cannot be read or
understood makes the load count, with a warning.

The check covers `require`, `import`, `export … from`, dynamic `import()` and `createRequire()`
across JS, TS, JSX/TSX, Vue, Svelte and Astro sources. It follows workspaces and aliased packages.

### How ranking decides a package is loaded

Source files are JavaScript-family files and extensionless files with a `node` `#!` line,
everywhere in the project except `node_modules` and `.git` folders and the build folders (`dist`,
`build`, `coverage`, `evidence`, `.next`) at the top of the project or a workspace, plus every file
the list below reaches. A file that runtime code, `main`, `bin`, `module`, `browser` or `exports`
loads is runtime code whatever its name, so a `main` of `app.test.js` is not test code. A file an npm
script runs or preloads is runtime code whatever its name, except under the test scripts (`test`,
`pretest`, `posttest` and names starting `test:`), where it stays test code unless a script that is
not a test script starts that test script. The scan reads how one script starts another from a closed
table of the forms it can prove: `npm`, `pnpm` and `yarn` with their options, the folder they run in
(`--prefix`, `-C`, `--cwd`, `--dir`, `cd <folder> &&`), a workspace or filter that names one
`package.json` by folder or name, `--` before the name, and `node --run`. A form it cannot prove (an
option it does not know, a selector it cannot resolve to one `package.json`, a run in every workspace,
a name known only at run time) makes the script it may start runtime code in every `package.json`,
with a warning naming the script and the word, unless only test scripts start it. Runtime entry,
import and preload evidence counts whatever the declaration; any other command or first line the
scan follows but cannot prove (a word before `node` it does not account for, a folder, selector or
option before a command that `npm exec`, `pnpm exec` or `yarn node` starts, an unquoted `eval`, an
`env -S` line with quotes or escapes) produces a warning and counts every script and test file in the
project as runtime code, unless only test scripts hold it.

**Followed (with Node's own rules):**

- `import`, `import()` and `require` with a literal name or path, including relative paths with a
  query or fragment, `file:` URLs, files of any extension reached by path, and files in build
  folders inside the project. A path into `node_modules/<package>` counts that package (below).
- `package.json`: `main`, `bin`, `exports`, `imports` (patterns included), `browser`, `module`,
  workspaces.
- npm scripts: every file a `node` command names, and every `--require`, `--import` and `--loader`
  value, on the command line or in `NODE_OPTIONS` (in the script, `.npmrc` or an env file the script
  names, or on a file's `#!` line, read as Linux runs it: after `env -S` in any spelling, and as one
  word after a direct `node` path). A value that is a package name counts that package as loaded.
  Node's own options come from `node --help`: one the scan does not know gets a warning, and the
  word it may take as its value counts as loaded. An option that changes how node finds or loads
  code (symlink handling, resolution conditions, a type switch, policy, permission or snapshot
  options), one the scan does not know, or `NODE_PATH`, `NODE_PRESERVE_SYMLINKS` or
  `NODE_REPL_EXTERNAL_MODULE` set by a script or an env file it names, cannot be proved: it gets a warning, every script and test file
  counts as runtime code, and a package they load by name counts for every installed copy of it.
  After a byte order mark, `#!` is no `#!` line and
  the file is read as JavaScript. A shell file that a script
  or a `bin` entry runs (after `sh` or `bash`, or directly with a shell's `#!` line or none) is
  followed the same way.
- A production dependency whose name appears in a `package.json` value, outside its own `name` and
  the fields that declare dependencies, counts as named and is never ranked "not loaded". A
  development-only package named there keeps its development ranking unless `node` preloads it.

A path into `node_modules/<package>` counts that package as loaded, found in `package-lock.json`,
without reading its files. Nothing inside `node_modules` or `.git` is read, however a path or a link
reaches it, so a ranking is the same with dependencies installed or not. A file inside `.git` that
the project loads by path is there and not read, so it counts as unreadable (below). A package name
whose path leaves its folder (`x/../../lib/a.js`) loads the project file Node finds there, whether or
not `x` exists. One limit: a project file that is a hard link to a file under `node_modules` or `.git`
is read as project code, because finding the other name of a hard link would mean listing those
folders. Another limit: a `#!` line is read the way Linux runs it. On macOS the words after the
interpreter are split without `-S`, so `#!/usr/bin/env node -r <package>` preloads that package there
and the scan does not count it (its warning changes no priority); the same holds for a direct `node`
path followed by spaced words (`#!/usr/local/bin/node -r <package>`).

**When it is unsure:** anything in the list above that cannot be read or resolved (too large,
unreadable, not understood) ranks affected findings as loaded, with the reason in the
console, JSON, Markdown and the Action summary. Examples: a file or `package.json` of 2 MB or more, a
folder it can't list, a `package.json` that isn't JSON, a folder under `node_modules` that
`package-lock.json` doesn't list, loaded by path, a script word known only at run time (`$NAME`)
where it could name what runs, command substitution, an unclosed quote. A path the project names
that is not in the tree (build output, a generated or untracked file, a stale reference) gets a
warning naming it and changes no ranking. Wrong-type values in the lockfile stop the scan (exit 2).

**Not followed (a finding can rank lower than it should):**

- names built at run time (`require(name)`, string concatenation);
- what other programs load: a test runner's or bundler's own config, Python or other scripts that
  start `node` themselves, files run only by a command outside `package.json`;
- what a program or shell form the scan does not follow starts (for example a quoted command
  another shell runs in a folder it moved to): this matters for development-only packages and for
  files the scan does not read;
- packages a dependency uses without declaring them;
- workspace copies of registry packages (not advisory-checked).

**The warning for what is not followed:** when the scan sees a load it cannot follow (a name built
at run time, a script that starts another program or runner), it prints a warning that names the
file and line (or the script), in the console, JSON, Markdown and the Action summary. The warning
does not change any priority; it is the signal a reviewer gets for these limits. The same warning
names a package loaded by name from a `node_modules` folder `package-lock.json` doesn't list (never
read), and a development-only package's own file that a script runs with `node`. A script start,
command, `#!` line, `node` option or variable the scan cannot prove is the exception: its warning
says what it counts as runtime code (above). Scripts that start each other in a loop get a warning; a
loop reached only from test scripts stays test code. A chain more than 8 deep from a script that is
not a test script gets a warning, and every script in that `package.json` counts as runtime. Shell
conditions are not evaluated: in `true || npm test` the scan counts `npm test` as started.

A path outside the project is not read: it isn't project content, and Node resolves package names
there from outside the project.

A `file:` or link dependency on a local folder is checked against advisories by the name and
version in its folder's `package.json`; without a version it is skipped with a warning. Only the
name and version are sent to the registry, never the folder's path, as `npm audit` does.

## SBOM

`scan --sbom <file>` writes a CycloneDX 1.5 JSON SBOM built from `package-lock.json`, without
running npm. It has one `components` entry for each installed copy (each `node_modules` entry in
the lockfile, and each local package a `file:` or link dependency names, by its folder), with `name`, `version`, a `purl` such as `pkg:npm/%40scope/name@1.0.0` and a
`bom-ref`. The `bom-ref` is the copy's lockfile path, so two copies of the same package and version
get the same `purl` but different `bom-ref` values. An aliased copy (`"foo": "npm:lodash@4.17.20"`)
is listed under its real name, `lodash`. Workspace folders are not components. A git, file or URL
dependency with no version gets a `purl` without a version.

The SBOM has no licence, hash or supplier fields. `--sbom` changes neither the exit code nor the
other output. If the scan fails, it exits with code 2 and writes no SBOM.

## VEX

`scan --vex <file>` writes a CycloneDX 1.5 JSON VEX file built from the scan's findings. It has one
`vulnerabilities` entry for each advisory of each finding, with the advisory ID as `id`, the
advisory URL as `source.url` and one `affects[].ref` naming the copy it affects. The number of
entries equals `summary.advisories` in the `--json` result. Each affected copy is a `components`
entry with the same `bom-ref` and `purl` the [SBOM](#sbom) gives it, so two aliases of one package
and version stay apart.

| Reachability level | `analysis.state` | `analysis.justification` |
|---|---|---|
| any (`imported`, `named`, `via-imported`, `config-only`, `test-only`, `not-imported`) | `in_triage` | none |

`analysis.detail` names the level and says the analysis is import-level, not a call graph. The
level is evidence for triage, not proof that the vulnerable code can't run (see
[Scope and limits](#scope-and-limits)), so no statement's `analysis.state` is `not_affected`,
`exploitable` or `resolved`. Advisory IDs and URLs may contain those words; they are copied as
given. An advisory URL that isn't a string is left out.

`--vex` changes neither the exit code nor the other output, and it can be combined with `--sbom`.
`--vex`, `--sbom` and `--markdown` must name different files. Equal paths, symbolic links in any
path component and hard links to the same existing file are rejected with exit code 2 before
any output is written. If the scan fails, it exits with code 2 and writes no VEX.

## Malicious packages

`scan --malicious-advisories <dir>` reads OSV advisory files from a folder you supply, such as a
copy of the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) records. It
downloads nothing and makes no extra network request.

- Every `.json` file in the folder and its subfolders is read. Other files are ignored.
- A record counts when its `id` starts with `MAL-` and an `affected` entry has ecosystem `npm`.
- An installed copy matches by its real package name (the alias target), and by a version in
  `versions` or a `SEMVER` range (`introduced`, `fixed`, `last_affected`, `limit`).
- A range the tool can't read, or one of another type, counts as a match, with a warning. So does
  an entry with no versions and no ranges.
- A copy matches whatever its reachability level.

Matches are listed under "Malicious packages" in the console and Markdown output, and in the
`malicious` list of `--json` (`name`, `installedAs`, `version`, `path`, `id` and `summary`). They
don't change the exit code: the gate still follows `--fail-on`.

The scan stops with exit code 2 when the folder doesn't exist or has no `.json` file, when it
contains a symbolic link, or when a file is larger than 2 MB, isn't UTF-8 JSON, repeats a key,
is nested more than 64 levels deep, or isn't an OSV record.

## Fix your project

`fix` edits your project and runs its `npm test` before and after upgrading. The tests run with your
permissions, as the user who started `fix`, and can do anything that user can. Start from a clean git
working tree, and use it only on projects you trust.

1. **Preview.** `npx sca-triage plan .` lists each upgrade and changes nothing. `fix --dry-run`
   does the same.

2. **Apply.** `npx sca-triage fix .` upgrades, runs your tests, rescans and saves an evidence
   folder:

   - `--min-priority P1` fixes only P1 findings. By default every priority is fixed.
   - `--allow-major` also applies major upgrades. Without it, `plan` and `fix` list them for you
     to review first.
   - `--no-tests` skips the tests. The upgrades are then marked **unverified**. A project with no
     `test` script gets the same.
   - `--evidence <dir>` saves the evidence elsewhere. The default is `evidence/<timestamp>/` in
     the project, with a `.gitignore` so reports and test logs stay out of your commits.

3. **Check the result.** The last lines show whether your tests passed after the upgrade and how
   many vulnerable packages are left. `REPORT.md` in the evidence folder lists the findings before
   and after, every change and both test runs.

4. **Keep or undo.** Review the changes with `git diff`, then commit them. To undo, restore the
   files and reinstall. Also restore any workspace `package.json` that changed.

   ```bash
   git restore package.json package-lock.json
   npm ci
   ```

### What `fix` changes

`fix` pins each vulnerable direct dependency with `npm install name@version --save-exact`. It then
rescans and fixes the packages your dependencies still pull in with npm `overrides` in
`package.json`. It keeps existing overrides. Installs use `--ignore-scripts`, so no install scripts
run.

The target is the smallest published, non-prerelease version above the installed one that is
outside every advisory range. `fix` prefers a fix on the same release line (what npm's `^` range
allows). Anything beyond it counts as a major upgrade.

### When something goes wrong

- **A failed install.** If an install fails, or npm installs anything other than the plan, `fix`
  puts back `package.json`, any workspace `package.json` it pinned and `package-lock.json`. It
  stops before the second test run. Run `npm ci` to reset `node_modules`.
- **Failing tests.** If your tests fail after the upgrade, the changes stay so you can see what
  broke.
- **A failed rescan.** If the final rescan fails (the registry is down, say), `fix` exits with code
  2 but keeps the tested changes, unlike a failed install.

### What `fix` leaves for you

`plan` and `fix` list what they leave for you:

- upgrades an override can't make without changing other copies (**Needs a manual upgrade**, with
  the reason);
- copies bundled inside another package, which overrides can't change;
- local packages (`file:` or link dependencies), which `fix` never pins to a registry version:
  update them in their folder;
- packages with no fixed version.

[ARCHITECTURE.md](../ARCHITECTURE.md#upgrade-planning) has the planning rules, the failure handling
and the contents of the evidence folder in full.

## Exit codes

| Code | `scan` | `plan` / `fix` |
|---|---|---|
| 0 | No finding meets `--fail-on` | Plan shown, or upgrades applied and tests passed (or marked unverified) |
| 1 | A finding meets `--fail-on` | Tests failed after the upgrade |
| 2 | Usage or input error: bad option, more than one directory, missing, v1, malformed or out-of-date lockfile, invalid `SCA_TRIAGE_REGISTRY`, registry error or malformed response, unreadable or malformed `--malicious-advisories` folder | Same, plus a failed install, an install that didn't produce the planned versions (rolled back), or a failed rescan |

## Scope and limits

- **Import-level reachability.** "Imported" means your code loads the package, or has a
  `require`/`import` of it, even in a comment or string; it does not mean the vulnerable function
  runs. The tool doesn't see a package loaded by a name built at runtime, or named only in a file
  that isn't scanned source (a JSON config, say) and that the project doesn't name as something
  that runs or loads ([what is not followed](#how-ranking-works)). Reachability only lowers
  priority; it never hides a finding.
- **Reachability lowers priority only on what was read.** When the scan can't read something it
  needs (a file of 2 MB or more, a folder it can't list, a `package.json` it can't parse, a script
  it can't follow, a pattern with too many files), every finding it didn't find loaded ranks as
  loaded (`incomplete`), since that could load any package, and a warning names what was not read.
  A file of 2 MB or more whose first character can't start JavaScript (an image, a video, a
  compiled program) runs nothing, since Node compiles a whole file before running it, so it doesn't
  count. A lockfile flag such as `dev` or `link` that isn't `true`
  or `false`, a `name`, `version` or `resolved` that isn't a string, a package `name` or `version`
  that is empty or has characters outside printable ASCII (a local folder package's own name may
  contain spaces), a folder path (or a workspace's own name or version) with control or invisible
  formatting characters, a `bin` that doesn't map command names to files, or `workspaces` that
  aren't a list of patterns, stops the scan with exit code 2.
  Folder paths may use any other characters, such as `packages/café` or `packages/my app`.
- **Tests are the safety net.** An upgrade is only as verified as the project's test suite. During
  `fix`, npm also reads the project's `.npmrc`. `fix` always uses the system `git`.
- **npm projects** with `package-lock.json` v2 or v3 (npm 7+). The error for a v1 lockfile says
  how to regenerate it. The tool rejects a lockfile entry whose name or version doesn't match its
  registry tarball. It skips a git, file or URL dependency with no version, with a warning.
  It stops with exit code 2 if there is an `npm-shrinkwrap.json`, because npm installs from that
  file instead. It also stops with exit code 2 on a workspace pattern, or a lockfile folder matched
  against one, over 8192 characters.
- **Results reflect the advisory database at scan time.** Zero findings is not a certification.
- **Registry.** The tool retries timeouts, network errors and 429, 500, 502, 503 and 504 responses
  (3 attempts, honouring `Retry-After`) before it reports a registry error.
  `SCA_TRIAGE_REGISTRY` points the tool at another registry: `https://` only (`http://` only for
  this machine), with no credentials in the URL. A response with a repeated key, at any depth, is
  malformed and stops the scan with exit code 2.
