# sca-triage roadmap

Owner: Robin. Proposed 2026-12-01; adopted when Robin merges.

Owner-approved order of work for sca-triage. Items are built one at a time, lowest step first.
Status changes only through merged pull requests.

sca-triage today is a command-line tool and GitHub Action that finds the known vulnerabilities in
an npm project's locked dependency tree, ranks them P1–P3 by severity and by whether the project's
code loads the package, and can apply and test the smallest safe upgrades. This roadmap takes it to
an enterprise-grade npm dependency triage gate: standard evidence files (SBOM and VEX), a
malicious-package flag, accepted risks, licence rules, a pull-request gate and wider lockfile
coverage, with the gate staying fail-closed throughout.

Merging approves order and acceptance, never a `Needs owner` decision or any dependency,
deployment, workflow, hosting, release or trust-boundary change.

## Where it stands today

- The version on the default branch is 1.3.0 (`package.json:3`), the latest GitHub release is
  `v1.3.0`, and 1.3.0 is on npm (`README.md:16-18`). A 1.3.1 security release
  is pending.
- Commands: `scan`, `plan` and `fix` (`bin/sca-triage.js:14-17`). The GitHub Action runs `scan`
  only, with two inputs, `path` and `fail-on` (`action.yml:6-12`).
- Input: npm projects with `package-lock.json` v2 or v3 only (`README.md:127`).
- Advisory data: the GitHub Advisory Database through the npm registry's bulk advisory endpoint
  (`src/advisories.js:1-3`). This is the only network source `scan` and `plan` use
  (`ARCHITECTURE.md:54`).
- Reachability is import-level, with six levels; `imported`, `named` and `via-imported` count as
  loaded (`docs/usage.md:45-53`). It only lowers priority and never hides a finding
  (`README.md:122-123`).
- `scan` output: a console table, `--json`, `--markdown <file>` and `--sbom <file>`
  (`docs/usage.md:26-28`). The JSON result carries the installed inventory (`src/triage.js:213`).
- `scan --sbom <file>` writes a CycloneDX 1.5 SBOM built from the lockfile, without running npm
  (`docs/usage.md:60-61`). `fix` writes its own SBOM inside its evidence folder, by running
  `npm sbom` (`src/fix.js:460`). `scan` writes no VEX.
- `scan --malicious-advisories <dir>` lists the installed copies that match OSV malicious-package
  advisories in a local folder and downloads nothing (`docs/usage.md:73-75`). A match does not
  change the exit code (`docs/usage.md:85-87`).
- Exit codes: 0, 1 and 2, with 2 for usage, input and registry errors (`README.md:106-110`). A
  registry error or malformed response never becomes "no advisories" (`ARCHITECTURE.md:99`).
- The tool has no dependencies of its own (`README.md:9`; `package.json` has no `dependencies`
  field) and needs Node.js 20 or newer (`package.json:27`).
- A publish workflow publishes versions after 1.3.0 to npm with provenance
  (`CONTRIBUTING.md:40-45`).
- Out of scope today: other package managers, call-graph reachability, and vulnerabilities missing
  from the GitHub Advisory Database (`ARCHITECTURE.md:114-119`).

## Where to start

Step 1 is the current step. Its items add evidence that `scan` can derive from data it holds.
F-1.1 and F-1.3 are done: the lockfile inventory becomes a CycloneDX SBOM, and a local folder of
malicious-package advisories is matched against the lockfile. F-1.2 is next: the reachability
levels become CycloneDX VEX statements. It is marked `Needs owner`, and that decision is made.
F-1.4 follows F-1.2, is marked `Needs owner` and waits for its own decision. No Step 1 item changes
an exit code, what the gate fails on, the network calls the tool makes, or its dependencies, and
each is tested offline with fixtures.

Inside Step 1 the SBOM came first because the VEX file refers to components by the identifiers
the SBOM gives them, and the malicious-package flag reuses the same inventory. F-1.4 comes last
because it changes statements that F-1.2 writes. Steps 2 and later
change what the gate fails on, add lockfile formats or add network sources; most of their items
wait for an owner decision.

## Step 1: Standard evidence from a scan

Goal: `scan` writes a CycloneDX SBOM and a CycloneDX VEX file, and flags lockfile entries that match local malicious-package advisories, without changing the gate.

### F-1.1 CycloneDX SBOM from the lockfile inventory

- Status: done
- Why: `src/fix.js:460` produces a CycloneDX SBOM only during `fix`, by running `npm sbom`; `scan`
  already builds the full installed inventory (`src/triage.js:213`) but cannot write it as an SBOM.
- Acceptance:
  - `sca-triage scan <dir> --sbom <file>` writes one JSON document with `bomFormat` `CycloneDX`
    and `specVersion` `1.5`, built from the lockfile inventory without running npm.
  - For the fixture `test/fixtures/project`, the document has one `components` entry per installed
    copy in the scan's `inventory`, each with `name`, `version`, a `purl` of the form
    `pkg:npm/<name>@<version>` (scope percent-encoded) and a `bom-ref`.
  - Every `bom-ref` identifies one installed copy: it is derived from the copy's lockfile `path`,
    and a test fails if two components in one document share a `bom-ref`.
  - For the fixture `test/fixtures/alias`, an aliased copy's `purl` uses the real package name.
  - For a new fixture with two aliases of the same package and version, the document has two
    components with the same `purl` and two different `bom-ref` values.
  - The exit status, console output and `--json` output of `scan` are the same with and without
    `--sbom`, shown by a test that compares them.
  - `--sbom` without a value exits 2, and `plan --sbom x` exits 2.
  - `npm test` passes with no network access beyond the local test registry, and `package.json`
    still has no `dependencies` field.
  - `docs/usage.md` lists `--sbom <file>` and `--help` shows it.
- Out of scope: SPDX output; licence, hash or supplier fields; a separate `sbom` command;
  changing the SBOM that `fix` writes; signing the SBOM.
- Touches: `bin/sca-triage.js`, a new `src/cyclonedx.js`, `test/cyclonedx.test.js`,
  `test/cli.test.js`, a new fixture under `test/fixtures/`, `docs/usage.md`, `README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`
- Size: M

### F-1.2 CycloneDX VEX from reachability verdicts

- Status: planned
- Owner: Needs owner (decided)
- Why: every finding already carries a reachability level (`src/triage.js:158`), but `scan` has no
  standard machine-readable way to pass that evidence to tools that read VEX. Import analysis has
  documented limits (`docs/usage.md:130-133`), so a level is evidence for triage, not proof that
  a vulnerability cannot be exploited.
- Acceptance:
  - `sca-triage scan <dir> --vex <file>` writes one CycloneDX 1.5 JSON document with a
    `vulnerabilities` entry for every advisory of every finding, each with the advisory ID and
    its source URL.
  - The document has a `components` entry for every affected copy, with the `bom-ref` and `purl`
    F-1.1 gives that copy. Every `affects[].ref` equals the `bom-ref` of a component in the same
    document; a test fails on a reference that matches none.
  - For the F-1.1 fixture with two aliases of the same package and version, the two copies are
    two components with different `bom-ref` values and the same `purl`, and each `affects[].ref`
    names exactly one of them.
  - A finding at every level (`imported`, `named`, `via-imported`, `config-only`, `test-only`,
    `not-imported`) gets `analysis.state` `in_triage` and no `analysis.justification`; a test
    fails if any level produces `not_affected`.
  - Every `analysis.detail` states the reachability level and that the analysis is import-level,
    not a call graph.
  - No finding is omitted: the number of distinct finding-and-advisory pairs in the VEX file equals
    the `summary.advisories` count of the same scan.
  - The exit status, console output and `--json` output of `scan` are the same with and without
    `--vex`; `--vex` and `--sbom` can be combined.
  - `docs/usage.md` documents the mapping and its limit (`docs/usage.md:130-133`), and
    `npm test` passes offline.
- Out of scope: reading VEX as input; OpenVEX or CSAF formats; `not_affected`, `exploitable` or
  `resolved` statements; any change to ranking or to what the gate fails on.
- Touches: `bin/sca-triage.js`, `src/cyclonedx.js`, `test/cyclonedx.test.js`, `test/cli.test.js`,
  `docs/usage.md`, `README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`
- Size: M

### F-1.3 Malicious-package flag from local OSV advisories

- Status: done
- Why: the only advisory source is the npm registry's bulk endpoint (`src/advisories.js:1-3`), and
  `ARCHITECTURE.md:117` lists vulnerabilities missing from that database as out of scope, so a
  lockfile entry known to be malicious is reported only if that feed happens to carry it.
- Acceptance:
  - `sca-triage scan <dir> --malicious-advisories <dir>` reads OSV-format JSON records from a
    local directory and makes no additional network request.
  - A record counts only when its `id` starts with `MAL-` and an `affected` entry has ecosystem
    `npm`; a lockfile entry matches by real package name and by an explicit `versions` entry or a
    `SEMVER` range.
  - With a fixture advisory directory and fixture lockfile, the `--json` result has a `malicious`
    list naming each matching copy (`name`, `version`, `path`, advisory `id`), and the console and
    Markdown output show a "Malicious packages" section; untrusted text in it is escaped as
    `src/report.js` does for findings.
  - A matching copy is listed whatever its reachability level, and a non-matching version of the
    same package is not listed.
  - A range the tool cannot parse counts as a match, with a warning; a file that is not valid JSON
    or not an OSV record, or a directory that does not exist, exits 2.
  - Without the option, `scan` output and exit status are unchanged; with it, the exit status is
    still decided only by `--fail-on`, shown by a test.
  - `npm test` passes offline, and `docs/usage.md` lists the option and says the user supplies the
    advisory files.
- Out of scope: downloading advisories; failing the gate on a match; `plan` and `fix`; ecosystems
  other than npm; detecting malware that has no advisory.
- Touches: `bin/sca-triage.js`, a new `src/malicious.js`, `src/report.js`,
  `test/malicious.test.js`, `test/fixtures/malicious/`, `test/cli.test.js`, `docs/usage.md`,
  `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`
- Size: M

### F-1.4 `not_affected` VEX statements for findings proved unreachable

- Status: planned
- Owner: Needs owner
- Why: F-1.2 gives every finding `analysis.state` `in_triage`, because a reachability level is
  evidence for triage, not proof (`docs/usage.md:167-170`). A tool that reads VEX sets a
  vulnerability aside on a `not_affected` statement, so a wrong statement hides a vulnerability
  that can be exploited. No level the scan reports today is proof: the level `not-imported` only
  means the scan found no import of the copy (`src/reachability.js:577-579`), and the scan does
  not see every way a project loads code (`docs/usage.md:167-170`). This item therefore starts
  with a definition and tests, and writes `not_affected` only where they hold.
- Acceptance:
  - Before any code path writes `not_affected`, `docs/usage.md` carries a written definition of
    "unreachable" that covers every way Node can load code, each named in the definition: static
    and dynamic imports and requires of packages (`import`, `import()`, `require()`,
    `createRequire()`, with literal and computed names); relative paths of any file name,
    extension or folder; package entry points (`main`, `exports`, `imports`, `bin` and subpaths);
    and code the project generates or bundles. For each load path the definition says whether the
    scan follows it.
  - A finding gets `not_affected` only when the definition holds for it. Any load path the scan
    cannot follow, anywhere in the project, keeps the statement `in_triage` with no
    `analysis.justification`.
  - For each load path named in the definition there is an adversarial fixture in which the
    vulnerable package is loaded through that path, and a test showing that its statement is
    `in_triage`. A test fails if a load path in the definition has no fixture.
  - No `not_affected` statement ships until the owner decision for this item is recorded by its
    ID in the pull request that builds it.
  - `sca-triage scan <dir> --vex <file> --vex-not-affected` writes the F-1.2 document; a
    `not_affected` statement carries `analysis.justification` `code_not_reachable` (the
    CycloneDX 1.5 value for the VEX justification `vulnerable_code_not_in_execute_path`). A test
    fails if any statement has another justification, or has `not_affected` without it.
  - Every `not_affected` statement's `analysis.detail` names the definition it rests on and
    states that the analysis is import-level, not a call graph.
  - Without `--vex-not-affected`, every statement is `in_triage`, as F-1.2 requires, shown by a
    test that runs the same fixture with and without the option.
  - No finding is omitted: the number of distinct finding-and-advisory pairs in the VEX file equals
    the `summary.advisories` count of the same scan.
  - The exit status, console output and `--json` output of `scan` are the same with and without
    the option; `--vex-not-affected` without `--vex` exits 2, and `plan --vex-not-affected`
    exits 2.
  - `npm test` passes offline, and `package.json` still has no `dependencies` field.
- Out of scope: any other justification; `exploitable` or `resolved` statements; call-graph
  analysis; making the option the default; any change to ranking or to what the gate fails on;
  reading VEX as input; OpenVEX or CSAF formats.
- Touches: `bin/sca-triage.js`, `src/cyclonedx.js`, `src/reachability.js`, `src/triage.js`,
  `test/cyclonedx.test.js`, `test/reachability.test.js`, `test/cli.test.js`, new fixtures under
  `test/fixtures/`, `docs/usage.md`, `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`
- Size: L

## Step 2: A gate teams can keep switched on

Goal: A team can accept a risk for a limited time, see findings in standard tooling and trust the release it installs.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-2.1 | Accepted-risk file: advisory or package, reason, owner, expiry | M | planned | Needs owner | With a fixture policy file, `scan` exits 0 for a P1 finding covered by an unexpired entry and still lists it as accepted; the same entry with a past expiry date exits 1; a malformed policy file exits 2. |
| F-2.2 | SARIF output from `scan` | S | planned | | `scan <dir> --sarif <file>` writes a SARIF 2.1.0 JSON document with one result per finding and advisory; exit status and other outputs are unchanged, shown by a test; `npm test` passes offline. |
| F-2.3 | Malicious-package matches fail the gate | S | planned | Needs owner | With the F-1.3 fixtures, `scan` exits 1 when a lockfile entry matches; the README exit-code table and `docs/usage.md` state the rule. |
| F-2.4 | Document how to verify a release's provenance | S | planned | Needs owner | `README.md` and `CONTRIBUTING.md` give the command a user runs to verify the provenance of an installed version, and name the first version it applies to. |

## Step 3: Pull-request gate

Goal: A pull request fails only on what it adds, while the default branch is still scanned in full.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-3.1 | Diff mode: compare a scan with a baseline scan | M | planned | Needs owner | With two fixture `--json` results, `scan --baseline <file>` exits 1 only when a finding at or above `--fail-on` is absent from the baseline, and lists pre-existing findings as such; a missing or malformed baseline exits 2, never 0. |
| F-3.2 | Documented workflow: diff gate on pull requests, full scan on the default branch and on a schedule | S | planned | | `docs/usage.md` has a workflow example with both jobs, and a test checks that every option the example uses appears in `--help`. |
| F-3.3 | Action inputs for the new outputs and the diff gate, named to match sast-triage's Action | M | planned | Needs owner | `action.yml` declares the inputs; with none set, the Action runs the same command as today (`action.yml:27`), shown by the CI job that runs the Action on a clean and a vulnerable project. |

## Step 4: Licence rules

Goal: A team sees every dependency's licence and can fail the build on one it does not allow.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-4.1 | Licence inventory in `--json` and the SBOM | M | planned | | With a fixture lockfile whose entries carry a `license` field, each inventory entry and SBOM component reports it; an entry with none reports `unknown`, never a guessed value; exit status is unchanged. |
| F-4.2 | SPDX allow and deny rules | M | planned | Needs owner | With a fixture policy, `scan` exits 1 for a denied or unlisted licence and 0 when all are allowed; an expression the tool cannot parse counts as not allowed, with a warning; a malformed policy exits 2. |

## Step 5: More JavaScript lockfiles

Goal: Projects that use pnpm or Yarn get the same scan and gate as npm projects.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-5.1 | `scan` reads `pnpm-lock.yaml` | L | planned | Needs owner | With a fixture pnpm project, `scan` reports the same findings as the equivalent npm fixture; an unsupported or malformed lockfile version exits 2; the scan runs no package manager. |
| F-5.2 | pnpm workspaces | M | planned | Needs owner | With a fixture pnpm workspace, each finding names its owning workspace, and one workspace's import does not count as evidence for another's same-named copy. |
| F-5.3 | `plan` and `fix` for pnpm projects | L | planned | Needs owner | With a fixture pnpm project and the local test registry, `fix` applies the planned versions, runs install scripts for no package, and restores the manifests and lockfile and exits 2 when an install fails. |
| F-5.4 | `scan` reads `yarn.lock` | L | planned | Needs owner | With a fixture Yarn project, `scan` reports the same findings as the equivalent npm fixture; an unsupported or malformed lockfile exits 2. |

## Step 6: Malicious packages before install

Goal: Malicious-package data stays current without manual files, and a known-malicious package can be stopped before it is installed.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-6.1 | Fetch malicious-package advisories from a network source | M | planned | Needs owner | With a local test server standing in for the source, `scan` flags the F-1.3 fixture matches; a failed or malformed response exits 2, never "no matches"; `ARCHITECTURE.md` lists the new network call. |
| F-6.2 | Install-time check that refuses a known-malicious package | L | planned | Needs owner | With fixtures, the check exits non-zero before any package code or install script runs when a requested package matches, and exits 2 when the advisory data cannot be read. |

## Step 7: Python projects

Goal: Projects locked with pip or uv get an inventory and a ranked scan.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-7.1 | Inventory from a pinned `requirements.txt` and from `uv.lock` | L | planned | Needs owner | With fixture files, `scan --json` lists every pinned package and version; an unpinned requirement or malformed lockfile exits 2; no project code or build step runs. |
| F-7.2 | Advisory lookup for Python packages | L | planned | Needs owner | With a local test server standing in for the advisory source, the fixture's known-vulnerable version is reported and a fixed version is not; a failed or malformed response exits 2. |
