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
  `npm sbom` (`src/fix.js:460`). `scan --vex` writes a CycloneDX 1.5 VEX file whose statements
  are all `in_triage`.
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
F-1.1, F-1.2 and F-1.3 are done: the lockfile inventory becomes a CycloneDX SBOM, the reachability
levels become CycloneDX VEX statements, and a local folder of malicious-package advisories is
matched against the lockfile. F-1.4 is dropped from Step 1: its work moves to Step 8 as F-8.2, is
still marked `Needs owner` and still waits for its own decision.

F-1.6 is the next piece of work, ahead of every new feature: seeded generated-input tests showing
that the readers of untrusted input that `scan` and `plan` use never crash or hang. Those readers
are the command line, the registry address, the project's manifests and lockfile, source files,
registry responses and their retry header, malicious-package advisory files, and version strings.
The reads `fix` makes on its own are left out, and F-1.6 says why. F-1.7 follows F-1.6: the
property that no generated change to an input, or to the command line that sets the gate level,
turns a failing scan into a pass. F-1.5 follows F-1.7: a withdrawn advisory stops matching, and
the output states what advisory data was checked. F-1.6 and F-1.7 are marked `Needs owner`, and
that decision is recorded. They add tests, not features, and no dependency. No Step 1 item
changes an exit code, what the gate fails on, the network calls the tool makes, or its
dependencies, and each is tested offline with fixtures.

Inside Step 1 the SBOM came first because the VEX file refers to components by the identifiers
the SBOM gives them, and the malicious-package flag reuses the same inventory. F-1.5 comes before
Step 2 because F-2.3 would fail the gate on these matches, and a withdrawn record should stop
matching first.

F-2.6 is the first Step 2 item that changes what the gate lets through, after F-1.6, F-1.7 and
F-1.5; items that change no gate (F-2.2, F-2.5) may be built before it. F-2.6 adds a second,
optional gate that fails on advisory severity alone, for teams whose rules are written in terms
of severity and who want a gate result that does not depend on reachability analysis. The default gate and the exit codes stay as they are when the option is
absent. Its target release is 1.4.0 if it passes review in time, otherwise 1.5.0.

Steps 2 and 3 come before any `not_affected` statement: accepted risks, fuller SBOM content and a
pull-request gate make the gate usable day to day, and a statement stronger than `in_triage` waits
in Step 8. The licence inventory moves from Step 4 to Step 3 (F-3.4 replaces F-4.1), and Step 6
gains F-6.3, a scope review for the install-time check (F-6.2). Steps 2 and later
change what the gate fails on, add lockfile formats or add network sources; most of their items
wait for an owner decision.

### Build order for the next twenty

The twenty features below are ranked by their expected value to teams that keep the gate switched
on in CI. The order is a judgment for review to change, not a measure of demand, users or
adoption. Existing items keep their IDs and rows; eight features are new items in Steps 9 and 10.

| Rank | Item | Rank | Item |
|---:|---|---:|---|
| 1 | F-2.6 severity-only gate | 11 | F-9.3 versioned `plan --json` |
| 2 | F-9.1 priority explanation | 12 | F-1.5 withdrawn records and data status |
| 3 | F-2.2 SARIF 2.1.0 export | 13 | F-2.5 SBOM edges, hashes, omissions |
| 4 | F-3.1 baseline comparison | 14 | F-9.2 versioned scan JSON, PURLs, finding IDs |
| 5 | F-2.1 accepted risks | 15 | F-3.4 licence values |
| 6 | F-3.3 with F-3.2 Action controls and recipes | 16 | F-2.4 provenance verification text |
| 7 | F-10.1 EPSS and KEV fields | 17 | F-5.4 Yarn lockfile matrix |
| 8 | F-5.1 supported pnpm lockfiles | 18 | F-10.2 local advisory snapshot |
| 9 | F-5.2 pnpm importer attribution | 19 | F-10.3 GitLab CI recipe using SARIF |
| 10 | F-9.4 remediation grouping | 20 | F-10.4 local-only preflight |

The first of these to be built are ranks 3, 2, 14, 11 and 13, in that order: F-2.2, F-9.1, F-9.2,
F-9.3 and F-2.5, built after the Step 1 prerequisites F-1.6, F-1.7 and F-1.5. None changes what
the gate lets through, an exit code or a gate meaning. F-2.6 (rank 1) and F-1.5 (rank 12) keep
the places this roadmap already gives them. The existing
prerequisite sequence F-1.6, then F-1.7, then F-1.5 keeps its place ahead of later gate work.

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

- Status: done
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

### F-1.4 `not_affected` VEX statements for findings shown unreachable

- Status: dropped
- Owner: Needs owner
- Why: Tools that read VEX act on a `not_affected` statement, so this item waits for a recorded
  owner decision; until then F-1.2 keeps every statement `in_triage` (`docs/usage.md:167-170`).
- Acceptance:
  - Written when the owner decision is recorded; until then no `not_affected` statement is
    produced.
- Out of scope: Everything until the owner decision.
- Touches: Decided with the acceptance.
- Size: L

### F-1.5 Malicious-advisory safeguards: withdrawn records and a stated data status

- Status: planned
- Why: `src/malicious.js:65-66` checks a record's `id` and `modified` fields but nothing reads
  its `withdrawn` field, so a record its publisher has withdrawn still matches. When nothing
  matches, the output does not say how much advisory data was checked or how old it is
  (`docs/usage.md:85-87`), so "checked, no match" and "little or stale data" look the same.
- Acceptance:
  - A record whose OSV `withdrawn` field is a timestamp is never a match, shown with a fixture
    record for a package the fixture lockfile installs; the scan warns with the number of
    withdrawn records it skipped. A `withdrawn` value that is not a timestamp string counts as
    not withdrawn: the record still matches, with a warning, and the exit status is unchanged.
  - With `--malicious-advisories`, the `--json` result has a `maliciousData` object giving the
    number of files read, of npm `MAL-` records used and of withdrawn records skipped, and the
    newest `modified` timestamp among the records used. The console and Markdown output state the
    same in the "Malicious packages" section, whether or not anything matched.
  - Without `--malicious-advisories`, the `--json` result has no `maliciousData` object, shown by
    a test, so a scan that checked nothing cannot be read as a scan that found nothing.
  - The exit status is still decided only by `--fail-on`, and every input that exits 2 today
    (`docs/usage.md:89-91`) still exits 2, shown by tests.
  - `npm test` passes offline, the option makes no network request, and `package.json` still has
    no `dependencies` field.
  - `docs/usage.md` documents the `withdrawn` rule and the `maliciousData` fields, says the user
    keeps the folder up to date, and says a match list covers only packages that have an advisory.
- Out of scope: downloading or updating advisories; an age limit that fails or stops the scan;
  failing the gate on a match; `plan` and `fix`; ecosystems other than npm.
- Touches: `src/malicious.js`, `src/report.js`, `bin/sca-triage.js`, `test/malicious.test.js`,
  `test/fixtures/malicious/`, `test/cli.test.js`, `docs/usage.md`, `README.md`,
  `ARCHITECTURE.md`, `CHANGELOG.md`
- Size: M

### F-1.6 Seeded generated-input tests: the readers `scan` and `plan` use never crash or hang

- Status: planned
- Owner: Needs owner (decided)
- Why: `SECURITY.md:5` says the scanned project and registry responses are untrusted. An
  error the command throws ends in exit code 2 (`bin/sca-triage.js:209-216`), which
  `README.md:106-110` documents for usage, input and registry errors. Some
  tests for the code that reads this input already build their inputs in code
  (`test/malicious.test.js:137` builds 50,000 version strings; `test/reachability.test.js:193-209`
  builds source files from repeated text). This item adds seeded generated inputs and the two
  properties below on top of those hand-written cases.
- Acceptance:
  - A test helper in this repository provides a seeded pseudo-random generator, used by tests that
    `node:test` runs through `npm test`. The default seed is a constant, so two runs generate the
    same cases; an environment variable named in `CONTRIBUTING.md` overrides it. Every failing
    assertion's message gives the seed and the case number, and a test shows that the same seed
    produces the same cases.
  - Generated cases cover each of these readers, which are the readers of untrusted input that
    `scan` and `plan` use:
    - command-line arguments (`parseArgs`, `bin/sca-triage.js:50`; the `--fail-on` check,
      `bin/sca-triage.js:87-88`);
    - the registry address in `SCA_TRIAGE_REGISTRY` (`registryUrl`, `src/advisories.js:16`);
    - `package.json`, `package-lock.json` and the manifests of workspaces and local packages
      (`loadProject`, `src/lockfile.js:168`, `src/lockfile.js:224-226`);
    - source files (`findImports`, `src/reachability.js:498`) and the `package.json` files the
      source walk reads for `main` and `bin` entries (`packageEntries`,
      `src/reachability.js:480`);
    - the registry's response status and body (`fetchJson`, `src/advisories.js:59`), its
      `Retry-After` header (`retryDelay`, `src/advisories.js:48`), and the advisory and version
      documents (`normalizeAdvisories`, `src/advisories.js:114`; `fetchVersions`,
      `src/advisories.js:141`);
    - malicious-package advisory files (`loadMaliciousAdvisories`, `src/malicious.js:117`);
    - version and range strings (`parse`, `src/semver.js:7`; `satisfies`, `src/semver.js:75`).
  - Each reader gets at least 200 generated cases per run from each of five classes: malformed
    (truncated or invalid text, missing fields or values); wrong-type (a value of another type
    where one type is expected); oversize (up to 4 MB, and one byte over each documented limit:
    `src/reachability.js:14`, `src/malicious.js:13`); deeply nested; and lookalike (a name, key,
    option or string that differs from a valid one only by case, an invisible character or a
    visually similar character). The deeply nested class applies only to the readers of JSON
    text and of source files. A test fails when a reader in the list above has no cases, or has
    none from a class that applies to it.
  - Never crash: for every case the reader returns a value or throws an `Error` with a message,
    and never overflows the stack or runs out of memory. For at least 20 cases per reader and
    class, `scan` run as a child process on the case (registry responses served by a local test
    server) exits with 0, 1 or 2, is not ended by a signal, and prints no stack trace.
  - Command-line cases are generated argument lists run as a child process, each held to the
    same three checks. The command is `scan` or `plan`, never `fix`, and every option that names
    an output file or a folder points inside a temporary folder the test creates and removes.
  - Registry-address cases call `registryUrl` in the test process and send no request.
  - `Retry-After` cases run in the test process with the `wait` option of `fetchJson`
    (`src/advisories.js:59`) replaced, so no case sleeps: every delay asked for is a finite
    number from 0 to the documented cap (`src/advisories.js:44`).
  - Never hang: every case finishes within 10 seconds, enforced by the test; a case over the
    bound fails with its seed and case number.
  - Self-check: each of the two property checks (never crash, never hang) also runs against a
    deliberately broken stand-in reader kept in the test files: one that throws a value that is
    not an `Error` for some generated cases, and one that does not return within the bound (the
    self-check may set a shorter bound). A test asserts that the check reports a failure for
    each stand-in, with the seed and case number, so `npm test` fails if a property check stops
    detecting what it is for. No file under `src/` changes for the stand-ins.
  - `npm test` passes with no network access beyond local test servers, and `package.json` has no
    `dependencies` and no `devDependencies` field.
- Out of scope: the gate-bypass property (F-1.7). The reads `fix` makes on its own
  (`src/fix.js:34-35`, `src/fix.js:297`, `src/fix.js:335-340`, `src/fix.js:392`,
  `src/fix.js:464`, `src/fix.js:566`, `src/fix.js:594`): they run only while `fix` drives npm,
  which these offline cases never start, and they do not decide `scan`'s exit status, so this
  item does not cover every reader in the tool. The Action's shell step (`action.yml:16-32`),
  which passes its two inputs to the same command line. A new dependency, coverage-guided
  fuzzing or a fuzzing service; any change to an exit code, to what the gate fails on or to a
  documented limit; any behaviour change other than making a crash or hang that a generated case
  finds end in the documented exit code 2.
- Touches: a new test helper and new `test/*.test.js` files, `CONTRIBUTING.md`, `CHANGELOG.md`;
  a file under `src/` or `bin/` only where a generated case finds a crash or hang.
- Size: L

### F-1.7 Gate-bypass property: no generated change turns a failing scan into a pass

- Status: planned
- Owner: Needs owner (decided)
- Why: the gate fails on a finding's priority (`src/triage.js:228-232`), and the priority comes
  from an advisory's severity and a reachability level (`src/triage.js:25-32`), both read from
  untrusted input; the level the gate fails on comes from the command line
  (`bin/sca-triage.js:87-88`). Hand-written tests already exercise the gate
  (`test/triage.test.js:63-65`), and some change an input on purpose and assert the result:
  `test/cli.test.js:126-160` rewrites copies of a fixture and asserts exit code 1 and a failed
  gate; `test/cli.test.js:323-340` alters a lockfile and asserts exit code 2. This item adds
  seeded generated changes and the properties below on top of those hand-written cases. The
  rule the properties hold the scan to is fail closed (`ARCHITECTURE.md:99`).
- Acceptance:
  - The tests use F-1.6's seeded generator with the same seed rules: a constant default seed, and
    the seed and case number in every failing assertion's message.
  - The starting point is a fixture project, registry responses and malicious-package advisory
    folder for which the scan fails the gate at each of `--fail-on P1`, `P2` and `P3`, and the
    `malicious` list names an installed copy.
  - Each generated case changes one of the inputs (`package.json`, `package-lock.json`, a
    workspace or local-package manifest, a `package.json` the source walk reads, a source file,
    the advisory response, the version response, an advisory file) with one or more mutations
    from these classes: identifiers (package names, advisory IDs, object keys); paths (lockfile
    paths, file paths, import specifiers); indexes (order, position and repetition of entries);
    levels and severities; value types; unknown enum strings; invisible and lookalike
    characters. At least 200 cases per class and input run in `npm test`.
  - Expected result: for each case the test works out, from the mutation it made and never from
    the scan's output, which findings remain and each one's severity and whether the project's
    source still loads its package. From that it takes each finding's priority by the documented
    rule (`docs/usage.md:42-44`) and the expected gate result at the `--fail-on` level in use.
  - Property, checked at each of the three `--fail-on` levels: the scan may exit 0 only when the
    expected gate result is a pass. Otherwise it exits 1 or 2. The test fails on any other exit
    0.
  - The mutations that change the expected result are a closed list in the test, repeated in
    `ARCHITECTURE.md`. Two remove a finding: the lockfile is well formed and no longer installs
    the affected copy at an affected version; the response is well formed and no longer has an
    advisory whose range covers the installed version. Two change a finding's priority and
    never remove it: the advisory's severity is another valid value; no scanned source file
    loads the package any more, the limits in `docs/usage.md:200-204` included. Every other
    mutation leaves the expected result unchanged.
  - A change that only stops the source loading a package lowers the finding's priority and
    keeps the finding: the test asserts the finding is still in the `--json` result, and that
    the scan exits 0 only at a `--fail-on` level the lowered priority no longer meets.
  - Command line: generated argument lists change the `--fail-on` option and its value (case,
    invisible and lookalike characters, a missing or repeated option, an unknown level). On the
    unchanged fixture the scan exits 1 or 2. It exits 0 only when the level the command line
    sets is exactly a documented one (`bin/sca-triage.js:70`) that the fixture's findings do
    not meet by the same rule; the test decides that from the argument list it built. Every
    option that names an output file points inside a temporary folder the test creates and
    removes.
  - The same property holds for the `malicious` list. For each change to an advisory file or the
    lockfile the test works out, from the mutation it made and never from the scan's output,
    whether the copy is still expected in the list, by the documented matching rule
    (`docs/usage.md:110-116`). The scan may leave the copy out only when that expected result
    is "not listed". Otherwise the copy is listed or the scan exits 2. The mutations that make
    the expected result "not listed" are a closed list in the test, repeated in
    `ARCHITECTURE.md`. Two remove the match: the lockfile is well formed and no longer installs
    that copy at a version a record covers; the advisory files are well formed and no longer
    hold an npm `MAL-` record that covers that package and version. After either, the scan may
    finish with no entry for the copy in the list, and may exit 0 when the expected gate result
    is also a pass. Every other mutation leaves the copy expected in the list.
  - Self-check: the gate property, the command-line property and the `malicious` property each
    also run against a deliberately broken stand-in kept in the test files, which reports a
    pass (or leaves the copy out of the list) for a case whose expected result is a fail (or a
    listed copy). A test asserts that each property reports a failure for its stand-in, with
    the seed and case number. No file under `src/` changes for the stand-ins.
  - Every case finishes within 10 seconds; `npm test` passes with no network access beyond local
    test servers; `package.json` has no `dependencies` and no `devDependencies` field.
- Out of scope: any change to ranking, to an exit code, to what the gate fails on or to a
  documented limit. The reads `fix` makes on its own and the `fix` command: they do not decide
  `scan`'s exit status. Changes to the registry address and to the `Retry-After` header: the
  address chooses which server is asked and the header only sets a delay, neither is parsed
  into a finding, and F-1.6 covers both parsers. A new dependency, coverage-guided fuzzing or a
  fuzzing service; any behaviour change other than making a case that breaks the property end
  in exit code 1 or 2.
- Touches: new `test/*.test.js` files and fixtures under `test/fixtures/`, `ARCHITECTURE.md`,
  `CHANGELOG.md`; a file under `src/` or `bin/` only where a generated case breaks the property.
- Size: M

## Step 2: A gate teams can keep switched on

Goal: A team can accept a risk for a limited time, see findings in standard tooling and trust the release it installs.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-2.1 | Accepted-risk file: advisory or package, reason, owner, expiry | M | planned | Needs owner | With a fixture policy file, `scan` exits 0 for a P1 finding covered by an unexpired entry and still lists it as accepted; the same entry with a past expiry date exits 1; a malformed policy file exits 2. |
| F-2.2 | SARIF output from `scan` | S | planned | | `scan <dir> --sarif <file>` writes a SARIF 2.1.0 JSON document with one result per finding and advisory; exit status and other outputs are unchanged, shown by a test; `npm test` passes offline. |
| F-2.3 | Malicious-package matches fail the gate | S | planned | Needs owner | With the F-1.3 fixtures, `scan` exits 1 when a lockfile entry matches; the README exit-code table and `docs/usage.md` state the rule. |
| F-2.4 | Document how to verify a release's provenance | S | planned | Needs owner | `README.md` and `CONTRIBUTING.md` give the command a user runs to verify the provenance of an installed version, and name the first version it applies to. |
| F-2.5 | SBOM dependency relationships, integrity hashes and stated omissions | M | planned | | With a fixture lockfile whose entries carry `integrity` and `dependencies` fields, the `--sbom` document has a `dependencies` entry for every component, and every `dependsOn` value equals the `bom-ref` of a component in the same document; each copy with an `integrity` value has a `hashes` entry derived from it, and a copy with none has no `hashes` entry, never a computed or guessed one; `docs/usage.md` lists the fields the SBOM still omits; exit status is unchanged and `npm test` passes offline. |
| F-2.6 | Severity-only gate: `scan --fail-on-severity <level>` and a matching Action input `fail-on-severity`, for teams whose rules are written in terms of advisory severity and who want a gate result that does not depend on reachability analysis; the default gate is unchanged. Target release: 1.4.0 if it passes review in time, otherwise 1.5.0 | S | planned | Needs owner | `scan <dir> --fail-on-severity <level>` accepts exactly `info`, `low`, `moderate`, `high`, `critical` and `none`: the five advisory severities (`src/advisories.js`) and an off value. With a level set, the severity gate fails when any finding's `severity` field is at or above that level, whatever the finding's priority or reachability level. With the option absent or `none` there is no severity gate: a test runs the same fixture scan without the option and with `--fail-on-severity none` and asserts equal exit status and standard output, and the existing tests pass with their assertions unedited. When `--fail-on` and `--fail-on-severity` are both in force, the scan exits 1 if either gate fails and 0 only if both pass. With a fixture whose only finding is high severity in a package no source file loads (priority P2), a test asserts: no gate option exits 0; `--fail-on-severity high` exits 1; `--fail-on-severity critical` exits 0; `--fail-on none --fail-on-severity high` exits 1; `--fail-on P2 --fail-on-severity critical` exits 1. A value outside the six (an unknown word, another letter case such as `HIGH`, an empty string) or a missing value exits 2 with a message that names the option, never 0. Findings without a severity: an advisory entry whose severity is missing or not one of the five values stops the scan with exit code 2, as it does today (`src/advisories.js`), shown by a test with the option set; and the severity gate's own function, given a finding whose severity is absent or not one of the five values, counts it as `critical`, so it fails at every level, shown by a unit test. With a level set, the console output has one more line that gives the severity gate's level and result; `--json` output is unchanged. `action.yml` has an input `fail-on-severity` with default `none` and passes it to `scan` the way `fail-on` is passed, shown by a test that reads `action.yml`; no workflow file changes. `--help`, the README usage line and exit-code table, the options and exit-code tables in `docs/usage.md` and `CHANGELOG.md` state the option, its levels, the either-gate rule and the rule for findings without a severity. Exit codes stay 0, 1 and 2, no dependency is added and `npm test` passes offline. |

## Step 3: Pull-request gate

Goal: A pull request fails only on what it adds, while the default branch is still scanned in full.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-3.1 | Diff mode: compare a scan with a baseline scan | M | planned | Needs owner | With two fixture `--json` results, `scan --baseline <file>` exits 1 only when a finding at or above `--fail-on` is absent from the baseline, and lists pre-existing findings as such; a missing or malformed baseline exits 2, never 0. |
| F-3.2 | Documented workflow: diff gate on pull requests, full scan on the default branch and on a schedule | S | planned | | `docs/usage.md` has a workflow example with both jobs, and a test checks that every option the example uses appears in `--help`. |
| F-3.3 | Action inputs for the new outputs and the diff gate, named to match sast-triage's Action | M | planned | Needs owner | `action.yml` declares the inputs; with none set, the Action runs the same command as today (`action.yml:27`), shown by the CI job that runs the Action on a clean and a vulnerable project. |
| F-3.4 | Licence inventory in `--json` and the SBOM (replaces F-4.1) | M | planned | | With a fixture lockfile whose entries carry a `license` field, each inventory entry and SBOM component reports it; an entry with none reports `unknown`, never a guessed value; exit status is unchanged. |

## Step 4: Licence rules

Goal: A team sees every dependency's licence and can fail the build on one it does not allow.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-4.1 | Licence inventory in `--json` and the SBOM | M | dropped | | With a fixture lockfile whose entries carry a `license` field, each inventory entry and SBOM component reports it; an entry with none reports `unknown`, never a guessed value; exit status is unchanged. |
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
| F-6.3 | Scope review for the install-time check (F-6.2) | M | planned | Needs owner | Written when the owner decision is recorded. |

## Step 7: Python projects

Goal: Projects locked with pip or uv get an inventory and a ranked scan.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-7.1 | Inventory from a pinned `requirements.txt` and from `uv.lock` | L | planned | Needs owner | With fixture files, `scan --json` lists every pinned package and version; an unpinned requirement or malformed lockfile exits 2; no project code or build step runs. |
| F-7.2 | Advisory lookup for Python packages | L | planned | Needs owner | With a local test server standing in for the advisory source, the fixture's known-vulnerable version is reported and a fixed version is not; a failed or malformed response exits 2. |

## Step 8: Stronger VEX statements

Goal: A VEX statement stronger than `in_triage` is written only on evidence that the documentation defines.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-8.1 | Evidence requirements for a `not_affected` VEX statement | S | planned | Needs owner | Written when the owner decision is recorded. |
| F-8.2 | `not_affected` VEX statements for findings shown unreachable (replaces F-1.4) | L | planned | Needs owner | Written when the owner decision is recorded; until then no `not_affected` statement is produced. |

## Step 9: Results that explain themselves and that programs can read

Goal: Every finding says why it has its priority, and the scan and plan results are versioned, identified and linked so other tools can rely on them.

### F-9.1 Priority explanation: why a finding has its priority

- Status: planned
- Why: a finding's priority comes from its severity and a reachability level
  (`src/triage.js:161`), and the result carries the level, the first import locations and the
  direct dependencies that lead to the copy (`src/triage.js:157-159`). Nothing states in one place
  how the priority was reached, which dependency chain was followed or what the analysis could not
  see; the limits sit in a separate section (`docs/usage.md:200-204`).
- Acceptance:
  - `sca-triage scan <dir> --explain` is accepted; `plan --explain` and `fix --explain` exit 2
    with a message that names the option, shown by tests.
  - Without `--explain`, the console output, `--json` output (apart from `scannedAt`), Markdown
    file and exit status are the same as today, shown by a test on the fixtures `project`,
    `reach`, `workspaces` and `alias` under `test/fixtures/`.
  - With `--json --explain`, every finding has an `explanation` object with: `severity`,
    `reachability` and `priority`, each equal to the finding's own field; `rule`, the documented
    rule row that produced the priority (`docs/usage.md:42-44`); `importPath`, the finding's
    `evidence` locations; `chains`, each an ordered list of package names from a direct dependency
    to the installed copy, taken only from the lockfile's requirement edges; `limits`; and
    `unknowns`.
  - `limits` always states that the analysis is import-level and not a call graph; for
    `not-imported`, `config-only` and `test-only` it also states that no import was found in the
    scanned source, which is not evidence that the package is unused.
  - Fail closed, never guess: a finding with no import location has `importPath: []` and an
    `unknowns` entry saying so; a copy whose chain cannot be derived from the lockfile has
    `chains: []` and an `unknowns` entry saying the chain was not determined. Neither is filled
    in from a guess, and no explanation text calls a finding safe, unaffected or not exploitable,
    shown by a test that searches every explanation string for those words.
  - With and without `--explain`, each finding's `priority`, `severity` and `reachability`, the
    list of findings and the exit status are equal on those fixtures, at each of `--fail-on P1`,
    `P2`, `P3` and `none`, shown by a test.
  - The console and Markdown output show the explanation under each finding, with untrusted text
    escaped as `src/report.js` does for findings.
  - A missing or unreadable lockfile or an invalid option value exits 2 as it does today, with and
    without `--explain`; the option makes no network request beyond the advisory lookup `scan`
    already makes.
  - `npm test` passes offline, and `package.json` still has no `dependencies` field.
  - `docs/usage.md` documents `--explain` and each explanation field, and `--help` shows it.
  - The command writes no file beyond those `scan` already writes when asked (`--markdown`,
    `--sbom`, `--vex`), shown by a test that lists the scanned folder before and after.
- Out of scope: any change to the priority rule, the reachability analysis, the ranking, what
  the gate fails on or an exit code; call-graph analysis; a claim that a finding is or is not
  exploitable; an `explanation` in output without `--explain`; `plan` and `fix`; a new dependency.
- Touches: `bin/sca-triage.js`, `src/triage.js` or a new `src/explain.js`, `src/report.js`,
  `test/explain.test.js`, `test/cli.test.js`, `docs/usage.md`, `README.md`, `ARCHITECTURE.md`,
  `CHANGELOG.md`
- Size: M

### F-9.2 Versioned scan JSON: schema version, PURLs, stable finding IDs, tool version, data provenance

- Status: planned
- Why: the `scan --json` result has no schema version, and a finding names its package and
  lockfile path but has no package URL or identifier that survives another run
  (`src/triage.js:144-163`); the SBOM already builds PURLs for the same copies
  (`src/cyclonedx.js:12`), so a consumer must today join two outputs to correlate them. The
  result also does not say which tool version or which advisory source produced it
  (`src/triage.js:209-224`).
- Acceptance:
  - `scan --json` has a top-level `schemaVersion` equal to the integer `1`, a `tool` object with
    `name` `sca-triage` and `version` equal to `package.json`'s version, and a `data` object with
    `advisorySource` (a fixed string naming the npm registry bulk advisory endpoint),
    `registryOrigin` (scheme, host and port only, never a path, query or credentials) and
    `advisoriesFetchedAt` (an ISO timestamp). Where the tool cannot establish a value the field is
    `null`, never a guess, shown by a test with a registry that returns no timestamp.
  - Every finding has `purl` and `id`. `purl` equals the `purl` the SBOM gives the same copy
    (`src/cyclonedx.js:12`) from the same function, shown by a test that compares the two outputs
    on `test/fixtures/project` and `test/fixtures/alias`; an aliased copy uses the real package
    name.
  - `id` is `f1-` followed by the lowercase hex SHA-256 (from `node:crypto`) of the finding's
    `purl`, its lockfile `path` and its sorted advisory IDs, joined by a NUL character. Two scans
    of the same project give the same `id`; a different `scannedAt`, finding order or an added
    unrelated finding does not change it; two copies with the same `purl` at different paths have
    different `id` values, shown by a test on a fixture with two aliases of one package and
    version (`test/fixtures/alias-twice`).
  - When F-2.2 is done, the one function that makes `id` is also the source of the identity in the
    SARIF output, shown by a test that equal findings carry equal identities in both outputs.
  - Additive only: every field the result has today keeps its name, type and value, shown by a
    test that compares each fixture's result with the previous fields removed; no existing field
    is renamed or removed. Console and Markdown output, the exit status and the gate are
    unchanged.
  - A missing or malformed lockfile exits 2 and prints no JSON document, as today.
  - `docs/usage.md` documents `schemaVersion`, the rule for changing it (a removed or renamed
    field raises it; an added field does not) and every new field; `npm test` passes offline;
    `package.json` still has no `dependencies` field.
  - The command writes no file beyond those `scan` already writes when asked (`--markdown`,
    `--sbom`, `--vex`), shown by a test that lists the scanned folder before and after.
- Out of scope: renaming, removing or retyping any existing field; a JSON schema file or a
  validator; changing the SBOM or VEX files; SARIF itself (F-2.2); data from a source other than
  the advisory lookup `scan` already makes; any change to an exit code or to what the gate fails
  on.
- Touches: `src/triage.js`, `src/cyclonedx.js`, `bin/sca-triage.js`, `src/advisories.js`,
  `test/triage.test.js`, `test/cyclonedx.test.js`, `test/cli.test.js`, `docs/usage.md`,
  `README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`
- Size: M

### F-9.3 Versioned `plan --json`: proposed changes, affected findings and manual-action reasons

- Status: planned
- Why: `plan` prints text only. `plan` accepts only `--min-priority`, `--dry-run` and
  `--allow-major` (`bin/sca-triage.js:134`), and the plan it builds (`planFixes`, `src/fix.js:73`)
  returns actions, unfixable findings, bundled copies, manual upgrades with a reason
  (`src/fix.js:186`) and major upgrades, none of which a program can read without parsing
  console text (`bin/sca-triage.js:155-173`).
- Acceptance:
  - `sca-triage plan <dir> --json` writes one JSON document to standard output and nothing else
    there; warnings stay on standard error. `--json` is rejected by `fix` with exit 2, and
    `plan` without `--json` prints exactly what it prints today, shown by a test.
  - The document has `schemaVersion` `1`, `tool` and `data` as F-9.2 defines them, and the lists
    `actions`, `manual`, `major`, `bundled` and `unfixable`. Each `actions` entry has the package,
    the installed name, the versions it starts from, `target`, `crossesMajor` and `steps` (each a
    `pin` or an `override` with the same package, version and scope the text output shows), and
    `findingIds`. Each `manual` entry has its action, the `reason` text `planFixes` gives and
    `findingIds`. Each `unfixable` entry has `reason` set to `no fixed version published` or
    `candidate target is unverified`, and `target` `null` or the unverified candidate marked
    `verified: false`.
  - Every `findingIds` value equals the `id` F-9.2 gives that finding. At each `--min-priority`
    level, each finding at or above it appears in exactly one of `actions`, `manual`, `major`,
    `bundled` or `unfixable`, and no finding below it appears; the union is compared with the
    scan's findings in a test on `test/fixtures/project`, `test/fixtures/workspaces` and
    `test/fixtures/peers`.
  - Never guess: a finding without a verified target is never listed as planned and never shown as
    fixed; a target the registry could not confirm stays `verified: false`.
  - The plan's meaning is unchanged: the actions, targets and manual reasons in the JSON equal
    those in the text output for the same fixture, shown by a test; `plan` still changes no file
    and exits 0.
  - Fail closed: a registry error, a malformed registry response or a missing or unreadable
    lockfile exits 2 with an empty standard output, never a partial or empty-looking plan.
  - `npm test` passes offline, `docs/usage.md` documents the fields and `--help` shows
    `plan --json`, and `package.json` still has no `dependencies` field.
- Out of scope: applying a plan or any change to `fix`; new kinds of change; a plan file that
  `fix` reads back; grouping by parent (F-9.4); any change to which upgrades are planned, to an
  exit code or to what the gate fails on.
- Touches: `bin/sca-triage.js`, `src/fix.js` or a new `src/plan-json.js`, `src/report.js`,
  `test/fix.test.js`, `test/cli.test.js`, `docs/usage.md`, `README.md`, `ARCHITECTURE.md`,
  `CHANGELOG.md`
- Size: M

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-9.4 | Remediation grouping: `plan --json --group-by-parent` lists the work by direct parent and affected workspace, keeping every underlying finding | M | planned | | With the fixtures `workspaces` and `peers` under `test/fixtures/`, the document has a `groups` list; each group has a `parent` (the direct dependency, or `null` when none can be determined from the lockfile), a `workspace` path and the `findingIds` under it; every `id` F-9.2 gives a selected finding appears in exactly one group and the group counts add up to the selected findings, so no finding is merged away or dropped; a finding whose parent cannot be determined is kept in a `parent: null` group, never omitted; without the option the `plan --json` output is unchanged; the option on `scan` or `fix` exits 2; the exit status and the text output of `plan` are unchanged; `npm test` passes offline. |

## Step 10: Exploitation context, a local data mode, a GitLab recipe and a first-run check

Goal: Teams can add exploitation data they supply, run from a recorded local advisory snapshot, use the SARIF output in GitLab and check their setup before a first scan.

| ID | Item | Size | Status | Owner | Acceptance |
|---|---|---|---|---|---|
| F-10.1 | Exploitation context: separate EPSS probability and date and KEV membership and date fields, from files the user supplies | M | planned | Needs owner | With fixture EPSS and KEV files named by options, each finding in `--json` has `epss` (`probability` and `date`) and `kev` (`listed` and `dateAdded`) fields; an advisory with no entry in a supplied file has `null` fields and never `0`, `false` or a default date, and with no file supplied the fields are `null`; the two sources are separate fields and neither changes `priority`; a malformed or unreadable file exits 2; the exit status is otherwise unchanged, no network request is made for these files, and `npm test` passes offline. |
| F-10.2 | Local advisory-snapshot mode with provenance, age and coverage checks, never a silent fall back to stale data | L | planned | Needs owner | With a fixture snapshot directory, `scan` reads advisories only from it and a local test server records no request; the output states the snapshot's source, creation time, age in days and the number of lockfile copies it covers; a copy the snapshot does not cover is reported as `unknown`, never as clean; a snapshot that is missing, unreadable, malformed or older than the stated age limit exits 2 and never falls back to the registry; the default mode and its exit status are unchanged without the option; `npm test` passes offline. |
| F-10.3 | GitLab CI recipe using SARIF, with documented tier, version and identifier-mapping limits | S | planned | Needs owner | `docs/usage.md` has a GitLab CI job that runs `scan --sarif <file>` and keeps the scan's exit status as the job's result (the example never masks the status, for example by appending `or true`, and a test that reads the example shows it); a test checks that every option the example uses appears in `--help`; the page states the GitLab tier and version the SARIF report needs and the identifier-mapping limits, each with the date it was written; no workflow file in this repository changes. |
| F-10.4 | Local-only preflight command: `sca-triage preflight [dir]` reports supported input, workspace discovery and configuration problems | S | planned | | With fixture projects, `preflight` states whether a `package-lock.json` was found and whether its version (v2 or v3) is supported, lists the workspaces it discovered, and names each unreadable or malformed `package.json` or lockfile; it makes no network request (a local test server records none) and writes no file; it exits 0 when the project is supported and 2 otherwise, and never exits 1; anything it cannot determine is reported as `not checked`, never as fine; `scan`, `plan` and `fix` output and exit codes are unchanged; `npm test` passes offline. |
