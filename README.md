# sca-triage

**Rank npm vulnerabilities by severity and whether your code loads the package.**

[![npm](https://img.shields.io/npm/v/sca-triage)](https://www.npmjs.com/package/sca-triage)
[![CI](https://img.shields.io/github/actions/workflow/status/lansiquo/sca-triage/ci.yml?branch=main)](https://github.com/lansiquo/sca-triage/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/npm/l/sca-triage)](https://github.com/lansiquo/sca-triage/blob/main/LICENSE)

`npm audit` lists everything. sca-triage ranks it:

- **Reachability-aware.** A high or critical advisory in a package your code loads is P1; not loaded, P2.
- **Smallest safe upgrade.** `fix` picks the least change that clears each advisory.
- **Proven by your tests.** It runs `npm test` before and after, and saves an evidence report.

On OWASP NodeGoat: 1,479 packages, 180 vulnerable, **12 to fix now**.

## Quick start

```bash
npx sca-triage scan .   # ranked findings
npx sca-triage plan .   # preview upgrades (changes nothing)
npx sca-triage fix .    # upgrade, test, rescan
```

Needs Node.js 20+ and a `package-lock.json`. No dependencies.

```text
sca-triage scan [dir] [--json] [--markdown <file>] [--fail-on P1|P2|P3|none]
sca-triage plan [dir] [--min-priority P1|P2|P3] [--allow-major]
sca-triage fix  [dir] [--min-priority P1|P2|P3] [--allow-major] [--evidence <dir>] [--no-tests]
sca-triage --version
```

## GitHub Action

```yaml
- uses: lansiquo/sca-triage@v1
  with:
    fail-on: P1   # P1, P2, P3 or none
```

## Priorities

| | When | Do |
|---|---|---|
| **P1** | High or critical, loaded | Fix now |
| **P2** | High or critical, not loaded; or moderate, loaded | Schedule |
| **P3** | Everything else | Routine upgrades |

**Loaded** means your code loads the package directly or through a dependency, or the scan could not rule that out because it could not read everything (the finding says what it could not read). So an unreadable file can raise a package to P1 or P2, never hide it. Reachability only lowers priority. It never hides a finding.

## Safety

- `scan` and `plan` write only the report files you name (`--markdown`, `--sbom`, `--vex` and any other output option `--help` lists; an existing file at that path is overwritten) and change nothing else. `fix` edits your project and runs its `npm test` with your permissions: run it on a clean git tree, and only on projects you trust.
- Installs run with `--ignore-scripts`.
- Zero findings means none known today, not a certification.

## Docs

[Usage](https://github.com/lansiquo/sca-triage/blob/main/docs/usage.md) · [NodeGoat walkthrough](https://github.com/lansiquo/sca-triage/blob/main/docs/example-nodegoat.md) · [Security](https://github.com/lansiquo/sca-triage/blob/main/SECURITY.md) · [Changelog](https://github.com/lansiquo/sca-triage/blob/main/CHANGELOG.md)

MIT · by [Robin Lansiquot](https://dotrobin.dev)
