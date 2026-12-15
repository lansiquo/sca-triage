# Security

## Untrusted input

`sca-triage` treats the scanned project and registry responses as untrusted:

- **Registry:** `https://` only, except plain `http://` to `localhost`, `127.0.0.1` or `[::1]`; `SCA_TRIAGE_REGISTRY` URLs can't contain credentials. A malformed response, including an advisory without a version range or valid severity, or a response with a repeated key at any depth, stops the scan with exit code 2. An unparseable range counts as vulnerable, with a warning.
- **Lockfiles:** malformed v2/v3 inventories (including a flag such as `dev` that isn't `true` or `false`, a package `name` or `version` that is empty or has characters outside printable ASCII (a local folder package's own name may contain spaces), or a folder path with invisible characters), missing required dependencies, unsupported paths and entries whose name or version doesn't match their registry tarball fail the scan; they never become an empty or clean result.
- **Malicious-package advisories:** `--malicious-advisories` files are untrusted too. A symbolic link in the folder, a file over 2 MB, text that isn't UTF-8, invalid JSON, a repeated key, nesting deeper than 64 levels or a record that isn't OSV stops the scan with exit code 2. A range the tool can't read counts as a match, with a warning. Advisory text is escaped like package names.
- **Reports:** untrusted names and paths are escaped in Markdown, and terminal control characters are replaced in console output.
- **Fix plans:** dependency types and alias identities are preserved. Overrides keep existing rules and are checked against every installed copy they reach before anything changes; an upgrade that would change other copies is listed for a manual upgrade instead. After installing, `fix` checks the lockfile and rolls back if npm installed anything other than the plan. Unconfirmed candidate targets are excluded from automatic fixes.
- **npm:** `fix` installs with `--ignore-scripts`, always uses the system `git` (a project's `.npmrc` can't substitute another program), and refuses any npm argument that isn't a plain package name, version or path. npm still reads the project's `.npmrc` for registry and auth settings, so run `fix` only on projects you trust.
- **GitHub Action:** workflow commands are stopped while the scan prints, so names from the scanned project can't add annotations or other commands to the log.
- **Source scanning:** symlinks are followed only inside the project, a file the project's code loads by a relative path is read only if it is inside the project and outside `node_modules` and `.git`, and imports are tokenized in a linear pass, including long declarations. Every file that is read is also read again as plain text, and a `require`, `import` or `from` followed by a string counts as a load even inside a comment or a string, so a misread can add a load. A file over 2 MB is not read. Evidence is deduplicated with sets.

`fix` runs the project's own `npm test` before and after upgrading, so use it only on projects whose tests you trust.

Reachability is import-level: "imported" means the code loads the package, not that the vulnerable function runs, and results reflect the advisory database at scan time. Zero findings is not a security certification.

## Reporting a vulnerability

Report issues in the tool (`bin/`, `src/`, `action.yml`) privately via GitHub's **Security** tab → **Report a vulnerability**, not in a public issue.
