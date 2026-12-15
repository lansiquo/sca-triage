// CycloneDX 1.5 documents built from a scan, without running npm.
// SBOM: one component per installed copy in the lockfile inventory, linked local packages included. Each copy's bom-ref is its
// lockfile path, so two copies of the same package and version (two aliases, or nested copies)
// stay apart.
// VEX: the scan's findings as vulnerability statements. Reachability is import-level evidence,
// so every statement is in_triage: never not_affected, which tools that read VEX act on.

import { randomUUID } from 'node:crypto';

// "pkg:npm/%40scope/name@1.0.0". Names and versions come from the lockfile, so every part
// is percent-encoded and nothing in them can change the purl's structure.
export function purl(realName, version) {
  const slash = realName.startsWith('@') ? realName.indexOf('/') : -1;
  const path = slash > 0
    ? `${encodeURIComponent(realName.slice(0, slash))}/${encodeURIComponent(realName.slice(slash + 1))}`
    : encodeURIComponent(realName);
  return `pkg:npm/${path}${version === undefined ? '' : `@${encodeURIComponent(version)}`}`;
}

// A git, file or URL dependency with no version (already named in a scan warning) is listed
// with a version-less purl.
function component({ path, realName, version }) {
  return {
    type: 'library',
    'bom-ref': path,
    name: realName,
    ...(version === undefined ? {} : { version }),
    purl: purl(realName, version),
  };
}

function document(result, toolVersion, body) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: result.scannedAt,
      tools: { components: [{ type: 'application', name: 'sca-triage', version: toolVersion }] },
      component: { type: 'application', name: result.project },
    },
    ...body,
  };
}

// Components are what the scan checks: the inventory's node_modules entries and the local packages
// they link to (a "file:" dependency). Workspaces are the project itself.
export function toCycloneDx(result, toolVersion) {
  const components = result.inventory.filter((copy) => copy.path.includes('node_modules/') || copy.local).map(component);
  return document(result, toolVersion, { components });
}

const detail = (level) =>
  `Reachability: ${level}. sca-triage's analysis is import-level, not a call graph: it shows whether ` +
  'the project loads the package, not whether the vulnerable code runs. Evidence for triage only.';

// One statement per finding and advisory, so each copy keeps its own reachability level and no
// finding is merged away. Each copy is a component with the bom-ref and purl the SBOM gives it.
export function toVex(result, toolVersion) {
  const copies = new Map(result.findings.map((f) => [f.path, component({ path: f.path, realName: f.package, version: f.version })]));
  const vulnerabilities = result.findings.flatMap((f) => f.advisories.map((a) => ({
    id: a.ghsa,
    // The URL comes from the registry: anything but a string is left out, never written as-is.
    source: { name: 'GitHub Advisory Database', ...(typeof a.url === 'string' ? { url: a.url } : {}) },
    analysis: { state: 'in_triage', detail: detail(f.reachability) },
    affects: [{ ref: f.path }],
  })));
  return document(result, toolVersion, { components: [...copies.values()], vulnerabilities });
}
