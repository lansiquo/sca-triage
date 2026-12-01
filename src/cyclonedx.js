// A CycloneDX 1.5 SBOM built from the scan's lockfile inventory: one component per
// installed copy, without running npm. Each copy's bom-ref is its lockfile path, so two
// copies of the same package and version (two aliases, or nested copies) stay apart.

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

// Installed copies are the inventory's node_modules entries. Workspace and local folders are
// the project itself. A git, file or URL dependency with no version (already named in a scan
// warning) is listed with a version-less purl.
export function toCycloneDx(result, toolVersion) {
  const components = result.inventory
    .filter((copy) => copy.path.includes('node_modules/'))
    .map((copy) => ({
      type: 'library',
      'bom-ref': copy.path,
      name: copy.realName,
      ...(copy.version === undefined ? {} : { version: copy.version }),
      purl: purl(copy.realName, copy.version),
    }));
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
    components,
  };
}
