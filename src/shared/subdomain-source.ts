/**
 * Canonical `project_assets.source` provenance stamped by the automated subdomain classifier writers
 * (`server/discovery/surface/subdomain-discovery*.ts`). One copy shared by discovery scope ranking, storage asset
 * reclassification (`server/storage/store-projects-classification.ts`) and the Inventory tab's Source label so the
 * layers cannot drift.
 */
const AUTOMATED_SUBDOMAIN_SOURCES: ReadonlySet<string> = new Set([
  'subdomain_discovery',
  'phase0_ct_discovery',
  'phase0_subdomain_discovery',
])

/** True when `source` was written by an automated subdomain classifier (CT log / subdomain discovery). */
export function isDiscoveredSubdomainSource(source?: string): boolean {
  return source !== undefined && AUTOMATED_SUBDOMAIN_SOURCES.has(source)
}
