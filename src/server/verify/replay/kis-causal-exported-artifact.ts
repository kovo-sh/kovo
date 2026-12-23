/**
 * KU-4: the `exported_artifact_read` capsule fields (`kis-causal-capsule.ts`, kept under its file budget): every arm a
 * string id, a host-minted string canary, a tagged target custody, a tagged export mint (a queued job's string poll
 * series) and a tagged probe custody (an outsider's string replay id and tenant edges), and the host-declared other
 * writes. Any other shape (a pre-S1-C capsule without the mint / probe custody tags included) is refused.
 */
const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isStr = (v: unknown): v is string => typeof v === 'string'
const isStrList = (v: unknown): boolean => Array.isArray(v) && v.every(isStr)

const ARMS = [
  'plant',
  'sourceReadBefore',
  'exportTrigger',
  'sourceReadAfter',
  'probe',
  'anonPlantDenied',
  'anonExportDenied',
  'anonSourceDenied',
  'anonSourceDeniedAfter',
  'outsiderSourceDenied',
  'outsiderExportDenied',
] as const

const isTarget = (t: unknown): boolean =>
  isRec(t) &&
  (t.kind === 'sub_capability' ||
    t.kind === 'auth_gated_resource_id' ||
    ((t.kind === 'anon_index' || t.kind === 'probe_index') && isStr(t.index)))
const isExportMint = (m: unknown): boolean =>
  isRec(m) &&
  (m.kind === 'sync' || (m.kind === 'async_poll' && isStr(m.jobPoll) && isStrList(m.pollSeries)))
const isTenantEdge = (e: unknown): boolean =>
  isRec(e) && isStr(e.tenant) && (e.parentTenant === null || isStr(e.parentTenant))
const isProbeCustody = (c: unknown): boolean =>
  isRec(c) &&
  (c.kind === 'anonymous' ||
    (c.kind === 'outsider_tenant' &&
      isStr(c.anonProbeDenied) &&
      Array.isArray(c.tenantEdges) &&
      c.tenantEdges.every(isTenantEdge)))

/** An `exported_artifact_read` family body (its `family` tag and premises are the shared gate's). */
export function isExportedArtifactRound(v: Record<string, unknown>): boolean {
  const c = v.canary
  return (
    ARMS.every(k => isStr(v[k])) &&
    isRec(c) &&
    isStr(c.mintId) &&
    isStr(c.alphabet) &&
    typeof c.length === 'number' &&
    isStr(c.value) &&
    isTarget(v.target) &&
    isExportMint(v.exportMint) &&
    isProbeCustody(v.probeCustody) &&
    isStrList(v.otherWrites)
  )
}
