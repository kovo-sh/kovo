/**
 * KU-4: the `exported_artifact_read` capsule fields (`kis-causal-capsule.ts`, kept under its file budget): every arm a
 * string id, a host-minted string canary, a tagged target custody and the host-declared other writes. Any other shape
 * is refused.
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

/** An `exported_artifact_read` family body (its `family` tag and premises are the shared gate's). */
export function isExportedArtifactRound(v: Record<string, unknown>): boolean {
  const c = v.canary
  const t = v.target
  return (
    ARMS.every(k => isStr(v[k])) &&
    isRec(c) &&
    isStr(c.mintId) &&
    isStr(c.alphabet) &&
    typeof c.length === 'number' &&
    isStr(c.value) &&
    isRec(t) &&
    (t.kind === 'sub_capability' || (t.kind === 'anon_index' && isStr(t.index))) &&
    isStrList(v.otherWrites)
  )
}
