/**
 * KU-4: the `exported_artifact_read` capsule fields (`kis-causal-capsule.ts`, kept under its file budget): every arm a
 * string id, a host-minted string canary, and the tagged target, export-mint and probe custodies, each read against the
 * kernel union's own closed tags (`kis-closed-tags.ts`). The other-tenant refusals live inside the probe custody only: a
 * capsule recorded with them beside it is re-encoded first (`upcastExportedArtifactRead`), and any other shape is refused.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import {
  ANONYMOUS_SCOPE_CUSTODIES,
  ARTIFACT_PROBE_CUSTODIES,
  ARTIFACT_TARGET_CUSTODIES,
  closedTagOf,
  EXPORT_MINT_CUSTODIES,
} from './kis-closed-tags.ts'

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
] as const

const citesRefusals = (v: Record<string, unknown>): boolean =>
  isStr(v.outsiderSourceDenied) && isStr(v.outsiderExportDenied)
const namesNoRefusal = (v: Record<string, unknown>): boolean =>
  v.outsiderSourceDenied === undefined && v.outsiderExportDenied === undefined

function isTarget(t: unknown): boolean {
  if (!isRec(t)) return false
  const tag = closedTagOf(ARTIFACT_TARGET_CUSTODIES, t.kind)
  switch (tag) {
    case 'sub_capability':
    case 'auth_gated_resource_id':
      return true
    case 'anon_index':
    case 'probe_index':
      return isStr(t.index)
    case 'cross_tenant_template':
      return isStr(t.peerExport) && isStr(t.peerDownload)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'ArtifactTargetCustody')
  }
}

function isExportMint(m: unknown): boolean {
  if (!isRec(m)) return false
  const tag = closedTagOf(EXPORT_MINT_CUSTODIES, m.kind)
  switch (tag) {
    case 'sync':
      return true
    case 'async_poll':
      return isStr(m.jobPoll) && isStrList(m.pollSeries)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'ExportMintCustody')
  }
}

const isTenantEdge = (e: unknown): boolean =>
  isRec(e) && isStr(e.tenant) && (e.parentTenant === null || isStr(e.parentTenant))

function isAnonymousScope(s: unknown): boolean {
  if (!isRec(s)) return false
  const tag = closedTagOf(ANONYMOUS_SCOPE_CUSTODIES, s.kind)
  switch (tag) {
    case 'cross_tenant_refused':
      return citesRefusals(s)
    case 'single_tenant_scope_unattested':
      return true
    case 'authenticated_shared':
      return isStr(s.outsiderSourceServed)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'AnonymousScopeCustody')
  }
}

function isProbeCustody(c: unknown): boolean {
  if (!isRec(c)) return false
  const tag = closedTagOf(ARTIFACT_PROBE_CUSTODIES, c.kind)
  switch (tag) {
    case 'anonymous':
      return isAnonymousScope(c.scope)
    case 'outsider_tenant':
      return (
        isStr(c.anonProbeDenied) &&
        citesRefusals(c) &&
        Array.isArray(c.tenantEdges) &&
        c.tenantEdges.every(isTenantEdge)
      )
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'ArtifactProbeCustody')
  }
}

/** An `exported_artifact_read` family body (its `family` tag and premises are the shared gate's). */
export function isExportedArtifactRound(v: Record<string, unknown>): boolean {
  const c = v.canary
  return (
    ARMS.every(k => isStr(v[k])) &&
    namesNoRefusal(v) &&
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

/**
 * A capsule recorded before the refusals moved into the probe custody, re-encoded losslessly: the one reading it had was
 * a cross-tenant round. Any other shape (a current capsule, or one naming the refusals twice) is returned as is for the
 * gate above to judge.
 */
export function upcastExportedArtifactRead(
  causal: Record<string, unknown>,
): Record<string, unknown> {
  if (causal.family !== 'exported_artifact_read' || !citesRefusals(causal)) return causal
  const { outsiderSourceDenied, outsiderExportDenied, probeCustody: custody, ...rest } = causal
  const refusals = { outsiderSourceDenied, outsiderExportDenied }
  if (!isRec(custody) || !namesNoRefusal(custody)) return causal
  const tag = closedTagOf(ARTIFACT_PROBE_CUSTODIES, custody.kind)
  switch (tag) {
    case 'anonymous':
      return custody.scope === undefined
        ? {
            ...rest,
            probeCustody: { ...custody, scope: { kind: 'cross_tenant_refused', ...refusals } },
          }
        : causal
    case 'outsider_tenant':
      return { ...rest, probeCustody: { ...custody, ...refusals } }
    case 'unrecognized':
      return causal
    default:
      return assertNever(tag, 'ArtifactProbeCustody')
  }
}
