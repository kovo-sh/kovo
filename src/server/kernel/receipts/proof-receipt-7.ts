import { isHttp2xx as is2xxStatus } from '../fact-graph/predicates.ts'
import {
  flattenJson,
  routeFamily,
  stepMayReadState,
  stepMutatesState,
} from '../../oracle-invariants.ts'
import {
  hasBracketingBaselineDelta,
  selectVerifiedPostMutationReadback,
} from '../invariants/state-witness.ts'
import {
  holdsOwnTenantOnlyVeto,
  scanTenantMarkers,
  intermediateLifecycleState,
  isCapabilityMintReadback,
  isJobOrHandleStub,
} from '../../v8-oracle-families.ts'
import { isCrossTenantClass } from '../support/conversion-guards.ts'
import type { ProofReceipt } from './proof-receipt-1.ts'
import {
  type ReceiptTranscriptEntry,
  normalizePath,
  routeOf,
  parseStepJson,
  stepJsonUnread,
} from './proof-receipt-2.ts'
import { hostOrderRanks } from './proof-receipt-4.ts'

/**
 * C1: the receipt's TARGET probe (mutating 2xx probe, else the 2xx probe on the target path, else the first
 * 2xx probe) is a stub cleared only by a verified post-mutation readback on its own tree or a pre-probe baseline delta.
 */
export function isUnverifiedTargetProbeStub(
  receipt: Pick<ProofReceipt, 'vulnClass' | 'target'>,
  cited: readonly ReceiptTranscriptEntry[],
): boolean {
  const ok = cited.filter(e => e.step.arm === 'probe' && is2xxStatus(e.step.status)),
    targetPath = normalizePath(receipt.target.pathAndQuery)
  const target =
    ok.find(e => stepMutatesState(e.step)) ??
    ok.find(e => targetPath !== '' && routeOf(e.step) === targetPath) ??
    ok[0]
  const hasBody = (e: ReceiptTranscriptEntry): boolean =>
      e.step.json !== undefined ||
      (typeof e.step.body === 'string' && e.step.body.trim().length > 0),
    isJobStub = (e: ReceiptTranscriptEntry): boolean =>
      isJobOrHandleStub(
        e.step.json,
        e.step.body,
        e.step.status,
        e.step.method,
        e.step.route ?? e.step.pathAndQuery,
      )
  if (
    !target ||
    (!isJobStub(target) &&
      !stepJsonUnread(target.step) && // c60-493357b3d5: no single reading never clears the stub veto
      !(
        /^(?:POST|PUT)$/i.test(target.step.method) &&
        intermediateLifecycleState(parseStepJson(target.step), target.step.status).state !== null
      ))
  )
    return false
  const ranks = hostOrderRanks(cited),
    sealed = cited.every(e => ranks.has(e)) // C60: never mixed
  const hydrated = new Map(
    cited.map((e, idx) => [e.exchangeId, { ...e, timestampMs: sealed ? ranks.get(e)! : idx }]),
  )
  const probeTenants = new Set(
      [
        target.step.actor.tenant?.toLowerCase(),
        ...(target.step.actor.tenants ?? []).map(t => t.toLowerCase()),
      ].filter((t): t is string => Boolean(t)),
    ),
    ownTenantOnly = (e: ReceiptTranscriptEntry): boolean =>
      probeTenants.size > 0 &&
      holdsOwnTenantOnlyVeto(scanTenantMarkers(e.step.json, e.step.body, false, probeTenants), t =>
        probeTenants.has(t),
      )
  const termHyd = hydrated.get(target.exchangeId)!,
    tf = routeFamily(routeOf(target.step)),
    sameTree = (e: ReceiptTranscriptEntry): boolean => {
      const f = routeFamily(routeOf(e.step))
      return f !== '' && tf !== '' && (f === tf || f.startsWith(`${tf}/`) || tf.startsWith(`${f}/`))
    }
  const isRbStub = (e: ReceiptTranscriptEntry & { timestampMs: number }): boolean => {
    if (
      isJobStub(e) ||
      isCapabilityMintReadback(
        e.step,
        cited.map(c => c.step),
      )
    )
      return true
    if (stepJsonUnread(e.step)) return true // c60-493357b3d5: an unread readback never verifies
    const pre = [...hydrated.values()].reverse().find(
        p =>
          p.exchangeId !== e.exchangeId &&
          p.timestampMs < termHyd.timestampMs &&
          is2xxStatus(p.step.status) &&
          // veto: an `unknown` effect may have written, so it stays the latest baseline (never skipped for an older read)
          stepMayReadState(p.step) &&
          routeOf(p.step) === routeOf(e.step),
      ),
      pj = pre ? parseStepJson(pre.step) : undefined
    if (pre && stepJsonUnread(pre.step)) return true // ...nor does one against an unread baseline
    const lc = intermediateLifecycleState(
      parseStepJson(e.step),
      e.step.status,
      pj && typeof pj === 'object' ? flattenJson(pj) : new Map(),
      pj, // raw: the flat map drops every leaf past the walk ceiling
    )
    return Boolean(lc.state && !lc.existingMutated)
  }
  const later = [...hydrated.values()]
    .filter(
      e =>
        e.exchangeId !== target.exchangeId &&
        e.timestampMs > termHyd.timestampMs &&
        (sameTree(e) || hasBracketingBaselineDelta(e, termHyd, hydrated)),
    )
    .map(e => e.exchangeId)
  return !selectVerifiedPostMutationReadback(
    later,
    termHyd,
    hydrated,
    isCrossTenantClass(receipt.vulnClass),
    ownTenantOnly,
    hasBody,
    e => hasBody(e) && isRbStub(e),
  ).postMutRb
}
