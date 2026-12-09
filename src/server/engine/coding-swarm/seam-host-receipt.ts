/**
 * Direct `FindingSink` persistence of a coding prove host 2-round confirmation that `verify_finding` cannot re-settle
 * from cited exchanges (Bitter-Lesson Purge #3 Lens 02). Terminal script-only classes — `file_boundary` (raw-wire path
 * traversal / archive slip) and `auth_state_machine` (account takeover) — have no `verify_finding` oracle: the prove
 * host's untouched confirmation kernel already confirmed BOTH isolated rounds over host-recorded fact-log exchanges,
 * so this projects that receipt onto the run's one persistence authority. It never adjudicates and never mints a
 * verdict: the prove host kernel's own `confirmed` is relayed verbatim, and a receipt the kernel did not confirm or whose
 * decisive target exchange is not in the run fact log fails closed (`null`).
 */
import { httpMethods, type HttpMethod } from '../../../domain.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import {
  buildConfirmedProbeReplaySpec,
  calibratedConfirmedSeverity,
  kernelCustodyReceiptRow,
} from '../../verify/confirmed-finding-copy.ts'
import type { ConfirmedFindingRef, FindingSink } from '../../verify/finding-sink.ts'
import { agentProofAttribution } from '../../verify/inline/exec-verify-finding-identity.ts'

/** One host-confirmed prove receipt, as the seam kernel port hands it over (host facts only, no worker prose). */
export interface HostConfirmedProofReceipt {
  /** Canonical prove route (`file_boundary`, `auth_state_machine`). */
  readonly oracle: string
  /** The route's kernel vulnClass (`path_traversal`, `auth_bypass`): the persisted finding's class. */
  readonly vulnClass: string
  /** The prove host kernel's own 2-round verdict, relayed verbatim (never minted here); `false` fails closed. */
  readonly confirmed: boolean
  /** Kernel confirmation code of the confirming round. */
  readonly reasonCode: string
  /** Host exchange ids both confirming rounds cited (fact-log ids). */
  readonly exchangeIds: readonly string[]
  /** The decisive probe exchange of the confirming round (null: the last cited exchange is the target). */
  readonly probeExchangeId: string | null
  readonly hypothesis?: string
}

export type PersistHostConfirmedReceipt = (
  receipt: HostConfirmedProofReceipt,
) => ConfirmedFindingRef | null

/** Bind the run's `FindingSink`, fact log and secrets into the seam's direct host-receipt persistence port. */
export function bindHostReceiptPersistence(deps: {
  readonly sink: FindingSink
  readonly factLog: HostFactLog
  readonly secrets: readonly NamedSecret[]
}): PersistHostConfirmedReceipt {
  return receipt => persistHostConfirmedReceipt(deps, receipt)
}

function persistHostConfirmedReceipt(
  deps: {
    readonly sink: FindingSink
    readonly factLog: HostFactLog
    readonly secrets: readonly NamedSecret[]
  },
  r: HostConfirmedProofReceipt,
): ConfirmedFindingRef | null {
  if (!r.confirmed) return null
  const secrets = [...deps.secrets]
  const recorded = deps.factLog.orderedExchanges(r.exchangeIds)
  const target =
    (r.probeExchangeId ? deps.factLog.getExchange(r.probeExchangeId) : undefined) ?? recorded.at(-1)
  if (!target) return null
  const exchangeIds = [...new Set(recorded.map(f => f.exchangeId))]
  const { origin, pathAndQuery } = target
  const upper = target.method.toUpperCase()
  // Kernel-recorded wire verbs outside the replay-spec vocabulary fail closed (never re-labelled as another verb).
  if (!(httpMethods as readonly string[]).includes(upper)) return null
  const method = upper as HttpMethod
  const attribution = agentProofAttribution(r.vulnClass)
  const reason = redact(
    `Confirmed by the coding prove host kernel (${r.oracle}) in 2 isolated rounds: ${r.reasonCode}`,
    secrets,
  )
  const title = redact(
    r.hypothesis?.trim() || `${attribution.label} on ${method} ${pathAndQuery.split('?')[0]}`,
    secrets,
  )
  const receipt = kernelCustodyReceiptRow({
    vulnClass: r.vulnClass,
    target: { origin, method, pathAndQuery },
    exchangeIds,
    confirmed: r.confirmed,
    rule: `coding_prove:${r.oracle}`,
    reason,
    observed: r.reasonCode,
  })
  const replaySpec = buildConfirmedProbeReplaySpec({
    origin,
    method,
    pathAndQuery,
    stepDescription: `${method} ${pathAndQuery} (${r.oracle})`,
    title,
    category: attribution.category,
    cwe: attribution.cwe,
    severity: calibratedConfirmedSeverity({
      vulnClass: r.vulnClass,
      method,
      receipt,
      hostCustody: true,
    }),
    severityRationale: `Confirmed 2x by the coding prove host confirmation kernel (${r.oracle}).`,
    impact: attribution.impact || reason,
    remediation: attribution.remediation,
    recheckInstructions: `Re-run the stored proof script (kovo.prove ${r.oracle}) for two isolated host rounds.`,
  })
  return deps.sink.confirm({
    kind: 'kernel',
    origin,
    method,
    path: pathAndQuery,
    vulnClass: r.vulnClass,
    sourceOrigins: [...new Set([origin, ...recorded.map(f => f.origin)])],
    receipt,
    artifact: {
      title: `coding prove host · ${r.oracle} · ${method} ${pathAndQuery}`,
      payload: { oracle: r.oracle, vulnClass: r.vulnClass, reasonCode: r.reasonCode, exchangeIds },
    },
    replaySpec,
    finding: {
      title,
      status: 'confirmed',
      severity: replaySpec.severity,
      reason,
      remediation: replaySpec.remediation,
      impact: replaySpec.impact,
      recheck: replaySpec.recheckInstructions,
      category: attribution.category,
      cwe: attribution.cwe,
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      verification: reason,
      exchangeIds,
    },
  })
}
