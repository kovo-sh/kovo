/**
 * Which `tenancy_canary` control path a confirmed cell took, observed from the run's persisted Kernel-Input Snapshots
 * (KIS) by pure replay against the UNTOUCHED kernel: no module-load hook, no kernel edit, no source rewriting.
 *
 * Each confirmed tenancy capsule is replayed twice (an all-interim Arm-Identity W1 capsule first reads as the
 * identity-less input the live kernel judged, `asLiveInterimCapsule`; any other capsule replays as recorded):
 *   factual         the capsule as recorded; must reproduce the recorded confirmation (else the capsule drifted: throw)
 *   counterfactual  every third-tenant fact (neither the verdict's victim nor attacker tenant, not anonymous) loses its
 *                   host-attested credential fingerprint, which conservation needs to credit a third-tenant replay
 *                   (strict denied-control selection keys on the tenant, never on the fingerprint)
 * A confirmation whose cited control survives the counterfactual unchanged never depended on conservation
 * (`strict-fallback`); a cited control that changes (or a confirmation that disappears) was conservation's credit.
 */
import { createKernel } from '../../../src/server/kernel/index.ts'
import type { KernelInputSnapshotRow } from '../../../src/server/store.ts'
import {
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisExchangeResolver } from '../../../src/server/verify/replay/kis-v3-store-codec.ts'
import { parseKernelInputSnapshot } from '../kis-inline-read.ts'
import { asLiveInterimCapsule } from '../kis-interim-arm-identity.ts'
import { judgeRecordedTenancy } from '../recorded-tenancy-round.ts'

export type ControlPath = 'conservation' | 'strict-fallback'

export interface TenancyKisObservation {
  /** `tenancy_canary` capsules the run persisted (one per settled round that reached the kernel). */
  readonly capsules: number
  /** Control path of the run's last confirmed capsule (`null`: no confirmed capsule). */
  readonly path: ControlPath | null
}

const kernel = createKernel()

const replay = (s: KernelInputSnapshotV1) =>
  judgeRecordedTenancy(hydrateTenancyCanaryInput(s))

/** The capsule with every third-tenant fact's credential fingerprint removed (conservation cannot credit it). */
function withoutThirdTenantFingerprints(
  s: KernelInputSnapshotV1,
  victim: string | null,
  attacker: string | null,
): KernelInputSnapshotV1 {
  const third = (t: string | null, anon: boolean | undefined) =>
    t !== null && t !== victim && t !== attacker && anon !== true
  const facts = s.facts.map(f =>
    third(f.actorTenant, f.isAnonymous) ? { ...f, credentialFingerprint: null } : f,
  )
  return { ...s, facts } as KernelInputSnapshotV1
}

function controlPathOf(recorded: KernelInputSnapshotV1, capsuleId: string): ControlPath {
  const s = asLiveInterimCapsule(recorded)
  const factual = replay(s)
  if (!factual.confirmed)
    throw new Error(`KIS ${capsuleId}: replay no longer confirms (${factual.rejectedBy})`)
  const {
    victimTenant: ownerTenant,
    attackerTenant: callerTenant,
    controlExchangeId,
  } = factual.evidence
  const counterfactual = replay(withoutThirdTenantFingerprints(s, ownerTenant, callerTenant))
  return counterfactual.confirmed && counterfactual.evidence.controlExchangeId === controlExchangeId
    ? 'strict-fallback'
    : 'conservation'
}

/**
 * Observe one run's tenancy control path from its KIS rows, `kis-cas/v3` references hydrated by the run's
 * `kis_exchanges` resolver (fails closed on an unparseable capsule).
 */
export function observeTenancyControlPath(
  rows: readonly KernelInputSnapshotRow[],
  exchanges: KisExchangeResolver,
): TenancyKisObservation {
  const tenancy = rows.filter(r => r.oracle === 'tenancy_canary')
  let path: ControlPath | null = null
  for (const row of tenancy) {
    const snapshot = parseKernelInputSnapshot(row.snapshotJson, exchanges)
    if (snapshot === null) throw new Error(`KIS ${row.id}: unparseable tenancy capsule`)
    if (row.outcome === 'confirmed') path = controlPathOf(snapshot, row.id)
  }
  return { capsules: tenancy.length, path }
}
