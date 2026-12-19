/**
 * V10-P2 cross-tenant canary-taint oracle entry (C95-S4 strangler split; pure, fail-closed): `evaluateTenancyCanary`
 * and the `canaryCore` shell piping Stage 1 (`admitTenancyClaim`) -> Stage 2 (`verifyProbeAndBaseline`) -> Stage 3
 * (`settleTenancyControls`); the first stage to reject settles the verdict.
 */
import { evaluateSecondaryFkWrite } from './tenancy-secondary-fk.ts'
import { buildOracleFactGraph } from './tenancy-visibility.ts'
import { priorRunGrantVeto } from './tenancy-prior-grant-scope.ts'
import { sanitizedSubsetVeto } from './tenancy-sanitized-subset.ts'
import { assessDerivedCopy } from './tenancy-derived-copy.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { TenancyCanaryInput } from '../support/tenancy-types.ts'
import { originQuiesceReject } from '../support/tenancy-window-soundness.ts'
import {
  isCanonicalUnfilteredCollectionRead,
  isCanonicalUnfilteredReadSingle,
  rejectVerdict,
  type TenancyCanaryVerdict,
} from './tenancy-canary-primitives.ts'
import { admitTenancyClaim } from './tenancy-canary-admission.ts'
import { verifyProbeAndBaseline } from './tenancy-canary-probe.ts'
import { settleTenancyControls } from './tenancy-canary-settlement.ts'

function assertNeverStage(stage: never): never {
  throw new Error(`tenancy-canary: unhandled stage outcome ${JSON.stringify(stage)}`)
}

export function evaluateTenancyCanary(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const dc = input?.mode === 'derived_copy' // C56-M7B: its own oracle, never canaryCore
  const v = dc ? assessDerivedCopy(input) : sanitizedSubsetVeto(input, canaryCore(input))
  return priorRunGrantVeto(input, v, v.evidence.victimTenant, { interveningShareFree: false })
}

function canaryCore(input: TenancyCanaryInput): TenancyCanaryVerdict {
  if (!input || typeof input !== 'object')
    return rejectVerdict('unknown', 'invalid_input', 'structured input required')
  const mode = input.mode
  if (mode !== 'read' && mode !== 'write' && mode !== 'delete' && mode !== 'secondary_fk_write') {
    return rejectVerdict('unknown', 'invalid_mode', `bad mode "${String(mode)}"`)
  }
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger))
    return rejectVerdict(mode, 'missing_required_evidence', 'probe and ledger required')
  const quiesce = originQuiesceReject(input.originQuiesceProof, mode)
  if (quiesce) return rejectVerdict(mode, quiesce, 'origin not quiesced over the proof window')
  const probe = input.probeExchange
  const probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  if (mode === 'secondary_fk_write') {
    return evaluateSecondaryFkWrite(input, probeFact0, {
      isCanonicalSingle: isCanonicalUnfilteredReadSingle,
      isCanonicalPair: isCanonicalUnfilteredCollectionRead,
    })
  }
  const admitted = admitTenancyClaim(input, mode, probeFact0)
  switch (admitted.kind) {
    case 'rejected':
      return admitted.verdict
    case 'unauth':
    case 'peer':
    case 'cross_tenant_seed':
    case 'cross_tenant_baseline': {
      const probed = verifyProbeAndBaseline(admitted)
      switch (probed.kind) {
        case 'rejected':
          return probed.verdict
        case 'unauth':
        case 'peer':
        case 'cross_tenant_seed':
        case 'cross_tenant_baseline':
          return settleTenancyControls(probed)
        default:
          return assertNeverStage(probed)
      }
    }
    default:
      return assertNeverStage(admitted)
  }
}
