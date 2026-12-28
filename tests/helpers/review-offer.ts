/** Shared inputs of Tier 2 review tests: the host premise of an access-control write, both citation roles, no sensor. */
import type {
  SealedEffectSource,
  ThinWireSettlement,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { SpanCitation } from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import type { VerdictOffer } from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  CITATION_ROLES,
  type ReviewPremise,
  type RoledCitation,
} from '../../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { LabelPermutation } from '../../src/server/verify/policy-corroboration/verdict.ts'

export const WRITE_PREMISE: ReviewPremise = {
  scope: 'access_control',
  operation: { kind: 'decoded', effect: 'write' },
  conflictingDenials: [],
}

export const offerOf = (
  labels: LabelPermutation,
  premise: ReviewPremise = WRITE_PREMISE,
): VerdictOffer => ({ labels, ...premise })

/** One span cited for both sides: a check on this path that is misapplied. */
export const bothRoles = (cite: SpanCitation): RoledCitation[] =>
  CITATION_ROLES.map(role => ({ ...cite, role }))

/** A run no DB / OS sensor is bound to. */
export const WIRE_ONLY: SealedEffectSource = { runId: 'run', port: { kind: 'wire_only' } }

/** A settled live effect (a whole served read). */
export const LIVE_EFFECT: ThinWireSettlement = {
  kind: 'live_effect',
  effect: {
    kind: 'disclosure',
    probeExchangeId: 'p',
    bearing: { kind: 'principal', mint: 'none' },
    carrier: { kind: 'decoded_leaves', leafCount: 1 },
  },
  bearing: 'wire_only',
}

/** SYNTHETIC: a DB sensor that bracketed every write probe cleanly and saw it change one row. */
export const SENSOR_SAW_MUTATION: SealedEffectSource = {
  runId: 'run',
  port: {
    kind: 'bound',
    effectForProbe: (_runId, probeExchangeId) => ({
      kind: 'db_row_mutation',
      probeExchangeId,
      plane: 'db_row',
      custody: 'bracketed_clean',
      captureIntegrity: 'complete',
      attestationSha256: 'd'.repeat(64),
      table: 'synthetic',
      rowKeyDigest: 'k',
      changedColumns: ['c'],
    }),
  },
}

export { NO_SOURCE_FACTS } from '../fixtures/c111-open-by-design/no-source-facts.ts'
