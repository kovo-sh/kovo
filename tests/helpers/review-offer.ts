/** Shared inputs of Tier 2 review tests: the host premise of an access-control write, both citation roles, no sensor. */
import type {
  SealedEffectSource,
  ThinWireSettlement,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { CaseBody } from '../../src/server/verify/policy-corroboration/blindness.ts'
import type {
  SpanClaimFinding,
  SpanClaimProbe,
} from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { FactCheckToolContext } from '../../src/server/verify/policy-corroboration/fact-check-tools.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type {
  PinnedRepo,
  SpanCitation,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import type { VerdictOffer } from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  CITATION_ROLES,
  type ReviewPremise,
  type RoledCitation,
} from '../../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { LabelPermutation } from '../../src/server/verify/policy-corroboration/verdict.ts'

export const WRITE_PREMISE: ReviewPremise = {
  operation: { kind: 'decoded', effect: 'write' },
  effectPlane: 'state',
  gatedCredential: 'none',
  acquittalObligation: 'operation_grant',
  conflictingDenials: [],
}

export const offerOf = (
  labels: LabelPermutation,
  premise: ReviewPremise = WRITE_PREMISE,
): VerdictOffer => ({
  labels,
  timelineCount: 0,
  omittedCount: 0,
  writtenRecordOwner: 'not_settled_as_actor',
  ...premise,
})

/** One span cited for both sides: a check on this path that is misapplied. */
export const bothRoles = (cite: SpanCitation): RoledCitation[] =>
  CITATION_ROLES.map(role => ({ ...cite, role }))

/** A run no DB / OS sensor is bound to. */
export const WIRE_ONLY: SealedEffectSource = { runId: 'run', port: { kind: 'wire_only' } }

/** SYNTHETIC: one served read with no body, for a check whose claims are about the source. */
export const BARE_PROBE: SpanClaimProbe = {
  operation: 'GET /search',
  actor: { persona: 'P1', tenant: 'T1' },
  counterparty: 'none',
  method: 'GET',
  path: '/search',
  status: 200,
  party: { persona: 'P1', tenant: 'T1' },
  fork: 'live_target',
  provedFork: 'live_target',
  request: { kind: 'none' },
  response: { kind: 'none' },
  responseContentType: null,
  timeline: [],
  probedObjectDenials: [],
  probedObjectNotFound: [],
  actorIdentity: [],
  ownerIdentity: [],
  preWriteOwner: 'none',
  actorOrder: { above: [], below: [] },
  storedExecution: 'none',
  anonymousWrite: 'none',
  credentialSignIn: 'none',
  mintedCredential: 'none',
  gatedCredential: 'none',
  authorityGain: 'none',
  delivery: 'none',
  hostMints: [],
}

/** The read context of a fact check whose scripted model reads nothing: no repository is ever opened. */
export const NOTHING_READ = (): FactCheckToolContext => ({
  repo: {} as PinnedRepo,
  liveness: LEXICAL_SPAN_LIVENESS,
  probe: BARE_PROBE,
})

/** SYNTHETIC: what a read served, and a check's report that quotes the restricted field in it. */
export const SERVED_RECORD: CaseBody = {
  kind: 'full',
  text: '{"owner":"bea","phone":"555-0100"}',
}
export const QUOTES_RECORD = {
  kind: 'consistent',
  disclosedDataQuote: '"phone":"555-0100"',
} as const satisfies SpanClaimFinding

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
