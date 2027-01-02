/**
 * `field_scope_rls` Kernel-Input Snapshot codec: the raw host facts one evaluation was judged on (the round's exchanges,
 * the owner mints and the claim of either witness), carried as the `scenario` capsule of its own family. The fact graph
 * itself is never persisted: the live settlement and the replay build it from this one input
 * ({@link fieldScopeKernelInputOf}), so both hand `evaluateFieldScopeRls` the same graph.
 *
 * The kernel reads `[redacted]` at the claimed field as the target's own mask, and compares whole texts of the arms. A
 * scrub that writes that one placeholder over two different secrets would therefore invent a mask or an equality, so
 * {@link fieldScopeDistinctRedactions} spells it as the text's fingerprint first. Pure, zero I/O.
 */
import type { BoundKernel, MintedCanaryInput, RawFactExchangeInput } from '../../kernel/index.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import { threeAlignmentBase64Cores } from '../../kernel/fact-graph/text-codecs.ts'
import type { FieldScopeRlsClaim } from '../../kernel/oracles/field-scope-rls.ts'
import type { FieldScopeMembershipClaim } from '../../kernel/support/field-scope-membership.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { mintWireSpellings } from '../coding-prove/prove-handle-subst.ts'
import { KIS_ARM_IDENTITY_SCHEMA_VERSION, kisCapturedArmIdentityOf } from './kis-arm-identity.ts'
import { isRec, isStr } from './kis-capsule-arms.ts'
import { distinctRedactionsUnder } from './kis-distinct-redactions.ts'
import type { KisScenarioCapsule, KisScenarioSnapshotV1 } from './kis-extended-capsules.ts'
import type { KisTextWork } from './kis-text-work.ts'
import type { KisCanary, KisKernelResult, KisPersona } from './kernel-input-snapshot.ts'

/** The persisted `field_scope_rls` kernel input: what its fact graph is built from, and the claim. */
export interface KisFieldScopeInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly claim: FieldScopeRlsClaim | FieldScopeMembershipClaim
}
type FieldScopeKernel = Pick<BoundKernel, 'evaluateFieldScopeRls'>
type FieldScopeVerdict = ReturnType<FieldScopeKernel['evaluateFieldScopeRls']>

/** The native kernel input of one round: the only graph construction, live and on replay. */
export function fieldScopeKernelInputOf({
  exchanges,
  mintedCanaries,
  claim,
}: KisFieldScopeInput): Parameters<FieldScopeKernel['evaluateFieldScopeRls']>[0] {
  const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries })
  return 'witness' in claim ? { graph, claim } : { graph, claim }
}

const kernelResultOf = (v: FieldScopeVerdict): KisKernelResult => ({
  confirmed: v.confirmed,
  reasonCode: v.rejectedBy,
  rejectedBy: v.rejectedBy,
  reason: v.reason,
})

/** Re-evaluate a captured round against the unchanged kernel. */
export const replayFieldScopeRound = (
  kernel: FieldScopeKernel,
  input: KisFieldScopeInput,
): KisKernelResult => kernelResultOf(kernel.evaluateFieldScopeRls(fieldScopeKernelInputOf(input)))

// ---- capture ----

/** The host decoys of a membership claim (the mask claim has none). */
const decoysOf = (claim: KisFieldScopeInput['claim']): readonly string[] =>
  'witness' in claim ? claim.witness.pairs.map(p => p.decoy) : []

const mintRecordOf = (m: MintedCanaryInput): KisCanary => ({
  value: m.value,
  purpose: 'victim_seed',
  ownerPersona: m.persona ?? 'host',
  ownerTenant: m.tenant ?? null,
  mintedInExchangeId: m.mintExchangeId ?? null,
  mintedSeq: m.mintSeq ?? null,
})
const decoyRecordOf = (value: string): KisCanary => ({
  value,
  purpose: 'membership_decoy',
  ownerPersona: 'host',
  ownerTenant: null,
  mintedInExchangeId: null,
  mintedSeq: null,
})

function personasOf(exchanges: readonly RawFactExchangeInput[]): KisPersona[] {
  const out = new Map<string, KisPersona>()
  for (const { actorPersona: handle, tenant, role } of exchanges)
    if (handle && !out.has(handle))
      out.set(handle, { handle, tenantRef: tenant ?? null, role: role ?? null })
  return [...out.values()]
}

/** One evaluation (the exact round) and its verdict as a replayable capsule; `probeId`: the exchange its verdict cites. */
export function captureFieldScopeSnapshot(
  round: KisFieldScopeInput,
  verdict: FieldScopeVerdict,
  probeId: string,
): KisScenarioSnapshotV1 {
  const { claim, mintedCanaries } = round
  const input: KisFieldScopeInput = {
    ...round,
    exchanges: round.exchanges.map(e => ({ ...e, ...kisCapturedArmIdentityOf(e) })),
  }
  const result = kernelResultOf(verdict)
  const controls =
    'witness' in claim
      ? Object.values(claim.witness.arms).filter(id => id !== probeId)
      : [claim.privilegedExchangeId]
  return {
    schemaVersion: 1,
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle: 'field_scope_rls',
    opId: null,
    outcome: result.confirmed ? 'confirmed' : 'rejected',
    reasonCode: result.reasonCode,
    failedStage: null,
    facts: [],
    personas: personasOf(round.exchanges),
    claims: {
      mode: 'witness' in claim ? claim.witness.kind : 'differential_mask',
      probe: probeId,
      controls,
      anonControls: round.exchanges
        .filter(e => isUnauthenticatedPersonaId(e.actorPersona ?? null))
        .map(e => e.exchangeId),
      transcript: round.exchanges.map(e => e.exchangeId),
    },
    canaries: [...mintedCanaries.map(mintRecordOf), ...decoysOf(claim).map(decoyRecordOf)],
    policyPremise: null,
    verdict: result,
    scenario: { family: 'field_scope_rls', input },
  }
}

// ---- parse gate ----

const allStr = (v: unknown, keys: readonly string[]): boolean =>
  isRec(v) && keys.every(k => isStr(v[k]))
const isPair = (p: unknown): boolean =>
  isRec(p) &&
  allStr(p, ['canary', 'decoy', 'objectId']) &&
  Array.isArray(p.permutation) &&
  p.permutation.every(Number.isInteger)
const isWitness = (w: unknown): boolean =>
  isRec(w) &&
  w.kind === 'membership' &&
  Array.isArray(w.pairs) &&
  w.pairs.length === 2 &&
  w.pairs.every(isPair) &&
  allStr(w.arms, ['b0', 't1', 'f1', 'f2', 't2', 'b1'])

/** Whether a persisted `scenario.input` is one whole round of either witness; a malformed one is refused, never coerced. */
export const fieldScopeInputParses = (i: Readonly<Record<string, unknown>>): boolean =>
  Array.isArray(i.exchanges) &&
  i.exchanges.every(e => allStr(e, ['exchangeId', 'method'])) &&
  Array.isArray(i.mintedCanaries) &&
  i.mintedCanaries.every(m => allStr(m, ['value'])) &&
  isRec(i.claim) &&
  ('witness' in i.claim
    ? isWitness(i.claim.witness)
    : allStr(i.claim, [
        'canary',
        'objectId',
        'fieldPath',
        'privilegedExchangeId',
        'witnessExchangeId',
      ]))

// ---- redaction the kernel can still compare ----

const hostValuesOf = ({ mintedCanaries, claim }: KisFieldScopeInput): readonly string[] =>
  [...mintedCanaries.map(m => m.value), ...decoysOf(claim)].filter(v => v !== '')

/**
 * Every spelling of a host value the kernel's own sightings look for beyond the capsule's canary records: a veto that
 * reads the canary in base64 must still find it there on replay. None for another scenario family.
 */
export const fieldScopeShieldsOf = (c: KisScenarioCapsule): readonly string[] =>
  c.family === 'field_scope_rls' ? hostValuesOf(c.input).flatMap(threeAlignmentBase64Cores) : []

/** `input` with every text the scrub would write a bare placeholder into fingerprinted (`kis-distinct-redactions.ts`). */
export function fieldScopeDistinctRedactions(
  input: KisFieldScopeInput,
  texts: KisTextWork,
): KisFieldScopeInput {
  const values = hostValuesOf(input)
  const { leaf, exchangesOf } = distinctRedactionsUnder(
    [...values.flatMap(mintWireSpellings), ...values.flatMap(threeAlignmentBase64Cores)],
    texts,
  )
  const { claim } = input
  const named = <T extends { readonly objectId: string }>(x: T): T => ({
    ...x,
    objectId: leaf(x.objectId),
  })
  return {
    exchanges: exchangesOf(input.exchanges),
    // An object named by a credential-shaped id is sealed exactly as the bodies that spell it are.
    mintedCanaries: input.mintedCanaries.map(m =>
      typeof m.objectId === 'string' ? { ...m, objectId: leaf(m.objectId) } : m,
    ),
    claim:
      'witness' in claim
        ? {
            witness: {
              ...claim.witness,
              pairs: [named(claim.witness.pairs[0]), named(claim.witness.pairs[1])],
            },
          }
        : named(claim),
  }
}
