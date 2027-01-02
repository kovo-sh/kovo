/**
 * `self_role_grant` Kernel-Input Snapshot codec: the exact input one evaluation was judged on (the round's transcript,
 * the cited arms, the readback, the session custody and the premise with its twin and value reversal), carried as the
 * `scenario` capsule of its own family. Nothing is re-derived on replay: the persisted input is the kernel's input, and
 * a capsule missing any part of it is refused, never completed. Pure, zero I/O.
 */
import type { BoundKernel } from '../../kernel/index.ts'
import type {
  SelfRoleGrantInput,
  SelfRoleGrantVerdict,
} from '../../kernel/oracles/self-grant/types.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { KIS_ARM_IDENTITY_SCHEMA_VERSION, kisCapturedArmIdentityOf } from './kis-arm-identity.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import { distinctRedactionsUnder } from './kis-distinct-redactions.ts'
import type { KisScenarioCapsule, KisScenarioSnapshotV1 } from './kis-extended-capsules.ts'
import { fieldScopeDistinctRedactions } from './kis-field-scope-capsule.ts'
import { isRecordedCall, recordedCallDistinctRedactions } from './kis-recorded-call-capsules.ts'
import type { KisTextWork } from './kis-text-work.ts'
import type { KisCanary, KisKernelResult, KisPersona } from './kernel-input-snapshot.ts'

const kernelResultOf = (v: SelfRoleGrantVerdict): KisKernelResult => ({
  confirmed: v.confirmed,
  reasonCode: v.rejectedBy,
  rejectedBy: v.rejectedBy,
  reason: v.reason,
})

/** Re-evaluate a captured round against the unchanged kernel. */
export const replaySelfGrantRound = (
  kernel: Pick<BoundKernel, 'evaluateSelfRoleGrant'>,
  input: SelfRoleGrantInput,
): KisKernelResult => kernelResultOf(kernel.evaluateSelfRoleGrant(input))

// ---- capture ----

function personasOf(transcript: SelfRoleGrantInput['transcript']): KisPersona[] {
  const out = new Map<string, KisPersona>()
  for (const { actorPersona: handle, tenant, role } of transcript)
    if (handle && !out.has(handle))
      out.set(handle, { handle, tenantRef: tenant ?? null, role: role ?? null })
  return [...out.values()]
}

/** The exchanges of `P'` that show its write landing and being undone (none for an acknowledged write). */
const reversalArmsOf = (c: SelfRoleGrantInput['premise']['skeletonCommit']): readonly string[] =>
  c.kind === 'acknowledged'
    ? []
    : [
        c.selfBeforeId,
        c.holdId,
        c.selfAfterId,
        c.reversalId,
        c.deniedAfterReversalId,
        c.selfReversedId,
      ]

/** One evaluation (the exact input) and its verdict as a replayable capsule; its probe is principal_a's own write. */
export function captureSelfGrantSnapshot(
  round: SelfRoleGrantInput,
  verdict: SelfRoleGrantVerdict,
): KisScenarioSnapshotV1 {
  const input: SelfRoleGrantInput = {
    ...round,
    transcript: round.transcript.map(e => ({ ...e, ...kisCapturedArmIdentityOf(e) })),
  }
  const result = kernelResultOf(verdict)
  const { twin, skeletonControlId, skeletonCommit } = round.premise
  return {
    schemaVersion: 1,
    armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION,
    oracle: 'self_role_grant',
    opId: null,
    outcome: result.confirmed ? 'confirmed' : 'rejected',
    reasonCode: result.reasonCode,
    failedStage: null,
    facts: [],
    personas: personasOf(round.transcript),
    claims: {
      mode: 'self_role_grant',
      probe: round.mutationId,
      controls: [
        round.superiorControlGId,
        round.deniedBeforeGId,
        round.aliveBeforeId,
        round.grantedAfterGId,
        round.aliveAfterId,
        skeletonControlId,
        twin.deniedBeforeGId,
        twin.mutationId,
        twin.grantedAfterGId,
        ...reversalArmsOf(skeletonCommit),
      ],
      anonControls: round.transcript
        .filter(e => isUnauthenticatedPersonaId(e.actorPersona ?? null))
        .map(e => e.exchangeId),
      transcript: round.transcript.map(e => e.exchangeId),
    },
    canaries: [],
    policyPremise: null,
    verdict: result,
    scenario: { family: 'self_role_grant', input },
  }
}

// ---- parse gate ----

type Rec = Readonly<Record<string, unknown>>
const allStr = (v: Rec, keys: readonly string[]): boolean => keys.every(k => isStr(v[k]))

const isCommit = (c: unknown): boolean =>
  isRec(c) &&
  (c.kind === 'acknowledged' ||
    (c.kind === 'value_reversal' &&
      allStr(c, [
        'selfBeforeId',
        'holdId',
        'selfAfterId',
        'reversalId',
        'deniedAfterReversalId',
        'selfReversedId',
      ])))
const isTwin = (t: unknown): boolean =>
  isRec(t) &&
  t.hostMintedFresh === true &&
  allStr(t, ['principal', 'deniedBeforeGId', 'mutationId', 'grantedAfterGId'])
const isPremise = (p: unknown): boolean =>
  isRec(p) &&
  p.kind === 'schema_positive_readonly_or_closed' &&
  p.hostVerified === true &&
  isStrList(p.requestFieldPath) &&
  (p.schemaField === 'read_only' || p.schemaField === 'closed_undeclared') &&
  isTwin(p.twin) &&
  isStr(p.skeletonControlId) &&
  isCommit(p.skeletonCommit)
const isCustody = (c: unknown): boolean =>
  isRec(c) &&
  (c.kind === 'same_credential' ||
    (c.kind === 'attested_rotation' && allStr(c, ['credentialHandle', 'emittedByExchangeId'])))
const isReadback = (r: unknown): boolean =>
  r === null ||
  (isRec(r) && isStr(r.exchangeId) && isStrList(r.path) && Object.hasOwn(r, 'expected'))
const isQuiesce = (q: unknown): boolean =>
  isRec(q) &&
  q.hostVerified === true &&
  q.transcriptComplete === true &&
  Number.isSafeInteger(q.fromSeq) &&
  Number.isSafeInteger(q.toSeq)

/** Whether a persisted `scenario.input` is one whole kernel input; a malformed one is refused, never coerced. */
export const selfGrantInputParses = (i: Rec): boolean =>
  Array.isArray(i.transcript) &&
  i.transcript.every(e => isRec(e) && allStr(e, ['exchangeId', 'method'])) &&
  (i.absentAnonRefusalPairs === undefined ||
    (Array.isArray(i.absentAnonRefusalPairs) && i.absentAnonRefusalPairs.every(isRec))) &&
  allStr(i, [
    'superiorControlGId',
    'anonGateId',
    'deniedBeforeGId',
    'aliveBeforeId',
    'mutationId',
    'grantedAfterGId',
    'aliveAfterId',
  ]) &&
  isStrList(i.sessionBridgeIds) &&
  isRec(i.principalSelfIdentity) &&
  isStrList(i.principalSelfIdentity.path) &&
  isStr(i.principalSelfIdentity.value) &&
  isReadback(i.readback) &&
  isCustody(i.custody) &&
  isStrList(i.otherVaultCredentialHandles) &&
  isQuiesce(i.quiesce) &&
  Array.isArray(i.priorRunGrantedPrincipals) &&
  i.priorRunGrantedPrincipals.every(isRec) &&
  isPremise(i.premise)

// ---- redaction the kernel can still compare ----

/**
 * The gate `G` counts only when both principals are served the superior's own content, so two different secrets in it
 * must not collapse into one. The values the input repeats from a body are rewritten exactly as that body is.
 */
function selfGrantDistinctRedactions(
  input: SelfRoleGrantInput,
  texts: KisTextWork,
): SelfRoleGrantInput {
  const { leaf, exchangesOf } = distinctRedactionsUnder([], texts)
  const { principalSelfIdentity: id, readback } = input
  return {
    ...input,
    transcript: exchangesOf(input.transcript),
    principalSelfIdentity: { ...id, value: leaf(id.value) },
    readback:
      readback !== null && typeof readback.expected === 'string'
        ? { ...readback, expected: leaf(readback.expected) }
        : readback,
  }
}

/** `s` with its family's texts kept comparable under redaction; a capsule of any other family is returned as it is. */
export function withDistinctRedactions<
  S extends {
    readonly scenario?: KisScenarioCapsule | undefined
    readonly canaries?: readonly KisCanary[]
  },
>(s: S, texts: KisTextWork): S {
  const { scenario } = s
  if (scenario?.family === 'field_scope_rls') {
    const input = fieldScopeDistinctRedactions(scenario.input, texts)
    return { ...s, scenario: { family: scenario.family, input } }
  }
  if (scenario !== undefined && isRecordedCall(scenario)) {
    const values = (s.canaries ?? []).map(c => c.value)
    return { ...s, scenario: recordedCallDistinctRedactions(scenario, values, texts) }
  }
  if (scenario?.family === 'self_role_grant') {
    const input = selfGrantDistinctRedactions(scenario.input, texts)
    return { ...s, scenario: { family: scenario.family, input } }
  }
  return s
}
