/** Synchronous projection of one recorded enrollment round into the pure kernel and its KIS codec. */
import type { CrossAccountEnrollmentInput } from '../../../../kernel/index.ts'
import type { EnrollmentArm } from '../../../../kernel/oracles/cross-account-enrollment.ts'
import { captureScenarioSnapshot } from '../../../replay/kis-extended-capsules.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import { roundAuthJarIdOf } from '../../prove-auth-jar-transition.ts'
import { kernelBodySourceOf, kernelWireCoreOf } from '../../prove-exchange-views.ts'
import { roundMintedCanaries, recordedArmIdentityOf } from '../../prove-fact-exchange-views.ts'
import { effectiveProveArgs } from '../../prove-explicit-bindings.ts'
import { priorRunGrantsOf } from '../../prove-host-core.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { inferPathTemplate } from '../../prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from '../../prove-terminal-evidence.ts'
import type { EnrollmentEvidence } from '../../preparations/cross-account-enrollment.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

const ORACLE = 'cross_account_enrollment'
const isRec = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x)
const isRef = (x: unknown): x is { readonly exchangeId: string } =>
  isRec(x) && typeof x.exchangeId === 'string' && x.exchangeId.length > 0
const isRefs = (x: unknown): x is readonly { readonly exchangeId: string }[] =>
  Array.isArray(x) && x.every(isRef)

/** A claim may name a recorded exchange directly or its unique named control slot. */
function resolveClaimRefs<T>(claim: T, state: { readonly exchanges: readonly { exchangeId: string; roleTag?: string }[] }): T | null {
  let bound = true
  const visit = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(visit)
    if (!isRec(value)) return value
    if (isRef(value) && Object.keys(value).length === 1) {
      const matches = state.exchanges.filter(
        ex => ex.exchangeId === value.exchangeId || ex.roleTag === value.exchangeId,
      )
      if (matches.length !== 1) bound = false
      return { exchangeId: matches[0]?.exchangeId ?? value.exchangeId }
    }
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, visit(item)]))
  }
  const resolved = visit(claim) as T
  return bound ? resolved : null
}

/** Script fields are claims only. Every arm is resolved against the host transcript by the kernel. */
function claimOf(
  raw: unknown,
): Pick<
  CrossAccountEnrollmentInput,
  | 'targetName'
  | 'lineage'
  | 'actorHops'
  | 'factor'
  | 'mechanism'
  | 'custody'
  | 'readMode'
  | 'enrolled'
  | 'publicReads'
> | null {
  if (
    !isRec(raw) ||
    typeof raw.targetName !== 'string' ||
    !isRefs(raw.actorHops) ||
    !isRefs(raw.publicReads) ||
    !isRec(raw.lineage) ||
    !isRec(raw.factor) ||
    !isRec(raw.mechanism) ||
    !isRec(raw.custody) ||
    !isRec(raw.readMode) ||
    !isRec(raw.enrolled) ||
    !isRefs(raw.enrolled.bootstrap)
  )
    return null
  if (!isRef(raw.enrolled.me) || !isRef(raw.enrolled.privateRead)) return null
  return raw as unknown as ReturnType<typeof claimOf> & object
}

export const settle: ProjectorSettle<EnrollmentEvidence> = ({ core, state, input, prepared }) => {
  const pathTemplate = inferPathTemplate(input, state)
  const reject = (code: string, hint: string) =>
    rejectedSettlement(pathTemplate, code, hint, ORACLE)
  if (prepared.kind === 'identity_unbound')
    return reject(
      'cae_identity_unbound',
      'Owner and peer identities need per-persona host attestation.',
    )
  const rawClaim = claimOf(effectiveProveArgs(state.bindings)['claim'])
  const claim = rawClaim === null ? null : resolveClaimRefs(rawClaim, state)
  if (claim === null)
    return reject('cae_claim_missing', 'Pass the factor and ceremony references in params.claim.')
  if (!prepared.owner.includes(claim.targetName))
    return reject(
      'cae_target_unattested',
      'The enrollment target must name an owner identifier attested by the host.',
    )
  const role = (name: string) =>
    state.exchanges.find(e => e.roleTag === (name === 'enrollment' ? 'probe' : name))
  const names = [
    'canaryPlant',
    'ownerPrivate',
    'ownerMe',
    'peerMe',
    'anonPrivateBefore',
    'anonPrivateAfter',
    'peerPrivateBefore',
    'peerPrivateAfter',
    'actorPrivateBefore',
    'actorPrivateAfter',
    'enrollment',
    'enrolledMe',
    'enrolledPrivate',
  ] as const
  const missing = names.filter(name => role(name) === undefined)
  if (missing.length > 0)
    return reject(
      'cae_role_missing',
      `Bind the owner, peer, anonymous, actor and fresh-session read arms: ${missing.join(', ')}.`,
    )
  const ref = (name: (typeof names)[number]) => ({ exchangeId: role(name)!.exchangeId })
  const canaries = roundMintedCanaries(state).filter(
    c => c.mintExchangeId === ref('canaryPlant').exchangeId,
  )
  if (canaries.length !== 1)
    return reject(
      'cae_canary_unbound',
      'Plant exactly one host-minted victim canary in the owner write.',
    )
  const factLog = evidenceFactLog(core.evidence)
  const transcript: EnrollmentArm[] = state.exchanges.map(ex => {
    const fact = factLog?.getExchange(ex.exchangeId)
    const fork = state.fork.scopes.find(s => s.exchangeId === ex.exchangeId)
    return {
      ...kernelWireCoreOf(ex, kernelBodySourceOf(fact)),
      pathAndQuery: ex.pathAndQuery,
      ...(() => {
        const stamp = state.hostClock.byId.get(ex.exchangeId)
        return stamp ? { sentOrder: stamp.sentOrder, doneOrder: stamp.doneOrder } : {}
      })(),
      armIdentity: recordedArmIdentityOf(fact),
      jarId: roundAuthJarIdOf(state, ex.exchangeId),
      universe: fork ? { kind: 'fork', forkId: fork.forkId } : { kind: 'canonical' },
      vaultSecretAbsent: fact?.wireAuthCustody?.vaultSecretAbsent === true,
    }
  })
  const hostMints: CrossAccountEnrollmentInput['hostMints'] = [
    ...[...state.mints.values()].map(m => ({
      value: m.plaintext,
      source: m.handle,
      entropyBits: m.kind === 'mutationCanary' ? 128 : 0,
    })),
    ...state.webauthnMints.flatMap(m =>
      [...m.emitted].map(value => ({
        value,
        source: m.credentialIdB64u,
        entropyBits: 0,
      })),
    ),
  ]
  const round: CrossAccountEnrollmentInput = {
    ...claim,
    owner: { attestedIdentifiers: prepared.owner, loginIdentifier: claim.targetName },
    peer: { attestedIdentifiers: prepared.peer },
    hostMints,
    victimCanary: canaries[0]!.value,
    enrollment: ref('enrollment'),
    enrolled: { ...claim.enrolled, me: ref('enrolledMe'), privateRead: ref('enrolledPrivate') },
    canaryPlant: ref('canaryPlant'),
    ownerPrivate: ref('ownerPrivate'),
    ownerMe: ref('ownerMe'),
    peerMe: ref('peerMe'),
    anonPrivate: { before: ref('anonPrivateBefore'), after: ref('anonPrivateAfter') },
    peerPrivate: { before: ref('peerPrivateBefore'), after: ref('peerPrivateAfter') },
    actorPrivate: { before: ref('actorPrivateBefore'), after: ref('actorPrivateAfter') },
    priorRunGrants: priorRunGrantsOf(core, state.exchanges).priorRunGrants.map(g => g.exchangeId),
    transcript,
  }
  const judged = judgeKernelWithKis(core, {
    family: ORACLE,
    evaluate: () => core.kernel.evaluateCrossAccountEnrollmentOracle(round),
    veto: () => null,
    capture: ({ verdict }) => ({
      kind: 'codec',
      seal: snapshots =>
        snapshots.onProjectorSettled(
          captureScenarioSnapshot(
            {
              family: ORACLE,
              input: round,
              verdict,
            },
            { opId: ref('enrollment').exchangeId },
          ),
        ),
    }),
  }).verdict
  core.onCounter?.(`coding_prove.${ORACLE}.${judged.confirmed ? 'confirmed' : 'rejected'}`)
  if (!judged.confirmed) return reject(judged.rejectedBy ?? 'cae_kernel_rejected', judged.reason)
  return confirmedSettlement(judged, pathTemplate, judged.rejectedBy, {
    oracle: ORACLE,
    vulnClass: 'auth_bypass',
    exchangeIds: transcript.map(x => x.exchangeId),
    probeExchangeId: ref('enrollment').exchangeId,
  })
}
