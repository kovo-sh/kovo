/**
 * Prove-host `step_up_bypass` settlement shaping (`layer: verify`) behind `oracles/protocol-state/step-up-contract.variant.ts`:
 * one exhaustive switch over every kernel step-up effect. In-session effects shape the 5-arm request through the shared
 * custody adapter (`stepUpContractCustodyRequest`, host-attested factor twin; a round binding the cross-op
 * `guardedFactorless` instead of the same-op `wrongFactor` is refused up front); `session_elevation` shapes the 7-arm login
 * elevation request only when `sealAuthJarTransition` attests a fresh `kovo.jar()` wire credential transition from
 * `beforeRead -> probe -> afterRead` and `identityPath` binds the enrolled principal on the wire; `credential_rotation`
 * is refused up front (`ROTATION_FRESH_SESSION_GAP`). The caller owns param parsing and error typing
 * (`StepUpSettlementParams`), so a malformed / absent `effect` keeps its original fail-closed position.
 */
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { issuedCredentialLinkOf } from '../../core/http/credential-bearing-links.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'
import { isOpenApiDocument } from '../../core/http/openapi-document.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type {
  CredentialRotationInput,
  FactorMintChainInput,
  StepUpArm,
  StepUpFactorBypassInput,
} from '../../kernel/oracles/protocol-state.ts'
import { type DeclaredRoute, spellsCode } from '../../kernel/oracles/protocol-state-helpers.ts'
import { assertNever } from '../../run-status.ts'
import {
  hostRequestBodyPlaneOf,
  stepUpContractCustodyRequest,
  type ProtocolCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import {
  replacedFactorOf,
  STEP_UP_FACTOR_TWIN_GAP,
  stepUpFactorFields,
  stepUpFactorTwinOf,
  UNTAGGED_STEP_UP_ARM,
  type FactorAttestation,
  type StepUpFactorTag,
} from '../inline/step-up-factor-twin.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import { wireAtomsFingerprint, type JarCeremony } from './prove-auth-jar-atom-algebra.ts'
import {
  roundAuthJarIdOf,
  sealAuthJarTransition,
  type AuthCredentialTransitionFact,
} from './prove-auth-jar-transition.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { forkFreshStateOf } from './prove-fork-universe.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { resolveElevatedPrincipal } from './prove-jar-principal-binding.ts'
import {
  matchedFact,
  proveOriginQuiesceBySeqSpan,
  quiesceWindowReject,
  roundQuiesceScopeOf,
  universeStampOf,
} from './prove-prior-run-grants.ts'
import { preProbeJarStandingOf } from './prove-pre-probe-jar-standing.ts'
import { jarHopCustodyOf, roundJarHopsOf } from './prove-round-sign-in-jar.ts'
import { preWriteReadsOf } from './prove-schema-run-custody.ts'
import { wasDenied } from './prove-sealed-round-facts.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import {
  CROSS_OP_FACTOR_GUARD_GAP,
  CROSS_OP_GUARD_ROLE,
  protocolCustodyRequest,
  STEP_UP_EFFECT_VALUES,
  timedArmOf,
} from './prove-protocol-state-contracts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { ResolvedProtocolCustodySubGap } from './prove-reject-facts-types.ts'
import { armTargetMismatchOf, type ProtocolParamSubGap } from './prove-protocol-state-witness.ts'
import type { RoundState } from './prove-round-state.ts'
import { issuedFactorCodes } from './prove-step-up-factor-mint.ts'

/**
 * The `step_up_bypass` arm contract, as this shaper settles it (`oracles/protocol_state.route.ts` holds the mode card).
 * Every in-session effect binds the 5 {@link STEP_UP_IN_SESSION_ARMS}, and confirms only beside a `guardedFactorless` arm.
 * `session_elevation` (login-stage) binds those 5 plus `enrollmentWitness` (the enrolled persona's own vault-session
 * read) and `wrongFactorReadback` (the wrong-factor jar's read). It also needs `params.identityPath`, the JSON leaf where
 * `enrollmentWitness` and `afterRead` serve the vault-attested identity and the credential-free `beforeRead` does not.
 * Finally, it needs a host-attested `kovo.jar()` transition: `beforeRead -> probe -> afterRead` on ONE jar, with the
 * login (the probe and any other hop of the jar between the two reads) minting the fresh session `afterRead` carries: a
 * cookie, or the token of a `kovo.jar({ bearer })`.
 * A missing piece is named exactly in the rejection.
 */
export const STEP_UP_IN_SESSION_ARMS = [
  'wrongFactor',
  'unauthControl',
  'beforeRead',
  'probe',
  'afterRead',
] as const
export const STEP_UP_SESSION_ELEVATION_CONTRACT = {
  arms: [
    'enrollmentWitness',
    'wrongFactor',
    'wrongFactorReadback',
    'unauthControl',
    'beforeRead',
    'probe',
    'afterRead',
  ],
  loginRoles: ['enrollmentWitness', 'wrongFactorReadback'],
  identityParam: 'identityPath',
  jarTransition: ['beforeRead', 'probe', 'afterRead'],
} as const

/** The round's `step_up_bypass` params and contract, as the protocol-state settlement parses them. */
export interface StepUpSettlementParams {
  /** Raw `effect` param (`''` = absent). */
  readonly effect: string
  /** `statePath` param, parsed only once every arm is recorded (throws the caller's malformed-param error). */
  readonly statePath: () => readonly string[]
  /**
   * `identityPath` param binding the jar-minted principal (`session_elevation`; `[]` = absent; malformed throws, like
   * `statePath`).
   */
  readonly identityPath: () => readonly string[]
  /** The `step_up_bypass` registry contract (role synonyms, arm order). */
  readonly contract: OracleModeSpec
  /**
   * The causal receipt of every {@link STEP_UP_ROLES} role (`causalRoleReceipts`, resolved by the caller before
   * shaping; `undefined` = unbound). The shaper never re-picks a role's exchange by tag.
   */
  readonly receiptOf: (role: string) => RecordedRoundExchange | undefined
  /** Throws the caller's malformed-param error for `effect`. */
  readonly malformed: (subGap: ProtocolParamSubGap, message: string) => never
}

/** A shaped kernel request, a host-named choreography gap, or `null` (no recording fact log or arm). */
export type StepUpShape =
  | {
      readonly request: ProtocolCustodyRequest
      readonly cited: readonly (RecordedRoundExchange | undefined)[]
      readonly probe: RecordedRoundExchange
      readonly vulnClass: string
    }
  | {
      readonly gap: string
      readonly reasonCode: string
      readonly subGap: ResolvedProtocolCustodySubGap | null
    }
  | null

type InSessionStepUpEffect = Exclude<StepUpFactorBypassInput['effect'], 'session_elevation'>
/** Every `step_up_bypass` effect the kernel judges (`evaluateStepUpFactorBypass`), as one closed settlement union. */
type StepUpEffect = StepUpFactorBypassInput['effect'] | CredentialRotationInput['effect']

const STEP_UP_EFFECTS = STEP_UP_EFFECT_VALUES satisfies readonly StepUpEffect[]

/** Prefix for login-stage elevation custody refusals when no host-attested `kovo.jar()` transition exists. */
const LOGIN_SESSION_CUSTODY_GAP_PREFIX =
  "effect 'session_elevation' is not settleable without a host-attested kovo.jar() transition"

/**
 * `session_elevation` refusal when `identityPath` is absent: the jar seal never says whom the fresh session
 * authenticates, so the elevated principal needs a positive identity leaf on the wire.
 */
const SESSION_ELEVATION_IDENTITY_GAP =
  "effect 'session_elevation' needs params.identityPath: the kovo.jar() seal proves a fresh credential rode afterRead, " +
  'not whom it authenticates. Bind params.identityPath to the leaf where enrollmentWitness serves your own login ' +
  'identity (e.g. /email); afterRead must serve the same value there and the credential-free beforeRead must not'

/** `session_elevation` refusal when `identityPath` names a leaf other users could share (a role, a tenant, a flag). */
const ELEVATED_IDENTITY_UNATTESTED_GAP =
  'the value enrollmentWitness and afterRead share at params.identityPath is not an identity the host holds for that ' +
  'user, so another account could serve it too. Point params.identityPath at the leaf that serves the login email or ' +
  'the token subject of the enrolled user (never a role, tenant or status)'

/**
 * A password change without the current password is a defect only if the target does not accept a recent sign-in instead,
 * which is a correct design. A rotation may only run as a user this round signed in (`passwordCanaryCustody`), so its
 * session is always fresh, and no arm shows what the target asks of an old one. Vulnerable and correct targets then
 * answer every request alike, whatever the sign-in method, so settlement refuses the effect up front.
 */
const ROTATION_FRESH_SESSION_GAP =
  "effect 'credential_rotation' is not settleable: the round just signed this user in, and a correct target may accept " +
  'a recent sign-in instead of the current password; no arm shows what it asks of an older session'

/** Step-up arms in the shaper's slot order (wrong factor, anonymous control, before, factorless probe, after). */
const STEP_UP_ARMS = STEP_UP_IN_SESSION_ARMS

/** The `session_elevation` login-stage roles outside {@link STEP_UP_ARMS}. */
const SESSION_ELEVATION_ROLES = STEP_UP_SESSION_ELEVATION_CONTRACT.loginRoles

/** Every role any step-up shape cites: each resolves to its ONE causal receipt before shaping. */
export const STEP_UP_ROLES: readonly string[] = [
  ...STEP_UP_ARMS,
  ...SESSION_ELEVATION_ROLES,
  CROSS_OP_GUARD_ROLE,
]

/**
 * The round's complete kernel transcript, or the first round exchange the host fact log holds no sealed row for: a
 * transcript silently missing a recorded hop could hide the intervening write the kernel's order checks look for, so
 * an unsealed hop fails the shape closed instead of being dropped.
 */
function sealedTranscript<F>(
  exchanges: readonly RecordedRoundExchange[],
  factOf: (ex: RecordedRoundExchange) => F | null | undefined,
):
  | { readonly kind: 'sealed'; readonly facts: F[] }
  | { readonly kind: 'unsealed'; readonly exchangeId: string } {
  const facts: F[] = []
  for (const ex of exchanges) {
    const fact = factOf(ex)
    if (fact === null || fact === undefined) return { kind: 'unsealed', exchangeId: ex.exchangeId }
    facts.push(fact)
  }
  return { kind: 'sealed', facts }
}

const unsealedTranscriptGap = (exchangeId: string): StepUpShape => ({
  reasonCode: 'missing_protocol_state_custody',
  gap:
    `round exchange ${exchangeId} has no sealed host fact-log row, so the step_up_bypass transcript is incomplete; ` +
    'send every round request through user.fetch(...) (never an unrecorded side channel)',
  subGap: null,
})

/**
 * The kernel judges the round's own transcript, which never shows what another worker of the run sent. A foreign write
 * between sending the first cited arm and answering the last (one turning the factor policy off, say) could explain the accepted probe, so
 * it refuses the claim. Never replay such a round: the write outlives it, so the replay would run with the policy
 * already off and confirm a correct target.
 */
function runWindowGap(
  core: ProveHostCore,
  state: RoundState,
  factLog: HostFactLog,
  judged: readonly RecordedRoundExchange[],
): Extract<StepUpShape, { gap: string }> | null {
  const facts = judged.flatMap(ex => {
    const match = matchedFact(factLog, ex)
    return match.kind === 'matched' ? [match.fact] : []
  })
  const anchor = facts[0]
  if (anchor === undefined || facts.length !== judged.length) {
    return {
      reasonCode: 'step_up_bypass_run_window_unattested',
      gap: 'a cited step-up arm has no matching host fact-log row, so the proof window has no bounds',
      subGap: null,
    }
  }
  const dispatches = originDispatchLedgerOf(factLog)
  // Opens when the first arm was SENT: the target may refuse the wrong factor before a write that lands ahead of the answer.
  const window = proveOriginQuiesceBySeqSpan(
    core.evidence,
    state.exchanges,
    {
      startSeq: Math.min(...facts.map(f => dispatches.dispatchedAfterSeq(f))) + 1,
      endSeq: Math.max(...facts.map(f => f.seq)),
      anchorOrigin: anchor.origin,
      universes: dispatches.universesOf(facts),
      opening: { kind: 'fact_anchored' },
    },
    roundQuiesceScopeOf(core, state.session, 'none'),
  )
  const reject = quiesceWindowReject(window, 'read')
  if (reject === null) return null
  return {
    reasonCode:
      reject === 'foreign_mutations_in_window'
        ? 'step_up_bypass_run_window_policy_write'
        : 'step_up_bypass_run_window_unattested',
    gap:
      `the host cannot show that no other round changed the target while this proof ran (${reject}), and such a change ` +
      'could explain the accepted probe',
    subGap: null,
  }
}

/** Step-up factor contract violation: an exhaustive switch over the kernel's effects. */
export function shapeStepUp(
  core: ProveHostCore,
  state: RoundState,
  params: StepUpSettlementParams,
): StepUpShape {
  const raw = params.effect
  // An absent effect is diagnosed only once every arm is recorded, so a round naming the wrong sibling oracle keeps its
  // missing-arm / sibling-class hint; an explicit unrecognised effect is malformed up front.
  if (raw === '') return shapeInSessionStepUp(core, state, params, { kind: 'absent' })
  const effect = STEP_UP_EFFECTS.find(e => e === raw)
  if (effect === undefined) return malformedStepUpEffect(params, raw)
  switch (effect) {
    case 'factor_removal':
    case 'resource_deletion':
    case 'secret_rotation':
    case 'identity_rebind':
      return shapeInSessionStepUp(core, state, params, { kind: 'known', effect })
    case 'session_elevation':
      return shapeSessionElevation(core, state, params)
    case 'credential_rotation':
      return {
        reasonCode: 'missing_protocol_state_custody',
        gap: ROTATION_FRESH_SESSION_GAP,
        subGap: null,
      }
    default:
      return assertNever(effect, 'step_up_bypass effect')
  }
}

/** The `effect` param as the in-session shaper sees it: a kernel effect, or absent (malformed once arms are complete). */
type StepUpEffectParam =
  | { readonly kind: 'known'; readonly effect: InSessionStepUpEffect }
  | { readonly kind: 'absent' }

const malformedStepUpEffect = (params: StepUpSettlementParams, raw: string): never =>
  params.malformed(
    { gap: raw === '' ? 'param_missing' : 'param_malformed', name: 'effect' },
    `effect ${JSON.stringify(raw)}: expected one of [${STEP_UP_EFFECTS.join(', ')}]`,
  )

/** In-session step-up over the run fact log's host-recorded exchanges (`null` = no recording fact log or arm). */
function shapeInSessionStepUp(
  core: ProveHostCore,
  state: RoundState,
  params: StepUpSettlementParams,
  param: StepUpEffectParam,
): StepUpShape {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return null
  const factOf = (ex: RecordedRoundExchange) => {
    const fact = factLog.getExchange(ex.exchangeId)
    if (!fact) return null
    const authed = personaInfoOf(core, ex.actorPersona).authenticated
    return { ...fact, actor: authed ? ex.actorPersona : null }
  }
  const contract = [params.contract]
  const arms = STEP_UP_ARMS.map(params.receiptOf)
  const facts = arms.map(ex => (ex ? factOf(ex) : null))
  const [wrong, unauth, before, probe, after] = facts
  const guard = params.receiptOf(CROSS_OP_GUARD_ROLE)
  if (!arms[0] && guard !== undefined) {
    const subGap = { gap: 'role_arm_missing', role: STEP_UP_ARMS[0] } as const
    return { reasonCode: 'missing_protocol_state_custody', gap: CROSS_OP_FACTOR_GUARD_GAP, subGap }
  }
  // A bound arm the fact log holds no sealed row for is named (never collapsed into the registry arm-gap hint).
  const unsealedArm = arms.find((ex, i) => ex !== undefined && facts[i] === null)
  if (unsealedArm !== undefined) return unsealedTranscriptGap(unsealedArm.exchangeId)
  if (!wrong || !unauth || !before || !probe || !after) return null
  if (param.kind === 'absent') return malformedStepUpEffect(params, '')
  const transcript = sealedTranscript(state.exchanges, factOf)
  if (transcript.kind === 'unsealed') return unsealedTranscriptGap(transcript.exchangeId)
  const guarded = guard ? factOf(guard) : null
  if (guard && !guarded) return unsealedTranscriptGap(guard.exchangeId)
  const request = stepUpContractCustodyRequest({
    effect: param.effect,
    statePath: params.statePath(),
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    guardedFactorless: guarded,
    transcript: transcript.facts,
    credentialFingerprintOf: p => (p === null ? null : credentialFingerprintOf(core, p)),
  })
  if (request === null) {
    const subGap = armTargetMismatchOf(contract[0]!, state.exchanges, STEP_UP_ARMS[0])
    // A `factor_removal` wrongFactor on another operation is the cross-op guard shape: name the same-op twin proof.
    const crossOp = param.effect === 'factor_removal' && subGap?.gap === 'arm_target_mismatch'
    const gap = crossOp ? CROSS_OP_FACTOR_GUARD_GAP : STEP_UP_FACTOR_TWIN_GAP
    return { reasonCode: 'missing_protocol_state_custody', gap, subGap }
  }
  const cited = [...arms, guard].filter(ex => ex !== undefined)
  const windowGap = runWindowGap(core, state, factLog, cited)
  const probeArm = arms[STEP_UP_ARMS.indexOf('probe')]!
  return windowGap ?? { request, cited, probe: probeArm, vulnClass: 'auth_bypass' }
}

/**
 * The headers of `ex` without the session the host itself put there. A persona's credential and a jar cookie never
 * appear in a recorded header plane; the bearer `afterRead` carried does, and the seal proved it is the jar's own.
 */
function scriptHeadersOf(
  headers: Readonly<Record<string, string>> | undefined,
  ex: RecordedRoundExchange,
  jarFact: AuthCredentialTransitionFact,
): Readonly<Record<string, string>> | undefined {
  if (headers === undefined || jarFact.kind !== 'minted_bearer') return headers
  if (ex.exchangeId !== jarFact.afterExchangeId) return headers
  return Object.fromEntries(
    Object.entries(headers).filter(([name]) => name.toLowerCase() !== 'authorization'),
  )
}

/** Shape one recorded exchange into a `StepUpArm` for `session_elevation` over host fact-log wire bytes & jar custody. */
function sessionElevationArmOf(
  core: ProveHostCore,
  state: RoundState,
  factLog: HostFactLog,
  ex: RecordedRoundExchange,
  jarFact: AuthCredentialTransitionFact,
  afterPrincipal: string | null,
  tag: StepUpFactorTag,
): StepUpArm {
  const base = timedArmOf(core, state, ex)
  const fact = factLog.getExchange(ex.exchangeId)
  const rawResBody = fact?.rawResponseBody ?? base.responseBody ?? ''
  const resJson = rawResBody ? safeJsonParse<unknown>(rawResBody, undefined) : undefined
  let principalId: string | null
  let credentialFingerprint: string | null
  if (ex.exchangeId === jarFact.afterExchangeId) {
    principalId = afterPrincipal
    credentialFingerprint = jarFact.elevatedCredentialFingerprint
  } else if (personaInfoOf(core, ex.actorPersona).authenticated) {
    principalId = ex.actorPersona
    credentialFingerprint = credentialFingerprintOf(core, ex.actorPersona)
  } else {
    const atoms = fact?.wireAuthCustody?.wireCredentialAtoms ?? []
    principalId = null
    // A cookie-bearing pre-login arm never looks sessionless.
    credentialFingerprint = atoms.length > 0 ? wireAtomsFingerprint(atoms) : null
  }
  const requestHeaders = scriptHeadersOf(fact?.requestHeaders ?? base.requestHeaders, ex, jarFact)
  const responseHeaders = fact?.responseHeaders ?? base.responseHeaders
  return {
    ...base,
    ...(requestHeaders !== undefined ? { requestHeaders } : {}),
    ...(responseHeaders !== undefined ? { responseHeaders } : {}),
    ...hostRequestBodyPlaneOf(fact?.rawRequestBody ?? base.requestBody),
    responseBody: rawResBody,
    ...(resJson !== undefined ? { responseJson: resJson } : {}),
    principalId,
    credentialFingerprint,
    ...stepUpFactorFields(tag),
  }
}

/** The host code contrast of a login round, with the three requests that proved the valid code was accepted. */
interface LoginCodeContrast {
  readonly attestation: Extract<FactorAttestation, { readonly kind: 'host_code_contrast' }>
  readonly hops: readonly RecordedRoundExchange[]
}

/**
 * The round's sign-in with the enrolled user's valid code (`null`: none that counts). It is the only request of the round
 * that carried such a code, so no earlier one opened a grace window or registered the code as some other value. It was
 * sent once the whole factorless transition had ended, in the same universe, on a new jar holding nothing but a read, the
 * sign-in and a read. A status alone proves no acceptance (some APIs refuse with `200`), so the jar must seal a fresh
 * session that serves the enrolled user's identity, exactly as the factorless one does.
 *
 * Login stage only: in a signed-in session the user's own recent sign-in may excuse a missing code, which is a correct
 * design that answers these requests the same way.
 */
function loginCodeContrastOf(
  core: ProveHostCore,
  state: RoundState,
  factLog: HostFactLog,
  identityPath: readonly string[],
  arms: Readonly<Record<'enroll' | 'wrong' | 'probe' | 'after', RecordedRoundExchange>>,
): LoginCodeContrast | null {
  const { enroll, wrong, probe, after } = arms
  const codes = issuedFactorCodes(state, enroll.actorPersona)
  const [valid, ...alsoSent] = state.exchanges.filter(ex => {
    const wire = factLog.getExchange(ex.exchangeId)?.carrierText ?? ''
    return [...codes.derived].some(code => wire.includes(code))
  })
  if (valid === undefined || alsoSent.length > 0) return null
  const jarId = roundAuthJarIdOf(state, valid.exchangeId)
  if (jarId === null) return null
  const hops = state.exchanges
    .filter(ex => roundAuthJarIdOf(state, ex.exchangeId) === jarId)
    .sort((a, b) => a.seq - b.seq)
  const [before, login, read] = hops
  if (!before || login !== valid || !read || hops.length !== 3) return null
  const ended = roundHostOrder(state, after.exchangeId).doneOrder
  const sent = roundHostOrder(state, before.exchangeId).sentOrder
  if (ended === null || sent === null || ended >= sent) return null
  if (forkFreshStateOf(state.fork.scopes, [wrong, probe, valid]).kind === 'split') return null
  const sealed = sealAuthJarTransition(core, state, { before, ceremony: [valid], after: read })
  if (sealed.kind === 'unattested') return null
  const signedIn = resolveElevatedPrincipal(core, factLog, identityPath, enroll, before, read)
  const fact = factLog.getExchange(valid.exchangeId)
  if (signedIn.kind !== 'bound' || !fact) return null
  return { attestation: { kind: 'host_code_contrast', valid: fact, codes }, hops }
}

/** The path prefixes an API document mounts its `paths` under (`''`: the server root). */
function declaredMountsOf(doc: Readonly<Record<string, unknown>>, origin: string): string[] {
  const servers = Array.isArray(doc['servers']) ? (doc['servers'] as unknown[]) : []
  const urls = [
    doc['basePath'],
    ...servers.map(s => (s as Readonly<Record<string, unknown>> | null)?.['url']),
  ]
  const mounts = urls.flatMap(url => {
    const path = typeof url === 'string' ? URL.parse(url, origin)?.pathname : undefined
    return path === undefined ? [] : [path.endsWith('/') ? path.slice(0, -1) : path]
  })
  return mounts.length > 0 ? mounts : ['']
}

/**
 * The route `ex` was sent to, when an API document that the target served before any write of the run declares exactly
 * that path and method (`null`: none does). A path that only the script spells may hold a secret, such as a mailed link.
 */
function declaredRouteOf(
  core: Pick<ProveHostCore, 'evidence'>,
  ex: RecordedRoundExchange,
): DeclaredRoute | null {
  const isDeclared = preWriteReadsOf(core.evidence, ex).some(read => {
    const doc = safeJsonParse<unknown>(read.rawResponseBody ?? '', undefined)
    if (!isOpenApiDocument(doc)) return false
    const paths = doc['paths'] as Readonly<Record<string, unknown>>
    return declaredMountsOf(doc, ex.origin).some(mount => {
      if (!ex.pathAndQuery.startsWith(`${mount}/`)) return false
      const key = ex.pathAndQuery.slice(mount.length)
      const item = Object.hasOwn(paths, key) ? paths[key] : null
      return (
        typeof item === 'object' && item !== null && Object.hasOwn(item, ex.method.toLowerCase())
      )
    })
  })
  if (!isDeclared) return null
  return {
    hostVerified: attestHostVerifiedPremise('declared_route'),
    method: ex.method,
    pathTemplate: ex.pathAndQuery,
  }
}

/** What the login probe sent as the second factor: nothing, or a code that an earlier answer of the round issued. */
type LoginFactor =
  | {
      readonly kind: 'omitted'
      readonly twin: Extract<StepUpFactorTag, { readonly kind: 'invalid' }>['twin']
      readonly contrastHops: readonly RecordedRoundExchange[]
    }
  | {
      readonly kind: 'minted'
      readonly twin: Extract<StepUpFactorTag, { readonly kind: 'invalid' }>['twin']
      readonly contrastHops: readonly RecordedRoundExchange[]
      readonly mint: RecordedRoundExchange
      readonly factorPath: readonly string[]
    }
  | { readonly kind: 'unattested' }

/** Counter: a login probe's second factor was traced to the answer that issued it. */
const FACTOR_MINT_CHAIN_COUNTER = 'coding_prove.step_up.factor_mint_chain_attested'

/**
 * How the probe passed the second factor. A code it did send is no bypass by itself: it counts only when the host's wrong
 * and valid codes show that its field is the factor gate, and the run's first sight of the code is the answer to a
 * request of this round. Whether that request proved anything is the kernel's to judge (`factorMintGap`). Login stage
 * only: a signed-in user's recent sign-in may be why an app hands out a code, which is a correct design.
 */
function loginFactorOf(
  state: RoundState,
  factLog: HostFactLog,
  wrong: Readonly<HostExchangeFact>,
  probe: Readonly<HostExchangeFact>,
  contrastOf: () => LoginCodeContrast | null,
): LoginFactor {
  const named = stepUpFactorTwinOf(wrong, probe)
  if (named.kind !== 'unattested') return { kind: 'omitted', twin: named, contrastHops: [] }
  const contrast = contrastOf()
  if (contrast === null) return { kind: 'unattested' }
  const contrastHops = contrast.hops
  const twin = stepUpFactorTwinOf(wrong, probe, contrast.attestation)
  if (twin.kind !== 'unattested') return { kind: 'omitted', twin, contrastHops }
  const sent = replacedFactorOf(wrong, probe, contrast.attestation)
  if (sent === null) return { kind: 'unattested' }
  const link = issuedCredentialLinkOf(
    {
      ordered: () => factLog.orderedExchanges(),
      universeOf: fact => universeStampOf(factLog, fact).stateUniverse,
      sentAfterSeq: fact => originDispatchLedgerOf(factLog).dispatchedAfterSeq(fact),
    },
    probe.exchangeId,
    sent.code,
    spellsCode,
  )
  if (link.kind === 'unissued') return { kind: 'unattested' }
  const mint = state.exchanges.find(ex => ex.exchangeId === link.issuingExchangeId)
  return mint === undefined
    ? { kind: 'unattested' }
    : { kind: 'minted', twin: sent.twin, contrastHops, mint, factorPath: sent.path }
}

/** Counter: a login round's wrong-factor twin was attested by the host's own valid and wrong codes. */
const HOST_CODE_CONTRAST_COUNTER = 'coding_prove.step_up.host_code_contrast_attested'

/**
 * Every hop the jar sent between `before` and `after`, in jar order: a login may take several requests. The probe alone when
 * the arms do not frame it on one jar, so the seal names that gap.
 */
function loginCeremonyOf(
  state: RoundState,
  before: RecordedRoundExchange,
  probe: RecordedRoundExchange,
  after: RecordedRoundExchange,
): JarCeremony<RecordedRoundExchange> {
  const hops = roundJarHopsOf(state, before.exchangeId)
  const [from, to] = [before, after].map(x => hops.findIndex(h => h.exchangeId === x.exchangeId))
  const [first, ...rest] = hops.slice(from! + 1, Math.max(to!, 0))
  const isFramed = [first, ...rest].some(h => h?.exchangeId === probe.exchangeId)
  return first !== undefined && isFramed ? [first, ...rest] : [probe]
}

/**
 * Why a jar that did more than one credential-free login request may not have been signed out before it (`null`: it was).
 * The one-request login keeps its password: `wrongFactor` sends that same password and is refused. Session cookies held
 * before the login, or further hops of it, have no such control, so no hop of that jar may carry a vault secret.
 */
function preProbeJarGap(
  core: ProveHostCore,
  state: RoundState,
  { ceremonyExchangeIds, afterExchangeId }: AuthCredentialTransitionFact,
  before: RecordedRoundExchange,
): string | null {
  const held = jarHopCustodyOf(core, before)
  const atoms = held.custody?.wireCredentialAtoms ?? []
  if (atoms.length === 0 && ceremonyExchangeIds.length === 1) return null
  const jar = roundJarHopsOf(state, before.exchangeId)
  const hops = jar.slice(0, jar.findIndex(h => h.exchangeId === afterExchangeId) + 1)
  const standing = preProbeJarStandingOf(
    atoms,
    hops.map(h => jarHopCustodyOf(core, h)),
    wasDenied(before) ? [held] : [],
  )
  if (standing === null)
    return (
      'pre_probe_jar_not_credential_free: a jar that held a cookie before the login, or signed in over several requests, ' +
      'must have beforeRead refused (401 / 403) under those cookies and send no user.secret() value on any request'
    )
  core.onCounter?.(`coding_prove.step_up.pre_probe_jar.${standing.kind}`)
  return null
}

/**
 * Login-stage `step_up_bypass` (`effect: 'session_elevation'`) over host-attested `AuthCredentialTransitionFact` custody.
 * Fails closed whenever no verified `kovo.jar()` transition seals `beforeRead -> probe -> afterRead`, when
 * any of the 7 arms or `params.identityPath` is missing (each named exactly:
 * `role_arm_missing` / `param_missing`), when `wrongFactor` is not the wire factor twin of `probe` (by the refusal's
 * named challenge, or by {@link loginCodeContrastOf}), or when any round hop has no sealed host fact-log row (the transcript is never silently partial). Otherwise shapes the 7-arm `SessionElevationInput` for the untouched confirmation kernel.
 */
function shapeSessionElevation(
  core: ProveHostCore,
  state: RoundState,
  params: StepUpSettlementParams,
): StepUpShape {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) {
    return {
      reasonCode: 'missing_protocol_state_custody',
      gap: `${LOGIN_SESSION_CUSTODY_GAP_PREFIX}: host fact log is unbound`,
      subGap: null,
    }
  }
  const contract = [params.contract]
  const ARMS = STEP_UP_SESSION_ELEVATION_CONTRACT.arms
  const [enroll, wrong, wrongRb, unauth, before, probe, after] = ARMS.map(params.receiptOf)
  // Every missing piece is named at once (exact arms, `identityPath`): a malformed identityPath throws up front.
  const identityPath = params.identityPath()
  const identityGap = identityPath.length === 0 ? `; ${SESSION_ELEVATION_IDENTITY_GAP}` : ''
  const identitySubGap =
    identityPath.length === 0
      ? ({ gap: 'param_missing', name: STEP_UP_SESSION_ELEVATION_CONTRACT.identityParam } as const)
      : null
  const missingArms = ARMS.filter(r => params.receiptOf(r) === undefined)
  const firstMissing = missingArms[0]
  if (firstMissing !== undefined) {
    return {
      reasonCode: 'missing_protocol_state_custody',
      gap:
        `${LOGIN_SESSION_CUSTODY_GAP_PREFIX}: missing arm(s) ${missingArms.join(', ')} (record all 7: ` +
        `${ARMS.join(', ')}; ${STEP_UP_SESSION_ELEVATION_CONTRACT.jarTransition.join(' -> ')} on one kovo.jar())` +
        identityGap,
      subGap: { gap: 'role_arm_missing', role: firstMissing },
    }
  }
  if (!enroll || !wrong || !wrongRb || !unauth || !before || !probe || !after)
    throw new TypeError(
      'session_elevation: a receipt resolved unbound after every arm was found bound',
    )
  const sealed = sealAuthJarTransition(core, state, {
    before,
    ceremony: loginCeremonyOf(state, before, probe, after),
    after,
  })
  if (sealed.kind === 'unattested') {
    return {
      reasonCode: 'step_up_bypass_jar_transition_unattested',
      gap: `${LOGIN_SESSION_CUSTODY_GAP_PREFIX}: ${sealed.reason}: ${sealed.detail}${identityGap}`,
      subGap: identitySubGap,
    }
  }
  const jarGap = preProbeJarGap(core, state, sealed.fact, before)
  if (jarGap !== null) {
    return {
      reasonCode: 'step_up_bypass_jar_transition_unattested',
      gap: `${LOGIN_SESSION_CUSTODY_GAP_PREFIX}: ${jarGap}${identityGap}`,
      subGap: identitySubGap,
    }
  }
  // A login replay with the persona's own credential is this effect's normal first factor, so it is counted, not refused.
  if (sealed.fact.ceremonyCarriedVaultSecret)
    core.onCounter?.('coding_prove.step_up.login_replay_sealed')
  const wrongFact = factLog.getExchange(wrong.exchangeId)
  const probeFact = factLog.getExchange(probe.exchangeId)
  if (!wrongFact) return unsealedTranscriptGap(wrong.exchangeId)
  if (!probeFact) return unsealedTranscriptGap(probe.exchangeId)
  const factor = loginFactorOf(state, factLog, wrongFact, probeFact, () =>
    loginCodeContrastOf(core, state, factLog, identityPath, { enroll, wrong, probe, after }),
  )
  if (factor.kind === 'unattested') {
    const subGap = armTargetMismatchOf(contract[0]!, state.exchanges, 'wrongFactor')
    return { reasonCode: 'missing_protocol_state_custody', gap: STEP_UP_FACTOR_TWIN_GAP, subGap }
  }
  const statePath = params.statePath()
  if (identitySubGap !== null) {
    return {
      reasonCode: 'missing_protocol_state_custody',
      gap: SESSION_ELEVATION_IDENTITY_GAP,
      subGap: identitySubGap,
    }
  }
  const mint = factor.kind === 'minted' ? factor.mint : null
  const cited = [enroll, wrong, wrongRb, unauth, before, probe, after, ...(mint ? [mint] : [])]
  const unsealed = cited.find(ex => !factLog.getExchange(ex.exchangeId))
  if (unsealed) return unsealedTranscriptGap(unsealed.exchangeId)
  // A change by another round between the wrong code and the valid one could explain their different answers.
  const windowGap = runWindowGap(core, state, factLog, [...cited, ...factor.contrastHops])
  if (windowGap) return windowGap
  if (factor.contrastHops.length > 0) core.onCounter?.(HOST_CODE_CONTRAST_COUNTER)
  if (factor.kind === 'minted') core.onCounter?.(FACTOR_MINT_CHAIN_COUNTER)
  const identity = resolveElevatedPrincipal(core, factLog, identityPath, enroll, before, after)
  if (identity.kind === 'unattested') {
    return {
      reasonCode: 'step_up_bypass_elevated_identity_unattested',
      gap: ELEVATED_IDENTITY_UNATTESTED_GAP,
      subGap: null,
    }
  }
  const afterPrincipal = identity.kind === 'bound' ? identity.principal : null
  const arm = (ex: RecordedRoundExchange, tag: StepUpFactorTag = UNTAGGED_STEP_UP_ARM) =>
    sessionElevationArmOf(core, state, factLog, ex, sealed.fact, afterPrincipal, tag)
  // Every round hop (the 7 cited arms included) must hold a sealed fact-log row: an arm shaped from the script view
  // alone could hide the intervening write the kernel's order checks look for.
  const transcript = sealedTranscript(state.exchanges, ex =>
    factLog.getExchange(ex.exchangeId) ? arm(ex) : null,
  )
  if (transcript.kind === 'unsealed') return unsealedTranscriptGap(transcript.exchangeId)
  const login: Omit<FactorMintChainInput, 'effect' | 'factorMint'> = {
    statePath: [...statePath],
    enrollmentWitness: arm(enroll),
    wrongFactorControl: arm(wrong, { kind: 'invalid', twin: factor.twin }),
    wrongFactorReadback: arm(wrongRb),
    unauthControl: arm(unauth),
    beforeStateReadback: arm(before),
    // A minted code is no factor the host holds for the user: that one is omitted here too.
    factorlessProbe: arm(probe, { kind: 'omitted' }),
    afterStateReadback: arm(after),
    transcript: transcript.facts,
  }
  const request = protocolCustodyRequest({
    oracle: 'step_up_bypass',
    input:
      factor.kind === 'minted'
        ? {
            ...login,
            effect: 'factor_mint_chain',
            factorMint: {
              hostVerified: attestHostVerifiedPremise('factor_mint_chain'),
              mint: arm(factor.mint),
              route: declaredRouteOf(core, factor.mint),
              factorPath: factor.factorPath,
              identityPath: [...identityPath],
            },
          }
        : { ...login, effect: 'session_elevation' },
  })
  return {
    request,
    cited,
    probe,
    vulnClass: 'auth_bypass',
  }
}
