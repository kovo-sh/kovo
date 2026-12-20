/**
 * Prove-host `step_up_bypass` settlement shaping (`layer: verify`) behind `oracles/protocol-state/step-up-contract.variant.ts`:
 * one exhaustive switch over every kernel step-up effect. In-session effects shape the 5-arm request through the shared
 * custody adapter (`stepUpContractCustodyRequest`, host-attested factor twin), or, for a `factor_removal` round binding
 * `guardedFactorless` instead of `wrongFactor`, the two-stage `kovo.jar()` consequence (`shapeFactorRemovalJar`,
 * `factorRemovalJarCustodyRequest`); `session_elevation` shapes the 7-arm login
 * elevation request only when `sealAuthJarTransition` attests a fresh `kovo.jar()` wire credential transition from
 * `beforeRead -> probe -> afterRead` and `identityPath` binds the enrolled principal on the wire; `credential_rotation` still fails closed up front with a named custody gap. The
 * caller owns param parsing and error typing (`StepUpSettlementParams`), so a malformed / absent `effect` keeps its
 * original fail-closed position.
 */
import { createHash } from 'node:crypto'
import type { WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type {
  CredentialRotationInput,
  StepUpArm,
  StepUpFactorBypassInput,
} from '../../kernel/oracles/protocol-state.ts'
import { assertNever } from '../../run-status.ts'
import {
  factorRemovalJarCustodyRequest,
  stepUpContractCustodyRequest,
  type NonAuthzCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import {
  STEP_UP_FACTOR_OMISSION_GAP,
  STEP_UP_FACTOR_TWIN_GAP,
  stepUpFactorTwinAttested,
} from '../inline/step-up-factor-twin.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import {
  sealAuthJarTransition,
  sealJarPrecursor,
  type AuthJarTransitionFact,
} from './prove-auth-jar-transition.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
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

/** The round's `step_up_bypass` params and contract, as the protocol-state settlement parses them. */
export interface StepUpSettlementParams {
  /** Raw `effect` param (`''` = absent). */
  readonly effect: string
  /** `statePath` param, parsed only once every arm is recorded (throws the caller's malformed-param error). */
  readonly statePath: () => readonly string[]
  /**
   * `identityPath` param binding the jar-minted principal (`factor_removal` jar consequence, `session_elevation`;
   * `[]` = absent; malformed throws, like `statePath`).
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
      readonly request: NonAuthzCustodyRequest
      readonly cited: readonly (RecordedRoundExchange | undefined)[]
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
 * `session_elevation` refusal when `identityPath` is absent: the jar seal never says whom the fresh cookie
 * authenticates, so the elevated principal needs a positive identity leaf on the wire.
 */
const SESSION_ELEVATION_IDENTITY_GAP =
  "effect 'session_elevation' needs params.identityPath: the kovo.jar() seal proves a fresh cookie rode afterRead, " +
  'not whom it authenticates. Bind params.identityPath to the leaf where enrollmentWitness serves your own ' +
  'principal id (e.g. /id); afterRead must serve the same value there and the credential-free beforeRead must not'

/**
 * C56 M10a rotation needs recorded anonymous login twins (original / old-credential replay / canary-credential twin)
 * whose responses the host attests as minting a session for the probe principal, plus a host-minted `passwordCanary`.
 * `persona_login` mints are broker-internal (no recorded request body to twin) and no password-canary mint exists, so
 * settlement refuses the effect up front rather than shaping unattested login arms.
 */
const ROTATION_LOGIN_CUSTODY_GAP =
  "effect 'credential_rotation' is not settleable: the host attests no session minted by a recorded anonymous " +
  'login exchange and mints no passwordCanary, so the original / old / new credential login twins are unattested'

/** Step-up arms in the shaper's slot order (wrong factor, anonymous control, before, factorless probe, after). */
const STEP_UP_ARMS = ['wrongFactor', 'unauthControl', 'beforeRead', 'probe', 'afterRead'] as const

/** The `session_elevation` login-stage roles outside {@link STEP_UP_ARMS}. */
const SESSION_ELEVATION_ROLES = ['enrollmentWitness', 'wrongFactorReadback'] as const

/** The `factor_removal` two-stage `kovo.jar()` consequence roles of a round without a same-op `wrongFactor`. */
const FACTOR_JAR_ROLES = [
  CROSS_OP_GUARD_ROLE,
  'loginCheckBefore',
  'blockedReadBefore',
  'loginCheckAfter',
  'elevatedReadAfter',
] as const

/** Every role any step-up shape cites: each resolves to its ONE causal receipt before shaping. */
export const STEP_UP_ROLES: readonly string[] = [
  ...STEP_UP_ARMS,
  ...SESSION_ELEVATION_ROLES,
  ...FACTOR_JAR_ROLES,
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
    'send every round request through user.fetch / kovo.http (never an unrecorded side channel)',
  subGap: null,
})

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
        gap: ROTATION_LOGIN_CUSTODY_GAP,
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
  const tagged = (role: string) => params.receiptOf(role) !== undefined
  const jar =
    param.kind === 'known' && param.effect === 'factor_removal' && FACTOR_JAR_ROLES.some(tagged)
  if (!arms[0] && jar) return shapeFactorRemovalJar(core, state, params, arms.slice(1), factOf)
  if (!arms[0] && tagged(CROSS_OP_GUARD_ROLE)) {
    const subGap = { gap: 'role_arm_missing', role: STEP_UP_ARMS[0] } as const
    return { reasonCode: 'missing_protocol_state_custody', gap: CROSS_OP_FACTOR_GUARD_GAP, subGap }
  }
  if (!wrong || !unauth || !before || !probe || !after) return null
  if (param.kind === 'absent') return malformedStepUpEffect(params, '')
  const transcript = sealedTranscript(state.exchanges, factOf)
  if (transcript.kind === 'unsealed') return unsealedTranscriptGap(transcript.exchangeId)
  const request = stepUpContractCustodyRequest({
    effect: param.effect,
    statePath: params.statePath(),
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: transcript.facts,
    credentialFingerprintOf: p => (p === null ? null : credentialFingerprintOf(core, p)),
  })
  if (request === null) {
    const subGap = armTargetMismatchOf(contract[0]!, state.exchanges, STEP_UP_ARMS[0])
    // A `factor_removal` wrongFactor on another operation is the cross-op guard shape: name its two legal proofs.
    const crossOp = param.effect === 'factor_removal' && subGap?.gap === 'arm_target_mismatch'
    const gap = crossOp ? CROSS_OP_FACTOR_GUARD_GAP : STEP_UP_FACTOR_TWIN_GAP
    return { reasonCode: 'missing_protocol_state_custody', gap, subGap }
  }
  return { request, cited: arms, vulnClass: 'auth_bypass' }
}

const FACTOR_JAR_GAP_PREFIX = "effect 'factor_removal' jar consequence is unattested"

/**
 * `factor_removal` judged by its two-stage `kovo.jar()` consequence: `sealAuthJarTransition` must seal
 * `blockedReadBefore -> loginCheckAfter -> elevatedReadAfter` on one jar (credential-free read, fresh probe-minted
 * credential, ONLY that credential on the elevated read, no vault value) and `sealJarPrecursor` the `loginCheckBefore`
 * right before `blockedReadBefore` on that jar; any custody gap is named before the kernel runs. The elevated read's
 * principal is the actor only when its `identityPath` leaf equals the actor's `beforeRead` leaf (the kernel re-reads it).
 */
function shapeFactorRemovalJar(
  core: ProveHostCore,
  state: RoundState,
  params: StepUpSettlementParams,
  [unauthEx, beforeEx, probeEx, afterEx]: readonly (RecordedRoundExchange | undefined)[],
  factOf: (ex: RecordedRoundExchange) => ReturnType<HostFactLog['getExchange']> | null,
): StepUpShape {
  const roleOf = params.receiptOf
  const [guardEx, loginBeforeEx, blockedEx, loginAfterEx, elevatedEx] = FACTOR_JAR_ROLES.map(roleOf)
  if (!loginBeforeEx || !blockedEx || !loginAfterEx || !elevatedEx || !guardEx) {
    const role = FACTOR_JAR_ROLES.find(r => !roleOf(r))!
    const subGap = { gap: 'role_arm_missing', role } as const
    return { reasonCode: 'missing_protocol_state_custody', gap: CROSS_OP_FACTOR_GUARD_GAP, subGap }
  }
  if (!unauthEx || !beforeEx || !probeEx || !afterEx) return null
  const custodyGap = (reason: string, detail: string): StepUpShape => ({
    reasonCode: 'missing_protocol_state_custody',
    gap: `${FACTOR_JAR_GAP_PREFIX}: ${reason}: ${detail}`,
    subGap: null,
  })
  const jarArms = { before: blockedEx, probe: loginAfterEx, after: elevatedEx }
  const sealed = sealAuthJarTransition(core, state, jarArms)
  if (sealed.kind === 'unattested') return custodyGap(sealed.reason, sealed.detail)
  const precursor = sealJarPrecursor(core, state, { precursor: loginBeforeEx, next: blockedEx })
  if (precursor.kind === 'unattested') return custodyGap(precursor.reason, precursor.detail)
  const cited = [
    unauthEx,
    beforeEx,
    guardEx,
    probeEx,
    afterEx,
    loginBeforeEx,
    blockedEx,
    loginAfterEx,
    elevatedEx,
  ]
  const facts = cited.map(factOf)
  const [unauth, before, guard, probe, after, loginBefore, blocked, loginAfter, elevated] = facts
  if (!unauth || !before || !guard || !probe || !after) return null
  if (!loginBefore || !blocked || !loginAfter || !elevated) return null
  const transcript = sealedTranscript(state.exchanges, factOf)
  if (transcript.kind === 'unsealed') return unsealedTranscriptGap(transcript.exchangeId)
  const identityPath = params.identityPath()
  const mine = readJsonLeaf(beforeEx.responseJson, identityPath)
  const jars = readJsonLeaf(elevatedEx.responseJson, identityPath)
  const actor = personaInfoOf(core, beforeEx.actorPersona).authenticated
    ? beforeEx.actorPersona
    : null
  const same = identityPath.length > 0 && isNonEmptyScalar(mine) && mine === jars
  const request = factorRemovalJarCustodyRequest({
    statePath: params.statePath(),
    identityPath,
    unauthControl: unauth,
    beforeStateReadback: before,
    guardedFactorless: guard,
    factorlessProbe: probe,
    afterStateReadback: after,
    loginCheckBefore: {
      fact: loginBefore,
      mintedCredentialFingerprint: precursor.mintedCredentialFingerprint,
    },
    blockedReadBefore: { fact: blocked },
    loginCheckAfter: {
      fact: loginAfter,
      mintedCredentialFingerprint: sealed.fact.elevatedCredentialFingerprint,
    },
    elevatedReadAfter: {
      fact: elevated,
      rides: {
        principalId: same ? actor : null,
        credentialFingerprint: sealed.fact.elevatedCredentialFingerprint,
      },
    },
    transcript: transcript.facts,
    credentialFingerprintOf: p => (p === null ? null : credentialFingerprintOf(core, p)),
  })
  if (request === null) return custodyGap('factor_omission_unattested', STEP_UP_FACTOR_OMISSION_GAP)
  return { request, cited, vulnClass: 'auth_bypass' }
}

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const isNonEmptyScalar = (v: unknown): v is string | number =>
  (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v))

function readJsonLeaf(root: unknown, segs: readonly string[]): unknown {
  let cur = root
  for (const seg of segs) {
    if (!isRecord(cur) || !Object.hasOwn(cur, seg)) return undefined
    cur = cur[seg]
  }
  return cur
}

/**
 * True iff `enroll` carries a leaf equal to one of `identities` (the enrolled persona id / named tenant) at some
 * own-property JSON path where `after` carries a DIFFERENT non-empty scalar (another principal elevated).
 */
function hasPrincipalLeafMismatch(
  enrollJson: unknown,
  afterJson: unknown,
  identities: ReadonlySet<string>,
): boolean {
  if (!isRecord(enrollJson) || !isRecord(afterJson) || identities.size === 0) return false
  const stack: Array<
    readonly [Readonly<Record<string, unknown>>, Readonly<Record<string, unknown>>]
  > = [[enrollJson, afterJson]]
  for (let next = stack.pop(); next; next = stack.pop()) {
    const [eObj, aObj] = next
    for (const [k, ev] of Object.entries(eObj)) {
      if (!Object.hasOwn(aObj, k)) continue
      const av = aObj[k]
      if (isRecord(ev) && isRecord(av)) {
        stack.push([ev, av])
      } else if (
        typeof ev === 'string' &&
        identities.has(ev.trim().toLowerCase()) &&
        isNonEmptyScalar(av) &&
        String(av).trim().toLowerCase() !== ev.trim().toLowerCase()
      ) {
        return true
      }
    }
  }
  return false
}

/**
 * Principal attributed to `afterRead` once `AuthJarTransitionFact` seals the fresh probe-minted cookie transition. The
 * jar seal proves only that the fresh cookie rode `afterRead`, never WHOM it authenticates, so the enrolled persona is
 * attributed ONLY on a positive wire binding: `enrollmentWitness` (the persona's vault session) and `afterRead` serve
 * the same non-empty scalar at `identityPath`, while the credential-free `beforeRead` on that jar does not (a leaf any
 * caller sees binds no principal). Otherwise `null`, so the kernel rejects `after_readback_persona_mismatch`; an
 * `afterRead` naming a different principal where `enrollmentWitness` carried the persona / tenant id also vetoes.
 */
function resolveElevatedPrincipal(
  core: ProveHostCore,
  identityPath: readonly string[],
  enroll: RecordedRoundExchange,
  before: RecordedRoundExchange,
  after: RecordedRoundExchange,
): string | null {
  const enrollInfo = personaInfoOf(core, enroll.actorPersona)
  if (!enrollInfo.authenticated || identityPath.length === 0) return null
  const eLeaf = readJsonLeaf(enroll.responseJson, identityPath)
  if (!isNonEmptyScalar(eLeaf) || readJsonLeaf(after.responseJson, identityPath) !== eLeaf)
    return null
  if (readJsonLeaf(before.responseJson, identityPath) === eLeaf) return null
  const identities = new Set<string>([enroll.actorPersona.trim().toLowerCase()])
  if (enrollInfo.tenant && enrollInfo.tenant !== 'unresolved') {
    identities.add(enrollInfo.tenant.trim().toLowerCase())
  }
  if (hasPrincipalLeafMismatch(enroll.responseJson, after.responseJson, identities)) return null
  return enroll.actorPersona
}

/** Non-empty digest of wire credential atoms on an anonymous exchange so cookie-bearing pre-login arms never look sessionless. */
function wireAtomsFingerprint(atoms: readonly WireCredentialAtom[]): string {
  const key = atoms
    .map(a => `${a.carrier}:${a.name}:${a.valueHmac}`)
    .sort()
    .join('\0')
  return `wire-atoms:${createHash('sha256').update(key).digest('hex').slice(0, 32)}`
}

/** Shape one recorded exchange into a `StepUpArm` for `session_elevation` over host fact-log wire bytes & jar custody. */
function sessionElevationArmOf(
  core: ProveHostCore,
  state: RoundState,
  factLog: HostFactLog,
  ex: RecordedRoundExchange,
  jarFact: AuthJarTransitionFact,
  afterPrincipal: string | null,
  stepUpFactor?: 'invalid' | 'omitted',
): StepUpArm {
  const base = timedArmOf(core, state, ex)
  const fact = factLog.getExchange(ex.exchangeId)
  const rawReqBody = fact?.rawRequestBody ?? base.requestBody
  const rawResBody = fact?.rawResponseBody ?? base.responseBody ?? ''
  const reqJson = rawReqBody ? safeJsonParse<unknown>(rawReqBody, undefined) : undefined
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
    credentialFingerprint = atoms.length > 0 ? wireAtomsFingerprint(atoms) : null
  }
  const requestHeaders = fact?.requestHeaders ?? base.requestHeaders
  const responseHeaders = fact?.responseHeaders ?? base.responseHeaders
  return {
    ...base,
    ...(requestHeaders !== undefined ? { requestHeaders } : {}),
    ...(responseHeaders !== undefined ? { responseHeaders } : {}),
    ...(rawReqBody !== undefined ? { requestBody: rawReqBody } : {}),
    responseBody: rawResBody,
    ...(reqJson !== undefined ? { requestJson: reqJson } : {}),
    ...(resJson !== undefined ? { responseJson: resJson } : {}),
    principalId,
    credentialFingerprint,
    ...(stepUpFactor ? { stepUpFactor } : {}),
  }
}

/**
 * Login-stage `step_up_bypass` (`effect: 'session_elevation'`) over host-attested `AuthJarTransitionFact` custody.
 * Fails closed with `missing_protocol_state_custody` whenever no verified `kovo.jar()` transition seals
 * `beforeRead -> probe -> afterRead`, when any of the 7 arms is missing, when `wrongFactor` is not the wire factor
 * twin of `probe`, or when any round hop has no sealed host fact-log row (the transcript is never silently partial). Otherwise shapes the 7-arm `SessionElevationInput` for the untouched confirmation kernel.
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
  const [enroll, wrong, wrongRb, unauth, before, probe, after] = [
    'enrollmentWitness',
    'wrongFactor',
    'wrongFactorReadback',
    'unauthControl',
    'beforeRead',
    'probe',
    'afterRead',
  ].map(params.receiptOf)
  if (!before || !probe || !after) {
    return {
      reasonCode: 'missing_protocol_state_custody',
      gap:
        `${LOGIN_SESSION_CUSTODY_GAP_PREFIX}: record enrollmentWitness, wrongFactor, wrongFactorReadback, ` +
        'unauthControl, and beforeRead -> probe -> afterRead on one kovo.jar()',
      subGap: null,
    }
  }
  const sealed = sealAuthJarTransition(core, state, { before, probe, after })
  if (sealed.kind === 'unattested') {
    return {
      reasonCode: 'missing_protocol_state_custody',
      gap: `${LOGIN_SESSION_CUSTODY_GAP_PREFIX}: ${sealed.reason}: ${sealed.detail}`,
      subGap: null,
    }
  }
  if (!enroll || !wrong || !wrongRb || !unauth) {
    return {
      reasonCode: 'missing_protocol_state_custody',
      gap:
        `${LOGIN_SESSION_CUSTODY_GAP_PREFIX}: record all 7 login-stage arms ` +
        '(enrollmentWitness, wrongFactor, wrongFactorReadback, unauthControl, beforeRead, probe, afterRead)',
      subGap: null,
    }
  }
  const wrongFact = factLog.getExchange(wrong.exchangeId)
  const probeFact = factLog.getExchange(probe.exchangeId)
  if (!wrongFact || !probeFact) return null
  if (!stepUpFactorTwinAttested(wrongFact, probeFact)) {
    const subGap = armTargetMismatchOf(contract[0]!, state.exchanges, 'wrongFactor')
    return { reasonCode: 'missing_protocol_state_custody', gap: STEP_UP_FACTOR_TWIN_GAP, subGap }
  }
  const statePath = params.statePath()
  const identityPath = params.identityPath()
  if (identityPath.length === 0) {
    return {
      reasonCode: 'missing_protocol_state_custody',
      gap: SESSION_ELEVATION_IDENTITY_GAP,
      subGap: { gap: 'param_missing', name: 'identityPath' },
    }
  }
  const afterPrincipal = resolveElevatedPrincipal(core, identityPath, enroll, before, after)
  const arm = (ex: RecordedRoundExchange, factor?: 'invalid' | 'omitted') =>
    sessionElevationArmOf(core, state, factLog, ex, sealed.fact, afterPrincipal, factor)
  // Every round hop (the 7 cited arms included) must hold a sealed fact-log row: an arm shaped from the script view
  // alone could hide the intervening write the kernel's order checks look for.
  const transcript = sealedTranscript(state.exchanges, ex =>
    factLog.getExchange(ex.exchangeId) ? arm(ex) : null,
  )
  if (transcript.kind === 'unsealed') return unsealedTranscriptGap(transcript.exchangeId)
  const request = protocolCustodyRequest({
    oracle: 'step_up_bypass',
    input: {
      effect: 'session_elevation',
      statePath: [...statePath],
      enrollmentWitness: arm(enroll),
      wrongFactorControl: arm(wrong, 'invalid'),
      wrongFactorReadback: arm(wrongRb),
      unauthControl: arm(unauth),
      beforeStateReadback: arm(before),
      factorlessProbe: arm(probe, 'omitted'),
      afterStateReadback: arm(after),
      transcript: transcript.facts,
    },
  })
  return {
    request,
    cited: [enroll, wrong, wrongRb, unauth, before, probe, after],
    vulnClass: 'auth_bypass',
  }
}
