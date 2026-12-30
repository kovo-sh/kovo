/**
 * Prove-host `step_up_bypass` settlement shaping (`layer: verify`) behind `oracles/protocol-state/step-up-contract.variant.ts`:
 * one exhaustive switch over every kernel step-up effect. In-session effects shape the 5-arm request through the shared
 * custody adapter (`stepUpContractCustodyRequest`, host-attested factor twin; a round binding the cross-op
 * `guardedFactorless` instead of the same-op `wrongFactor` is refused up front); `session_elevation` shapes the 7-arm login
 * elevation request only when `sealAuthJarTransition` attests a fresh `kovo.jar()` wire credential transition from
 * `beforeRead -> probe -> afterRead` and `identityPath` binds the enrolled principal on the wire; `credential_rotation` shapes the 6-arm
 * login chain only on an armed `passwordCanary` and two sealed `kovo.jar()` logins (`shapeCredentialRotation`). The
 * caller owns param parsing and error typing (`StepUpSettlementParams`), so a malformed / absent `effect` keeps its
 * original fail-closed position.
 */
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { buildSecretEncodingVariants } from '../../core/redact/redact-variants.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type {
  CredentialRotationInput,
  RotationLoginArm,
  StepUpArm,
  StepUpFactorBypassInput,
} from '../../kernel/oracles/protocol-state.ts'
import { assertNever } from '../../run-status.ts'
import {
  hostRequestBodyPlaneOf,
  stepUpContractCustodyRequest,
  type ProtocolCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import {
  STEP_UP_FACTOR_TWIN_GAP,
  stepUpFactorFields,
  stepUpFactorTwinOf,
  UNTAGGED_STEP_UP_ARM,
  type StepUpFactorTag,
} from '../inline/step-up-factor-twin.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import { wireAtomsFingerprint } from './prove-auth-jar-atom-algebra.ts'
import {
  sealAuthJarTransition,
  sealJarLogin,
  type AuthCredentialTransitionFact,
} from './prove-auth-jar-transition.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { HANDSHAKE_HOP_ROLE, sealedRoundFactOf } from './prove-handshake-ledger.ts'
import { nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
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
import { liveFactArmIdentityOf } from '../replay/kis-arm-identity.ts'

/**
 * The `step_up_bypass` arm contract, as this shaper settles it (`oracles/protocol_state.route.ts` holds the mode card).
 * Every in-session effect binds the 5 {@link STEP_UP_IN_SESSION_ARMS}.
 * `session_elevation` (login-stage) binds those 5 plus `enrollmentWitness` (the enrolled persona's own vault-session
 * read) and `wrongFactorReadback` (the wrong-factor jar's read). It also needs `params.identityPath`, the JSON leaf where
 * `enrollmentWitness` and `afterRead` serve the enrolled principal id and the credential-free `beforeRead` does not.
 * Finally, it needs a host-attested `kovo.jar()` transition: `beforeRead -> probe -> afterRead` on ONE jar, with the
 * probe minting the fresh cookie that `afterRead` carries. A missing piece is named exactly in the rejection.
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

/**
 * `credential_rotation`: `beforeRead` is the rotating user's own read serving their id at `identityPath`; each accepted
 * login (`originalLogin`, `newCredentialLogin`) runs on its own `kovo.jar()` between two such reads.
 */
export const STEP_UP_CREDENTIAL_ROTATION_ARMS = [
  'beforeRead',
  'originalLogin',
  'unauthControl',
  'probe',
  'oldCredentialLogin',
  'newCredentialLogin',
] as const

/** The round's `step_up_bypass` params and contract, as the protocol-state settlement parses them. */
export interface StepUpSettlementParams {
  /** Raw `effect` param (`''` = absent). */
  readonly effect: string
  /** `statePath` param, parsed only once every arm is recorded (throws the caller's malformed-param error). */
  readonly statePath: () => readonly string[]
  /**
   * `identityPath` param binding the jar-minted principal (login-stage effects; `[]` = absent; malformed throws, like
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

/** Prefix of every `credential_rotation` custody refusal: the kernel only judges a fully host-attested login chain. */
const ROTATION_CUSTODY_GAP_PREFIX =
  "effect 'credential_rotation' is not settleable without host-attested login custody"

/** Step-up arms in the shaper's slot order (wrong factor, anonymous control, before, factorless probe, after). */
const STEP_UP_ARMS = STEP_UP_IN_SESSION_ARMS

/** The `session_elevation` login-stage roles outside {@link STEP_UP_ARMS}. */
const SESSION_ELEVATION_ROLES = STEP_UP_SESSION_ELEVATION_CONTRACT.loginRoles

/** Every role any step-up shape cites: each resolves to its ONE causal receipt before shaping. */
export const STEP_UP_ROLES: readonly string[] = [
  ...STEP_UP_ARMS,
  ...SESSION_ELEVATION_ROLES,
  ...STEP_UP_CREDENTIAL_ROTATION_ARMS,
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
      return shapeCredentialRotation(core, state, params)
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
  if (!arms[0] && params.receiptOf(CROSS_OP_GUARD_ROLE) !== undefined) {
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
    // A `factor_removal` wrongFactor on another operation is the cross-op guard shape: name the same-op twin proof.
    const crossOp = param.effect === 'factor_removal' && subGap?.gap === 'arm_target_mismatch'
    const gap = crossOp ? CROSS_OP_FACTOR_GUARD_GAP : STEP_UP_FACTOR_TWIN_GAP
    return { reasonCode: 'missing_protocol_state_custody', gap, subGap }
  }
  return { request, cited: arms, vulnClass: 'auth_bypass' }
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
 * Principal attributed to `afterRead` once `AuthCredentialTransitionFact` seals the fresh probe-minted cookie transition. The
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

/**
 * Login-stage `step_up_bypass` (`effect: 'session_elevation'`) over host-attested `AuthCredentialTransitionFact` custody.
 * Fails closed with `missing_protocol_state_custody` whenever no verified `kovo.jar()` transition seals
 * `beforeRead -> probe -> afterRead`, when any of the 7 arms or `params.identityPath` is missing (each named exactly:
 * `role_arm_missing` / `param_missing`), when `wrongFactor` is not the wire factor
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
  const sealed = sealAuthJarTransition(core, state, { before, ceremony: [probe], after })
  if (sealed.kind === 'unattested') {
    return {
      reasonCode: 'missing_protocol_state_custody',
      gap: `${LOGIN_SESSION_CUSTODY_GAP_PREFIX}: ${sealed.reason}: ${sealed.detail}${identityGap}`,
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
  const twin = stepUpFactorTwinOf(wrongFact, probeFact)
  if (twin.kind === 'unattested') {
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
  const afterPrincipal = resolveElevatedPrincipal(core, identityPath, enroll, before, after)
  const arm = (ex: RecordedRoundExchange, tag: StepUpFactorTag = UNTAGGED_STEP_UP_ARM) =>
    sessionElevationArmOf(core, state, factLog, ex, sealed.fact, afterPrincipal, tag)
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
      wrongFactorControl: arm(wrong, { kind: 'invalid', twin }),
      wrongFactorReadback: arm(wrongRb),
      unauthControl: arm(unauth),
      beforeStateReadback: arm(before),
      factorlessProbe: arm(probe, { kind: 'omitted' }),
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

const rotationGap = (
  gap: string,
  subGap: ResolvedProtocolCustodySubGap | null = null,
): Extract<StepUpShape, { readonly gap: string }> => ({
  reasonCode: 'missing_protocol_state_custody',
  gap: `${ROTATION_CUSTODY_GAP_PREFIX}: ${gap}`,
  subGap,
})

/** Every string leaf of a request body by its path: a JSON document, else an urlencoded form. */
function bodyStrings(text: string): ReadonlyMap<string, string> {
  const root = safeJsonParse<unknown>(text, undefined)
  if (root === undefined) return new Map(new URLSearchParams(text))
  const out = new Map<string, string>()
  const stack: (readonly [string, unknown])[] = [['', root]]
  for (let next = stack.pop(); next; next = stack.pop()) {
    const [path, node] = next
    if (typeof node === 'string') out.set(path, node)
    else if (node !== null && typeof node === 'object')
      for (const [k, v] of Object.entries(node)) stack.push([`${path}/${k}`, v])
  }
  return out
}

/** The original password: `original`'s value at the one body leaf where the new login sends the canary, else `null`. */
function rotatedSecretOf(
  original: HostExchangeFact,
  renewed: HostExchangeFact,
  canary: string,
): string | null {
  const at = [...bodyStrings(renewed.rawRequestBody ?? '')].filter(([, v]) => v === canary)
  const path = at.length === 1 ? at[0]?.[0] : undefined
  const secret =
    path === undefined ? undefined : bodyStrings(original.rawRequestBody ?? '').get(path)
  return secret === undefined || secret === '' ? null : secret
}

function requestPresents(fact: HostExchangeFact, secret: string): boolean {
  const body = fact.rawRequestBody ?? ''
  if (fact.requestPlaneVaultScrubbed === true) return true
  if ([...bodyStrings(body).values()].includes(secret)) return true
  const texts = [fact.url, body, ...Object.values(fact.requestHeaders ?? {})]
  return [secret, ...buildSecretEncodingVariants(secret)].some(v => texts.some(t => t.includes(v)))
}

/**
 * Why the session `probe` rode does not show a missing check, or `null`. Signing in with the current password moments
 * before the change IS presenting it: a target that accepts a recent password login instead of asking again is correct.
 * So every credential the probe presented must come from a sign-in hop that did not carry the original password. A
 * credential whose issuing hop the host cannot name counts as a password sign-in.
 */
function probeSessionGap(
  core: ProveHostCore,
  state: RoundState,
  factLog: HostFactLog,
  probe: RecordedRoundExchange,
  secret: string,
): string | null {
  const slot = core.hostPersonaSessions.get(probe.actorPersona)
  const atoms = factLog.getExchange(probe.exchangeId)?.wireAuthCustody?.wireCredentialAtoms ?? []
  if (slot?.kind !== 'registered' || atoms.length === 0)
    return 'the probe presented no session this round signed in'
  const signIn = state.exchanges.flatMap(ex => {
    const fact = ex.roleTag === HANDSHAKE_HOP_ROLE ? sealedRoundFactOf(ex, factLog) : undefined
    return fact === undefined ? [] : [fact]
  })
  for (const atom of atoms) {
    const token = atom.carrier === 'header' ? slot.headers.get(atom.name)?.split(' ').at(-1) : null
    const issuers = signIn.filter(f =>
      atom.carrier === 'cookie'
        ? f.wireAuthCustody?.setCookieTransitions.some(
            t => t.kind === 'minted' && t.name === atom.name && t.valueHmac === atom.valueHmac,
          )
        : !!token && (f.rawResponseBody ?? '').includes(token),
    )
    if (issuers.length === 0)
      return `no recorded sign-in hop issued the probe's ${atom.carrier} credential "${atom.name}"`
    if (issuers.some(f => requestPresents(f, secret)))
      return (
        "the probe's session was opened with the current password this round, which a recent-login check accepts; " +
        'sign the user in with a flow whose session-issuing step sends no password (e.g. an email link)'
      )
  }
  return null
}

/** A sealed login's session: what it minted, whom `identityPath` says it signs in, and the read that carried it. */
interface RotationSession {
  readonly fingerprint: string
  readonly principal: string | null
  readonly jarFact: AuthCredentialTransitionFact
}

/** One recorded exchange as a rotation arm: sealed wire planes, its wire credential digest, the principal behind it. */
function rotationArmOf(
  core: ProveHostCore,
  state: RoundState,
  ex: RecordedRoundExchange,
  fact: HostExchangeFact,
  session: RotationSession | undefined,
): StepUpArm {
  const base = timedArmOf(core, state, ex)
  const atoms = fact.wireAuthCustody?.wireCredentialAtoms ?? []
  const authed = personaInfoOf(core, ex.actorPersona).authenticated
  const vaultFingerprint = authed ? credentialFingerprintOf(core, ex.actorPersona) : null
  const requestHeaders = session
    ? scriptHeadersOf(base.requestHeaders, ex, session.jarFact)
    : base.requestHeaders
  const responseBody = fact.rawResponseBody ?? base.responseBody ?? ''
  return {
    ...base,
    ...(requestHeaders !== undefined ? { requestHeaders } : {}),
    ...hostRequestBodyPlaneOf(fact.rawRequestBody ?? base.requestBody),
    responseBody,
    responseJson: safeJsonParse<unknown>(responseBody, undefined),
    armIdentity: liveFactArmIdentityOf(fact),
    startedAtMs: fact.startedAt ?? null,
    endedAtMs: fact.endedAt ?? null,
    principalId: session ? session.principal : authed ? ex.actorPersona : null,
    // One digest domain for every wire credential, so the kernel can tell a reused session from a fresh one.
    credentialFingerprint: atoms.length > 0 ? wireAtomsFingerprint(atoms) : vaultFingerprint,
  }
}

/**
 * `step_up_bypass` `credential_rotation`: a user this round signed in changes their password to the host-drawn
 * `passwordCanary` without the current one. Fails closed with a named gap unless the probe carries exactly one canary
 * armed for its own persona, both accepted logins seal on their own `kovo.jar()` (`sealJarLogin`), the probe's session
 * was not itself opened with the password (`probeSessionGap`), and every round hop holds a sealed fact. The kernel
 * (`evaluateCredentialRotation`) judges order, denial, twins and effect.
 */
function shapeCredentialRotation(
  core: ProveHostCore,
  state: RoundState,
  params: StepUpSettlementParams,
): StepUpShape {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return rotationGap('host fact log is unbound')
  const ARMS = STEP_UP_CREDENTIAL_ROTATION_ARMS
  const identityPath = params.identityPath()
  const [own, original, unauth, probe, old, renewed] = ARMS.map(params.receiptOf)
  if (!own || !original || !unauth || !probe || !old || !renewed) {
    const missing = ARMS.filter(r => params.receiptOf(r) === undefined)
    return rotationGap(`missing arm(s) ${missing.join(', ')} (record all of: ${ARMS.join(', ')})`, {
      gap: 'role_arm_missing',
      role: missing[0] ?? 'probe',
    })
  }
  if (identityPath.length === 0)
    return rotationGap(
      "params.identityPath is missing: name the leaf where beforeRead serves the user's own id",
      { gap: 'param_missing', name: 'identityPath' },
    )
  const canaries = nonAuthzMintLedgerOf(state).passwordCanaries.filter(
    c => c.persona === probe.actorPersona && probe.usedHandles.includes(c.mint.mintId),
  )
  const [canary] = canaries
  if (canary === undefined || canaries.length !== 1)
    return rotationGap(
      "the probe must send exactly one armed kovo.mint('passwordCanary', { persona }) of the user it runs as",
    )
  if (own.actorPersona !== probe.actorPersona)
    return rotationGap('beforeRead and probe must run as the same user')
  const sessions = new Map<string, RotationSession>()
  const readbacks = new Map<string, RecordedRoundExchange>()
  for (const login of [original, renewed]) {
    const sealed = sealJarLogin(core, state, login)
    if (sealed.kind === 'unattested') return rotationGap(`${sealed.reason}: ${sealed.detail}`)
    if (sealed.kind === 'nothing_minted') {
      if (login === original) return rotationGap(`originalLogin signed nobody in: ${sealed.detail}`)
      // A refused new login is the expected answer of a correct target: the kernel names what stopped the change.
      readbacks.set(login.exchangeId, sealed.after)
      continue
    }
    const { before, after, fact } = sealed
    const principal = resolveElevatedPrincipal(core, identityPath, own, before, after)
    const fingerprint = fact.elevatedCredentialFingerprint
    sessions.set(login.exchangeId, { fingerprint, principal, jarFact: fact })
    readbacks.set(login.exchangeId, after)
  }
  const originalFact = factLog.getExchange(original.exchangeId)
  const renewedFact = factLog.getExchange(renewed.exchangeId)
  const oldFact = factLog.getExchange(old.exchangeId)
  const readback = readbacks.get(renewed.exchangeId)
  if (!originalFact) return unsealedTranscriptGap(original.exchangeId)
  if (!renewedFact || !readback) return unsealedTranscriptGap(renewed.exchangeId)
  if (!oldFact?.wireAuthCustody) return unsealedTranscriptGap(old.exchangeId)
  const secret = rotatedSecretOf(originalFact, renewedFact, canary.mint.value)
  if (secret === null)
    return rotationGap(
      'newCredentialLogin must be originalLogin with only the password replaced by the passwordCanary',
    )
  const sessionGap = probeSessionGap(core, state, factLog, probe, secret)
  if (sessionGap !== null) return rotationGap(sessionGap)
  const sessionReadBy = new Map(
    [...readbacks].map(([login, after]) => [after.exchangeId, sessions.get(login)]),
  )
  const armOf = (ex: RecordedRoundExchange): StepUpArm | null => {
    const fact = sealedRoundFactOf(ex, factLog)
    return fact?.wireAuthCustody
      ? rotationArmOf(core, state, ex, fact, sessionReadBy.get(ex.exchangeId))
      : null
  }
  const transcript = sealedTranscript(state.exchanges, armOf)
  if (transcript.kind === 'unsealed') return unsealedTranscriptGap(transcript.exchangeId)
  const arms = new Map(transcript.facts.map(a => [a.exchangeId, a]))
  const arm = (ex: RecordedRoundExchange): StepUpArm | null => arms.get(ex.exchangeId) ?? null
  const loginArm = (ex: RecordedRoundExchange): RotationLoginArm | null => {
    const base = arm(ex)
    const minted = sessions.get(ex.exchangeId)
    return (
      base && {
        ...base,
        mintedPrincipalId: minted?.principal ?? null,
        mintedCredentialFingerprint: minted?.fingerprint ?? null,
      }
    )
  }
  // Any cookie the old login still sets may be a session, so it counts as one.
  const oldCookies = oldFact.wireAuthCustody.setCookieTransitions.flatMap(t =>
    t.kind === 'minted'
      ? [{ carrier: 'cookie' as const, name: t.name, valueHmac: t.valueHmac }]
      : [],
  )
  const oldArm = loginArm(old)
  const probeArm = arm(probe)
  const request = protocolCustodyRequest({
    oracle: 'step_up_bypass',
    input: {
      effect: 'credential_rotation',
      passwordCanary: canary.mint.value,
      originalLogin: loginArm(original),
      unauthControl: arm(unauth),
      // No valid factor is attested; the kernel itself rejects a probe that carries the original password anywhere.
      rotationProbe: probeArm && { ...probeArm, ...stepUpFactorFields({ kind: 'omitted' }) },
      oldCredentialLogin: oldArm && {
        ...oldArm,
        mintedCredentialFingerprint:
          oldCookies.length > 0 ? wireAtomsFingerprint(oldCookies) : null,
      },
      newCredentialLogin: loginArm(renewed),
      newSessionReadback: arm(readback),
      transcript: transcript.facts,
    },
  })
  core.onCounter?.('coding_prove.step_up.credential_rotation_shaped')
  return {
    request,
    cited: [own, original, unauth, probe, old, renewed, readback],
    vulnClass: 'auth_bypass',
  }
}
