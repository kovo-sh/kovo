/**
 * Registry contracts of the `protocol_state` settlement, keyed by kernel sub-oracle (`layer: verify`). The
 * `protocol_state` route's own modes are its sub-oracles (sub-oracle = mode = alias); every sibling route the
 * settlement owns (C104a `forced_session_invalidation`, `credential_redemption`) is one sub-oracle named by its
 * canonical, contracted by its default mode row. Derived from `ORACLE_SPEC_REGISTRY` only (no hand-kept table).
 *
 * Also the shared variant kit of `projector/builders/protocol-state.ts`: the `ProtocolVariant` contract every
 * `oracles/protocol-state/<sub-oracle>.variant.ts` implements, plus the host-custody arm shaping and settlement-param
 * parsing they share. Every arm field is a host fact (persona custody, presented-credential digest, fact-log timing /
 * credential carrier) or stays absent so the kernel rejects fail-closed; the host never decides a verdict.
 */
import { createHash } from 'node:crypto'
import { hasMediaType } from '../../core/http/header-read.ts'
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import type { CausalProofFacadeResult } from '../../kernel/index.ts'
import type {
  ProtocolReadArm,
  ProtocolStateOracleRequest,
} from '../../kernel/oracles/protocol-state.ts'
import { assertNever } from '../../run-status.ts'
import type { ProtocolCustodyRequest } from '../inline/non-authz-dispatch.ts'
import { parseProveJsonPath, type OracleModeSpec } from './oracle-spec-registry.ts'
import { requestJsonOf } from './prove-csrf-request-view.ts'
import { protocolArmWireOf, targetResponseHeadersOf } from './prove-exchange-views.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  describeOracles,
  firstRoleArm,
  resolveOracleRoute,
  type ProveOracleDescriptor,
} from './prove-oracle-routing.ts'
import { liveFactArmIdentityOf } from '../replay/kis-arm-identity.ts'
import type { RaceShape } from './prove-protocol-race-settlement.ts'
import type { ProtocolParamSubGap } from './prove-protocol-state-witness.ts'
import {
  protocolWireCredentialsOf,
  wireJarCookiePlaneOf,
} from './prove-protocol-wire-credentials.ts'
import type {
  ProtocolSubOracle,
  ResolvedProtocolCustodySubGap,
} from './prove-reject-facts-types.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'

const HUB = 'protocol_state'
/** The route settles through this settlement: the hub, or a sibling route that is one sub-oracle. */
export const settlesProtocolState = (route: Pick<ProveOracleDescriptor, 'settlement'>): boolean =>
  route.settlement === HUB
const ROUTES = describeOracles().filter(settlesProtocolState)
const SIBLINGS = ROUTES.filter(r => r.canonical !== HUB)

/** Sub-oracle -> its registry mode contract. */
export const PROTOCOL_STATE_CONTRACTS: ReadonlyMap<string, OracleModeSpec> = new Map(
  ROUTES.flatMap(r =>
    r.canonical === HUB
      ? r.spec.modes.map(m => [m.mode, m] as const)
      : r.spec.modes.filter(m => m.mode === r.defaultMode).map(m => [r.canonical, m] as const),
  ),
)

/** Every sub-oracle name the settlement shapes. */
export const PROTOCOL_STATE_SUB_ORACLES: ReadonlySet<string> = new Set([
  ...(resolveOracleRoute(HUB)?.aliases ?? []),
  ...SIBLINGS.map(r => r.canonical),
])

/** The sub-oracle a (normalized) name selects: a hub alias, a sibling route or alias, or a sibling route's mode. */
export function protocolStateSubOracleNamed(name: string): string | null {
  if (PROTOCOL_STATE_SUB_ORACLES.has(name)) return name
  const route = resolveOracleRoute(name)
  if (route && settlesProtocolState(route) && PROTOCOL_STATE_SUB_ORACLES.has(route.canonical))
    return route.canonical
  return SIBLINGS.find(r => r.spec.modes.some(m => m.mode === name))?.canonical ?? null
}

/**
 * C104a SU1 cross-op step-up role: a same-session factorless call on a DIFFERENT operation than the probe, refused.
 * Alone, its refusal never ties that operation to the probe's effect (any op that refuses the request qualifies, so a
 * clean app permitting factorless in-session removal would confirm), so it never stands in for the host-attested
 * same-op `wrongFactor` twin: settlement refuses it up front. A login-consequence stand-in (the same anonymous login
 * refused before the removal and minting a session after it) proves only that the flag gates login, never that the
 * probe's own operation demanded a factor, so no such second path exists.
 */
export const CROSS_OP_GUARD_ROLE = 'guardedFactorless'

/** The `effect` values that settle on the 5 in-session arms. */
const STEP_UP_IN_SESSION_EFFECTS = [
  'factor_removal',
  'resource_deletion',
  'secret_rotation',
  'identity_rebind',
] as const

/**
 * Every `step_up_bypass` `effect` param the settlement recognises (`credential_rotation` only to refuse it by name), in the settlement's switch order (`prove-protocol-step-up-settlement.ts`
 * checks it `satisfies` the kernel effect union, so a kernel effect rename is a compile error here).
 */
export const STEP_UP_EFFECT_VALUES = [
  ...STEP_UP_IN_SESSION_EFFECTS,
  'session_elevation',
  'credential_rotation',
] as const

/** The settleable `effect` values as the usage hint names them, and what each readback may send. */
const STEP_UP_EFFECT_USAGE =
  `params.effect in_session: ${STEP_UP_IN_SESSION_EFFECTS.join(' | ')}; login stage: session_elevation ` +
  '(credential_rotation is not settleable). beforeRead and afterRead send 1 read request each: fetch form / CSRF ' +
  'tokens in kovo.setup'

export const CROSS_OP_FACTOR_GUARD_GAP =
  'the guardedFactorless slot (a refused factorless call on another operation) does not attest the factor gate on its ' +
  "own: its refusal is not tied to the probe's effect, so it cannot stand in for wrongFactor. Send " +
  "kovo.control('wrongFactor', fn) with the probe's own request plus one wrong factor field (refused) for the " +
  `in-session step_up_bypass contract. ${STEP_UP_EFFECT_USAGE}`

// ===== Shared variant kit of `projector/builders/protocol-state.ts` =====

export type { ProtocolSubOracle } from './prove-reject-facts-types.ts'
type JsonPath = readonly string[]

/** The sub-oracle's registry mode contract (a sub-oracle without one is a registry bug, thrown). */
export function contractOf(oracle: ProtocolSubOracle): OracleModeSpec {
  const spec = PROTOCOL_STATE_CONTRACTS.get(oracle)
  if (!spec) throw new TypeError(`protocol-state settlement: no registry contract for ${oracle}`)
  return spec
}

/** The first recorded exchange tagged `role` under the sub-oracle's contract. */
export const firstRoleOf =
  (state: RoundState, oracle: ProtocolSubOracle) =>
  (role: string): RecordedRoundExchange | undefined =>
    firstRoleArm(state.exchanges, [contractOf(oracle)], role)

/** A settlement param the round's effective args cannot use (reported before the kernel runs). */
export class ProtocolParamError extends Error {
  readonly subGap: ProtocolParamSubGap
  constructor(subGap: ProtocolParamSubGap, message: string) {
    super(message)
    this.subGap = subGap
  }
}

/** The round's settlement args: `--args` overlaid with `kovo.bind({ params })` (conflicts refused at bind time). */
export const paramsOf = (state: RoundState): Readonly<Record<string, unknown>> =>
  effectiveProveArgs(state.bindings)

/**
 * A JSON path param via the one `parseProveJsonPath` grammar (`'/a/b'`, `'a.b'`, `['a', 'b']`); absent = empty
 * (the kernel rejects the missing path), malformed = a `ProtocolParamError` (fail closed with the parse reason).
 */
export function pathArg(state: RoundState, key: string): JsonPath {
  const raw = paramsOf(state)[key]
  if (raw === undefined) return []
  try {
    return parseProveJsonPath(raw as string | readonly string[])
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    const gap = { gap: 'param_malformed', name: key } as const
    throw new ProtocolParamError(gap, `${key} ${JSON.stringify(raw)}: ${err.message}`)
  }
}

export const stringParam = (state: RoundState, key: string): string => {
  const raw = paramsOf(state)[key]
  return typeof raw === 'string' ? raw : ''
}

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')
const headerOf = (headers: Readonly<Record<string, string>>, name: string): string | null =>
  Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? null

/**
 * The registered principal behind one exchange: the authenticated actor persona, else the persona whose vault /
 * session-jar credential the broker attests it transmitted (an anonymous actor replaying a registered session).
 */
function protocolPrincipalOf(
  core: ProveHostCore,
  ex: RecordedRoundExchange,
  wire: Readonly<WireCredentialProvenance> | undefined,
): string | null {
  if (personaInfoOf(core, ex.actorPersona).authenticated) return ex.actorPersona
  const handle = wire?.personaHandle ?? null
  const fromPersonaStore = wire?.sources.some(s => s === 'persona_vault' || s === 'session_jar')
  return handle && fromPersonaStore && personaInfoOf(core, handle).authenticated ? handle : null
}

/** Host custody of one exchange: its fact-log record, registered principal and wire-credential split. */
export function armCustodyOf(core: ProveHostCore, ex: RecordedRoundExchange) {
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
  const wire = fact?.wireCredentialProvenance
  return {
    fact,
    principal: protocolPrincipalOf(core, ex, wire),
    creds: protocolWireCredentialsOf(ex.requestHeaders, fact),
  }
}

/**
 * pmr-fad132589de5: the wire reader's record of a cut `Set-Cookie` line, a cut header value and the raw `Location` lines
 * (absent = unattested, never "clean"), so the kernel never compares a cut or folded header as a whole one.
 */
const headerCutCustodyOf = (
  ex: RecordedRoundExchange,
  fact: ReturnType<typeof armCustodyOf>['fact'],
): Pick<
  ProtocolReadArm,
  'responseSetCookieHeaderTruncated' | 'responseHeaderTruncated' | 'responseLocationCount'
> => ({
  ...(fact?.responseSetCookieHeaderTruncated === true
    ? { responseSetCookieHeaderTruncated: true }
    : {}),
  ...(ex.headerCustody
    ? {
        responseHeaderTruncated: ex.headerCustody.headerTruncated,
        responseLocationCount: ex.headerCustody.locationCount,
      }
    : {}),
})

/**
 * Kernel protocol arm of one recorded exchange. Principal = `protocolPrincipalOf`; the credential fingerprint is the
 * principal's host credential identity, extended with every credential the script presented and, for a principal-less
 * arm, every credential the broker attached (`protocolWireCredentialsOf`), so an anonymous arm riding a session-jar
 * cookie never reads as credential-free. The `Origin` and credential carrier are the broker's recorded wire facts.
 */
export function protocolArmOf(
  core: ProveHostCore,
  state: RoundState,
  ex: RecordedRoundExchange,
): ProtocolReadArm {
  const { fact, principal, creds } = armCustodyOf(core, ex)
  const personaFingerprint = credentialFingerprintOf(core, principal ?? ex.actorPersona)
  const wireCreds = [
    ...(principal ? [`persona:${personaFingerprint}`] : (creds.attached ?? [])),
    ...creds.presented,
  ]
  // Broker-attested ambient auth of the wire request: only a cookie session is browser-ambient (CSRF-reachable).
  const carrier =
    fact?.ambientAuth === 'cookie'
      ? 'cookie'
      : fact?.ambientAuth === 'bearer' || fact?.ambientAuth === 'header'
        ? 'header'
        : null
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    requestJson: requestJsonOf(ex),
    responseJson: ex.responseJson,
    principalId: principal,
    // A registered principal's identity stays bound into the digest of any extra credential it presented.
    credentialFingerprint:
      creds.presented.length > 0 || (!principal && wireCreds.length > 0)
        ? sha256(wireCreds.join('\n')).slice(0, 24)
        : personaFingerprint,
    requestOrigin: headerOf(fact?.requestHeaders ?? ex.requestHeaders, 'origin'),
    credentialCarrier: carrier,
    // c60-96d53360f6 G1: broker-attached jar cookies ride the paired plane by attested value, never off it unseen.
    requestHeaders: wireJarCookiePlaneOf(ex.requestHeaders, fact),
    responseHeaders: targetResponseHeadersOf(ex),
    responseBody: ex.responseBody,
    ...headerCutCustodyOf(ex, fact),
    ...protocolArmWireOf(state, ex),
    // Arm-identity W1 R3 Part B: the broker's sealed egress identity (no fact-log record = `null`, never binds; a live
    // fact the broker projected none onto reads `fact_log_unbound`, as its KIS capture does; never legacy).
    armIdentity: fact === undefined ? null : liveFactArmIdentityOf(fact),
  }
}

/** Host wall-clock spans on an arm: seq is completion-ordered, so the kernel window veto also needs overlap. */
export function timedArmOf(
  core: ProveHostCore,
  state: RoundState,
  ex: RecordedRoundExchange,
): ProtocolReadArm {
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
  const timing = { startedAtMs: fact?.startedAt ?? null, endedAtMs: fact?.endedAt ?? null }
  return { ...protocolArmOf(core, state, ex), ...timing }
}

/**
 * V6C-N2: a `csrf_bypass` arm on the wire form the broker sent. A `FormData` hop records only a `--part` transcript and no
 * `Content-Type` on the round exchange; the fact log holds the RFC 2046 envelope and the header declaring its boundary,
 * so both replace the transcript. CSRF arms only: the sibling oracles compare whole request texts for equality
 * (`requestText`), which a boundary random per send would break.
 */
export function csrfArmOf(
  core: ProveHostCore,
  state: RoundState,
  ex: RecordedRoundExchange,
): ProtocolReadArm {
  const arm = timedArmOf(core, state, ex)
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
  const sent = fact?.requestHeaders ?? null
  const requestBody = fact?.rawRequestBody ?? null
  if (requestBody === null || !hasMediaType(sent, 'multipart/form-data')) return arm
  const isType = ([k]: readonly [string, string]): boolean =>
    k.trim().toLowerCase() === 'content-type'
  const requestHeaders = Object.fromEntries([
    ...Object.entries(arm.requestHeaders ?? {}).filter(h => !isType(h)),
    ...Object.entries(sent ?? {}).filter(isType),
  ])
  return { ...arm, requestHeaders, requestBody }
}

/** A sub-oracle request through the shared non-authz custody adapter. */
export const protocolCustodyRequest = (r: ProtocolStateOracleRequest): ProtocolCustodyRequest => ({
  family: 'protocol_state',
  input: r,
})

export interface ShapedRequest {
  readonly request: ProtocolCustodyRequest
  readonly cited: readonly (RecordedRoundExchange | undefined)[]
  readonly vulnClass: string
  /** Host premise-sourcing gap rendered in a rejection hint (the kernel still decides the verdict). */
  readonly premiseGap?: string
  /** Host target-selection gap rendered on a kernel `target_mismatch` (the kernel still decides). */
  readonly targetGap?: string
  /** Kept-value gap rendered on a kernel `probe_token_not_bypassed` (the kernel still decides). */
  readonly tokenGap?: string
  /** Absent / opaque declared writer role: its `elevated` tier is a fail-closed default, not host evidence. */
  readonly writerRoleGap?: string
}

/** A choreography gap the host names before the kernel runs (the kernel would reject it anyway, less precisely). */
export interface ShapeGap {
  readonly gap: string
  readonly reasonCode: string
  /** The typed custody sub-gap the line renders (`null`: the gap has no typed arm). */
  readonly subGap: ResolvedProtocolCustodySubGap | null
}

/**
 * A round the causal kernel settled itself (P2-2B-2 `jwt_oauth_bypass`: `kernel.evaluateCausalProof`, KIS-tapped): the
 * settlement relays its verdict verbatim (a miss with its typed UNSAT, a confirmation with the cited receipt).
 */
export interface CausalSettled {
  readonly causal: CausalProofFacadeResult
  readonly cited: readonly RecordedRoundExchange[]
  readonly vulnClass: string
}

/** A variant's shaping outcome (`null` = host custody unavailable). */
export type ShapeOutcome = ShapedRequest | ShapeGap | CausalSettled | null

/**
 * One `oracles/protocol-state/<sub-oracle>.variant.ts`: shapes the sub-oracle's kernel request from the round's
 * role-tagged exchanges (a malformed param throws `ProtocolParamError`), names the host obligation a kernel
 * confirmation must still meet (a veto only ever rejects a confirmation, never upgrades a rejection). A variant never sends:
 * the host legs a tag-free `kovo.diff` round leaves to the host are `preparations/protocol-state.ts`.
 */
export interface ProtocolVariant {
  readonly shape: (core: ProveHostCore, state: RoundState) => ShapeOutcome
  readonly vetoConfirmed: (
    core: ProveHostCore,
    state: RoundState,
    resolvedPath: string | undefined,
  ) => RoundExecutionResult | null
}

/** The `vetoConfirmed` of a variant whose kernel confirmation carries no further host obligation. */
export const NO_CONFIRMED_VETO: ProtocolVariant['vetoConfirmed'] = () => null

/** A race shaper's typed result as a settlement outcome: each host gap kind maps onto its classified reject code. */
export function raceOutcome(r: RaceShape): ShapeOutcome {
  switch (r.kind) {
    case 'shaped':
      return { request: r.request, cited: r.cited, vulnClass: 'race_condition' }
    case 'no_custody':
      return null
    case 'burst_missing':
      return { gap: r.gap, reasonCode: 'race_burst_missing', subGap: null }
    case 'fresh_state_unbound':
      return { gap: r.gap, reasonCode: 'race_fresh_state_unbound', subGap: null }
    case 'after_read_unsettled':
      // The live conservation kernel's code for the same twins' settled tail (`reject-codes/conservation.ts`).
      return { gap: r.gap, reasonCode: 'after_read_unsettled', subGap: null }
    case 'witness_unbound':
      return { gap: r.gap, reasonCode: 'missing_protocol_state_custody', subGap: null }
    case 'param_malformed': {
      // The race shaper's only malformed param is the mixed race's `invariant` (`mixedInvariantOf`).
      const subGap = { gap: 'param_malformed', name: 'invariant' } as const
      return { gap: r.gap, reasonCode: 'protocol_state_param_malformed', subGap }
    }
    default:
      return assertNever(r, 'race shape')
  }
}
