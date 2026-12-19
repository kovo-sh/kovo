/**
 * Prove-host `protocol_state` settlement (`layer: verify`): maps a finished round's role-tagged, host-recorded
 * exchanges onto the six untouched protocol-state kernel sub-oracles (`jwt_oauth_bypass`, `csrf_bypass`,
 * `serial_twin_race`, `mixed_op_race`, `authority_twin_mass_assign`, `step_up_bypass`) through the shared non-authz
 * custody adapters (`dispatchNonAuthzCustody`, `stepUpBypassCustodyRequest`; the race sub-oracles shape in
 * `prove-protocol-race-settlement.ts`). Every arm field is a
 * host fact (persona custody, presented-credential digest, fact-log timing / credential carrier, host mints) or stays
 * absent so the kernel rejects fail-closed; the host never decides a verdict and never reads the script's return value.
 * Settlement params are the round's effective args (`--args` overlaid with `kovo.bind({ params })`, conflicts already
 * refused at bind time); every JSON path param goes through `parseProveJsonPath` (`'/a/b'`, `'a.b'`, `['a', 'b']`).
 * Required roles, role synonyms, host mints and params of each sub-oracle come from `ORACLE_SPEC_REGISTRY`.
 * PGT-E5: a confirmed `mixed_op_race` round the causal producer arms is vetoed by a `kernel.evaluateCausalProof` miss.
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { attestWireCustody } from '../../boundary/transport/broker-wire-custody.ts'
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type {
  JwtTamperKind,
  JwtTokenCustody,
  ProtocolReadArm,
  ProtocolStateOracleRequest,
  StepUpFactorBypassInput,
  CredentialRotationInput,
} from '../../kernel/oracles/protocol-state.ts'
import { jwtTokenCustodyGap } from '../../kernel/oracles/protocol-state-jwt.ts'
import { isScalar, readPath, type Scalar } from '../../kernel/oracles/protocol-state-helpers.ts'
import { decodeOp } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import { assertNever } from '../../run-status.ts'
import {
  dispatchNonAuthzCustody,
  stepUpBypassCustodyRequest,
  type NonAuthzCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import { STEP_UP_FACTOR_TWIN_GAP } from '../inline/step-up-factor-twin.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { protocolArmWireOf } from './prove-exchange-views.ts'
import {
  CSRF_CARRIER_GAP,
  csrfTokenStateOf,
  isPlainRecord,
  requestJsonOf,
} from './prove-csrf-token-carrier.ts'
import {
  armJarCustodyOf,
  FORGED_ARM_CUSTODY_GAP,
  isCredentialFreeForgedArm,
  protocolWireCredentialsOf,
  replaysRoundIssuedCredential,
} from './prove-protocol-wire-credentials.ts'
import { declaredPersonaPrivilege, writerAuthorityPrivilege } from './prove-persona-privilege.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { sourceMassAssignPremise } from './prove-mass-assign-premise.ts'
import { firstRoleArm } from './prove-oracle-routing.ts'
import { shapeSessionLifecycle } from './prove-protocol-session-lifecycle.ts'
import {
  CROSS_OP_FACTOR_GUARD_GAP,
  CROSS_OP_GUARD_ROLE,
  PROTOCOL_STATE_CONTRACTS as CONTRACTS,
  PROTOCOL_STATE_SUB_ORACLES as SUB_ORACLES,
  protocolStateSubOracleNamed,
} from './prove-protocol-state-contracts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  type ResolvedProtocolCustodySubGap,
  type RoundRejectFacts,
  withRejectFacts,
} from './prove-reject-facts-types.ts'
import {
  armGapLines,
  armSubGapsOf,
  armTargetMismatchOf,
  citedArmsOf,
  custodyGapFacts,
  type ProtocolParamSubGap,
  protocolCustodyFactsOf,
  subOracleUnresolvedFacts,
} from './prove-protocol-state-witness.ts'
import {
  inferPathTemplate,
  roundProbeOf,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { rejectedSettlement, relayCustodyOutcome } from './prove-terminal-evidence.ts'
import { parseProveJsonPath, type OracleModeSpec } from './oracle-spec-registry.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { mixedOpRaceCausalVeto } from './prove-causal-veto.ts'
import { selectCsrfControl } from './prove-csrf-control-selection.ts'
import { resolveBenignReadPath } from './prove-mass-assign-read-path.ts'
import {
  shapeMixedOpRace,
  shapeSerialTwinRace,
  type RaceShape,
} from './prove-protocol-race-settlement.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

type SubOracle = ProtocolStateOracleRequest['oracle']
type JsonPath = readonly string[]

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')
const headerOf = (headers: Readonly<Record<string, string>>, name: string): string | null =>
  Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? null

function contractOf(oracle: SubOracle): OracleModeSpec {
  const spec = CONTRACTS.get(oracle)
  if (!spec)
    throw new TypeError(`prove-protocol-state-settlement: no registry contract for ${oracle}`)
  return spec
}

/** The sub-oracle's arm choreography, rendered from its registry contract (roles in order, mints, params). */
function armHintOf(oracle: SubOracle): string {
  const c = contractOf(oracle)
  const order = c.chronologyGroups.map(g => g.map(r => `role:'${r}'`).join(' + ')).join(' < ')
  const optional = c.optionalRoles.map(r => `role:'${r}'`).join(', ')
  const mints = c.requiredMints.map(k => `kovo.mint('${k}')`).join(', ')
  const params = c.requiredParams.map(p => `${p.name} (${p.summary})`).join('; ')
  return (
    `${oracle}: ${order}${optional ? `; optional ${optional}` : ''}` +
    `${mints ? `; host mints ${mints}` : ''}` +
    `${params ? `; params via --args or kovo.bind({ params }): ${params}` : ''}.`
  )
}

/** The round's concrete choreography gap lines, rendered FIRST in the rejection hint (empty when arms are present). */
const armGaps = (oracle: SubOracle, state: RoundState): string[] =>
  armGapLines(oracle, armSubGapsOf(oracle, contractOf(oracle), state))

/** The `Fix first (<sub-oracle>): ...` hint lead for `gaps` (empty when there is none). */
const fixFirst = (oracle: SubOracle, gaps: readonly string[]): string =>
  gaps.length > 0 ? `Fix first (${oracle}): ${gaps.join('; ')}. ` : ''
const armGapHint = (oracle: SubOracle, state: RoundState): string =>
  fixFirst(oracle, armGaps(oracle, state))

/** The sub-oracle named by the oracle alias, else by `mode` (`protocol_state` + `mode: '<sub-oracle>'`). */
function subOracleOf(input: ProofScriptInput): SubOracle | null {
  for (const v of [input.oracle, input.mode]) {
    const hit = protocolStateSubOracleNamed(typeof v === 'string' ? v.trim().toLowerCase() : '')
    if (hit) return hit as SubOracle
  }
  return null
}

/** A settlement param the round's effective args cannot use (reported before the kernel runs). */
class ProtocolParamError extends Error {
  readonly subGap: ProtocolParamSubGap
  constructor(subGap: ProtocolParamSubGap, message: string) {
    super(message)
    this.subGap = subGap
  }
}

/** The round's settlement args: `--args` overlaid with `kovo.bind({ params })` (conflicts refused at bind time). */
const paramsOf = (state: RoundState): Readonly<Record<string, unknown>> =>
  effectiveProveArgs(state.bindings)

/**
 * A JSON path param via the one `parseProveJsonPath` grammar (`'/a/b'`, `'a.b'`, `['a', 'b']`); absent = empty
 * (the kernel rejects the missing path), malformed = a `ProtocolParamError` (fail closed with the parse reason).
 */
function pathArg(state: RoundState, key: string): JsonPath {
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

const stringParam = (state: RoundState, key: string): string => {
  const raw = paramsOf(state)[key]
  return typeof raw === 'string' ? raw : ''
}

/** Sorted-key JSON: equal structures spell equal strings whatever their key order; array order is kept. */
const canonicalJson = (v: unknown): string =>
  JSON.stringify(v, (_key, x: unknown) =>
    isPlainRecord(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  )

/**
 * The value the authority twin compares at `path` of a host-parsed request body, read through the kernel's own
 * own-property grammar (array indices included): a scalar leaf as-is, a non-scalar (array / object / null) as its
 * canonical JSON so distinct structures stay distinct, `undefined` when absent.
 */
export function settledValueAt(json: unknown, path: JsonPath): Scalar | undefined {
  const r = readPath(json, path)
  if (!r.found) return undefined
  return isScalar(r.value) ? r.value : canonicalJson(r.value)
}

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
function armCustodyOf(core: ProveHostCore, ex: RecordedRoundExchange) {
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
  const wire = fact?.wireCredentialProvenance
  return {
    fact,
    principal: protocolPrincipalOf(core, ex, wire),
    creds: protocolWireCredentialsOf(ex.requestHeaders, fact),
  }
}

/**
 * Kernel protocol arm of one recorded exchange. Principal = `protocolPrincipalOf`; the credential fingerprint is the
 * principal's host credential identity, extended with every credential the script presented and, for a principal-less
 * arm, every credential the broker attached (`protocolWireCredentialsOf`), so an anonymous arm riding a session-jar
 * cookie never reads as credential-free. The `Origin` and credential carrier are the broker's recorded wire facts.
 */
function protocolArmOf(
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
    requestHeaders: ex.requestHeaders,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    ...protocolArmWireOf(state, ex),
  }
}

/**
 * c55 M2 wire-token custody of a `jwt_oauth_bypass` round: the broker wire-custody primitive (`attestWireCustody`)
 * over each recorded exchange. An arm's JWS is the single one its credential plane carried (broker-attested header
 * names plus every header the canonical predicate classified as script-presented); the served digests union every
 * response of the round (the seam's exact-scrubbed view keeps target-returned tokens readable).
 */
function jwtTokenCustodyOf(
  core: ProveHostCore,
  round: readonly RecordedRoundExchange[],
  arms: Readonly<Record<'baseline' | 'control' | 'probe', RecordedRoundExchange | undefined>>,
): JwtTokenCustody {
  const attest = (ex: RecordedRoundExchange) => {
    const { fact, creds } = armCustodyOf(core, ex)
    const presentedNames = creds.presented.map(c => c.slice(0, c.indexOf(':')))
    return attestWireCustody(undefined, 'default', {
      outboundHeaders: ex.requestHeaders,
      attestedHeaderNames: [
        ...(fact?.wireCredentialProvenance?.headerNames ?? []),
        ...presentedNames,
      ],
      rawResponseHeaders: ex.responseHeaders as IncomingHttpHeaders,
      rawBody: ex.responseBody,
    })
  }
  const token = (ex: RecordedRoundExchange | undefined) => (ex && attest(ex).wireJwt) || null
  return {
    baseline: token(arms.baseline),
    control: token(arms.control),
    probe: token(arms.probe),
    servedJwsDigests: [...new Set(round.flatMap(ex => attest(ex).servedJwsDigests))].sort(),
  }
}

/** Host wall-clock spans on an arm: seq is completion-ordered, so the kernel window veto also needs overlap. */
function timedArmOf(
  core: ProveHostCore,
  state: RoundState,
  ex: RecordedRoundExchange,
): ProtocolReadArm {
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
  const timing = { startedAtMs: fact?.startedAt ?? null, endedAtMs: fact?.endedAt ?? null }
  return { ...protocolArmOf(core, state, ex), ...timing }
}

interface ShapedRequest {
  readonly request: NonAuthzCustodyRequest
  readonly cited: readonly (RecordedRoundExchange | undefined)[]
  readonly vulnClass: string
  /** Host premise-sourcing gap rendered in a rejection hint (the kernel still decides the verdict). */
  readonly premiseGap?: string
  /** Host target-selection gap rendered on a kernel `target_mismatch` (the kernel still decides). */
  readonly targetGap?: string
  /** Absent / opaque declared writer role: its `elevated` tier is a fail-closed default, not host evidence. */
  readonly writerRoleGap?: string
}

/** A choreography gap the host names before the kernel runs (the kernel would reject it anyway, less precisely). */
interface ShapeGap {
  readonly gap: string
  readonly reasonCode: string
  /** The typed custody sub-gap the line renders (`null`: the gap has no typed arm). */
  readonly subGap: ResolvedProtocolCustodySubGap | null
}

type ShapeOutcome = ShapedRequest | ShapeGap | null

/** Shape the sub-oracle's kernel request from the round's role-tagged exchanges (`null` = host custody unavailable). */
function shapeRequest(core: ProveHostCore, state: RoundState, oracle: SubOracle): ShapeOutcome {
  const arms = [contractOf(oracle)]
  const first = (role: string) => firstRoleArm(state.exchanges, arms, role)
  const arm = (ex: RecordedRoundExchange | undefined) =>
    ex ? protocolArmOf(core, state, ex) : null
  const canary = state.canaries.filter(c => c.kind === 'mutationCanary').at(-1)?.plaintext ?? ''
  const wrap = (r: ProtocolStateOracleRequest): NonAuthzCustodyRequest => ({
    family: 'protocol_state',
    input: r,
  })
  switch (oracle) {
    case 'jwt_oauth_bypass': {
      const [baseline, control, probe] = [first('baseline'), first('control'), first('probe')]
      const unauth = first('unauthControl')
      // The forged arms must be provably credential-free apart from the token the script presented.
      const roundFacts = state.exchanges.map(ex => ({
        seq: ex.seq,
        fact: armCustodyOf(core, ex).fact,
      }))
      const forgedUnproven = [control, probe].find(ex => {
        if (!ex) return false
        const { principal, creds, fact } = armCustodyOf(core, ex)
        const jar = armJarCustodyOf({ ...ex, fact }, roundFacts)
        return !isCredentialFreeForgedArm(principal, creds, jar)
      })
      const forgedGap = (subGap: ResolvedProtocolCustodySubGap) => ({
        reasonCode: 'missing_protocol_state_custody',
        gap: FORGED_ARM_CUSTODY_GAP,
        subGap,
      })
      if (forgedUnproven)
        return forgedGap({ gap: 'credential_unbound', persona: forgedUnproven.actorPersona })
      const tamperKind = stringParam(state, 'tamperKind') as JwtTamperKind
      const tokenCustody = jwtTokenCustodyOf(core, state.exchanges, { baseline, control, probe })
      // BH109: a probe replaying an in-run issued credential is genuine auth, whether it rides a header, the query or
      // the body. The kernel's attested JWS plane already vetoes a target-served probe JWS (never confirms, names it
      // precisely); the host gap covers every other carrier.
      const issued =
        probe &&
        replaysRoundIssuedCredential(state.exchanges, probe, armCustodyOf(core, probe).creds)
      if (issued && jwtTokenCustodyGap(tamperKind, tokenCustody)?.[0] !== 'credential_custody')
        return forgedGap({ gap: 'token_custody', tamperKind })
      const request = wrap({
        oracle,
        input: {
          tamperKind,
          validBaseline: arm(baseline),
          invalidControl: arm(control),
          tamperedProbe: arm(probe),
          unauthControl: arm(unauth),
          tokenCustody,
        },
      })
      return { request, cited: [baseline, control, unauth, probe], vulnClass: 'jwt' }
    }
    case 'csrf_bypass': {
      const picked = selectCsrfControl(state.exchanges, contractOf(oracle), first('probe'))
      const [control, unauth, probe, before, after] = [
        picked.control,
        first('unauthControl'),
        first('probe'),
        first('beforeRead'),
        first('afterRead'),
      ]
      const tokenState =
        control && probe
          ? csrfTokenStateOf({ state, control, probe, canary, resourceData: [before, after] })
          : undefined
      if (tokenState === null) {
        const subGap = { gap: 'credential_unbound', persona: control!.actorPersona } as const
        return { reasonCode: 'missing_protocol_state_custody', gap: CSRF_CARRIER_GAP, subGap }
      }
      const timed = (ex: RecordedRoundExchange | undefined) =>
        ex ? timedArmOf(core, state, ex) : null
      const probeArm = probe && { ...timedArmOf(core, state, probe), csrfToken: tokenState ?? null }
      const controlArm = control && {
        ...timedArmOf(core, state, control),
        csrfToken: 'valid' as const,
      }
      const request = wrap({
        oracle,
        input: {
          canary,
          validCsrfControl: controlArm ?? null,
          unauthControl: timed(unauth),
          crossOriginProbe: probeArm ?? null,
          beforeReadback: timed(before),
          afterReadback: timed(after),
          // Host-complete round transcript: the kernel vetoes any uncited write inside the readback window.
          transcript: state.exchanges.map(ex => timedArmOf(core, state, ex)),
          // Host-attested SameSite of the probe's authenticating cookie (fact-log `Set-Cookie`, omitted = `Lax`).
          sessionCookieSameSite: probe
            ? (evidenceFactLog(core.evidence)?.resolveSameSite(probe.exchangeId) ?? null)
            : null,
        },
      })
      const cited = [before, control, unauth, probe, after]
      return {
        request,
        cited,
        vulnClass: 'csrf',
        ...(picked.mismatch && { targetGap: picked.mismatch }),
      }
    }
    case 'serial_twin_race':
      return raceOutcome(shapeSerialTwinRace(core, state, () => pathArg(state, 'statePath')))
    case 'mixed_op_race':
      return raceOutcome(shapeMixedOpRace(core, state, ex => timedArmOf(core, state, ex)))
    case 'authority_twin_mass_assign':
      return shapeMassAssign(core, state)
    case 'step_up_bypass':
      return shapeStepUp(core, state)
    case 'forced_session_invalidation':
    case 'credential_redemption':
      return shapeSessionLifecycle(oracle, {
        first,
        armOf: ex => timedArmOf(core, state, ex),
        exchanges: state.exchanges,
        privilegeOf: persona => declaredPersonaPrivilege(personaInfoOf(core, persona)),
        pathParam: key => pathArg(state, key),
      })
    default:
      return assertNever(oracle, 'protocol_state sub-oracle')
  }
}

/** A race shaper's typed result as a settlement outcome: each host gap kind maps onto its classified reject code. */
function raceOutcome(r: RaceShape): ShapeOutcome {
  switch (r.kind) {
    case 'shaped':
      return { request: r.request, cited: r.cited, vulnClass: 'race_condition' }
    case 'no_custody':
      return null
    case 'burst_missing':
      return { gap: r.gap, reasonCode: 'race_burst_missing', subGap: null }
    case 'fresh_state_unbound':
      return { gap: r.gap, reasonCode: 'race_fresh_state_unbound', subGap: null }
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

/** Mass assignment / prototype pollution authority twin; the restricted-field premise is host-verified evidence. */
function shapeMassAssign(core: ProveHostCore, state: RoundState): ShapedRequest | ShapeGap {
  const arms = [contractOf('authority_twin_mass_assign')]
  const first = (role: string) => firstRoleArm(state.exchanges, arms, role)
  const timedArm = (ex: RecordedRoundExchange) => timedArmOf(core, state, ex)
  const arm = (ex: RecordedRoundExchange | undefined) => (ex ? timedArm(ex) : null)
  const [before, benign, twinRead, probe, after] = [
    first('beforeRead'),
    first('benignControl'),
    first('twinRead'),
    first('probe'),
    first('afterRead'),
  ]
  const vulnClass =
    paramsOf(state)['vulnClass'] === 'prototype_pollution'
      ? 'prototype_pollution'
      : 'mass_assignment'
  const restrictedWritePath = pathArg(state, 'restrictedWritePath')
  const benignFieldPath = pathArg(state, 'benignFieldPath')
  const benignValue = settledValueAt(benign && requestJsonOf(benign), benignFieldPath)
  const read = resolveBenignReadPath({
    explicit:
      paramsOf(state)['benignReadPath'] === undefined ? null : pathArg(state, 'benignReadPath'),
    benignFieldPath,
    benignValue,
    twinReadback: arm(twinRead),
  })
  if ('gap' in read) {
    const subGap = { gap: 'param_missing', name: 'benignReadPath' } as const
    return { gap: read.gap, reasonCode: 'protocol_state_benign_read_path_unresolved', subGap }
  }
  const writer = probe ? personaInfoOf(core, probe.actorPersona) : null
  const tier = probe && writer?.authenticated ? declaredPersonaPrivilege(writer) : null
  const writerRoleGap =
    tier === 'undeclared' || tier === 'anon'
      ? `writer persona '${probe!.actorPersona}' declares no canonical role (${JSON.stringify(writer!.role)}): ` +
        'declare it or prove with a declared low-privilege persona (role-dependent premise)'
      : undefined
  // Multiplexed transports (GraphQL / JSON-RPC / Server Action / WS) share one path: the premise target also names
  // the probe's decoded operation, through the kernel's own decoder (no second decode grammar).
  const sourced =
    vulnClass === 'mass_assignment' && probe
      ? sourceMassAssignPremise({
          core,
          exchanges: state.exchanges,
          probe,
          fieldPath: restrictedWritePath,
          opId: decodeOp(protocolArmOf(core, state, probe)).opId,
          hostOrder: id => roundHostOrder(state, id),
        })
      : null
  const premise = sourced?.kind === 'resolved' ? sourced.premise : null
  const request: NonAuthzCustodyRequest = {
    family: 'protocol_state',
    input: {
      oracle: 'authority_twin_mass_assign',
      input: {
        vulnClass,
        restrictedWritePath,
        restrictedReadPath: pathArg(state, 'restrictedReadPath'),
        attackerValue: settledValueAt(probe && requestJsonOf(probe), restrictedWritePath) ?? '',
        benignFieldPath,
        benignValue: benignValue ?? '',
        benignReadPath: read.path,
        beforeReadback: arm(before),
        benignControlWrite: arm(benign),
        cleanTwinReadback: arm(twinRead),
        probeWrite: arm(probe),
        afterReadback: arm(after),
        transcript: state.exchanges.map(timedArm),
        writerAuthority:
          probe && writer?.authenticated
            ? {
                hostVerified: attestHostVerifiedPremise('writer_authority'),
                principalId: probe.actorPersona,
                privilege: writerAuthorityPrivilege(writer),
                tenant: writer.tenant,
              }
            : null,
        restrictedFieldPremise: premise,
      },
    },
  }
  const evidence = sourced?.kind === 'resolved' ? sourced.evidence : undefined
  const premiseGap = sourced?.kind === 'unresolved' ? sourced.gap : undefined
  const cited = [evidence, before, benign, twinRead, probe, after]
  const gaps = {
    ...(premiseGap ? { premiseGap } : {}),
    ...(writerRoleGap ? { writerRoleGap } : {}),
  }
  return { request, cited, vulnClass, ...gaps }
}

type InSessionStepUpEffect = Exclude<StepUpFactorBypassInput['effect'], 'session_elevation'>
/** Every `step_up_bypass` effect the kernel judges (`evaluateStepUpFactorBypass`), as one closed settlement union. */
type StepUpEffect = StepUpFactorBypassInput['effect'] | CredentialRotationInput['effect']

const STEP_UP_EFFECTS = [
  'factor_removal',
  'resource_deletion',
  'secret_rotation',
  'identity_rebind',
  'session_elevation',
  'credential_rotation',
] as const satisfies readonly StepUpEffect[]

/**
 * Login-stage elevation needs the credential the factor-less PROBE login minted, bound to the principal it resolves to.
 * The host attests credential identity per persona (`credentialFingerprintOf`), and a `persona_login` generation
 * (`<persona>#g<n>`) rides a credential the broker's own vault login minted, not the probe: crediting it would pass the
 * kernel's freshness invariant on a clean twin whose factor-less login only reaches a pending second factor. Settlement
 * refuses the effect up front instead of shaping an input the kernel would mis-credit (pmr-da5088bd3bea).
 */
const LOGIN_SESSION_CUSTODY_GAP =
  "effect 'session_elevation' is not settleable: the host attests credential identity per persona (and per " +
  'persona_login vault generation), not the session a factor-less probe login mints, so it cannot prove the after ' +
  'readback rides a probe-minted credential'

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

/** Step-up factor bypass: an exhaustive switch over the kernel's effects (login-stage effects fail closed up front). */
function shapeStepUp(core: ProveHostCore, state: RoundState): ShapeOutcome {
  const raw = stringParam(state, 'effect')
  // An absent effect is diagnosed only once every arm is recorded, so a round naming the wrong sibling oracle keeps its
  // missing-arm / sibling-class hint; an explicit unrecognised effect is malformed up front.
  if (raw === '') return shapeInSessionStepUp(core, state, { kind: 'absent' })
  const effect = STEP_UP_EFFECTS.find(e => e === raw)
  if (effect === undefined) throw malformedStepUpEffect(raw)
  switch (effect) {
    case 'factor_removal':
    case 'resource_deletion':
    case 'secret_rotation':
    case 'identity_rebind':
      return shapeInSessionStepUp(core, state, { kind: 'known', effect })
    case 'session_elevation':
      return {
        reasonCode: 'missing_protocol_state_custody',
        gap: LOGIN_SESSION_CUSTODY_GAP,
        subGap: null,
      }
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

const malformedStepUpEffect = (raw: string) =>
  new ProtocolParamError(
    { gap: raw === '' ? 'param_missing' : 'param_malformed', name: 'effect' },
    `effect ${JSON.stringify(raw)}: expected one of [${STEP_UP_EFFECTS.join(', ')}]`,
  )

/** In-session step-up over the run fact log's host-recorded exchanges (`null` = no recording fact log or arm). */
function shapeInSessionStepUp(
  core: ProveHostCore,
  state: RoundState,
  param: StepUpEffectParam,
): ShapeOutcome {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return null
  const factOf = (ex: RecordedRoundExchange) => {
    const fact = factLog.getExchange(ex.exchangeId)
    if (!fact) return null
    const authed = personaInfoOf(core, ex.actorPersona).authenticated
    return { ...fact, actor: authed ? ex.actorPersona : null }
  }
  const contract = [contractOf('step_up_bypass')]
  const arms = STEP_UP_ARMS.map(role => firstRoleArm(state.exchanges, contract, role))
  const facts = arms.map(ex => (ex ? factOf(ex) : null))
  const [wrong, unauth, before, probe, after] = facts
  if (!arms[0] && state.exchanges.some(ex => ex.roleTag === CROSS_OP_GUARD_ROLE)) {
    const subGap = { gap: 'role_arm_missing', role: STEP_UP_ARMS[0] } as const
    return { reasonCode: 'missing_protocol_state_custody', gap: CROSS_OP_FACTOR_GUARD_GAP, subGap }
  }
  if (!wrong || !unauth || !before || !probe || !after) return null
  if (param.kind === 'absent') throw malformedStepUpEffect('')
  const request = stepUpBypassCustodyRequest({
    effect: param.effect,
    statePath: pathArg(state, 'statePath'),
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: state.exchanges.flatMap(ex => factOf(ex) ?? []),
    credentialFingerprintOf: p => (p === null ? null : credentialFingerprintOf(core, p)),
  })
  if (request === null) {
    const subGap = armTargetMismatchOf(contract[0]!, state.exchanges, STEP_UP_ARMS[0])
    return { reasonCode: 'missing_protocol_state_custody', gap: STEP_UP_FACTOR_TWIN_GAP, subGap }
  }
  return { request, cited: arms, vulnClass: 'auth_bypass' }
}

/** `protocol_state` -> `dispatchNonAuthzCustody` -> the untouched `evaluateProtocolStateOracle` verdict, relayed. */
export function settleProtocolState(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const oracle = subOracleOf(input)
  const reject = (reasonCode: string, hint: string, facts: RoundRejectFacts | null) =>
    withRejectFacts(rejectedSettlement(pathTemplate, reasonCode, hint, 'protocol_state'), facts)
  if (oracle === null) {
    return reject(
      'missing_protocol_state_oracle',
      `Name the sub-oracle as the oracle or mode: one of [${[...SUB_ORACLES].join(', ')}].`,
      subOracleUnresolvedFacts(input.mode ?? input.oracle),
    )
  }
  const custody = (g: ResolvedProtocolCustodySubGap | null | undefined) =>
    protocolCustodyFactsOf(oracle, g ?? null)
  const armGap = () => armSubGapsOf(oracle, contractOf(oracle), state)[0]
  let shaped: ShapeOutcome
  try {
    shaped = shapeRequest(core, state, oracle)
  } catch (err) {
    if (!(err instanceof ProtocolParamError)) throw err
    const hint = `Malformed param ${err.message}. ${armHintOf(oracle)}`
    return reject('protocol_state_param_malformed', hint, custody(err.subGap))
  }
  if (shaped === null) {
    const hint = `${armGapHint(oracle, state)}${custodyGapFacts(oracle, state)}${armHintOf(oracle)}`
    return reject('missing_protocol_state_custody', hint, custody(armGap()))
  }
  if ('gap' in shaped) {
    const gaps = [...armGaps(oracle, state), shaped.gap]
    const facts =
      shaped.reasonCode === 'missing_protocol_state_custody' ? custodyGapFacts(oracle, state) : ''
    const hint = `${fixFirst(oracle, gaps)}${facts}${armHintOf(oracle)}`
    return reject(shaped.reasonCode, hint, custody(armGap() ?? shaped.subGap))
  }
  const out = dispatchNonAuthzCustody(shaped.request)
  // The untouched kernel judges first; ONLY its exact refusal of the host-defaulted writer tier is remapped (b13104363).
  if (shaped.writerRoleGap && out.reasonCode.endsWith('elevated_writer_role_dependent_premise'))
    return reject(
      'missing_protocol_state_custody',
      `${shaped.writerRoleGap}. ${armHintOf(oracle)}`,
      null,
    )
  const cited = shaped.cited.filter((e): e is RecordedRoundExchange => e !== undefined)
  const probe = roundProbeOf(cited)
  const resolvedPath = probe ? normalizePathTemplate(probe.path) : pathTemplate
  const receipt = {
    mode: oracle,
    vulnClass: shaped.vulnClass,
    exchangeIds: [...new Set(cited.map(e => e.exchangeId))],
  }
  const targetGap = shaped.targetGap ? `${shaped.targetGap}. ` : ''
  const targetMismatch = !out.confirmed && out.reasonCode.endsWith('target_mismatch')
  const mismatch = targetMismatch ? ` ${citedArmsOf(cited)}${targetGap}` : ' '
  const premiseHint =
    shaped.premiseGap && out.reasonCode.endsWith('restricted_premise_missing')
      ? `${shaped.premiseGap}. `
      : ''
  const rejectionHint = out.confirmed
    ? out.reason
    : `${armGapHint(oracle, state)}${out.reason}${mismatch}${premiseHint}${armHintOf(oracle)}`
  // The kernel's obligation diff stays its own; the control-vs-probe operation (or the hint's arm gap) rides beside it.
  const targetFacts = targetMismatch
    ? armTargetMismatchOf(contractOf(oracle), cited, 'control')
    : null
  const relayed = withRejectFacts(
    relayCustodyOutcome(out, resolvedPath, receipt, rejectionHint),
    custody(targetFacts ?? armGap()),
  )
  // PGT-E5: a legacy race confirmation the causal `single_winner` request refuses is vetoed (never upgraded).
  const veto =
    relayed.confirmed && oracle === 'mixed_op_race'
      ? mixedOpRaceCausalVeto(core, state, resolvedPath)
      : null
  return veto ?? relayed
}
