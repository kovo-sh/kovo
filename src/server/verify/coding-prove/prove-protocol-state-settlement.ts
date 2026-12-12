/**
 * Prove-host `protocol_state` settlement (`layer: verify`): maps a finished round's role-tagged, host-recorded
 * exchanges onto the five untouched protocol-state kernel sub-oracles (`jwt_oauth_bypass`, `csrf_bypass`,
 * `serial_twin_race`, `authority_twin_mass_assign`, `step_up_bypass`) through the shared non-authz custody adapters
 * (`dispatchNonAuthzCustody`, `serialTwinRaceCustodyRequest`, `stepUpBypassCustodyRequest`). Every arm field is a
 * host fact (persona custody, presented-credential digest, fact-log timing / credential carrier, host mints) or stays
 * absent so the kernel rejects fail-closed; the host never decides a verdict and never reads the script's return value.
 * Settlement params are the round's effective args (`--args` overlaid with `kovo.bind({ params })`, conflicts already
 * refused at bind time); every JSON path param goes through `parseProveJsonPath` (`'/a/b'`, `'a.b'`, `['a', 'b']`).
 * Required roles, role synonyms, host mints and params of each sub-oracle come from `ORACLE_SPEC_REGISTRY`.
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
} from '../../kernel/oracles/protocol-state.ts'
import { jwtTokenCustodyGap } from '../../kernel/oracles/protocol-state-jwt.ts'
import { isScalar, readPath, type Scalar } from '../../kernel/oracles/protocol-state-helpers.ts'
import { decodeOp } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import { redact } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { TranscriptStore } from '../../verify-claims.ts'
import {
  dispatchNonAuthzCustody,
  serialTwinRaceCustodyRequest,
  stepUpBypassCustodyRequest,
  type NonAuthzCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import { STEP_UP_FACTOR_TWIN_GAP } from '../inline/step-up-factor-twin.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  CSRF_CARRIER_GAP,
  csrfTokenStateOf,
  isPlainRecord,
  requestJsonOf,
} from './prove-csrf-token-carrier.ts'
import {
  FORGED_ARM_CUSTODY_GAP,
  isCredentialFreeForgedArm,
  protocolWireCredentialsOf,
  replaysRoundIssuedCredential,
  roundJarMayAttach,
} from './prove-protocol-wire-credentials.ts'
import { writerAuthorityPrivilege } from './prove-persona-privilege.ts'
import { sourceMassAssignPremise } from './prove-mass-assign-premise.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { rejectedSettlement, relayCustodyOutcome } from './prove-terminal-evidence.ts'
import { parseProveJsonPath, type OracleModeSpec } from './oracle-spec-registry.ts'
import { effectiveProveArgs } from './prove-explicit-bindings.ts'
import { firstRoleArm } from './prove-preflight-linter.ts'
import { resolveBenignReadPath } from './prove-mass-assign-read-path.ts'

// C56 M8 `mixed_op_race` is kernel-only until its registry mode + host arm shaping land (separate wiring stream).
type SubOracle = Exclude<ProtocolStateOracleRequest['oracle'], 'mixed_op_race'>
type JsonPath = readonly string[]

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** The `protocol_state` route's registry mode contracts, keyed by sub-oracle (= mode name). */
const CONTRACTS: ReadonlyMap<string, OracleModeSpec> = new Map(
  (resolveOracleRoute('protocol_state')?.spec.modes ?? []).map(m => [m.mode, m] as const),
)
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

/**
 * Arm whose request must carry a host-minted `mutationCanary` handle (the kernel reads the canary from it);
 * `adoptable`: a `kovo.adopt` anchored on the arm's own 2xx exchange names its fresh state instead.
 */
const CANARY_CARRIER: Readonly<
  Partial<Record<SubOracle, { readonly role: string; readonly adoptable: boolean }>>
> = {
  csrf_bypass: { role: 'probe', adoptable: false },
  serial_twin_race: { role: 'freshState', adoptable: true },
}

/**
 * The round's concrete choreography gap, rendered FIRST in the rejection hint: absent role tags, and (for a
 * canary-carrying sub-oracle) a carrier arm whose recorded request used no host-minted `mutationCanary` handle
 * (nor, where adoptable, an anchored `kovo.adopt`). Host facts only; empty when the arms are all present.
 */
function armGaps(oracle: SubOracle, state: RoundState): string[] {
  const c = contractOf(oracle)
  const missing = c.requiredRoles.filter(r => firstRoleArm(state.exchanges, [c], r) === undefined)
  const gaps = missing.length > 0 ? [`missing ${missing.map(r => `role:'${r}'`).join(', ')}`] : []
  const carrier = CANARY_CARRIER[oracle]
  const canaries = new Set(
    state.canaries.filter(m => m.kind === 'mutationCanary').map(m => m.handle),
  )
  const unbound = (e: RecordedRoundExchange): boolean =>
    !e.usedHandles.some(h => canaries.has(h)) &&
    !(carrier?.adoptable && state.bindings.adopted.some(a => a.exchangeId === e.exchangeId))
  if (carrier && state.exchanges.some(e => e.roleTag === carrier.role && unbound(e))) {
    gaps.push(
      `each role:'${carrier.role}' request body must carry its own kovo.mint('mutationCanary') handle ` +
        "(const c = kovo.mint('mutationCanary'); json: { FIELD: c })" +
        (carrier.adoptable ? ", or kovo.adopt(res, '/id') its own 2xx response" : ''),
    )
  }
  return gaps
}

/** The `Fix first (<sub-oracle>): ...` hint lead for `gaps` (empty when there is none). */
const fixFirst = (oracle: SubOracle, gaps: readonly string[]): string =>
  gaps.length > 0 ? `Fix first (${oracle}): ${gaps.join('; ')}. ` : ''
const armGapHint = (oracle: SubOracle, state: RoundState): string =>
  fixFirst(oracle, armGaps(oracle, state))

/**
 * `Cited arms: role:'<tag>' METHOD /path; ...` over role-tagged host-recorded exchanges (distinct lines, so a burst
 * renders once). Method + credential-redacted path only: never query, headers, or bodies. Empty when none is tagged.
 */
function citedArmsOf(exchanges: readonly (RecordedRoundExchange | undefined)[]): string {
  const lines = new Set<string>()
  for (const e of exchanges) {
    if (e?.roleTag) lines.add(`role:'${e.roleTag}' ${e.method.toUpperCase()} ${redact(e.path)}`)
  }
  return lines.size > 0 ? `Cited arms: ${[...lines].join('; ')}. ` : ''
}

/**
 * Sibling `protocol_state` sub-oracles and their required roles (registry contracts), leading with every sibling whose
 * required roles the round's tags (synonyms included) already satisfy, so a mis-named class pivots instead of looping.
 */
function siblingOraclesOf(oracle: SubOracle, state: RoundState): string {
  const siblings = [...CONTRACTS.values()].filter(c => c.mode !== oracle)
  const roles = (c: OracleModeSpec): string => c.requiredRoles.map(r => `role:'${r}'`).join(', ')
  const fits = siblings.filter(c =>
    c.requiredRoles.every(r => firstRoleArm(state.exchanges, [c], r) !== undefined),
  )
  const lead = fits.map(
    c => `The round's role tags satisfy ${c.mode}; name oracle '${c.mode}' if that is the class. `,
  )
  return `${lead.join('')}Sibling protocol_state oracles: ${siblings.map(c => `${c.mode} needs ${roles(c)}`).join('; ')}. `
}

/** Mismatch facts for a `missing_protocol_state_custody` / `*target_mismatch` rejection (host facts only). */
const custodyGapFacts = (oracle: SubOracle, state: RoundState): string =>
  `${citedArmsOf(state.exchanges)}${siblingOraclesOf(oracle, state)}`

const SUB_ORACLES: ReadonlySet<string> = new Set(
  resolveOracleRoute('protocol_state')?.aliases ?? [],
)

/** The sub-oracle named by the oracle alias, else by `mode` (`protocol_state` + `mode: '<sub-oracle>'`). */
function subOracleOf(input: ProofScriptInput): SubOracle | null {
  for (const v of [input.oracle, input.mode]) {
    const name = typeof v === 'string' ? v.trim().toLowerCase() : ''
    if (SUB_ORACLES.has(name)) return name as SubOracle
  }
  return null
}

/** A settlement param the round's effective args cannot use (reported before the kernel runs). */
class ProtocolParamError extends Error {}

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
    throw new ProtocolParamError(`${key} ${JSON.stringify(raw)}: ${err.message}`)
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
function protocolArmOf(core: ProveHostCore, ex: RecordedRoundExchange): ProtocolReadArm {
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
function timedArmOf(core: ProveHostCore, ex: RecordedRoundExchange): ProtocolReadArm {
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
  const timing = { startedAtMs: fact?.startedAt ?? null, endedAtMs: fact?.endedAt ?? null }
  return { ...protocolArmOf(core, ex), ...timing }
}

/** A scratch transcript of the round's host facts (start time + duration from the run fact log) for race custody. */
function raceTranscriptOf(
  core: ProveHostCore,
  exchanges: readonly RecordedRoundExchange[],
): { transcript: TranscriptStore; idOf: Map<string, string> } | null {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return null
  const transcript = new TranscriptStore(undefined, { runId: core.runId })
  const idOf = new Map<string, string>()
  for (const ex of [...exchanges].sort((a, b) => a.seq - b.seq)) {
    const fact = factLog.getExchange(ex.exchangeId)
    const rec = transcript.record({
      op: 'http',
      startedAt: fact?.startedAt ?? Number.NaN,
      durationMs: (fact?.endedAt ?? Number.NaN) - (fact?.startedAt ?? Number.NaN),
      request: {
        origin: ex.origin,
        method: ex.method,
        pathAndQuery: ex.pathAndQuery,
        headers: { ...ex.requestHeaders },
        bodyBytes: Buffer.byteLength(ex.requestBody ?? ''),
        bodySha256: sha256(ex.requestBody ?? ''),
        personaHandle: personaInfoOf(core, ex.actorPersona).authenticated ? ex.actorPersona : null,
        nonce: '',
      },
      response: {
        status: ex.status,
        headers: { ...ex.responseHeaders },
        bodyBytes: Buffer.byteLength(ex.responseBody),
        bodySha256: sha256(ex.responseBody),
        mediaType: headerOf(ex.responseHeaders, 'content-type') ?? '',
      },
      body: ex.responseBody,
      rawRequestBody: ex.requestBody ?? '',
    })
    idOf.set(ex.exchangeId, rec.exchangeId)
  }
  return { transcript, idOf }
}

interface ShapedRequest {
  readonly request: NonAuthzCustodyRequest
  readonly cited: readonly (RecordedRoundExchange | undefined)[]
  readonly vulnClass: string
  /** Host premise-sourcing gap rendered in a rejection hint (the kernel still decides the verdict). */
  readonly premiseGap?: string
}

/** A choreography gap the host names before the kernel runs (the kernel would reject it anyway, less precisely). */
interface ShapeGap {
  readonly gap: string
  readonly reasonCode: string
}

type ShapeOutcome = ShapedRequest | ShapeGap | null

/** Shape the sub-oracle's kernel request from the round's role-tagged exchanges (`null` = host custody unavailable). */
function shapeRequest(core: ProveHostCore, state: RoundState, oracle: SubOracle): ShapeOutcome {
  const arms = [contractOf(oracle)]
  const first = (role: string) => firstRoleArm(state.exchanges, arms, role)
  const arm = (ex: RecordedRoundExchange | undefined) => (ex ? protocolArmOf(core, ex) : null)
  const canary = state.canaries.filter(c => c.kind === 'mutationCanary').at(-1)?.plaintext ?? ''
  const wrap = (r: ProtocolStateOracleRequest): NonAuthzCustodyRequest => ({
    family: 'protocol_state',
    input: r,
  })
  switch (oracle) {
    case 'jwt_oauth_bypass': {
      const [baseline, control, probe] = [first('baseline'), first('control'), first('probe')]
      // The forged arms must be provably credential-free apart from the token the script presented.
      const anonRound = state.exchanges.filter(ex => armCustodyOf(core, ex).principal === null)
      const forgedUnproven = [control, probe].some(ex => {
        if (!ex) return false
        const { principal, creds } = armCustodyOf(core, ex)
        return !isCredentialFreeForgedArm(principal, creds, roundJarMayAttach(anonRound, ex))
      })
      const forgedGap = {
        reasonCode: 'missing_protocol_state_custody',
        gap: FORGED_ARM_CUSTODY_GAP,
      }
      if (forgedUnproven) return forgedGap
      const tamperKind = stringParam(state, 'tamperKind') as JwtTamperKind
      const tokenCustody = jwtTokenCustodyOf(core, state.exchanges, { baseline, control, probe })
      // BH109: a probe replaying an in-run issued credential is genuine auth, whether it rides a header, the query or
      // the body. The kernel's attested JWS plane already vetoes a target-served probe JWS (never confirms, names it
      // precisely); the host gap covers every other carrier.
      const issued =
        probe &&
        replaysRoundIssuedCredential(state.exchanges, probe, armCustodyOf(core, probe).creds)
      if (issued && jwtTokenCustodyGap(tamperKind, tokenCustody)?.[0] !== 'credential_custody')
        return forgedGap
      const request = wrap({
        oracle,
        input: {
          tamperKind,
          validBaseline: arm(baseline),
          invalidControl: arm(control),
          tamperedProbe: arm(probe),
          tokenCustody,
        },
      })
      return { request, cited: [baseline, control, probe], vulnClass: 'jwt' }
    }
    case 'csrf_bypass': {
      const [control, unauth, probe, before, after] = [
        first('control'),
        first('unauthControl'),
        first('probe'),
        first('beforeRead'),
        first('afterRead'),
      ]
      const tokenState =
        control && probe
          ? csrfTokenStateOf({ state, control, probe, canary, resourceData: [before, after] })
          : undefined
      if (tokenState === null)
        return { reasonCode: 'missing_protocol_state_custody', gap: CSRF_CARRIER_GAP }
      const timed = (ex: RecordedRoundExchange | undefined) => (ex ? timedArmOf(core, ex) : null)
      const probeArm = probe && { ...timedArmOf(core, probe), csrfToken: tokenState ?? null }
      const controlArm = control && { ...timedArmOf(core, control), csrfToken: 'valid' as const }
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
          transcript: state.exchanges.map(ex => timedArmOf(core, ex)),
        },
      })
      return { request, cited: [before, control, unauth, probe, after], vulnClass: 'csrf' }
    }
    case 'serial_twin_race':
      return shapeSerialTwinRace(core, state)
    case 'authority_twin_mass_assign':
      return shapeMassAssign(core, state)
    case 'step_up_bypass':
      return shapeStepUp(core, state)
    default:
      return assertNever(oracle, 'protocol_state sub-oracle')
  }
}

/**
 * The fresh-state identity a twin's `role:'freshState'` setup minted: the host-minted `mutationCanary` handle its
 * request carried, else a `kovo.adopt(freshRes, pointer)` value anchored on that exact recorded 2xx exchange.
 */
function freshStateOf(
  state: RoundState,
  fresh: RecordedRoundExchange,
  canaryPlaintexts: ReadonlyMap<string, string>,
): { readonly id: string; readonly token: string } | null {
  const minted = fresh.usedHandles.find(h => canaryPlaintexts.has(h))
  if (minted !== undefined) return { id: minted, token: canaryPlaintexts.get(minted)! }
  const adopted = state.bindings.adopted.filter(a => a.exchangeId === fresh.exchangeId).at(-1)
  // The adopted VALUE is the identity: two twins adopting one value share one state (the kernel rejects it).
  return adopted === undefined ? null : { id: `adopt:${adopted.value}`, token: adopted.value }
}

const FRESH_STATE_FIX =
  "each twin needs its own role:'freshState' setup carrying a fresh kovo.mint('mutationCanary') handle, or " +
  "kovo.adopt(freshRes, '/id') of that setup's 2xx response, sent before the twin's role:'beforeRead'"

/** Twin custody: each burst's bracketing readbacks and the fresh state its own setup minted (handle or adopt). */
function shapeSerialTwinRace(core: ProveHostCore, state: RoundState): ShapeOutcome {
  const xs = state.exchanges
  const parallel = xs.filter(e => e.roleTag === 'parallel')
  const serial = xs.filter(e => e.roleTag === 'serial')
  const emptyBurst = [
    ...(parallel.length === 0 ? ["role:'parallel'"] : []),
    ...(serial.length === 0 ? ["role:'serial'"] : []),
  ]
  if (emptyBurst.length > 0) {
    const gap = `no ${emptyBurst.join(' / ')} burst exchange was recorded (tag every burst request)`
    return { gap, reasonCode: 'race_burst_missing' }
  }
  const built = raceTranscriptOf(core, xs)
  if (!built) return null
  const { transcript, idOf } = built
  const gx = (ex: RecordedRoundExchange | undefined): string =>
    ex ? (idOf.get(ex.exchangeId) ?? '') : ''
  const canaryPlaintexts = new Map(
    state.canaries.filter(c => c.kind === 'mutationCanary').map(c => [c.handle, c.plaintext]),
  )
  const twin = (batch: readonly RecordedRoundExchange[]) => {
    const lo = Math.min(...batch.map(e => e.seq))
    const hi = Math.max(...batch.map(e => e.seq))
    const before = xs.filter(e => e.roleTag === 'beforeRead' && e.seq < lo).at(-1)
    const after = xs.find(e => e.roleTag === 'afterRead' && e.seq > hi)
    const fresh = xs.filter(e => e.roleTag === 'freshState' && e.seq < (before?.seq ?? lo)).at(-1)
    const freshState = fresh ? freshStateOf(state, fresh, canaryPlaintexts) : null
    return { before, after, fresh, freshState }
  }
  const [p, s] = [twin(parallel), twin(serial)]
  const unbound = (['parallel', 'serial'] as const).flatMap((side, i) => {
    const t = i === 0 ? p : s
    if (t.freshState !== null) return []
    return [
      t.fresh
        ? `the ${side} twin's role:'freshState' ${t.fresh.exchangeId} carried no host-minted mutationCanary ` +
          'handle and no kovo.adopt is anchored on it'
        : `the ${side} twin has no role:'freshState' exchange before its burst`,
    ]
  })
  if (unbound.length > 0) {
    return {
      gap: `${unbound.join('; ')}: ${FRESH_STATE_FIX}`,
      reasonCode: 'race_fresh_state_unbound',
    }
  }
  const request = serialTwinRaceCustodyRequest({
    transcript,
    batchId: `${core.runId}:r${state.round}:race`,
    burst: parallel.map(e => ({ exchangeId: gx(e), status: e.status })),
    serial: serial.map(e => ({ exchangeId: gx(e), status: e.status })),
    state: {
      kind: 'fresh_twins',
      statePath: pathArg(state, 'statePath'),
      parallel: {
        freshStateId: p.freshState!.id,
        freshStateToken: p.freshState!.token,
        beforeReadId: gx(p.before),
        afterReadId: gx(p.after),
      },
      serial: {
        freshStateId: s.freshState!.id,
        freshStateToken: s.freshState!.token,
        beforeReadId: gx(s.before),
        afterReadId: gx(s.after),
      },
    },
  })
  const cited = [p.fresh, p.before, ...parallel, p.after, s.fresh, s.before, ...serial, s.after]
  return { request, cited, vulnClass: 'race_condition' }
}

/** Mass assignment / prototype pollution authority twin; the restricted-field premise is host-verified evidence. */
function shapeMassAssign(core: ProveHostCore, state: RoundState): ShapedRequest | ShapeGap {
  const arms = [contractOf('authority_twin_mass_assign')]
  const first = (role: string) => firstRoleArm(state.exchanges, arms, role)
  const timedArm = (ex: RecordedRoundExchange) => timedArmOf(core, ex)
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
  if ('gap' in read)
    return { gap: read.gap, reasonCode: 'protocol_state_benign_read_path_unresolved' }
  const writer = probe ? personaInfoOf(core, probe.actorPersona) : null
  // Multiplexed transports (GraphQL / JSON-RPC / Server Action / WS) share one path: the premise target also names
  // the probe's decoded operation, through the kernel's own decoder (no second decode grammar).
  const sourced =
    vulnClass === 'mass_assignment' && probe
      ? sourceMassAssignPremise({
          core,
          exchanges: state.exchanges,
          probe,
          fieldPath: restrictedWritePath,
          opId: decodeOp(protocolArmOf(core, probe)).opId,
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
                hostVerified: true,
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
  return { request, cited, vulnClass, ...(premiseGap ? { premiseGap } : {}) }
}

/** In-session step-up effects: every arm is the enrolled persona's own session, so persona custody is the credential. */
const IN_SESSION_EFFECTS = [
  'factor_removal',
  'resource_deletion',
  'secret_rotation',
  'identity_rebind',
] as const satisfies readonly StepUpFactorBypassInput['effect'][]

/**
 * Login-stage elevation needs the credential the factor-less login minted, bound to the principal it resolves to. The
 * host attests credential identity per persona (`credentialFingerprintOf`), so an enrolled principal's after readback
 * always repeats its enrollment credential and the kernel's login-stage invariants can never hold on a host-shaped
 * round. Settlement refuses the effect up front instead of shaping an unconfirmable kernel input (pmr-da5088bd3bea).
 */
const LOGIN_SESSION_CUSTODY_GAP =
  "effect 'session_elevation' is not settleable: the host attests credential identity per persona, not the " +
  'session a factor-less login mints, so it cannot prove the after readback rides a probe-minted credential'

/** Step-up arms in the shaper's slot order (wrong factor, anonymous control, before, factorless probe, after). */
const STEP_UP_ARMS = ['wrongFactor', 'unauthControl', 'beforeRead', 'probe', 'afterRead'] as const

/** Step-up factor bypass over the run fact log's host-recorded exchanges (`null` = no recording fact log). */
function shapeStepUp(core: ProveHostCore, state: RoundState): ShapeOutcome {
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
  if (!wrong || !unauth || !before || !probe || !after) return null
  const effect = stringParam(state, 'effect')
  if (effect === 'session_elevation')
    return { reasonCode: 'missing_protocol_state_custody', gap: LOGIN_SESSION_CUSTODY_GAP }
  const inSession = IN_SESSION_EFFECTS.find(e => e === effect)
  if (!inSession) {
    const want = [...IN_SESSION_EFFECTS, 'session_elevation'].join(', ')
    throw new ProtocolParamError(`effect ${JSON.stringify(effect)}: expected one of [${want}]`)
  }
  const request = stepUpBypassCustodyRequest({
    effect: inSession,
    statePath: pathArg(state, 'statePath'),
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: state.exchanges.flatMap(ex => factOf(ex) ?? []),
    credentialFingerprintOf: p => (p === null ? null : credentialFingerprintOf(core, p)),
  })
  if (request === null)
    return { reasonCode: 'missing_protocol_state_custody', gap: STEP_UP_FACTOR_TWIN_GAP }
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
  const reject = (reasonCode: string, hint: string): RoundExecutionResult =>
    rejectedSettlement(pathTemplate, reasonCode, hint, 'protocol_state')
  if (oracle === null) {
    return reject(
      'missing_protocol_state_oracle',
      `Name the sub-oracle as the oracle or mode: one of [${[...SUB_ORACLES].join(', ')}].`,
    )
  }
  let shaped: ShapeOutcome
  try {
    shaped = shapeRequest(core, state, oracle)
  } catch (err) {
    if (!(err instanceof ProtocolParamError)) throw err
    return reject(
      'protocol_state_param_malformed',
      `Malformed param ${err.message}. ${armHintOf(oracle)}`,
    )
  }
  if (shaped === null) {
    return reject(
      'missing_protocol_state_custody',
      `${armGapHint(oracle, state)}${custodyGapFacts(oracle, state)}${armHintOf(oracle)}`,
    )
  }
  if ('gap' in shaped) {
    const gaps = [...armGaps(oracle, state), shaped.gap]
    const facts =
      shaped.reasonCode === 'missing_protocol_state_custody' ? custodyGapFacts(oracle, state) : ''
    return reject(shaped.reasonCode, `${fixFirst(oracle, gaps)}${facts}${armHintOf(oracle)}`)
  }
  const out = dispatchNonAuthzCustody(shaped.request)
  const cited = shaped.cited.filter((e): e is RecordedRoundExchange => e !== undefined)
  const probe = cited.find(e => e.roleTag === 'probe') ?? cited.at(-1)
  const resolvedPath = probe ? normalizePathTemplate(probe.path) : pathTemplate
  const receipt = {
    mode: oracle,
    vulnClass: shaped.vulnClass,
    exchangeIds: [...new Set(cited.map(e => e.exchangeId))],
  }
  const mismatch = out.reasonCode.endsWith('target_mismatch') ? ` ${citedArmsOf(cited)}` : ' '
  const premiseHint =
    shaped.premiseGap && out.reasonCode.endsWith('restricted_premise_missing')
      ? `${shaped.premiseGap}. `
      : ''
  const rejectionHint = out.confirmed
    ? out.reason
    : `${armGapHint(oracle, state)}${out.reason}${mismatch}${premiseHint}${armHintOf(oracle)}`
  return relayCustodyOutcome(out, resolvedPath, receipt, rejectionHint)
}
