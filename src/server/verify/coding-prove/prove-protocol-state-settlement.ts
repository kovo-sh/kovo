/**
 * Prove-host `protocol_state` settlement (`layer: verify`): maps a finished round's role-tagged, host-recorded
 * exchanges onto the five untouched protocol-state kernel sub-oracles (`jwt_oauth_bypass`, `csrf_bypass`,
 * `serial_twin_race`, `authority_twin_mass_assign`, `step_up_bypass`) through the shared non-authz custody adapters
 * (`dispatchNonAuthzCustody`, `serialTwinRaceCustodyRequest`, `stepUpBypassCustodyRequest`). Every arm field is a
 * host fact (persona custody, presented-credential digest, fact-log timing / credential carrier, host mints) or stays
 * absent so the kernel rejects fail-closed; the host never decides a verdict and never reads the script's return value.
 */
import { createHash } from 'node:crypto'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type {
  JwtTamperKind,
  ProtocolReadArm,
  ProtocolStateOracleRequest,
  StepUpFactorBypassInput,
} from '../../kernel/oracles/protocol-state.ts'
import type { RestrictedFieldPremise } from '../../kernel/oracles/protocol-state-mass-premise.ts'
import { roleRank } from '../../oracle-invariants.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { assertNever } from '../../run-status.ts'
import { TranscriptStore } from '../../verify-claims.ts'
import {
  dispatchNonAuthzCustody,
  serialTwinRaceCustodyRequest,
  stepUpBypassCustodyRequest,
  type NonAuthzCustodyRequest,
} from '../inline/non-authz-dispatch.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { machineCode } from './prove-terminal-evidence.ts'

type SubOracle = ProtocolStateOracleRequest['oracle']
type JsonPath = readonly string[]

const PRIVILEGED_ROLE_FLOOR = roleRank('admin') ?? 2
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

const ARM_HINTS: Readonly<Record<SubOracle, string>> = {
  jwt_oauth_bypass:
    "jwt_oauth_bypass: role:'baseline' (genuine persona credential, substantive 2xx), role:'control' (garbage " +
    "credential, 401/403), role:'probe' (forged credential) on one route; kovo.args.tamperKind names the forgery.",
  csrf_bypass:
    "csrf_bypass: one cookie-session victim persona: role:'beforeRead' GET < role:'probe' cross-origin write (Origin " +
    "header, CSRF token omitted / wrong, body carries kovo.mint('mutationCanary')) < role:'afterRead' GET, plus " +
    "role:'control' (same write with a valid token, outside the read window) and an anonymous role:'unauthControl'.",
  serial_twin_race:
    "serial_twin_race: per twin, role:'freshState' (fresh state carrying its own kovo.mint('mutationCanary')) < " +
    "role:'beforeRead' GET < burst (role:'parallel' concurrently, then role:'serial' one at a time on the second " +
    "fresh state) < role:'afterRead' GET; kovo.args.statePath locates the conserved number in the readbacks.",
  authority_twin_mass_assign:
    "authority_twin_mass_assign: role:'beforeRead' < role:'benignControl' write < role:'twinRead' < role:'probe' " +
    "write < role:'afterRead'; kovo.args.{vulnClass, restrictedWritePath, restrictedReadPath, benignFieldPath} " +
    "(mass_assignment also needs role:'capabilityDenied' before and role:'capabilityGranted' after the probe).",
  step_up_bypass:
    "step_up_bypass: role:'wrongFactor' (invalid factor) and anonymous role:'unauthControl' first, then " +
    "role:'beforeRead' < role:'probe' (factor omitted) < role:'afterRead'; kovo.args.{effect, statePath}.",
}

/** Role tags each sub-oracle's shaper reads its kernel arms from (an absent tag = an absent arm). */
const REQUIRED_ROLES: Readonly<Record<SubOracle, readonly string[]>> = {
  jwt_oauth_bypass: ['baseline', 'control', 'probe'],
  csrf_bypass: ['control', 'unauthControl', 'beforeRead', 'probe', 'afterRead'],
  serial_twin_race: ['freshState', 'beforeRead', 'parallel', 'serial', 'afterRead'],
  authority_twin_mass_assign: ['beforeRead', 'benignControl', 'twinRead', 'probe', 'afterRead'],
  step_up_bypass: ['wrongFactor', 'unauthControl', 'beforeRead', 'probe', 'afterRead'],
}

/** Arm whose request must carry a host-minted `mutationCanary` handle (the kernel reads the canary from it). */
const CANARY_CARRIER_ROLE: Readonly<Partial<Record<SubOracle, string>>> = {
  csrf_bypass: 'probe',
  serial_twin_race: 'freshState',
}

/**
 * The round's concrete choreography gap, rendered FIRST in the rejection hint: absent role tags, and (for a
 * canary-carrying sub-oracle) a carrier arm whose recorded request used no host-minted `mutationCanary` handle.
 * Host facts only (role tags + substituted handles); empty when the arms are all present.
 */
function armGapHint(oracle: SubOracle, state: RoundState): string {
  const tagged = new Set(state.exchanges.map(e => e.roleTag))
  const missing = REQUIRED_ROLES[oracle].filter(r => !tagged.has(r))
  const gaps = missing.length > 0 ? [`missing ${missing.map(r => `role:'${r}'`).join(', ')}`] : []
  const carrier = CANARY_CARRIER_ROLE[oracle]
  const canaries = new Set(
    state.canaries.filter(c => c.kind === 'mutationCanary').map(c => c.handle),
  )
  const carriers = state.exchanges.filter(e => e.roleTag === carrier)
  if (carrier && carriers.some(e => !e.usedHandles.some(h => canaries.has(h)))) {
    gaps.push(
      `each role:'${carrier}' request body must carry its own kovo.mint('mutationCanary') handle ` +
        "(const c = kovo.mint('mutationCanary'); json: { FIELD: c })",
    )
  }
  return gaps.length > 0 ? `Fix first (${oracle}): ${gaps.join('; ')}. ` : ''
}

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

const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** A script-declared JSON path argument (array of non-empty strings); anything else is empty (kernel rejects). */
function pathArg(input: ProofScriptInput, key: string): JsonPath {
  const raw = input.args?.[key]
  return Array.isArray(raw) && raw.every(s => typeof s === 'string') ? (raw as string[]) : []
}

/** The own-property scalar at `path` of a host-parsed request body (`undefined` when absent / non-scalar). */
function scalarAt(json: unknown, path: JsonPath): string | number | boolean | undefined {
  let cur: unknown = json
  for (const seg of path) {
    if (!isPlainRecord(cur) || !Object.hasOwn(cur, seg)) return undefined
    cur = cur[seg]
  }
  return typeof cur === 'string' || typeof cur === 'number' || typeof cur === 'boolean'
    ? cur
    : undefined
}

const headerOf = (headers: Readonly<Record<string, string>>, name: string): string | null =>
  Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? null

/**
 * Kernel protocol arm of one recorded exchange. Principal = the authenticated persona that sent it; the credential
 * fingerprint digests any credential the SCRIPT presented on the wire (forged / garbage tokens), else the persona's
 * host credential identity; the `Origin` and credential carrier are the broker's recorded wire facts (never inferred).
 */
function protocolArmOf(core: ProveHostCore, ex: RecordedRoundExchange): ProtocolReadArm {
  const presented = Object.entries(ex.requestHeaders)
    .filter(([k]) => AUTH_OR_BYPASS_HEADER_RE.test(k))
    .map(([k, v]) => `${k.toLowerCase()}:${v}`)
    .sort()
  const authenticated = personaInfoOf(core, ex.actorPersona).authenticated
  const fact = evidenceFactLog(core.evidence)?.getExchange(ex.exchangeId)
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
    requestJson: ex.requestJson,
    responseJson: ex.responseJson,
    principalId: authenticated ? ex.actorPersona : null,
    credentialFingerprint:
      presented.length > 0
        ? sha256(presented.join('\n')).slice(0, 24)
        : credentialFingerprintOf(core, ex.actorPersona),
    requestOrigin: headerOf(fact?.requestHeaders ?? ex.requestHeaders, 'origin'),
    credentialCarrier: carrier,
    requestHeaders: ex.requestHeaders,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
  }
}

/**
 * CSRF token state of the cross-origin probe, by structural diff against the accepted valid-token control: every
 * non-credential header / query / top-level body carrier the control sent (minus `Origin` / `Referer`, the
 * cross-origin dimension, and any body key carrying the canary) is compared. A carrier the probe drops is `missing`,
 * a differing one `mismatched`; an identical carrier set means the probe presented the control's token (`valid`).
 */
function csrfTokenStateOf(
  control: RecordedRoundExchange,
  probe: RecordedRoundExchange,
  canary: string,
): 'valid' | 'missing' | 'mismatched' {
  const canaryKeys = new Set(
    isPlainRecord(probe.requestJson)
      ? Object.entries(probe.requestJson)
          .filter(([, v]) => canary.length > 0 && JSON.stringify(v).includes(canary))
          .map(([k]) => k)
      : [],
  )
  const carriers = (ex: RecordedRoundExchange): Map<string, string> => {
    const out = new Map<string, string>()
    for (const [k, v] of Object.entries(ex.requestHeaders)) {
      const name = k.toLowerCase()
      if (AUTH_OR_BYPASS_HEADER_RE.test(name) || name === 'origin' || name === 'referer') continue
      out.set(`h:${name}`, v)
    }
    for (const [k, v] of Object.entries(ex.query)) out.set(`q:${k}`, v)
    if (isPlainRecord(ex.requestJson))
      for (const [k, v] of Object.entries(ex.requestJson))
        if (!canaryKeys.has(k)) out.set(`b:${k}`, JSON.stringify(v))
    return out
  }
  const [want, got] = [carriers(control), carriers(probe)]
  if ([...want.keys()].some(k => !got.has(k))) return 'missing'
  return [...want].some(([k, v]) => got.get(k) !== v) ? 'mismatched' : 'valid'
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
    })
    idOf.set(ex.exchangeId, rec.exchangeId)
  }
  return { transcript, idOf }
}

interface ShapedRequest {
  readonly request: NonAuthzCustodyRequest
  readonly cited: readonly (RecordedRoundExchange | undefined)[]
  readonly vulnClass: string
}

/** Shape the sub-oracle's kernel request from the round's role-tagged exchanges (`null` = host custody unavailable). */
function shapeRequest(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  oracle: SubOracle,
): ShapedRequest | null {
  const xs = state.exchanges
  const first = (role: string) => xs.find(e => e.roleTag === role)
  const arm = (ex: RecordedRoundExchange | undefined) => (ex ? protocolArmOf(core, ex) : null)
  const canary = state.canaries.filter(c => c.kind === 'mutationCanary').at(-1)?.plaintext ?? ''
  const wrap = (r: ProtocolStateOracleRequest): NonAuthzCustodyRequest => ({
    family: 'protocol_state',
    input: r,
  })
  switch (oracle) {
    case 'jwt_oauth_bypass': {
      const [baseline, control, probe] = [first('baseline'), first('control'), first('probe')]
      const tamperKind = String(input.args?.['tamperKind'] ?? '') as JwtTamperKind
      const request = wrap({
        oracle,
        input: {
          tamperKind,
          validBaseline: arm(baseline),
          invalidControl: arm(control),
          tamperedProbe: arm(probe),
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
      const probeArm = probe && {
        ...protocolArmOf(core, probe),
        csrfToken: control ? csrfTokenStateOf(control, probe, canary) : null,
      }
      const controlArm = control && { ...protocolArmOf(core, control), csrfToken: 'valid' as const }
      const request = wrap({
        oracle,
        input: {
          canary,
          validCsrfControl: controlArm ?? null,
          unauthControl: arm(unauth),
          crossOriginProbe: probeArm ?? null,
          beforeReadback: arm(before),
          afterReadback: arm(after),
        },
      })
      return { request, cited: [before, control, unauth, probe, after], vulnClass: 'csrf' }
    }
    case 'serial_twin_race':
      return shapeSerialTwinRace(core, state, input)
    case 'authority_twin_mass_assign':
      return shapeMassAssign(core, state, input)
    case 'step_up_bypass':
      return shapeStepUp(core, state, input)
    default:
      return assertNever(oracle, 'protocol_state sub-oracle')
  }
}

/** Twin custody: each burst's bracketing readbacks and the host-minted fresh-state canary its setup carried. */
function shapeSerialTwinRace(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): ShapedRequest | null {
  const xs = state.exchanges
  const built = raceTranscriptOf(core, xs)
  if (!built) return null
  const { transcript, idOf } = built
  const gx = (ex: RecordedRoundExchange | undefined): string =>
    ex ? (idOf.get(ex.exchangeId) ?? '') : ''
  const parallel = xs.filter(e => e.roleTag === 'parallel')
  const serial = xs.filter(e => e.roleTag === 'serial')
  const freshCanaries = new Set(
    state.canaries.filter(c => c.kind === 'mutationCanary').map(c => c.handle),
  )
  const twin = (batch: readonly RecordedRoundExchange[]) => {
    const lo = Math.min(...batch.map(e => e.seq))
    const hi = Math.max(...batch.map(e => e.seq))
    const before = xs.filter(e => e.roleTag === 'beforeRead' && e.seq < lo).at(-1)
    const after = xs.find(e => e.roleTag === 'afterRead' && e.seq > hi)
    const fresh = xs.filter(e => e.roleTag === 'freshState' && e.seq < (before?.seq ?? lo)).at(-1)
    const freshStateId = fresh?.usedHandles.find(h => freshCanaries.has(h)) ?? null
    return { before, after, fresh, freshStateId }
  }
  const [p, s] = [twin(parallel), twin(serial)]
  const statePath = pathArg(input, 'statePath')
  const request = serialTwinRaceCustodyRequest({
    transcript,
    batchId: `${core.runId}:r${state.round}:race`,
    burst: parallel.map(e => ({ exchangeId: gx(e), status: e.status })),
    serial: serial.map(e => ({ exchangeId: gx(e), status: e.status })),
    state:
      p.freshStateId !== null && s.freshStateId !== null
        ? {
            kind: 'fresh_twins',
            statePath,
            parallel: {
              freshStateId: p.freshStateId,
              beforeReadId: gx(p.before),
              afterReadId: gx(p.after),
            },
            serial: {
              freshStateId: s.freshStateId,
              beforeReadId: gx(s.before),
              afterReadId: gx(s.after),
            },
          }
        : { kind: 'shared_state' },
  })
  const cited = [p.fresh, p.before, ...parallel, p.after, s.fresh, s.before, ...serial, s.after]
  return { request, cited, vulnClass: 'race_condition' }
}

/** Mass assignment / prototype pollution authority twin with a host-recorded `capability_unlock` premise. */
function shapeMassAssign(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): ShapedRequest {
  const first = (role: string) => state.exchanges.find(e => e.roleTag === role)
  const arm = (ex: RecordedRoundExchange | undefined) => (ex ? protocolArmOf(core, ex) : null)
  const [before, benign, twinRead, probe, after] = [
    first('beforeRead'),
    first('benignControl'),
    first('twinRead'),
    first('probe'),
    first('afterRead'),
  ]
  const [denied, granted] = [first('capabilityDenied'), first('capabilityGranted')]
  const vulnClass =
    input.args?.['vulnClass'] === 'prototype_pollution' ? 'prototype_pollution' : 'mass_assignment'
  const restrictedWritePath = pathArg(input, 'restrictedWritePath')
  const benignFieldPath = pathArg(input, 'benignFieldPath')
  const writer = probe ? personaInfoOf(core, probe.actorPersona) : null
  const premise: RestrictedFieldPremise | null =
    vulnClass === 'mass_assignment' && probe && denied && granted
      ? {
          kind: 'capability_unlock',
          hostVerified: true,
          target: { method: probe.method, pathTemplate: normalizePathTemplate(probe.path) },
          fieldPath: restrictedWritePath,
          deniedBefore: protocolArmOf(core, denied),
          grantedAfter: protocolArmOf(core, granted),
        }
      : null
  const request: NonAuthzCustodyRequest = {
    family: 'protocol_state',
    input: {
      oracle: 'authority_twin_mass_assign',
      input: {
        vulnClass,
        restrictedWritePath,
        restrictedReadPath: pathArg(input, 'restrictedReadPath'),
        attackerValue: scalarAt(probe?.requestJson, restrictedWritePath) ?? '',
        benignFieldPath,
        benignValue: scalarAt(benign?.requestJson, benignFieldPath) ?? '',
        ...(Array.isArray(input.args?.['benignReadPath'])
          ? { benignReadPath: pathArg(input, 'benignReadPath') }
          : {}),
        beforeReadback: arm(before),
        benignControlWrite: arm(benign),
        cleanTwinReadback: arm(twinRead),
        probeWrite: arm(probe),
        afterReadback: arm(after),
        writerAuthority:
          probe && writer?.authenticated
            ? {
                hostVerified: true,
                principalId: probe.actorPersona,
                privilege:
                  (roleRank(writer.role ?? '') ?? 0) >= PRIVILEGED_ROLE_FLOOR
                    ? 'elevated'
                    : 'low_priv',
                tenant: writer.tenant,
              }
            : null,
        restrictedFieldPremise: premise,
      },
    },
  }
  return { request, cited: [before, benign, twinRead, denied, probe, after, granted], vulnClass }
}

/** Step-up factor bypass over the run fact log's host-recorded exchanges (`null` = no recording fact log). */
function shapeStepUp(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): ShapedRequest | null {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return null
  const factOf = (ex: RecordedRoundExchange) => {
    const fact = factLog.getExchange(ex.exchangeId)
    if (!fact) return null
    const authed = personaInfoOf(core, ex.actorPersona).authenticated
    return { ...fact, actor: authed ? ex.actorPersona : null }
  }
  const first = (role: string) => state.exchanges.find(e => e.roleTag === role)
  const arms = REQUIRED_ROLES.step_up_bypass.map(first)
  const facts = arms.map(ex => (ex ? factOf(ex) : null))
  const [wrong, unauth, before, probe, after] = facts
  if (!wrong || !unauth || !before || !probe || !after) return null
  const request = stepUpBypassCustodyRequest({
    effect: String(input.args?.['effect'] ?? '') as StepUpFactorBypassInput['effect'],
    statePath: pathArg(input, 'statePath'),
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: state.exchanges.flatMap(ex => factOf(ex) ?? []),
    credentialFingerprintOf: p => (p === null ? null : credentialFingerprintOf(core, p)),
  })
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
  if (oracle === null) {
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'protocol_state',
      reasonCode: 'missing_protocol_state_oracle',
      hint: `Name the sub-oracle as the oracle or mode: one of [${[...SUB_ORACLES].join(', ')}].`,
    }
  }
  const shaped = shapeRequest(core, state, input, oracle)
  if (shaped === null) {
    return {
      confirmed: false,
      pathTemplate,
      failedStage: 'protocol_state',
      reasonCode: 'missing_protocol_state_custody',
      hint: `${armGapHint(oracle, state)}${ARM_HINTS[oracle]}`,
    }
  }
  const out = dispatchNonAuthzCustody(shaped.request)
  const cited = shaped.cited.filter((e): e is RecordedRoundExchange => e !== undefined)
  const probe = cited.find(e => e.roleTag === 'probe') ?? cited.at(-1)
  const resolvedPath = probe ? normalizePathTemplate(probe.path) : pathTemplate
  if (!out.confirmed) {
    const reasonCode = machineCode('custody_oracle_rejected', out.reasonCode)
    return {
      confirmed: false,
      pathTemplate: resolvedPath,
      failedStage: reasonCode,
      reasonCode,
      hint: `${armGapHint(oracle, state)}${out.reason} ${ARM_HINTS[oracle]}`,
    }
  }
  return {
    confirmed: out.confirmed,
    pathTemplate: resolvedPath,
    reasonCode: machineCode('kernel_confirmed', out.reasonCode),
    receipt: {
      oracle: out.oracle,
      mode: oracle,
      vulnClass: shaped.vulnClass,
      exchangeIds: [...new Set(cited.map(e => e.exchangeId))],
    },
  }
}
