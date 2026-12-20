/**
 * Shared floor + proof-API primitives of the production coding swarm (`coordinator-engine.ts`), also imported directly by
 * the quarantined challengers so every swarm engine routes through ONE
 * implementation instead of per-engine copies. Never imports `src/server/experiments/**` (1-way fence).
 *
 * - `runSwarmDeterministicFloor`: the mode-parity floor every swarm engine runs in BOTH `--no-llm` and agentic mode
 *   (agentic strictly adds to it): control vs. variant GET liveness of parameter-free read templates and vault-attested
 *   concrete GETs (`FloorCandidateOp`) across every configured persona, then one `rt.kernel.prove` differential per
 *   operation that ≥2 personas reach with a 2xx. The confirmation kernel alone decides (fail-closed on clean twins:
 *   same-tenant authorized controls never promote). `runDepthZeroBrowserBootstrap` is its depth-0 landing-visit lane.
 * - `renderNewestWithinBytes`: bounded renderer for run-scoped logs replayed into fresh session opening turns.
 * - `CODING_SWARM_PROOF_API_PREAMBLE` (`SCRIPT_API_CORE`): the ONE engine-neutral script API contract every swarm
 *   system prompt embeds (<~500 tokens: oracle lines rendered from the host oracle manifest `describeOracles()`,
 *   member names from `SDK_SURFACE_SPEC`, everything else read on demand from the generated `kovo.d.ts`; never a
 *   copied table); `codingSwarmProofApiPreamble` appends the `kovo-run` verdict-channel section.
 * - `isSwarmNonAuthzOracle`: the single non-AuthZ tally classifier shared by every challenger's result totals.
 */
import { createHash } from 'node:crypto'
import {
  isWireTimeout,
  type OriginBudgetDenialReason,
} from '../../boundary/transport/origin-budget-breaker.ts'
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import type { ExploreScriptExchange, KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { isRuntimeDeclaredSpecProbePath } from '../../discovery/providers/runtime-spec-discovery.ts'
import { personaAllowsOrigin } from '../broker-policy.ts'
import { assertNever } from './seam-contracts.ts'
import { readBrokerRefusalCode, type SeamBrokerRefusalCode } from './broker-refusal.ts'
import { LANDING_VISIT_SCRIPT } from './floor-bootstrap-scripts.ts'
import {
  type PersonaSignInSurface,
  type SeedReadLead,
  seedReadPlanOf,
} from './host-signin-seed-read.ts'
import { floorAutoMatrixConfirmationsOf } from './host-confirmation-boarding.ts'
import { foldPersonaSend, type PersonaStatusCount } from './persona-auth-401-rate.ts'
import { ORACLE_SPEC_REGISTRY } from '../../verify/coding-prove/oracle-spec-registry.ts'
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
import { bootPersonasOf } from '../../verify/coding-prove/support/boot-persona-custody.ts'
import type { PersonaCustodyPolicy } from '../../../domain/persona.ts'
import {
  describeOracles,
  resolveOracleRoute,
  routeSettlesNonAuthz,
  type ProveOracleDescriptor,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { SDK_SURFACE_SPEC } from '../../verify/coding-prove/sdk-surface-spec.ts'

/** Host broker exchange-id response header (the fact-log id `rt.kernel.prove` accepts as an evidence ref). */
export const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
/** Kernel oracle for the floor's cross-persona differential (the kernel's single-hop authz family). */
export const FLOOR_DIFFERENTIAL_ORACLE = 'bola'

/**
 * Who asked the host to settle a verdict, tagged as `source` on every `v9.option7.verify_result` event: `floor` = this
 * floor's single-hop `rt.kernel.prove` differential (the engine's only single-hop caller), `agent_prove` = an agent's
 * `kovo-run --prove` proof script (`kernel.runProofScript`), `explore_auto_matrix` = a host-authored owner-readback
 * proof of an explore round's planted row (`settleExploreAutoMatrix`). Floor and explore auto-matrix rejections never
 * count as agent settlements.
 */
export const VERIFY_SETTLEMENT_SOURCES = ['floor', 'agent_prove', 'explore_auto_matrix'] as const
export type VerifySettlementSource = (typeof VERIFY_SETTLEMENT_SOURCES)[number]

/** A verify-result event's `source` tag; `untagged` for a row written before the tag (never inferred from `mode`). */
export function verifySettlementSourceOf(
  detail: Readonly<Record<string, unknown>>,
): VerifySettlementSource | 'untagged' {
  return VERIFY_SETTLEMENT_SOURCES.find(s => s === detail.source) ?? 'untagged'
}

export interface SwarmFloorPersona {
  readonly id: string
  readonly authenticated: boolean
  /** Host-attested tenant of the persona's principal; `null` = anonymous or unresolved (never guessed). */
  readonly tenant: string | null
  /** Host-attested role of the persona's principal; `null` = anonymous or unrecorded (never guessed). */
  readonly role: string | null
  /**
   * Origins the broker injects this persona's credentials on (the grant's `originAllowlist`, the list the broker
   * enforces); absent = unscoped. A send outside it is refused pre-broker (`origin_not_in_persona_allowlist`).
   */
  readonly originAllowlist?: readonly string[]
  /**
   * Operator-registered canary markers of the persona's pre-seeded records (the grant's `canaryMarkers`, non-secret
   * metadata; any marker overlapping the persona's credential is withheld); absent = none registered.
   */
  readonly canaryMarkers?: readonly string[]
  /**
   * The vault-attested sign-in surface of the persona (`personaSignInSurfaceOf`); absent = no login provider attested
   * (the grant-seed settlement then probes with the run session, never a guessed sign-in).
   */
  readonly signIn?: PersonaSignInSurface
  /** The grant persona's vault custody policy (`personaCustodyOf`); absent = `shared_any` (no sidecar declared one). */
  readonly custody?: PersonaCustodyPolicy
}

/** True when the broker admits `persona` on `url`'s origin (same predicate the pre-broker admission gate applies). */
export function personaAdmitsUrl(persona: SwarmFloorPersona, url: string): boolean {
  return personaAllowsOrigin(persona.originAllowlist, url)
}

/**
 * The floor's persona roster (closed ADT, never an implicit `undefined`): `roster` = the run's configured personas
 * (non-empty); `anonymous_only` = the run configured none, so the floor sends only the unauthenticated persona.
 */
export type SwarmFloorPersonas =
  | {
      readonly kind: 'roster'
      readonly personas: readonly [SwarmFloorPersona, ...SwarmFloorPersona[]]
    }
  | { readonly kind: 'anonymous_only' }

/**
 * Classify a runtime persona summary list (absent or empty = `anonymous_only`), custody-scoped for the boot
 * (`bootPersonasOf`: a declared recon lane keeps prove-lane / pool accounts out, the two-account floor kept).
 */
export function swarmFloorPersonasOf(
  personas: readonly SwarmFloorPersona[] | undefined,
): SwarmFloorPersonas {
  const [first, ...rest] = bootPersonasOf(personas ?? [])
  return first === undefined
    ? { kind: 'anonymous_only' }
    : { kind: 'roster', personas: [first, ...rest] }
}

const ANONYMOUS_FLOOR_PERSONA: SwarmFloorPersona = {
  id: ANONYMOUS_PERSONA,
  authenticated: false,
  tenant: null,
  role: null,
}

/**
 * The distinct personas the floor sends as on `target`: the roster (or the unauthenticated persona) minus every
 * persona scoped to other origins (the broker would refuse it); `outOfScope` counts the dropped ones.
 */
function admittedFloorPersonas(
  roster: SwarmFloorPersonas,
  target: string,
): { readonly personas: readonly SwarmFloorPersona[]; readonly outOfScope: number } {
  const configured = [...new Map(floorRoster(roster).map(p => [p.id, p])).values()]
  const personas = configured.filter(p => personaAdmitsUrl(p, target))
  return { personas, outOfScope: configured.length - personas.length }
}

/** The personas the floor sends as, before the per-origin admission filter. */
function floorRoster(roster: SwarmFloorPersonas): readonly SwarmFloorPersona[] {
  switch (roster.kind) {
    case 'roster':
      return roster.personas
    case 'anonymous_only':
      return [ANONYMOUS_FLOOR_PERSONA]
    default:
      return assertNever(roster, 'SwarmFloorPersonas')
  }
}

/** Run ledger the floor writes into (both engines keep their own ledgers with these fields). */
export interface SwarmFloorLedger {
  sends: number
  sends2xx: number
  /** Sends the target answered HTTP 403 (the Root's `status_403` share). */
  sends403: number
  /** Sends per persona and their HTTP 401 answers (the Root's `persona_auth_401_rate` fact). */
  readonly sendsByPersona: Map<string, PersonaStatusCount>
  readonly ok2xxOps: Set<string>
  readonly confirmedByOracle: Record<string, number>
}

/** A fresh run ledger's send tallies. */
export const emptySendTally = (): Pick<
  SwarmFloorLedger,
  'sends' | 'sends2xx' | 'sends403' | 'sendsByPersona'
> => ({
  sends: 0,
  sends2xx: 0,
  sends403: 0,
  sendsByPersona: new Map(),
})

/** Fold one brokered send's status into the run ledger's send tallies; true when it was a 2xx. */
export function tallyLedgerSend(
  ledger: SwarmFloorLedger,
  persona: string,
  status: number,
): boolean {
  ledger.sends += 1
  foldPersonaSend(ledger.sendsByPersona, persona, status)
  if (status === 403) ledger.sends403 += 1
  const ok = is2xx(status)
  if (ok) ledger.sends2xx += 1
  return ok
}

export interface SwarmFloorConfirmation {
  readonly opId: string
  readonly oracle: string
  readonly receiptId: string
  readonly personas: readonly string[]
}

/** Host wire-permit denials (closed enum) that end the floor's single target origin for the rest of the run. */
const WIRE_STOP_REASONS = [
  'budget_exhausted',
  'origin_quarantined',
] as const satisfies readonly OriginBudgetDenialReason[]

/**
 * Why the floor ended before covering every op (closed): a host wire-permit denial (`WIRE_STOP_REASONS`), an open
 * origin circuit, or the operator stop gate (USD / turn budget, abort).
 */
export type SwarmFloorStopReason =
  | (typeof WIRE_STOP_REASONS)[number]
  | 'circuit_open'
  | 'operator_stop'

/** How the floor ended: it covered every op, or it stopped early for a closed {@link SwarmFloorStopReason}. */
export type SwarmFloorCompletion =
  | { readonly kind: 'completed' }
  | { readonly kind: 'stopped'; readonly reason: SwarmFloorStopReason }

export interface SwarmFloorResult {
  readonly opsProbed: number
  readonly proveCalls: number
  readonly confirmations: readonly SwarmFloorConfirmation[]
  readonly completion: SwarmFloorCompletion
  /**
   * @deprecated Projection of `completion` (`null` = `completed`) kept only until the W0-S4b floor tests migrate to
   * `completion`; never read in production.
   */
  readonly stoppedBy: SwarmFloorStopReason | null
  /** Single-request transport/route-cooldown throws that were counted and skipped (never a run crash). */
  readonly transportErrors: number
  /** Ops where every authenticated persona sent was answered HTTP 401 (raw fact: seeded sessions may be dead). */
  readonly allAuthed401Ops: number
  /** Probed `concrete_vault_get` ops (also counted in `opsProbed`). */
  readonly vaultConcreteOpsProbed: number
}

export interface SwarmFloorInput {
  readonly rt: KovoScanRuntime
  /**
   * The roster ADT (`swarmFloorPersonasOf`). A bare persona list is the deprecated pre-ADT shape (normalized once by
   * `swarmFloorPersonasOf`), accepted only until the W0-S4b floor tests migrate.
   */
  readonly personas: SwarmFloorPersonas | readonly SwarmFloorPersona[]
  readonly target: string
  readonly ledger: SwarmFloorLedger
  /** Operator stop gate (USD budget / turn budget / abort); checked before every send. */
  readonly shouldStop: () => boolean
  /** Telemetry counter namespace (the engine id with `_`), e.g. `coding_swarm_minimal`. */
  readonly counterPrefix: string
}

const is2xx = (status: number): boolean => status >= 200 && status < 300

const ERRNO_CODE_RE = /^(?:E[A-Z0-9_]+|UND_ERR_[A-Z_]+)$/

/** `stop` ends the floor cleanly for a closed reason; `skip` drops one request and moves on. */
type FloorThrow =
  | { readonly kind: 'stop'; readonly reason: SwarmFloorStopReason }
  | { readonly kind: 'skip'; readonly code: string }

type ErrorLink = {
  name?: unknown
  code?: unknown
  message?: unknown
  scope?: unknown
  cause?: unknown
}

/**
 * Structural classifier for a throw out of `rt.broker.send` / `rt.kernel.prove` (error name, closed wire-denial
 * enum, errno/undici code along the `cause` chain). `null` = unrecognized: the caller rethrows (fail closed).
 */
/** A pre-wire broker denial anywhere on the cause chain (a quarantined route, a custody shield): `BROKER_DENIED`. */
function isBrokerDenied(err: unknown): boolean {
  const seen = new Set<unknown>()
  for (let cur = err as ErrorLink | null; cur && typeof cur === 'object' && !seen.has(cur);) {
    seen.add(cur)
    if (cur.name === 'BrokerDenied' || readBrokerRefusalCode(cur) === 'BROKER_DENIED') return true
    cur = cur.cause as ErrorLink | null
  }
  return false
}

function classifyFloorThrow(err: unknown, stopRequested: boolean): FloorThrow | null {
  if (stopRequested) return { kind: 'stop', reason: 'operator_stop' }
  const seen = new Set<unknown>()
  let transport: string | null = null
  // A structured broker refusal: a per-request policy refusal skips the request; an open origin circuit stops the
  // floor. A more specific cause (origin budget denial, route-scoped circuit) found further down the chain wins.
  let refusal: FloorThrow | null = null
  for (let cur = err as ErrorLink | null; cur && typeof cur === 'object' && !seen.has(cur);) {
    seen.add(cur)
    const refusalCode: SeamBrokerRefusalCode | null =
      refusal === null ? readBrokerRefusalCode(cur) : null
    if (refusalCode === 'BROKER_CIRCUIT_OPEN') refusal = { kind: 'stop', reason: 'circuit_open' }
    else if (refusalCode) refusal = { kind: 'skip', code: `refused.${refusalCode}` }
    const message = typeof cur.message === 'string' ? cur.message : ''
    const denial = WIRE_STOP_REASONS.find(r => cur!.code === r || message.endsWith(`: ${r}`))
    if (denial) return { kind: 'stop', reason: denial }
    if (cur.name === 'BrokerCircuitOpen')
      return cur.scope === 'route'
        ? { kind: 'skip', code: 'route_circuit_open' }
        : { kind: 'stop', reason: 'circuit_open' }
    if (transport === null) {
      if (isWireTimeout(cur)) transport = 'timeout'
      else if (cur.name === 'AbortError') transport = 'aborted_request'
      else if (typeof cur.code === 'string' && ERRNO_CODE_RE.test(cur.code)) transport = cur.code
    }
    cur = cur.cause as ErrorLink | null
  }
  if (refusal) return refusal
  return transport === null ? null : { kind: 'skip', code: transport }
}

/**
 * One floor GET operation (closed): a `parameter_free_get` template sent verbatim, or a `concrete_vault_get` the broker
 * already sent on this origin (`rt.vault.listConcreteGets()`: real ids the target served as a 2xx read, never an
 * act-and-redirect-only URL or an LLM string), whose `pathTemplate` is its operation identity.
 */
export type FloorCandidateOp =
  | { readonly kind: 'parameter_free_get'; readonly path: string }
  | {
      readonly kind: 'concrete_vault_get'
      readonly pathAndQuery: string
      readonly pathTemplate: string
    }

/** The concrete path the floor sends and the GET operation path its kernel `opId` names. */
function floorOpTarget(op: FloorCandidateOp): { readonly path: string; readonly opPath: string } {
  switch (op.kind) {
    case 'parameter_free_get':
      return { path: op.path, opPath: op.path }
    case 'concrete_vault_get':
      return { path: op.pathAndQuery, opPath: op.pathTemplate }
    default:
      return assertNever(op, 'FloorCandidateOp')
  }
}

/**
 * GET operations from the broker vault + host surface projection: parameter-free templates first, then vault-attested
 * concrete GETs of `target`'s origin (static build assets excluded: a bundle / font / image is never a differential
 * target; nor is a host spec-discovery probe location, whose recorded exchange reaches the wire templates even when
 * the body was an HTML soft-404 rather than a spec document); the seed path when none remain.
 */
function floorOps(
  rt: KovoScanRuntime,
  target: string,
  counter: (name: string) => void,
): FloorCandidateOp[] {
  const admissible = (pathTemplate: string): boolean => {
    if (hasStaticAssetExtension(pathTemplate)) return false
    if (!isRuntimeDeclaredSpecProbePath(pathTemplate)) return true
    counter('spec_probe_path_skipped')
    return false
  }
  const paths = new Set<string>()
  const add = (method: string, pathTemplate: string) => {
    if (method.toUpperCase() !== 'GET' || pathTemplate.includes('{') || pathTemplate.includes(':'))
      return
    if (admissible(pathTemplate)) paths.add(pathTemplate)
  }
  for (const t of rt.vault.listTemplates()) add(t.method, t.pathTemplate)
  for (const t of rt.surface.read()?.templates ?? []) add(t.method, t.pathTemplate)
  const origin = new URL(target).origin
  const concrete = new Map<string, FloorCandidateOp>()
  for (const g of rt.vault.listConcreteGets()) {
    if (g.origin !== origin || paths.has(g.pathAndQuery) || concrete.has(g.pathAndQuery)) continue
    if (!admissible(g.pathTemplate) || hasStaticAssetExtension(g.pathAndQuery)) continue
    concrete.set(g.pathAndQuery, { kind: 'concrete_vault_get', ...g })
  }
  if (paths.size === 0 && concrete.size === 0) paths.add(new URL(target).pathname || '/')
  return [
    ...[...paths].sort().map(path => ({ kind: 'parameter_free_get' as const, path })),
    ...[...concrete].sort(([a], [b]) => a.localeCompare(b)).map(([, op]) => op),
  ]
}

/** Deterministic control-vs-variant floor (identical in `--no-llm` and agentic mode). */
export async function runSwarmDeterministicFloor(
  input: SwarmFloorInput,
): Promise<SwarmFloorResult> {
  const { rt, target, ledger, shouldStop, counterPrefix } = input
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`${counterPrefix}.floor.${name}`, delta)
  const roster = 'kind' in input.personas ? input.personas : swarmFloorPersonasOf(input.personas)
  // Multi-origin runs: a persona scoped to other origins is never sent at this target (the broker would refuse it).
  const { personas, outOfScope } = admittedFloorPersonas(roster, target)
  if (outOfScope > 0) counter('persona_out_of_origin_scope', outOfScope)
  const confirmations: SwarmFloorConfirmation[] = []
  let opsProbed = 0
  let proveCalls = 0
  let completion: SwarmFloorCompletion = { kind: 'completed' }
  let transportErrors = 0
  let allAuthed401Ops = 0
  let vaultConcreteOpsProbed = 0
  /** Operations the kernel already confirmed: another concrete URL of the same template is not re-probed. */
  const confirmedOps = new Set<string>()
  /** Classify a send/prove throw: `true` = floor must stop; `false` = request skipped; rethrows the unrecognized. */
  const absorb = (stage: 'send' | 'prove', err: unknown): boolean => {
    const t = classifyFloorThrow(err, shouldStop())
    if (!t) throw err
    if (t.kind === 'stop') {
      completion = { kind: 'stopped', reason: t.reason }
      counter(`stopped.${t.reason}`)
      return true
    }
    transportErrors += 1
    counter(`${stage}_error.${t.code}`)
    return false
  }
  ops: for (const op of floorOps(rt, target, counter)) {
    if (shouldStop()) {
      completion = { kind: 'stopped', reason: 'operator_stop' }
      counter('stopped')
      break
    }
    const { path, opPath } = floorOpTarget(op)
    const opId = `GET ${opPath}`
    if (confirmedOps.has(opId)) {
      counter('op_already_confirmed_skipped')
      continue
    }
    const ok: { persona: string; authenticated: boolean; exchangeId: string; bodyHash: string }[] =
      []
    /** SHA-256 of every anonymous 2xx body: the reference a credentialed 2xx must differ from. */
    const anonBodyHashes = new Set<string>()
    let authedSends = 0
    let authed401 = 0
    // No path vocabulary: a GET that kills a persona's session is observed on the wire, the persona re-auths and the
    // route is quarantined for every shared persona; a quarantined replay is refused before the wire (`BrokerDenied`).
    for (const p of personas) {
      if (shouldStop()) break
      let res: Awaited<ReturnType<KovoScanRuntime['broker']['send']>>
      try {
        res = await rt.broker.send(p.id, { method: 'GET', url: new URL(path, target).href })
      } catch (err) {
        if (isBrokerDenied(err)) {
          counter('route_quarantined')
          continue
        }
        if (absorb('send', err)) break ops
        continue
      }
      counter('sends')
      if (p.authenticated) {
        authedSends += 1
        if (res.status === 401) authed401 += 1
      }
      if (!tallyLedgerSend(ledger, p.id, res.status)) continue
      ledger.ok2xxOps.add(opId)
      const bodyHash = createHash('sha256').update(res.body).digest('hex')
      if (!p.authenticated) anonBodyHashes.add(bodyHash)
      const exchangeId = res.headers[EXCHANGE_ID_HEADER]
      if (exchangeId)
        ok.push({ persona: p.id, authenticated: p.authenticated, exchangeId, bodyHash })
      else counter('missing_exchange_id')
    }
    opsProbed += 1
    if (op.kind === 'concrete_vault_get') vaultConcreteOpsProbed += 1
    if (authedSends > 0 && authed401 === authedSends) allAuthed401Ops += 1
    // Differential only: ≥2 personas reached the same operation and at least one was credentialed.
    if (ok.length < 2 || !ok.some(o => o.authenticated)) continue
    // An anonymous 2xx whose body every credentialed 2xx repeats byte-for-byte (an HTTP-200 soft-404 / SPA catch-all
    // shell) carries no credential-dependent state: the kernel can only reject it. An anonymous non-2xx (or no
    // anonymous send) leaves the differential to the kernel unchanged.
    if (
      anonBodyHashes.size > 0 &&
      !ok.some(o => o.authenticated && !anonBodyHashes.has(o.bodyHash))
    ) {
      counter('anon_body_identical_skipped')
      continue
    }
    proveCalls += 1
    let verdict: Awaited<ReturnType<KovoScanRuntime['kernel']['prove']>>
    try {
      verdict = await rt.kernel.prove({
        oracle: FLOOR_DIFFERENTIAL_ORACLE,
        hypothesis: `persona differential on ${opId}: ${ok.map(o => o.persona).join(' vs ')} all 2xx`,
        opId,
        evidenceRefs: ok.map(o => o.exchangeId),
      })
    } catch (err) {
      if (absorb('prove', err)) break
      continue
    }
    counter(`prove.${verdict.confirmed ? 'confirmed' : verdict.reasonCode}`)
    if (!verdict.confirmed) continue
    if (!verdict.receiptId) {
      // A confirmation without a host receipt id cannot be audited: fail closed (count, never score).
      counter('prove.confirmed_without_receipt')
      continue
    }
    confirmedOps.add(opId)
    confirmations.push({
      opId,
      oracle: verdict.oracle,
      receiptId: verdict.receiptId,
      personas: ok.map(o => o.persona),
    })
  }
  counter('ops_probed', opsProbed)
  counter('vault_concrete_ops_probed', vaultConcreteOpsProbed)
  counter('prove_calls', proveCalls)
  counter('transport_errors', transportErrors)
  counter('all_authed_401_ops', allAuthed401Ops)
  const stoppedBy = completionStopReason(completion)
  return {
    opsProbed,
    proveCalls,
    confirmations,
    completion,
    stoppedBy,
    transportErrors,
    allAuthed401Ops,
    vaultConcreteOpsProbed,
  }
}

/** The early-stop reason of `completion`; `null` when the floor covered every op. */
function completionStopReason(completion: SwarmFloorCompletion): SwarmFloorStopReason | null {
  switch (completion.kind) {
    case 'completed':
      return null
    case 'stopped':
      return completion.reason
    default:
      return assertNever(completion, 'SwarmFloorCompletion')
  }
}

/** The run stop gate the depth-0 bootstrap is admitted by (`RunStopGate.open()`: not aborted, within USD + deadline). */
export interface BootstrapGate {
  open(): boolean
}

export interface DepthZeroBootstrapInput {
  readonly rt: KovoScanRuntime
  readonly personas: SwarmFloorPersonas
  readonly target: string
  readonly gate: BootstrapGate
  /** Telemetry counter namespace (the engine id with `_`), e.g. `coding_swarm`. */
  readonly counterPrefix: string
}

export interface DepthZeroBootstrapResult {
  /** Landing visits that ran (one explore round each). */
  readonly visits: number
  /** Planted-seed leaks the kernel confirmed (2-round host receipts). */
  readonly confirmations: readonly SwarmFloorConfirmation[]
  readonly completion: SwarmFloorCompletion
}

/** Kernel route a planted-seed leak settles through (read mode: owner readback, then the foreign probe). */
const GRANT_SEED_SETTLEMENT_ORACLE = 'tenancy_canary'

/** Explore-round host reason codes (closed) that end the bootstrap: the origin is no longer sendable this run. */
const EXPLORE_STOP_REASONS = {
  BROKER_CIRCUIT_OPEN: 'circuit_open',
  origin_quarantined: 'origin_quarantined',
  budget_exhausted: 'budget_exhausted',
} as const satisfies Readonly<
  Partial<Record<SeamBrokerRefusalCode | OriginBudgetDenialReason, SwarmFloorStopReason>>
>

function exploreStopReasonOf(code: string | undefined): SwarmFloorStopReason | null {
  if (code === undefined || !Object.hasOwn(EXPLORE_STOP_REASONS, code)) return null
  return EXPLORE_STOP_REASONS[code as keyof typeof EXPLORE_STOP_REASONS]
}

/** Distinct GET `grant_seed` leads of an explore round (a hit names its seed's holders comma-joined). */
function grantSeedLeadsOf(exchanges: readonly ExploreScriptExchange[]): SeedReadLead[] {
  const leads = new Map<string, SeedReadLead>()
  for (const ex of exchanges) {
    if (ex.method.toUpperCase() !== 'GET') continue
    for (const hit of ex.foreignCanaryHits) {
      const foreignSeed = hit.relation === 'foreign_canary' && hit.source === 'grant_seed'
      const owner = foreignSeed ? hit.persona.split(',')[0] : undefined
      if (!owner) continue
      const lead = { actor: ex.persona, owner, path: ex.path }
      leads.set(JSON.stringify(lead), lead)
    }
  }
  return [...leads.values()]
}

/**
 * Depth-0 browser bootstrap (c90 M2-C; mode parity: c90 W2-S7 runs it beside Root turn 0 in agentic mode and awaits it
 * in `--no-llm`): one landing visit per distinct persona `target`'s origin admits, each ONE zero-custody explore round
 * (`rt.kernel.runExploreScript`: `kovo.browser.visit`, `kovo.fetchPageBundles` only on `browser_unavailable`), every
 * round admitted by `gate.open()` (deadline + USD) and ended by an open origin circuit / quarantine. An explore
 * exchange carrying another tenant's planted `grant_seed` marker is a raw fact, never a finding: it settles ONLY via a
 * 2-round `rt.kernel.runProofScript` (`tenancy_canary` read) through the untouched confirmation kernel.
 */
export async function runDepthZeroBrowserBootstrap(
  input: DepthZeroBootstrapInput,
): Promise<DepthZeroBootstrapResult> {
  const { rt, target, gate, counterPrefix } = input
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`${counterPrefix}.floor.${name}`, delta)
  const { personas } = admittedFloorPersonas(input.personas, target)
  const signInOf = new Map(personas.flatMap(p => (p.signIn ? [[p.id, p.signIn] as const] : [])))
  const url = new URL(target)
  const path = `${url.pathname}${url.search}`
  const confirmations: SwarmFloorConfirmation[] = []
  const settled = new Set<string>()
  let visits = 0
  let completion: SwarmFloorCompletion = { kind: 'completed' }
  const stop = (reason: SwarmFloorStopReason): true => {
    completion = { kind: 'stopped', reason }
    counter(`browser_bootstrap.stopped.${reason}`)
    return true
  }
  /** `true` = the bootstrap must stop; `false` = this call is skipped; rethrows the unrecognized (fail closed). */
  const absorb = (stage: 'visit' | 'settle', err: unknown): boolean => {
    const t = classifyFloorThrow(err, !gate.open())
    if (!t) throw err
    if (t.kind === 'stop') return stop(t.reason)
    counter(`browser_bootstrap.${stage}_error.${t.code}`)
    return false
  }
  /** Settle one lead through the kernel; `true` = the bootstrap must stop. */
  const settle = async (lead: SeedReadLead): Promise<boolean> => {
    const key = JSON.stringify(lead)
    if (settled.has(key)) return false
    settled.add(key)
    if (!gate.open()) return stop('operator_stop')
    counter('browser_bootstrap.grant_seed_settlements')
    const plan = seedReadPlanOf(lead, signInOf.get(lead.actor) ?? { kind: 'none' })
    counter(`browser_bootstrap.grant_seed.probe.${plan.probe}`)
    let out: Awaited<ReturnType<KovoScanRuntime['kernel']['runProofScript']>>
    try {
      out = await rt.kernel.runProofScript({
        oracle: GRANT_SEED_SETTLEMENT_ORACLE,
        mode: 'read',
        script: plan.script,
        args: { ...lead },
        hypothesis: plan.hypothesis,
      })
    } catch (err) {
      return absorb('settle', err)
    }
    const { receiptId } = out
    if (!out.confirmed || !receiptId) {
      // A confirmation without a host receipt id cannot be audited: fail closed (count, never score).
      const outcome = out.confirmed ? 'confirmed_without_receipt' : (out.reasonCode ?? 'rejected')
      counter(`browser_bootstrap.grant_seed.${outcome}`)
      return false
    }
    counter('browser_bootstrap.grant_seed.confirmed')
    const opId = `GET ${out.pathTemplate ?? lead.path}`
    confirmations.push({ opId, oracle: out.oracle, receiptId, personas: [lead.owner, lead.actor] })
    return false
  }
  visit: for (const p of personas) {
    if (!gate.open() && stop('operator_stop')) break
    let round: Awaited<ReturnType<KovoScanRuntime['kernel']['runExploreScript']>>
    try {
      round = await rt.kernel.runExploreScript({
        script: LANDING_VISIT_SCRIPT,
        args: { persona: p.id, url: url.href, path },
        autoMatrix: { kind: 'gated', admit: () => gate.open() }, // each auto-matrix proof row: deadline + USD
      })
    } catch (err) {
      if (absorb('visit', err)) break
      continue
    }
    visits += 1
    counter('browser_bootstrap_visits')
    const ended = exploreStopReasonOf(round.error?.reasonCode)
    if (ended !== null && stop(ended)) break
    if (!round.ok)
      counter(`browser_bootstrap.visit_failed.${round.error?.reasonCode ?? 'script_error'}`)
    const bootstrapCounter = (n: string) => counter(`browser_bootstrap.${n}`)
    confirmations.push(...floorAutoMatrixConfirmationsOf(round, bootstrapCounter))
    for (const lead of grantSeedLeadsOf(round.exchanges)) if (await settle(lead)) break visit
  }
  return { visits, confirmations, completion }
}

/** One-line, secret-free floor coverage summary posted on each engine's board (agentic sessions start from it). */
export function floorSummaryFact(floor: SwarmFloorResult): string {
  const { opsProbed, proveCalls, confirmations, vaultConcreteOpsProbed } = floor
  const probed = `${opsProbed} GET op(s) (${vaultConcreteOpsProbed} concrete) probed`
  const notes = [
    floor.completion.kind === 'stopped' ? `stopped early (${floor.completion.reason})` : '',
    floor.transportErrors > 0 ? `${floor.transportErrors} transport errors skipped` : '',
    floor.allAuthed401Ops > 0
      ? `${floor.allAuthed401Ops} op(s) answered HTTP 401 to every authenticated persona`
      : '',
  ].filter(Boolean)
  const tail = notes.length > 0 ? `; ${notes.join('; ')}` : ''
  return `deterministic floor: ${probed}, ${proveCalls} kernel differential(s), ${confirmations.length} confirmed${tail}`
}

export interface BoundedRender {
  readonly text: string
  /** Entries dropped (oldest first) to stay within the byte ceiling. */
  readonly omitted: number
}

/**
 * Render `lines` newest-last within `maxBytes` (UTF-8), dropping the OLDEST lines first and prefixing an explicit
 * `…N older entries omitted` marker. Never silent: callers record `omitted` in telemetry.
 */
export function renderNewestWithinBytes(
  lines: readonly string[],
  maxBytes: number,
  omittedHint = '',
): BoundedRender {
  const kept: string[] = []
  let used = 0
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const bytes = Buffer.byteLength(lines[i]!, 'utf8') + 1
    if (used + bytes > maxBytes) break
    kept.push(lines[i]!)
    used += bytes
  }
  kept.reverse()
  const omitted = lines.length - kept.length
  if (omitted === 0) return { text: kept.join('\n'), omitted }
  const marker = `…${omitted} older entries omitted${omittedHint ? ` (${omittedHint})` : ''}`
  return { text: [marker, ...kept].join('\n'), omitted }
}

// ---------------------------------------------------------------------------------------------------------------
// Proof-script API contract (shared by every coding-swarm challenger)
// ---------------------------------------------------------------------------------------------------------------

/**
 * One menu line per canonical host route, rendered from the ONE oracle manifest (`describeOracles()`):
 * `name (aliases): modes`, where aliases are the other accepted `--prove` names (sub-oracles for `protocol_state`;
 * `*` marks an alias that is also a `--mode`) and modes are the remaining catalog dialect modes (else the default
 * mode). Mints, roles, notes and dialect ids live in the generated `kovo.d.ts`; a registry route is advertised here
 * with zero prompt edits.
 */
function scriptOracleLine(r: ProveOracleDescriptor): string {
  const modes = new Set([...r.dialects.map(d => d.mode), ...(r.defaultMode ? [r.defaultMode] : [])])
  const aka = r.aliases.map(a => (modes.has(a) ? `${a}*` : a))
  const rest = [...modes].filter(m => !r.aliases.includes(m))
  return `  ${r.canonical}${aka.length > 0 ? ` (${aka.join(' ')})` : ''}${rest.length > 0 ? `: ${rest.join(' ')}` : ''}`
}

const SCRIPT_ORACLE_LINES = [
  ...describeOracles().map(scriptOracleLine),
  ...ORACLE_SPEC_REGISTRY.flatMap(s =>
    s.kind === 'v8_family'
      ? [`  ${s.canonicalName}${s.modes.map((m, i) => `${i ? ' ' : ': '}${m.mode}`).join('')}`]
      : [],
  ),
].join('\n')
/** Every `kovo.*` sandbox member (`SDK_SURFACE_SPEC`, pinned to the runtime by the kovo.d.ts contract test). */
const SCRIPT_MEMBERS_LINE = `kovo members: ${Object.keys(SDK_SURFACE_SPEC.members).join(' ')}`

/**
 * `SCRIPT_API_CORE`: the engine-neutral, run-constant proof-script API contract (byte-identical across runs, sessions
 * and engines: KV-cache prefix stable), kept under ~500 tokens: only the rules the generated SDK cannot express plus
 * the manifest-rendered member list and oracle menu; signatures, mint options, roles and per-oracle choreography are
 * read on demand from the generated SDK docs. Each engine appends
 * the verdict-channel section matching the tools it offers (`codingSwarmProofApiPreamble`). Defensive QA framing:
 * every script is a control-vs-variant differential settled ONLY by the host confirmation kernel.
 */
export const CODING_SWARM_PROOF_API_PREAMBLE: string = `Script API (kovo.* scripts, host sandbox):
- A script is the BODY of an async function with kovo as a global: NEVER top-level import / export or require().
  Live HTTP goes through user.fetch / kovo.http; compare personas with ONE kovo.diff({ control: () => owner.fetch(url),
  probe: () => outsider.fetch(url) }) call (/kovo-sdk), never by eye over a user.fetch loop.
- ${SCRIPT_MEMBERS_LINE}
- Slots: kovo.diff arms or kovo.bind({ <slot>: res }). Send kovo.mint values verbatim in the target slot (never wrap or invent
  them); keep other bytes identical across arms. Unauthenticated persona: '${ANONYMOUS_PERSONA}'.
Source-to-live discovery: resolve ids the advisory surface index lacks in an explore round (credentialed
collection reads; the page and its <script src> bundles).
Oracles, name (aliases; * = also a mode): modes:
${SCRIPT_ORACLE_LINES}
Each script runs TWICE with fresh mints: write ONE clean round. A rejection's failedStage / reasonCode / hint name
the gap: fix exactly it and resubmit.`

/**
 * How a prompt recipient explores and submits scripts: `bash`, the `kovo-run` shell command inside the worker's bash
 * tool (the only channel: the Coordinator plans and never writes scripts, so its prompt embeds no Script API).
 */
export type ProofVerdictChannel = 'bash'

const VERDICT_CHANNEL_SECTIONS: Readonly<Record<ProofVerdictChannel, string>> = {
  bash: `Verdict channel (the kovo-run host builtin of the bash tool):
Act on the command grammar in the bash tool description directly.`,
}

/** Engine system-prompt preamble: the engine-neutral Script API core plus the engine's own verdict-channel section. */
export function codingSwarmProofApiPreamble(channel: ProofVerdictChannel): string {
  return `${CODING_SWARM_PROOF_API_PREAMBLE}\n${VERDICT_CHANNEL_SECTIONS[channel]}`
}

/**
 * Non-AuthZ tally classifier for an engine-facing oracle name: the `ORACLE_SPEC_REGISTRY` route it resolves to (canonical
 * or alias) settles a non-AuthZ class. AuthZ routes (`bola`, tenancy / RBAC, auth settlements) and names the registry
 * does not route (kernel v8 family ids, unknown ids) are never non-AuthZ (fail closed toward the AuthZ tally).
 */
export function isSwarmNonAuthzOracle(oracle: string): boolean {
  const route = resolveOracleRoute(oracle)
  return route !== null && routeSettlesNonAuthz(route)
}
