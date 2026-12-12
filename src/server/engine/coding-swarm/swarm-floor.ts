/**
 * Shared floor + proof-API primitives of the production coding swarm (`coordinator-engine.ts`), also imported directly by
 * the quarantined challengers so every swarm engine routes through ONE
 * implementation instead of per-engine copies. Never imports `src/server/experiments/**` (1-way fence).
 *
 * - `runSwarmDeterministicFloor`: the mode-parity floor every swarm engine runs in BOTH `--no-llm` and agentic mode
 *   (agentic strictly adds to it): control vs. variant GET liveness of parameter-free read templates across every
 *   configured persona, then one `rt.kernel.prove` differential per operation that ≥2 personas reach with a 2xx. The
 *   confirmation kernel alone decides (fail-closed on clean twins: same-tenant authorized controls never promote).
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
import { isLogoutPath } from '../../boundary/transport/session-destructive-path.ts'
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { isRuntimeDeclaredSpecProbePath } from '../../discovery/providers/runtime-spec-discovery.ts'
import { personaAllowsOrigin } from '../broker-policy.ts'
import { readBrokerRefusalCode, type SeamBrokerRefusalCode } from './broker-refusal.ts'
import { KOVO_SDK_DIR, KOVO_SDK_DTS_FILE, KOVO_SDK_RECIPES_FILE } from './kovo-run-render.ts'
import { foldPersonaSend, type PersonaStatusCount } from './persona-auth-401-rate.ts'
import { ORACLE_SPEC_REGISTRY } from '../../verify/coding-prove/oracle-spec-registry.ts'
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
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
 * `kovo-run --prove` proof script (`kernel.runProofScript`). Floor rejections never count as agent settlements.
 */
export const VERIFY_SETTLEMENT_SOURCES = ['floor', 'agent_prove'] as const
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
}

/** True when the broker admits `persona` on `url`'s origin (same predicate the pre-broker admission gate applies). */
export function personaAdmitsUrl(persona: SwarmFloorPersona, url: string): boolean {
  return personaAllowsOrigin(persona.originAllowlist, url)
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

export interface SwarmFloorResult {
  readonly opsProbed: number
  readonly proveCalls: number
  readonly confirmations: readonly SwarmFloorConfirmation[]
  /** Why the floor ended before covering every op (wire stop / operator gate); `null` when it ran to completion. */
  readonly stoppedBy: string | null
  /** Single-request transport/route-cooldown throws that were counted and skipped (never a run crash). */
  readonly transportErrors: number
}

export interface SwarmFloorInput {
  readonly rt: KovoScanRuntime
  readonly personas: readonly SwarmFloorPersona[] | undefined
  readonly target: string
  readonly ledger: SwarmFloorLedger
  /** Operator stop gate (USD budget / turn budget / abort); checked before every send. */
  readonly shouldStop: () => boolean
  /** Telemetry counter namespace (the engine id with `_`), e.g. `coding_swarm_minimal`. */
  readonly counterPrefix: string
}

const is2xx = (status: number): boolean => status >= 200 && status < 300

/** Host wire-permit denials (closed enum) that end the floor's single target origin for the rest of the run. */
const WIRE_STOP_REASONS = [
  'budget_exhausted',
  'origin_quarantined',
] as const satisfies readonly OriginBudgetDenialReason[]
const ERRNO_CODE_RE = /^(?:E[A-Z0-9_]+|UND_ERR_[A-Z_]+)$/

/** `stop` ends the floor cleanly; `skip` drops one request and moves on. */
interface FloorThrow {
  readonly kind: 'stop' | 'skip'
  readonly code: string
}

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
function classifyFloorThrow(err: unknown, stopRequested: boolean): FloorThrow | null {
  if (stopRequested) return { kind: 'stop', code: 'operator_stop' }
  const seen = new Set<unknown>()
  let transport: string | null = null
  // A structured broker refusal: a per-request policy refusal skips the request; an open origin circuit stops the
  // floor. A more specific cause (origin budget denial, route-scoped circuit) found further down the chain wins.
  let refusal: FloorThrow | null = null
  for (let cur = err as ErrorLink | null; cur && typeof cur === 'object' && !seen.has(cur);) {
    seen.add(cur)
    const refusalCode: SeamBrokerRefusalCode | null =
      refusal === null ? readBrokerRefusalCode(cur) : null
    if (refusalCode === 'BROKER_CIRCUIT_OPEN') refusal = { kind: 'stop', code: 'circuit_open' }
    else if (refusalCode) refusal = { kind: 'skip', code: `refused.${refusalCode}` }
    const message = typeof cur.message === 'string' ? cur.message : ''
    const denial = WIRE_STOP_REASONS.find(r => cur!.code === r || message.endsWith(`: ${r}`))
    if (denial) return { kind: 'stop', code: denial }
    if (cur.name === 'BrokerCircuitOpen')
      return cur.scope === 'route'
        ? { kind: 'skip', code: 'route_circuit_open' }
        : { kind: 'stop', code: 'circuit_open' }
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
 * Parameter-free GET operations from the broker vault + host surface projection (static build assets excluded: a
 * bundle / font / image is never a differential target; nor is a host spec-discovery probe location, whose recorded
 * exchange reaches the wire templates even when the body was an HTML soft-404 rather than a spec document); the seed
 * path when none remain.
 */
function floorOps(rt: KovoScanRuntime, target: string, counter: (name: string) => void): string[] {
  const paths = new Set<string>()
  const add = (method: string, pathTemplate: string) => {
    if (method.toUpperCase() !== 'GET' || pathTemplate.includes('{') || pathTemplate.includes(':'))
      return
    if (hasStaticAssetExtension(pathTemplate)) return
    if (isRuntimeDeclaredSpecProbePath(pathTemplate)) {
      counter('spec_probe_path_skipped')
      return
    }
    paths.add(pathTemplate)
  }
  for (const t of rt.vault.listTemplates()) add(t.method, t.pathTemplate)
  for (const t of rt.surface.read()?.templates ?? []) add(t.method, t.pathTemplate)
  if (paths.size === 0) paths.add(new URL(target).pathname || '/')
  return [...paths].sort()
}

/** Deterministic control-vs-variant floor (identical in `--no-llm` and agentic mode). */
export async function runSwarmDeterministicFloor(
  input: SwarmFloorInput,
): Promise<SwarmFloorResult> {
  const { rt, target, ledger, shouldStop, counterPrefix } = input
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`${counterPrefix}.floor.${name}`, delta)
  const configured: readonly SwarmFloorPersona[] =
    input.personas && input.personas.length > 0
      ? input.personas
      : [{ id: 'anonymous', authenticated: false, tenant: null, role: null }]
  // Multi-origin runs: a persona scoped to other origins is never sent at this target (the broker would refuse it).
  const personas = configured.filter(p => personaAdmitsUrl(p, target))
  if (personas.length < configured.length)
    counter('persona_out_of_origin_scope', configured.length - personas.length)
  const confirmations: SwarmFloorConfirmation[] = []
  let opsProbed = 0
  let proveCalls = 0
  let stoppedBy: string | null = null
  let transportErrors = 0
  /** Classify a send/prove throw: `true` = floor must stop; `false` = request skipped; rethrows the unrecognized. */
  const absorb = (stage: 'send' | 'prove', err: unknown): boolean => {
    const t = classifyFloorThrow(err, shouldStop())
    if (!t) throw err
    if (t.kind === 'stop') {
      stoppedBy = t.code
      counter(`stopped.${t.code}`)
      return true
    }
    transportErrors += 1
    counter(`${stage}_error.${t.code}`)
    return false
  }
  ops: for (const path of floorOps(rt, target, counter)) {
    if (shouldStop()) {
      stoppedBy = 'operator_stop'
      counter('stopped')
      break
    }
    const opId = `GET ${path}`
    const ok: { persona: string; authenticated: boolean; exchangeId: string; bodyHash: string }[] =
      []
    /** SHA-256 of every anonymous 2xx body: the reference a credentialed 2xx must differ from. */
    const anonBodyHashes = new Set<string>()
    // A credentialed logout / signout GET revokes the persona's live session for the rest of the run: never sent.
    const sessionDestructive = isLogoutPath(path)
    for (const p of personas) {
      if (shouldStop()) break
      if (sessionDestructive && p.authenticated) {
        counter('session_destructive_skipped')
        continue
      }
      let res: Awaited<ReturnType<KovoScanRuntime['broker']['send']>>
      try {
        res = await rt.broker.send(p.id, { method: 'GET', url: new URL(path, target).href })
      } catch (err) {
        if (absorb('send', err)) break ops
        continue
      }
      counter('sends')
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
    ledger.confirmedByOracle[verdict.oracle] = (ledger.confirmedByOracle[verdict.oracle] ?? 0) + 1
    confirmations.push({
      opId,
      oracle: verdict.oracle,
      receiptId: verdict.receiptId,
      personas: ok.map(o => o.persona),
    })
  }
  counter('ops_probed', opsProbed)
  counter('prove_calls', proveCalls)
  counter('transport_errors', transportErrors)
  return { opsProbed, proveCalls, confirmations, stoppedBy, transportErrors }
}

/** One-line, secret-free floor coverage summary posted on each engine's board (agentic sessions start from it). */
export function floorSummaryFact(floor: SwarmFloorResult): string {
  const { opsProbed, proveCalls, confirmations } = floor
  const probed = `${opsProbed} parameter-free GET op(s) probed across personas`
  const notes = [
    floor.stoppedBy ? `stopped early (${floor.stoppedBy})` : '',
    floor.transportErrors > 0
      ? `${floor.transportErrors} transient transport error(s) skipped`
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
  ...ORACLE_SPEC_REGISTRY.flatMap(s => (s.kind === 'v8_family' ? [`  ${s.canonicalName}`] : [])),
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
  Every live HTTP request goes through kovo.http / kovo.get.
- ${SCRIPT_MEMBERS_LINE}
- Read types with \`cat ${KOVO_SDK_DIR}/${KOVO_SDK_DTS_FILE}\` and recipes with \`cat ${KOVO_SDK_DIR}/${KOVO_SDK_RECIPES_FILE}\`.
- Tag exchanges with { role } or kovo.bind. Send kovo.mint values verbatim in the target slot (never wrap or invent
  them); keep other bytes identical across arms. Unauthenticated persona: '${ANONYMOUS_PERSONA}'.
Source-to-live discovery: resolve real ids and wire ids the advisory surface index lacks in an explore round
(credentialed collection reads; the page and its <script src> bundles).
Oracles, name (aliases; * = also a mode): modes:
${SCRIPT_ORACLE_LINES}
Each script runs TWICE with fresh mints: write ONE clean round. A rejection's failedStage / reasonCode / contract /
expectedRoles / hint name the gap: fix exactly it and resubmit.`

/**
 * How a prompt recipient explores and submits scripts: `bash`, the `kovo-run` shell command inside the worker's bash
 * tool (the only channel: the Coordinator plans and never writes scripts, so its prompt embeds no Script API).
 */
export type ProofVerdictChannel = 'bash'

const VERDICT_CHANNEL_SECTIONS: Readonly<Record<ProofVerdictChannel, string>> = {
  bash: `Verdict channel (the kovo-run host builtin of the bash tool):
Read the command grammar in the bash tool description and its zero-request discovery line (each oracle's
contract and recipe) before proving.
Explore prints [r<N>], the exchange table, console output and the script's return value.`,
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
