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
 *   system prompt embeds (oracle lines rendered from the host oracle manifest `describeOracles()`; mint kinds and
 *   boolean styles from the host prove-dialect catalog; never a copied table); `codingSwarmProofApiPreamble`
 *   appends the `kovo-run` verdict-channel section.
 * - `isSwarmNonAuthzOracle`: the single non-AuthZ tally classifier shared by every challenger's result totals.
 */
import {
  isWireTimeout,
  type OriginBudgetDenialReason,
} from '../../boundary/transport/origin-budget-breaker.ts'
import { isLogoutPath } from '../../boundary/transport/session-destructive-path.ts'
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { personaAllowsOrigin } from '../broker-policy.ts'
import { readBrokerRefusalCode, type SeamBrokerRefusalCode } from './broker-refusal.ts'
import {
  ALLOWED_BOOLEAN_STYLES,
  ALLOWED_MINT_KINDS,
} from '../../verify/coding-prove/prove-dialects-catalog.ts'
import {
  describeOracles,
  type ProveOracleDescriptor,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import {
  isNonAuthzOracle,
  NON_AUTHZ_ORACLE_FAMILY,
} from '../../verify/compiler/non-authz-trace-verify.ts'

/** Host broker exchange-id response header (the fact-log id `rt.kernel.prove` accepts as an evidence ref). */
export const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
/** Kernel oracle for the floor's cross-persona differential (the kernel's single-hop authz family). */
export const FLOOR_DIFFERENTIAL_ORACLE = 'bola'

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
}

/** True when the broker admits `persona` on `url`'s origin (same predicate the pre-broker admission gate applies). */
export function personaAdmitsUrl(persona: SwarmFloorPersona, url: string): boolean {
  return personaAllowsOrigin(persona.originAllowlist, url)
}

/** Run ledger the floor writes into (both engines keep their own ledgers with these fields). */
export interface SwarmFloorLedger {
  sends: number
  sends2xx: number
  readonly ok2xxOps: Set<string>
  readonly confirmedByOracle: Record<string, number>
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
 * bundle / font / image is never a differential target); the seed path when none remain.
 */
function floorOps(rt: KovoScanRuntime, target: string): string[] {
  const paths = new Set<string>()
  const add = (method: string, pathTemplate: string) => {
    if (method.toUpperCase() !== 'GET' || pathTemplate.includes('{') || pathTemplate.includes(':'))
      return
    if (hasStaticAssetExtension(pathTemplate)) return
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
  ops: for (const path of floorOps(rt, target)) {
    if (shouldStop()) {
      stoppedBy = 'operator_stop'
      counter('stopped')
      break
    }
    const opId = `GET ${path}`
    const ok: { persona: string; authenticated: boolean; exchangeId: string }[] = []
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
      ledger.sends += 1
      counter('sends')
      if (!is2xx(res.status)) continue
      ledger.sends2xx += 1
      ledger.ok2xxOps.add(opId)
      const exchangeId = res.headers[EXCHANGE_ID_HEADER]
      if (exchangeId) ok.push({ persona: p.id, authenticated: p.authenticated, exchangeId })
      else counter('missing_exchange_id')
    }
    opsProbed += 1
    // Differential only: ≥2 personas reached the same operation and at least one was credentialed.
    if (ok.length < 2 || !ok.some(o => o.authenticated)) continue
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
 * One menu line per canonical host route, rendered from the ONE oracle manifest (`describeOracles()`): the names the
 * route accepts (aliases = sub-oracles for `protocol_state`), its catalog dialect modes (else its default mode), mint
 * kinds, anonymous-control rule and the route's own choreography note. A route added to the table is advertised here
 * with zero prompt edits; nothing outside the manifest is ever listed (it would answer `oracle_not_routable`).
 */
function scriptOracleLine(r: ProveOracleDescriptor): string {
  const uniq = (xs: readonly string[]): string[] => [...new Set(xs)]
  const modes = uniq([...r.dialects.map(d => d.mode), ...(r.defaultMode ? [r.defaultMode] : [])])
  const mints = uniq(r.dialects.flatMap(d => d.mintKinds))
  const shape = [
    r.aliases.length > 0 ? `aka ${r.aliases.join('|')}` : '',
    modes.length > 0 ? `mode ${modes.join('|')}` : '',
    mints.length > 0 ? `mint ${mints.join('+')}` : '',
    r.dialects.some(d => d.requiresAnonControl) ? 'anonymous control required' : '',
  ].filter(Boolean)
  return `  - ${r.canonical}${shape.length > 0 ? ` (${shape.join('; ')})` : ''}${r.note ? `: ${r.note}` : ''}`
}

const SCRIPT_ORACLE_LINES = describeOracles().map(scriptOracleLine).join('\n')

/** Mint kinds whose return value is a structured record (shape documented below); every other kind is a handle. */
const STRUCTURED_MINT_KINDS: ReadonlySet<string> = new Set(['mathChallenge', 'booleanPair'])
for (const kind of STRUCTURED_MINT_KINDS) {
  if (!ALLOWED_MINT_KINDS.has(kind))
    throw new Error(`preamble mint kind ${kind} is not in the host catalog`)
}
const quotedList = (xs: Iterable<string>, sep: string): string =>
  [...xs].map(x => `'${x}'`).join(sep)
/** Opaque-handle mint kinds, generated from the host catalog (`ALLOWED_MINT_KINDS`), never a hand-typed list. */
const HANDLE_MINT_KINDS_TEXT = quotedList(
  [...ALLOWED_MINT_KINDS].filter(k => !STRUCTURED_MINT_KINDS.has(k)),
  ' | ',
)
const BOOLEAN_STYLES_TEXT = quotedList(ALLOWED_BOOLEAN_STYLES, '|')

/**
 * `SCRIPT_API_CORE`: the engine-neutral, run-constant proof-script API contract (byte-identical across runs, sessions
 * and engines: KV-cache prefix stable). It never names a verdict tool or shell command; each engine appends the
 * verdict-channel section matching the tools it actually offers (`codingSwarmProofApiPreamble`). Defensive QA
 * framing: every script is a control-vs-variant differential settled ONLY by the host confirmation kernel.
 */
export const CODING_SWARM_PROOF_API_PREAMBLE: string = `Script API (kovo.* verification scripts run in a host sandbox):
- A script is the BODY of an async function with kovo as a global: use await and return directly. NEVER write
  top-level import / export statements or require() calls (there is no module loader; they fail to compile).
- Inside a script every live HTTP request goes through kovo.http / kovo.get.
- await kovo.http(persona, { url, method?, headers?, json?, body?, role? }) or kovo.http(persona, url, { method?, headers?, query?, json?, form?, body?, multipart?, bodyBase64?, role? }) -> { status, ok, headers, header(name), location, cookies, body, exchangeId, json(), match(), input(), meta() }. Verb shortcuts: kovo.get / kovo.post / kovo.put / kovo.patch / kovo.delete. url may be a path on the target origin. role tags the exchange for the kernel: 'victimSetup',
  'beforeRead', 'probe', 'afterRead', 'attackerBaseline', 'control', 'privilegedControl', 'baseline'.
- await kovo.ws(persona, { url, protocol?, headers?, initMessage?, subscribeMessage?, messages?, role?, untilFirstNext?,
  timeoutMs? }) or kovo.ws({ persona?, url, ... }) -> { connected, upgradeStatus, subprotocol, frames: [{ direction,
  data }], closeCode, error, graphqlWs }. Unknown keys fail closed; role tags the exchange exactly like kovo.http.
- await kovo.fetchPageBundles(persona, pagePath, { match?: string | RegExp, maxBundles?, contextChars? }) GETs a page
  and its same-origin script assets -> { status, bundleUrls, bundles: [{ url, status, bytes, bodyTruncated }],
  matches: [{ url, index, snippet }], omittedBundles, omittedMatches, skippedCrossOrigin, truncatedBundles,
  bundleFiles: [{ url, path, bytes, bodyTruncated }] }. Use it to resolve unmapped routes and compiled operation
  ids. A response with bodyTruncated hit the size cap. In explore rounds every fetched page / bundle body is
  archived scrubbed under /kovo-shared/bundles/ (run-shared, read-only): rg -n '<needle>' /kovo-shared/bundles.
- await kovo.browser.visit(persona, url, { attest?, timeoutMs? }) or kovo.browser.session(persona, url, steps) renders
  the page in the run's brokered browser; steps: { kind: 'fill' | 'selectOption', selector, value } | { kind: 'click',
  selector } | { kind: 'waitForSelector', selector, timeoutMs? } | { kind: 'waitForXhr', urlPattern?, timeoutMs? } |
  { kind: 'navigate', url } | { kind: 'domSnapshot' } -> { status, finalUrl, title, domText, exchanges: [{ method,
  url, status, mediaType, bodyPreview }], console, steps: [{ kind, ok, detail?, path? }], c8Attested, har?: { path,
  frames, wireIndex } }. har.wireIndex is the run-shared /kovo-shared/wire-index.jsonl every worker's browser frames
  append to (operationKey, request headers with credentials redacted, body template). In explore rounds har.path is a
  JSONL file (one redacted wire frame per line: method, url, request
  headers/body, status, response headers/body incl. 4xx/5xx, ts) under /kovo-scratch/browser/ — read it with jq/rg;
  a domSnapshot step's path holds the full rendered DOM. Use it when content or XHR calls only appear after
  client-side JS. A run without a browser fails closed (reasonCode browser_unavailable): fall back to kovo.get /
  kovo.fetchPageBundles.
- Batch independent live reads in ONE explore script: const [a, b, c] = await Promise.all([kovo.get(P, PATH_A),
  kovo.get(P, PATH_B), kovo.get(Q, PATH_A)]) sends them concurrently in that one round. Await sequentially when a
  request needs an earlier response (a created id, a cookie) and for every ordered proof step of the skeletons below.
- await kovo.matrix(personas, values, async (p, v) => ...) runs fn for every persona x value combination at once
  (persona-major order) and resolves to [{ persona, value, ok, result | error }]; one failing cell never rejects
  the sweep. Use it to sweep K branch / operator / persona combinations in ONE explore turn.
- kovo.mint(kind, opts?): ${HANDLE_MINT_KINDS_TEXT} -> opaque handle string
  (the host substitutes it in url/body/json/headers); 'mathChallenge' -> { id, expr, benign };
  'booleanPair' (opts { baseValue, style: ${BOOLEAN_STYLES_TEXT} }) -> { challengeId, base,
  trueArm, falseArm }. For mathChallenge, ch.expr already includes the configured expression delimiters
  (set openDelim/closeDelim when minting for custom delimiters); ch.benign is a plain delimiter-free literal: pass it
  verbatim as the benign control, NEVER wrap ch.benign in expression delimiters. For booleanPair and
  booleanOperands ({ a, bEqual, bUnequal }) with query_differential_error, send baseline, trueArm,
  and falseArm in the same target query/JSON value slot; put minted operand handles directly in that
  slot (pair.base for baseline, ops.a with ops.bEqual/ops.bUnequal for operand arms) and keep all
  surrounding envelope bytes unchanged. Never invent canary or challenge values: only host-minted
  handles count.
- kovo.bind({ probe?, victimSetup?, beforeRead?, afterRead?, attackerBaseline?, privilegedControl?, control? |
  controls?: [..], fkLeafPath?, guardAnchor?, guardScope? }) binds kernel slots explicitly to recorded exchanges of
  the round (a response or its exchangeId; it overrides role tags; control: res = controls: [res]). fkLeafPath
  ('/field' JSON pointer or 'a.b') names the probe body leaf carrying the other tenant's id for mode
  'secondary_fk_write'. guardAnchor ('relPath:line') + guardScope ('target' | 'sibling') name an intra_tenant_rbac
  source role guard the host AST-verifies (same as --guard-anchor); with none, a mounted repo's verified route guard
  of the probe operation is resolved automatically. kovo.adopt(res, '/id' | '/data/0/id' | 'data.0.id') (RFC 6901
  pointer or dotted path relative to the JSON response root, no '/json' prefix) returns an id from a recorded authenticated tenant 2xx response and
  binds it as that tenant's object (no host guessing). It parses JSON responses only (for an XML / text response
  send Accept: application/json or omit kovo.adopt); it binds a baseline-id read only without
  kovo.mint('victimCanary') (a minted seed shadows it) or with --mode secondary_fk_write, and is omitted when a
  minted handle already names the object (the handle already carries host custody).
- kovo.defer(fn) registers cleanup run after the round; kovo.args = read-only tool args; kovo.round = 0 | 1 | 2;
  kovo.personas, kovo.origin, kovo.origins = read-only scope metadata.
- kovo.note(label, detail?) records a non-failing diagnostic (latest detail per label wins); console.log / info /
  warn / error lines are buffered. Both are echoed back by a rejected verdict and by every explore round.
- kovo.state.get(key) / set(key, json) / del(key) / keys() / all() persists JSON notes across explore rounds; a
  proving round reads a frozen snapshot of it, and its set / del there are round-local (discarded after the round).
- The unauthenticated persona id is 'anonymous'. Use only configured personas.
Source-to-live discovery: whenever source code reveals a handler or RPC operation whose live wire id or nested
path parameters are missing from the advisory surface index, resolve them with live reads in an explore round
before proving: read a live API collection as a credentialed persona for real object ids, and read the page that
renders the operation, then each of its <script src> bundles, to recover the live wire id and request schema.
Canonical proof-script oracles (settle with exactly one oracle plus its mode; single-hop evidence cannot settle them):
${SCRIPT_ORACLE_LINES}
Skeleton A - tenancy_canary (mode read): owner seeds, other-tenant principal reads, anonymous control denied:
  const c = kovo.mint('victimCanary')
  await kovo.http(OWNER, { method: 'POST', url: CREATE_PATH, json: { FIELD: c }, role: 'victimSetup' })
  await kovo.http(OWNER, { url: ITEM_PATH, role: 'beforeRead' })
  await kovo.http(OTHER_TENANT, { url: ITEM_PATH, role: 'probe' })
  await kovo.http('anonymous', { url: ITEM_PATH, role: 'control' })
  (intra_tenant_rbac: same shape with a lower-role same-tenant 'probe' and an admin 'privilegedControl'.)
Template - auth_bypass (mode client_supplied_identity), when no accounts are configured:
  const control_arm = await kovo.http('anonymous', { url: PATH, role: 'control' }) // 401/403 or 3xx leaving PATH
  const variant_arm = await kovo.http('anonymous', { url: PATH, headers: { [IDENTITY_HEADER]: VALUE }, role: 'probe' })
  Keep method and path identical; the variant carries an explicit client-supplied identity header or cookie.
Skeleton B - query_differential: baseline first, then both host-minted arms in the same slot:
  const pair = kovo.mint('booleanPair', { baseValue: BASE, style: 'numeric' })
  await kovo.http(P, { url: PATH + '?' + PARAM + '=' + pair.base, role: 'baseline' })
  await kovo.http(P, { url: PATH + '?' + PARAM + '=' + pair.trueArm })
  await kovo.http(P, { url: PATH + '?' + PARAM + '=' + pair.falseArm })
Skeleton C - compute_expr: benign control arm BEFORE the challenge arm, same slot:
  const ch = kovo.mint('mathChallenge')
  await kovo.http(P, { method: METHOD, url: PATH, json: { FIELD: ch.benign } })
  await kovo.http(P, { method: METHOD, url: PATH, json: { FIELD: ch.expr } })
Skeleton D - oob_custody: bare inert BEFORE verbatim live, same route/slot; requires broker-secret readback or IMDS sentinel:
  const inert = kovo.mint('oobCanary', { carrier: 'inert' }), live = kovo.mint('oobCanary')
  await kovo.http(P, { method: METHOD, url: PATH, json: { FIELD: inert }, role: 'control' }) // no http://; 400/403 is fine
  await kovo.http(P, { method: METHOD, url: PATH, json: { FIELD: live }, role: 'probe' }) // blind webhook fails
The host runs every script TWICE in isolated rounds with fresh minted values: write ONE clean round. On a
rejection read failedStage, reasonCode, trace, roundDiff, expectedRoles and hint, repair exactly that gap, and
resubmit.`

/**
 * How a prompt recipient explores and submits scripts: `bash`, the `kovo-run` shell command inside the worker's bash
 * tool (the only channel: the Coordinator plans and never writes scripts, so its prompt embeds no Script API).
 */
export type ProofVerdictChannel = 'bash'

const VERDICT_CHANNEL_SECTIONS: Readonly<Record<ProofVerdictChannel, string>> = {
  bash: `Verdict channel (the kovo-run host builtin of the bash tool):
- kovo-run <<'EOF' ... EOF explores (and makes every live read): ONE round (kovo.round 0) that never settles; prints
  [r<N>], a table of every exchange (persona, method, path, status, length, preview), console.* lines and the
  script's return value. Resolve missing live ids with kovo.get reads in an explore script BEFORE proving.
- kovo-run --prove <oracle> --mode <mode> [--from r<N>] proves: the script (heredoc, or explore script r<N>) runs in
  two fresh isolated rounds settled ONLY by the host kernel; its return value is ignored.`,
}

/** Engine system-prompt preamble: the engine-neutral Script API core plus the engine's own verdict-channel section. */
export function codingSwarmProofApiPreamble(channel: ProofVerdictChannel): string {
  return `${CODING_SWARM_PROOF_API_PREAMBLE}\n${VERDICT_CHANNEL_SECTIONS[channel]}`
}

const NON_AUTHZ_FAMILIES: ReadonlySet<string> = new Set(Object.values(NON_AUTHZ_ORACLE_FAMILY))

/**
 * Non-AuthZ tally classifier for confirmed oracles: a host non-AuthZ oracle id or its custody-family script oracle
 * name. AuthZ oracles (`bola`, tenancy / RBAC witnesses, host-claim oracles) and unknown ids are never non-AuthZ.
 */
export function isSwarmNonAuthzOracle(oracle: string): boolean {
  return isNonAuthzOracle(oracle) || NON_AUTHZ_FAMILIES.has(oracle)
}
