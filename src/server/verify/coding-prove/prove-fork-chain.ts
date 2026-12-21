/**
 * Cross-plane chain values and fork-scoped destructive chains (KOVO-NEXT-P8B, `layer: verify`). Selection and custody
 * only: the untouched kernel composite verifier still judges every chain.
 *
 * Cross-plane `kovo.bindFromHop` (`{ from: 'smtp' | 'db' | 'dom' }`): a chain value may surface on a host-sealed plane
 * after the hop that caused it, not only in that hop's HTTP response. The agent names a structural address (an envelope
 * `/headers/<name>` or `/body/<pointer>`, a DB `/<table>/<pk>/<column>` cell, a CSS selector); the host reads the value
 * from its own capture and never guesses a token by name. At settlement each plane value becomes a receipt hop the
 * kernel already verifies by digest:
 *   - `smtp_envelope` -> a `webhook` hop citing the envelope's run fact log OOB event (`observedValueDigests`);
 *   - `browser_dom`   -> a `browser` hop citing the navigation's `HostBrowserTrace` (`observedValueDigests`);
 *   - `db_snapshot`   -> refused before the kernel (`chain_plane_host_only`): only the host read that cell, so no
 *     attacker could have formed the request that carried it.
 * A plane observed by no persona, by a privileged persona, or recorded before its hop completed refuses the chain.
 *
 * `kovo.fork(fn)`: runs `fn` on a copy-on-write fork of the target universe (structural {@link ProveForkUniversePort},
 * the lab universe's `checkout()` shape) and always disposes it. With no port attached, or a port that cannot fork,
 * the call fails closed as `fork_unavailable`. Inside a fork, every chain ablation decoy runs on its OWN sibling fork
 * of the probe fork's current state, so the decoy never mutates the probe's universe yet sees the same state minus the
 * chain value. (A pristine-base fork would deny a state-gated, value-blind endpoint for the missing state and so pass
 * it off as value-causal.) Settlement refuses a chain whose hops straddle fork scopes or whose decoy shared the
 * probe's fork.
 */
import type { CausalEdgeBinding, HopReceipt } from '../../composite-receipt.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import {
  hostInstantOf,
  strictlyBeforeByHostOrder,
  type HostSpanStamp,
} from '../../kernel/support/host-order.ts'
import { asJson, repeatsJsonKey } from '../../kernel/support/json-leaves.ts'
import { getJsonAtPath } from '../../protocol/slot-codec-framings.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import type {
  EnvelopeField,
  ForkScopedChainProvenance,
  HopPlaneObserver,
  HopPlaneSource,
} from './prove-chain-types.ts'
import type { ChainValueRecord, DbBracketPhase, RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

// kovo-cap: physical:COMPOSITE_RECEIPT_HOPS — the kernel composite receipt schema bound (`hops .max(8)`).
const COMPOSITE_HOP_CEILING = 8

/** Live counter prefix of `kovo.fork` (`.checked_out` / `.unavailable`). */
const FORK_COUNTER = 'coding_prove.fork'

const KOVO_FORK_USAGE =
  'kovo.fork(async () => { ... }) -> the callback result — runs the callback on a copy-on-write fork of the target ' +
  'universe (always disposed); chain ablation decoys inside it run on their own sibling forks'
const KOVO_BIND_PLANE_USAGE =
  "kovo.bindFromHop(hop, '/headers/x-token' | '/body/token', { from: 'smtp', envelope }) | " +
  "(hop, '/<table>/<pk>/<column>', { from: 'db', phase }) | (hop, 'css selector', { from: 'dom', navigation, " +
  'attribute? }) -> opaque handle of a value a host-sealed plane captured after the hop'

const misuse = (problem: string, usage: string) => new ProveSandboxApiMisuseError(problem, usage)

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** A checked-out fork: its id and the release that restores the route egress had before the checkout. */
export interface ProveForkHandle {
  readonly forkId: string
  dispose(): Promise<void>
}

export type ProveForkCheckout =
  | { readonly kind: 'forked'; readonly handle: ProveForkHandle }
  | { readonly kind: 'unsupported'; readonly reason: string }

/**
 * Structural fork universe port (the lab universe's shape). `checkout()` copy-on-write forks the universe target egress
 * currently reaches (the base universe, or inside a fork that fork's current state) and routes target egress to the
 * new fork until its handle's `dispose()`, which restores the previous route.
 */
export interface ProveForkUniversePort {
  checkout(): Promise<ProveForkCheckout>
}

/** The round's fork universe: an attached port, or detached with the reason `kovo.fork` relays. */
export type ProveForkUniverse =
  | { readonly kind: 'attached'; readonly port: ProveForkUniversePort }
  | { readonly kind: 'detached'; readonly reason: string }

/** One round exchange recorded while a fork was routed: the probe fork, or an ablation decoy's sibling fork. */
export interface ForkScopedExchange {
  readonly exchangeId: string
  readonly forkId: string
  readonly role: 'probe' | 'ablation'
}

/** The round's fork ledger (`RoundState.fork`). */
export interface RoundForkLedger {
  readonly universe: ProveForkUniverse
  active: { readonly kind: 'none' } | { readonly kind: 'probe'; readonly forkId: string }
  readonly scopes: ForkScopedExchange[]
}

/** One mail / webhook the host's inbox sealed (the plaintext stays host-side). */
export interface SealedEnvelopeCapture {
  readonly envelopeId: string
  /** The run fact log OOB event the host recorded for this delivery (the kernel cites it by digest). */
  readonly oobEventId: string
  /** The configured persona whose mailbox / sink received it, per host seeding (`null`: no persona's sink). */
  readonly recipientPersona: string | null
  readonly headers: readonly (readonly [string, string])[]
  readonly contentType: string
  readonly body: string
}

/** One `kovo.bindFromHop`-readable document a `kovo.browser` navigation captured. */
export interface SealedDomCapture {
  readonly navigationId: string
  /** The `HostBrowserTrace` the host projected for this navigation (the kernel cites it by digest). */
  readonly browserTraceId: string
  readonly persona: string
  /** The first element matching `selector`: its `attribute` value, or its `textContent` (`null`: no match). */
  readonly querySelector: (selector: string, attribute: string | null) => string | null
}

/** Host capture planes beyond HTTP (a lab capture plane implements it). */
export interface HopPlaneCapturePort {
  readonly envelope: (envelopeId: string) => SealedEnvelopeCapture | null
  readonly dom: (navigationId: string) => SealedDomCapture | null
}

export type RoundPlaneCaptures =
  | { readonly kind: 'attached'; readonly port: HopPlaneCapturePort }
  | { readonly kind: 'detached'; readonly reason: string }

/** Scope every exchange recorded since index `from` (and not already scoped) to `forkId` under `role`. */
function recordForkScope(
  state: Pick<RoundState, 'fork' | 'exchanges'>,
  from: number,
  forkId: string,
  role: ForkScopedExchange['role'],
): void {
  for (const ex of state.exchanges.slice(from)) {
    if (state.fork.scopes.some(s => s.exchangeId === ex.exchangeId)) continue
    state.fork.scopes.push({ exchangeId: ex.exchangeId, forkId, role })
  }
}

const checkoutOf = (universe: ProveForkUniverse): Promise<ProveForkCheckout> =>
  universe.kind === 'attached'
    ? universe.port.checkout()
    : Promise.resolve({ kind: 'unsupported', reason: universe.reason })

/**
 * `kovo.fork(fn)`: run `fn` on a fresh fork of the target universe and dispose the fork afterwards, whatever `fn`
 * does. A nested fork, a detached universe or a port that cannot fork fails closed (`fork_nested` /
 * `fork_unavailable`).
 */
export async function runInFork(
  state: Pick<RoundState, 'fork' | 'exchanges'>,
  rawFn: unknown,
  call: (fn: (...a: unknown[]) => unknown) => Promise<unknown>,
  onCounter: (name: string, delta: number) => void,
): Promise<unknown> {
  if (typeof rawFn !== 'function') throw misuse('kovo.fork: expected a callback', KOVO_FORK_USAGE)
  const ledger = state.fork
  if (ledger.active.kind !== 'none') {
    throw misuse(
      `kovo.fork: fork_nested — already inside fork ${ledger.active.forkId}`,
      KOVO_FORK_USAGE,
    )
  }
  const checkout = await checkoutOf(ledger.universe)
  if (checkout.kind === 'unsupported') {
    onCounter(`${FORK_COUNTER}.unavailable`, 1)
    throw misuse(`kovo.fork: fork_unavailable — ${checkout.reason}`, KOVO_FORK_USAGE)
  }
  const { handle } = checkout
  const from = state.exchanges.length
  ledger.active = { kind: 'probe', forkId: handle.forkId }
  onCounter(`${FORK_COUNTER}.checked_out`, 1)
  try {
    return await call(rawFn as (...a: unknown[]) => unknown)
  } finally {
    ledger.active = { kind: 'none' }
    recordForkScope(state, from, handle.forkId, 'probe')
    await handle.dispose()
  }
}

/**
 * Send one chain ablation decoy: directly outside a fork; inside a `kovo.fork` probe fork, on its own sibling fork of
 * the probe fork's current state (disposed after the send), or not at all when that sibling cannot be checked out.
 */
export async function sendInAblationFork(
  state: Pick<RoundState, 'fork' | 'exchanges'>,
  send: () => Promise<unknown>,
): Promise<{ readonly kind: 'sent' } | { readonly kind: 'fork_unavailable' }> {
  if (state.fork.active.kind === 'none') {
    await send()
    return { kind: 'sent' }
  }
  const checkout = await checkoutOf(state.fork.universe)
  if (checkout.kind === 'unsupported') return { kind: 'fork_unavailable' }
  const from = state.exchanges.length
  try {
    await send()
  } finally {
    recordForkScope(state, from, checkout.handle.forkId, 'ablation')
    await checkout.handle.dispose()
  }
  return { kind: 'sent' }
}

/** Where `kovo.bindFromHop` reads its value, from its options (anything malformed fails closed). */
export type PlaneRequest =
  | { readonly kind: 'http_response'; readonly from: 'body' | 'location' }
  | { readonly kind: 'smtp_envelope'; readonly envelopeId: string }
  | { readonly kind: 'db_snapshot'; readonly phase: DbBracketPhase }
  | {
      readonly kind: 'browser_dom'
      readonly navigationId: string
      readonly attribute: string | null
    }

const DB_PHASES: Record<DbBracketPhase, 1> = {
  s0PreControl: 1,
  s1PreProbe: 1,
  s2PostProbe: 1,
  s3Persist: 1,
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0

/** The plane `kovo.bindFromHop`'s options name. */
export function planeRequestOf(raw: unknown): PlaneRequest {
  if (raw === undefined) return { kind: 'http_response', from: 'body' }
  const bad = (): never => {
    throw misuse(
      "kovo.bindFromHop: options must be { from?: 'body' | 'location' } or a plane " +
        "{ from: 'smtp', envelope } | { from: 'db', phase } | { from: 'dom', navigation, attribute? }",
      KOVO_BIND_PLANE_USAGE,
    )
  }
  if (!isPlainObject(raw)) return bad()
  const keys = Object.keys(raw)
  const only = (...allowed: string[]) => keys.every(k => allowed.includes(k))
  const from = raw['from']
  if ((from === undefined || from === 'body') && only('from'))
    return { kind: 'http_response', from: 'body' }
  if (from === 'location' && only('from')) return { kind: 'http_response', from: 'location' }
  if (from === 'smtp' && only('from', 'envelope') && nonEmpty(raw['envelope']))
    return { kind: 'smtp_envelope', envelopeId: raw['envelope'] }
  const phase = raw['phase']
  if (from === 'db' && only('from', 'phase') && typeof phase === 'string' && phase in DB_PHASES)
    return { kind: 'db_snapshot', phase: phase as DbBracketPhase }
  const attribute = raw['attribute']
  if (
    from === 'dom' &&
    only('from', 'navigation', 'attribute') &&
    nonEmpty(raw['navigation']) &&
    (attribute === undefined || nonEmpty(attribute))
  ) {
    const navigationId = raw['navigation']
    return { kind: 'browser_dom', navigationId, attribute: attribute ?? null }
  }
  return bad()
}

/** A value read from a cross-plane capture: the plaintext, its sealed plane address and its observer. */
export interface PlaneRead {
  readonly value: string
  readonly plane: HopPlaneSource
  readonly observer: HopPlaneObserver
}

const scalarOf = (leaf: unknown): string =>
  typeof leaf === 'string'
    ? leaf
    : typeof leaf === 'number' && Number.isFinite(leaf)
      ? String(leaf)
      : ''

/** Group `[name, value]` pairs by name; a repeated name becomes an array (no pair dropped, never a scalar). */
function groupedPairs(pairs: Iterable<readonly [string, string]>): Map<string, string | string[]> {
  const out = new Map<string, string | string[]>()
  for (const [name, value] of pairs) {
    const prior = out.get(name)
    out.set(
      name,
      prior === undefined ? value : [...(Array.isArray(prior) ? prior : [prior]), value],
    )
  }
  return out
}

/**
 * An envelope body as a pointer document: JSON (`application/json`, `+json`; a repeated key or unparseable body fails
 * closed), form-encoded (a repeated name is an array, never one scalar), else its text.
 */
function envelopeBodyOf(capture: SealedEnvelopeCapture): unknown {
  const mediaType = (capture.contentType.split(';')[0] ?? '').trim().toLowerCase()
  if (mediaType === 'application/json' || mediaType.endsWith('+json')) {
    const doc = asJson(capture.body)
    if (doc === undefined || repeatsJsonKey(capture.body)) {
      throw misuse(
        `kovo.bindFromHop: envelope ${capture.envelopeId} declares ${mediaType} but its body is not one ` +
          'unambiguous JSON object or array',
        KOVO_BIND_PLANE_USAGE,
      )
    }
    return doc
  }
  if (mediaType === 'application/x-www-form-urlencoded')
    return Object.fromEntries(groupedPairs(new URLSearchParams(capture.body)))
  return capture.body
}

function pointerSegments(rawPointer: unknown): readonly string[] {
  try {
    return parseProveJsonPath(rawPointer as string | readonly string[])
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    throw misuse(`kovo.bindFromHop: ${err.message}`, KOVO_BIND_PLANE_USAGE)
  }
}

function attachedPort(captures: RoundPlaneCaptures, plane: string): HopPlaneCapturePort {
  if (captures.kind === 'attached') return captures.port
  throw misuse(
    `kovo.bindFromHop: plane_capture_unavailable — ${plane}: ${captures.reason}`,
    KOVO_BIND_PLANE_USAGE,
  )
}

function readEnvelope(
  captures: RoundPlaneCaptures,
  envelopeId: string,
  rawPointer: unknown,
): PlaneRead {
  const capture = attachedPort(captures, 'smtp').envelope(envelopeId)
  if (capture === null) {
    throw misuse(
      `kovo.bindFromHop: ${envelopeId} is not a sealed envelope of this run`,
      KOVO_BIND_PLANE_USAGE,
    )
  }
  const segs = pointerSegments(rawPointer)
  const headers = groupedPairs(capture.headers.map(([k, v]) => [k.toLowerCase(), v] as const))
  const [root, ...rest] = segs
  const field: EnvelopeField | null =
    root === 'headers' && rest.length === 1
      ? { kind: 'header', name: rest[0]!.toLowerCase() }
      : root === 'body'
        ? { kind: 'body', pointer: rest }
        : null
  if (field === null) {
    throw misuse(
      'kovo.bindFromHop: an envelope pointer is /headers/<name> or /body[/<pointer>]',
      KOVO_BIND_PLANE_USAGE,
    )
  }
  const leaf =
    field.kind === 'header'
      ? headers.get(field.name)
      : getJsonAtPath(envelopeBodyOf(capture), field.pointer)
  const observer: HopPlaneObserver =
    capture.recipientPersona === null
      ? { kind: 'host_only' }
      : { kind: 'persona', personaId: capture.recipientPersona }
  return {
    value: scalarOf(leaf),
    plane: { kind: 'smtp_envelope', envelopeId, oobEventId: capture.oobEventId, field },
    observer,
  }
}

function readDbCell(
  state: Pick<RoundState, 'dbRowSnapshots'>,
  phase: DbBracketPhase,
  rawPointer: unknown,
): PlaneRead {
  const fact = state.dbRowSnapshots.snapshots.find(s => s.phase === phase)?.fact
  if (fact === undefined || fact.capture.kind !== 'complete') {
    const why = fact === undefined ? 'was not read this round' : `is ${fact.capture.kind}`
    throw misuse(`kovo.bindFromHop: DB snapshot ${phase} ${why}`, KOVO_BIND_PLANE_USAGE)
  }
  const segs = pointerSegments(rawPointer)
  if (segs.length !== 3) {
    throw misuse('kovo.bindFromHop: a DB pointer is /<table>/<pk>/<column>', KOVO_BIND_PLANE_USAGE)
  }
  const [table, pk, column] = segs as [string, string, string]
  const row = fact.capture.rows.find(
    r => r.table === table && r.pk === pk && r.presence === 'present',
  )
  const cell = row?.cells.find(c => c.column === column)?.value
  return {
    value: cell?.kind === 'text' ? cell.spelling : '',
    plane: { kind: 'db_snapshot', snapshotId: fact.snapshotId, table, pk, column },
    observer: { kind: 'host_only' },
  }
}

function readDom(
  captures: RoundPlaneCaptures,
  navigationId: string,
  attribute: string | null,
  rawSelector: unknown,
): PlaneRead {
  const capture = attachedPort(captures, 'dom').dom(navigationId)
  if (capture === null) {
    throw misuse(
      `kovo.bindFromHop: ${navigationId} is not a captured kovo.browser navigation of this run`,
      KOVO_BIND_PLANE_USAGE,
    )
  }
  if (!nonEmpty(rawSelector)) {
    throw misuse('kovo.bindFromHop: a DOM read takes a CSS selector', KOVO_BIND_PLANE_USAGE)
  }
  return {
    value: capture.querySelector(rawSelector, attribute) ?? '',
    plane: {
      kind: 'browser_dom',
      navigationId,
      browserTraceId: capture.browserTraceId,
      selector: rawSelector,
      attribute,
    },
    observer: { kind: 'persona', personaId: capture.persona },
  }
}

/** Read a cross-plane value at the agent-named structural address (`''` when the address holds no scalar). */
export function readCrossPlaneValue(
  state: Pick<RoundState, 'planeCaptures' | 'dbRowSnapshots'>,
  request: Exclude<PlaneRequest, { readonly kind: 'http_response' }>,
  rawPointer: unknown,
): PlaneRead {
  switch (request.kind) {
    case 'smtp_envelope':
      return readEnvelope(state.planeCaptures, request.envelopeId, rawPointer)
    case 'db_snapshot':
      return readDbCell(state, request.phase, rawPointer)
    case 'browser_dom':
      return readDom(state.planeCaptures, request.navigationId, request.attribute, rawPointer)
  }
}

/** Host refusals of a chain's cross-plane values (before the kernel). */
export type PlaneRefusalCode =
  | 'chain_plane_host_only'
  | 'chain_plane_observer_refused'
  | 'chain_plane_unrecorded'
  | 'chain_plane_out_of_order'
  | 'chain_plane_uncorrelated'
  | 'chain_plane_hop_ceiling'

/** The receipt hops of a chain's cross-plane values and how the value edges and self-grant check cite them. */
export interface PlaneHops {
  readonly hops: readonly HopReceipt[]
  /** One `async_pivot_binding` per (causing hop, plane hop): the host correlation both carried (kernel-verified). */
  readonly edges: readonly CausalEdgeBinding[]
  /** Chain value handle -> the plane hop it surfaced on. */
  readonly hopIdOfValue: ReadonlyMap<string, string>
  /** Plane hop id -> the persona that observed it there (the self-grant check's producing actor). */
  readonly observerOfHop: ReadonlyMap<string, string>
}

/** Host facts the plane hop builder reads. */
export interface PlaneHopInputs {
  readonly runLog: HostFactLog
  /** Chain values carried by a buildable edge. */
  readonly values: readonly ChainValueRecord[]
  readonly firstStep: number
  readonly targetOrigin: string
  readonly hopIdOf: (step: number) => string
  /** The receipt hop id of a chain hop exchange (`null`: not a chain hop). */
  readonly chainHopIdOf: (exchangeId: string) => string | null
  /** Whether a chain hop exchange's recorded wire request carried `correlationId`. */
  readonly requestCarries: (exchangeId: string, correlationId: string) => boolean
  /** The producing hop's host clock span. */
  readonly spanOf: (exchangeId: string) => HostSpanStamp
  /** Why `persona` may not observe a chain value (`null`: admitted, like a chain actor). */
  readonly observerRefusal: (persona: string) => string | null
}

type PlaneHopsOutcome =
  | { readonly kind: 'built'; readonly planes: PlaneHops }
  | { readonly kind: 'refused'; readonly code: PlaneRefusalCode; readonly detail: string }

/** A recorded plane artifact: its instant, origin, attested viewer and the host correlation ids it carries. */
interface PlaneArtifact {
  readonly at: number
  readonly origin: string | null
  readonly viewer: string | null
  /** Exactly the ids the kernel's `oob_relay` / `browser_trace` pivot matches on this artifact. */
  readonly correlations: readonly string[]
}

/** The recorded artifact a plane value cites (`null`: not a delivered / timed artifact of the run fact log). */
function planeArtifactOf(
  runLog: HostFactLog,
  plane: Extract<HopPlaneSource, { readonly kind: 'smtp_envelope' | 'browser_dom' }>,
): PlaneArtifact | null {
  if (plane.kind === 'smtp_envelope') {
    const oob = runLog.getOobEvent(plane.oobEventId)
    if (oob === undefined || !oob.delivered) return null
    const ids = [oob.token, oob.canaryId, oob.callbackId, ...(oob.correlationIds ?? [])]
    const correlations = ids.filter((id): id is string => id !== undefined && id.length > 0)
    return { at: oob.receivedAtMs, origin: oob.targetOrigin ?? null, viewer: null, correlations }
  }
  const trace = runLog.getBrowserTrace(plane.browserTraceId)
  if (trace === undefined || trace.timestampMs === undefined) return null
  const viewer = trace.actorPersona ?? null
  return {
    at: trace.timestampMs,
    origin: trace.origin,
    viewer,
    correlations: trace.correlationIds ?? [],
  }
}

/**
 * One receipt hop per distinct recorded plane artifact a buildable edge's value surfaced on, appended after hop
 * `firstStep - 1`, and one `async_pivot_binding` (`oob_relay` / `browser_trace`) from each causing hop to it: the
 * kernel verifies the hop's 2xx request carried a host correlation id the artifact carries, recorded after the
 * trigger. Refused: a host-only observation (a DB cell, an envelope no persona received), an observer the chain could
 * not admit as an actor (or a trace attesting another viewer), an artifact missing from the run fact log or recorded
 * before its producing hop completed, an artifact correlated to no request of its causing hop (the host cannot
 * attest that hop caused it), and a receipt past the kernel's hop bound.
 */
export function planeHopsOf(inputs: PlaneHopInputs): PlaneHopsOutcome {
  const hops: HopReceipt[] = []
  const edges: CausalEdgeBinding[] = []
  const pivots = new Set<string>()
  const hopIdOfValue = new Map<string, string>()
  const observerOfHop = new Map<string, string>()
  const hopOfArtifact = new Map<string, string>()
  const refuse = (code: PlaneRefusalCode, detail: string): PlaneHopsOutcome => ({
    kind: 'refused',
    code,
    detail,
  })
  for (const value of inputs.values) {
    const { plane, observer } = value
    if (plane.kind === 'http_response') continue
    if (plane.kind === 'db_snapshot' || observer.kind === 'host_only') {
      const what =
        plane.kind === 'db_snapshot' ? 'a host DB snapshot cell' : 'an envelope no persona received'
      return refuse('chain_plane_host_only', `${what} is observable by no attacker`)
    }
    const why = inputs.observerRefusal(observer.personaId)
    if (why !== null) return refuse('chain_plane_observer_refused', why)
    const artifact = planeArtifactOf(inputs.runLog, plane)
    const artifactId = plane.kind === 'smtp_envelope' ? plane.oobEventId : plane.browserTraceId
    if (artifact === null)
      return refuse('chain_plane_unrecorded', `${artifactId} is not a recorded artifact of the run`)
    if (artifact.viewer !== null && artifact.viewer !== observer.personaId) {
      const detail = `${artifactId} attests viewer ${artifact.viewer}, not ${observer.personaId}`
      return refuse('chain_plane_observer_refused', detail)
    }
    const producerSpan = inputs.spanOf(value.producer)
    const ordered =
      typeof producerSpan === 'object' &&
      strictlyBeforeByHostOrder(
        { span: producerSpan },
        { span: hostInstantOf(artifact.at) },
        () => true,
      )
    if (!ordered) {
      const detail = `${artifactId} was not recorded after its hop ${value.producer} completed`
      return refuse('chain_plane_out_of_order', detail)
    }
    const fromHopId = inputs.chainHopIdOf(value.producer)
    const correlationId = artifact.correlations.find(id =>
      inputs.requestCarries(value.producer, id),
    )
    if (fromHopId === null || correlationId === undefined) {
      const detail = `${artifactId} carries no host correlation id hop ${value.producer}'s request sent`
      return refuse('chain_plane_uncorrelated', detail)
    }
    const key = `${plane.kind}:${artifactId}`
    const smtp = plane.kind === 'smtp_envelope'
    const known = hopOfArtifact.get(key)
    const hopId = known ?? inputs.hopIdOf(inputs.firstStep + hops.length)
    hopIdOfValue.set(value.handle, hopId)
    if (!pivots.has(`${fromHopId}->${hopId}`)) {
      pivots.add(`${fromHopId}->${hopId}`)
      edges.push({
        kind: 'async_pivot_binding',
        fromHopId,
        toHopId: hopId,
        correlationId,
        ...(smtp
          ? { channel: 'oob_relay', oobEventId: artifactId }
          : { channel: 'browser_trace', browserTraceId: artifactId }),
      })
    }
    if (known !== undefined) continue
    hopOfArtifact.set(key, hopId)
    observerOfHop.set(hopId, observer.personaId)
    hops.push({
      hopId,
      surface: smtp ? 'webhook' : 'browser',
      target: { origin: artifact.origin ?? inputs.targetOrigin },
      exchangeIds: [],
      oobEventIds: smtp ? [artifactId] : [],
      browserTraceIds: smtp ? [] : [artifactId],
      claimedDelta: `host-sealed ${smtp ? 'SMTP / webhook envelope' : 'browser DOM capture'} after hop ${value.producer}`,
      producedCapabilities: [],
      consumedCapabilities: [],
    })
  }
  if (inputs.firstStep + hops.length > COMPOSITE_HOP_CEILING) {
    const detail = `${inputs.firstStep + hops.length} receipt hops exceed the kernel bound of ${COMPOSITE_HOP_CEILING}`
    return refuse('chain_plane_hop_ceiling', detail)
  }
  return { kind: 'built', planes: { hops, edges, hopIdOfValue, observerOfHop } }
}

/** Host refusals of a chain's fork scope (before the kernel). */
export type ForkRefusalCode = 'chain_fork_scope_split' | 'chain_fork_ablation_not_isolated'

type ForkScopeOutcome =
  | { readonly kind: 'scoped'; readonly provenance: ForkScopedChainProvenance }
  | { readonly kind: 'refused'; readonly code: ForkRefusalCode; readonly detail: string }

/**
 * The fork scope of a chain: every hop unforked (and so every decoy), or every hop in ONE probe fork with each decoy
 * on an ablation fork distinct from it. Anything else (hops across forks, a decoy on the probe's fork or on the base
 * universe beside forked hops) is refused.
 */
export function forkProvenanceOf(
  scopes: readonly ForkScopedExchange[],
  hopIds: readonly string[],
  decoyIds: readonly string[],
): ForkScopeOutcome {
  const scopeOf = (id: string) => scopes.find(s => s.exchangeId === id)
  const hopScopes = hopIds.map(scopeOf)
  const [first] = hopScopes
  if (hopScopes.every(s => s === undefined)) {
    if (decoyIds.every(id => scopeOf(id) === undefined))
      return { kind: 'scoped', provenance: { kind: 'unforked' } }
    const detail = 'an ablation decoy ran in a fork while the chain hops ran on the base universe'
    return { kind: 'refused', code: 'chain_fork_scope_split', detail }
  }
  if (
    first === undefined ||
    hopScopes.some(s => s?.role !== 'probe' || s.forkId !== first.forkId)
  ) {
    const detail = 'the chain hops did not all run inside one kovo.fork() probe fork'
    return { kind: 'refused', code: 'chain_fork_scope_split', detail }
  }
  const ablationForkIds: string[] = []
  for (const id of decoyIds) {
    const scope = scopeOf(id)
    if (scope?.role !== 'ablation' || scope.forkId === first.forkId) {
      const detail = `ablation decoy ${id} did not run on its own sibling fork of probe fork ${first.forkId}`
      return { kind: 'refused', code: 'chain_fork_ablation_not_isolated', detail }
    }
    ablationForkIds.push(scope.forkId)
  }
  return {
    kind: 'scoped',
    provenance: { kind: 'forked', probeForkId: first.forkId, ablationForkIds },
  }
}
