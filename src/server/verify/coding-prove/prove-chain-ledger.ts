/**
 * Round proof-chain ledger (Council c82 W1-A, `layer: verify`): the `kovo.chain` / `kovo.hop` / `kovo.bindFromHop`
 * sandbox calls over the round's {@link RoundChainState}. Selection only: the host records which recorded exchanges
 * form the chain and which target-produced values they carry forward; the untouched kernel still judges every proof.
 *
 *   - `kovo.chain()` declares the round's one chain (`undeclared` -> `declared`) and emits `coding_prove.chain_declared`.
 *   - `kovo.hop(res)` appends a recorded exchange as the chain's next step in causal host order (the previous hop's
 *     response landed before this hop was sent, on the round's host send / done stamps; completion `seq` misses an
 *     overlapping or straddling send). Every chain value handle the exchange's request carried becomes a declared
 *     edge. A hop past the kernel composite receipt's hop bound fails fast at the call, never at settlement.
 *   - `kovo.bindFromHop(res, pointer, { from? })` reads the scalar at `pointer` of a hop's response (its 2xx JSON body,
 *     or with `from: 'location'` its created-object `Location`, read with the same pointer grammar as `adoptRecordedValue`)
 *     and returns an opaque `__KOVO_MINT_<hex>__` handle of mint kind `chainValue`; the plaintext stays host-side
 *     and is substituted on egress. Unlike `adoptRecordedValue` there is no authenticated-tenant precondition: a pre-auth
 *     hop (login, signup, token issue) is a legitimate producer. With `from: 'smtp' | 'webhook'` the value is read from
 *     the one live lab SMTP mail / webhook delivery the hop caused to a host-minted actor mailbox / `/sink/*` path
 *     (`prove-chain-plane-capture.ts`: journal-complete, host-ordered, digest-verified, actor-custodied).
 *
 * Bind-time refusals (fail closed, message-coded `chain_*`): a value the kernel would not treat as a binding token
 * (`chain_value_not_binding_token`), a value carrying a host-minted plaintext (`chain_bind_minted_value`), and a value
 * the producing hop's own request already sent (`chain_bind_same_hop`: an echo is not produced by that hop).
 *
 * Council c82 W2-B browser pivot (`chainBrowserPivotOf`): a chain hop whose request carried a host-minted
 * `kovo.mint('browserExecNonce')` handle (stored `variant_input`) declares an `async_pivot_binding/browser_trace` edge
 * to the round's armed `kovo.browser` navigations of that same nonce, read from host custody only: a distinct viewer
 * persona (never a chain actor), a nonce that reached the page through server state alone (never the visit's own URL,
 * typed steps, or a viewer-sent exchange), and the plant completed strictly before the visit began in host order.
 */
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { mintExchangeId } from '../../core/ids/custody-ids.ts'
import {
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostOrderArm,
  type HostSpanStamp,
} from '../../kernel/support/host-order.ts'
import { isBindingLeafToken } from '../../kernel/receipts/composite-receipt-1.ts'
import { getJsonAtPath } from '../../protocol/slot-codec-framings.ts'
import { carriesNonceOf } from './prove-browser-exec-judged-class.ts'
import {
  executingPageOf,
  silentUnsettled,
  storedTwinParityDrift,
} from './prove-browser-exec-twin-controls.ts'
import { findHandlePlantingWrites } from './prove-browser-planting-write.ts'
import type { ExchangeId } from '../../../shared/brands.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import {
  bindRequestOf,
  KOVO_BIND_FROM_HOP_USAGE,
  readPlaneValue,
  type ChainPlaneBindPorts,
} from './prove-chain-plane-capture.ts'
import type { ChainValueHandle, ChainValueSource } from './prove-chain-types.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { createdLocationDocument } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundChainState,
  RoundState,
} from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

// kovo-cap: physical:COMPOSITE_RECEIPT_HOPS — the kernel composite receipt schema bound (`hops .max(8)`).
const CHAIN_HOP_CEILING = 8

/** Live counter: a round declared a proof chain. */
const CHAIN_DECLARED_COUNTER = 'coding_prove.chain_declared'

const KOVO_CHAIN_USAGE =
  'kovo.chain() — declares the round proof chain once, before its first kovo.hop'
const KOVO_HOP_USAGE =
  `kovo.hop(exchangeIdOrResponse) -> { step, edges } — appends a recorded exchange of this round as the chain's ` +
  `next step (host order; at most ${CHAIN_HOP_CEILING} hops)`

/** Bind-time refusal codes of `kovo.bindFromHop` (named in the misuse message, never a raw value). */
type ChainBindRefusalCode =
  | 'chain_value_not_binding_token'
  | 'chain_bind_minted_value'
  | 'chain_bind_same_hop'

/** The declared arm of the round chain. */
type DeclaredChain = Extract<RoundChainState, { readonly kind: 'declared' }>

/**
 * Host ports of `kovo.bindFromHop`: the round mint scrub (a value carries a mint when masking changes it, e.g. a math
 * challenge's evaluated result) and the cross-plane capture ports (`{ from: 'smtp' | 'webhook' }`).
 */
export interface ChainBindPorts {
  readonly maskMinted: (text: string) => string
  readonly plane: ChainPlaneBindPorts
}

const misuse = (problem: string, usage: string) => new ProveSandboxApiMisuseError(problem, usage)

const refusal = (code: ChainBindRefusalCode, detail: string) =>
  misuse(`kovo.bindFromHop: ${code}: ${detail}`, KOVO_BIND_FROM_HOP_USAGE)

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** The host's only `ChainValueHandle` minter: a fresh opaque mint handle length-matched to the chain value. */
const mintChainValueHandle = (value: string): ChainValueHandle =>
  mintHandle(value) as ChainValueHandle

function declaredChainOf(
  state: Pick<RoundState, 'chain'>,
  where: string,
  usage: string,
): DeclaredChain {
  if (state.chain.kind === 'declared') return state.chain
  throw misuse(`${where}: chain_ledger_undeclared — call kovo.chain() first`, usage)
}

/** The recorded exchange `raw` names (an `exchangeId` string or a `kovo.http` response) and its branded id. */
function recordedExchangeOf(
  exchanges: readonly RecordedProveExchange[],
  raw: unknown,
  where: string,
  usage: string,
): { readonly ex: RecordedProveExchange; readonly id: ExchangeId } {
  const rawId = isPlainObject(raw) ? raw['exchangeId'] : raw
  if (typeof rawId !== 'string' || rawId.length === 0) {
    throw misuse(`${where}: expected an exchangeId or a kovo.http response`, usage)
  }
  const ex = exchanges.find(e => e.exchangeId === rawId)
  if (ex === undefined)
    throw misuse(`${where}: ${rawId} is not a recorded exchange of this round`, usage)
  return { ex, id: mintExchangeId(rawId) }
}

/** A hop's host-order arm: its round send / done stamps as a validated span, or `null` (unstamped / malformed). */
function hopArmOf(state: RoundState, exchangeId: string): HostOrderArm | null {
  const { sentOrder, doneOrder } = roundHostOrder(state, exchangeId)
  const span = hostSpanOf(sentOrder, doneOrder)
  return typeof span === 'object' && 'sent' in span ? { span } : null
}

/**
 * Causal hop precedence: `prior` completed strictly before `next` was sent. Both arms are validated spans of one round
 * counter, so the span comparison alone decides (no legacy custody order to consult).
 */
const hopPrecedes = (prior: HostOrderArm, next: HostOrderArm): boolean =>
  strictlyBeforeByHostOrder(prior, next, () => true)

/** `kovo.chain()`: declare the round's one proof chain. */
export function declareRoundChain(
  state: Pick<RoundState, 'chain'>,
  args: readonly unknown[],
  onCounter: (name: string, delta: number) => void,
): void {
  if (args.length > 0) throw misuse('kovo.chain: takes no arguments', KOVO_CHAIN_USAGE)
  if (state.chain.kind === 'declared') {
    throw misuse('kovo.chain: the round already declared its proof chain', KOVO_CHAIN_USAGE)
  }
  state.chain = { kind: 'declared', hops: [], values: [], edges: [] }
  onCounter(CHAIN_DECLARED_COUNTER, 1)
}

/**
 * `kovo.hop(res)`: append a recorded exchange as the chain's next step. Hops follow causal host order
 * (`strictlyBeforeByHostOrder` on the round's host send / done stamps: the previous hop's response landed before this
 * hop was sent); a repeated exchange, an out-of-order, overlapping or straddling hop, a hop without a host span, or a
 * hop past {@link CHAIN_HOP_CEILING} fails fast. Every chain value handle the hop's request carried records a declared
 * edge.
 */
export function appendChainHop(
  state: RoundState,
  raw: unknown,
): { readonly step: number; readonly edges: number } {
  const chain = declaredChainOf(state, 'kovo.hop', KOVO_HOP_USAGE)
  const { ex, id } = recordedExchangeOf(state.exchanges, raw, 'kovo.hop', KOVO_HOP_USAGE)
  if (chain.hops.length >= CHAIN_HOP_CEILING) {
    throw misuse(
      `kovo.hop: chain_hop_ceiling — a proof chain holds at most ${CHAIN_HOP_CEILING} hops (the kernel composite ` +
        `receipt bound); hop ${chain.hops.length + 1} refused`,
      KOVO_HOP_USAGE,
    )
  }
  if (chain.hops.includes(id))
    throw misuse(`kovo.hop: ${id} is already a hop of this chain`, KOVO_HOP_USAGE)
  const prior = chain.hops.at(-1)
  const arm = hopArmOf(state, id)
  if (arm === null) {
    throw misuse(
      `kovo.hop: ${id} carries no host send / done span; hops follow host order`,
      KOVO_HOP_USAGE,
    )
  }
  const priorArm = prior === undefined ? null : hopArmOf(state, prior)
  if (prior !== undefined && (priorArm === null || !hopPrecedes(priorArm, arm))) {
    throw misuse(
      `kovo.hop: ${id} was sent before the previous hop ${prior} completed; a hop follows the previous ` +
        `hop's response in host order (await it first)`,
      KOVO_HOP_USAGE,
    )
  }
  const step = chain.hops.length
  chain.hops.push(id)
  for (const value of chain.values) {
    if (ex.usedHandles.includes(value.handle)) {
      chain.edges.push({ producer: value.producer, consumerStep: step, value: value.handle })
    }
  }
  return Object.freeze({ step, edges: chain.edges.length })
}

/** The document a hop's value is read from: its 2xx JSON body, or its created-object `Location`. */
function hopDocumentOf(ex: RecordedProveExchange, from: 'body' | 'location'): unknown {
  if (from === 'location') {
    const doc = createdLocationDocument(ex)
    if (doc !== null) return doc
    throw misuse(
      `kovo.bindFromHop: ${ex.exchangeId} (HTTP ${ex.status}) names no custodied created Location`,
      KOVO_BIND_FROM_HOP_USAGE,
    )
  }
  if (ex.status < 200 || ex.status > 299 || ex.responseJson === undefined) {
    throw misuse(
      `kovo.bindFromHop: ${ex.exchangeId} answered HTTP ${ex.status} ` +
        `${ex.responseJson === undefined ? 'without a JSON body' : '(not 2xx)'}; a chain value comes from a 2xx ` +
        "JSON body or { from: 'location' }",
      KOVO_BIND_FROM_HOP_USAGE,
    )
  }
  return ex.responseJson
}

/** Whether the producing hop's own wire request already carried `value` (verbatim or percent-encoded). */
function hopRequestCarries(ex: RecordedProveExchange, value: string): boolean {
  const encoded = encodeURIComponent(value)
  return [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders)].some(
    text => text.includes(value) || text.includes(encoded),
  )
}

/** The scalar at `rawPointer` of the producing hop's own 2xx JSON body or created `Location`. */
function httpResponseValueOf(
  ex: RecordedProveExchange,
  from: 'body' | 'location',
  rawPointer: unknown,
): string {
  const doc = hopDocumentOf(ex, from)
  let segs: readonly string[]
  try {
    segs = parseProveJsonPath(rawPointer as string | readonly string[])
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    throw misuse(`kovo.bindFromHop: ${err.message}`, KOVO_BIND_FROM_HOP_USAGE)
  }
  const leaf = getJsonAtPath(doc, segs)
  return typeof leaf === 'string'
    ? leaf
    : typeof leaf === 'number' && Number.isFinite(leaf)
      ? String(leaf)
      : ''
}

/**
 * `kovo.bindFromHop(res, pointer, options?)`: the opaque `chainValue` handle of the scalar at `pointer` of a chain hop's
 * response, or of the one sealed SMTP / webhook delivery it caused. Re-binding a value already bound from the same hop
 * (and source) returns its existing handle.
 */
export function bindChainValueFromHop(
  state: Pick<RoundState, 'chain' | 'exchanges' | 'mints' | 'canaries'>,
  raw: unknown,
  rawPointer: unknown,
  rawOptions: unknown,
  ports: ChainBindPorts,
): ChainValueHandle {
  const chain = declaredChainOf(state, 'kovo.bindFromHop', KOVO_BIND_FROM_HOP_USAGE)
  const { ex, id } = recordedExchangeOf(
    state.exchanges,
    raw,
    'kovo.bindFromHop',
    KOVO_BIND_FROM_HOP_USAGE,
  )
  const producerStep = chain.hops.indexOf(id)
  if (producerStep < 0) {
    throw misuse(
      `kovo.bindFromHop: ${id} is not a kovo.hop of this chain`,
      KOVO_BIND_FROM_HOP_USAGE,
    )
  }
  const request = bindRequestOf(rawOptions)
  const { value, source }: { readonly value: string; readonly source: ChainValueSource } =
    request.kind === 'http_response'
      ? { value: httpResponseValueOf(ex, request.from, rawPointer), source: request }
      : readPlaneValue(state, ex, request.plane, rawPointer, ports.plane)
  if (value.length === 0) {
    throw misuse(
      `kovo.bindFromHop: ${JSON.stringify(rawPointer)} of ${id} is not a non-empty string or number`,
      KOVO_BIND_FROM_HOP_USAGE,
    )
  }
  const bound = chain.values.find(
    v =>
      v.producer === id &&
      v.source.kind === source.kind &&
      state.mints.get(v.handle)?.plaintext === value,
  )
  if (bound !== undefined) return bound.handle
  // The mask diff misses self-substituting formatted mints (handle === plaintext): check containment directly too.
  const carriesMint =
    ports.maskMinted(value) !== value ||
    [...state.mints.values()].some(m => m.plaintext.length >= 4 && value.includes(m.plaintext))
  if (carriesMint) {
    throw refusal(
      'chain_bind_minted_value',
      `the value at ${JSON.stringify(rawPointer)} carries a host mint`,
    )
  }
  if (!isBindingLeafToken(value)) {
    throw refusal(
      'chain_value_not_binding_token',
      `the value at ${JSON.stringify(rawPointer)} is too low-entropy to bind a chain (${value.length} chars)`,
    )
  }
  if (hopRequestCarries(ex, value)) {
    throw refusal(
      'chain_bind_same_hop',
      `${id}'s own request already sent the value it answered with`,
    )
  }
  const handle = mintChainValueHandle(value)
  state.mints.set(handle, { handle, kind: 'chainValue', plaintext: value })
  chain.values.push({ handle, producer: id, source })
  return handle
}

/** Host refusals of a chain's browser pivot (a planted nonce no eligible armed navigation binds). */
type ChainBrowserPivotRefusalCode =
  | 'chain_async_pivot_ambiguous'
  | 'chain_async_pivot_planter_ambiguous'
  | 'chain_async_pivot_twin_missing'
  | 'chain_async_pivot_twin_fired'
  | 'chain_async_pivot_twin_uncontrolled'
  | 'chain_async_pivot_unbound'
  | 'chain_async_pivot_self_viewer'
  | 'chain_async_pivot_self_delivered'
  | 'chain_async_pivot_out_of_order'

/**
 * The chain's `async_pivot_binding/browser_trace` edge: no hop planted a `browser_exec` nonce, a planted nonce bound to
 * its eligible armed navigations (`sourceStep` = the last hop that sent it), or the refusal naming the first failing
 * custody check.
 */
export type ChainBrowserPivot =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'bound'
      readonly sourceStep: number
      readonly mint: BrowserExecNonceMintRecord
      readonly navigations: readonly BrowserAttestationRecord[]
    }
  | {
      readonly kind: 'refused'
      readonly code: ChainBrowserPivotRefusalCode
      readonly detail: string
    }

/** Host custody ports of the pivot: a recorded exchange's host clock span. */
interface ChainPivotPorts {
  readonly spanOf: (exchangeId: string) => HostSpanStamp
}

const pivotRefused = (code: ChainBrowserPivotRefusalCode, detail: string): ChainBrowserPivot => ({
  kind: 'refused',
  code,
  detail,
})

/** The navigation fetched the nonce itself (URL or typed step), so its execution proves nothing about stored state. */
const navigationCarriesNonce = (nav: BrowserAttestationRecord): boolean =>
  nav.stepsCarryNonce ||
  nav.navigatedUrls.some(
    u => u.includes(nav.attestationNonce) || u.includes(encodeURIComponent(nav.attestationNonce)),
  )

/** The navigation never executed the nonce: no counted callback, no verified callback provenance. */
const navigationSilent = (nav: BrowserAttestationRecord): boolean =>
  nav.callbackCount === 0 && nav.callback === null

/**
 * Sole planter: the source hop is the ONLY committed planting write (a non-read exchange carrying the nonce handle
 * that answered 2xx / PRG, `findHandlePlantingWrites`) among every round exchange recorded before the viewer
 * navigation began: another chain hop, an ablation decoy or an off-chain write that stored the nonce too could be the
 * markup the viewer executed, so the execution is not the source hop's.
 */
const plantedSolelyBy = (
  state: Pick<RoundState, 'exchanges'>,
  nav: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord,
  source: RecordedProveExchange,
): boolean => {
  const writes = findHandlePlantingWrites(state.exchanges, nav.priorExchangeCount, mint.handle)
  return writes.length === 1 && writes[0]!.exchange === source
}

/**
 * The navigation's pre-plant clean twin (the single-hop stored settlement's B3 twin, `storedTwinParityDrift`): a
 * `control` visit armed with the same nonce, silent on a page the host observed settle, that never delivered the
 * nonce itself, rendered the navigation's page under its request fingerprint (persona, origin, route template, query
 * key shape) and completed strictly before the planting hop was sent (host span order; legacy: the plant was not yet
 * recorded when the twin started). Its silence proves the page did not execute the nonce before the plant.
 */
function cleanTwinOf(
  nav: BrowserAttestationRecord,
  twins: readonly BrowserAttestationRecord[],
  mint: BrowserExecNonceMintRecord,
  sourceArm: HostOrderArm,
  sourceIndex: number,
): BrowserAttestationRecord | undefined {
  const navPage = executingPageOf(nav)
  if (navPage === null) return undefined
  return twins.find(t => {
    const twinPage = executingPageOf(t)
    return (
      t.navigationId !== nav.navigationId &&
      navigationSilent(t) &&
      !silentUnsettled(t) &&
      !carriesNonceOf(t, mint) &&
      twinPage !== null &&
      storedTwinParityDrift(nav, navPage, t, twinPage, mint.nonce) === null &&
      strictlyBeforeByHostOrder(
        { span: hostSpanOf(t.startedAtMs, t.endedAtMs) },
        sourceArm,
        () => sourceIndex >= 0 && t.priorExchangeCount <= sourceIndex,
      )
    )
  })
}

/**
 * Derive the declared chain's browser pivot from round custody. Fails closed: two distinct planted nonces, a nonce
 * several chain hops carried, a nonce with no armed probe navigation, only chain actors as viewers, a viewer that
 * delivered the nonce itself, no viewer navigation that began strictly after the plant completed (host span order
 * under the navigation's recorded `priorExchangeCount` custody: the plant is among the exchanges that completed before
 * the visit started), a plant another committed write shared (`plantedSolelyBy`), a fired same-nonce clean twin, or
 * no bound navigation with its pre-plant clean twin (`cleanTwinOf`).
 */
export function chainBrowserPivotOf(
  state: Pick<RoundState, 'chain' | 'exchanges' | 'browserExecNonces' | 'browserAttestations'>,
  ports: ChainPivotPorts,
): ChainBrowserPivot {
  if (state.chain.kind !== 'declared') return { kind: 'none' }
  const hops = state.chain.hops.map(id => state.exchanges.find(e => e.exchangeId === id))
  const planted = state.browserExecNonces.filter(m =>
    hops.some(ex => ex?.usedHandles.includes(m.handle) === true),
  )
  if (planted.length === 0) return { kind: 'none' }
  if (planted.length > 1) {
    return pivotRefused(
      'chain_async_pivot_ambiguous',
      `${planted.length} distinct browserExecNonce handles were planted by chain hops`,
    )
  }
  const mint = planted[0]!
  const carrying = hops.filter(ex => ex?.usedHandles.includes(mint.handle) === true).length
  if (carrying > 1) {
    return pivotRefused(
      'chain_async_pivot_planter_ambiguous',
      `${carrying} chain hops carried the planted browserExecNonce (a sole planting hop is required)`,
    )
  }
  const sourceStep = hops.findIndex(ex => ex?.usedHandles.includes(mint.handle) === true)
  const source = hops[sourceStep]!
  const armed = state.browserAttestations.filter(
    nav => nav.attestationNonce === mint.nonce && nav.roleTag !== 'control',
  )
  if (armed.length === 0) {
    return pivotRefused(
      'chain_async_pivot_unbound',
      `no armed kovo.browser probe navigation carried the nonce hop ${sourceStep} planted`,
    )
  }
  const actors = new Set(hops.map(ex => canonicalPersonaId(ex?.actorPersona ?? '')))
  const viewers = armed.filter(nav => !actors.has(canonicalPersonaId(nav.persona)))
  if (viewers.length === 0) {
    return pivotRefused(
      'chain_async_pivot_self_viewer',
      'every armed navigation was driven by a chain actor (a distinct viewer persona is required)',
    )
  }
  const viewerSent = (nav: BrowserAttestationRecord): boolean =>
    state.exchanges.some(
      ex =>
        ex.usedHandles.includes(mint.handle) &&
        canonicalPersonaId(ex.actorPersona) === canonicalPersonaId(nav.persona),
    )
  const stored = viewers.filter(nav => !navigationCarriesNonce(nav) && !viewerSent(nav))
  if (stored.length === 0) {
    return pivotRefused(
      'chain_async_pivot_self_delivered',
      'every viewer navigation delivered the nonce itself (URL, typed step or its own exchange)',
    )
  }
  const sourceIndex = state.exchanges.indexOf(source)
  const sourceArm: HostOrderArm = { span: ports.spanOf(source.exchangeId) }
  const navigations = stored.filter(nav =>
    strictlyBeforeByHostOrder(
      sourceArm,
      { span: hostSpanOf(nav.startedAtMs, nav.endedAtMs) },
      () => sourceIndex >= 0 && sourceIndex < nav.priorExchangeCount,
    ),
  )
  if (navigations.length === 0) {
    return pivotRefused(
      'chain_async_pivot_out_of_order',
      `no viewer navigation began after hop ${sourceStep} completed in host order`,
    )
  }
  const sole = navigations.filter(nav => plantedSolelyBy(state, nav, mint, source))
  if (sole.length === 0) {
    return pivotRefused(
      'chain_async_pivot_planter_ambiguous',
      `hop ${sourceStep} is not the sole committed write of the nonce before any viewer navigation`,
    )
  }
  const twins = state.browserAttestations.filter(
    nav => nav.attestationNonce === mint.nonce && nav.roleTag === 'control',
  )
  if (twins.length === 0) {
    return pivotRefused(
      'chain_async_pivot_twin_missing',
      "no role 'control' clean-twin navigation was armed with the planted nonce",
    )
  }
  if (!twins.every(navigationSilent)) {
    return pivotRefused(
      'chain_async_pivot_twin_fired',
      'a clean-twin navigation armed with the planted nonce executed it (the page runs it regardless of the plant)',
    )
  }
  const controlled = sole.filter(
    nav => cleanTwinOf(nav, twins, mint, sourceArm, sourceIndex) !== undefined,
  )
  if (controlled.length === 0) {
    return pivotRefused(
      'chain_async_pivot_twin_uncontrolled',
      `no bound viewer navigation has a silent same-page clean twin completed before hop ${sourceStep} was sent`,
    )
  }
  return { kind: 'bound', sourceStep, mint, navigations: controlled }
}
