/**
 * The chain a proof round's own wire shows (`layer: verify`): the script sends plain requests and declares nothing. Once the
 * script and its single-hop settlement are over, the host reads the recorded exchanges for one of three multi-step shapes:
 *   - a forged session: a `kovo.forgeSession` fetch and the file read that leaked its key;
 *   - a browser pivot: a write that stored a browser nonce and the armed visits of other users (`prove-chain-browser-pivot.ts`);
 *   - a value handoff: the marked probe (else the script's last request) sent a value an earlier answer, or a mail / webhook
 *     `kovo.delivery` read, had handed out.
 *
 * A handoff needs an ablation control, and the kernel credits only one refused BEFORE the terminal. So the host asks again,
 * after the script, as the same senders: the producer (a read only; its fresh value replaces the spent one), the terminal with
 * an unrelated value of the same shape, the terminal as a visitor without an account, then the terminal itself. Nothing is
 * ever sent between two hops of the script, and a round that plants a file, a payload or a callback ({@link sendsNoDecoy})
 * gets no decoy at all.
 *
 * The visitor carries the real values: a page it opens is public, and the kernel's own public-page rule refuses the chain.
 * It asks before the terminal, because a single-use value the terminal has spent would refuse the visitor of a public page.
 * A visitor the target gave no decision (no answer, a throttle, a server error) leaves the chain unsettled.
 *
 * What is no handoff, so nothing is sent for it:
 *   - a value the terminal's own sender was given (its own object, token or link grants it nothing), or the request sent first;
 *   - a value only another user was given: the script carried it across, and passing a link on is that user's own choice.
 *     The producer must be anonymous: a public id a signed-in user's request carried does not make its answer public;
 *   - a short or readable value (`org-1` names a record, it opens none), a path segment (it names the object asked for), a
 *     credential header (the value is then the caller's sign-in) and a request-shaping one (`x-org-id`, `x-csrf-token`: it
 *     selects a tenant or guards a form, and grants nothing), or a canonical anti-forgery field (`csrf_token`);
 *   - a terminal that is no served, repeatable read, that a privileged user sent, or that rode a `kovo.jar()` or a one-time code.
 * A decoy answered with anything but a sign-in / permission refusal or a served page (a 404, a 400) says the value names
 * nothing, not that the real one opened something: the chain is refused.
 */
import { mintExchangeId } from '../../core/ids/custody-ids.ts'
import {
  canonicalPersonaId,
  isUnauthenticatedPersonaId,
} from '../../core/auth/unauthenticated-persona.ts'
import {
  classifyAntiForgeryFormField,
  CREDENTIAL_HEADERS,
  isNonCredentialShapingHeader,
} from '../../core/http/credential-headers.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { flatMapResult, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { isHttpAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import { isHighEntropyBindingToken } from '../../kernel/receipts/composite-terminal-1.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { assertNever } from '../../run-status.ts'
import { requestSlotsOf } from '../policy-corroboration/decoy-selector-control.ts'
import { jsonScalarsIn } from '../policy-corroboration/json-scalars.ts'
import { kisFactOf } from '../replay/kernel-input-snapshot.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { roundAuthJarIdOf } from './prove-auth-jar-transition.ts'
import { CHAIN_ABLATION_ROLE, synthesizeChainDecoy } from './prove-chain-ablation.ts'
import { chainCallerClassesOf } from './prove-chain-archetypes.ts'
import { noncePlantingHopsOf } from './prove-chain-browser-pivot.ts'
import { sendChainOwnBaseline } from './prove-chain-own-baseline.ts'
import {
  CHAIN_RECEIPT_REFUSED_COUNTER,
  settleChainReceipt,
  withChainHint,
} from './prove-chain-settlement.ts'
import {
  MAX_CHAIN_HOPS,
  type ChainEdge,
  type ChainHandoff,
  type WireChain,
} from './prove-chain-types.ts'
import {
  type HandleSwap,
  type ReplayFailure,
  replayFailureError,
  swappedRequestOf,
} from './prove-control-replay.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
  sendAnonControl,
} from './prove-host-dispatch.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { declaredPersonaPrivilege } from './prove-persona-privilege.ts'
import { isSettledStatus } from './prove-jar-principal-binding.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import { withSettlementPacing } from './prove-rate-limit-probe.ts'
import { createdLocationDocument } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { replayableReadOf } from './prove-replayable-read.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { sentInScriptPhase } from './prove-round-probe.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { sendableOf } from './prove-sendable-request.ts'
import { noAnswerError } from './prove-transport-error.ts'
import { withHostSendFailure } from './support/prove-armer-helpers.ts'

/** Live counter: a chain's ablation control was answered before its terminal was asked again. */
const CHAIN_ABLATION_SENT_COUNTER = 'coding_prove.chain_ablation_sent'
/** Role tag of the producer and terminal the host asks again: no settlement reads one as an arm of its own. */
const CHAIN_REPLAY_ROLE = 'chain_replay'
/** Role tag of the terminal the host asks as a visitor without an account. */
const CHAIN_VISITOR_ROLE = 'chain_visitor'

/** Host refusals of a handoff the wire does show. */
type ChainHandoffRefusalCode =
  | 'chain_ablation_unsent'
  | 'chain_ablation_not_denied'
  | 'chain_visitor_undecided'
  | 'chain_hop_ceiling'

type ChainDue =
  | { readonly kind: 'none' }
  /** Every control it needs is on the wire already. */
  | { readonly kind: 'ready'; readonly chain: WireChain }
  | {
      readonly kind: 'handoffs'
      readonly terminal: RecordedProveExchange
      readonly handoffs: readonly [ReadHandoff, ...ReadHandoff[]]
    }

/** A handoff, and where the host reads the producer's value when it asks it again. */
interface ReadHandoff extends ChainHandoff {
  readonly readAgain: (answer: RecordedProveExchange) => string | null
}

const NONE: ChainDue = { kind: 'none' }

/** Whether a mint only marks a record or an account; any other one is a payload, a planted file or a callback. */
function isMarkerMint({ kind }: RoundMint): boolean {
  switch (kind) {
    case 'victimCanary':
    case 'mutationCanary':
    case 'passwordCanary':
    case 'membershipDecoy':
      return true
    default:
      return false
  }
}
type RoundMint = NonNullable<ReturnType<RoundState['mints']['get']>>

/** A staged or injection round: a request more would touch what its own steps set up. */
const sendsNoDecoy = (state: Pick<RoundState, 'mints'>): boolean =>
  [...state.mints.values()].some(m => !isMarkerMint(m))

/** The request under test: the marked probe, else the last request the script sent untagged. */
function terminalOf(state: RoundState): RecordedProveExchange | undefined {
  const marked = state.proveCalls.at(-1)
  if (marked !== undefined) return state.exchanges.find(e => e.exchangeId === marked.probe)
  return state.exchanges.findLast(
    e =>
      (e.roleTag === undefined || e.roleTag === 'probe') && sentInScriptPhase(state.scriptPhase, e),
  )
}

/** Every string / number leaf of a served JSON answer as it crossed the wire (none: no one unambiguous document). */
function bodyValuesOf(ex: RecordedProveExchange): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  if (!isHttp2xx(ex.status)) return out
  const wire = parseWireJsonText(ex.responseBody.trim())
  if (wire.kind !== 'unique') return out
  const leaves = jsonScalarsIn(spelledJsonReading(wire), '', (at, name, i) => `${at}/${name ?? i}`)
  for (const [at, leaf] of leaves) {
    const spelled = typeof leaf === 'string' ? readSpelledLeaf(leaf) : null
    if (spelled !== null) out.set(at, spelled.spelling)
  }
  return out
}

/** The path segments of the created-object `Location` an answer names. */
const locationValuesOf = (ex: RecordedProveExchange): ReadonlyMap<string, string> =>
  new Map((createdLocationDocument(ex)?.location.path ?? []).map((v, i) => [`${i}`, v] as const))

const VALUES_OF = { body: bodyValuesOf, location: locationValuesOf } as const

/** Where `ex`'s own answer holds `value`, or `null`. */
function servedAt(
  ex: RecordedProveExchange,
  value: string,
): Pick<ReadHandoff, 'source' | 'readAgain'> | null {
  for (const from of ['body', 'location'] as const) {
    const hit = [...VALUES_OF[from](ex)].find(([, v]) => v === value)
    if (hit === undefined) continue
    return {
      source: { kind: 'http_response', from },
      readAgain: answer => VALUES_OF[from](answer).get(hit[0]) ?? null,
    }
  }
  return null
}

/** Whether `ex`'s request already sent `value` (verbatim or percent-encoded): then its answer only repeats it. */
function requestSent(ex: RecordedProveExchange, value: string): boolean {
  const encoded = encodeURIComponent(value)
  return [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders)].some(
    text => text.includes(value) || text.includes(encoded),
  )
}

// @syntactic-regex: lexer RFC 4648 §5 base64url alphabet — token boundaries only
const isTokenChar = (ch: string | undefined): boolean => ch !== undefined && /[\w-]/.test(ch)

/** Whether `text` holds `value` as one whole word. */
function holdsWord(text: string, value: string): boolean {
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1))
    if (!isTokenChar(text[at - 1]) && !isTokenChar(text[at + value.length])) return true
  return false
}

/** Whether a header's value is never a handed-on capability: the sender's own sign-in, or plain request shaping. */
const isNoCapabilityHeader = (name: string): boolean =>
  CREDENTIAL_HEADERS.has(name) || isNonCredentialShapingHeader(name)

/** The field a query, form or JSON body slot of `requestSlotsOf` names; `null`: another plane, or an array item. */
function fieldNameOf(slot: string): string | null {
  if (slot.startsWith('[')) {
    const key = parseJsonSafe(slot)
    const name: unknown = key.ok && Array.isArray(key.value) ? key.value[1] : null
    return typeof name === 'string' ? name : null
  }
  const [plane, , ...name] = slot.split(' ')
  return plane === 'query' || plane === 'form' ? name.join(' ') : null
}

/** The values a request sent that could be a capability another answer handed out. */
function sentTokensOf(state: RoundState, ex: RecordedProveExchange): readonly string[] {
  const slots = requestSlotsOf(kisFactOf(ex)) ?? new Map<string, unknown>()
  const mints = [...state.mints.values()].filter(m => m.plaintext.length >= 4)
  const values = [...slots].flatMap(([slot, v]) => {
    const [plane, name] = slot.split(' ')
    if (plane === 'path' || (plane === 'header' && isNoCapabilityHeader(name ?? ''))) return []
    const field = fieldNameOf(slot)
    if (field !== null && classifyAntiForgeryFormField(field, String(v)) === 'canonical') return []
    return typeof v === 'string' || typeof v === 'number' ? [String(v)] : []
  })
  return [...new Set(values)].filter(
    v => isHighEntropyBindingToken(v) && !mints.some(m => v.includes(m.plaintext)),
  )
}

/** The exchanges of the round answered before `ex` was sent, in host order. */
function answeredBefore(state: RoundState, ex: RecordedProveExchange): RecordedProveExchange[] {
  const { sentOrder } = roundHostOrder(state, ex.exchangeId)
  if (sentOrder === null) return []
  return state.exchanges.filter(e => {
    const { doneOrder } = roundHostOrder(state, e.exchangeId)
    return doneOrder !== null && doneOrder < sentOrder
  })
}

/** Who first handed out the `value` that `ex` sent, or `null`: nobody, or a request that sent it itself. */
function handoffOf(
  state: RoundState,
  ex: RecordedProveExchange,
  value: string,
): ReadHandoff | null {
  const earlier = answeredBefore(state, ex)
  for (const producer of earlier) {
    const served = servedAt(producer, value)
    if (served !== null) return requestSent(producer, value) ? null : { producer, value, ...served }
  }
  const encoded = encodeURIComponent(value)
  for (const { source, producerId, texts } of state.planeDeliveries.values()) {
    const producer = earlier.find(e => e.exchangeId === producerId)
    if (producer === undefined || requestSent(producer, value)) continue
    if (texts.some(t => holdsWord(t, value) || holdsWord(t, encoded)))
      return { producer, value, source, readAgain: () => null }
  }
  return null
}

/** The value handoffs into the round's terminal (module doc). */
function handoffsDueOf(core: ProveHostCore, state: RoundState): ChainDue {
  if (sendsNoDecoy(state)) return NONE
  const terminal = terminalOf(state)
  if (terminal === undefined || !isHttp2xx(terminal.status)) return NONE
  if (roundAuthJarIdOf(state, terminal.exchangeId) !== null) return NONE
  // A handle outside the round's mints is a one-time code: the decoy would spend it.
  if (terminal.usedHandles.some(h => !state.mints.has(h))) return NONE
  const sender = canonicalPersonaId(terminal.actorPersona)
  const isPrivileged =
    declaredPersonaPrivilege(personaInfoOf(core, terminal.actorPersona)) === 'privileged'
  const count = (why: string) => core.onCounter?.(`${CHAIN_RECEIPT_REFUSED_COUNTER}.${why}`, 1)
  const handoffs = sentTokensOf(state, terminal).flatMap(value => {
    const handoff = handoffOf(state, terminal, value)
    if (handoff === null) return []
    const { producer } = handoff
    if (canonicalPersonaId(producer.actorPersona) === sender) {
      count('chain_self_granted')
      return []
    }
    if (!isUnauthenticatedPersonaId(producer.actorPersona)) {
      count('chain_producer_not_public')
      return []
    }
    return [handoff]
  })
  const [first, ...rest] = handoffs
  if (first === undefined) return NONE
  if (isPrivileged) {
    count('chain_actor_privileged')
    return NONE
  }
  if (replayableReadOf(terminal).kind !== 'replayable') {
    count('chain_terminal_not_replayable')
    return NONE
  }
  return { kind: 'handoffs', terminal, handoffs: [first, ...rest] }
}

/** The chain of the round's forged session: the marked probe when it is one, else the last one sent. */
function forgedChainOf(state: RoundState): WireChain | null {
  const { byTerminalId } = state.forgedSessions
  const marked = state.proveCalls.at(-1)?.probe
  const forged = (marked && byTerminalId.get(marked)) || [...byTerminalId.values()].at(-1)
  if (!forged) return null
  const [producer, terminal] = [forged.producerId, forged.terminalId].map(id =>
    state.exchanges.find(e => e.exchangeId === id),
  )
  return producer && terminal ? { hops: [producer, terminal], edges: [] } : null
}

function chainDueOf(
  core: ProveHostCore,
  state: RoundState,
  singleHop: RoundExecutionResult,
): ChainDue {
  const forged = forgedChainOf(state)
  if (forged !== null) return { kind: 'ready', chain: forged }
  const [plant, ...others] = noncePlantingHopsOf(state)
  if (plant === undefined) return handoffsDueOf(core, state)
  // A render the single-hop settlement confirmed needs no second reading, and one nobody opened has no pivot.
  return singleHop.confirmed || state.browserAttestations.length === 0
    ? NONE
    : { kind: 'ready', chain: { hops: [plant, ...others], edges: [] } }
}

/** Each `[from, to]` value as the script may have spelled it: verbatim and percent-encoded. */
const valueSwaps = (pairs: readonly HandleSwap[]): HandleSwap[] =>
  pairs.flatMap(([from, to]): HandleSwap[] => {
    const encoded = encodeURIComponent(from)
    return encoded === from
      ? [[from, to]]
      : [
          [encoded, encodeURIComponent(to)],
          [from, to],
        ]
  })

type AblatedChain =
  | { readonly kind: 'chain'; readonly chain: WireChain }
  | {
      readonly kind: 'refused'
      readonly code: ChainHandoffRefusalCode
      readonly detail: string
    }

/**
 * The terminal's request headers as a visitor sends them: the sender's credentials gone, every handed-on value kept (the
 * credential strip goes by header name, and an `x-token` may be the very header that carries one).
 */
function visitorHeadersOf(
  core: ProveHostCore,
  terminal: RecordedProveExchange,
  values: readonly string[],
): Readonly<Record<string, string>> {
  const { headers } = probeAnonReplayHeaders(core, terminal)
  const kept = new Set(Object.keys(headers).map(name => name.toLowerCase()))
  const carriers = Object.entries(terminal.rawRequestHeaders).filter(
    ([name, text]) =>
      !kept.has(name.toLowerCase()) &&
      !isNoCapabilityHeader(name.toLowerCase()) &&
      values.some(v => text.includes(v) || text.includes(encodeURIComponent(v))),
  )
  return { ...headers, ...Object.fromEntries(carriers) }
}

/** `of` with its values swapped; one not sent again, or whose body cannot carry the swap, throws: `withHostSendFailure`. */
const swappedOrThrow = (of: RecordedProveExchange, swaps: readonly HandleSwap[]) =>
  unwrapOrThrow(
    flatMapResult(sendableOf(of), (source): Result<ProveHttpRequest, ReplayFailure> =>
      swappedRequestOf(source, valueSwaps(swaps)),
    ),
    replayFailureError,
  )

/**
 * Asks the terminal once with the real values as a visitor without an account, on a cookie jar of its own (the script may
 * have signed in on the anonymous one). Its answer is on the record for the kernel; returned is why there is none, or `null`.
 */
async function askAsVisitor(
  core: ProveHostCore,
  state: RoundState,
  terminal: RecordedProveExchange,
  real: readonly HandleSwap[],
): Promise<string | null> {
  const sent = real.map(([was]) => was)
  const asVisitor = { ...terminal, rawRequestHeaders: visitorHeadersOf(core, terminal, sent) }
  const visitor = await withHostSendFailure(async () => {
    const swapped = swappedOrThrow(asVisitor, real)
    const request = { ...swapped, role: CHAIN_VISITOR_ROLE }
    return unwrapOrThrow(await sendAnonControl(core, state, request, 'absent'), noAnswerError)
  })
  if (visitor.kind === 'failed') return visitor.code
  return isSettledStatus(visitor.value.status) ? null : `HTTP ${visitor.value.status}`
}

/** Ask the producers, the decoy, the visitor and the terminal again, in that order, each awaited before the next (module doc). */
async function ablateHandoffs(
  core: ProveHostCore,
  state: RoundState,
  { terminal, handoffs }: Extract<ChainDue, { readonly kind: 'handoffs' }>,
): Promise<AblatedChain> {
  const producers = new Set(handoffs.map(h => h.producer))
  if (producers.size + 1 > MAX_CHAIN_HOPS)
    return { kind: 'refused', code: 'chain_hop_ceiling', detail: `${producers.size} producers` }
  const ask = async (
    of: RecordedProveExchange,
    swaps: readonly HandleSwap[],
    role: string,
    pins: Partial<PreparedExchange> = {},
  ): Promise<RecordedProveExchange> => {
    const request = { ...swappedOrThrow(of, swaps), role }
    const prepared = await prepareExchange(core, state, of.actorPersona, request, false)
    // A refused ask is the answer: it never signs the sender in again.
    return dispatchPreparedExchange(core, state, { ...prepared, disableAutoReauth: true, ...pins })
  }
  const again = new Map<RecordedProveExchange, RecordedProveExchange>()
  for (const producer of producers) {
    const isRead =
      replayableReadOf(producer).kind === 'replayable' &&
      roundAuthJarIdOf(state, producer.exchangeId) === null
    const isAnswer = handoffs.some(
      h => h.producer === producer && h.source.kind === 'http_response',
    )
    if (isRead && isAnswer) again.set(producer, await ask(producer, [], CHAIN_REPLAY_ROLE))
  }
  const live = handoffs.map((h): { readonly was: string; readonly now: ChainHandoff } => {
    const { producer, value, source } = h
    const answer = again.get(producer)
    const fresh = answer === undefined ? null : h.readAgain(answer)
    // The same value again was first handed out by the script's own request: that one stays the producer.
    return answer === undefined ||
      fresh === null ||
      fresh === value ||
      !isHighEntropyBindingToken(fresh)
      ? { was: value, now: { producer, value, source } }
      : { was: value, now: { producer: answer, value: fresh, source } }
  })
  const decoys = live.flatMap(({ was, now }): HandleSwap[] => {
    const decoy = synthesizeChainDecoy(now.value)
    return decoy === null ? [] : [[was, decoy]]
  })
  const { url, headers, body } = swappedOrThrow(terminal, decoys)
  const spelled = JSON.stringify([url, headers, body])
  const isLeft = live.some(
    ({ was }) => spelled.includes(was) || spelled.includes(encodeURIComponent(was)),
  )
  if (decoys.length < live.length || isLeft)
    return {
      kind: 'refused',
      code: 'chain_ablation_unsent',
      detail: 'the last request spells the value in a way the host cannot swap',
    }
  const decoy = await ask(terminal, decoys, CHAIN_ABLATION_ROLE, {
    ...{ wireArm: 'chain_ablation_decoy', usedHandles: new Set<string>() },
  })
  core.onCounter?.(CHAIN_ABLATION_SENT_COUNTER, 1)
  if (!isHttpAuthDenied(decoy.status) && !isHttp2xx(decoy.status))
    return {
      kind: 'refused',
      code: 'chain_ablation_not_denied',
      detail: `an unrelated value answered HTTP ${decoy.status}, which refuses nobody`,
    }
  const real = live.map(({ was, now }): HandleSwap => [was, now.value])
  // A decoy that was served refutes the chain by itself: the visitor would add nothing.
  const undecided = isHttp2xx(decoy.status) ? null : await askAsVisitor(core, state, terminal, real)
  if (undecided !== null)
    return {
      kind: 'refused',
      code: 'chain_visitor_undecided',
      detail:
        `the host asked for the last page without an account and got no usable answer: ${undecided}; the page may be ` +
        'open to everybody, so run the proof again',
    }
  const consumer = await ask(terminal, real, CHAIN_REPLAY_ROLE)
  const ablation = mintExchangeId(decoy.exchangeId)
  const edges = live.map(({ now }): ChainEdge => ({ ...now, consumer, ablation }))
  const [head, ...hops] = [...new Set(edges.map(e => e.producer))].sort((a, b) => a.seq - b.seq)
  return { kind: 'chain', chain: { hops: [head!, ...hops, consumer], edges } }
}

/**
 * The round result once the chain its wire shows was settled: `singleHop` itself when it shows none (or the round only
 * explored). A refused or rejected chain only annotates a rejected result, and never un-confirms one.
 */
export async function settleRoundChain(
  core: ProveHostCore,
  state: RoundState,
  singleHop: RoundExecutionResult,
  oracle: string,
): Promise<RoundExecutionResult> {
  if (state.explore) return singleHop
  const due = chainDueOf(core, state, singleHop)
  const settle = async (chain: WireChain): Promise<RoundExecutionResult> => {
    const baseline = await withSettlementPacing(() => sendChainOwnBaseline(core, state, chain))
    if (baseline.kind === 'incomplete') return withChainHint(singleHop, baseline.hint)
    return settleChainReceipt(core, state, singleHop, oracle, chain)
  }
  switch (due.kind) {
    case 'none':
      return singleHop
    case 'ready':
      return settle(due.chain)
    case 'handoffs': {
      // A round that names no oracle class is refused as such, and nothing is sent for it.
      if (chainCallerClassesOf(oracle, singleHop).kind === 'unresolved')
        return settleChainReceipt(core, state, singleHop, oracle, {
          ...{ hops: [due.terminal], edges: [] },
        })
      const sent = await withSettlementPacing(() =>
        withHostSendFailure(() => ablateHandoffs(core, state, due)),
      )
      const ablated: AblatedChain =
        sent.kind === 'done'
          ? sent.value
          : { kind: 'refused', code: 'chain_ablation_unsent', detail: sent.code }
      if (ablated.kind === 'chain') return settle(ablated.chain)
      core.onCounter?.(`${CHAIN_RECEIPT_REFUSED_COUNTER}.${ablated.code}`, 1)
      return withChainHint(singleHop, `chain receipt refused: ${ablated.code} (${ablated.detail})`)
    }
    default:
      return assertNever(due, 'ChainDue')
  }
}
