/**
 * C62-W2-H3 host RBAC witness plumbing (`layer: verify`; plain data + one injected send, zero `engine/` imports).
 *
 *   - {@link ensureMemberAlive}: one host-brokered `memberAlive` read of the role-denial ledger's attested
 *     custody-anchored alive probe target (`roleWitnessPort.aliveProbeTarget`), sent with the probe credential under
 *     the caller's registered wall-clock budget, no auto re-auth (a refreshed session never bridges generations), no
 *     redirect following (a login bounce is never liveness) and inside the caller's `EXCLUSIVE_PROVE` hold.
 *     C88 read-only witness completion rides the same request (`completion`): the ledger's prior denials of the
 *     probe principal on that origin (a wire 403, or a 2xx whose protocol envelope decodes as a structured forbidden
 *     denial, e.g. a GraphQL `200 { errors }`), on a replayable read only (a body-less GET / HEAD, or a protocol read
 *     operation the codec decodes from its body, e.g. a GraphQL `query` POST; never a write, a mutation or a batch),
 *     planned here from host custody and replayed by the round-aware send seam after a 2xx self read, under the same
 *     budget and signal.
 *   - {@link planRoleOrderMirrors}: the host `RoleOrderWitness` arms. A replayed denial's ledger holder that was served
 *     the exact denied request is the separating pair's superior; the host mints its send of each replayable actor arm
 *     (the alive read, the round's read probe), so the kernel's capability-dominance coverage is wire arms, never a
 *     role-name rank.
 *   - {@link ensureMarkupAliveTriad}: C93 M4's two extra same-page reads (an outranking peer, then the alive principal
 *     again) that let an id-free markup `memberAlive` anchor as the custody-anchored 3-read stable differential.
 *   - {@link mergeTranscriptByFactLogSeq}: one kernel transcript from injected ledger witnesses and the round's own
 *     exchanges, ordered strictly by the host fact log's monotonic `seq` (never by array position or a shared pre-round
 *     span); an unsequenced hop or a seq collision fails closed with its typed reason.
 *
 * Diagnostics and plumbing only: the untouched kernel re-derives every invariant from the merged transcript.
 */
import { canonicalMethod, isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { isAttestedAuthDigest } from '../../core/http/attested-auth-digest.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  BROKER_OWNED_HEADERS,
  isNonCredentialShapingHeader,
} from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import {
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
  repeatsHeaderName,
} from '../../kernel/support/request-credentials.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  isUnauthenticatedDenialReason,
} from '../../protocol/operation-ir.ts'
import { isConcreteIdValue } from '../inline/role-premise-coverage.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'

/** The caller's registered per-probe wall-clock budget (operator / `run-safety-budgets.ts`; never invented here). */
export interface AliveProbeBudget {
  readonly timeoutMs: number
}

/** One replayable read hop: the exact request the broker re-sends under a custody credential. */
export interface ReplayHop {
  readonly method: string
  readonly pathAndQuery: string
  /** The request framing: its non-credential, non-volatile request header pairs (names unique case-folded). */
  readonly framingHeaders: readonly (readonly [string, string])[]
  /** The verbatim recorded request body (`null`: body-less). */
  readonly body: string | null
}

/**
 * One read-only witness-completion hop: a replay of the probe principal's own prior ledger denial (a wire 403, or a 2xx
 * structured protocol denial; never a served exchange) of a replayable read. Credentials come from the broker's
 * custody, never from the recorded request.
 */
export interface DenialReplay extends ReplayHop {
  readonly deniedExchangeId: string
  readonly denial: 'wire_403' | 'structured_2xx'
  /**
   * The ledger holder served this exact request (method, target and body) in the same witness: the `RoleOrderWitness`
   * separating pair's superior. `null`: the owner hop was no 2xx of the same request (no mirror is ever planned).
   */
  readonly separatingSuperior: string | null
}

/** A recorded request the replay planner reads (ledger hops and round exchanges alike). */
export interface ReplayableRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders?: RecordedRequestExchange['requestHeaders'] | undefined
  readonly requestBody?: RecordedRequestExchange['requestBody'] | undefined
  readonly requestJson?: unknown
}

export type ReplayableRead =
  | { readonly kind: 'replayable'; readonly body: string | null }
  | { readonly kind: 'not_replayable'; readonly reason: 'body_unrecorded' | 'not_read' }

/**
 * Whether `m` may be re-sent without a side effect: a body-less GET / HEAD, or a request whose protocol codec decodes a
 * non-batch READ operation from its verbatim body (a GraphQL `query`, never a `mutation`). A body recorded only as
 * parsed JSON is unrecorded (re-serializing it is lossy): fail closed. A REST body-bearing request is never a read.
 */
export function replayableReadOf(m: ReplayableRequest): ReplayableRead {
  // Wire bytes first; a body recorded only as its parsed (last-wins) fold is never replayed.
  const raw = m.requestBody ?? m.requestJson
  if (m.requestBody === undefined && raw !== undefined)
    return { kind: 'not_replayable', reason: 'body_unrecorded' }
  const body = m.requestBody === undefined || m.requestBody === '' ? null : m.requestBody
  const method = canonicalMethod(m.method)
  if (body === null && isBodilessReadMethod(method)) return { kind: 'replayable', body }
  if (body === null) return { kind: 'not_replayable', reason: 'not_read' }
  const decoded = decodeProtocolRequest({
    origin: m.origin,
    method,
    path: m.pathAndQuery,
    headers: m.requestHeaders,
    body,
  })
  return decoded.transport !== 'rest' && decoded.isReadOperation && decoded.isBatch !== true
    ? { kind: 'replayable', body }
    : { kind: 'not_replayable', reason: 'not_read' }
}

/** A recorded response's denial kind: a wire 403, a 2xx whose protocol envelope is a forbidden denial, else none. */
function denialOf(
  m: ReplayableRequest &
    Pick<RecordedRequestExchange, 'status' | 'responseHeaders' | 'responseBody' | 'responseJson'>,
  body: string | null,
): DenialReplay['denial'] | null {
  if (m.status === 403) return 'wire_403'
  if (!isOk2xx(m.status)) return null
  const res = decodeProtocolResponse(
    { origin: m.origin, method: m.method, path: m.pathAndQuery, headers: m.requestHeaders, body },
    { status: m.status, headers: m.responseHeaders, body: m.responseBody, json: m.responseJson },
  )
  // A REST 2xx is a served page whatever its prose; an unauthenticated envelope is no capability verdict.
  return res.transport !== 'rest' &&
    res.outcome === 'denied' &&
    !isUnauthenticatedDenialReason(res.denialReason)
    ? 'structured_2xx'
    : null
}

/** Header pairs minus credential (`isCredential`) and volatile transport names, sorted by name. */
export function framingHeadersOf(
  headers: ReplayableRequest['requestHeaders'],
  isCredential: (lowerName: string) => boolean,
): readonly (readonly [string, string])[] {
  return Object.entries(headers ?? {})
    .filter(([k]) => {
      const lower = k.trim().toLowerCase()
      return lower.length > 0 && !isCredential(lower) && !isVolatileTransportHeader(lower)
    })
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

const PER_SESSION_HEADERS: ReadonlySet<string> = new Set([
  ...BROKER_OWNED_HEADERS,
  ...ANTI_FORGERY_HEADER_NAMES,
  'x-antiforgery-token',
])

/**
 * The framing a recorded read is re-sent with, possibly under ANOTHER principal: {@link framingHeadersOf} minus every
 * header that belongs to the recorded sender's session. `ledger`: a ledger snapshot, whose vault-attested header values
 * are digests. `round`: a round hop outside the ledger names no attested header, so only known shaping headers are kept.
 * `null`: a header name repeats case-folded, so the framing is ambiguous and the read is never re-sent.
 */
export function replayFramingOf(
  headers: ReplayableRequest['requestHeaders'],
  source: 'ledger' | 'round',
): ReplayHop['framingHeaders'] | null {
  if (repeatsHeaderName({ requestHeaders: headers ?? {} })) return null
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: [] })
  return framingHeadersOf(
    headers,
    lower =>
      isAuth(lower) ||
      PER_SESSION_HEADERS.has(lower) ||
      (source === 'round' && !isNonCredentialShapingHeader(lower)),
  ).filter(([, value]) => !isAttestedAuthDigest(value))
}

/** One host-minted `RoleOrderWitness` arm: `superiorCredKey`'s send of the actor arm `mirrorOf`'s exact request. */
export interface RoleOrderMirror {
  readonly mirrorOf: string
  readonly superiorCredKey: string
  readonly hop: ReplayHop
}

/**
 * The `RoleOrderWitness` arms the host mints after a completion: every distinct separating superior of `replays`
 * (sorted, never the actor itself) sends every replayable actor arm's exact request. Planning only proposes arms; the
 * kernel judges dominance (separating pair, coverage, window quiet) from the recorded wire alone.
 */
export function planRoleOrderMirrors(
  actorCredKey: string,
  replays: readonly DenialReplay[],
  actorArms: readonly { readonly exchangeId: string; readonly hop: ReplayHop }[],
): readonly RoleOrderMirror[] {
  const actor = actorCredKey.trim().toLowerCase()
  const superiors = [
    ...new Set(replays.flatMap(r => (r.separatingSuperior === null ? [] : [r.separatingSuperior]))),
  ]
    .filter(s => s.trim().toLowerCase() !== actor)
    .sort()
  return superiors.flatMap(superiorCredKey =>
    actorArms.map(arm => ({ mirrorOf: arm.exchangeId, superiorCredKey, hop: arm.hop })),
  )
}

/** The exact request shape the broker sends for a host-brokered read (`ReplayHop`: method, target, framing, body). */
export interface AliveProbeRequest extends ReplayHop {
  readonly origin: string
  /** The sending principal's credential key (the ledger's `memberCredKey`; an outranking owner for an owner read). */
  readonly credKey: string
  readonly disableAutoReauth: true
  readonly followRedirects: false
  /** Re-enters the caller's held origin quiesce lease (the probe never opens a second window). */
  readonly quiesceMode: 'EXCLUSIVE_PROVE'
  readonly timeoutMs: number
  /** What the hop itself is: a read whose 2xx gates `completion`, or the plan's own first denial replay (no gate). */
  readonly lead:
    | { readonly kind: 'read' }
    | { readonly kind: 'denial_replay'; readonly replay: DenialReplay }
  /** Planned denial replays, sent after `lead` only when the round's probe is a read by this principal. */
  readonly completion: readonly DenialReplay[]
}

/** The one body-less brokered `GET`: no redirects, no re-auth, inside the held exclusive window, no completion. */
export const brokeredReadRequest = (
  read: Pick<
    AliveProbeRequest,
    'origin' | 'pathAndQuery' | 'framingHeaders' | 'credKey' | 'timeoutMs'
  >,
): AliveProbeRequest => ({
  origin: read.origin,
  method: 'GET',
  pathAndQuery: read.pathAndQuery,
  framingHeaders: read.framingHeaders,
  body: null,
  credKey: read.credKey,
  disableAutoReauth: true,
  followRedirects: false,
  quiesceMode: 'EXCLUSIVE_PROVE',
  timeoutMs: read.timeoutMs,
  lead: { kind: 'read' },
  completion: [],
})

/** Broker send seam: resolves with the host-recorded exchange; rejects on transport failure (surfaced, never erased). */
export type AliveProbeSend = (
  req: AliveProbeRequest,
  signal: AbortSignal,
) => Promise<RecordedRequestExchange>

export type MemberAliveOutcome =
  | { readonly kind: 'alive'; readonly exchange: RecordedRequestExchange }
  | {
      readonly kind: 'unavailable'
      readonly reason: 'no_live_role_denial_ledger' | 'no_alive_probe_target' | 'invalid_budget'
    }
  | { readonly kind: 'not_alive'; readonly status: number; readonly exchangeId: string }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

const isOk2xx = (status: number): boolean => status >= 200 && status < 300

class AliveProbeBudgetExhausted extends Error {}

/**
 * The read-only completion plan of `credKey` on `origin`: every distinct ledger `operation_denial` whose member hop is
 * this principal's denial (wire 403 or 2xx structured protocol denial) of a replayable read with an unambiguous header
 * plane. Ledger custody plus the protocol codec only (no path shape, id or error-prose heuristics); a served exchange
 * is never planned.
 */
function planDenialReplays(
  port: Extract<ProveRoleWitnessPort, { kind: 'bound' }>,
  credKey: string,
  origin: string,
): readonly DenialReplay[] {
  const out = new Map<string, DenialReplay>()
  const self = credKey.trim().toLowerCase()
  for (const w of port.witnesses({ origin, memberCredKey: credKey })) {
    const m = w.memberExchange
    if (w.kind !== 'operation_denial') continue
    if ((m.persona ?? '').trim().toLowerCase() !== self) continue
    // A write, a lossy body or a repeated header name (case-folded) is never replayed: its framing is ambiguous.
    const read = replayableReadOf(m)
    if (read.kind !== 'replayable' || repeatsHeaderName(m)) continue
    const denial = denialOf(m, read.body)
    if (denial === null) continue
    const method = canonicalMethod(m.method)
    const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: w.attestedAuthHeaders })
    const framingHeaders = framingHeadersOf(m.requestHeaders, isAuth)
    const key = JSON.stringify([method, m.pathAndQuery, framingHeaders, read.body])
    if (!out.has(key))
      out.set(key, {
        deniedExchangeId: m.exchangeId,
        method,
        pathAndQuery: m.pathAndQuery,
        framingHeaders,
        body: read.body,
        denial,
        separatingSuperior: separatingSuperiorOf(w.ownerExchange, m, read.body, self),
      })
  }
  return [...out.values()]
}

/** The owner hop's persona when it was served (a 2xx, no structured denial) the member's exact request as another persona. */
function separatingSuperiorOf(
  owner: RecordedRequestExchange,
  member: RecordedRequestExchange,
  body: string | null,
  self: string,
): string | null {
  const persona = owner.persona?.trim() ?? ''
  const ownerRead = replayableReadOf(owner)
  const same =
    canonicalMethod(owner.method) === canonicalMethod(member.method) &&
    owner.origin === member.origin &&
    owner.pathAndQuery === member.pathAndQuery &&
    ownerRead.kind === 'replayable' &&
    ownerRead.body === body
  const served = isOk2xx(owner.status) && denialOf(owner, body) === null
  return same && served && persona !== '' && persona.toLowerCase() !== self ? persona : null
}

/** The self read the broker re-sends: its target and the framing it was served with. */
type SelfRead = Pick<ReplayHop, 'pathAndQuery' | 'framingHeaders'>

/**
 * The self read of `credKey` on `origin`: the ledger's custody-anchored target, else the principal's own latest served
 * id-free `GET` in the run's same-origin transcript (`null`: none, or a cut transcript). The ledger names only reads it
 * could anchor alone; a rendered page anchors through the markup triad, which starts from one alive read. The latter
 * re-sends a request this principal already made, never one that set a cookie; whether the answer attests the principal
 * stays the kernel's `differentialSelfIdentity`. Either goes out in the framing the principal was last served it with
 * (none recorded unambiguously: a bare read).
 */
function selfReadOf(
  port: Extract<ProveRoleWitnessPort, { kind: 'bound' }>,
  credKey: string,
  origin: string,
): SelfRead | null {
  const target = port.aliveProbeTarget(credKey, origin)
  const transcript = port.sameOriginExchanges(origin)
  const self = credKey.trim().toLowerCase()
  const idFree = (pathAndQuery: string): boolean => {
    const url = new URL(pathAndQuery, origin)
    return ![...url.pathname.split('/'), ...url.searchParams.values()].some(isConcreteIdValue)
  }
  const served = (transcript.kind === 'complete' ? transcript.exchanges : []).filter(
    e =>
      (e.persona ?? '').trim().toLowerCase() === self &&
      canonicalMethod(e.method) === 'GET' &&
      isOk2xx(e.status) &&
      (e.requestBody === undefined || e.requestBody === ''),
  )
  const read = target
    ? served.findLast(e => e.pathAndQuery === target)
    : served.findLast(
        e =>
          (e.setCookies ?? []).length === 0 &&
          headerCI(e.responseHeaders, 'set-cookie') === '' &&
          idFree(e.pathAndQuery),
      )
  const pathAndQuery = target || read?.pathAndQuery
  if (!pathAndQuery) return null
  return { pathAndQuery, framingHeaders: replayFramingOf(read?.requestHeaders, 'ledger') ?? [] }
}

/**
 * Send one `memberAlive` read for `(credKey, origin)` under `budget`. The ledger names the target (its custody-anchored,
 * already-observed id-free self read for that principal), else the principal's own latest one stands in; no target, no ledger or a non-positive budget sends nothing.
 * The planned denial replays ride the same send, so one deadline bounds the whole completion.
 */
export async function ensureMemberAlive(input: {
  readonly roleWitnessPort: ProveRoleWitnessPort
  readonly credKey: string
  readonly origin: string
  readonly budget: AliveProbeBudget
  readonly send: AliveProbeSend
}): Promise<MemberAliveOutcome> {
  const { roleWitnessPort: port, credKey, origin, budget } = input
  if (port.kind !== 'bound') return { kind: 'unavailable', reason: 'no_live_role_denial_ledger' }
  if (!Number.isFinite(budget.timeoutMs) || budget.timeoutMs <= 0)
    return { kind: 'unavailable', reason: 'invalid_budget' }
  const self = selfReadOf(port, credKey, origin)
  if (self === null) return { kind: 'unavailable', reason: 'no_alive_probe_target' }
  const req: AliveProbeRequest = {
    ...brokeredReadRequest({ ...self, origin, credKey, timeoutMs: budget.timeoutMs }),
    completion: planDenialReplays(port, credKey, origin),
  }
  const sent = await sendWithinBudget(input.send, req)
  if (sent.kind === 'budget_exhausted') return sent
  const ex = sent.exchange
  return isOk2xx(ex.status)
    ? { kind: 'alive', exchange: ex }
    : { kind: 'not_alive', status: ex.status, exchangeId: ex.exchangeId }
}

/** Outcome of a read premise's post-probe re-denial when the principal has no self read to lead it. */
export type DenialCompletionOutcome =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'no_denial_to_replay' }
  | { readonly kind: 'invalid_budget' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/**
 * The planned denial replays of `credKey` on `origin` without a leading alive read: the first replay leads the one send,
 * the rest ride as its completion under the same deadline. A read premise's re-denial needs no liveness, so a principal
 * with no self read still gets it. Only re-sends this principal's own refused reads; one served now binds no premise.
 */
export async function ensureDenialCompletion(input: {
  readonly roleWitnessPort: Extract<ProveRoleWitnessPort, { kind: 'bound' }>
  readonly credKey: string
  readonly origin: string
  readonly budget: AliveProbeBudget
  readonly send: AliveProbeSend
}): Promise<DenialCompletionOutcome> {
  const { credKey, origin } = input
  const { timeoutMs } = input.budget
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return { kind: 'invalid_budget' }
  const [replay, ...completion] = planDenialReplays(input.roleWitnessPort, credKey, origin)
  if (replay === undefined) return { kind: 'no_denial_to_replay' }
  const { method, pathAndQuery, framingHeaders, body } = replay
  return sendWithinBudget(input.send, {
    ...brokeredReadRequest({ origin, pathAndQuery, framingHeaders, credKey, timeoutMs }),
    method,
    body,
    lead: { kind: 'denial_replay', replay },
    completion,
  })
}

/** Outcome of the C93 M4 markup `memberAlive` triad's two extra reads (the alive read itself is the first). */
export type MarkupAliveTriadOutcome =
  | { readonly kind: 'sent'; readonly exchanges: readonly RecordedRequestExchange[] }
  | { readonly kind: 'unavailable'; readonly reason: 'invalid_budget' }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/**
 * C93 M4 custody-anchored 3-read SSR liveness: an id-free markup `memberAlive` anchors only as a differential, stable
 * leaf (`markupAliveSelf`), which needs a same-page read by a distinct same-tenant principal (`peer`) and a second read
 * by the alive principal itself. Both go out on the alive read's exact request shape (same origin + path, no redirects,
 * no auto re-auth, inside the held `EXCLUSIVE_PROVE` window), peer first, under one registered budget each; nothing is
 * replayed. The resolver re-derives the anchor from the recorded reads; this only sends them.
 */
export async function ensureMarkupAliveTriad(input: {
  readonly alive: Pick<RecordedRequestExchange, 'origin' | 'pathAndQuery' | 'requestHeaders'>
  readonly actorCredKey: string
  readonly peerCredKey: string
  readonly budget: AliveProbeBudget
  readonly send: AliveProbeSend
}): Promise<MarkupAliveTriadOutcome> {
  const { budget } = input
  if (!Number.isFinite(budget.timeoutMs) || budget.timeoutMs <= 0)
    return { kind: 'unavailable', reason: 'invalid_budget' }
  const framingHeaders = replayFramingOf(input.alive.requestHeaders, 'ledger') ?? []
  const sent: RecordedRequestExchange[] = []
  for (const credKey of [input.peerCredKey, input.actorCredKey]) {
    const out = await sendWithinBudget(
      input.send,
      brokeredReadRequest({
        origin: input.alive.origin,
        pathAndQuery: input.alive.pathAndQuery,
        framingHeaders,
        credKey,
        timeoutMs: budget.timeoutMs,
      }),
    )
    if (out.kind === 'budget_exhausted') return out
    sent.push(out.exchange)
  }
  return { kind: 'sent', exchanges: sent }
}

/** One brokered send under `req.timeoutMs` (the caller's registered budget): a lapse aborts it `budget_exhausted`. */
export async function sendWithinBudget(
  send: AliveProbeSend,
  req: AliveProbeRequest,
): Promise<
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }
> {
  const ctl = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      ctl.abort()
      reject(new AliveProbeBudgetExhausted())
    }, req.timeoutMs)
  })
  try {
    return { kind: 'sent', exchange: await Promise.race([send(req, ctl.signal), deadline]) }
  } catch (err) {
    if (err instanceof AliveProbeBudgetExhausted || ctl.signal.aborted)
      return { kind: 'budget_exhausted', timeoutMs: req.timeoutMs }
    throw err
  } finally {
    clearTimeout(timer)
  }
}

export type FactLogMerge<T> =
  | { readonly kind: 'merged'; readonly transcript: readonly T[] }
  | { readonly kind: 'unsequenced'; readonly exchangeId: string }
  | {
      readonly kind: 'seq_collision'
      readonly seq: number
      readonly exchangeIds: readonly string[]
    }

/**
 * Merge injected ledger witnesses with the round's exchanges strictly by host fact-log `seq`. A witness the round
 * already carries under the same fact-log id stays the round's own copy (a duplicate id voids both in the kernel's
 * transcript index); the caller numbers kernel `seq` by the returned position.
 */
export function mergeTranscriptByFactLogSeq<T extends { readonly exchangeId: string }>(
  injected: readonly T[],
  round: readonly T[],
  factLogSeqOf: (exchangeId: string) => number | null,
): FactLogMerge<T> {
  const byId = new Map<string, T>()
  for (const e of injected) if (!byId.has(e.exchangeId)) byId.set(e.exchangeId, e)
  for (const e of round) byId.set(e.exchangeId, e)
  const keyed: { readonly seq: number; readonly item: T }[] = []
  for (const [id, item] of byId) {
    const seq = factLogSeqOf(id)
    if (seq === null || !Number.isFinite(seq)) return { kind: 'unsequenced', exchangeId: id }
    keyed.push({ seq, item })
  }
  keyed.sort((a, b) => a.seq - b.seq)
  for (let i = 1; i < keyed.length; i += 1)
    if (keyed[i]!.seq === keyed[i - 1]!.seq)
      return {
        kind: 'seq_collision',
        seq: keyed[i]!.seq,
        exchangeIds: [keyed[i - 1]!.item.exchangeId, keyed[i]!.item.exchangeId],
      }
  return { kind: 'merged', transcript: keyed.map(k => k.item) }
}
