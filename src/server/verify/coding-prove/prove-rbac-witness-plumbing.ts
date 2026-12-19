/**
 * C62-W2-H3 host RBAC witness plumbing (`layer: verify`; plain data + one injected send, zero `engine/` imports).
 *
 *   - {@link ensureMemberAlive}: one host-brokered `memberAlive` read of the role-denial ledger's attested
 *     custody-anchored alive probe target (`roleWitnessPort.aliveProbeTarget`), sent with the probe credential under
 *     the caller's registered wall-clock budget, no auto re-auth (a refreshed session never bridges generations), no
 *     redirect following (a login bounce is never liveness) and inside the caller's `EXCLUSIVE_PROVE` hold.
 *     C88 read-only witness completion rides the same request (`completion`): the ledger's prior 403 denials of the
 *     probe principal on that origin (GET / HEAD only, never a 2xx exchange), planned here from host custody and
 *     replayed by the round-aware send seam after a 2xx self read, under the same budget and signal.
 *   - {@link ensureMarkupAliveTriad}: C93 M4's two extra same-page reads (an outranking peer, then the alive principal
 *     again) that let an id-free markup `memberAlive` anchor as the custody-anchored 3-read stable differential.
 *   - {@link mergeTranscriptByFactLogSeq}: one kernel transcript from injected ledger witnesses and the round's own
 *     exchanges, ordered strictly by the host fact log's monotonic `seq` (never by array position or a shared pre-round
 *     span); an unsequenced hop or a seq collision fails closed with its typed reason.
 *
 * Diagnostics and plumbing only: the untouched kernel re-derives every invariant from the merged transcript.
 */
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import {
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
  repeatsHeaderName,
} from '../../kernel/support/request-credentials.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'

/** The caller's registered per-probe wall-clock budget (operator / `run-safety-budgets.ts`; never invented here). */
export interface AliveProbeBudget {
  readonly timeoutMs: number
}

/**
 * One read-only witness-completion hop: a replay of the probe principal's own prior ledger denial (wire 403 to a GET /
 * HEAD, never a 2xx exchange). Credentials come from the broker's custody, never from the recorded request.
 */
export interface DenialReplay {
  readonly deniedExchangeId: string
  readonly method: 'GET' | 'HEAD'
  readonly pathAndQuery: string
  /** The denial's request framing: its non-credential, non-volatile request header pairs (names unique case-folded). */
  readonly framingHeaders: readonly (readonly [string, string])[]
}

/** The exact request shape the broker sends for a host-brokered alive probe. */
export interface AliveProbeRequest {
  readonly origin: string
  readonly method: 'GET'
  readonly pathAndQuery: string
  /** The sending principal's credential key (the ledger's `memberCredKey`; an outranking owner for an owner read). */
  readonly credKey: string
  readonly disableAutoReauth: true
  readonly followRedirects: false
  /** Re-enters the caller's held origin quiesce lease (the probe never opens a second window). */
  readonly quiesceMode: 'EXCLUSIVE_PROVE'
  readonly timeoutMs: number
  /** Planned denial replays, sent after a 2xx self read only when the round's probe is a read by this principal. */
  readonly completion: readonly DenialReplay[]
}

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
 * this principal's wire 403 to a body-less GET / HEAD with an unambiguous header plane. Ledger custody only (no path
 * shape or id heuristics); an exchange answered 2xx is never planned.
 */
function planDenialReplays(
  port: Extract<ProveRoleWitnessPort, { kind: 'bound' }>,
  credKey: string,
  origin: string,
): readonly DenialReplay[] {
  const out = new Map<string, DenialReplay>()
  for (const w of port.witnesses({ origin, memberCredKey: credKey })) {
    const m = w.memberExchange
    const method = canonicalMethod(m.method)
    if (w.kind !== 'operation_denial' || m.status !== 403) continue
    if ((m.persona ?? '').trim().toLowerCase() !== credKey.trim().toLowerCase()) continue
    if (method !== 'GET' && method !== 'HEAD') continue
    // A body-bearing read or a repeated header name (case-folded) is never replayed: its framing is ambiguous.
    if ((m.requestBody ?? m.requestJson ?? '') !== '' || repeatsHeaderName(m)) continue
    const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: w.attestedAuthHeaders })
    const framingHeaders = Object.entries(m.requestHeaders ?? {})
      .filter(([k]) => {
        const lower = k.trim().toLowerCase()
        return lower.length > 0 && !isAuth(lower) && !isVolatileTransportHeader(lower)
      })
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    const key = JSON.stringify([method, m.pathAndQuery, framingHeaders])
    if (!out.has(key))
      out.set(key, {
        deniedExchangeId: m.exchangeId,
        method,
        pathAndQuery: m.pathAndQuery,
        framingHeaders,
      })
  }
  return [...out.values()]
}

/**
 * Send one `memberAlive` read for `(credKey, origin)` under `budget`. The ledger names the target (its custody-anchored,
 * already-observed id-free self read for that principal); no target, no ledger or a non-positive budget sends nothing.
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
  const target = port.aliveProbeTarget(credKey, origin)
  if (!target) return { kind: 'unavailable', reason: 'no_alive_probe_target' }
  const req: AliveProbeRequest = {
    origin,
    method: 'GET',
    pathAndQuery: target,
    credKey,
    disableAutoReauth: true,
    followRedirects: false,
    quiesceMode: 'EXCLUSIVE_PROVE',
    timeoutMs: budget.timeoutMs,
    completion: planDenialReplays(port, credKey, origin),
  }
  const sent = await sendWithinBudget(input.send, req)
  if (sent.kind === 'budget_exhausted') return sent
  const ex = sent.exchange
  return isOk2xx(ex.status)
    ? { kind: 'alive', exchange: ex }
    : { kind: 'not_alive', status: ex.status, exchangeId: ex.exchangeId }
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
  readonly alive: Pick<RecordedRequestExchange, 'origin' | 'pathAndQuery'>
  readonly actorCredKey: string
  readonly peerCredKey: string
  readonly budget: AliveProbeBudget
  readonly send: AliveProbeSend
}): Promise<MarkupAliveTriadOutcome> {
  const { budget } = input
  if (!Number.isFinite(budget.timeoutMs) || budget.timeoutMs <= 0)
    return { kind: 'unavailable', reason: 'invalid_budget' }
  const sent: RecordedRequestExchange[] = []
  for (const credKey of [input.peerCredKey, input.actorCredKey]) {
    const out = await sendWithinBudget(input.send, {
      origin: input.alive.origin,
      method: 'GET',
      pathAndQuery: input.alive.pathAndQuery,
      credKey,
      disableAutoReauth: true,
      followRedirects: false,
      quiesceMode: 'EXCLUSIVE_PROVE',
      timeoutMs: budget.timeoutMs,
      completion: [],
    })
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
