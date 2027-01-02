/**
 * The own-tenant reads of a chain (`layer: verify`). When the chain's terminal read names another tenant in its
 * path and answers that name above the caller's own records, a total or a link beside them has the same shape whether it
 * is the page's or the other tenant's. After the terminal (a single-use value it carried is spent by then, never before)
 * the host asks, as the same sender on the same session:
 *   1. the same request with that path segment swapped for the sender's own tenant, twice;
 *   2. the terminal's own request once more.
 * They are recorded like every hop, under a role of their own: never a hop of the chain and never a control. The kernel
 * alone judges them (`own-tenant-baseline.ts`) and only withdraws credit on an answered own-tenant page. A read that was
 * due but got no usable answer (a failed send, a throttle, a refusal, a server error, a cut body) would pass there for a
 * page that explains nothing, so it leaves the value unproven: the round's chain is not settled. Every failed read stays on
 * the round's sealed record, a send nobody answered included ({@link recordUnansweredRead}). A `404` is an answer: the
 * sender's tenant has no such page, so there is nothing to compare.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { isHttpAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import { tenantNamesOf } from '../../kernel/invariants/baseline-disclosure.ts'
import { readBodyJson } from '../../kernel/support/json-leaves.ts'
import { ownRecordsReadingOf } from '../../kernel/support/own-tenant-baseline.ts'
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { replayRequestOf } from './prove-control-replay.ts'
import type { WireChain } from './prove-chain-types.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
  recordedTargetOf,
} from './prove-host-dispatch.ts'
import { nextHostTick } from './prove-host-order.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { isSettledStatus } from './prove-jar-principal-binding.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { PreparedExchange } from './prove-prepared-exchange.ts'
import { commitRoundExchange } from './prove-round-exchange-ledger.ts'
import { hostReasonCodeOf, type RoundState } from './prove-round-state.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { sendableOf } from './prove-sendable-request.ts'
import { noAnswerError } from './prove-transport-error.ts'
import { liveExchangeWallClock } from './support/host-tenancy-helpers.ts'
import { liveTenantOf, withHostSendFailure } from './support/prove-armer-helpers.ts'

/** Live counter prefix: the own-tenant reads of a chain terminal (`.sent` / `.undecided.<why>` / `.failed.<code>`). */
const CHAIN_OWN_BASELINE_COUNTER = 'coding_prove.chain_own_baseline'
/** Role tag of these reads: no oracle mode names it, so no settlement reads one as an arm of its own. */
const CHAIN_OWN_BASELINE_ROLE = 'chain_own_baseline'

const segmentText = (raw: string): string => {
  try {
    return decodeURIComponent(raw).trim().toLowerCase()
  } catch {
    return raw.toLowerCase() // not percent-encoded text: it names no tenant but the one it spells
  }
}

/** `terminal`'s script-authored URL with every path segment that names one of `foreign` swapped, or `null`: none does. */
function ownTenantUrlOf(
  targetOrigin: string,
  terminal: RecordedProveExchange,
  foreign: ReadonlySet<string>,
  own: string,
): string | null {
  const url = new URL(terminal.rawRequestUrl, targetOrigin)
  // The sent path tells which segments name the tenant: in the script's own URL one may still be a value handle.
  const sent = terminal.path.split('/')
  const raw = url.pathname.split('/')
  if (sent.length !== raw.length || !sent.some(s => foreign.has(segmentText(s)))) return null
  url.pathname = raw
    .map((s, i) => (foreign.has(segmentText(sent[i]!)) ? encodeURIComponent(own) : s))
    .join('/')
  return url.href
}

/** The own-tenant URL of the chain's terminal read, when its answer leaves open whose a value is. */
function baselineDueOf(
  core: ProveHostCore,
  chain: WireChain,
): { readonly terminal: RecordedProveExchange; readonly ownUrl: string } | null {
  const terminal = chain.hops.at(-1)
  if (!terminal || !isBodilessReadMethod(terminal.method) || !isHttp2xx(terminal.status))
    return null
  const tenant = liveTenantOf(core.personaMap, terminal.actorPersona)
  if (tenant === null) return null
  const reading = ownRecordsReadingOf(
    { body: terminal.responseBody, responseHeaders: terminal.responseHeaders },
    tenantNamesOf(new Set([tenant.trim().toLowerCase()]), t => t, undefined),
  )
  if (reading.kind !== 'open') return null
  const ownUrl = ownTenantUrlOf(core.targetOrigin, terminal, reading.echoed, tenant)
  return ownUrl === null ? null : { terminal, ownUrl }
}

/** Whether the round's chain may settle: every own-tenant read it needs (often none) was decided by the target. */
export type ChainOwnBaseline =
  | { readonly kind: 'complete' }
  | { readonly kind: 'incomplete'; readonly hint: string }

/**
 * Why `read` says nothing about the page it asked for, or `null`: a whole page, or none there, was answered. A refused
 * read (`401` / `403`) shows none of the sender's own page, so it cannot tell page noise from the other tenant's data.
 */
function undecidedReasonOf(read: RecordedProveExchange): string | null {
  if (read.sessionOver === true) return 'session_over'
  if (!isSettledStatus(read.status) || isHttpAuthDenied(read.status)) return `http_${read.status}`
  const { responseBody: body, responseHeaders } = read
  const isUnread =
    isHttp2xx(read.status) && readBodyJson({ body, responseHeaders }).kind === 'unread'
  return isUnread ? 'body_unread' : null
}

/** One own-tenant read as it was handed to the transport, and when. */
interface SentRead {
  readonly prepared: PreparedExchange
  readonly terminal: RecordedProveExchange
  readonly sentOrder: number
  readonly sentAtMs: number
}

/**
 * Records a read whose send failed with `code` (a timeout, an abort, a reset): on the round like every hop, and in the run
 * fact log under the same id, with no status and no response. What reached the wire is unknown, so its request headers stay
 * unrecorded there and nothing is attested.
 */
function recordUnansweredRead(
  core: ProveHostCore,
  state: RoundState,
  { prepared, terminal, sentOrder, sentAtMs }: SentRead,
  code: string,
): void {
  const target = recordedTargetOf(prepared.resolvedUrl)
  const { method, persona } = prepared
  const { exchangeId } = commitRoundExchange(core, state, {
    channel: 'unanswered',
    sentOrder,
    doneOrder: nextHostTick(state),
    build: stamp => ({
      ...stamp,
      ...target,
      method,
      rawRequestUrl: prepared.rawReq.url,
      rawRequestHeaders: prepared.rawHeaders,
      rawRequestBody: prepared.rawBody,
      requestHeaders: prepared.resolvedHeaders,
      requestBody: prepared.resolvedBody,
      requestJson: undefined,
      status: 0,
      sendFailure: code,
      responseHeaders: {},
      responseBody: '',
      responseJson: undefined,
      // The same sender on the same session as the terminal: an unanswered send attests no credential of its own.
      actorPersona: persona,
      actorTenant: terminal.actorTenant,
      actorRole: terminal.actorRole,
      credentialFingerprint: terminal.credentialFingerprint,
      roleTag: CHAIN_OWN_BASELINE_ROLE,
      usedHandles: [],
    }),
  })
  const durationMs = Date.now() - sentAtMs
  const { startedAt, endedAt } = liveExchangeWallClock({ sentAtMs, durationMs })
  evidenceFactLog(core.evidence)?.recordExchange({
    exchangeId,
    origin: target.origin,
    method,
    pathAndQuery: target.pathAndQuery,
    status: null,
    actor: persona,
    actorTenant: terminal.actorTenant,
    actorPrivilege: null,
    sessionRole: CHAIN_OWN_BASELINE_ROLE,
    durationMs,
    startedAt,
    endedAt,
  })
}

/**
 * Sends one own-tenant read, which ends on the record whatever becomes of it. When the phase's clock or a cancelled run
 * ends the send, the round closes without waiting for it, so it is recorded at the abort itself.
 */
async function sendRecordedRead(
  core: ProveHostCore,
  state: RoundState,
  prepared: PreparedExchange,
  terminal: RecordedProveExchange,
): Promise<RecordedProveExchange> {
  const sent = { prepared, terminal, sentOrder: nextHostTick(state), sentAtMs: Date.now() }
  const { signal } = prepared
  let isRecorded = false
  const record = (code: string): void => {
    if (isRecorded) return
    isRecorded = true
    recordUnansweredRead(core, state, sent, code)
  }
  const onAbort = (): void => record('round_aborted')
  signal.addEventListener('abort', onAbort, { once: true })
  try {
    return await dispatchPreparedExchange(core, state, prepared)
  } catch (err) {
    const code = hostReasonCodeOf(err)
    if (code !== undefined) record(code)
    throw err
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

/** Sends the own-tenant reads of the round's `chain`, when its terminal answer needs them. */
export async function sendChainOwnBaseline(
  core: ProveHostCore,
  state: RoundState,
  chain: WireChain,
): Promise<ChainOwnBaseline> {
  const due = baselineDueOf(core, chain)
  if (due === null) return { kind: 'complete' }
  const { terminal, ownUrl } = due
  const sent = await withHostSendFailure(async () => {
    const source = unwrapOrThrow(sendableOf(terminal), noAnswerError)
    const request = { ...replayRequestOf(source), role: CHAIN_OWN_BASELINE_ROLE }
    for (const url of [ownUrl, ownUrl, request.url]) {
      const prepared = await prepareExchange(
        core,
        state,
        terminal.actorPersona,
        { ...request, url },
        false,
      )
      // It carries no chain value of its own to ablate, and it stays on the terminal's session: never signed in again.
      const read = { ...prepared, usedHandles: new Set<string>(), disableAutoReauth: true }
      const undecided = undecidedReasonOf(await sendRecordedRead(core, state, read, terminal))
      if (undecided !== null) return undecided
    }
    return null
  })
  if (sent.kind === 'done' && sent.value === null) {
    core.onCounter?.(`${CHAIN_OWN_BASELINE_COUNTER}.sent`)
    return { kind: 'complete' }
  }
  const why = sent.kind === 'failed' ? `failed.${sent.code}` : `undecided.${sent.value}`
  core.onCounter?.(`${CHAIN_OWN_BASELINE_COUNTER}.${why}`)
  const hint =
    `chain receipt not settled: the last hop answered the sender's own records under another tenant's name, and the ` +
    `host's comparison read of the sender's own tenant got no usable answer (${why}); run the proof again`
  return { kind: 'incomplete', hint }
}
