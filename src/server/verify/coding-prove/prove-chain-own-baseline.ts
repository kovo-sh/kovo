/**
 * The own-tenant reads of a declared chain (`layer: verify`). When the chain's terminal read names another tenant in its
 * path and answers that name above the caller's own records, a total or a link beside them has the same shape whether it
 * is the page's or the other tenant's. After the terminal (a single-use value it carried is spent by then, never before)
 * the host asks, as the same sender on the same session:
 *   1. the same request with that path segment swapped for the sender's own tenant, twice;
 *   2. the terminal's own request once more.
 * They are recorded like every hop, under a role of their own: never a hop of the chain and never a control. The kernel
 * alone judges them (`own-tenant-baseline.ts`) and only withdraws credit on an answered own-tenant page. A read that was
 * due but never decided (a failed send, a throttle, a server error, a cut body) would pass there for a page the sender may
 * not open, so it leaves the value unproven: the round's chain is not settled.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { tenantNamesOf } from '../../kernel/invariants/baseline-disclosure.ts'
import { readBodyJson } from '../../kernel/support/json-leaves.ts'
import { ownRecordsReadingOf } from '../../kernel/support/own-tenant-baseline.ts'
import { replayRequestOf } from './prove-control-replay.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchPreparedExchange, prepareExchange } from './prove-host-dispatch.ts'
import { isSettledStatus } from './prove-jar-principal-binding.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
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
  state: RoundState,
): { readonly terminal: RecordedProveExchange; readonly ownUrl: string } | null {
  if (state.explore || state.chain.kind === 'undeclared') return null
  const terminalId = state.chain.hops.at(-1)
  const terminal = state.exchanges.find(e => e.exchangeId === terminalId)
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

/** Why `read` says nothing about the page it asked for, or `null`: a page or a refusal was answered whole. */
function undecidedReasonOf(read: RecordedProveExchange): string | null {
  if (read.sessionOver === true) return 'session_over'
  if (!isSettledStatus(read.status)) return `http_${read.status}`
  const { responseBody: body, responseHeaders } = read
  const isUnread =
    isHttp2xx(read.status) && readBodyJson({ body, responseHeaders }).kind === 'unread'
  return isUnread ? 'body_unread' : null
}

/** Sends the own-tenant reads of the round's declared chain, when its terminal answer needs them. */
export async function sendChainOwnBaseline(
  core: ProveHostCore,
  state: RoundState,
): Promise<ChainOwnBaseline> {
  const due = baselineDueOf(core, state)
  if (due === null) return { kind: 'complete' }
  const { terminal, ownUrl } = due
  const request = { ...replayRequestOf(terminal, []), role: CHAIN_OWN_BASELINE_ROLE }
  const sent = await withHostSendFailure(async () => {
    for (const url of [ownUrl, ownUrl, request.url]) {
      const prepared = await prepareExchange(
        core,
        state,
        terminal.actorPersona,
        { ...request, url },
        false,
      )
      // It carries no chain value of its own to ablate, and a refusal is an answer: it never signs the sender in again.
      const read = { ...prepared, usedHandles: new Set<string>(), disableAutoReauth: true }
      const undecided = undecidedReasonOf(await dispatchPreparedExchange(core, state, read))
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
