/**
 * The seam kernel port's auxiliary run writes: failure events and durable source leads. Each one reports on work that is
 * already settled, so a failing store is counted and never thrown into the worker whose round or lead it describes.
 */
import {
  type FixedOrHidden,
  hiddenText,
  type HiddenText,
  hideSecrets,
} from '../../core/redact/hidden-text.ts'
import type { NamedSecret } from '../../redact.ts'
import type { RuntimeSourceLead } from '../../core/ports/kovo-scan-runtime.ts'
import type {
  MadeUpTwinReport,
  UnusableTwinAnswer,
} from '../../verify/coding-prove/choreography/round-choreography-state.ts'
import { assertNever } from '../../run-status.ts'
import type { SeamKernelState } from './seam-kernel-port.ts'

/** Append one run event; a store that refuses it is counted `<kind>_event_unwritten`. */
export function recordSeamEvent<const M extends string>(
  st: SeamKernelState,
  kind: string,
  message: FixedOrHidden<M>,
  detail: Record<string, unknown>,
): void {
  try {
    st.seam.storage.event(st.runId, kind, message, detail)
  } catch {
    st.bump(`${kind}_event_unwritten`) // the store itself is down: the counter still reports it
  }
}

/** What the visitor got, as the event's message says it and as its detail holds it. */
function gotOf(
  answer: UnusableTwinAnswer,
  secrets: readonly NamedSecret[],
): readonly [HiddenText, Record<string, unknown>] {
  switch (answer.kind) {
    case 'http_status':
      return [hiddenText`was answered HTTP ${answer.status}`, { status: answer.status }]
    case 'no_response':
      return [
        hiddenText`got no answer (${hideSecrets(answer.reason, secrets)})`,
        { noResponse: answer.reason },
      ]
    case 'token_in_doubt': {
      const { status, missing } = answer
      const pages = missing.map(({ url, why }) => `${new URL(url).pathname}: ${why.reasonCode}`)
      const silent = hideSecrets(pages.join(', '), secrets)
      const text = hiddenText`was refused with HTTP ${status}, maybe for its form token alone (no answer from ${silent})`
      return [text, { status, missingTokenPages: pages }]
    }
    default:
      return assertNever(answer, 'UnusableTwinAnswer')
  }
}

/**
 * The run log's record of each page a proof could not judge, because the host's request of it without an account got no
 * usable answer: `coding_prove.page_not_judged`, then `coding_prove.page_judged` once a later proof of the same claim there
 * could be judged. The report's coverage gaps read both (`coverage-gaps-not-judged.ts`).
 */
export function madeUpTwinRecorder(st: SeamKernelState): (report: MadeUpTwinReport) => void {
  const open = new Set<string>() // lives with the run's kernel port; bounded by the pages it left unjudged
  return ({ claim, page, outcome }) => {
    const key = JSON.stringify([claim, page.origin, page.method, page.path])
    const secrets = st.seam.transcript?.secrets ?? [] // the list of the session, which is kept current
    const at = hideSecrets(`${page.method} ${page.path} (${claim})`, secrets)
    const detail = { claim, ...page }
    if (outcome.kind === 'judged') {
      if (open.delete(key))
        recordSeamEvent(
          st,
          'coding_prove.page_judged',
          hiddenText`Judged after all: ${at}.`,
          detail,
        )
      return
    }
    open.add(key)
    const [got, fact] = gotOf(outcome.answer, secrets)
    const message = hiddenText`Not judged: ${at}. The host's read of the page as a visitor without an account ${got}.`
    recordSeamEvent(st, 'coding_prove.page_not_judged', message, { ...detail, ...fact })
  }
}

/** One worker source lead -> the run's durable board (auxiliary to every verdict: a refusal is counted + evented). */
export function persistSourceLead(st: SeamKernelState, lead: RuntimeSourceLead): void {
  const runtime = st.seam.swarmRuntime
  const detail = { workerId: lead.workerId, mode: lead.mode, source: lead.source }
  const lost = (kind: string, extra: Record<string, unknown> = {}): void => {
    st.bump(kind)
    recordSeamEvent(st, kind, 'Source lead not persisted', { ...detail, ...extra })
  }
  if (!runtime) return lost('coding_swarm.source_lead.unbound')
  try {
    runtime.persistSwarmLead(lead)
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err)
    return lost('coding_swarm.source_lead.persist_failed', { error })
  }
  st.bump('coding_swarm.source_lead.persisted')
}
