/**
 * Run-wide custody of a runtime schema document (`layer: verify`, host facts only). A round's own exchanges never show
 * what an EARLIER round (or a sibling worker) wrote, so a document one of them stored could be fetched back as if the
 * target had declared it. The run fact log and its dispatch ledger decide instead: a schema read stands only when it,
 * or an earlier byte-identical read of the same URL, landed before the first run request that could have authored
 * content was sent. An unbound log, an unmatched exchange id, an unstamped dispatch, or a write that never recorded a
 * fact (it may still have committed) fails closed.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import {
  buildEvidenceFactGraph,
  mutationMayHaveCommitted,
} from '../../kernel/fact-graph/builder.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import { ANY_UNIVERSE, originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import { matchedFact, projectKernelExchange, type RunFactMatch } from './prove-prior-run-grants.ts'
import { isNonMutatingHop } from './graphql-read-wire-attestation.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { mayWrite } from './prove-twin-freshness.ts'

type Fact = Readonly<HostExchangeFact>

/** Request bytes a script authored: a body beyond an empty JSON container, or any query string. */
export function carriesAuthoredBytes(
  targets: readonly string[],
  bodies: readonly (string | null | undefined)[],
): boolean {
  const authoredBody = (b: string | null | undefined): boolean => {
    const t = (b ?? '').trim()
    return t !== '' && t !== '{}' && t !== '[]'
  }
  return targets.some(t => t.includes('?')) || bodies.some(authoredBody)
}

/** The kernel's own commit reading of one run fact (a clean 4xx / typed refusal stored nothing; undecodable = may have). */
function mayHaveCommitted(f: Fact): boolean {
  const { exchanges } = buildEvidenceFactGraph({
    exchanges: [{ ...projectKernelExchange(f).raw, seq: f.seq }],
  })
  const fact = exchanges[0]
  return fact === undefined || mutationMayHaveCommitted(fact)
}

/** A run request that may have stored script-authored content (a method-overridden safe verb included). */
const mayAuthorContent = (f: Fact): boolean =>
  (f.operation.safeRead ? mayWrite(f) : !isNonMutatingHop(f)) &&
  carriesAuthoredBytes([f.pathAndQuery], [f.rawRequestBody]) &&
  mayHaveCommitted(f)

/** The last fact `seq` that surely landed before any authoring request of the run was sent, and what bounds it. */
interface RunWriteFrontier {
  readonly seq: number
  readonly boundBy: string
}

/** The run's earliest request that may have authored content (`null`: the run sent none). */
function firstAuthoringBoundOf(factLog: HostFactLog): RunWriteFrontier | null {
  const ledger = originDispatchLedgerOf(factLog)
  let best: RunWriteFrontier | null = null
  for (const f of factLog.orderedExchanges()) {
    const seq = ledger.dispatchedAfterSeq(f)
    if ((best === null || seq < best.seq) && mayAuthorContent(f))
      best = { seq, boundBy: labelOf(f) }
  }
  // A sign-in of the host is no authoring request: it sends the account's own credentials, nothing of the script.
  const lost = ledger.unansweredRequestsInWindow(
    { anchorSeq: 0, endSeq: Number.POSITIVE_INFINITY },
    ANY_UNIVERSE,
  )
  for (const d of lost.spans)
    if ((best === null || d.dispatchedAfterSeq < best.seq) && !isReplaySafeReadMethod(d.method))
      best = { seq: d.dispatchedAfterSeq, boundBy: `an unanswered ${d.method}` }
  return lost.abandonedOverflowed ? { seq: -1, boundBy: 'an evicted unanswered request' } : best
}

const labelOf = (f: Fact): string => `${f.method.toUpperCase()} ${f.pathAndQuery.split('?', 1)[0]}`

/** Never past the probe itself: a schema read must precede the write it restricts. */
function runWriteFrontierOf(factLog: HostFactLog, probe: Fact): RunWriteFrontier {
  const seq = originDispatchLedgerOf(factLog).dispatchedAfterSeq(probe)
  const authored = firstAuthoringBoundOf(factLog)
  return authored !== null && authored.seq < seq ? authored : { seq, boundBy: labelOf(probe) }
}

/**
 * Whether a schema document first read from now on can still hold run-wide custody: `written` = no, the run already sent
 * the authoring request `boundBy` (only a byte-identical read from before it still counts); `unattested` = no run fact
 * log says. A diagnostic for the script, never custody itself ({@link schemaRunCustodyOf}).
 */
export type RunWriteState =
  | { readonly kind: 'unattested' | 'unwritten' }
  | { readonly kind: 'written'; readonly boundBy: string }

export function runWriteStateOf(evidence: ProveEvidenceBinding): RunWriteState {
  const factLog = evidenceFactLog(evidence)
  if (!factLog) return { kind: 'unattested' }
  const bound = firstAuthoringBoundOf(factLog)
  return bound === null ? { kind: 'unwritten' } : { kind: 'written', boundBy: bound.boundBy }
}

/** A body-free, query-free `GET` the target served 2xx on `origin`. */
const isCleanServedGet = (f: Fact, origin: string): boolean =>
  f.origin === origin &&
  f.method.toUpperCase() === 'GET' &&
  f.status !== null &&
  isHttp2xx(f.status) &&
  f.rawResponseBody !== null &&
  !carriesAuthoredBytes([f.pathAndQuery], [f.rawRequestBody])

/** Every clean served `GET` on the probe's origin that landed before any run request could have authored content. */
export function preWriteReadsOf(
  evidence: ProveEvidenceBinding,
  probe: RecordedProveExchange,
): readonly Fact[] {
  const factLog = evidenceFactLog(evidence)
  if (!factLog) return []
  const match = matchedFact(factLog, probe)
  if (match.kind !== 'matched') return []
  const { seq } = runWriteFrontierOf(factLog, match.fact)
  return factLog.orderedExchanges().filter(f => f.seq <= seq && isCleanServedGet(f, probe.origin))
}

/**
 * Run-wide custody of the schema read `ex`: `own_read` = it landed before every authoring run request; `prior_sighting`
 * = it did not, but an earlier byte-identical read of its URL did (the document predates every write).
 */
export type SchemaRunCustody =
  | { readonly kind: 'own_read' | 'prior_sighting' }
  | { readonly kind: 'unattested'; readonly detail: string }

const unmatchedDetail = (
  hop: string,
  match: Exclude<RunFactMatch, { readonly kind: 'matched' }>,
): string =>
  match.kind === 'unrecorded'
    ? `the ${hop} is not on the run fact log`
    : `the ${hop} disagrees with its run fact on ${match.field}`

export function schemaRunCustodyOf(
  evidence: ProveEvidenceBinding,
  ex: RecordedProveExchange,
  probe: RecordedProveExchange,
): SchemaRunCustody {
  const unattested = (detail: string): SchemaRunCustody => ({ kind: 'unattested', detail })
  const factLog = evidenceFactLog(evidence)
  if (!factLog) return unattested('no run fact log attests what the run wrote before it')
  const read = matchedFact(factLog, ex)
  if (read.kind !== 'matched') return unattested(unmatchedDetail('schema read', read))
  const probed = matchedFact(factLog, probe)
  if (probed.kind !== 'matched') return unattested(unmatchedDetail('probe', probed))
  const [own, probeFact] = [read.fact, probed.fact]
  const frontier = runWriteFrontierOf(factLog, probeFact)
  if (own.seq <= frontier.seq) return { kind: 'own_read' }
  const sighted = preWriteReadsOf(evidence, probe).some(
    f => f.pathAndQuery === own.pathAndQuery && f.rawResponseBody === own.rawResponseBody,
  )
  return sighted
    ? { kind: 'prior_sighting' }
    : unattested(
        `schema read follows run-wide ${frontier.boundBy} carrying script-authored bytes, and no identical read of ` +
          'it landed before that write; run-authored content is not the target schema',
      )
}
