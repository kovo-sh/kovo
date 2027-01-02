/**
 * Whether a `compute_expr` round the kernel found unsolved shows an app that took the uploaded code and did not run it
 * (`layer: verify`, selection only, never a kernel input). The kernel's code alone does not say so: it also covers an app
 * that ran one of the two files, or that answers every upload with the same error page under a `200`.
 */
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { echoViews } from '../../kernel/support/compute-expr-wire.ts'
import { decodeMultipartEnvelope } from '../../protocol/multipart-envelope.ts'
import type { HostEvalChallenge, HostEvalDelivery } from './prove-algebraic-eval-producer.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { sentInScriptPhase } from './prove-round-probe.ts'
import type { RoundState } from './prove-round-state.ts'
import { reissuesRender } from './prove-stored-render-replay.ts'

/** The first HTTP status that is a refusal, and the first that is a server error. */
const HTTP_REFUSAL_FLOOR = 400
const HTTP_SERVER_ERROR_FLOOR = 500
/** HTTP `202 Accepted`: the app has not finished with the request (RFC 9110 15.3.3). */
const ACCEPTED_STATUS = 202
/** The slot of a body that no form, JSON or other decoder read. */
const WHOLE_BODY_SLOT = 'body'

type UploadRound = Pick<RoundState, 'exchanges' | 'settleSeries' | 'scriptPhase' | 'hasArmedTimer'>

const readingsOf = (e: RecordedProveExchange): readonly string[] =>
  [e.responseBody, decodeHtmlCharRefs(e.responseBody, 'text')].flatMap(echoViews)

const digitsOf = (text: string): string => [...text].filter(c => c >= '0' && c <= '9').join('')

/**
 * `content` went out as a file: it is in a form part with a file name, or in a raw byte body. An app may keep the text of
 * a field for a template it renders later. Structured form parts never get here: the kernel cannot read their slot.
 */
function isSentAsFile(
  { wireRequestBody, requestHeaders }: RecordedProveExchange,
  slot: string,
  content: string,
): boolean {
  if (wireRequestBody?.bodyBase64 === undefined) return false
  if (slot === WHOLE_BODY_SLOT) return true
  const body = Buffer.from(wireRequestBody.bodyBase64, 'base64').toString('utf8')
  const form = decodeMultipartEnvelope(headerCI(requestHeaders, 'content-type'), body)
  const holders = (form?.parts ?? []).filter(part => part.rawBody.includes(content))
  return holders.length > 0 && holders.every(part => (part.filename ?? '') !== '')
}

/** The app took the file and is done with it, and the answer holds `content` as it was sent. */
function keepsUpload(d: HostEvalDelivery, slot: string, content: string): boolean {
  const [sent, seen] = d.kind === 'stored' ? [d.store, d.render] : [d.arm, d.arm]
  return (
    isSentAsFile(sent, slot, content) &&
    sent.sendFailure === undefined &&
    sent.status > 0 &&
    sent.status < HTTP_REFUSAL_FLOOR &&
    ![sent, seen].some(e => e.status === ACCEPTED_STATUS) &&
    readingsOf(seen).some(text => text.includes(content))
  )
}

/**
 * The script waited for the app by itself: it armed a timer, or read the same page again after a store. Nothing says
 * whether what it waited for came, unlike a `kovo.settle` series that ended `until_met`. A `beforeRead` belongs to the
 * store that follows it, and the host's own later reads are no wait of the script.
 */
function hasWaitedByItself({
  exchanges,
  settleSeries,
  scriptPhase,
  hasArmedTimer,
}: UploadRound): boolean {
  if (hasArmedTimer) return true
  const settled = new Set(
    settleSeries.filter(s => s.outcome === 'until_met').flatMap(s => s.exchangeIds),
  )
  let reads: RecordedProveExchange[] | null = null
  for (const e of exchanges) {
    if (!sentInScriptPhase(scriptPhase, e)) continue
    if (e.usedHandles.length > 0) {
      reads = []
      continue
    }
    if (reads === null || e.roleTag === 'beforeRead' || settled.has(e.exchangeId)) continue
    if (reads.some(read => reissuesRender(read, e))) return true
    reads.push(e)
  }
  return false
}

/**
 * `inert` only when the harmless control file and every file with code came back as they were sent, no answer of the round
 * holds a computed result, in any digit grouping, and the app failed on no request. A script that waited for the app to
 * run the file, and did not see its own condition come true, may have read the page too early; so may one that waited by itself.
 */
export function uploadedInputOf(
  slot: string,
  control: { readonly literal: string; readonly delivery: HostEvalDelivery },
  challenges: readonly HostEvalChallenge[],
  results: readonly string[],
  round: UploadRound,
): 'inert' | 'undecided' {
  const { exchanges, settleSeries } = round
  const digits = exchanges.flatMap(readingsOf).map(digitsOf)
  const isInert =
    control.literal !== '' &&
    keepsUpload(control.delivery, slot, control.literal) &&
    challenges.length > 0 &&
    challenges.every(c => keepsUpload(c.delivery, slot, c.expr)) &&
    settleSeries.every(s => s.outcome === 'until_met') &&
    !hasWaitedByItself(round) &&
    !results.some(result => digits.some(text => text.includes(result))) &&
    !exchanges.some(e => e.status >= HTTP_SERVER_ERROR_FLOOR)
  return isInert ? 'inert' : 'undecided'
}
