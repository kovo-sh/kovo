/**
 * Whether a `compute_expr` round the kernel found unsolved shows an app that took the uploaded code and did not run it
 * (`layer: verify`, selection only, never a kernel input). The kernel's code alone does not say so: it also covers an app
 * that ran one of the two files, or that answers every upload with the same error page under a `200`.
 */
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { echoViews } from '../../kernel/support/compute-expr-wire.ts'
import type { HostEvalChallenge, HostEvalDelivery } from './prove-algebraic-eval-producer.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The first HTTP status that is a refusal, and the first that is a server error. */
const HTTP_REFUSAL_FLOOR = 400
const HTTP_SERVER_ERROR_FLOOR = 500

const readingsOf = (e: RecordedProveExchange): readonly string[] =>
  [e.responseBody, decodeHtmlCharRefs(e.responseBody, 'text')].flatMap(echoViews)

const digitsOf = (text: string): string => [...text].filter(c => c >= '0' && c <= '9').join('')

/** The app took the upload, and the answer holds `content` as it was sent. */
function keepsUpload(d: HostEvalDelivery, content: string): boolean {
  const [sent, seen] = d.kind === 'stored' ? [d.store, d.render] : [d.arm, d.arm]
  return (
    sent.wireRequestBody !== undefined &&
    sent.sendFailure === undefined &&
    sent.status > 0 &&
    sent.status < HTTP_REFUSAL_FLOOR &&
    readingsOf(seen).some(text => text.includes(content))
  )
}

/**
 * `inert` only when the harmless control file and every file with code came back as they were sent, no answer of the round
 * holds a computed result, in any digit grouping, and the app failed on no request.
 */
export function uploadedInputOf(
  control: { readonly literal: string; readonly delivery: HostEvalDelivery },
  challenges: readonly HostEvalChallenge[],
  results: readonly string[],
  exchanges: readonly RecordedProveExchange[],
): 'inert' | 'undecided' {
  const digits = exchanges.flatMap(readingsOf).map(digitsOf)
  const isInert =
    control.literal !== '' &&
    keepsUpload(control.delivery, control.literal) &&
    challenges.length > 0 &&
    challenges.every(c => keepsUpload(c.delivery, c.expr)) &&
    !results.some(result => digits.some(text => text.includes(result))) &&
    !exchanges.some(e => e.status >= HTTP_SERVER_ERROR_FLOOR)
  return isInert ? 'inert' : 'undecided'
}
