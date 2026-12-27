/**
 * Keeps one span-claim check's request under the size the provider transport refuses (`request_size_limit`). The probe
 * repeats every recorded body of the case, so a few whole HTML pages alone can pass it. A probe that fits stays verbatim;
 * otherwise one length, the longest that fits, bounds every recorded body, and each body past it is shown as a `cut`
 * prefix: what it leaves out is unknown to the check, never absent.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { defaultMaxRequestBytes } from '../../runtime/llm/provider-core-options.ts'
import type { CaseBody } from './blindness.ts'
import type { SpanClaimProbe } from './span-claim-check.ts'

/**
 * What the check's own text (system prompt, tool, claims, spans, probe) may take of a request, as the transport counts it.
 * The other half stays free for the provider envelope around it, which this layer never sees.
 */
// kovo-cap: physical:defaultMaxRequestBytes
export const SPAN_CLAIM_REQUEST_MAX_BYTES = defaultMaxRequestBytes / 2

/** The bytes `text` takes inside a JSON request body: the transport counts the escaped form. */
export const requestBytesOf = (text: string): number => Buffer.byteLength(JSON.stringify(text))

export const probeJsonOf = (probe: SpanClaimProbe): string => JSON.stringify(probe, null, 2)

/** The first `chars` UTF-16 units of `text`, never half of a surrogate pair. */
function prefixOf(text: string, chars: number): string {
  const last = text.charCodeAt(chars - 1)
  return text.slice(0, last >= 0xd800 && last <= 0xdbff ? chars - 1 : chars)
}

function cutBody(body: CaseBody, chars: number): CaseBody {
  switch (body.kind) {
    case 'full':
    case 'cut':
      return body.text.length <= chars ? body : { kind: 'cut', text: prefixOf(body.text, chars) }
    case 'none':
    case 'binary':
      return body
    default:
      return assertNever(body, 'CaseBody')
  }
}

function withBodiesUpTo(probe: SpanClaimProbe, chars: number): SpanClaimProbe {
  const cut = <T extends { readonly request: CaseBody; readonly response: CaseBody }>(side: T): T => ({
    ...side,
    request: cutBody(side.request, chars),
    response: cutBody(side.response, chars),
  })
  return {
    ...cut(probe),
    timeline: probe.timeline.map(cut),
    actorIdentity: probe.actorIdentity.map(cut),
  }
}

/** The probe as the check is shown it: whole, or with every recorded body bounded to its first `chars` characters. */
export type FittedProbe =
  | { readonly kind: 'whole'; readonly json: string }
  | { readonly kind: 'bodies_cut'; readonly chars: number; readonly json: string }

/** `probe` in a request whose other text already takes `otherBytes`. */
export function fitProbe(probe: SpanClaimProbe, otherBytes: number): FittedProbe {
  const fits = (json: string): boolean =>
    otherBytes + requestBytesOf(json) <= SPAN_CLAIM_REQUEST_MAX_BYTES
  const whole = probeJsonOf(probe)
  if (fits(whole)) return { kind: 'whole', json: whole }
  // The longest bound that fits, by bisection: `low` always fits (or is 0), `high` never does.
  // A body longer than the whole request can never fit, so the search starts there.
  let low = 0
  let high = SPAN_CLAIM_REQUEST_MAX_BYTES
  while (high - low > 1) {
    const middle = Math.floor((low + high) / 2)
    if (fits(probeJsonOf(withBodiesUpTo(probe, middle)))) low = middle
    else high = middle
  }
  return { kind: 'bodies_cut', chars: low, json: probeJsonOf(withBodiesUpTo(probe, low)) }
}
