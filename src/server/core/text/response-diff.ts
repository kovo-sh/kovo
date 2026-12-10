/**
 * Pure control-vs-variant response diff (core layer; Council #31 Wave 0).
 *
 * The single control-vs-variant diff primitive. The worker image's former `diff-response` offline analyzer
 * was retired in favor of this module (it had no host caller), so there is exactly one implementation;
 * `tests/check-strict-scope.test.ts` pins that the worker does not regrow a copy.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { tokenSequenceSimilarity, unicodeTokens } from './unicode-tokens.ts'

/** One side of a differential comparison (status, body text, response media type). */
type ResponseDiffSide = {
  status?: number
  body?: string
  mediaType?: string
}

/** Structured control-vs-variant comparison summary. */
type ResponseDiffSummary = {
  statusChanged: boolean
  controlStatus: number | undefined
  probeStatus: number | undefined
  mediaTypeChanged: boolean
  lengthDelta: number
  tokenSimilarity: number
  likelySpaCatchall: boolean
  /** The alignment exceeded `RESPONSE_DIFF_MAX_TOKENS`; `tokenSimilarity` is then the order-aware shingle multiset. */
  truncated: boolean
}

/** Token-sequence similarity at/above which two 200 HTML responses are treated as the same SPA shell. */
const SPA_CATCHALL_SIMILARITY = 0.85

function isHtml200(side: ResponseDiffSide): boolean {
  return side.status === 200 && (side.mediaType ?? '').includes('html')
}

/** Compare a control response against a variant; flags a likely SPA catch-all shell. */
export function diffResponse(
  control: ResponseDiffSide,
  probe: ResponseDiffSide,
): ResponseDiffSummary {
  const controlBody = control.body ?? ''
  const probeBody = probe.body ?? ''
  const controlTokens = unicodeTokens(controlBody)
  const probeTokens = unicodeTokens(probeBody)
  // Token-free bodies carry no comparable content: only identical bytes are similar.
  const compared =
    controlTokens.length === 0 && probeTokens.length === 0
      ? { similarity: controlBody === probeBody ? 1 : 0, truncated: false }
      : tokenSequenceSimilarity(controlTokens, probeTokens)
  const tokenSimilarity = compared.similarity
  return {
    statusChanged: control.status !== probe.status,
    controlStatus: control.status,
    probeStatus: probe.status,
    mediaTypeChanged: control.mediaType !== probe.mediaType,
    lengthDelta: probeBody.length - controlBody.length,
    tokenSimilarity,
    likelySpaCatchall:
      isHtml200(control) && isHtml200(probe) && tokenSimilarity >= SPA_CATCHALL_SIMILARITY,
    truncated: compared.truncated,
  }
}
