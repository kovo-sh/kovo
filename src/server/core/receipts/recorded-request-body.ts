/**
 * The one reading of a recorded exchange's request body: the wire text when the host kept it, else a lossless rendering of
 * the decoded record. No kernel import: the evidence seal (`kernel/evidence-view/seal.ts`) reads bodies here.
 */
import type { HeaderMap } from '../http/rfc-transport-headers.ts'

/** True when a host carrier holds no request body region (request line, optionally the exact header block). */
function carrierBodyless(carrier: string | undefined, headers: HeaderMap): boolean {
  const lines = carrier?.split('\n') ?? []
  if (lines.length <= 1) return true
  const rest = lines.slice(1).join('\n'),
    h = Object.entries(headers ?? {})
  return (
    h.length > 0 &&
    (rest === JSON.stringify(headers) || rest === h.map(([k, v]) => `${k}: ${v}`).join('\n'))
  )
}

/**
 * BH62: the recorded request body of a host entry (`''` when none was recorded). `requestBody` keeps the unfolded wire
 * text beside `requestJson` (BH67). `null` (never binds): a body recorded only in the host carrier (no decoded field
 * to compare here), or decoded JSON that may have lost wire identity (an integer past 2^53 or a non-finite number
 * re-serializes to another object's bytes). The text is custody, verbatim: a digest-only leaf keeps its sealed
 * stand-in spelling, so a reader of its CONTENT (a token search, a decode, a walk) reads it through
 * `observedCustodyText` (`body-observation.ts`, c60-9eb05ce9a4: `null` when any leaf was only hashed; recorded bytes
 * read verbatim), never the stand-in as sent text.
 */
export function stepRequestBody(e: {
  readonly carrierText?: string
  readonly step: {
    readonly requestJson?: unknown
    readonly requestBody?: string | null
    readonly requestHeaders?: Readonly<Record<string, string>> | null
  }
}): string | null {
  const s = e.step
  if (typeof s.requestBody === 'string') return s.requestBody
  if (typeof s.requestJson === 'string') return s.requestJson.trim()
  if (s.requestJson == null) return carrierBodyless(e.carrierText, s.requestHeaders) ? '' : null
  let lossy = false
  try {
    const raw = JSON.stringify(s.requestJson, (_k, v: unknown) => {
      if (
        typeof v === 'number' &&
        !Number.isSafeInteger(v) &&
        (Number.isInteger(v) || !Number.isFinite(v))
      )
        lossy = true
      return v
    })
    return lossy || raw === undefined ? null : raw
  } catch {
    return null // an unserializable body never binds
  }
}

/** The recorded body field as the host stored it (wire text, else the decoded record): a veto input, never a credit. */
export const recordedBodyField = (e: {
  readonly step: { readonly requestJson?: unknown; readonly requestBody?: string | null }
}): unknown => e.step.requestBody ?? e.step.requestJson
