/**
 * Fixture responses as the live host records them: raw wire text beside the pre-parsed `responseJson` record
 * (`live-egress.ts` always keeps both). A sealed `EvidenceView` treats a pre-parsed-only record as lossy (C60), so
 * principal-identity fixtures written as bare `responseJson` must carry their wire text to stay observable.
 */
interface ResponseFixture {
  readonly responseJson?: unknown
  readonly responseBody?: string
}

/** `x` with `responseBody` = the JSON text of its `responseJson` when only the pre-parsed record was written. */
export function withWireText<T extends ResponseFixture>(x: T): T {
  if (x.responseJson === undefined || x.responseBody !== undefined) return x
  return { ...x, responseBody: JSON.stringify(x.responseJson) }
}

const isExchangeFixture = (v: unknown): v is ResponseFixture =>
  typeof v === 'object' && v !== null && !Array.isArray(v) && 'exchangeId' in v

/** Every exchange-valued field (single or list) of an oracle input, with its wire text restored. */
export function inputWithWireText<I extends object>(input: I): I {
  const wire = (v: unknown): unknown => (isExchangeFixture(v) ? withWireText(v) : v)
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(input)) out[k] = Array.isArray(v) ? v.map(wire) : wire(v)
  return out as I
}
