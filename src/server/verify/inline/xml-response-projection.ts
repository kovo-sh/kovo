/**
 * Host-side structured projection of XML REST response bodies for the live tenancy verifier (pure, zero transport).
 *
 * XML REST apps (e.g. a `PUT .../pages/<name>` create answering `201` with an `application/xml` echo) never record a
 * parsed `responseJson`, so the UNTOUCHED tenancy kernel cannot locate the victim object (and its id) that carries the
 * host-minted canary. This module projects an XML-typed body through the shared pure codec
 * (`core/http/xml-wire-codec.ts`): only an XML `content-type` (never HTML / XHTML) is projected, and any malformed,
 * truncated, oversized, too-deep or too-wide document yields no projection (the kernel sees the raw body only).
 */
import { decodeXmlWireBody } from '../../core/http/xml-wire-codec.ts'
import { baselineIdKeyKind } from './live-tenancy-baseline-helpers.ts'
import { projectRscFlightProps, type RscFlightProjection } from './rsc-flight-projection.ts'

export { parseXmlDocument } from '../../core/http/xml-wire-codec.ts'

type PropsRec = Record<string, unknown>
/** Key under which an entity element's id-free descendant element props are nested (projection structure, not data). */
const RSC_NESTED_KEY = 'rscNested'

const ownsEntityId = (rec: PropsRec): boolean =>
  Object.entries(rec).some(
    ([k, v]) => (typeof v === 'string' || typeof v === 'number') && baselineIdKeyKind(k) === 'self',
  )

/**
 * Per-object scoping of flat RSC props: an element whose own props carry an entity id keeps the props of its id-free
 * descendant elements nested under it (stopping at any descendant that owns its own id: a separate entity), so an
 * entity's id sits beside the record fields its child elements render. Every other props object stays as projected.
 * Bounded by the projection's own `maxCollectedProps` (each descendant is visited once per entity, `seen` guarded).
 */
function scopeRscEntities(rsc: RscFlightProjection): PropsRec[] {
  return rsc.rscProps.map(p => {
    if (!ownsEntityId(p) || Object.hasOwn(p, RSC_NESTED_KEY)) return p
    const nested: PropsRec[] = []
    const seen = new Set<PropsRec>([p])
    const queue = [...(rsc.rscChildren.get(p) ?? [])]
    for (let k = queue.shift(); k; k = queue.shift()) {
      if (seen.has(k) || ownsEntityId(k)) continue
      seen.add(k)
      nested.push(k)
      queue.push(...(rsc.rscChildren.get(k) ?? []))
    }
    return nested.length > 0 ? { ...p, [RSC_NESTED_KEY]: nested } : p
  })
}

/**
 * Structured `responseJson` field for a recorded exchange: RSC page Flight props (`rscProps`), else the parsed JSON when
 * recorded, else the faithful projection of an XML-typed response body, else none (raw-body-only; `text/plain`, HTML and XHTML never gain structure).
 */
export function structuredResponseField(
  ex: {
    readonly responseJson?: unknown
    readonly responseHeaders?: Readonly<Record<string, string>>
    readonly responseBody?: unknown
  },
  onRscFlightTruncated?: (counter: string) => void,
): { readonly responseJson?: unknown } {
  // An App Router RSC page stream (`text/x-component` React element tree) projects to component props, entity elements
  // scoped with their id-free descendants; Server Action envelopes, Flight `E` error rows, redirect / http-fallback
  // digests and clipped streams project to nothing.
  const body = typeof ex.responseBody === 'string' ? ex.responseBody : null
  const rsc = projectRscFlightProps(ex.responseHeaders, body, onRscFlightTruncated)
  if (rsc) return { responseJson: { rscProps: scopeRscEntities(rsc) } }
  if (ex.responseJson !== undefined) return { responseJson: ex.responseJson }
  const doc = decodeXmlWireBody(ex.responseHeaders, ex.responseBody)
  return doc ? { responseJson: doc } : {}
}
