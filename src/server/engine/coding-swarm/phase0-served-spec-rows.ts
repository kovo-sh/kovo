/**
 * The OpenAPI / Swagger documents Phase-0 runtime discovery fetched from the live origins, as `openapi-routes.jsonl` rows
 * (`seedSharedPlane` writes them before turn 1). Phase-0's `STATIC_COVERAGE_EVENT` names each document's recorded exchange;
 * the stored, hash-verified body is re-read through the ONE served-spec codec (`servedSpecRoutesOf`), so declared param
 * names, body slots and guards survive (the `endpoints` rows Phase-0 persists keep neither). The event is durable: a
 * resumed run, which skips Phase-0, seeds the same rows.
 */
import { z } from 'zod'
import { sealedBodyCompleteText } from '../../core/http/sealed-stored-body.ts'
import { STATIC_COVERAGE_EVENT } from '../../discovery/providers/runtime-spec-discovery.ts'
import type { RouteIRTruncation } from '../../discovery/route-ir/types.ts'
import type { Store } from '../../store.ts'
import type { OpenapiRouteRow } from './seam-surface.ts'
import { servedSpecRoutesOf } from './served-openapi-ops.ts'

const servedSpecHitSchema = z.object({
  origin: z.string(),
  path: z.string(),
  exchangeId: z.string(),
})

/** The document identity of a hit; a run recorded before it was stamped has none (its operations still dedupe). */
const servedSpecDigestSchema = z.object({ bodyDigest: z.string() })

/** One document the primary origin served: its body digest and the mount it declares (`ServedSpecRoutes.mount`). */
export interface Phase0ServedDocument {
  readonly bodyDigest: string
  readonly mount: string | null
}

/** What Phase-0 already read: every served document's rows, and the primary origin's documents. */
export interface Phase0ServedSpecs {
  readonly rows: readonly OpenapiRouteRow[]
  /** Only documents whose rows are in `rows`: one that seeded nothing stays the route ledger's to read. */
  readonly primaryDocuments: readonly Phase0ServedDocument[]
}

/** Why a served document Phase-0 found yields no rows (logged, never silent). */
type UnseededReason = 'exchange_unnamed' | 'exchange_missing' | 'body_incomplete' | 'no_routes'

/**
 * Every Phase-0 served document's rows, attributed to the origin that served it: a row on another origin than
 * `origins[0]` keeps that origin on its template (the served-spec convention). A document that cannot be re-read whole
 * is never partially parsed; it and any codec truncation land in one `surface.phase0_spec_routes` event.
 */
export function phase0ServedSpecsOf(
  storage: Pick<Store, 'client' | 'getExchange' | 'event'>,
  runId: string,
  origins: readonly string[],
): Phase0ServedSpecs {
  const primary = origins[0]
  if (primary === undefined) return { rows: [], primaryDocuments: [] }
  const approved = new Set(origins.map(o => new URL(o).origin))
  const primaryOrigin = new URL(primary).origin
  const events = storage.client
    .prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY id`)
    .all(runId, STATIC_COVERAGE_EVENT) as { detail: string }[]
  const rows: OpenapiRouteRow[] = []
  const primaryDocuments: Phase0ServedDocument[] = []
  const truncated: RouteIRTruncation[] = []
  const unseeded: { readonly reason: UnseededReason; readonly path: string | null }[] = []
  for (const event of events) {
    const { specs } = z.object({ specs: z.array(z.unknown()) }).parse(JSON.parse(event.detail))
    for (const spec of specs) {
      const hit = servedSpecHitSchema.safeParse(spec)
      if (!hit.success) {
        unseeded.push({ reason: 'exchange_unnamed', path: null })
        continue
      }
      const { origin, path, exchangeId } = hit.data
      const served = new URL(origin).origin
      if (!approved.has(served)) continue
      const body = storedBodyOf(storage, runId, exchangeId)
      if (body.kind === 'unreadable') {
        unseeded.push({ reason: body.reason, path })
        continue
      }
      const ir = servedSpecRoutesOf(body.text, new URL(path, served).href, served, approved)
      truncated.push(...ir.truncated)
      if (ir.rows.length === 0) unseeded.push({ reason: 'no_routes', path })
      const stamped = servedSpecDigestSchema.safeParse(spec)
      if (ir.rows.length > 0 && served === primaryOrigin && stamped.success)
        primaryDocuments.push({ bodyDigest: stamped.data.bodyDigest, mount: ir.mount })
      for (const { row } of ir.rows) {
        const absolute = row.pathTemplate.startsWith('/')
          ? `${served}${row.pathTemplate}`
          : row.pathTemplate
        const pathTemplate = absolute.startsWith(`${primaryOrigin}/`)
          ? absolute.slice(primaryOrigin.length)
          : absolute
        rows.push({ ...row, opKey: `http:${row.method} ${pathTemplate}`, pathTemplate })
      }
    }
  }
  if (truncated.length > 0 || unseeded.length > 0)
    storage.event(
      runId,
      'surface.phase0_spec_routes',
      'Phase-0 served spec route seeding was partial.',
      { truncated, unseeded },
    )
  return { rows, primaryDocuments }
}

type StoredSpecBody =
  | { readonly kind: 'complete'; readonly text: string }
  | { readonly kind: 'unreadable'; readonly reason: 'exchange_missing' | 'body_incomplete' }

function storedBodyOf(
  storage: Pick<Store, 'getExchange'>,
  runId: string,
  exchangeId: string,
): StoredSpecBody {
  let exchange: ReturnType<Store['getExchange']>
  try {
    exchange = storage.getExchange(runId, exchangeId)
  } catch {
    return { kind: 'unreadable', reason: 'exchange_missing' } // pruned: reported by the caller's event
  }
  const text = sealedBodyCompleteText(exchange.sealedBody)
  return text === null
    ? { kind: 'unreadable', reason: 'body_incomplete' }
    : { kind: 'complete', text }
}
