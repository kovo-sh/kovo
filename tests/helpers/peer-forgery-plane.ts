/**
 * Gap 2A H1 fixture (`session_capability` custody, `src/server/kernel/causal/principal-echo.ts`): a synthetic ledger's
 * third-tenant peer `403` of an unsafe write counts only beside that peer's own served write of the same method on
 * its own object (one path segment substituted) on the control's exact header plane. The production host only cites a
 * peer control it armed on that custody (`prove-forgery-plane-custody.ts`); synthetic TP ledgers append it here.
 */
import { isSafeMethod } from '../../src/server/core/http/method-semantics.ts'

interface LedgerRow {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
  readonly status?: number | null
  readonly pathAndQuery?: string | null
  readonly timestampMs?: number | null
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
}

/** `path` with its last non-empty segment replaced by `own` (query kept). */
export function ownObjectPath(pathAndQuery: string, own = 'peer-own-1'): string {
  const q = pathAndQuery.indexOf('?')
  const [path, query] =
    q < 0 ? [pathAndQuery, ''] : [pathAndQuery.slice(0, q), pathAndQuery.slice(q)]
  const segs = path.split('/')
  let at = segs.length - 1
  while (at > 0 && segs[at] === '') at--
  segs[at] = own
  return `${segs.join('/')}${query}`
}

/**
 * Appends, after every row, each `403`-refused unsafe-method request principal's served self-success
 * (`zz-own-<id>`: sorts after every fixture id): the same request (headers, body) on its own object. `ids`: only those control rows (default every such row).
 */
export function withPeerSelfSuccess<T extends LedgerRow>(
  ledger: readonly T[],
  ids?: readonly string[],
): T[] {
  const out: T[] = [...ledger]
  let seq = Math.max(0, ...ledger.map(r => r.seq))
  let order = Math.max(0, ...ledger.flatMap(r => [r.sentOrder ?? 0, r.doneOrder ?? 0]))
  let ts = Math.max(0, ...ledger.map(r => r.timestampMs ?? 0))
  for (const r of ledger) {
    if (r.status !== 403 || isSafeMethod(r.method)) continue
    if (ids !== undefined && !ids.includes(r.exchangeId)) continue
    const { responseJson: _drop, ...rest } = r as T & { readonly responseJson?: unknown }
    const pathAndQuery = ownObjectPath(r.pathAndQuery ?? '/')
    // A host-recorded exchange also carries its path and raw URL (kept consistent with `pathAndQuery`).
    const recorded = r as T & {
      readonly path?: string
      readonly rawRequestUrl?: string
      readonly origin?: string
    }
    const own = {
      ...rest,
      exchangeId: `zz-own-${r.exchangeId}`,
      seq: ++seq,
      pathAndQuery,
      ...(recorded.path === undefined ? {} : { path: pathAndQuery.split('?')[0] }),
      ...(recorded.rawRequestUrl === undefined
        ? {}
        : { rawRequestUrl: `${recorded.origin ?? ''}${pathAndQuery}` }),
      status: 200,
      responseHeaders: { ...r.responseHeaders, 'content-type': 'application/json' },
      responseBody: '{"id":"peer-own-1"}',
      ...(r.timestampMs == null ? {} : { timestampMs: (ts += 1000) }),
      ...(r.sentOrder == null ? {} : { sentOrder: ++order, doneOrder: ++order }),
    }
    out.push(own as unknown as T)
  }
  return out
}
