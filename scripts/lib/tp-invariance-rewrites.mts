/**
 * Multi-step semantic-preserving rewrites behind the TP-invariance transforms (`tp-invariance-transforms.mts`):
 * Post-Redirect-Get expansion, consistent small-integer id remapping, URL scheme/host casing, explicit default ports and
 * inert redirect hops. Each mutates an already cloned parity corpus case in place; pure protocol algebra.
 */
import type { CorpusCase, CorpusExchange } from './tp-invariance-replay.mts'
import {
  appendQuery,
  deepMapJson,
  isDigits,
  isRedirect,
  mapJsonBodies,
  parseJsonBody,
  rewritePathnames,
  segmentsOf,
  splitAbsoluteUrl,
  splitPq,
  WRITE_METHODS,
} from './tp-invariance-wire.mts'

export function prgRewrite(c: CorpusCase): void {
  const out: CorpusExchange[] = []
  for (const ex of c.exchanges) {
    if (ex.status !== 201 || !WRITE_METHODS.has(ex.method)) {
      out.push(ex)
      continue
    }
    const { path } = splitPq(ex.pathAndQuery)
    out.push({
      ...ex,
      status: 303,
      body: '',
      responseHeaders: { ...ex.responseHeaders, Location: path },
    })
    const { requestJson: _writeBody, ...readback } = ex
    out.push({ ...readback, id: `${ex.id}_prg`, method: 'GET', status: 200, pathAndQuery: path })
  }
  c.exchanges = out
}

/**
 * Remaps every multi-digit numeric id (path segments, JSON numbers / digit strings, request bodies) through `alloc`
 * (`used` = small ids already on the wire). Ids that also live in an opaque plane this rewrite cannot reach stay put.
 */
function remapNumericIds(c: CorpusCase, alloc: (id: string, used: Set<string>) => string): void {
  const ids = new Set<string>()
  const used = new Set<string>()
  for (const ex of c.exchanges)
    for (const s of segmentsOf(splitPq(ex.pathAndQuery).path))
      if (isDigits(s)) (Number(s) > 20 ? ids : used).add(s)
  const nonJson = c.exchanges.filter(ex => !parseJsonBody(ex.body).ok).map(ex => ex.body)
  const opaque = JSON.stringify([
    c.composite?.v8OracleInput ?? null,
    c.proofReceipt ?? null,
    nonJson,
  ])
  const remap = new Map<string, string>()
  for (const id of ids) if (!opaque.includes(id)) remap.set(id, alloc(id, used))
  if (remap.size === 0) return
  const asJson = (next: string): unknown => (isDigits(next) ? Number(next) : next)
  const leaf = (x: unknown): unknown =>
    typeof x === 'number' && remap.has(String(x))
      ? asJson(remap.get(String(x))!)
      : typeof x === 'string'
        ? (remap.get(x) ?? x)
        : x
  rewritePathnames(c, p =>
    p
      .split('/')
      .map(s => remap.get(s) ?? s)
      .join('/'),
  )
  mapJsonBodies(c, v => deepMapJson(v, leaf))
  for (const ex of c.exchanges)
    if (ex.requestJson !== undefined) ex.requestJson = deepMapJson(ex.requestJson, leaf)
}

/** Remaps multi-digit numeric ids to unused small integers. */
export function smallIntRemap(c: CorpusCase): void {
  let next = 1
  remapNumericIds(c, (_id, used) => {
    while (used.has(String(next))) next++
    return String(next++)
  })
}

/** Remaps multi-digit numeric ids to deterministic canonical UUIDs (`00000000-0000-4000-8000-<id, 12 digits>`). */
export function uuidRemap(c: CorpusCase): void {
  remapNumericIds(c, id => `00000000-0000-4000-8000-${id.padStart(12, '0').slice(-12)}`)
}

export const upperScheme = (u: string): string => {
  const parts = splitAbsoluteUrl(u)
  return parts
    ? `${parts.scheme.toUpperCase()}://${parts.host.toUpperCase()}${parts.port ? `:${parts.port}` : ''}${parts.rest}`
    : u
}

const DEFAULT_PORT: Readonly<Record<string, string>> = { http: '80', https: '443' }
export function togglePort(u: string): string {
  const parts = splitAbsoluteUrl(u)
  const def = parts ? DEFAULT_PORT[parts.scheme.toLowerCase()] : undefined
  if (!parts || def === undefined || (parts.port !== '' && parts.port !== def)) return u
  return `${parts.scheme}://${parts.host}${parts.port === '' ? `:${def}` : ''}${parts.rest}`
}

export function multiHopChain(c: CorpusCase): void {
  const out: CorpusExchange[] = []
  for (const ex of c.exchanges) {
    if (isRedirect(ex)) {
      const { path } = splitPq(ex.pathAndQuery)
      const hop0 = appendQuery(path, 'hop=0')
      out.push({
        ...ex,
        id: `${ex.id}_hop0`,
        pathAndQuery: hop0,
        status: 302,
        body: '',
        responseHeaders: { Location: ex.pathAndQuery },
      })
    }
    out.push(ex)
  }
  c.exchanges = out
}
