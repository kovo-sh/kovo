/** Reads of the run's append-only browser `wire-index.jsonl`: the unread tail and one line's request facts. */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs'
import { effectiveMethodOf } from '../../core/http/request-dispatch-identity.ts'

const recordOf = (v: unknown): Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null ? (v as Readonly<Record<string, unknown>>) : {}

/** One wire-index line's request facts (`WireIndexRecord` subset); `null` when `method` / `url` are not strings. */
export function wireIndexFrameOf(rec: unknown): {
  /** The effective method (`effectiveMethodOf`), as the hop tap keys the same request. */
  readonly method: string
  readonly url: string
  /** The codec-decoded `METHOD path[#protocol-op]` the capture stamped (`null`: none recorded). */
  readonly operationKey: string | null
  readonly persona: string | null
  readonly status: number | null
  readonly visit: string | null
  readonly line: number | null
} | null {
  if (typeof rec !== 'object' || rec === null) return null
  const r = rec as Readonly<Record<string, unknown>>
  if (typeof r.method !== 'string' || typeof r.url !== 'string') return null
  const { preview } = recordOf(r.requestBody)
  const headers = Object.fromEntries(
    Object.entries(recordOf(r.requestHeaders)).flatMap(([k, v]) =>
      typeof v === 'string' ? [[k, v]] : [],
    ),
  )
  const body = typeof preview === 'string' ? preview : null
  return {
    method: effectiveMethodOf({ method: r.method, url: r.url, headers, body }),
    url: r.url,
    operationKey: typeof r.operationKey === 'string' ? r.operationKey : null,
    persona: typeof r.persona === 'string' ? r.persona : null,
    status: typeof r.status === 'number' ? r.status : null,
    visit: typeof r.visit === 'string' && r.visit.trim() !== '' ? r.visit : null,
    line: typeof r.line === 'number' && Number.isInteger(r.line) && r.line > 0 ? r.line : null,
  }
}

/** The bytes of `file` from `offset` to its size at open time. */
export function readFrom(file: string, offset: number): Buffer {
  const fd = openSync(file, 'r')
  try {
    const buf = Buffer.alloc(Math.max(0, fstatSync(fd).size - offset))
    let filled = 0
    while (filled < buf.length) {
      const n = readSync(fd, buf, filled, buf.length - filled, offset + filled)
      if (n === 0) break
      filled += n
    }
    return buf.subarray(0, filled)
  } finally {
    closeSync(fd)
  }
}

/** An `ENOENT`: the wire index has no frames yet. */
export const isMissingFile = (err: unknown): boolean =>
  typeof err === 'object' && err !== null && 'code' in err && err.code === 'ENOENT'
