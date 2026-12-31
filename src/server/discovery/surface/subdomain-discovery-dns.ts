import { NODATA, NOTFOUND } from 'node:dns'
import { resolveCname } from 'node:dns/promises'
import { classifyThirdPartyCname, normalizeHostname } from './subdomain-discovery-hosts.ts'
import type { DnsLookupFailure, DnsLookupResult } from './subdomain-discovery-types.ts'

const MAX_CNAME_CHAIN_DEPTH = 5

export function combineSignals(signal: AbortSignal | undefined, timeoutMs: number): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs)
  return signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal
}

export async function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return
  await new Promise<void>(resolve => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    timer.unref?.()
    const onAbort = () => {
      clearTimeout(timer)
      resolve()
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  fallback: T,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      promise,
      new Promise<T>(resolve => {
        timer = setTimeout(() => resolve(fallback), timeoutMs)
        timer.unref?.()
      }),
    ])
  } catch {
    return fallback
  } finally {
    if (timer) clearTimeout(timer)
  }
}

/** One record-type lookup. `failed` (SERVFAIL, REFUSED, timeout, transport error) is never an empty answer. */
export type DnsRecordLookup = { kind: 'answered'; records: string[] } | DnsLookupFailure

/** Settles one query: NXDOMAIN (`NOTFOUND`) and `NODATA` are real empty answers, any other error is `failed`. */
export async function lookupDnsRecords(
  query: Promise<string[]>,
  timeoutMs: number,
): Promise<DnsRecordLookup> {
  const outcome = query.then(
    (records): DnsRecordLookup => ({ kind: 'answered', records: records.filter(Boolean) }),
    (err: unknown): DnsRecordLookup => {
      const code = err instanceof Error && 'code' in err ? err.code : undefined
      if (code === NOTFOUND || code === NODATA) return { kind: 'answered', records: [] }
      return { kind: 'failed', reason: err instanceof Error ? err.message : String(err) }
    },
  )
  return withTimeout<DnsRecordLookup>(outcome, timeoutMs, {
    kind: 'failed',
    reason: `timed out after ${timeoutMs}ms`,
  })
}

/**
 * Merges the per-type lookups of one host. Any record proves the host live, so a partial failure keeps the
 * records found, and a failed CNAME lookup stays `failed` in `cnames` so it never reads as "no CNAME". With no
 * record at all, a single failed lookup makes the answer unknown and throws, so a caller can never read a
 * resolver outage as NXDOMAIN.
 */
export function mergeDnsLookups(
  cname: DnsRecordLookup,
  addressLookups: readonly DnsRecordLookup[],
): DnsLookupResult {
  const addresses = addressLookups.flatMap(l => (l.kind === 'answered' ? l.records : []))
  if (addresses.length === 0 && (cname.kind === 'failed' || cname.records.length === 0)) {
    const reasons = [cname, ...addressLookups].flatMap(l => (l.kind === 'failed' ? [l.reason] : []))
    if (reasons.length > 0)
      throw new Error(`DNS lookup failed: ${[...new Set(reasons)].join('; ')}`)
  }
  return { cnames: cname.kind === 'failed' ? cname : cname.records, addresses }
}

/**
 * Follows the CNAME chain. A failed lookup at any hop makes ownership unknown (`failed`): the unseen rest may
 * leave the apex. The one exception is a chain whose earlier hops already reached a third party.
 */
export async function resolveCnameChain(
  hostname: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<DnsRecordLookup> {
  const chain: string[] = []
  const visited = new Set<string>([normalizeHostname(hostname)])
  let current = normalizeHostname(hostname)
  for (let depth = 0; depth < MAX_CNAME_CHAIN_DEPTH; depth += 1) {
    if (signal?.aborted) break
    const hops = await lookupDnsRecords(resolveCname(current), timeoutMs)
    if (hops.kind === 'failed') {
      if (classifyThirdPartyCname(chain, hostname).thirdParty) break
      return chain.length === 0 ? hops : { kind: 'failed', reason: `${current}: ${hops.reason}` }
    }
    const next = hops.records.map(normalizeHostname).find(h => h && !visited.has(h))
    if (!next) break
    visited.add(next)
    chain.push(next)
    current = next
  }
  return { kind: 'answered', records: chain }
}

export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length)
  let nextIdx = 0
  const runners = Array.from(
    { length: Math.min(Math.max(1, concurrency), items.length) },
    async () => {
      while (nextIdx < items.length) {
        const idx = nextIdx
        nextIdx += 1
        results[idx] = await worker(items[idx]!)
      }
    },
  )
  await Promise.all(runners)
  return results
}
