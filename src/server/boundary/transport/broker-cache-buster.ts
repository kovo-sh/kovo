/**
 * Single-use `?_gcb=` cache-buster check of cache probes (split from `broker-http.ts`): a synchronous step of request
 * preparation that runs before anything is sent.
 */
import { cacheBusterValueRegex } from '../../../replay-spec.ts'
import type { BrokerLocalDenialCode } from './broker-denial-codes.ts'

/** Admit one `_gcb` token and record it in `seen`, or refuse through `deny` (which audits, then throws). */
export function admitCacheBuster(input: {
  readonly gcb: string | null
  readonly probeClass: string
  readonly cacheVerify: boolean
  readonly seen: Map<string, { probeClass: string; verifyUsed: boolean }>
  readonly deny: (code: BrokerLocalDenialCode, reason: string) => never
}): void {
  const { gcb, probeClass, cacheVerify, seen: seenGcbTokens } = input
  const deny: (code: BrokerLocalDenialCode, reason: string) => never = input.deny
  if (!gcb || !cacheBusterValueRegex.test(gcb)) {
    deny(
      'cache_buster_missing',
      'Cache probes require a unique ?_gcb=<16-36 hex/uuid> cache-buster query parameter.',
    )
  }
  const seen = seenGcbTokens.get(gcb.toLowerCase())
  if (seen) {
    if (probeClass === 'cache_differential' && cacheVerify && !seen.verifyUsed) {
      seen.verifyUsed = true
    } else {
      deny('cache_buster_reused', 'Reusing an already-used _gcb cache-buster token is forbidden.')
    }
  } else {
    if (seenGcbTokens.size >= 10_000) {
      const oldest = seenGcbTokens.keys().next().value
      if (oldest !== undefined) seenGcbTokens.delete(oldest)
    }
    seenGcbTokens.set(gcb.toLowerCase(), { probeClass, verifyUsed: false })
  }
}
