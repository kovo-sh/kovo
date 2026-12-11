/**
 * Neutral, protocol-agnostic HTTP header reads shared by every wire codec and the Flight classifier.
 * Pure, synchronous, zero I/O, zero dependencies (kernel-reachable).
 */

export type HeaderBag = Readonly<Record<string, string>> | null | undefined

/** Shared case-insensitive header read (`''` when absent). */
export function headerCI(headers: HeaderBag, name: string): string {
  const want = name.toLowerCase()
  for (const [k, v] of Object.entries(headers ?? {}))
    if (k.trim().toLowerCase() === want && typeof v === 'string') return v.trim()
  return ''
}

/** Shared media-type rule: `content-type` is exactly `type` (parameters and case ignored). */
export function hasMediaType(headers: HeaderBag, type: string): boolean {
  return (headerCI(headers, 'content-type').split(';')[0] ?? '').trim().toLowerCase() === type
}
