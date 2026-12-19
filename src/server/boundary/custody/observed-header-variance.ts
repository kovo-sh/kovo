/**
 * Value-variance admission for browser-/target-observed headers (no header-name wordlist). A header value captured by
 * a browser is credential material when it differs across personas or across session generations on the same origin
 * (a per-user API key, a rotated subscription token); a value every persona and generation shares (`x-app-name:
 * dashboard`) is application constant text and stays readable. Observations accumulate for the lifetime of one needle
 * builder (one keyring build), so the comparison spans every persona and every generation that builder was fed.
 */

/** One observed header value awaiting the variance verdict, with the placeholder of the persona that sent it. */
export interface ObservedHeaderValue {
  readonly placeholder: string
  readonly value: string
}

export interface ObservedHeaderVariance {
  /** Record one observed header; `scope` is the origin it was observed on (`''` = bundle-wide default headers). */
  observe(scope: string, headerName: string, value: string, placeholder: string): void
  /** Every observation whose (scope, lowercased header name) carried two or more distinct trimmed values. */
  varying(): ObservedHeaderValue[]
}

export function createObservedHeaderVariance(): ObservedHeaderVariance {
  const byKey = new Map<string, Map<string, Set<string>>>()
  return {
    observe(scope, headerName, value, placeholder) {
      const trimmed = value.trim()
      if (!trimmed) return
      const key = `${scope}\0${headerName.trim().toLowerCase()}`
      const values = byKey.get(key) ?? new Map<string, Set<string>>()
      byKey.set(key, values)
      const placeholders = values.get(trimmed) ?? new Set<string>()
      values.set(trimmed, placeholders)
      placeholders.add(placeholder)
    },
    varying() {
      const out: ObservedHeaderValue[] = []
      for (const values of byKey.values()) {
        if (values.size < 2) continue
        for (const [value, placeholders] of values) {
          for (const placeholder of placeholders) out.push({ placeholder, value })
        }
      }
      return out
    },
  }
}
