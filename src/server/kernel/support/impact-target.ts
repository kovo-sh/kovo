/**
 * DJ-BL4 S1 pure leaf: the exact request-target reader (`normalizedReadTarget`, `sameReadTarget`) and the impact-step
 * shape the binders read, moved verbatim out of `invariants/impact-step-binding.ts` (which re-exports them) so the proof
 * kernel reads them without importing an invariant module. Zero imports.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
export interface BindingStep {
  readonly method: string
  readonly route?: string
  readonly pathAndQuery?: string
  readonly status: number | null
  readonly actor: { readonly handle: string | null }
  readonly requestJson?: unknown
  readonly requestBody?: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly body?: string
}
type TargetView = Pick<BindingStep, 'route' | 'pathAndQuery'>

/**
 * Exact request target: pathname without trailing slashes plus the key-sorted query. Every decoded pair is re-encoded
 * (`encodeURIComponent`), so a value carrying `&` / `=` (`?id=7%26scope%3Dorg`, ONE pair) never re-joins into the
 * two-pair target `?id=7&scope=org` (QA lossy-identity-keys).
 */
export function normalizedReadTarget(step: TargetView): string {
  const raw = (step.pathAndQuery ?? step.route ?? '').trim()
  if (!raw) return ''
  try {
    const url = new URL(raw, 'http://kovo.invalid')
    const pathname = url.pathname.replace(/\/+$/, '') || '/'
    const query = [...url.searchParams.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
      .join('&')
    return query ? `${pathname}?${query}` : pathname
  } catch {
    return raw.replace(/\/+$/, '')
  }
}

export function sameReadTarget(a: TargetView, b: TargetView): boolean {
  const left = normalizedReadTarget(a)
  return left !== '' && left === normalizedReadTarget(b)
}
