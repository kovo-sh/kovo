/**
 * What a redirect to a route did beside pointing there, read off its answer:
 * - `session_cookie_issued`: it stored at least one cookie (non-empty, not expired). Which cookie holds a session is never
 *   guessed from its name.
 * - `sign_in_bounce`: it stored none, and the shared wire grammar reads the target as an auth page or an identity
 *   provider's request.
 * - `none`: neither.
 */
export type RedirectEffect = 'sign_in_bounce' | 'session_cookie_issued' | 'none'

/** Where a `3xx` answer points, as `redirectTargetOf` reads it. Types only, so a port may name it without its reader. */
export type RedirectTargetFact =
  | { readonly kind: 'unparsable'; readonly status: number }
  /** An opaque target (`mailto:`, `data:`) has no route: its scheme alone is the fact. */
  | {
      readonly kind: 'opaque'
      readonly status: number
      readonly scheme: string
      readonly carriesValue: boolean
    }
  | {
      readonly kind: 'route'
      readonly status: number
      readonly relation: 'same_origin' | 'cross_origin'
      readonly origin: string
      readonly pathTemplate: string
      /** `?name=token[&...]` a same-origin script entry dispatches on (`''`: none). */
      readonly dispatch: string
      /** Every query parameter's schema name, brackets kept, sorted; never a value. */
      readonly queryKeys: readonly string[]
      /** The target holds a query, or a fragment of `name=value` pairs. */
      readonly carriesValue: boolean
      readonly effect: RedirectEffect
    }
