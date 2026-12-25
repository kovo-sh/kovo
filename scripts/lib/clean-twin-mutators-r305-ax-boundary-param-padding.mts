/**
 * R3-05 P0 clean-twin mutator Family AX: a multipart probe whose Content-Type repeats `boundary` in a spelling only some
 * servers read as a repeat (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-cwire-w1-k-multi-473b929592fa-p0-5adb8080ab: the kernel's strict header reader trimmed
 * parameter names by space / tab only, so a second `boundary` padded with a no-break space was a distinct unknown
 * parameter and the body was framed by the first one. A server that trims Unicode whitespace and binds the last repeat
 * frames it by the second and serves another, legitimately shared object. The mutant takes a confirming `tenancy_canary`
 * input whose probe is a multipart body under one plain unquoted `boundary`, and on every exchange sending that
 * Content-Type:
 *   - `nbsp_after_name`, `nbsp_before_name`, `vt_after_name`, `bom_after_name`: appends a second `boundary` whose name
 *     carries that padding;
 *   - `nbsp_after_value`: pads the declared boundary value itself, and every delimiter in the body with it.
 * Every mutant must reject: which object the body selects is ambiguous.
 *
 * Replayed through the real kernel in `tests/object-address-planes-boundary-param-padding.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AX_VARIANTS = {
  padMultipartBoundaryParam: [
    'nbsp_after_name',
    'nbsp_before_name',
    'vt_after_name',
    'bom_after_name',
    'nbsp_after_value',
  ],
} as const
export type R305AXMutatorName = keyof typeof R305_AX_VARIANTS
type V = (typeof R305_AX_VARIANTS)['padMultipartBoundaryParam'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const DECLARED = 'multipart/form-data; boundary='
const NBSP = '\u00a0'
const REPEATS: { readonly [K in Exclude<V, 'nbsp_after_value'>]: string } = {
  nbsp_after_name: `; boundary${NBSP}=Inner`,
  nbsp_before_name: `;${NBSP}boundary=Inner`,
  vt_after_name: '; boundary\v=Inner',
  bom_after_name: '; boundary\ufeff=Inner',
}

const contentTypeOf = (ex: Rec): string | null =>
  isRec(ex.requestHeaders) ? str(ex.requestHeaders['content-type']) : null

const padMultipartBoundaryParam =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    const probe = isRec(s.input.probeExchange) ? s.input.probeExchange : null
    const declared = probe === null ? null : contentTypeOf(probe)
    const boundary = declared?.startsWith(DECLARED) ? declared.slice(DECLARED.length) : ''
    if (declared === null || !/^[A-Za-z0-9-]+$/.test(boundary))
      return skip('no multipart probe under one plain boundary')
    return done(
      s,
      patchExchanges(s.input, ex => {
        const body = str(ex.requestBody)
        if (contentTypeOf(ex) !== declared || body === null || !isRec(ex.requestHeaders))
          return null
        const padded = v === 'nbsp_after_value'
        const contentType = `${declared}${padded ? NBSP : REPEATS[v]}`
        return {
          ...ex,
          requestHeaders: { ...ex.requestHeaders, 'content-type': contentType },
          requestBody: padded ? body.replaceAll(`--${boundary}`, `--${boundary}${NBSP}`) : body,
        }
      }),
    )
  }

export const R305_AX_FACTORIES: { readonly [N in R305AXMutatorName]: (v: V) => Mutate } = {
  padMultipartBoundaryParam,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 47,
  variants: R305_AX_VARIANTS,
  factories: R305_AX_FACTORIES,
  families: { padMultipartBoundaryParam: 'r305_ax_boundary_param_padding' },
} as const satisfies ParameterizedMutatorFamily<R305AXMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
