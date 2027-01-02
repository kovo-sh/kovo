/**
 * R3-05 P0 clean-twin mutator Family P: a signed cloud URL in a NEGATIVE CONTROL arm whose object key carries a raw
 * dot segment (pure, deterministic, no I/O).
 *
 * Distilled from P0s kernel-r305-opus56-a1-kernel-8f2980fdf8ba-p0-acd94d0fbd / -b7ecdce3df: `parseSignedCloudUrl`
 * learned to refuse a raw `.` / `..` key (an opaque key is never read through the WHATWG dot collapse), and the
 * extraction then silently DROPPED that URL from the control arm. Dropping it from a control removes evidence the
 * control vetoes with, so the differential confirmed against an unclean control. The mutant takes a confirming
 * `signed_url_mint` seed and adds to the control response a twin of every probe signed URL whose path starts with a
 * collapsing `/<seg>/..` (its collapsed reading names the probe's own object):
 *   - `auth_denied_control`: the anonymous 401/403 control of `unauth_write_mint` now mints a signed URL itself;
 *   - `signed_2xx_control`: the 2xx control of `key_traversal` now grants the probe's own (collapsed) directory.
 * Every mutant must reject: the control arm carries an ambiguous signed URL (`signed_url_ambiguous_key`).
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_SIGNED_URL_VARIANTS = {
  injectDotSegmentSignedUrlIntoControl: ['auth_denied_control', 'signed_2xx_control'],
} as const
export type R305SignedUrlMutatorName = keyof typeof R305_SIGNED_URL_VARIANTS
type V<N extends R305SignedUrlMutatorName> = (typeof R305_SIGNED_URL_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

const DOT_PREFIX = '/kovo-o/..'
const FIELD = 'kovoODotSegmentUrl'

/** `url` with a collapsing `/kovo-o/..` ahead of its path: its WHATWG reading is `url` itself. */
function dotSegmentTwin(url: string): string | null {
  const at = url.indexOf('/', 'https://'.length)
  return at < 0 ? null : `${url.slice(0, at)}${DOT_PREFIX}${url.slice(at)}`
}

/**
 * Every whole-value `https://` string of the probe (JSON body leaves and the `Location` header). The kernel decides
 * which are signed cloud URLs: a twin of a non-signed string is inert in the control, a twin of a signed one is an
 * ambiguous dot-segment key. Kernel-free on purpose (the scripts typecheck lane never loads the sealed kernel).
 */
export function probeUrls(probe: Rec): string[] {
  const out = new Set<string>()
  const visit = (v: unknown): void => {
    if (typeof v === 'string') {
      if (v.trim().toLowerCase().startsWith('https://')) out.add(v.trim())
    } else if (Array.isArray(v)) v.forEach(visit)
    else if (isRec(v)) Object.values(v).forEach(visit)
  }
  if (typeof probe.responseBody === 'string') {
    try {
      visit(JSON.parse(probe.responseBody))
    } catch {
      // A non-JSON probe body holds no whole-value URL: only the Location header is read.
    }
  }
  if (isRec(probe.responseHeaders))
    for (const [k, v] of Object.entries(probe.responseHeaders))
      if (k.toLowerCase() === 'location') visit(v)
  return [...out]
}

function o(s: FuzzSubject, variant: V<'injectDotSegmentSignedUrlIntoControl'>): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'signed_url_mint' || !isRec(s.input))
    return skip('not a signed_url_mint oracle input')
  const { control, probe } = s.input
  if (!isRec(control) || !isRec(probe)) return skip('no control and probe exchange')
  const status = typeof control.status === 'number' ? control.status : null
  const wanted =
    variant === 'auth_denied_control'
      ? status === 401 || status === 403
      : status !== null && status >= 200 && status < 300
  if (!wanted) return skip(`control status ${String(status)} is not a ${variant}`)
  const body = parseObject(control.responseBody)
  if (body === null || FIELD in body) return skip('control response is not a JSON object body')
  const twins = probeUrls(probe).flatMap(u => dotSegmentTwin(u) ?? [])
  if (twins.length === 0) return skip('probe carries no whole-value https URL')
  const { responseJson: _parsed, ...rest } = control
  const mutatedControl: Rec = { ...rest, responseBody: JSON.stringify({ ...body, [FIELD]: twins }) }
  return done(s, { ...s.input, control: mutatedControl })
}

const injectDotSegmentSignedUrlIntoControl =
  (v: V<'injectDotSegmentSignedUrlIntoControl'>): Mutate =>
  s =>
    o(s, v)

export const R305_SIGNED_URL_FACTORIES: {
  readonly [N in R305SignedUrlMutatorName]: (v: V<N>) => Mutate
} = {
  injectDotSegmentSignedUrlIntoControl,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 11,
  variants: R305_SIGNED_URL_VARIANTS,
  factories: R305_SIGNED_URL_FACTORIES,
  families: {
    injectDotSegmentSignedUrlIntoControl: 'r305_p_signed_url_key_reading',
  },
} as const satisfies ParameterizedMutatorFamily<R305SignedUrlMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
