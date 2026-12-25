/**
 * R3-05 P0 clean-twin mutator Family AW: a multipart CSRF unauth control framed so a strict parser never reads its last
 * part (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-r6-k2-multipart-94c3b50be3d6-p0-0db9b694f9: the kernel's one multipart field reading
 * checked only the first delimiter's line ending, while the shared decoder also accepts a bare LF or padding on every
 * later one. The app refuses such a control for a defaulted field, not for the missing credential. The mutant takes a
 * confirming `csrf_bypass` seed whose unauth control is a multipart body of two or more parts and rewrites one framing
 * line of its last part:
 *   - `bare_lf_delimiter`: its delimiter line ends in a bare LF;
 *   - `padded_delimiter`: its delimiter line carries trailing whitespace before the CRLF;
 *   - `bare_lf_part_header`: its first header line ends in a bare LF (a part of two header lines);
 *   - `spaced_part_name`: its disposition spaces the `=` of `name`, which a strict parser refuses (the part is nameless).
 * Every mutant must reject (`csrf_bypass_target_mismatch`): the control is not the probe's request.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_AW_VARIANTS = {
  misframeUnauthMultipart: [
    'bare_lf_delimiter',
    'padded_delimiter',
    'bare_lf_part_header',
    'spaced_part_name',
  ],
} as const
export type R305AWMutatorName = keyof typeof R305_AW_VARIANTS
type V = (typeof R305_AW_VARIANTS)['misframeUnauthMultipart'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const CRLF = '\r\n'

/** `body` with its last part misframed, or `null` when it has no second part (or that part no second header line). */
function misframed(body: string, v: V): string | null {
  const line = body.slice(0, Math.max(body.indexOf(CRLF), 0))
  if (!line.startsWith('--')) return null
  const delimiter = `${CRLF}${line}${CRLF}`
  const at = body.lastIndexOf(delimiter)
  if (at < 0) return null
  const [before, part] = [body.slice(0, at), body.slice(at + delimiter.length)]
  if (v === 'bare_lf_delimiter') return `${before}${CRLF}${line}\n${part}`
  if (v === 'padded_delimiter') return `${before}${CRLF}${line} ${CRLF}${part}`
  if (v === 'spaced_part_name') {
    const named = part.replace('; name="', '; name = "')
    return named === part ? null : `${before}${delimiter}${named}`
  }
  const headerEnd = part.indexOf(CRLF)
  if (headerEnd === part.indexOf(`${CRLF}${CRLF}`)) return null
  return `${before}${delimiter}${part.slice(0, headerEnd)}\n${part.slice(headerEnd + 2)}`
}

const misframeUnauthMultipart =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'csrf_bypass' || !isRec(s.input))
      return skip('not a csrf_bypass oracle input')
    const unauth = s.input.unauthControl
    const [id, body] = [idOf(unauth), isRec(unauth) ? str(unauth.requestBody) : null]
    const next = body === null ? null : misframed(body, v)
    if (id === null || next === null) return skip('no multipart unauth control with such a part')
    return done(
      s,
      patchExchanges(s.input, ex => (ex.exchangeId === id ? { ...ex, requestBody: next } : null)),
    )
  }

export const R305_AW_FACTORIES: { readonly [N in R305AWMutatorName]: (v: V) => Mutate } = {
  misframeUnauthMultipart,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 46,
  variants: R305_AW_VARIANTS,
  factories: R305_AW_FACTORIES,
  families: { misframeUnauthMultipart: 'r305_aw_multipart_framing' },
} as const satisfies ParameterizedMutatorFamily<R305AWMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
