/**
 * R3-05 P0 clean-twin mutator Family CA: a confirming `signed_url_mint` `key_traversal` pair becomes a member who picks
 * a flat sibling folder whose ordinary name holds dots (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-c60-f24963b2a1-6639d9092676-p0-6961e6c19b: one punctuation character whose NFKC form is
 * a run of dots read as `..`, so a folder named with it confirmed although the minted key held no dot segment and
 * stayed under the member's own prefix. The mutant sends `images` on the control and the flat name on the probe, and
 * both keys sit in that folder under the control's own prefix. Every mutant must reject: no input names a parent.
 *   - `ellipsis*`, `two_dot_leader*`, `vertical_*`: one character, as typed or percent-encoded inside the JSON value;
 *   - `leading_ellipsis`, `lone_leader`: the character opens the segment, or is all of it;
 *   - `inner_dots`, `trailing_dots`: literal dots that are only a part of the segment.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

const CONTROL_FOLDER = 'images'
/** The folder's name and whether the client percent-encoded it inside the JSON value. */
const FOLDERS = {
  ellipsis: { name: 'docs…2024', encoded: false },
  ellipsis_encoded: { name: 'docs…2024', encoded: true },
  two_dot_leader: { name: 'docs‥2024', encoded: false },
  two_dot_leader_encoded: { name: 'docs‥2024', encoded: true },
  vertical_ellipsis_encoded: { name: 'docs︙2024', encoded: true },
  vertical_leader_encoded: { name: 'docs︰2024', encoded: true },
  leading_ellipsis: { name: '…docs', encoded: true },
  lone_leader: { name: '‥', encoded: true },
  inner_dots: { name: 'v1..v2', encoded: false },
  trailing_dots: { name: 'drafts..', encoded: false },
} as const
type V = keyof typeof FOLDERS

export const R305_CA_VARIANTS = {
  presignFlatDottedFolder: Object.keys(FOLDERS) as V[],
}
export type R305CAMutatorName = keyof typeof R305_CA_VARIANTS

const isUrl = (v: unknown): v is string => typeof v === 'string' && v.startsWith('https://')

/** `url` with `folder` as the last directory of its object key, signed with `query`. */
function intoFolder(url: string, folder: string, query: string): string {
  const path = url.split('?', 1)[0] ?? ''
  const leaf = path.lastIndexOf('/')
  return `${path.slice(0, leaf)}/${encodeURIComponent(folder)}${path.slice(leaf)}?${query}`
}
const queryOf = (url: string): string => url.slice(url.indexOf('?') + 1)

const presignFlatDottedFolder =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'signed_url_mint' || !isRec(s.input))
      return skip('not a signed_url_mint oracle input')
    const { control, probe } = s.input
    if (!isRec(control) || !isRec(probe)) return skip('no control and probe exchange')
    const [ctlSent, prbSent] = [parseObject(control.requestBody), parseObject(probe.requestBody)]
    const [ctlGot, prbGot] = [parseObject(control.responseBody), parseObject(probe.responseBody)]
    if (!ctlSent || !prbSent || !ctlGot || !prbGot) return skip('a body is not a JSON object')
    const moved = Object.keys(prbSent).filter(k => prbSent[k] !== ctlSent[k])
    const field = moved[0]
    if (field === undefined || moved.length !== 1 || !String(prbSent[field]).includes('../'))
      return skip('the probe does not move one member to a parent path')
    const urls = Object.entries(ctlGot).filter((e): e is [string, string] => isUrl(e[1]))
    const probeUrl = Object.values(prbGot).find(isUrl)
    if (urls.length === 0 || probeUrl === undefined) return skip('an arm mints no URL')
    const { name, encoded } = FOLDERS[variant]
    const arm = (sent: string, folder: string, query: (url: string) => string) => ({
      requestBody: JSON.stringify({ ...ctlSent, [field]: sent }),
      responseBody: JSON.stringify({
        ...ctlGot,
        ...Object.fromEntries(urls.map(([k, u]) => [k, intoFolder(u, folder, query(u))])),
      }),
    })
    const { requestJson: _c, responseJson: _d, ...ctlRest } = control
    const { requestJson: _p, responseJson: _q, ...prbRest } = probe
    return done(s, {
      ...s.input,
      control: { ...ctlRest, ...arm(CONTROL_FOLDER, CONTROL_FOLDER, queryOf) },
      probe: {
        ...prbRest,
        ...arm(encoded ? encodeURIComponent(name) : name, name, () => queryOf(probeUrl)),
      },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CA_VARIANTS,
  factories: { presignFlatDottedFolder },
  families: { presignFlatDottedFolder: 'r305_ca_flat_dotted_folder' },
} as const satisfies ParameterizedMutatorFamily<R305CAMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
